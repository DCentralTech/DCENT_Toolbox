# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Main install orchestration logic (CLI-independent).

Coordinates: preflight → plan → upload → stage1 → reboot → verify.
All NAND operations happen in stage1.sh on the miner, not via SSH commands.

CRITICAL: stage1.sh is launched via nohup so it survives SSH disconnect.
Progress is monitored by tailing the log file.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import shlex
import tempfile
import time
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable

from dcent_toolbox.core.amlogic_window_geometry import (
    has_registered_amlogic_rootfs_map,
    has_registered_seven_mtd_stock_map,
)
from dcent_toolbox.core.dcentos_install_matrix import (
    EnablementMatrixError,
    load_enablement_matrix,
    policy_for,
)
try:
    from dcent_toolbox.core.cv1835_service_route import explicit_cv_target
except ImportError:  # pragma: no cover - standalone before B5 merges
    def explicit_cv_target(_value: str) -> str:
        return ""
from dcent_toolbox.core.install_intent import build_install_intent
from dcent_toolbox.core.s21_variant_identity import (
    S21_VARIANT_TARGETS,
    exact_s21_variant_target,
)
from dcent_toolbox.core.install_package import InstallPackage, UIMAGE_MAGIC
from dcent_toolbox.core.k210_gauntlet import (
    load_k210_gauntlet_snapshot,
    render_k210_gate_blockers,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, platform_family_for_firmware
from dcent_toolbox.unlocks.firmware_backup import (
    AMLOGIC_ROOTFS_WINDOW_BYTES,
    AMLOGIC_WINDOW_PENDING,
    am2_target_sysupgrade_miner_error,
    capture_runtime_deploy_evidence,
    inspect_am2_artifact_state,
    inspect_amlogic_artifact_state,
    write_amlogic_rootfs_window,
    write_target_sysupgrade,
)
from dcent_toolbox.core.preflight import (
    DeploymentState,
    GATHER_STATE_CMD,
    MinerState,
    PreflightCheck,
    Severity,
    detect_board_family,
    detect_board_target,
    exact_t15_identity,
    explicit_am2_board_target,
    deployment_state_for_target,
    has_blockers,
    parse_miner_state,
    run_preflight_checks,
)
from dcent_toolbox.core.stage1_builder import InstallMethod, build_stage1, validate_stage1_safety
from dcent_toolbox.core.uboot_env import ENV_SIZE, build_install_env
from dcent_toolbox.transport.http import auth_status_password_set, http_get_json
from dcent_toolbox.transport.ssh import SSHAuthenticationError, SSHHostKeyMismatchError
from dcent_toolbox.transport.ssh_session import SSHSession
from dcent_toolbox.utils.logging import log
from dcent_toolbox.utils.network import check_port, parse_network


_INSTALL_RAIL_BOARD_CLASS_BY_FAMILY = {
    "am1": "zynq",
    "am2": "zynq",
    "zynq": "zynq",
    "zynq-unknown": None,
    "am3-bb": "beaglebone",
    "amlogic": "amlogic",
    "cv1835": "cvitek",
}


_INSTALL_METHOD_RAIL = {
    InstallMethod.STOCK_PHASE1: "web_cgi",
    InstallMethod.STOCK_PHASE2: "nand_direct",
    InstallMethod.UBI_CREATE: "nand_direct",
    InstallMethod.UBI_CREATE_INACTIVE: "nand_direct",
    InstallMethod.UBI_REPLACE: "nand_direct",
    InstallMethod.SYSUPGRADE: "nand_direct",
    InstallMethod.TARGET_SYSUPGRADE: "nand_direct",
    InstallMethod.S9_STOCK95_SYSUPGRADE: "nand_direct",
    InstallMethod.AMLOGIC_ROOTFS_WINDOW: "rootfs_window",
    InstallMethod.AMLOGIC_7MTD_NVDATA_UBIFS: "nvdata_ubifs_7mtd",
    InstallMethod.CV1835_NVDATA_OVERLAY: "cv1835_nvdata_overlay",
    InstallMethod.AM2_FIRST_INSTALL: "nand_direct",
    InstallMethod.AM2_STOCK8_FIRST_INSTALL: "nand_direct",
}


def _is_public_beta_target(board_target: str) -> bool:
    """True iff the generated BoardDesc matrix marks ``board_target`` PublicBeta/Production."""
    if not board_target or board_target == "unknown":
        return False
    try:
        rows = load_enablement_matrix()
    except EnablementMatrixError:
        return False
    canonical = _canonical_board_target(board_target)
    policy = policy_for(canonical, rows) or policy_for(board_target, rows)
    if policy is None:
        return False
    return (
        policy.install_authorization in {"public_beta", "production"}
        and bool(policy.public_beta_install)
    )


def _am2_persistent_gate_satisfied(plan: InstallPlan) -> bool:
    """True when operator opt-in is passed OR the board is promoted PublicBeta."""
    return bool(getattr(plan, "am2_persistent_beta_accepted", False)) or _is_public_beta_target(
        getattr(plan, "board_target", "")
    )


@dataclass
class MinerIdentity:
    """Identity data that must be preserved across installs."""

    mac: str = ""
    hwid: str = ""
    model: str = ""
    hostname: str = ""


@dataclass(frozen=True)
class InstallAction:
    """Machine-readable next-action descriptor for planner output."""

    kind: str
    state: str
    guidance: str
    command_display: str = ""
    argv: list[str] = field(default_factory=list)
    guarded: bool = False
    destructive: bool = False

    def to_dict(self) -> dict[str, Any]:
        automation_ready = (
            self.state == "available"
            and bool(self.argv)
            and not any("<" in arg or ">" in arg for arg in self.argv)
        )
        return {
            "kind": self.kind,
            "state": self.state,
            "guidance": self.guidance,
            "command_display": self.command_display,
            "argv": list(self.argv),
            "guarded": self.guarded,
            "destructive": self.destructive,
            "automation_ready": automation_ready,
        }


def _sig_bypass_decision_to_dict(decision: object | None) -> dict[str, Any] | None:
    """Serialize a report-only ``SigBypassDecision`` for plan JSON/CSV.

    PR-018-FU1 (2026-05-16). Pure-data, side-effect-free. Returns
    ``None`` when no decision was attached (the host-side visibility
    gate did not run for this plan). The serialized shape carries the
    matrix verdict, primary/fallback methods, fallback-rail hint,
    rationale, and the matrix-doc citation so an audit can trace it.
    This is REPORT-ONLY metadata — automation must NEVER treat it as a
    go/no-go signal; the destructive gates remain governed solely by
    ``blockers`` / ``planner_outcome`` / the ``--yes`` confirmation.
    """
    if decision is None:
        return None

    # Duck-typed: tolerate any object exposing the SigBypassDecision
    # attribute surface so this module keeps zero hard import coupling
    # to the host-only matrix package.
    def _val(attr: str) -> str:
        v = getattr(decision, attr, None)
        if v is None:
            return ""
        # Enum members expose ``.value``; plain strings pass through.
        return getattr(v, "value", v)

    fallbacks = getattr(decision, "fallback_methods", ()) or ()
    return {
        "board_class": _val("board_class"),
        "fw_window": _val("fw_window"),
        "verdict": _val("verdict"),
        "primary_method": _val("primary_method"),
        "fallback_methods": [getattr(m, "value", m) for m in fallbacks],
        "fallback_rail_hint": getattr(decision, "fallback_rail_hint", "") or "",
        "rationale": getattr(decision, "rationale", "") or "",
        "citation": getattr(decision, "citation", "") or "",
    }


@dataclass
class InstallPlan:
    """Complete plan for installing firmware on a single miner."""

    miner: Miner
    method: InstallMethod | None
    source_firmware: str  # braiinsos, vnish, stock, dcentos
    target_mtd: int = 7
    active_slot: str = ""
    ubi_mtd_num: str = ""  # MTD number where UBI is currently attached
    board_family: str = "unknown"
    board_target: str = "unknown"
    deployment_state: DeploymentState = DeploymentState.BLOCKED
    deployment_guidance: str = ""
    execution_mode: str = "persistent"
    runtime_profile: str = ""
    runtime_binary_path: str = ""
    runtime_binary_remote: str = "/tmp/dcentrald_runtime"
    runtime_config_local: str = ""
    runtime_config_remote: str = "/tmp/dcentrald.runtime.toml"
    runtime_log_remote: str = "/tmp/dcentrald.log"
    runtime_args: list[str] = field(default_factory=list)
    artifact_dir: str = ""
    artifact_state: str = ""
    artifact_guidance: str = ""
    persistent_planner_state: str = ""
    persistent_planner_guidance: str = ""
    runtime_action_state: str = ""
    runtime_action_guidance: str = ""
    runtime_action_command: str = ""
    lab_action_state: str = ""
    lab_action_guidance: str = ""
    lab_action_command: str = ""
    guarded_action_state: str = ""
    guarded_action_guidance: str = ""
    guarded_action_command: str = ""
    planner_outcome: str = "evidence-gap"
    route_id: str = "install-unknown"
    planner_reason: str = "Platform facts not gathered yet."
    required_capabilities: list[str] = field(default_factory=lambda: ["auth-ssh"])
    available_capabilities: list[str] = field(default_factory=lambda: ["detect"])
    missing_capabilities: list[str] = field(default_factory=lambda: ["auth-ssh"])
    planner_evidence: list[str] = field(default_factory=list)
    identity: MinerIdentity = field(default_factory=MinerIdentity)
    needs_kernel: bool = False
    needs_uboot_env: bool = True
    # Immutable package identity captured from the exact validated input at
    # plan time. These fields are public evidence: the executor re-checks them
    # against the package object it is actually given before opening a target
    # session, and result.to_dict() retains them through the embedded plan.
    package_archive_sha256: str = ""
    package_board_target: str = ""
    package_version: str = ""
    package_rootfs_sha256: str = ""
    package_kernel_sha256: str = ""
    package_fpga_sha256: str | None = None
    checks: list[PreflightCheck] = field(default_factory=list)
    blockers: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    # Fail-closed Identify profile (G1/G3). Never authorizes a write.
    capability: dict[str, Any] | None = None
    # Plan-only Prepare/Unlock stage (G4). Never authorizes a write.
    prepare: dict[str, Any] | None = None
    # Plan-only signed-package locator (G5). Never fetches or authorizes a write.
    artifact: dict[str, Any] | None = None
    # Fail-closed stock base-S19 first-install plan (G8). Never a write.
    first_install: dict[str, Any] | None = None
    # G54/G55 S19k AML DCENT_OS plan. Never a write.
    s19k_aml_install: dict[str, Any] | None = None
    # Raw GATHER_STATE result + topol.conf text. Carried on the
    # plan so post-planner host-side gates (SKU x PSU compatibility) can
    # re-classify without a second SSH roundtrip. Both fields are
    # ``Optional`` so older plan-construction paths that do not populate
    # them keep working.
    miner_state: object | None = None
    topol_conf_text: str = ""
    # Q1.4E (2026-05-15) — explicit operator unlock for the am2 S19j Pro
    # Zynq persistent-lab install route. Plumbed in from
    # `--accept-am2-persistent-lab --i-have-recovery` on the CLI. The matched-fact
    # selector exposes vendor-source candidates only as evidence gaps; executable
    # target_sysupgrade remains a DCENT_OS-source self-update. Both require the
    # artifact set to be restore-verified, root SSH, and a signed package
    # (pre_flash_validate.sh Gate 8a).
    # AM2 persistent-lab route operator unlock. The field retains its legacy
    # name for Python API compatibility; operator surfaces use the canonical
    # `--accept-am2-persistent-lab` spelling.
    am2_persistent_beta_accepted: bool = False
    # AM2 persistent-lab route recovery acknowledgement. This is
    # distinct from the route opt-in: the operator must affirm that
    # serial/SD recovery is physically staged before any target_sysupgrade
    # persistent NAND write can be planned as supported.
    am2_recovery_staged: bool = False
    # Phase 1F (2026-05-15) — explicit operator unlock for the BCB100
    # STM32MP15 passthrough lab route. Plumbed in from
    # `--accept-bcb100-passthrough-lab` on the CLI; requires the env
    # gate `DCENT_BCB100_ACCEPT_UNVERIFIED=1` to be set in addition.
    bcb100_passthrough_lab_accepted: bool = False
    # Explicit operator unlock for the
    # `amlogic-vnish-rootfs_window_lab` install route. Plumbed
    # in from `--accept-vnish-aml-rootfs-window` on the CLI. The
    # matched-fact selector only considers the VNish-on-Amlogic
    # rootfs-window route when this is True AND the firmware-state probe
    # detected VnishCgminer (cgminer + S11board) AND the artifact set is
    # restore-verified AND root SSH is present AND the package product
    # family matches.
    vnish_aml_rootfs_window_accepted: bool = False
    # Post-install operating posture (Amendment A7: default "mining"; operators
    # running staged commissioning may opt in to "idle" via --post-install-posture).
    post_install_posture: str = "mining"
    # PR-018-FU1 (2026-05-16) — report-only Bitmain web-signature-bypass
    # decision attached so the machine-readable plan (JSON/CSV/--plan)
    # surfaces, BEFORE any attempt, which bypass method (if any) the
    # detected (model, firmware_version) resolves to — replacing the
    # blind trial-and-error build_signature_bypass → build_july2019_bypass
    # sequence with up-front visibility. This is a pure-data attachment:
    # it NEVER feeds plan.blockers, plan.planner_outcome, the proof-ladder
    # state, the --yes gate, or any destructive confirmation. The
    # resolved verdict is ALSO emitted as a Severity.INFO/WARNING entry
    # in `checks` (never BLOCKER) per the established additive-gate
    # pattern. Object type is
    # ``dcent_toolbox.preflight.sig_bypass_matrix.SigBypassDecision``;
    # left as ``object | None`` so plan-construction paths that never run
    # the gate keep working unchanged.
    sig_bypass_decision: object | None = None
    # Phase 1E (2026-05-15) — operator opt-in for accepting an unsigned
    # sysupgrade package in a lab context.  Set from
    # ``accept_unsigned_package_lab_only`` in ``create_install_plan``.
    _accept_unsigned_package_lab_only: bool = False
    # Signature-status string from InstallPackage, captured at plan time
    # so downstream gates can check it without re-opening the package.
    _package_signature_status: str = ""
    # Loader-derived structural eligibility for the exact unsigned-lab/v1
    # contract. The operator flag alone never creates this property.
    _package_unsigned_lab_eligible: bool = False
    # Explicit route pin from ``dcent install --route <key>``.
    # None when no override was given.
    _route_id_override: str | None = None
    # Exact non-authorizing route label selected by an unconditional policy
    # denial. Unlike ``_route_id_override``, this never participates in route
    # matching and therefore cannot turn package identity into hardware or
    # writer authority; it only preserves the most precise evidence-gap name
    # through final metadata refresh.
    _policy_denied_route_id: str | None = None
    # Operator policy 2026-10-06 (warn + explicit acknowledge): a route whose
    # admission depends only on a maturity tier (Lab preview / Developer
    # preview) is planned, but carries a ``risk_warning`` and stays blocked
    # by a single acknowledgement blocker until ``--accept-risk`` (or the
    # interactive prompt) acknowledges it. ``accept_risk`` is that operator
    # acknowledgement; it never waives integrity, identity or hardware gates.
    accept_risk: bool = False
    risk_warning: Any = None
    origin_observations: dict[str, str] = field(default_factory=dict)
    origin_agreement: str = "unknown"
    assumed_origin: str | None = None
    origin_risk_accepted: bool = False
    _origin_binding: tuple | None = None

    @property
    def is_blocked(self) -> bool:
        return len(self.blockers) > 0

    @property
    def runtime_action(self) -> InstallAction:
        argv = []
        if self.runtime_action_command:
            argv = [
                "dcent",
                "install",
                self.miner.ip,
                "--runtime-only",
                "--runtime-binary",
                "<path/to/dcentrald>",
            ]
            if (
                self.runtime_config_local
                or self.runtime_action_command.find("--runtime-config") != -1
            ):
                argv += ["--runtime-config", "<config.toml>"]
            if self.artifact_dir:
                argv += ["--artifact-dir", self.artifact_dir]
        return InstallAction(
            kind="runtime",
            state=self.runtime_action_state,
            guidance=self.runtime_action_guidance,
            command_display=self.runtime_action_command,
            argv=argv,
            guarded=False,
            destructive=False,
        )

    @property
    def lab_action(self) -> InstallAction:
        argv = []
        if self.lab_action_command.startswith("dcent sdcard am2-drill"):
            argv = ["dcent", "sdcard", "am2-drill", self.miner.ip]
            if self.artifact_dir:
                argv += ["--artifact-dir", self.artifact_dir]
            if self.lab_action_command.find("--runtime-config") != -1:
                argv += ["--runtime-config", "<config.toml>"]
        elif self.lab_action_command.startswith("dcent backup amlogic-restore"):
            argv = [
                "dcent",
                "backup",
                "amlogic-restore",
                self.miner.ip,
                "--artifact-dir",
                self.artifact_dir or "<dir>",
                "--lab-only",
                "--i-have-recovery",
                "-y",
            ]
        return InstallAction(
            kind="lab",
            state=self.lab_action_state,
            guidance=self.lab_action_guidance,
            command_display=self.lab_action_command,
            argv=argv,
            guarded=True,
            destructive=False,
        )

    @property
    def persistent_action(self) -> InstallAction:
        argv = []
        if self.guarded_action_command.startswith("dcent install"):
            argv = [
                "dcent",
                "install",
                self.miner.ip,
                "-f",
                "<firmware>",
                "--artifact-dir",
                self.artifact_dir or "<dir>",
            ]
            if "--accept-am2-persistent-lab" in self.guarded_action_command:
                argv.append("--accept-am2-persistent-lab")
            if "--i-have-recovery" in self.guarded_action_command:
                argv.append("--i-have-recovery")
            argv.append("--yes")
        elif self.guarded_action_command.startswith("dcent backup amlogic-write"):
            argv = [
                "dcent",
                "backup",
                "amlogic-write",
                self.miner.ip,
                "--image",
                "<uimage_rootfs.bin>",
                "--artifact-dir",
                self.artifact_dir or "<dir>",
                "--lab-only",
                "--i-have-recovery",
                "--persistent-lab",
            ]
        return InstallAction(
            kind="persistent",
            state=self.guarded_action_state,
            guidance=self.guarded_action_guidance,
            command_display=self.guarded_action_command,
            argv=argv,
            guarded=True,
            destructive=True,
        )

    def to_dict(self) -> dict[str, Any]:
        risk = self.risk_warning.to_dict() if self.risk_warning is not None else None
        risk_acknowledged = bool(risk and risk["acknowledged"])
        hardware = [c for c in self.checks if c.override_flag == "--accept-degraded-hardware"]
        if hardware:
            accepted = all(c.override_acknowledged for c in hardware)
            risk_acknowledged = accepted and not (self.risk_warning and self.risk_warning.pending)
            if risk is None:
                risk = {
                    "summary": "Severe per-unit hashboard findings",
                    "acknowledge_flag": "--accept-degraded-hardware",
                    "acknowledgement_required": True,
                    "acknowledged": accepted,
                }
            risk["degraded_hardware"] = {
                "flag": "--accept-degraded-hardware",
                "findings": [c.label for c in hardware],
                "acknowledged": accepted,
            }
        return {
            "ip": self.miner.ip,
            "source_firmware": self.source_firmware,
            "board_family": self.board_family,
            "board_target": self.board_target,
            "deployment_state": self.deployment_state.value,
            "deployment_guidance": self.deployment_guidance,
            "execution_mode": self.execution_mode,
            "runtime_profile": self.runtime_profile,
            "artifact_dir": self.artifact_dir,
            "artifact_state": self.artifact_state,
            "artifact_guidance": self.artifact_guidance,
            "persistent_planner_state": self.persistent_planner_state,
            "persistent_planner_guidance": self.persistent_planner_guidance,
            "method": self.method.value if self.method is not None else None,
            "planner": {
                "outcome": self.planner_outcome,
                "route_id": self.route_id,
                "reason": self.planner_reason,
                "required_capabilities": list(self.required_capabilities),
                "available_capabilities": list(self.available_capabilities),
                "missing_capabilities": list(self.missing_capabilities),
                "evidence": list(self.planner_evidence),
            },
            "identity": {
                "mac": self.identity.mac,
                "hwid": self.identity.hwid,
                "model": self.identity.model,
                "hostname": self.identity.hostname,
            },
            "package_admission": {
                "signature": self._package_signature_status or "unknown",
                "expected_board_target": self.package_board_target,
                "observed_board_target": self.board_target,
                "downgrade_advisories": [warning for warning in self.warnings if "downgrade" in warning.lower()],
            },
            "package": {
                "archive_sha256": self.package_archive_sha256,
                "version": self.package_version,
                "rootfs_sha256": self.package_rootfs_sha256,
                "kernel_sha256": self.package_kernel_sha256,
                "fpga_sha256": self.package_fpga_sha256,
            },
            "checks": [
                {"severity": c.severity.value, "label": c.label, "detail": c.detail}
                for c in self.checks
            ],
            # PR-018-FU1 (2026-05-16) — report-only sig-bypass visibility.
            # Additive key; null until the host-side gate runs. Never
            # influences blockers / planner_outcome / proof-ladder state.
            "sig_bypass": _sig_bypass_decision_to_dict(self.sig_bypass_decision),
            "capability": dict(self.capability) if self.capability else None,
            "prepare": dict(self.prepare) if self.prepare else None,
            "artifact": dict(self.artifact) if self.artifact else None,
            "first_install": dict(self.first_install) if self.first_install else None,
            "s19k_aml_install": dict(self.s19k_aml_install) if self.s19k_aml_install else None,
            "blockers": list(self.blockers),
            "warnings": list(self.warnings),
            "origin_observations": dict(self.origin_observations),
            "origin_agreement": self.origin_agreement,
            "origin_evidence": {
                surface: ("exact component" if surface.startswith(("/etc/fw-info@", "/opt/dirty-os/dirty-mining-session@"))
                          else "unknown" if value in {"unknown", ""} else "observed signal")
                for surface, value in self.origin_observations.items()
            },
            "assumed_origin": self.assumed_origin,
            "origin_acknowledged": bool(self._origin_binding),
            "risk_warning": risk,
            "risk_acknowledged": risk_acknowledged,
            "post_install_posture": self.post_install_posture,
            "actions": {
                "runtime": self.runtime_action.to_dict(),
                "lab": self.lab_action.to_dict(),
                "persistent": self.persistent_action.to_dict(),
            },
        }


VALID_POST_INSTALL_POSTURES = ("mining", "idle")


def apply_post_install_posture(plan: InstallPlan, posture: str = "mining") -> str:
    """Validate and record the requested post-install posture on an InstallPlan."""
    normalized = (posture or "mining").strip().lower()
    if normalized not in VALID_POST_INSTALL_POSTURES:
        raise ValueError(
            f"Invalid --post-install-posture {posture!r}; expected one of {VALID_POST_INSTALL_POSTURES}"
        )
    plan.post_install_posture = normalized
    if normalized == "idle" and not any(c.label == "Post-install posture" for c in plan.checks):
        plan.checks.append(
            PreflightCheck(
                Severity.INFO,
                "Post-install posture",
                "idle (staged commissioning requested; mining remains paused until operator enables it)",
            )
        )
    return normalized


@dataclass
class InstallResult:
    """Result of an install operation."""

    success: bool
    plan: InstallPlan
    stage1_log: str = ""
    duration_seconds: float = 0.0
    post_verify: str = ""
    error: str = ""
    runtime_pid: str = ""
    evidence_dir: str = ""
    # When the unit pulled a new DHCP lease across the install reboot and the
    # verify had to re-find it by MAC, the NEW IP it was confirmed at. Empty
    # when the unit came back at its original IP (the common case).
    discovered_ip: str = ""
    write_outcome: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "post_verify": self.post_verify,
            "error": self.error,
            "runtime_pid": self.runtime_pid,
            "evidence_dir": self.evidence_dir,
            "discovered_ip": self.discovered_ip,
            "write_outcome": self.write_outcome,
            "duration_seconds": self.duration_seconds,
            "stage1_log": self.stage1_log,
            "plan": self.plan.to_dict(),
        }


# Progress callback type: (percent, message)
ProgressCallback = Callable[[int, str], None]


@dataclass(frozen=True)
class InstallSupportFact:
    """Read-only support fact generated from test-backed planner truth.

    `product_family` is an optional discriminator (e.g. "s19j", "s19k",
    "s19xp", "s21") that lets multiple facts share the same (source,
    board_target, method)
    triplet but differ by detected miner model. Added this
    field to support the S19j Pro Amlogic carrier route
    (`amlogic-s19jpro-stock-rootfs_window_lab`) without modifying the existing
    `stock-amlogic-stock-rootfs_window_lab` route used for S21 / S19k Pro.
    Empty `product_family` means the fact applies regardless of model hint
    (existing behavior). The matcher prefers facts whose `product_family`
    matches the detected hint, falling back to facts with no product_family.
    """

    source_firmware: str
    board_family: str
    board_target: str
    route_id: str
    planner_outcome: str
    install_method: str
    required_capabilities: tuple[str, ...] = ()
    transports: tuple[str, ...] = ()
    local_inputs: tuple[str, ...] = ()
    bundled_dependencies: tuple[str, ...] = ()
    proof_scope: str = "exact_target"
    notes: str = ""
    proof: tuple[str, ...] = ()
    product_family: str = ""
    is_dcent_os_install: bool = True
    install_target_state: str = ""

    @property
    def install_availability(self) -> str:
        """Whether this fact has an executable persistent install mechanism."""
        if self.install_method in _PERSISTENT_DEVICE_INSTALL_METHODS:
            return "available"
        if self.install_method == "runtime":
            return "runtime_only"
        return "unavailable"

    @property
    def install_maturity(self) -> str:
        """Operator-facing validation tier, independent from availability."""
        if self.install_availability != "available":
            return "not_applicable"
        if self.route_id in _LIVE_VALIDATED_INSTALL_ROUTE_IDS:
            return "supported"
        return "experimental"


@dataclass(frozen=True)
class RuntimeServiceRecoveryPlan:
    """Best-effort runtime rollback behavior for existing mining services."""

    label: str
    check_cmd: str
    stop_cmd: str
    restart_cmd: str


XIL_AM2_S19JPRO_TARGET = "am2-s19jpro-zynq"
XIL_AM2_S19JPRO_POLICY_TARGET = "am2-s19j"

# Install-fact ``board_target`` strings that name the SAME physical control
# board as a registered ``BoardDesc`` row under a different label.  Resolving
# them here is a TIGHTENING, not an alias-for-convenience: without an entry the
# fact has no typed policy at all, and (since 2026-08-02) an absent policy can
# no longer confer install authority on an executable install claim.
#
#   ``am2-s19jpro-zynq``    -> ``am2-s19j``  (pre-existing; the XIL naming used
#                                             by the classifier/planner)
#   ``am1-s9-stock-nand``   -> ``am1-s9``    (the same AM1/S9 Zynq board; this
#                                             pseudo-target only distinguishes
#                                             the stock 3-partition NAND layout
#                                             that reuses the stock_phase1
#                                             adapter — see the fact comment
#                                             above ``vnish-am1-s9-stock_phase1``)
#
# Do NOT add an entry to make a route pass.  An entry is only correct when the
# two strings denote the same control board, so the registered row's policy is
# genuinely the policy of this fact.
_POLICY_TARGET_ALIASES = {
    XIL_AM2_S19JPRO_TARGET: XIL_AM2_S19JPRO_POLICY_TARGET,
    "am1-s9-stock-nand": "am1-s9",
    # Wave-20 bcb100-verdict (2026-10-17): the 17-family classifier name for
    # S17 / S17 Pro (``am2-s17``, pinned by
    # ``_canonical_board_target("am2-s17p") == "am2-s17"``) is an exact
    # physical alias of the BoardDesc ``am2-s17p`` row — the fact's
    # target_sysupgrade promotion needs the typed policy resolution this
    # alias provides (an unaliased lookup fails closed, correctly).
    "am2-s17": "am2-s17p",
    # Toolbox classifier names predate the BoardDesc ``am3-*`` names. These
    # are exact physical/product aliases, not family-wide conveniences.
    "amlogic-s19j": "am3-s19jpro-aml",
    "amlogic-s19jpro": "am3-s19jpro-aml",
    "amlogic-s19k": "am3-s19k",
    "amlogic-s19xp": "am3-s19xp",
    "amlogic-s19jxp": "am3-s19jxp",
    "amlogic-s19jproplus": "am3-s19jproplus",
    "amlogic-s21": "am3-s21",
    "amlogic-s21pro": "am3-s21pro",
    "amlogic-s21xp": "am3-s21xp",
    "amlogic-t21": "am3-t21",
}

# Generic ``amlogic-stock`` is intentionally NOT an alias: the same stock
# layout spans multiple products. Only these route facts have enough product
# identity and downstream gates to bind to exact BoardDesc policies.
_POLICY_ROUTE_TARGETS: dict[str, tuple[str, ...]] = {
    "stock-amlogic-stock-rootfs_window_lab": ("am3-s21", "am3-s19k"),
    "amlogic-s19k-stock-rootfs_window_lab": ("am3-s19k",),
    "amlogic-s21-stock-rootfs_window_lab": ("am3-s21",),
    "amlogic-s21pro-stock-rootfs_window_lab": ("am3-s21pro",),
    "amlogic-s19jpro-stock-rootfs_window_lab": ("am3-s19jpro-aml",),
    "amlogic-s19jproplus-stock-rootfs_window_lab": ("am3-s19jproplus",),
    "amlogic-vnish-rootfs_window_lab": ("am3-s19jpro-aml",),
    "braiinsos-amlogic-s21-rootfs_window_lab": ("am3-s21",),
    "braiinsos-amlogic-s21pro-rootfs_window_lab": ("am3-s21pro",),
    "braiinsos-amlogic-s21xp-rootfs_window_lab": ("am3-s21xp",),
    "braiinsos-amlogic-s19k-rootfs_window_lab": ("am3-s19k",),
    "braiinsos-amlogic-s19xp-rootfs_window_lab": ("am3-s19xp",),
    "braiinsos-amlogic-s19jxp-rootfs_window_lab": ("am3-s19jxp",),
    "dcentos-amlogic-s19k-sysupgrade": ("am3-s19k",),
    "dcentos-amlogic-s19xp-sysupgrade": ("am3-s19xp",),
    "dcentos-amlogic-s19jxp-sysupgrade": ("am3-s19jxp",),
    "dcentos-amlogic-s19j-sysupgrade": ("am3-s19jpro-aml",),
    "dcentos-amlogic-s19jproplus-sysupgrade": ("am3-s19jproplus",),
    "dcentos-amlogic-s21-sysupgrade": ("am3-s21",),
    "dcentos-amlogic-s21pro-sysupgrade": ("am3-s21pro",),
    "dcentos-amlogic-s21xp-sysupgrade": ("am3-s21xp",),
}

# ``install_method`` values that name NO executable writer.  ``""`` is the
# evidence-gap signpost shape (the planner never commits a flash method off an
# evidence-gap fact) and ``"runtime"`` stages a candidate binary to ``/tmp``
# with no persistent write.  Every other value selects a real writer in
# ``stage1_builder.InstallMethod``.
_NON_EXECUTABLE_INSTALL_METHODS = frozenset({"", "runtime"})

# Methods in ``stage1_builder.InstallMethod`` mutate storage on the miner. The
# matrix's broad ``install_authorization`` facet is also used to admit bounded
# lab runtime execution, so it is not by itself persistent-write authority.
# Every device-storage writer additionally requires the narrower derived
# ``persistent_update_allowed`` facet.
_PERSISTENT_DEVICE_INSTALL_METHODS = frozenset(method.value for method in InstallMethod)

# See team-BC-installer-recovery-routes.md, AM1 matrix rows 1 and 3.
# Retained live persistent-install evidence exists for these routes. Every
# other real writer remains available but is labelled EXPERIMENTAL and uses
# the normal explicit ``yes`` / ``--yes`` execution acknowledgement.
_LIVE_VALIDATED_INSTALL_ROUTE_IDS = frozenset({
    "braiinsos-am1-s9-ubi_replace",
    "stock-am1-s9-stock_phase1",
})

# The family-wide stock Amlogic writer predates exact product/package identity.
# It must never reappear merely because every mapped board is promoted later;
# exact S21/S19j routes now own all admitted writers and S19k remains a named
# evidence-gap signpost.
_RETIRED_INSTALL_ROUTE_IDS = frozenset({"stock-amlogic-stock-rootfs_window_lab"})

XIL_QUIET_SCRIPT_NAMES = (
    "xil_fan_guard.sh",
    "xil_prepare_dcentos_quiet.sh",
    "xil_quiet_stop.sh",
)

# Vendor firmware does not provide the runtime contract of the canonical
# DCENT_OS Zynq self-update writer. Promotion of a vendor-source first-install
# route requires one authenticated, versioned capsule that owns the writer,
# every helper/tool/key dependency, and the vendor persistent-state migration.
# A collection of individually uploaded scripts is not this capability.
AM2_VENDOR_FIRST_INSTALL_CAPSULE_CAPABILITY = "target-sysupgrade-first-install-capsule"
AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES = (
    "auth-ssh",
    "root-ssh",
    "backup",
    "restore-verified",
    "recovery-staged",
    AM2_VENDOR_FIRST_INSTALL_CAPSULE_CAPABILITY,
    "persistent-install",
)

BITAXE_DCENTOS_ESP_TARGETS: tuple[tuple[str, str, str, str], ...] = (
    (
        "bitaxe-max",
        "Bitaxe Max",
        "BM1397",
        "driver proven/host-tested",
    ),
    (
        "bitaxe-ultra",
        "Bitaxe Ultra",
        "BM1366",
        "driver proven/host-tested",
    ),
    (
        "bitaxe-supra",
        "Bitaxe Supra",
        "BM1368",
        "driver proven/host-tested",
    ),
    (
        "bitaxe-gamma",
        "Bitaxe Gamma",
        "BM1370",
        "driver proven/host-tested; Gamma live-verified; legacy BM1370 lab evidence is internal context, not a public install target",
    ),
    (
        "bitaxe-hex-ultra",
        "Bitaxe Hex Ultra",
        "6x BM1366",
        "Hex dispatcher path host-tested; live soak pending",
    ),
    (
        "bitaxe-hex-supra",
        "Bitaxe Hex Supra",
        "6x BM1368",
        "Hex dispatcher path proven, including BM1368 job-id fix to 3.7 TH/s documented throughput",
    ),
    (
        "bitaxe-gamma-duo",
        "Bitaxe Gamma Duo",
        "2x BM1370",
        "TPS546 5V dual-ASIC ESP32-S3 route registered; bench soak pending",
    ),
    (
        "bitaxe-gt",
        "Bitaxe Gamma Turbo (GT)",
        "2x BM1370",
        "TPS546 12V dual-ASIC ESP32-S3 route registered; bench soak pending",
    ),
    (
        "bitaxe-touch",
        "Bitaxe Touch",
        "BM1370",
        "TPS546 5V + BAP touchscreen ESP32-S3 route registered; accessory bench soak pending",
    ),
    (
        "bitaxe-gt-touch",
        "Bitaxe GT Touch",
        "2x BM1370",
        "TPS546 12V + BAP touchscreen ESP32-S3 route registered; accessory bench soak pending",
    ),
    (
        "nerdnos",
        "NerdNOS",
        "BM1397",
        "NerdNOS ESP32-S3 route registered; diagnostic/identity bench pending",
    ),
    (
        "nerdaxe",
        "NerdAxe",
        "BM1366",
        "NerdAxe DS4432U ESP32-S3 route registered; DMM bench verification pending",
    ),
    (
        "nerdaxe-gamma",
        "NerdAxe Gamma",
        "BM1370",
        "NerdAxe Gamma TPS546 ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdqaxe",
        "NerdQAxe",
        "4x BM1366",
        "NerdQAxe quad-ASIC ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdqaxe-plus",
        "NerdQAxe+",
        "4x BM1368",
        "NerdQAxe+ TPS53647 ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdqaxe-pp",
        "NerdQAxe++",
        "4x BM1370",
        "NerdQAxe++ TPS53647/TPS546-rev7 ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdoctaxe-plus",
        "NerdOctaxe+",
        "8x BM1368",
        "NerdOctaxe+ multi-phase ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdoctaxe-gamma",
        "NerdOctaxe Gamma",
        "8x BM1370",
        "NerdOctaxe Gamma multi-phase ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdqx",
        "NerdQX",
        "4x BM1370",
        "NerdQX TPS53647 + TMP451 mux ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdhaxe-gamma",
        "NerdHaxe Gamma",
        "6x BM1370",
        "NerdHaxe Gamma multi-phase ESP32-S3 route registered; bench soak pending",
    ),
    (
        "nerdeko",
        "NerdEko",
        "12x BM1370",
        "NerdEko 12-chip multi-phase ESP32-S3 route registered; bench soak pending",
    ),
)


def _is_xil_quiet_runtime(plan: InstallPlan) -> bool:
    return plan.board_target == XIL_AM2_S19JPRO_TARGET


def _xil_quiet_script_sources() -> dict[str, Path]:
    """Return the absolute source paths for XIL quiet-handoff scripts.

    Monorepo-only: resolves 4 levels up from this file to reach the
    sibling ``dcentos/scripts/`` directory.  When installed from a
    wheel (no monorepo on-disk), the resolved directory will not exist
    and callers will receive paths that do not point to real files —
    ``_stage_xil_quiet_scripts`` checks existence and surfaces a clear
    error in that case rather than a cryptic FileNotFoundError.
    """
    script_dir = Path(__file__).resolve().parents[4] / "dcentos" / "scripts"
    if not script_dir.exists():
        log.debug(
            "_xil_quiet_script_sources: monorepo scripts dir not found at %s "
            "(wheel install or wrong directory depth)",
            script_dir,
        )
    return {name: script_dir / name for name in XIL_QUIET_SCRIPT_NAMES}


def _fact_claims_executable_install(fact: InstallSupportFact) -> bool:
    """True when the fact names an executable installer writer.

    This is the same test the ``vendor_first_install_claim`` gate below has
    always applied to ``install_method``; it is named here because the
    absent-policy branch needs the identical notion of "this fact claims a
    real install" rather than a second, drifting definition.
    """

    return fact.install_method not in _NON_EXECUTABLE_INSTALL_METHODS


def _fact_is_non_authorizing_signpost(fact: InstallSupportFact) -> bool:
    """True only for a pure, non-executable evidence-gap catalog row.

    A signpost preserves a detected board's route name and remediation text,
    but grants no install authority: it has no writer method and the planner
    outcome remains ``evidence-gap``. Keep this predicate deliberately
    narrower than ``not _fact_claims_executable_install``. In particular,
    ``runtime`` stages a binary on the target and is therefore not a signpost,
    even though it does not persistently flash storage.
    """

    return fact.planner_outcome == "evidence-gap" and fact.install_method == ""


def _dcentos_matrix_governs(policy_target: str, rows: Iterable[Any]) -> bool:
    """True when ``policy_target`` sits in a namespace the matrix enumerates.

    Derived from the generated matrix itself — never a hand-maintained list —
    so registering a new ``BoardDesc`` family automatically extends the
    matrix's jurisdiction.  Today the leading segments are ``am1``, ``am2``,
    ``am3``, ``bcb100`` and ``cv1835``: those are DCENT_OS control-board
    target namespaces, and a target inside one of them that has no row is an
    unregistered board.

    Platforms the matrix does not model at all — ESP32-S3 / DCENT_axe,
    WhatsMiner, Avalon, Innosilicon — are governed by their own vendor
    contracts, not by the Antminer ``BoardDesc`` spine.  See the residual
    noted in internal development notes
    deliverables/W5-FAILOPEN-FIX.md``: ``amlogic-*`` Toolbox labels are now
    resolved to exact ``am3-*`` rows above, while ambiguous/unknown Amlogic
    labels remain governed and fail closed.
    """

    namespace = policy_target.split("-", 1)[0]
    return any(row.board_target.split("-", 1)[0] == namespace for row in rows)


def _policy_targets_for_fact(fact: InstallSupportFact) -> tuple[str, ...]:
    """Resolve a fact to exact BoardDesc policy targets, never a family guess."""
    route_targets = _POLICY_ROUTE_TARGETS.get(fact.route_id)
    if route_targets is not None:
        return route_targets
    return (_POLICY_TARGET_ALIASES.get(fact.board_target, fact.board_target),)


_FACT_ALLOWED = "allowed"
_FACT_RISK_GATED = "risk_gated"
_FACT_REFUSED = "refused"


def _install_fact_allowed_by_enablement(
    fact: InstallSupportFact, *, accept_risk: bool = False,
    policy_rows: tuple[Any, ...] | None = None,
) -> bool:
    """True when the fact is admitted (risk-gated facts only with ``accept_risk``)."""

    verdict = _install_fact_enablement_verdict(fact, policy_rows=policy_rows)
    if verdict == _FACT_ALLOWED:
        return True
    return accept_risk and verdict == _FACT_RISK_GATED


def install_fact_is_risk_gated(fact: InstallSupportFact) -> bool:
    """True when ``fact`` is admitted only behind a maturity-risk acknowledgement."""

    return _install_fact_enablement_verdict(fact) == _FACT_RISK_GATED


def _install_fact_enablement_verdict(
    fact: InstallSupportFact, *, policy_rows: tuple[Any, ...] | None = None
) -> str:
    """Apply the generated DCENT_OS artifact/maturity contract.

    A known denied target cannot publish a runtime lane or an executable writer.
    It may retain a *pure evidence-gap signpost* (blank install method) so
    detection still resolves to named, actionable guidance without granting
    install authority. A lab-authorized runtime lane grants no storage mutation.
    Device-storage writers additionally require the matrix's derived
    ``persistent_update_allowed`` facet; a sysupgrade artifact by itself is not
    write authority. Unknown CV1835 targets remain fully filtered.

    An absent policy no longer authorizes an install — see the fail-closed
    branch below.

    Returns one of :data:`_FACT_ALLOWED`, :data:`_FACT_RISK_GATED` or
    :data:`_FACT_REFUSED`. ``risk_gated`` (operator policy 2026-10-06) means
    the ONLY thing standing between the fact and admission is the matrix's
    maturity tier (``install_authorization`` / ``public_beta_install``): the
    Toolbox writer named by the fact exists and the row carries an installable
    artifact. Such facts are admitted only with an explicit risk
    acknowledgement (``--accept-risk`` or the interactive prompt). Absent
    artifacts, absent policy rows, CV1835 and matrix corruption stay refused —
    an acknowledgement cannot create a writer or an artifact.
    """

    policy_targets = _policy_targets_for_fact(fact)
    try:
        rows = load_enablement_matrix() if policy_rows is None else policy_rows
    except EnablementMatrixError as exc:
        # The generated matrix is an authorization input. Corruption or
        # packaging drift invalidates every install fact; board-family guesses
        # must never reconstruct authority that the typed policy failed to load.
        log.critical("invalid bundled DCENT_OS enablement matrix: %s", exc)
        return _FACT_REFUSED
    policies = tuple(policy_for(target, rows) for target in policy_targets)
    if any(policy is None for policy in policies):
        # FAIL CLOSED (2026-08-02).  An unregistered board family/target has
        # NO authorization and must never inherit one by default.  Absence
        # from the generated matrix means DCENT_OS never wrote a ``BoardDesc``
        # row for this control board, so there is no typed statement that
        # installing onto it is permitted — and "no statement" is not
        # "permitted".  This replaces a fail-OPEN default whose only exception
        # was a hardcoded ``board_family != "cv1835"``.
        #
        # CV1835 keeps an explicit family-level refusal.  It is NOT redundant:
        # the canonicaliser emits seven ``cv1835-*`` sub-SKUs
        # (``cv1835-{s19jpro,s19kpro,s19xp,s19i,t19,t21,s21}``) and only
        # ``cv1835-s19jpro`` has a registered row, so six of the seven have no
        # typed policy of any kind.  Retiring this line would let a
        # non-executable CV1835 signpost through on the strength of the
        # matrix's silence.
        if fact.board_family == "cv1835":
            return _FACT_REFUSED
        # Unknown names in an Antminer-controlled family retain only pure
        # evidence-gap signposts. Runtime staging still contacts and executes
        # on a target, so naming drift cannot authorize it.
        governed = (
            any(_dcentos_matrix_governs(target, rows) for target in policy_targets)
            or fact.board_family == "amlogic"
        )
        if governed:
            return _FACT_ALLOWED if _fact_is_non_authorizing_signpost(fact) else _FACT_REFUSED
        # Platforms outside the Antminer BoardDesc spine keep their vendor
        # facts (ESP32-S3 / WhatsMiner / Avalon / Innosilicon).  Widening this
        # matrix to cover them is the correct fix; guessing on their behalf
        # from an Antminer policy is not.
        return _FACT_ALLOWED
    typed_policies = tuple(policy for policy in policies if policy is not None)
    vendor_first_install_claim = (
        fact.source_firmware != "dcentos"
        and fact.planner_outcome == "supported"
        and _fact_claims_executable_install(fact)
        and any(
            policy.install_authorization in {"public_beta", "production"}
            for policy in typed_policies
        )
    )
    vendor_tier_gap = vendor_first_install_claim and not all(
        policy.public_beta_install for policy in typed_policies
    )
    verdict = _install_fact_capability_verdict(fact, typed_policies)
    if vendor_tier_gap and verdict == _FACT_ALLOWED:
        log.debug(
            "install fact %s exceeds %s public_beta_install policy "
            "(admitted only with a risk acknowledgement)",
            fact.route_id,
            ",".join(policy_targets),
        )
        return _FACT_RISK_GATED
    return verdict


def _install_fact_capability_verdict(
    fact: InstallSupportFact, typed_policies: tuple[Any, ...]
) -> str:
    """Tier + artifact verdict for a fact whose policy rows all exist."""
    # A registered Denied row still owns hardware identity and is therefore a
    # better place for an honest named signpost than a generic planner
    # fall-through. This exception grants no runtime or write authority: the
    # predicate requires planner_outcome=evidence-gap + install_method="".
    if _fact_is_non_authorizing_signpost(fact):
        return _FACT_ALLOWED
    if fact.install_method == "runtime":
        # Runtime staging needs no DCENT_OS artifact (the operator supplies
        # the binary) and writes nothing persistent: only the maturity tier
        # can withhold it, so a denied tier is risk-gated, not refused.
        if all(policy.install_authorized for policy in typed_policies):
            return _FACT_ALLOWED
        return _FACT_RISK_GATED
    if fact.install_method in _PERSISTENT_DEVICE_INSTALL_METHODS:
        if all(
            policy.install_authorized
            and policy.installable_artifact
            and policy.persistent_update_allowed
            for policy in typed_policies
        ):
            return _FACT_ALLOWED
        # The Toolbox writer named by the fact exists and the board has a
        # sysupgrade artifact: the remaining gap is the maturity tier.
        if all(policy.artifact_kind == "sysupgrade" for policy in typed_policies):
            return _FACT_RISK_GATED
        return _FACT_REFUSED
    if all(
        policy.install_authorized and policy.installable_artifact for policy in typed_policies
    ):
        return _FACT_ALLOWED
    if all(policy.installable_artifact for policy in typed_policies):
        return _FACT_RISK_GATED
    return _FACT_REFUSED


def iter_install_support_facts(*, accept_risk: bool = False) -> tuple[InstallSupportFact, ...]:
    """Return install lanes admitted by tests and the typed artifact policy.

    ``accept_risk=True`` additionally returns lanes held back only by a
    maturity tier (see :func:`install_fact_is_risk_gated`). The default stays
    the tier-admitted set so support matrices and route listings keep
    describing the public-beta surface; the planner matches against the
    widened set and then requires the acknowledgement itself.
    """
    facts = (
        InstallSupportFact(
            source_firmware="dcentos", board_family="am1", board_target="am1-s9",
            route_id="dcentos-am1-s9-stock95-capsule", planner_outcome="supported",
            install_method="s9_stock95_sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "stock95-signed-capsule", "persistent-install"),
            transports=("ssh",), local_inputs=("--firmware",),
            proof_scope="signed_stock95_capsule_device_attestation_required",
            notes=("Exact detached-signed stock95 profile only. The staged owner must attest positive "
                   "health before SafeOff and prove inactive fabric/provisioning before a selector flip. "
                   "Host success requires the opposite slot's exact healthy new-boot receipt."),
            proof=("tests:test_real_planner_selects_only_typed_s9_capsule",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am1",
            board_target="am1-s9",
            route_id="braiinsos-am1-s9-ubi_replace",
            planner_outcome="supported",
            install_method="ubi_replace",
            required_capabilities=("auth-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            notes="Validated AM1/S9 target. Requires SSH access and a local --firmware package for planning and execution.",
            proof=("tests:test_build_support_matrix_emits_only_test_backed_install_rows",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am1",
            board_target="am1-s9",
            route_id="braiinsos-am1-s9-inactive_slot_repartition",
            planner_outcome="supported",
            install_method="ubi_create_inactive",
            required_capabilities=("auth-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            notes=(
                "In-place A/B install onto the INACTIVE BraiinsOS firmware slot: "
                "reformats the spare slot, builds a fresh correctly-sized rootfs "
                "volume (fixes the UBI-replace rootfs-too-large case), writes "
                "DCENT_OS, then flips the U-Boot firmware slot via fw_setenv. The "
                "running BraiinsOS slot stays byte-intact as rollback. Requires "
                "SSH access and a local --firmware package."
            ),
            proof=("tests:test_plan_braiinsos_s9_inactive_slot_repartition",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am1",
            board_target="am1-s9",
            route_id="stock-am1-s9-stock_phase1",
            planner_outcome="supported",
            install_method="stock_phase1",
            required_capabilities=("auth-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            bundled_dependencies=("bundled-braiins-ssh-package",),
            notes="Validated AM1/S9 target. Requires SSH access, a local --firmware package, and the bundled Braiins SSH package for the stock transition path.",
            proof=("tests:test_build_support_matrix_structured_prerequisites_and_scope",),
        ),
        # S19 Pro am2 (Zynq XC7Z020 + BM1398). Wave 17
        # landed share-acceptance work on the am2 share path; Wave 19 added
        # the corresponding `zynq-am2-bm1398` PROFILE_TABLE entry to
        # restore_to_stock.rs. The persistent install path remains
        # blocked until the am2 recovery/rollback story is proven on a
        # live S19 Pro, so the only test-backed planner outcome here is
        # runtime-only via --runtime-binary.
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="braiinsos-am2-s19pro-runtime",
            planner_outcome="runtime-only",
            install_method="runtime",
            required_capabilities=("auth-ssh", "runtime-install"),
            transports=("ssh",),
            local_inputs=("--runtime-binary",),
            notes=(
                "S19 Pro Zynq am2 runtime route. Wave 17 landed the am2 "
                "share-acceptance path and Wave 19 added the "
                "zynq-am2-bm1398 PROFILE_TABLE entry for restore-to-stock. "
                "Persistent install is a separate guarded lab route behind "
                "restore-verified evidence and --accept-am2-persistent-lab "
                "--i-have-recovery; runtime-only via --runtime-binary remains "
                "the non-destructive validation outcome."
            ),
            proof=(
                "tests:test_create_install_plan_runtime_only_for_am2_s19pro_when_runtime_binary_present",
            ),
        ),
        # S19j Pro am2 (Zynq + BM1362). The lab unit wave 1-4
        # investigation surfaced a chain UART RX=0 cold-boot blocker on
        # the actual unit; Wave 19 still landed the `zynq-am2-bm1362`
        # PROFILE_TABLE entry in restore_to_stock.rs so the route is
        # observable to the planner. Persistent install remains blocked
        # until the chain UART RX cold-boot path is solved on a live
        # S19j Pro Zynq; runtime-only via --runtime-binary is the only
        # test-backed planner outcome. The `-zynq` suffix on the
        # canonical target disambiguates from `am3-bb-s19jpro`
        # (BeagleBone) and `amlogic-s19j` (Amlogic).
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="braiinsos-am2-s19jpro-zynq-runtime",
            planner_outcome="runtime-only",
            install_method="runtime",
            required_capabilities=("auth-ssh", "runtime-install"),
            transports=("ssh",),
            local_inputs=("--runtime-binary",),
            notes=(
                "S19j Pro Zynq am2 runtime route. The lab unit wave 1-4 "
                "investigation flagged a chain UART RX=0 cold-boot "
                "blocker on the live unit (root cause = DevmemUart "
                "MCR=0x03 + FCR=0x07, R4/W13; fix landed in dcentrald-hal "
                "serial.rs, live-validation pending the lab unit 'XIL' "
                "bring-up). Wave 19 added the zynq-am2-bm1362 "
                "PROFILE_TABLE entry for restore-to-stock. 'Loki Mod' "
                "units (APW3 PSU @ ~12.8 V instead of APW12) use this "
                "same route — the Loki Mod is a PSU configuration, not a "
                "control-board variant: deploy with --runtime-config "
                "dcentrald_s19jpro_xil.toml (carries [power.psu_override] "
                "= APW3/12.8 V, which the am2 hybrid Phase 0 honours). "
                "XIL/home runtime execution must stage and use "
                "xil_fan_guard.sh, xil_prepare_dcentos_quiet.sh, and "
                "xil_quiet_stop.sh; raw bosminer TERM/KILL handoff is unsafe. "
                "Persistent install is a separate guarded lab route behind "
                "restore-verified evidence and --accept-am2-persistent-lab "
                "--i-have-recovery; runtime-only via --runtime-binary remains "
                "the non-destructive validation outcome."
            ),
            proof=(
                "tests:test_create_install_plan_runtime_only_for_am2_s19jpro_zynq_when_runtime_binary_present",
            ),
        ),
        # ─── XIL lab unit runtime-only validation (2026-05-17) — am2 S19j Pro
        # Zynq DCENT_OS-source RUNTIME route. The XIL S19j Pro lab unit was
        # persistently flashed with DCENT_OS at the original milestone, so
        # `state.firmware_type` is now "dcentos" (NOT "braiinsos"). The
        # proven `braiinsos-am2-s19jpro-zynq-runtime` fact above is
        # `source_firmware="braiinsos"`-only, so a runtime-only re-validation
        # of a candidate `dcentrald` on an already-DCENT_OS lab unit matched no
        # runtime fact, demoted to evidence-gap, and never staged the
        # reversible /tmp deploy — blocking the (safe, NON-destructive,
        # NO-NAND-write) pre-persistent-flash validation. This is the
        # dcentos-source SIBLING of the braiinsos runtime fact above: SAME
        # runtime contract (runtime-only / install_method="runtime" /
        # auth-ssh+runtime-install / --runtime-binary), SAME XIL quiet
        # handoff path (`_is_xil_quiet_runtime` is firmware-agnostic, keyed
        # on board_target == am2-s19jpro-zynq, so `--s19j-hybrid` + the
        # xil_*.sh handoff scripts apply identically). Registration is
        # ADDITIVE: the braiinsos runtime fact stays byte-identical and the
        # persistent gates (`--accept-am2-persistent-lab --i-have-recovery` + restore-verified
        # + root SSH + Gate-8a signed package) are untouched — runtime-only
        # stays non-destructive. The dcentos source firmware is the ONLY
        # difference vs the braiinsos route.
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="dcentos-am2-s19jpro-zynq-runtime",
            planner_outcome="runtime-only",
            install_method="runtime",
            required_capabilities=("auth-ssh", "runtime-install"),
            transports=("ssh",),
            local_inputs=("--runtime-binary",),
            notes=(
                "Dcentos-source sibling of "
                "braiinsos-am2-s19jpro-zynq-runtime — SAME runtime "
                "contract; for validating a candidate dcentrald on an "
                "already-DCENT_OS am2 S19j Pro Zynq unit (XIL lab unit) "
                "reversibly (stage to /tmp, NO NAND write) before any "
                "operator-authorized persistent reflash. XIL/home runtime "
                "execution must stage and use xil_fan_guard.sh, "
                "xil_prepare_dcentos_quiet.sh, and xil_quiet_stop.sh "
                "(the `_is_xil_quiet_runtime` quiet handoff is keyed on "
                "board_target, firmware-agnostic); raw process TERM/KILL "
                "handoff is unsafe. Persistent install is a separate guarded "
                "lab route behind the full restore-verified + "
                "--accept-am2-persistent-lab --i-have-recovery gate; runtime-only via "
                "--runtime-binary is the only test-backed planner outcome "
                "for this dcentos-source route."
            ),
            proof=(
                "tests:test_create_install_plan_runtime_only_for_am2_s19jpro_zynq_dcentos_source_when_runtime_binary_present",
            ),
        ),
        # ─── Q1.4E (2026-05-15) — am2 S19j Pro Zynq persistent lab route ───
        # DevOps Q1 finding 4E: a `braiinsos-am2-s19jpro-zynq-persistent-lab`
        # route modeled after the AM3-BB rootfs-window pattern. Gated on:
        #   * `--accept-am2-persistent-lab --i-have-recovery` operator flag (no environment
        #     override — operator intent must be explicit).
        #   * `restore-verified` artifact for this exact unit (proven AM2
        #     baseline + rollback; matches the `baseline_and_rollback_verified`
        #     artifact_state surfaced by `_persistent_planner_state`).
        #   * Root SSH on the live unit.
        #   * Verified release signature on the sysupgrade package (the AM2
        #     pre_flash_validate.sh Gate 8a contract added in finding 4I).
        #
        # The 2026-05-15 first-accepted-shares milestone on lab unit proves only
        # the runtime path. The current canonical writer is a DCENT_OS
        # self-update transaction: it requires Python, the complete helper/key
        # closure, and DCENT_OS persistent-state semantics under /data. The
        # known BraiinsOS source provides none of that closure and mounts its
        # persistent state at /overlay. Keep this route observable, but never
        # bind it to an executable method until an authenticated, versioned
        # first-install capsule owns that migration end-to-end.
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="braiinsos-am2-s19jpro-zynq-persistent-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES,
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "EXPERIMENTAL / EVIDENCE-GAP am2 S19j Pro Zynq "
                "BraiinsOS-to-DCENT_OS first-install candidate. The historical "
                "restore, root-SSH, signature, operator-intent, and recovery "
                "gates remain necessary but are not sufficient. The known "
                "BraiinsOS source lacks the canonical writer's Python/helper/key "
                "closure and uses /overlay instead of the DCENT_OS /data state "
                "contract. No install method is bound and no persistent write "
                "is reachable. Promotion requires an authenticated, versioned "
                "first-install capsule with exact source-mode preflight and an "
                "offline-tested /overlay-to-/data migration."
            ),
            proof=(
                "tests:test_braiinsos_am2_first_install_remains_evidence_gap_with_all_historical_gates",
            ),
        ),
        # ─── AM2 dual-UBI & 8-part stock direct first-install capsule routes ──
        # Wires am2_first_install_executor (BraiinsOS / LuxOS dual-UBI) and
        # am2_stock8_executor (8-part stock) directly into `dcent install`
        # when an authenticated AM2 first-install capsule is provided, while
        # preserving the legacy evidence-gap facts when only a plain sysupgrade
        # tarball is passed.
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="braiinsos-am2-s19jpro-zynq-first_install",
            planner_outcome="supported",
            install_method="am2_first_install",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Direct AM2 S19j Pro Zynq BraiinsOS dual-UBI first install via "
                "am2_first_install_executor (authenticated capsule, A7 idle config, "
                "inactive slot write + fw_setenv commit, no auto-reboot)."
            ),
            proof=("tests:test_installer_routes_am2_braiins_luxos_and_stock8_executors",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="braiinsos-am2-s19pro-zynq-first_install",
            planner_outcome="supported",
            install_method="am2_first_install",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Direct AM2 S19 Pro Zynq BraiinsOS dual-UBI first install via "
                "am2_first_install_executor (authenticated capsule, A7 idle config, "
                "inactive slot write + fw_setenv commit, no auto-reboot)."
            ),
            proof=("tests:test_installer_routes_am2_braiins_luxos_and_stock8_executors",),
        ),
        InstallSupportFact(
            source_firmware="luxos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="luxos-am2-s19jpro-zynq-first_install",
            planner_outcome="supported",
            install_method="am2_first_install",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Direct AM2 S19j Pro Zynq LuxOS dual-UBI first install via "
                "am2_first_install_executor (authenticated capsule, A7 idle config, "
                "inactive slot write + fw_setenv commit, no auto-reboot)."
            ),
            proof=("tests:test_installer_routes_am2_braiins_luxos_and_stock8_executors",),
        ),
        InstallSupportFact(
            source_firmware="luxos",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="luxos-am2-s19pro-zynq-first_install",
            planner_outcome="supported",
            install_method="am2_first_install",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Direct AM2 S19 Pro Zynq LuxOS dual-UBI first install via "
                "am2_first_install_executor (authenticated capsule, A7 idle config, "
                "inactive slot write + fw_setenv commit, no auto-reboot)."
            ),
            proof=("tests:test_installer_routes_am2_braiins_luxos_and_stock8_executors",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="stock-am2-s19jpro-zynq-stock8_first_install",
            planner_outcome="supported",
            install_method="am2_stock8_first_install",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Direct AM2 S19j Pro Zynq 8-partition stock first install via "
                "am2_stock8_executor (authenticated stock8 capsule, RAM recovery "
                "stage, A7 idle config, no auto-reboot)."
            ),
            proof=("tests:test_installer_routes_am2_braiins_luxos_and_stock8_executors",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="stock-am2-s19pro-zynq-stock8_first_install",
            planner_outcome="supported",
            install_method="am2_stock8_first_install",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Direct AM2 S19 Pro Zynq 8-partition stock first install via "
                "am2_stock8_executor (authenticated stock8 capsule, RAM recovery "
                "stage, A7 idle config, no auto-reboot)."
            ),
            proof=("tests:test_installer_routes_am2_braiins_luxos_and_stock8_executors",),
        ),
        # ─── Phase 2K (Completeness-C06, 2026-05-15) — am2 S19 Pro Zynq
        # persistent lab route. The v2 sweep flagged that Phase 2D
        # shipped the `am2-s19pro-zynq` Buildroot variant + a
        # build_in_docker.sh arm but NO install route, so lab unit`
        # (BM1398 S19 Pro) still had no native persistent-flash route
        # (`audits/axis-firmware.md` §7.1 #1 + Completeness-C06). This
        # mirrors the S19j Pro first-install evidence gap. A shared dual-slot
        # layout does not make the DCENT_OS self-update writer a vendor
        # first-install transaction. The distinct BM1398 target remains
        # observable and non-executable.
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="braiinsos-am2-s19pro-zynq-persistent-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES,
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "EXPERIMENTAL / EVIDENCE-GAP am2 S19 Pro Zynq "
                "BraiinsOS-to-DCENT_OS first-install candidate for BM1398. "
                "The historical restore, root-SSH, signature, operator-intent, "
                "and recovery gates remain necessary but are not sufficient. "
                "The known vendor source lacks the authenticated writer/helper/"
                "key closure and DCENT_OS /data state contract. No install "
                "method is bound and no persistent write is reachable. "
                "Promotion requires the same versioned first-install capsule, "
                "source-mode preflight, and offline migration proof as the "
                "S19j Pro sibling, plus exact-target BM1398 validation."
            ),
            proof=("tests:test_phase2k_c06_am2_s19pro_zynq_persistent_lab_route_registered",),
        ),
        # ─── XIL lab unit production-readiness (2026-05-17) — DCENT_OS→DCENT_OS
        # am2 persistent-lab A/B refresh route. The XIL S19j Pro lab unit`
        # (MAC aa:bb:cc:dd:ee:ff, Zynq 7007S, BM1362) was persistently
        # flashed with DCENT_OS at the original milestone, so its
        # `state.firmware_type` is now "dcentos" (NOT "braiinsos"). The
        # historical F-1 vendor-source planner branch + matcher gate were
        # `source_firmware="braiinsos"`-only, so a re-flash / dual-slot A/B
        # refresh of an already-DCENT_OS lab unit never matched a fact and
        # demoted to evidence-gap (`persistent_blocked` / BLOCKER 0x3
        # forever) — despite genuine lab unit-own restore_verified evidence
        # existing. These facts are the executable DCENT_OS-source
        # self-update routes: the source already supplies the canonical
        # writer's runtime, trust, and /data state contract. They retain the
        # historical operator, recovery, artifact, signature, and exact-target
        # gates. The similarly named vendor-source facts above are deliberately
        # evidence gaps with no method; a shared board layout is not enough to
        # make vendor first install executable.
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="dcentos-am2-s19jpro-zynq-persistent-lab",
            planner_outcome="supported",
            install_method="target_sysupgrade",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded am2 S19j Pro Zynq DCENT_OS->DCENT_OS persistent "
                "lab A/B refresh (XIL lab unit production-readiness, "
                "2026-05-17). The already-running DCENT_OS source supplies "
                "the canonical writer/runtime and /data state contract. "
                "Required gates remain: restore-verified backup for this EXACT miner, root "
                "SSH, ed25519-signed sysupgrade package "
                "(pre_flash_validate.sh Gate 8a), AND explicit "
                "--accept-am2-persistent-lab --i-have-recovery flag. Uses the guarded "
                "dual-slot target_sysupgrade self-update method (writes the "
                "INACTIVE mtd7/mtd8, flips firmware= U-Boot env via "
                "fw_setenv, never raw nandwrite). "
                "Additionally gated on a determinable, consistent active "
                "slot (slot 1=>mtd7 / slot 2=>mtd8) so an unknown or "
                "inconsistent live slot is never flashed. This source-runtime "
                "closure is mandatory and is absent from the vendor-source "
                "first-install candidates. The live lab unit destructive NAND flash "
                "stays operator-gated."
            ),
            proof=(
                "tests:test_create_install_plan_dcentos_am2_restore_verified_unlocks_target_sysupgrade",
            ),
        ),
        # DCENT_OS-source S19 Pro (BM1398) self-update fact. This retains
        # the same safety gates as the S19j Pro self-update route without
        # claiming that the vendor-source first-install candidate is executable.
        # lab unit-class S19 Pro coverage means a DCENT_OS S19 Pro cannot
        # silently fall through; registration only — no live S19 Pro
        # persistent flash has been performed.
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="dcentos-am2-s19pro-zynq-persistent-lab",
            planner_outcome="supported",
            install_method="target_sysupgrade",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded am2 S19 Pro Zynq DCENT_OS->DCENT_OS persistent "
                "lab A/B refresh. The already-running DCENT_OS source supplies "
                "the canonical writer/runtime and /data state contract. Required "
                "gates remain: restore-verified backup, root SSH, ed25519-signed "
                "sysupgrade package (pre_flash_validate.sh Gate 8a), AND "
                "explicit --accept-am2-persistent-lab --i-have-recovery flag, plus the "
                "determinable-consistent-slot guard. Uses the guarded dual-slot "
                "target_sysupgrade self-update method (writes "
                "inactive mtd7/mtd8, flips firmware= U-Boot env via "
                "fw_setenv). S19 Pro carries BM1398 (NOT the BM1362 of "
                "the S19j Pro). Registration only — no live S19 Pro "
                "persistent flash has been performed; lab unit live flash "
                "stays operator-gated."
            ),
            proof=(
                "tests:test_create_install_plan_dcentos_am2_restore_verified_unlocks_target_sysupgrade",
                "tests:test_am2_s19pro_restore_verified_emits_target_sysupgrade",
            ),
        ),
        # ─── Phase 4 (XIL S19j Pro OTA breadth, 2026-06-07) — am2 Zynq
        # LuxOS / VNish persistent-lab EVIDENCE-GAP routes ─────────────────
        #
        # The DCENT_OS-source persistent-lab routes above are the executable
        # dual-slot A/B self-update machinery (InstallMethod.TARGET_SYSUPGRADE
        # → the on-device sysupgrade [4/5] fw_setenv writer self-selects the
        # INACTIVE mtd7/mtd8; restore-verified + root-ssh + signed-package +
        # --accept-am2-persistent-lab --i-have-recovery gated; never raw mtd4). am2 LuxOS and
        # am2 VNish appear to use a similar BraiinsOS-class dual-slot UBI
        # layout, but layout similarity does not provide the canonical
        # writer/runtime/key closure or migrate vendor persistent state into
        # the DCENT_OS /data contract. Existing revert helpers cover a possible
        # uninstall half (LuxOS `/uninstall.sh`, VNish `remove_firmware` / REST
        # `firmware/remove`) only on AM3-BB, not AM2 Zynq. These four facts
        # therefore register the routes as
        # `planner_outcome="evidence-gap"` (NOT "supported"): they are
        # OBSERVABLE to the planner / `--list-routes` / the support matrix
        # (truthful classifier output, not a silent fall-through), but the
        # evidence-gap short-circuit in `create_install_plan` (search
        # `planner_outcome == "evidence-gap"`) returns the plan WITHOUT
        # committing any flash method — there is NO luxos/vnish am2 planner
        # branch that emits TARGET_SYSUPGRADE, so nothing live can ever run
        # off these facts. Promotion to "supported" requires an authenticated,
        # versioned first-install capsule, exact source-mode preflight,
        # vendor-state migration, offline fault-injection/rollback proof, and
        # then an exact-target live uninstall+install round trip with
        # restore-verified evidence.
        #
        # All vendor-source candidates share the same unfulfilled, typed
        # first-install capsule capability. They deliberately have no install
        # method while evidence-gap. Stock-am2 is NOT
        # registered here: a stock XIL S19j Pro is single-slot 3-partition
        # and architecturally cannot host DCENT_OS in place (see
        # stage1_builder.py "RAW_NAND_STOCK ... intentionally NOT supported"
        # + the braiinsos-route notes above) — it MUST revert to BraiinsOS
        # first; BraiinsOS runtime validation remains available, but persistent
        # first install still requires the missing capsule.
        InstallSupportFact(
            source_firmware="luxos",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="luxos-am2-s19jpro-zynq-persistent-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES,
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "EXPERIMENTAL / EVIDENCE-GAP am2 S19j Pro Zynq "
                "LuxOS-to-DCENT_OS first-install candidate. A similar dual-slot "
                "layout is not proof of writer runtime closure or persistent-"
                "state migration. The LuxOS revert helper is not proven on AM2, "
                "and the authenticated first-install capsule is absent. No "
                "install method is bound and no persistent write is reachable."
            ),
            proof=("tests:test_luxos_am2_s19jpro_zynq_persistent_lab_route_registered",),
        ),
        InstallSupportFact(
            source_firmware="luxos",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="luxos-am2-s19pro-zynq-persistent-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES,
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "EXPERIMENTAL / EVIDENCE-GAP am2 S19 Pro Zynq "
                "LuxOS-to-DCENT_OS first-install candidate for BM1398. The "
                "vendor-source first-install capsule, AM2 LuxOS state migration, "
                "and exact-target round-trip proof are absent. No install method "
                "is bound and no persistent write is reachable."
            ),
            proof=("tests:test_luxos_am2_s19pro_zynq_persistent_lab_route_registered",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="vnish-am2-s19jpro-zynq-persistent-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES,
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "EXPERIMENTAL / EVIDENCE-GAP am2 S19j Pro Zynq "
                "VNish-to-DCENT_OS first-install candidate. A similar dual-slot "
                "layout is not proof of writer runtime closure or persistent-"
                "state migration. The VNish revert helpers are not proven on "
                "AM2, and the authenticated first-install capsule is absent. "
                "No install method is bound and no persistent write is reachable."
            ),
            proof=("tests:test_vnish_am2_s19jpro_zynq_persistent_lab_route_registered",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="vnish-am2-s19pro-zynq-persistent-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=AM2_VENDOR_FIRST_INSTALL_REQUIRED_CAPABILITIES,
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "EXPERIMENTAL / EVIDENCE-GAP am2 S19 Pro Zynq "
                "VNish-to-DCENT_OS first-install candidate for BM1398. The "
                "vendor-source first-install capsule, AM2 VNish state migration, "
                "and exact-target round-trip proof are absent. No install method "
                "is bound and no persistent write is reachable."
            ),
            proof=("tests:test_vnish_am2_s19pro_zynq_persistent_lab_route_registered",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s21",
            route_id="braiinsos-amlogic-s21-runtime",
            planner_outcome="runtime-only",
            install_method="runtime",
            required_capabilities=("auth-ssh", "runtime-install"),
            transports=("ssh",),
            local_inputs=("--runtime-binary",),
            notes="Runtime validation is test-backed when SSH access and a local --runtime-binary or DCENT_RUNTIME_BINARY are available. Persistent install remains blocked.",
            proof=("tests:test_legacy_amlogic_s21_routes_unchanged",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s21",
            route_id="braiinsos-amlogic-s21-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21",
            notes=(
                "Persistent 6-MTD BraiinsOS-to-DCENT_OS Amlogic S21 rootfs-window "
                "route (mtd5='system', offset 0x05100000, 40 MiB window). Uses "
                "bad-block-safe nandwrite -p, SHA-256 + CRC32 readback verification, "
                "and atomic recovery-flag 0x01 at 0x04D00000 + firstboot=1 arming."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s21pro",
            route_id="braiinsos-amlogic-s21pro-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21pro",
            notes=(
                "Persistent 6-MTD BraiinsOS-to-DCENT_OS Amlogic S21 Pro (BM1370) "
                "rootfs-window route (mtd5='system', offset 0x05100000). Uses "
                "bad-block-safe nandwrite -p, SHA-256 + CRC32 readback verification, "
                "and atomic recovery-flag 0x01 at 0x04D00000 + firstboot=1 arming."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s21xp",
            route_id="braiinsos-amlogic-s21xp-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21xp",
            notes=(
                "Persistent 6-MTD BraiinsOS-to-DCENT_OS Amlogic S21 XP (BM1370) "
                "rootfs-window route (mtd5='system', offset 0x05100000). Uses "
                "bad-block-safe nandwrite -p, SHA-256 + CRC32 readback verification, "
                "and atomic recovery-flag 0x01 at 0x04D00000 + firstboot=1 arming."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s19k",
            route_id="braiinsos-amlogic-s19k-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19k",
            notes=(
                "Persistent 6-MTD BraiinsOS-to-DCENT_OS Amlogic S19k Pro (BM1366) "
                "rootfs-window route (mtd5='system', offset 0x05100000). Uses "
                "bad-block-safe nandwrite -p, SHA-256 + CRC32 readback verification, "
                "and atomic recovery-flag 0x01 at 0x04D00000 + firstboot=1 arming."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s19xp",
            route_id="braiinsos-amlogic-s19xp-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19xp",
            notes=(
                "Persistent 6-MTD BraiinsOS-to-DCENT_OS Amlogic S19 XP (BM1366) "
                "rootfs-window route (mtd5='system', offset 0x05100000). Uses "
                "bad-block-safe nandwrite -p, SHA-256 + CRC32 readback verification, "
                "and atomic recovery-flag 0x01 at 0x04D00000 + firstboot=1 arming."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s19jxp",
            route_id="braiinsos-amlogic-s19jxp-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19jxp",
            notes=(
                "Persistent 6-MTD BraiinsOS-to-DCENT_OS Amlogic S19j XP (BM1366) "
                "rootfs-window route (mtd5='system', offset 0x05100000). Uses "
                "bad-block-safe nandwrite -p, SHA-256 + CRC32 readback verification, "
                "and atomic recovery-flag 0x01 at 0x04D00000 + firstboot=1 arming."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        # ─── Stock/VNish 7-MTD Amlogic UBIFS nvdata A/B routes ────────────
        # Strictly separated from the 6-MTD BraiinsOS rootfs-window route
        # (mtd5='system'). On 7-MTD stock/VNish units (mtd5='config',
        # mtd6='nvdata'), host_driven_7mtd_nvdata_ubifs backs up mtd0..mtd5 +
        # /dev/nand_env, verifies Ed25519 NATIVE_BOOT.sig, stages into inactive
        # UBIFS slot-a/slot-b on mtd6, and arms U-Boot automatic rollback with
        # ZERO writes to mtd0..mtd5.
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="am3-s19jpro-aml",
            route_id="stock-am3-s19jpro-aml-7mtd-nvdata-ubifs",
            planner_outcome="supported",
            install_method="amlogic_7mtd_nvdata_ubifs",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="public_beta_7mtd_nvdata_ubifs",
            product_family="s19jpro",
            notes=(
                "7-MTD stock Bitmain Amlogic S19j Pro UBIFS nvdata A/B install "
                "(backup-first mtd0..mtd5 + /dev/nand_env, Ed25519 NATIVE_BOOT.sig, "
                "strictly disjoint from 6-MTD mtd5 rootfs-window)."
            ),
            proof=("tests:test_amlogic_7mtd_install",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="am3-s19jproa",
            route_id="stock-am3-s19jproa-7mtd-nvdata-ubifs",
            planner_outcome="supported",
            install_method="amlogic_7mtd_nvdata_ubifs",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="public_beta_7mtd_nvdata_ubifs",
            product_family="s19jproa",
            notes=(
                "7-MTD stock Bitmain Amlogic S19j Pro-A UBIFS nvdata A/B install "
                "(backup-first mtd0..mtd5 + /dev/nand_env, Ed25519 NATIVE_BOOT.sig)."
            ),
            proof=("tests:test_amlogic_7mtd_install",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="am3-s19jproplus",
            route_id="stock-am3-s19jproplus-7mtd-nvdata-ubifs",
            planner_outcome="supported",
            install_method="amlogic_7mtd_nvdata_ubifs",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="public_beta_7mtd_nvdata_ubifs",
            product_family="s19jproplus",
            notes=(
                "7-MTD stock Bitmain Amlogic S19j Pro+ UBIFS nvdata A/B install "
                "(backup-first mtd0..mtd5 + /dev/nand_env, Ed25519 NATIVE_BOOT.sig)."
            ),
            proof=("tests:test_amlogic_7mtd_install",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="am3-s19kpro",
            route_id="stock-am3-s19kpro-7mtd-nvdata-ubifs",
            planner_outcome="supported",
            install_method="amlogic_7mtd_nvdata_ubifs",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="public_beta_7mtd_nvdata_ubifs",
            product_family="s19kpro",
            notes=(
                "7-MTD stock Bitmain Amlogic S19k Pro NoPic UBIFS nvdata A/B install "
                "(backup-first mtd0..mtd5 + /dev/nand_env, Ed25519 NATIVE_BOOT.sig)."
            ),
            proof=("tests:test_amlogic_7mtd_install",),
        ),
        # ─── Stock/VNish 7-MTD Amlogic separation routes ──────────────────
        # Explicitly separate 7-MTD stock/VNish layouts (mtd5='config',
        # mtd6='nvdata') from the 6-MTD BraiinsOS/system rootfs-window layout
        # (mtd5='system'). Writing mtd5+0x05100000 onto a 7-MTD map fails the
        # six_mtd_write_guard(); 7-MTD units must use the 7-MTD conversion or
        # aml_autoscript USB install path.
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock-7mtd",
            route_id="stock-amlogic-s21-7mtd-conversion",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21",
            notes=(
                "7-MTD stock Bitmain Amlogic S21 layout (mtd5=config, mtd6=nvdata) "
                "is separated from the 6-MTD BraiinsOS rootfs-window route. Convert "
                "to the 6-MTD layout or author USB aml_autoscript media first."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock-7mtd",
            route_id="stock-amlogic-s21pro-7mtd-conversion",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21pro",
            notes=(
                "7-MTD stock Bitmain Amlogic S21 Pro layout (mtd5=config, mtd6=nvdata) "
                "is separated from the 6-MTD BraiinsOS rootfs-window route. Convert "
                "to the 6-MTD layout or author USB aml_autoscript media first."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-stock-7mtd",
            route_id="vnish-amlogic-s21-7mtd-conversion",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21",
            notes=(
                "7-MTD VNish Amlogic S21 layout (mtd5=config, mtd6=nvdata) is "
                "separated from the 6-MTD BraiinsOS rootfs-window route. Convert "
                "to the 6-MTD layout or author USB aml_autoscript media first."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-stock-7mtd",
            route_id="vnish-amlogic-s21pro-7mtd-conversion",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("auth-ssh", "root-ssh", "backup", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21pro",
            notes=(
                "7-MTD VNish Amlogic S21 Pro layout (mtd5=config, mtd6=nvdata) is "
                "separated from the 6-MTD BraiinsOS rootfs-window route. Convert "
                "to the 6-MTD layout or author USB aml_autoscript media first."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        # ─── DCENT_OS -> DCENT_OS Amlogic self-update rows ────────────────
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s19k",
            route_id="dcentos-amlogic-s19k-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s19k",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S19k Pro self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p to mtd5+0x05100000, readback verify, atomic 0x01 "
                "recovery flag at 0x04D00000 + firstboot=1 with auto-revert)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s19xp",
            route_id="dcentos-amlogic-s19xp-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s19xp",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S19 XP self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p to mtd5+0x05100000, readback verify, atomic 0x01 "
                "recovery flag at 0x04D00000 + firstboot=1 with auto-revert)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s19jxp",
            route_id="dcentos-amlogic-s19jxp-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s19jxp",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S19j XP self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p to mtd5+0x05100000, readback verify, atomic 0x01 "
                "recovery flag at 0x04D00000 + firstboot=1 with auto-revert)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s19j",
            route_id="dcentos-amlogic-s19j-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s19j",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S19j Pro self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p, readback verify, recovery flag + rollback)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s21",
            route_id="dcentos-amlogic-s21-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s21",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S21 self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p to mtd5+0x05100000, readback verify, atomic 0x01 "
                "recovery flag at 0x04D00000 + firstboot=1 with auto-revert)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s21pro",
            route_id="dcentos-amlogic-s21pro-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s21pro",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S21 Pro self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p to mtd5+0x05100000, readback verify, atomic 0x01 "
                "recovery flag at 0x04D00000 + firstboot=1 with auto-revert)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="amlogic",
            board_target="amlogic-s21xp",
            route_id="dcentos-amlogic-s21xp-sysupgrade",
            planner_outcome="supported",
            install_method="sysupgrade",
            required_capabilities=("auth-ssh", "root-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            product_family="s21xp",
            notes=(
                "DCENT_OS->DCENT_OS Amlogic S21 XP self-update via on-target "
                "/usr/sbin/sysupgrade (Ed25519 manifest check, bad-block-safe "
                "nandwrite -p to mtd5+0x05100000, readback verify, atomic 0x01 "
                "recovery flag at 0x04D00000 + firstboot=1 with auto-revert)."
            ),
            proof=("tests:test_installer_registers_braiins_6mtd_stock_7mtd_and_dcentos_self_update_amlogic",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s19k",
            route_id="braiinsos-amlogic-s19k-runtime",
            planner_outcome="runtime-only",
            install_method="runtime",
            required_capabilities=("auth-ssh", "runtime-install"),
            transports=("ssh",),
            local_inputs=("--runtime-binary",),
            notes=(
                "S19k Pro BM1366 NoPic runtime route on am3-aml (alias braiins-ssh-tmp). "
                "Lab tryable beta — not customer install / not stock. "
                "route_status=tryable_beta; "
                "customer_writable=false; flash_allowed=false; mining_claimed=false. "
                "Host-helper: scripts/dcentrald_s19k_tmp_deploy.sh (host-key SSH, "
                "scp -O, armhf /tmp). Never password dry-run ready. "
                "lab unit canonical evidence is stock Bitmain/non-root and no live flash "
                "has been attempted. Persistent flash remains blocked until root SSH, "
                "restore-verified artifacts, cold-boot proof, and explicit operator "
                "authorization exist. Do not equate with S21 routes."
            ),
            proof=("tests:test_flash_readiness_keeps_only_s9_as_ready_for_persistent_flash",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-s21",
            route_id="vnish-amlogic-s21-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes="Current detector and planner facts do not yet map this exact target to a repo-backed install route.",
            proof=("tests:test_legacy_amlogic_s21_routes_unchanged",),
        ),
        # ─── Phase 2B (v2 sweep, 2026-05-15) — S21 Pro / S21 XP BM1370 ───
        # The v2 preparedness sweep (audits/axis-toolbox.md §3 "BM1370
        # routing gap", audits/am3-aml.md §3.2) found S21 Pro / S21 XP
        # units SILENTLY fall through to the BM1368 `amlogic-s21`
        # route — `_canonical_board_target` previously matched a bare
        # "s21" substring, swallowing "s21 pro" / "s21 xp". S21 Pro /
        # S21 XP carry **BM1370** (TSMC 3 nm, 1280 cores/chip, distinct
        # core register set 0x3C=0x80008B00/0x8000800C, distinct analog
        # mux 0x54=0x00000002, register-0xB9 mystery init, 5-param
        # algorithmic PLL search) — NOT the BM1368 of the base S21.
        #
        # The shipped DCENT_OS BM1370 driver
        # (`dcentrald-asic::drivers::bm1370`, 999 LOC) +
        # silicon-profile (`dcentrald-silicon-profiles::bm1370`,
        # 261 LOC) is the firmware-side counterpart these routes wire
        # to. Until a S21 Pro / S21 XP bench unit lands (Tier-2
        # hardware ask, 0/4 RE-round hardware asks landed), both SKUs
        # stay gated:
        #   * BraiinsOS: runtime-only (parity with the base-S21
        #     `braiinsos-amlogic-s21-runtime`) — runtime exercises the
        #     BM1370 driver without a persistent NAND write.
        #   * VNish / stock: evidence-gap — no BM1370 cold-boot proof,
        #     no exact-target restore artifact, so the destructive
        #     rootfs-window path is NOT offered (the BM1368-tuned
        #     `stock-amlogic-stock-rootfs_window_lab` must not silently
        #     accept a BM1370 unit). The matcher discriminates by
        #     detected `product_family` ("s21pro" / "s21xp") so a
        #     base-S21 (BM1368) detection still resolves the legacy
        #     route — no regression.
        #
        #
        # negotiation.md`: BM1370 is a BM136x-family chip and DOES roll
        # BIP320 on-chip — any future BM1370 mining path MUST call
        # `dcentrald_asic::bm1362::bip320_reconstruct_rolled_version`.
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s21pro",
            route_id="braiinsos-amlogic-s21pro-runtime",
            planner_outcome="runtime-only",
            install_method="runtime",
            required_capabilities=("auth-ssh", "runtime-install"),
            transports=("ssh",),
            local_inputs=("--runtime-binary",),
            product_family="s21pro",
            notes=(
                "S21 Pro (Amlogic A113D, BM1370 — NOT BM1368). Distinct "
                "from the base-S21 route: S21 Pro carries TSMC 3 nm "
                "BM1370 silicon (dcentrald-asic::drivers::bm1370 + "
                "dcentrald-silicon-profiles::bm1370). Runtime-only — "
                "exercises the BM1370 driver via --runtime-binary "
                "without a persistent write. No live S21 Pro bench unit "
                "exists yet (Tier-2 hardware ask); persistent install "
                "and BM1370 cold-boot proof are blocked until one lands."
            ),
            proof=("tests:test_install_support_fact_braiinsos_amlogic_s21pro_runtime_bm1370",),
        ),
        InstallSupportFact(
            source_firmware="braiinsos",
            board_family="amlogic",
            board_target="amlogic-s21xp",
            route_id="braiinsos-amlogic-s21xp-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s21xp",
            notes=(
                "S21 XP (Amlogic A113D, BM1370 — NOT BM1368). Exact AML "
                "production evidence orders the chains ttyS3/ttyS2/ttyS1, "
                "while the held A3HB70501 topology declares PIC1704. The "
                "former shared ttyS4/NoPic inheritance is refused. This "
                "named evidence-gap performs no runtime staging or write."
            ),
            proof=("tests:test_install_support_fact_braiinsos_amlogic_s21xp_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-s21pro",
            route_id="vnish-amlogic-s21pro-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s21pro",
            notes=(
                "VNish on S21 Pro (BM1370). No BM1370 cold-boot proof "
                "and no exact-target restore artifact — the destructive "
                "rootfs-window path is NOT offered so a BM1370 unit can "
                "never silently take the BM1368-tuned S21 route. "
                "Evidence-gap until a S21 Pro bench unit lands."
            ),
            proof=("tests:test_install_support_fact_vnish_amlogic_s21pro_evidence_gap_bm1370",),
        ),
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-s21xp",
            route_id="vnish-amlogic-s21xp-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s21xp",
            notes=(
                "VNish on S21 XP (BM1370). No BM1370 cold-boot proof "
                "and no exact-target restore artifact — the destructive "
                "rootfs-window path is NOT offered so a BM1370 unit can "
                "never silently take the BM1368-tuned S21 route. "
                "Evidence-gap until a S21 XP bench unit lands."
            ),
            proof=("tests:test_install_support_fact_vnish_amlogic_s21xp_evidence_gap_bm1370",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-s21pro",
            route_id="stock-amlogic-s21pro-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s21pro",
            notes=(
                "Stock Bitmain S21 Pro (BM1370). The BM1368-tuned "
                "`stock-amlogic-stock-rootfs_window_lab` route must NOT "
                "silently accept a BM1370 carrier (different "
                "frequency/voltage tables, distinct PLL search). "
                "Evidence-gap until a restore-verified S21 Pro backup + "
                "BM1370 cold-boot proof exist on a bench unit."
            ),
            proof=("tests:test_install_support_fact_stock_amlogic_s21pro_evidence_gap_bm1370",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-s21xp",
            route_id="stock-amlogic-s21xp-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s21xp",
            notes=(
                "Stock Bitmain S21 XP (BM1370). The BM1368-tuned "
                "`stock-amlogic-stock-rootfs_window_lab` route must NOT "
                "silently accept a BM1370 carrier (different "
                "frequency/voltage tables, distinct PLL search). "
                "Evidence-gap until a restore-verified S21 XP backup + "
                "BM1370 cold-boot proof exist on a bench unit."
            ),
            proof=("tests:test_install_support_fact_stock_amlogic_s21xp_evidence_gap_bm1370",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="stock-amlogic-stock-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "stock-bmu-root-flasher",
                "persistent-install",
            ),
            transports=("ssh", "http-cgi"),
            local_inputs=("--firmware",),
            notes=(
                "Stock Bitmain Amlogic 7-partition layout is detected and package-compatible, "
                "but current live evidence only gives non-root miner SSH and no executable vendor "
                "sysupgrade path. Persistent install remains blocked until root-grade write access, "
                "a signed/vendor BMU route, or a verified guarded lab adapter exists."
            ),
            proof=("tests:test_create_install_plan_stock_amlogic_reports_exact_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-s19xp",
            route_id="stock-amlogic-s19xp-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s19xp",
            notes=(
                "Stock Bitmain S19 XP (Amlogic A113D, BM1366) is a "
                "management-only package target. Exact production software "
                "binds ttyS3/ttyS2/ttyS1, but deployed-board identity, "
                "PIC/PSU selection, safe lifecycle, and persistent recovery "
                "remain unresolved. This named gap performs no staging or write."
            ),
            proof=("tests:test_install_support_fact_stock_amlogic_s19xp_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-s19jxp",
            route_id="stock-amlogic-s19jxp-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            product_family="s19jxp",
            notes=(
                "Stock Bitmain S19j XP (Amlogic A113D, BM1366) is a "
                "management-only package target. Exact production software "
                "binds ttyS3/ttyS2/ttyS1, but BHB56804 deployment, PIC/PSU "
                "selection, safe lifecycle, and persistent recovery remain "
                "unresolved. This named gap performs no staging or write."
            ),
            proof=("tests:test_install_support_fact_stock_amlogic_s19jxp_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="amlogic-s19jproplus-stock-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19jproplus",
            notes=(
                "Guarded stock-Amlogic S19j Pro+ lab adapter. Requires exact "
                "S19j Pro+ model evidence, C76/C81 A113D observation, restore-verified "
                "Amlogic backup, root SSH, and an am3-s19jproplus package rootfs that "
                "fits the 40 MiB mtd5 rootfs window. Uses the shared Amlogic "
                "rootfs-window writer and remains lab-only until boot/rollback witness."
            ),
            proof=("tests:test_install_route_keys_distinct_for_s19j_vs_s21_with_same_method",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="amlogic-s19k-stock-rootfs_window_lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19k",
            notes=(
                "Fail-closed stock-Amlogic S19k Pro persistent-install signpost "
                "(alias stock-bitmain-first-install). The historical route id is "
                "retained for operator continuity, but no install method is bound, "
                "planner_outcome=evidence-gap, and no rootfs-window writer is "
                "reachable. customer_writable=false; flash_allowed=false. S19k "
                "Pro = BM1366 NoPic (not S21). Promotion requires firmware "
                "CLEAR_FOR_FLASH, ota-storage authority, weak-ECC-safe NAND and "
                "power-loss recovery proof, exact identity, and stock restoration."
            ),
            proof=("tests:test_s19k_track2_registry_entry_is_a_non_authorizing_signpost",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="amlogic-s21-stock-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21",
            notes=(
                "Guarded stock-Amlogic S21 lab adapter. Requires exact S21 "
                "model evidence, A113D observation, restore-verified Amlogic "
                "backup, root SSH, and an am3-s21 package rootfs that fits the "
                "40 MiB mtd5 rootfs window. Uses the shared Amlogic rootfs-window "
                "writer and remains lab-only until boot/rollback witness."
            ),
            proof=("tests:test_create_install_plan_amlogic_s21_restore_verified_picks_s21_route",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="amlogic-s21pro-stock-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s21pro",
            notes=(
                "Guarded stock-Amlogic S21 Pro lab adapter. Requires exact "
                "S21 Pro BM1370 model evidence, CBE/A113D observation, "
                "restore-verified Amlogic backup, root SSH, and an am3-s21pro "
                "package rootfs that fits the 40 MiB mtd5 rootfs window. Uses "
                "the shared Amlogic rootfs-window writer and remains lab-only "
                "until boot/rollback witness."
            ),
            proof=("tests:test_install_support_facts_register_exact_amlogic_package_ready_routes",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            route_id="amlogic-t21-stock-evidence-gap",
            board_target="amlogic-t21",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(
                "t21-controller-specific-storage-map",
                "t21-recovery-flag-offset",
                "t21-write-readback-proof",
                "t21-rollback-witness",
            ),
            transports=("ssh",),
            local_inputs=(),
            proof_scope="desk_evidence_only",
            product_family="t21",
            notes=(
                "T21 is detection/evidence-only. Held stock firmware proves "
                "Amlogic, Zynq7007, and CV controller variants, while two "
                "independent registries prove 3x108 BM1368 topology. None of "
                "that proves the S21-derived 40 MiB mtd5 window, recovery flag "
                "offset, or rollback behavior. The package recipe grants no "
                "device-I/O authority."
            ),
            proof=("tests:test_install_support_fact_t21_is_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="stock-amlogic-stock-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded stock-Amlogic lab adapter. Requires a restore-verified "
                "Amlogic backup artifact for this exact miner, root SSH, and a "
                "uImage rootfs payload that fits the 40 MiB rootfs window. The "
                "adapter writes the rootfs window, verifies readback, and does "
                "not reboot automatically. Covers S21 and S19k Pro Amlogic "
                "carriers; the S19j Pro Amlogic carrier has its own route "
                "(`amlogic-s19jpro-stock-rootfs_window_lab`) added Wave 2B."
            ),
            proof=(
                "tests:test_create_install_plan_stock_amlogic_restore_verified_unlocks_rootfs_window_lab_adapter",
            ),
        ),
        # ─── Wave 2B (B4, 2026-05-09): S19j Pro Amlogic rootfs-window lab ───
        # Sibling of `stock-amlogic-stock-rootfs_window_lab` specific to the
        # S19j Pro Amlogic carrier (s19jpro-amlogic family). Mechanically
        # identical to the S21 / S19k route — same restore-verified gate,
        # same root-ssh requirement, same supported-planner-outcome check,
        # same 40 MiB rootfs window at mtd5 offset 0x5100000 — but the
        # planner discriminates on the detected model + package-declared
        # product family so the operator-facing route_id reflects the
        # exact carrier under test. Reuses `InstallMethod.AMLOGIC_ROOTFS_WINDOW`
        # because the writer (`write_amlogic_rootfs_window`) is shared:
        # AML S11board is byte-identical across S19j Pro / S21 / L9 per
        # , and the same restore_to_stock
        # PROFILE_TABLE entry `amlogic-a113d-bm1362` (W23) covers it on the
        # firmware side.
        #
        # Live-test target is `s19jpro-133` per the project docs fleet table, but
        # that unit currently has SSH locked + Fan 2 LOST and is being
        # swapped, so the route is shipped code-only with proof only via
        # the new test in `tests/test_install_route_amlogic_s19jpro_planner.py`.
        # See `dcentos/internal development notes`
        # for the live-test handoff.
        InstallSupportFact(
            source_firmware="stock",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="amlogic-s19jpro-stock-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19j",
            notes=(
                "Guarded stock-Amlogic S19j Pro lab adapter (Wave 2B). "
                "Same gate set as `stock-amlogic-stock-rootfs_window_lab` "
                "(restore-verified Amlogic backup, root SSH, uImage rootfs "
                "in the 40 MiB window) but specific to the S19j Pro Amlogic "
                "carrier. Uses the same writer (mtd5 offset 0x5100000); "
                "discriminated by detected model + package product family. "
                "Refuses fw=0x86 dsPIC and corrupted hashboard EEPROM via the "
                "shared install preflight (override: --accept-degraded-hardware)."
            ),
            proof=(
                "tests:test_create_install_plan_amlogic_s19jpro_restore_verified_picks_s19jpro_route",
            ),
        ),
        # ─── VNish → S9/UBI replace ────────────────────────────────────────
        # VNish-on-BraiinsOS lives in the existing UBI_REPLACE planner branch
        # but had no support fact. Memory rule
        # does NOT apply to
        # this path — VNish-with-UBI is detected as a BraiinsOS-derived layout,
        # so DCENT_OS replaces the UBI rootfs volume directly. The atlas SSH
        # key + hotelfee + SECURE_BOOT_SET IOC scans run at install preflight
        # via the existing `_ioc_audit_firmware_path` hook. No remote-flash
        # signing oracle is needed because we are not running VNish's
        # `/firmware/update` flow — we are driving the standard ubiupdatevol.
        InstallSupportFact(
            source_firmware="vnish",
            board_family="am1",
            board_target="am1-s9",
            route_id="vnish-am1-s9-ubi_replace",
            planner_outcome="supported",
            install_method="ubi_replace",
            required_capabilities=("auth-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            notes=(
                "VNish-on-BraiinsOS UBI rootfs replacement. The miner is "
                "treated as a BraiinsOS-derived UBI layout, so DCENT_OS "
                "rootfs replaces ubi0_1. IOC preflight (atlas SSH key, "
                "hotelfee devfee, SECURE_BOOT_SET, daemons:22322, Hashcore) "
                "runs at install time via the shared firmware-artifact IOC "
                "scan — VNish detection alone is not a blocker."
            ),
            proof=("tests:test_w12_install_support_fact_vnish_s9_ubi_replace",),
        ),
        # ─── VNish → S9/stock-NAND two-reboot ─────────────────────────────
        # VNish on stock NAND layout (3 partitions) reuses the stock_phase1
        # adapter exactly because the NAND layout is identical to stock
        # Bitmain.
        # / justify NOT
        # using VNish's own firmware/remove or firmware/update endpoints —
        # we drop straight into ubiformat.
        InstallSupportFact(
            source_firmware="vnish",
            board_family="am1",
            board_target="am1-s9-stock-nand",
            route_id="vnish-am1-s9-stock_phase1",
            planner_outcome="supported",
            install_method="stock_phase1",
            required_capabilities=("auth-ssh", "persistent-install"),
            transports=("ssh",),
            local_inputs=("--firmware",),
            bundled_dependencies=("bundled-braiins-ssh-package",),
            notes=(
                "VNish on stock 3-partition NAND. Reuses the two-reboot "
                "stock_phase1 adapter (NAND layout is identical to stock "
                "Bitmain). VNish /firmware/remove and /firmware/update are "
                "NOT used — both the destructive remove and the signing "
                "oracle make remote flash unsafe."
            ),
            proof=("tests:test_w12_install_support_fact_vnish_s9_stock_nand_phase1",),
        ),
        # ─── VNish → Amlogic S19j Pro (evidence-gap, SD recovery) ─────────
        # VNish → Amlogic install does NOT use the network. Memory rule
        # makes the
        # default route SD-card recovery, not a remote flash.
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-s19j",
            route_id="vnish-amlogic-s19j-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "VNish on Amlogic S19j Pro. Default DCENT_OS install route is "
                "SD-card recovery — VNish post-July-2019 firmware/update "
                "requires a runme.sh.sig from vnishhub.com signing oracle, "
                "which DCENT_OS install pipeline does not call. Live "
                "exact-target install route remains evidence-gap until the "
                "operator confirms physical SD media."
            ),
            proof=("tests:test_w12_install_support_fact_vnish_amlogic_s19j_evidence_gap",),
        ),
        # ─── VNish-on-Amlogic stock-layout fallback ────────────────────────
        # VNish-on-Amlogic preserves Bitmain's canonical 7-partition
        # NAND layout, so `detect_board_target` returns `amlogic-stock`
        # for a real VNish-AML S19j Pro (the existing
        # `vnish-amlogic-s19j-evidence-gap` fact uses `amlogic-s19j`
        # and never actually matches — that's a separate classifier-vs-
        # route bug noted in the preparedness-sweep-v2 audit §4.2).
        # TODO(classifier-v2-4.2): vnish-amlogic-s19j fact uses
        # amlogic-s19j but real units detect as amlogic-stock; update
        # fact's board_target once confirmed on a live VNish-AML unit.
        # This evidence-gap fact ensures that when a VNish-AML unit
        # does NOT meet the rootfs-window route's two extra gates
        # (cgminer state + --accept-vnish-aml-rootfs-window), the
        # planner reports `vnish-amlogic-stock-evidence-gap` instead of
        # a generic "unplanned" route_id.
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            board_target="amlogic-stock",
            route_id="vnish-amlogic-stock-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "VNish-on-Amlogic preserves Bitmain's canonical "
                "7-partition NAND layout, so it detects as `amlogic-"
                "stock` at the toolbox classifier level. The guarded "
                "`amlogic-vnish-rootfs_window_lab` route applies the "
                "rootfs-window writer over a VNish-installed boot "
                "chain — but only when the firmware-state probe "
                "confirms VnishCgminer AND the operator passes "
                "--accept-vnish-aml-rootfs-window. Without those, this "
                "evidence-gap entry is the truthful classifier output."
            ),
            proof=("tests:test_install_support_facts_register_amlogic_vnish_rootfs_window_lab",),
        ),
        # ─── VNish-on-Amlogic rootfs-window lab ────────────────────────────
        # The `dcentrald-hal` side
        # (`platform::amlogic::{vnish_state,vnish_cold_boot}`) was
        # delivered but the toolbox never registered the install route.
        #
        # This fact is the VNish analogue of
        # `amlogic-s19jpro-stock-rootfs_window_lab` / the legacy
        # `stock-amlogic-stock-rootfs_window_lab`. It reuses the SAME
        # writer (`write_amlogic_rootfs_window`, mtd5 offset 0x5100000,
        # 40 MiB window) and the SAME gate set (restore-verified Amlogic
        # backup + root SSH + supported planner outcome + uImage rootfs
        # that fits the window) but adds TWO extra gates so it can never
        # behave like a generic flasher:
        #
        #   1. `vnish-cgminer-detected` — the firmware-state probe must
        #      report VnishCgminer (HAL detection:
        #      `/usr/bin/cgminer` AND `/etc/init.d/S11board` both present).
        #   2. `--accept-vnish-aml-rootfs-window` — explicit operator
        #      opt-in (mirrors `--accept-am2-persistent-lab --i-have-recovery`).
        #
        # VNish replaced the Bitmain AES-encrypted boot chain themselves
        # (see `docs/security/AMLCTRL_BOUNDARY.md` §2.1 carve-out), so the
        # rootfs-window write that is structurally impossible against a
        # stock-Bitmain AML boot.img MAY apply over a VNish-installed
        # boot chain. Still bench-only / lab-gated — deferred to a future
        # live-verify pass. Shipped code-only with proof via tests in
        # `tests/test_install_route_amlogic_vnish_planner.py`.
        InstallSupportFact(
            source_firmware="vnish",
            board_family="amlogic",
            # board_target is `amlogic-stock` (not `amlogic-s19j`)
            # because VNish-on-Amlogic preserves Bitmain's canonical
            # 7-partition NAND layout — U-Boot still expects the stock
            # partition table. `detect_board_target` therefore returns
            # `amlogic-stock` for a VNish-AML S19j Pro, same as it does
            # for a stock-Bitmain S19j Pro. We discriminate this fact
            # from the stock-Amlogic ones via `source_firmware="vnish"`
            # + `product_family="s19j"` + the VnishCgminer firmware-state
            # capability gate. (The pre-existing
            # `vnish-amlogic-s19j-evidence-gap` fact uses
            # `amlogic-s19j` and would never match a real unit — that's
            # a separate classifier-vs-route bug tracked in the
            # preparedness-sweep-v2 audit §4.2 and outside this scope.)
            board_target="amlogic-stock",
            route_id="amlogic-vnish-rootfs_window_lab",
            planner_outcome="supported",
            install_method="amlogic_rootfs_window",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "vnish-cgminer-detected",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware", "--artifact-dir"),
            proof_scope="exact_target_lab_only",
            product_family="s19j",
            notes=(
                "Guarded VNish-on-Amlogic S19j Pro rootfs-window lab "
                "adapter. Reuses the shared Amlogic rootfs-window writer "
                "(mtd5 offset 0x5100000, 40 MiB window) and the same gate "
                "set as `amlogic-s19jpro-stock-rootfs_window_lab` (restore-"
                "verified Amlogic backup, root SSH, uImage rootfs in the "
                "40 MiB window) PLUS two extra gates: the firmware-state "
                "probe must detect VnishCgminer (cgminer + S11board) and "
                "the operator must pass --accept-vnish-aml-rootfs-window. "
                "Applies only over a VNish-installed boot chain (the "
                "AMLCtrl AES blocker is VNish's problem, not ours — see "
                "docs/security/AMLCTRL_BOUNDARY.md §2.1). Bench-only; "
                "live-verify deferred."
            ),
            proof=(
                "tests:test_create_install_plan_vnish_amlogic_restore_verified_picks_vnish_rootfs_window_route",
            ),
        ),
        # ─── Stock Bitmain BB (AM335x) ─────────────────────────────────────
        # `am3-bb` is detected at HTTP fingerprint level (S19j Pro on
        # AM335x BeagleBone) but had no install route. Memory rules
        # (HAL Phase 0
        # complete; Phase 1 install paused),
        # (no SFTP — use cat|base64 over exec channel),
        # (miner:miner SSH; root has
        # /bin/false), (uart_trans.ko = clean-room
        # userspace port required, 1-2 weeks).
        #
        # Default route: SD-card-first install — operator writes a completed
        # DCENT_OS AM335x boot card and boots from removable media. Native
        # AM3-BB mining on lab unit is proven; persistent NAND install is still
        # blocked until SD recovery, full NAND backup, and restore proof.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am3-bb",
            board_target="am3-bb-s19jpro",
            route_id="stock-am3-bb-sd_first_boot",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("physical-sd-card",),
            transports=("sd-card",),
            local_inputs=("--firmware",),
            proof_scope="physical_media_required",
            notes=(
                "Stock Bitmain BB (AM335x BeagleBone control board, S19j Pro "
                "BB variant). Native dcentrald accepted shares on the lab unit "
                "BB lane, so the default DCENT_OS install route is SD-card "
                "first-boot: validate/stage the am3-bb-s19jpro payload, add "
                "verified AM335x/S19j Pro BB boot artifacts, and boot from "
                "removable media. Stock-side NAND install remains blocked "
                "until SD recovery, full NAND backup, and restore-to-stock "
                "are proven. Stock dropbear 2018.76 has NO SFTP (use "
                "cat|base64 over exec channel)."
            ),
            proof=("tests:test_w12_install_support_fact_stock_am3_bb_sd_first_boot",),
        ),
        InstallSupportFact(
            source_firmware="luxos",
            board_family="am3-bb",
            board_target="am3-bb-s19jpro",
            route_id="luxos-am3-bb-uninstall-then-stock-sd_first_boot",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("auth-ssh", "luxos-uninstall", "physical-sd-card"),
            transports=("ssh", "sd-card"),
            local_inputs=("--firmware",),
            proof_scope="physical_media_required",
            notes=(
                "LuxOS on AM335x BeagleBone S19j Pro. First use "
                "`dcent install --revert-to-stock`, which runs LuxOS "
                "`/uninstall.sh`, then confirm the miner is back on stock "
                "Bitmain firmware before using the stock AM3 BB SD-first "
                "DCENT_OS route. The DCENT_OS artifact is currently a "
                "rootfs/ramdisk payload; verified AM335x/S19j Pro BB boot "
                "artifacts must be added before physical SD boot. Persistent "
                "NAND install remains blocked until SD recovery, full NAND "
                "backup, and restore-to-stock are proven on this exact "
                "lab unit-class lane."
            ),
            proof=("tests:test_install_support_fact_luxos_am3_bb_uninstall_then_stock",),
        ),
        # ─── Wave 4 (2026-08-14 S19j-Pro-all-boards session): the BB NAND
        # OTA first-install typed lane. Network access on BB is fully solved
        # (stock SSH miner:miner + the 22322 privesc lane) and the industry
        # proves the lane shape — ePIC network-installs BeagleBone S19j Pro
        # by writing the nvdata MTD (mtd11) window with the mtd8 factory
        # recovery preserved, and VNish ships BB NAND installers — but
        # DCENT_OS has never cold-booted on BB metal and the enablement
        # matrix keeps persistent_update_allowed=false for am3-bb-s19jpro.
        # These signposts make the lane visible + actionable (typed
        # contract, offline capsule inspector, staged plan = `dcent
        # bb-nand-first-install`) WITHOUT binding an install method — the
        # same evidence-gap shape as the am2 vendor-source signposts.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am3-bb",
            board_target="am3-bb-s19jpro",
            route_id="stock-am3-bb-nand-first-install-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "bb-nand-first-install-capsule",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            notes=(
                "TYPED-GAP stock BB S19j Pro NAND OTA first-install "
                "candidate. The lane shape is industry-proven (ePIC "
                "writes the nvdata MTD window over the network and keeps "
                "the mtd8 factory recovery as rollback; VNish ships BB "
                "NAND installers) and stock access is solved (SSH "
                "miner:miner + 22322 root), but no install method is "
                "bound: DCENT_OS has never cold-booted on BB metal, the "
                "signed transition capsule does not exist, and the "
                "enablement matrix keeps persistent_update_allowed=false. "
                "Staged plan: `dcent bb-nand-first-install plan "
                "--board-target am3-bb-s19jpro --source stock-bbctrl-12part`. "
                "No persistent write is reachable."
            ),
            proof=("tests:test_install_support_fact_stock_am3_bb_nand_first_install_lab",),
        ),
        InstallSupportFact(
            source_firmware="luxos",
            board_family="am3-bb",
            board_target="am3-bb-s19jpro",
            route_id="luxos-am3-bb-nand-first-install-lab",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "bb-nand-first-install-capsule",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=("--firmware",),
            proof_scope="exact_target_lab_only",
            notes=(
                "TYPED-GAP LuxOS BB S19j Pro NAND OTA first-install "
                "candidate (lab unit-class: mtd7 kernel, mtd8 untouched factory "
                "recovery, mtd11 nvdata carrying the ACTIVE LuxOS rootfs — "
                "live-proven layout). Same typed lane as the stock "
                "signpost: no method bound until the SD cold-boot witness, "
                "the signed transition capsule, and the "
                "persistent_update_allowed policy flip land. Staged plan: "
                "`dcent bb-nand-first-install plan --board-target "
                "am3-bb-s19jpro --source luxos-bb-nvdata-rootfs`. "
                "No persistent write is reachable."
            ),
            proof=("tests:test_install_support_fact_luxos_am3_bb_nand_first_install_lab",),
        ),
        # ─── Zynq XIL am2 donor-splice research signposts ─────────────────
        # Held VNish images prove that exact vendor boot chains exist, but the
        # payload is per-SKU XOR/container wrapped and paired with an RSA
        # signature. Replacing update.image.gz while leaving its signature
        # stale is not evidence of bootable media. The SD planner may emit an
        # explicit local analysis artifact, but refuses every device write.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="dcentos-analysis-am2-s19jpro-zynq-vnish-splice",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            local_inputs=("--firmware", "--output"),
            proof_scope="local_artifact_only",
            product_family="s19jpro",
            notes=(
                "Zynq XIL S19j Pro (am2, BM1362) local donor-splice research "
                "artifact. The held VNish `s19j-xil` donor is SHA256-pinned, "
                "but payload XOR/container framing and detached-signature "
                "semantics are unresolved. `dcent sdcard install` refuses "
                "`--device`; an explicit `--output` may be used for offline "
                "analysis only. This route is not installable or bootable "
                "media and grants no NAND or removable-media write authority."
            ),
            proof=("tests:test_install_support_fact_am2_s19jpro_is_analysis_only",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="dcentos-analysis-am2-s19pro-vnish-splice",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            local_inputs=("--firmware", "--output"),
            proof_scope="local_artifact_only",
            product_family="s19pro",
            notes=(
                "Zynq XIL S19 Pro (am2, BM1398) local donor-splice research "
                "artifact. The held VNish `s19-xil` donor is SHA256-pinned, "
                "but payload XOR/container framing and detached-signature "
                "semantics are unresolved. `dcent sdcard install` refuses "
                "`--device`; an explicit `--output` may be used for offline "
                "analysis only. This route is not installable or bootable "
                "media and grants no NAND or removable-media write authority."
            ),
            proof=("tests:test_install_support_fact_am2_s19pro_is_analysis_only",),
        ),
        # S9 SD-first rides the NATIVE Xilinx Zynq BOOT.bin builder, NOT the
        # VNish donor splice: the VNish `s9` donor is LEGACY (S9 v3.9 different
        # boot model) and refused by vnish_sd_builder. am1-s9 is the most-proven
        # public-beta board, so an honest S9 SD-first path is valuable. Same
        # non-destructive `stock-am3-bb-sd_first_boot` shape; SD-first writes NO
        # NAND and the planner commits no writer off this evidence-gap fact.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am1",
            board_target="am1-s9",
            route_id="dcentos-sd-am1-s9-sd_first_boot",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=("physical-sd-card",),
            transports=("sd-card",),
            local_inputs=("--firmware",),
            proof_scope="physical_media_required",
            product_family="s9",
            notes=(
                "Zynq XIL S9 (am1, BM1387) SD-first DCENT_OS install. "
                "EXECUTABLE given a DCENT_OS Zynq boot directory (BOOT.bin + "
                "image.ub): the card is built by the NATIVE sd_card_builder "
                "(Xilinx BOOT.bin FAT32) via "
                "`core.sd_first_install.plan_sd_first_install`, NOT the VNish "
                "donor splice — the VNish s9 donor is LEGACY (S9 v3.9 different "
                "boot model) and refused. Run `dcent sdcard install "
                "--board-target am1-s9 --firmware <dcentos-s9-boot-dir> --device "
                "<dev>` (add --dry-run to plan). Set the JP4 boot-mode jumper to "
                "SD boot (pins 3-4) on the S9 control board; SD-first boots "
                "DCENT_OS from removable media and writes NO NAND — the stock "
                "NAND is untouched and remains the rollback (JP4 back to pins "
                "1-2 restores NAND boot). proof_scope is physical_media_required: "
                "a written card is NOT a booted card; verify the S9 boots "
                "DCENT_OS from the card. Operator must supply the DCENT_OS S9 "
                "boot artifacts; none is bundled."
            ),
            proof=("tests:test_install_support_fact_dcentos_sd_am1_s9_sd_first_boot",),
        ),
        # ─── Under-covered no-live-unit Antminer platforms ────────────────
        # Universal Deployment mission (2026-06-10). S11, S15, base-S19, and
        # stock-firmware S17 each classify to a NAMED board_target but had NO
        # registered install fact for the stock source — so a detected unit hit
        # the generic "more repository-backed evidence is required" planner
        # message with no route name and no actionable guidance. These pure-
        # signpost evidence-gap facts (install_method="", no capabilities, no
        # transports — the WhatsMiner / BitAxe pattern) make every supported
        # non-hard-walled model resolve to a NAMED route that states exactly
        # what the path rides and what it needs. NO destructive write path is
        # reachable for any of them; the planner short-circuits an evidence-gap
        # match with no flash method. They stay strictly evidence-gap until a
        # live unit is on the bench (and, for S11/S15, until DCENT_OS ships a
        # BM139x mining driver). SD-boot validation (see the Universal
        # Deployment SD matrices) is the recommended first contact for all four.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am1",
            board_target="am1-s11",
            route_id="stock-am1-s11-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S11 (BM1390P/BM1391, am1-class Zynq). No live S11 "
                "unit has ever reached D-Central's bench. The install path "
                "rides the PROVEN am1/S9 stack: BM1391 is register-compatible "
                "with BM1387 (PR-054 disambiguation), and the runtime keys on "
                "the live chip-ID (0x1387 -> proven driver, 0x1390 -> fail-"
                "closed sentinel). EVIDENCE-GAP: procure one S11 + one ~1-hr "
                "read-only probe (GetAddress, EEPROM, /proc/mtd, PIC raw read) "
                "confirms the path; DCENT_OS still needs a BM139x mining driver "
                "before an installed image would mine. NO destructive write "
                "path is reachable here. SD-boot is the recommended first test."
            ),
            proof=("tests:test_undercovered_am1_s11_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am1",
            board_target="am1-s15",
            route_id="stock-am1-s15-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S15 / T15 (BM1391, am1-class Zynq). No live unit; "
                "recommended OUT-OF-SCOPE-v1 by the 2026-06-10 convergence "
                "(catalog SupportTier::Planned fail-closed pin in dcentrald "
                "model.rs). NOTE: `S15pic_boot` is the am1-S9 init.d priority-"
                "15 pic_boot script, NOT this miner. EVIDENCE-GAP: procure an "
                "S15/T15 + close RE-ASK-CHIP-BM139x (BM1391 chip-ID/PLL/cold-"
                "init/CRC) before any route promotes. NO destructive write "
                "path is reachable here. SD-boot is the recommended first test."
            ),
            proof=("tests:test_undercovered_am1_s15_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19",
            route_id="stock-am2-s19-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S19 (base / S19 Standard, am2 Zynq, BM1397/BM1398) "
                "— distinct from the PROVEN S19 Pro (lab unit cold-boot mining) and "
                "from S19j Pro. It rides the SAME am2-s19pro family code path "
                "(same FPGA IP, same ZynqVariant::S19, same zynq-am2-bm1398 "
                "restore profile). EVIDENCE-GAP only because no dedicated base-"
                "S19 unit is on the bench: one cold-boot run of the existing "
                "am2 image (detection -> enum -> mining -> shares) closes it, "
                "or fold explicitly under the s19pro fact. NO destructive write "
                "path is reachable here. SD-boot is the recommended first test."
            ),
            proof=("tests:test_undercovered_am2_s19_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s17",
            route_id="stock-am2-s17-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S17 / S17 Pro (am2 Zynq, BM1397) on STOCK firmware. "
                "The exact donor supports offline package-only artifact "
                "construction, but grants no runtime or install authority. "
                "This fact ensures a stock S17 resolves to a NAMED evidence-gap "
                "route instead of the generic message. 2026-08-27 armada: the "
                "--s17-hybrid runtime lane is admitted desk-side "
                "with a bench-only energize gate, and the install surface is "
                "desk-validated: SD trial boot first (zero NAND "
                "writes; boot_stock escape), full-chain NAND A/B only when "
                "EFUSE_STATUS 0xF800D010 bit 0x400 reads UNLOCKED, and the "
                "VNish-model ramdisk-swap LAB route (plan-only, "
                "scripts/build_am2_s17_ramdisk_swap.py) for locked units. "
                "EVIDENCE-GAP: procure one BM1397 S17 + live probe to promote "
                "the persistent path. NO destructive write path is reachable "
                "here."
            ),
            proof=("tests:test_undercovered_am2_s17_stock_evidence_gap",),
        ),
        # ─── 2026-08-27 Antminer 17-Series Complete Unlock Armada (B2) ────
        # The remaining BM1397 SKUs (S17+ / T17 / T17+) get the same honest
        # named stock signposts the S17/S17 Pro row has, plus the campaign's
        # route guidance: SD-first trial boot (zero NAND writes; stock NAND
        # u-boot chain-loads the SD payload, `boot_stock` FAT flag escapes)
        # and — for eFuse-locked units — the VNish-model ramdisk-swap LAB
        # route (scripts/build_am2_s17_ramdisk_swap.py, plan-only, mtd1/mtd4,
        # stock BOOT.bin untouched). Runtime lane: --s17-hybrid is admitted
        # desk-side but energize is bench-gated; a stock unit
        # still has NO non-destructive persistent install. No destructive
        # write path is reachable from these facts.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s17plus",
            route_id="stock-am2-s17plus-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S17+ (am2 Zynq, BM1397, 3x65 BHB07602, PIC16F1704 "
                "G2b controller) on STOCK firmware. Named evidence-gap: no "
                "live unit; the PIC16 G2b wire dialect is implemented per A1 "
                "V1 but unproven on hardware. Recommended first test is the "
                "SD trial image (scripts/build_sd_s19pro.sh --variant "
                "s17plus; zero NAND writes, boot_stock escape). eFuse-locked "
                "units: VNish-model ramdisk-swap LAB route (plan-only, "
                "scripts/build_am2_s17_ramdisk_swap.py). NO destructive "
                "write path is reachable here."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-t17",
            route_id="stock-am2-t17-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer T17 (am2 Zynq, BM1397, 3x30 BHB07701; dsPIC33 G2a "
                "per A1 V1 -- T17 shares the S17 controller flow, NOT the "
                "PIC16 path) on STOCK firmware. Named evidence-gap: no live "
                "unit. Recommended first test is the SD trial image "
                "(scripts/build_sd_s19pro.sh --variant t17; zero NAND "
                "writes, boot_stock escape). eFuse-locked units: VNish-model "
                "ramdisk-swap LAB route (plan-only, "
                "scripts/build_am2_s17_ramdisk_swap.py). NO destructive "
                "write path is reachable here."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-t17plus",
            route_id="stock-am2-t17plus-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer T17+ (am2 Zynq, BM1397, 3x44 BHB07702 -- 44 not "
                "45 chips per A1 V2 pattern-file evidence -- PIC16F1704 G2b) "
                "on STOCK firmware. Named evidence-gap: no live unit. "
                "Recommended first test is the SD trial image "
                "(scripts/build_sd_s19pro.sh --variant t17plus; zero NAND "
                "writes, boot_stock escape). eFuse-locked units: VNish-model "
                "ramdisk-swap LAB route (plan-only, "
                "scripts/build_am2_s17_ramdisk_swap.py). NO destructive "
                "write path is reachable here."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        # ─── 17-family DCENT_OS-source persistent-lab candidates ──────────
        # Mirrors the am2 S19j Pro / S19 Pro vendor first-install candidates:
        # the sysupgrade wrapper + offline nandsim harness exist per target
        # (2026-08-27 armada, B2), but no authenticated, versioned
        # first-install capsule with /data state migration exists yet, and no
        # live unit can mint restore-verified evidence. Evidence-gap with the
        # operator gates listed; no install method is bound.
        #
        # WAVE-19 s17-update (2026-10-17): am2-s17plus / am2-t17 / am2-t17plus
        # are PROMOTED below to the am2-s19pro-mirror registration class
        # (planner_outcome="supported", install_method="target_sysupgrade"):
        # their artifacts now carry the installable target_sysupgrade route
        # contract, pre_flash_validate.sh admits their payload profile, and
        # the writers are pinned in the am2_persistent_transaction inventory.
        # Registration only — NO live unit of any of these models exists, so
        # no live persistent flash has been performed; the same operator gates
        # as am2-s19pro apply.
        #
        # WAVE-20 bcb100-verdict (2026-10-17): am2-s17 (S17 / S17 Pro via
        # am2-s17p) joins the same registration class — the wave-19 lane's
        # documented one-step integrator note (its writer was already the
        # sha-pinned CLONE SOURCE of the siblings; the installable artifact
        # contract and BoardDesc enablement landed with this wave). Same
        # honesty law: registration only, NO live S17/S17 Pro unit, no live
        # persistent flash has been performed.
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-s17",
            route_id="dcentos-am2-s17-persistent-lab",
            planner_outcome="supported",
            install_method="target_sysupgrade",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded am2 S17/S17 Pro Zynq DCENT_OS->DCENT_OS persistent "
                "lab A/B refresh (wave-20 bcb100-verdict registration, "
                "2026-10-17; the wave-19 s17-update one-step integrator "
                "note; board dir + defconfig + sysupgrade wrapper from the "
                "2026-08-27 armada). The already-running DCENT_OS source "
                "supplies the canonical writer/runtime and /data state "
                "contract. Required gates remain: restore-verified backup, "
                "root SSH, ed25519-signed sysupgrade package "
                "(pre_flash_validate.sh Gate 8a), AND explicit "
                "--accept-am2-persistent-lab --i-have-recovery flags, plus "
                "the determinable-consistent-slot guard. Uses the guarded "
                "dual-slot target_sysupgrade self-update method (writes the "
                "INACTIVE mtd7/mtd8, flips the firmware= U-Boot env via "
                "fw_setenv; NEVER raw mtd4). eFuse preflight: EFUSE_STATUS "
                "0xF800D010 bit 0x400 must read UNLOCKED for the "
                "full-chain route; locked units get the SD-trial / "
                "ramdisk-swap routes instead. The 23/179/210 inactive-slot "
                "UBI template is INHERITED from the am2-s19j live probe "
                "(same 7007S control board) and the writer's pre-flight "
                "refuses any on-device mismatch. Registration only — no "
                "live S17/S17 Pro exists, no live persistent flash has "
                "been performed; any live flash stays operator-gated."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-s17plus",
            route_id="dcentos-am2-s17plus-persistent-lab",
            planner_outcome="supported",
            install_method="target_sysupgrade",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded am2 S17+ Zynq DCENT_OS->DCENT_OS persistent lab A/B "
                "refresh (wave-19 s17-update registration, 2026-10-17; "
                "board dir + defconfig + sysupgrade wrapper from the "
                "2026-08-27 armada). The already-running DCENT_OS source "
                "supplies the canonical writer/runtime and /data state "
                "contract. Required gates remain: restore-verified backup, "
                "root SSH, ed25519-signed sysupgrade package "
                "(pre_flash_validate.sh Gate 8a), AND explicit "
                "--accept-am2-persistent-lab --i-have-recovery flags, plus "
                "the determinable-consistent-slot guard. Uses the guarded "
                "dual-slot target_sysupgrade self-update method (writes the "
                "INACTIVE mtd7/mtd8, flips the firmware= U-Boot env via "
                "fw_setenv; NEVER raw mtd4). The 23/179/210 inactive-slot "
                "UBI template is INHERITED from the am2-s19j live probe "
                "(same 7007S control board) and the writer's pre-flight "
                "refuses any on-device mismatch. Registration only — no "
                "live S17+ exists, no live persistent flash has been "
                "performed; any live flash stays operator-gated."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-t17",
            route_id="dcentos-am2-t17-persistent-lab",
            planner_outcome="supported",
            install_method="target_sysupgrade",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded am2 T17 Zynq DCENT_OS->DCENT_OS persistent lab A/B "
                "refresh (wave-19 s17-update registration, 2026-10-17; "
                "board dir + defconfig + sysupgrade wrapper from the "
                "2026-08-27 armada). Same gates and fw_setenv-only writer "
                "as the am2-s17plus sibling (writes the INACTIVE mtd7/mtd8, "
                "flips the firmware= U-Boot env via fw_setenv; NEVER raw "
                "mtd4); 23/179/210 inherited UBI template with fail-closed "
                "on-device pre-flight. Registration only — no live T17 "
                "exists, no live persistent flash has been performed; any "
                "live flash stays operator-gated."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        InstallSupportFact(
            source_firmware="dcentos",
            board_family="am2",
            board_target="am2-t17plus",
            route_id="dcentos-am2-t17plus-persistent-lab",
            planner_outcome="supported",
            install_method="target_sysupgrade",
            required_capabilities=(
                "auth-ssh",
                "root-ssh",
                "backup",
                "restore-verified",
                "recovery-staged",
                "persistent-install",
            ),
            transports=("ssh",),
            local_inputs=(
                "--firmware",
                "--artifact-dir",
                "--accept-am2-persistent-lab",
                "--i-have-recovery",
            ),
            proof_scope="exact_target_lab_only",
            notes=(
                "Guarded am2 T17+ Zynq DCENT_OS->DCENT_OS persistent lab "
                "A/B refresh (wave-19 s17-update registration, 2026-10-17; "
                "board dir + defconfig + sysupgrade wrapper from the "
                "2026-08-27 armada). Same gates and fw_setenv-only writer "
                "as the am2-s17plus sibling (writes the INACTIVE mtd7/mtd8, "
                "flips the firmware= U-Boot env via fw_setenv; NEVER raw "
                "mtd4); 23/179/210 inherited UBI template with fail-closed "
                "on-device pre-flight. Registration only — no live T17+ "
                "exists, no live persistent flash has been performed; any "
                "live flash stays operator-gated."
            ),
            proof=("tests:test_am2_s17_route_promotion",),
        ),
        # ─── Stock S19 Pro / S19j Pro Zynq (priority onboarding models) ─────
        # Onboarding gap (2026-06-29): a STOCK-firmware S19 Pro / S19j Pro Zynq
        # (am2) is a priority model a first-time customer is likely to
        # pull out of the box, yet it matched NO InstallSupportFact for the
        # stock source — only the braiinsos / luxos / vnish / dcentos sources
        # had am2-s19pro / am2-s19jpro-zynq facts — so a detected stock unit
        # fell through to the generic "More repository-backed evidence is
        # required" planner message with no route name and no next step. A
        # stock XIL S19[j] Pro is single-slot 3-partition: DCENT_OS cannot be
        # hosted in place. Converting to a dual-slot vendor layout does not
        # provide the authenticated writer/runtime/state-migration capsule
        # required for DCENT_OS first install. These two pure-signpost
        # evidence-gap facts (install_method="", no caps, no transports — the
        # WhatsMiner / under-covered-platform pattern) make the stock priority model
        # resolve to a named, truthful boundary instead of a dead-end message.
        # No destructive write path is reachable here.
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19pro",
            route_id="stock-am2-s19pro-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S19 Pro (am2 Zynq, BM1398) on STOCK firmware — a "
                "single-slot stock NAND that CANNOT host DCENT_OS "
                "in place (no S19 Pro stock corpus is held; do not assume "
                "the decoded S19j Pro 7-partition layout matches). BraiinsOS can provide a dual-slot research/runtime "
                "environment, but its DCENT_OS persistent first-install route "
                "remains an evidence gap until the authenticated first-install "
                "capsule and state migration exist. Use `dcent unlock` / the board's physical rail to "
                "bring SSH up, then `dcent install --list-routes --explain "
                "<ip>`. NO destructive write path is reachable from this stock "
                "fact. SD-boot is the recommended first non-destructive test."
            ),
            proof=("tests:test_undercovered_am2_s19pro_stock_evidence_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="am2",
            board_target="am2-s19jpro-zynq",
            route_id="stock-am2-s19jpro-zynq-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            notes=(
                "Antminer S19j Pro Zynq (am2, BM1362) on STOCK firmware — a "
                "priority onboarding model. The stock NAND is single-slot "
                "(held decode 2026-08-15: 7 partitions mtd0-mtd6, volatile "
                "ramdisk root on mtd1) and CANNOT host DCENT_OS in place. "
                "BraiinsOS can "
                "provide a dual-slot research/runtime environment, but its "
                "DCENT_OS persistent first-install route remains an evidence "
                "gap until the authenticated first-install capsule and state "
                "migration exist. Use `dcent unlock` / the board's physical "
                "rail to bring SSH up, then `dcent install --list-routes "
                "--explain <ip>`. NO destructive write path is reachable from "
                "this stock fact. SD-boot is the recommended first "
                "non-destructive test."
            ),
            proof=("tests:test_undercovered_am2_s19jpro_zynq_stock_evidence_gap",),
        ),
        # ─── WhatsMiner family (Phase 1 RE complete, install gap) ─────────
        #  (3
        # generations), (third-party
        # mod). DCENT_OS WhatsMiner port has Phase 1 RE complete (CHIPSENIMA
        # decoded, UART protocol mapped) but no install adapter exists yet.
        InstallSupportFact(
            source_firmware="stock",
            board_family="whatsminer-h616",
            board_target="whatsminer-m60s",
            route_id="stock-whatsminer-m60s-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "WhatsMiner M60S (H616 ARM, K-series ASIC). Phase 1 RE "
                "complete — CHIPSENIMA container decoded, UART protocol "
                "mapped — but install adapter not yet wired. Future route "
                "uses the chained-mode encryption container scheme across "
                "WhatsMiner container generations."
            ),
            proof=("tests:test_w12_install_support_fact_whatsminer_m60s_evidence_gap",),
        ),
        # ─── Innosilicon T2Tz (Phase 0 scaffold, install gap) ─────────────
        #  T2Tz is
        # custom Innosilicon ARMv7 SoC with libinno HAL. Phase 0 scaffold
        # exists per the project docs (2026-05-01); install adapter pending.
        #  notes the
        # `dtu` daemon at 39.104.179.132:20001 must be excluded from any
        # DCENT_OS port — IOC detector DCENT-2026-013 catches this.
        InstallSupportFact(
            source_firmware="stock",
            board_family="avalon-k230",
            board_target="avalon-q-k230",
            route_id="stock-avalon-q-k230-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "Avalon Q K230 industrial line. DCENT_OS install is not yet "
                "available: Phase-1 shim only, no first-share proof, no "
                "redistributable clean-room A31xx driver, and no reversible AUP "
                "install/recovery path. Stock Canaan management backends remain "
                "separate from this disabled DCENT_OS install signpost."
            ),
            proof=("tests:test_dcent_os_disabled_family_install_targets_are_visible",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="avalon-home",
            board_target="avalon-nano3",
            route_id="stock-avalon-nano3-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "Avalon Nano 3 K230 home line. DCENT_OS install is not yet "
                "available: SKU disambiguation, real HAL coverage, first-share "
                "proof, and reversible install/recovery evidence are pending. "
                "Stock Canaan management backends remain separate from this "
                "disabled DCENT_OS install signpost."
            ),
            proof=("tests:test_dcent_os_disabled_family_install_targets_are_visible",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="avalon-home",
            board_target="avalon-nano3s",
            route_id="stock-avalon-nano3s-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "Nano 3S stock first install needs an authenticated full-image manifest, "
                "a verified complete backup and an exact loader transaction. The stock "
                "Udisk package omits SPL and data. SDK resident OTA has separate trust requirements."
            ),
            proof=("tests:test_owner_sdk_transaction",),
        ),
        # ─── Canaan Avalon K210 industrial line (A1246/A1246N) ─────────────
        # First real K210 surface (2026-08-23). ``dcent detect`` classifies
        # any CGMiner ``version`` PROD beginning with "AvalonMiner" as
        # STOCK_CANAAN and stores the product string in ``miner.model``; the
        # planner-side mapping (``_resolve_avalon_stock_canaan_detection``)
        # resolves the exact 1246/1246N models to these targets so a
        # detected A1246 answers with an EXACT named route instead of the
        # generic ssh-evidence-gap dead end. Every fact below is a pure
        # non-executable signpost — blank install method, no capabilities,
        # no transports, ``disabled_coming_later`` — and the per-gate
        # blocker note is rendered from the K210 gauntlet manifest snapshot
        # (``core.k210_gauntlet``; 0 of 10 production gates qualified).
        # Nothing here enables a flash/OTA capability for avalon.
        InstallSupportFact(
            source_firmware="stock_canaan",
            board_family="avalon",
            board_target="avalon-k210-a1246",
            route_id="stock-avalon-k210-a1246-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "AvalonMiner A1246 (Canaan K210 controller, A3200/A3201 "
                "ASIC line, gauntlet target a1246). DCENT_OS install is not "
                "available and stays refused by design.\n"
                + render_k210_gate_blockers(load_k210_gauntlet_snapshot())
            ),
            proof=("tests:test_avalon_k210_a1246_detected_route_is_exact_and_disabled",),
        ),
        InstallSupportFact(
            source_firmware="stock_canaan",
            board_family="avalon",
            board_target="avalon-k210-a1246n",
            route_id="stock-avalon-k210-a1246n-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "AvalonMiner A1246N (Canaan K210 controller, A3200-Plus "
                "ASIC, gauntlet target a1246n — the only A12 target with "
                "held-firmware controller evidence). DCENT_OS install is "
                "not available and stays refused by design.\n"
                + render_k210_gate_blockers(load_k210_gauntlet_snapshot())
            ),
            proof=("tests:test_avalon_k210_a1246n_detected_route_is_exact_and_disabled",),
        ),
        # Generic stock-canaan fallback: an AvalonMiner product string that
        # does not match an exact mapped model (K210 surface currently maps
        # only A1246/A1246N). Coarse ``avalon-stock`` target — deliberately
        # NO SoC/model claim. NOTE: this is NOT the K230 routes above; a
        # K230 unit detected through its own surfaces keeps those.
        InstallSupportFact(
            source_firmware="stock_canaan",
            board_family="avalon",
            board_target="avalon-stock",
            route_id="stock-avalon-unmapped-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "Stock Canaan/Avalon miner whose AvalonMiner product string "
                "did not match an exact mapped model (the K210 surface "
                "currently maps only A1246/A1246N). No SoC or model claim "
                "is made: the exact model must be identified before any "
                "route can be named. DCENT_OS install for the avalon "
                "device family is disabled_coming_later; no install "
                "method, capability, or transport exists on this signpost "
                "and no destructive write path is reachable from it. Stock "
                "Canaan management backends remain separate from this "
                "disabled DCENT_OS install signpost."
            ),
            proof=("tests:test_avalon_k210_unknown_model_falls_back_to_generic_gap",),
        ),
        InstallSupportFact(
            source_firmware="stock",
            board_family="innosilicon-armv7",
            board_target="innosilicon-t2tz",
            route_id="stock-innosilicon-t2tz-evidence-gap",
            planner_outcome="evidence-gap",
            install_method="",
            required_capabilities=(),
            transports=(),
            install_target_state="disabled_coming_later",
            notes=(
                "Innosilicon T2Tz (custom Innosilicon ARMv7 SoC). Phase 0 "
                "scaffold (2026-05-01); install adapter "
                "pending. DCENT_OS rootfs MUST exclude dtu daemon "
                "(IOC DCENT-2026-013, endpoint 39.104.179.132:20001)."
            ),
            proof=("tests:test_w12_install_support_fact_innosilicon_t2tz_evidence_gap",),
        ),
        # ─── Phase 1F (2026-05-15): BCB100 STM32MP15 passthrough lab ─────
        # BCB100 (STM32MP157, Braiins replacement control board for
        # S19-family Antminers) is a NEW board family — see
        # . NO
        # Buildroot variant, NO install route, NO eMMC/OTP writer in this
        # phase: this is detection + planning + lab passthrough only.
        # Manufacturing posture is exact-pilot first. The route ships as
        # `runtime` (no write) and is gated by:
        #   1. env `DCENT_BCB100_ACCEPT_UNVERIFIED=1`
        #   2. CLI flag `--accept-bcb100-passthrough-lab`
        InstallSupportFact(
            source_firmware="stock",
            board_family="bcb100",
            board_target="bcb100-s19jpro",
            route_id="bcb100-s19jpro-passthrough-lab",
            planner_outcome="evidence-gap",
            install_method="runtime",
            required_capabilities=(
                "auth-ssh",
                "bcb100-accept-unverified",
            ),
            transports=("ssh",),
            local_inputs=("--runtime-binary", "--runtime-config"),
            proof_scope="passthrough_only",
            notes=(
                "BCB100 (STM32MP157, Braiins replacement control board) "
                "passthrough lab route — Phase 1F scaffold. NO eMMC or "
                "OTP writer in this phase; the route enables BM1362 "
                "passthrough + native runtime via DevmemUart on "
                "/dev/ttySTM1..4 (ttySTM0 is the debug console; corrected "
                "2026-08-12 from Braiins' ii1-am2 device tree). "
                "Gated on DCENT_BCB100_ACCEPT_UNVERIFIED=1 "
                "env AND --accept-bcb100-passthrough-lab CLI flag AND "
                "auth-ssh. NO Buildroot variant, NO install route, "
                "exact-pilot manufacturing posture until a bench probe "
                "captures pic_address / plug_detect_gpio / enable_gpio."
            ),
            proof=("tests:test_phase1f_bcb100_install_support_fact_registered",),
        ),
        # ─── DCENT_OS for ESP / Bitaxe-class OTA+USB routes ────────────────
        # DCENT_OS for ESP devices: autoroute running devices to OTA; first
        # flash remains on the USB-serial `dcent flash` rail.
        *(
            InstallSupportFact(
                source_firmware="bitaxe",
                board_family="esp32-s3",
                board_target=_bitaxe_board_target,
                route_id=f"dcentos-esp-{_bitaxe_board_target}-ota-usb",
                planner_outcome="ota-supported",
                install_method="esp32_ota_usb",
                required_capabilities=("http-ota-or-usb-serial", "manifest-board-match"),
                transports=("http-ota", "usb-serial"),
                local_inputs=("--firmware", "--serial"),
                bundled_dependencies=("optional-extra:axe",),
                proof_scope="upload_only_boot_pending",
                product_family=_bitaxe_board_target,
                notes=(
                    (f"DS4432U electrical risk: review --accept-ds4432u-risk for {_bitaxe_model}. "
                     if _bitaxe_board_target in ("bitaxe-max", "bitaxe-ultra", "bitaxe-supra", "nerdaxe") else "")
                    + f"DCENT_OS for ESP devices on {_bitaxe_model} ({_bitaxe_chip}). "
                    "Use `dcent install <ip> -f <board>-update.bin` on a running "
                    "AxeOS/DCENT_axe device; the CLI detects Bitaxe over "
                    "`/api/system/info` and dispatches to `dcent ota update`. "
                    "Use `dcent flash --serial <port> -f <board>-factory.bin` "
                    "for first USB flash. The OTA transport requires a "
                    "companion signed DCENT_axe manifest and "
                    "DCENT_OTA_PUBLIC_KEY_HEX; it validates boardTarget, "
                    "deviceModel, SHA-256, and ota.updateFitsSlot before "
                    "upload. Success means upload/image-write "
                    "accepted only; boot, app-valid, thermal safety, rollback, "
                    "and mining proof remain pending. Status: "
                    f"{_bitaxe_status}. LoRa mesh remains scaffolded and "
                    "default-OFF/not wired into the binary."
                ),
                proof=(
                    "tests:test_dcentos_esp_bitaxe_support_facts_cover_requested_models",
                    "tests:test_dispatcher_routes_to_ota_when_bitaxe_detected",
                    "tests:test_validate_dcentaxe_manifest_accepts_complete_package",
                ),
            )
            for (
                _bitaxe_board_target,
                _bitaxe_model,
                _bitaxe_chip,
                _bitaxe_status,
            ) in BITAXE_DCENTOS_ESP_TARGETS
        ),
    )
    # One immutable authorization snapshot per enumeration, never a global cache.
    # A later call must load and validate the current policy again.
    try:
        policy_rows = load_enablement_matrix()
    except EnablementMatrixError as exc:
        log.critical("invalid bundled DCENT_OS enablement matrix: %s", exc)
        return ()
    return tuple(
        fact
        for fact in facts
        if fact.route_id not in _RETIRED_INSTALL_ROUTE_IDS
        and _install_fact_allowed_by_enablement(
            fact, accept_risk=accept_risk, policy_rows=policy_rows
        )
    )


def _runtime_service_recovery_plan(plan: InstallPlan) -> RuntimeServiceRecoveryPlan:
    if _is_xil_quiet_runtime(plan):
        return RuntimeServiceRecoveryPlan(
            label="XIL quiet bosminer handoff",
            check_cmd="pidof bosminer >/dev/null 2>&1",
            stop_cmd=(
                "cd /tmp && chmod +x ./xil_fan_guard.sh ./xil_prepare_dcentos_quiet.sh ./xil_quiet_stop.sh && "
                "DCENT_FAN_PWM=30 DCENT_FAN_GUARD_SECONDS=900 ./xil_prepare_dcentos_quiet.sh"
            ),
            restart_cmd="/tmp/xil_quiet_stop.sh >/dev/null 2>&1 || true",
        )

    if plan.runtime_profile == "amlogic":
        return RuntimeServiceRecoveryPlan(
            label="boser/bosminer stack",
            check_cmd="pidof bos-tools bosminer boser >/dev/null 2>&1",
            stop_cmd=(
                "for pid in $(pidof bos-tools 2>/dev/null) $(pidof bosminer 2>/dev/null) $(pidof boser 2>/dev/null); "
                "do kill -TERM $pid 2>/dev/null || true; done; sleep 5; "
                "for pid in $(pidof bos-tools 2>/dev/null) $(pidof bosminer 2>/dev/null) $(pidof boser 2>/dev/null); "
                "do kill -9 $pid 2>/dev/null || true; done; true"
            ),
            restart_cmd="/etc/init.d/S98boser start >/dev/null 2>&1; /etc/init.d/S99bosminer start >/dev/null 2>&1; true",
        )

    return RuntimeServiceRecoveryPlan(
        label="bosminer service",
        check_cmd="pidof bosminer >/dev/null 2>&1",
        stop_cmd=(
            "for pid in $(pidof bosminer 2>/dev/null); do kill -TERM $pid 2>/dev/null || true; done; sleep 5; "
            "for pid in $(pidof bosminer 2>/dev/null); do kill -9 $pid 2>/dev/null || true; done; true"
        ),
        restart_cmd="/etc/init.d/bosminer start >/dev/null 2>&1 || /etc/init.d/bosminer restart >/dev/null 2>&1; true",
    )


async def _stage_xil_quiet_scripts(session: SSHSession) -> None:
    """Stage XIL home-quiet handoff helpers before stopping BraiinsOS."""
    missing: list[str] = []
    for name, path in _xil_quiet_script_sources().items():
        if not path.is_file():
            missing.append(str(path))
    if missing:
        raise FileNotFoundError("Missing XIL quiet handoff helper(s): " + ", ".join(missing))

    for name, path in _xil_quiet_script_sources().items():
        await session.upload_bytes(
            path.read_bytes(),
            f"/tmp/{name}",
            mode=0o755,
        )
    await session.exec_command(
        "chmod +x /tmp/xil_fan_guard.sh /tmp/xil_prepare_dcentos_quiet.sh /tmp/xil_quiet_stop.sh"
    )


async def _check_ssh_port(ip: str, timeout: float = 3.0) -> bool:
    """Quick TCP check if port 22 is open."""
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, 22),
            timeout=timeout,
        )
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


# --- Legacy-dropbear connection-storm hardening (2026-05-16) -------------
#
# ROOT CAUSE this guards against: the ancient dropbear on XIL-class units
# (e.g. lab unit `dropbear_2020.81`, which paramiko fundamentally CANNOT
# authenticate) has an aggressive, *persistent* connection/failed-auth
# throttle. Empirically (live lab unit, 2026-05-16):
#
#   * paramiko ×1/×2/×3 dead-end attempts → the Node fallback still
#     connects fine afterwards;
#   * paramiko ×6 dead-end attempts → the dropbear locks out *every*
#     subsequent TCP connection with a pre-handshake reset
#     (`ECONNRESET` / "Connection lost before handshake", ~0.08 s) and
#     stays locked for 30 s+ (a fixed settle/backoff does NOT recover it);
#   * `detect_firmware` runs its own SSH credential storm against the
#     same host moments earlier, so by the time `create_install_plan`
#     calls this function the budget is already partly spent.
#
# When paramiko cannot even establish the SSH transport,
# that is a property of the *server* (an ancient dropbear paramiko can't
# speak to), NOT of the credential — cycling more passwords cannot
# succeed and each extra attempt poisons the throttle for the Node
# fallback that IS the only working path for these units. So we cap the
# paramiko dead-end storm. Ordinary account rejection proves negotiation
# worked and does not consume this budget; authentication attempts are
# separately bounded by the finite, de-duplicated credential list.
_MAX_PARAMIKO_DEAD_END_ATTEMPTS = 3


async def _try_ssh_connect(
    ip: str,
    password: str = "",
    credentials: list[tuple[str, str]] | None = None,
    include_stock_s9_default: bool = True,
) -> SSHSession | None:
    """Try connecting with credential cycling (DCENTos, BraiinsOS, VNish, stock)."""
    from dcent_toolbox.core.credentials import get_credentials

    if credentials is not None:
        cred_list = list(dict.fromkeys(credentials))
    else:
        creds = get_credentials(password=password) if password else get_credentials()
        # Also try the provided password explicitly at the front
        if password:
            cred_list = [("root", password)] + [c for c in creds if c != ("root", password)]
        else:
            cred_list = list(creds)

    # Ensure stock S9 default (root:admin) is always in the list —
    # stock BusyBox dropbear uses this and it may not be in user-supplied creds
    stock_s9_cred = ("root", "admin")
    if include_stock_s9_default and stock_s9_cred not in cred_list:
        cred_list.append(stock_s9_cred)

    # Phase 1: paramiko (still the first choice for every target;
    # legacy-algorithm retry inside SSHSession.connect handles VNish-era
    # dropbear). Zero behavior change for paramiko-capable units — they
    # succeed on a working credential well before the dead-end cap. The
    # cap ONLY fires on units where paramiko can't establish the
    # transport at all (the exact units the Node fallback exists for),
    # where it stops the credential storm from poisoning the ancient
    # dropbear's connection throttle ahead of the Node fallback.
    paramiko_unavailable = False
    paramiko_dead_end_attempts = 0
    for user, pwd in cred_list:
        try:
            session = SSHSession(ip, user=user, password=pwd)
            await session.connect()
            return session
        except SSHHostKeyMismatchError:
            log.warning(
                f"_try_ssh_connect: terminal SSH host-key mismatch for {ip}; "
                f"refusing all fallback transports"
            )
            return None
        except SSHAuthenticationError:
            # A rejected account is not a broken SSH transport. The finite,
            # de-duplicated credential list still bounds authentication; do
            # not strand valid later stock credentials behind the transport
            # failure cap or require the optional Node fallback to use them.
            continue
        except RuntimeError as exc:
            # After typed authentication rejection above, the supported
            # RuntimeError fallback is "paramiko is required". The Node path
            # does not need paramiko. Any other RuntimeError still
            # propagates (preserve the original don't-swallow intent).
            if "paramiko is required" in str(exc):
                paramiko_unavailable = True
                break
            raise
        except Exception:
            # A non-RuntimeError failure means Paramiko cannot use this
            # transport/auth method (unsupported method, banner/EOF,
            # connection reset, socket error...). On an
            # ancient dropbear this is credential-independent AND each
            # attempt erodes the server's connection-throttle budget the
            # Node fallback needs. Cap the dead-end storm.
            paramiko_dead_end_attempts += 1
            if paramiko_dead_end_attempts >= _MAX_PARAMIKO_DEAD_END_ATTEMPTS:
                log.debug(
                    f"_try_ssh_connect: paramiko dead-ended "
                    f"{paramiko_dead_end_attempts}x for {ip}; stopping the "
                    f"credential storm and going to the Node fallback "
                    f"(preserves the legacy-dropbear connection budget)"
                )
                break
            continue

    # Phase 2: Node-transport fallback (tools/ssh_cmd.js + sftp_put.js) for
    # ancient dropbear that paramiko cannot authenticate (e.g. XIL lab unit
    # `dropbear_2020.81`: "Error reading SSH protocol banner"). Only reached
    # when paramiko failed (or is absent), so paramiko-capable targets never
    # touch this path. NodeSSHSession is duck-typed to the SSHSession
    # interface and preserves exit-code fidelity (the install executor's
    # destructive-abort gate) — see transport/ssh_session.py and
    # tests/test_node_ssh_session.py.
    from dcent_toolbox.transport.ssh_session import NodeSSHSession

    # The legacy dropbear authenticates the Node helper transport
    # independently of which of our cycled passwords we send (proven on
    # lab unit: every credential that reached a handshake connected). So a
    # working credential is NOT the unknown here — server availability
    # is. Try the cred list, but on the first pre-handshake throttle
    # signature give the dropbear a brief settle window and one bounded
    # retry of the SAME credential instead of blasting all 6 (which only
    # deepens the throttle). First working session wins immediately.
    settle_used = False
    for user, pwd in cred_list:
        try:
            nsession = NodeSSHSession(ip, user=user, password=pwd)
            await nsession.connect()
            log.debug(
                f"_try_ssh_connect: paramiko unusable for {ip}; using Node transport fallback"
            )
            return nsession  # type: ignore[return-value]
        except SSHHostKeyMismatchError:
            log.warning(
                f"_try_ssh_connect: terminal Node SSH host-key mismatch for "
                f"{ip}; refusing remaining credentials"
            )
            return None
        except Exception as exc:
            if not settle_used and _looks_like_pre_handshake_throttle(exc):
                # The server is refusing connections before the SSH
                # handshake (overwhelmed ancient dropbear). Burning
                # through the remaining creds back-to-back cannot help and
                # makes it worse. Pause once, then retry THIS credential.
                settle_used = True
                log.debug(
                    f"_try_ssh_connect: Node fallback hit a pre-handshake "
                    f"throttle on {ip}; settling {_NODE_THROTTLE_SETTLE_S}s "
                    f"and retrying once"
                )
                await asyncio.sleep(_NODE_THROTTLE_SETTLE_S)
                try:
                    nsession = NodeSSHSession(ip, user=user, password=pwd)
                    await nsession.connect()
                    log.debug(f"_try_ssh_connect: Node fallback recovered for {ip} after settle")
                    return nsession  # type: ignore[return-value]
                except SSHHostKeyMismatchError:
                    log.warning(
                        f"_try_ssh_connect: terminal Node SSH host-key "
                        f"mismatch for {ip}; refusing remaining credentials"
                    )
                    return None
                except Exception:
                    continue
            continue
    # Phase 3: host-key OpenSSH. Paramiko/Node use password and
    # look_for_keys=False. Braiins Track1 on lab unit authenticates with a
    # host key (BatchMode). Password dry-run stays not-ready.
    try:
        from dcent_toolbox.core.s19k_track1_runtime import OpenSSHHostKeySession

        os_sess = OpenSSHHostKeySession(ip, user="root")
        await os_sess.connect()
        log.debug(f"_try_ssh_connect: OpenSSH host-key session for {ip}")
        return os_sess  # type: ignore[return-value]
    except Exception:
        log.debug(f"_try_ssh_connect: OpenSSH host-key fallback failed for {ip}")
    return None


# Settle window applied once when the Node fallback first hits a
# pre-handshake connection refusal. Short by design: the live evidence is
# that a long backoff does NOT recover a *fully* poisoned ancient
# dropbear, so the real fix is the Phase-1 storm cap above — this is a
# best-effort second chance for a *lightly* throttled server, not the
# primary remedy.
_NODE_THROTTLE_SETTLE_S = 2.0

_PRE_HANDSHAKE_THROTTLE_MARKERS = (
    "connection lost before handshake",
    "econnreset",
    "connection reset",
    "reset by peer",
    "forcibly closed",
    "error reading ssh protocol banner",
    "no response",
    "transport failed",
)


def _looks_like_pre_handshake_throttle(exc: BaseException) -> bool:
    """True when an exception looks like an ancient dropbear refusing the
    connection *before* the SSH handshake (the throttle signature), as
    opposed to a normal credential rejection.

    Used only to decide whether the Node fallback should pause-and-retry
    once instead of immediately cycling the next credential. It NEVER
    suppresses or downgrades a failure into success — the
    NodeSSHSession exit-code-fidelity / raise-on-None safety contract is
    untouched.
    """
    text = f"{type(exc).__name__}: {exc}".lower()
    return any(marker in text for marker in _PRE_HANDSHAKE_THROTTLE_MARKERS)


def _default_runtime_binary(board_family: str, board_target: str = "") -> str | None:
    """Best-effort default runtime binary path for local workspace use.

    S19k Pro Braiins userspace is armhf even when the kernel reports
    aarch64. Never default that lane to an aarch64 musl binary.
    """
    from dcent_toolbox.core.s19k_honesty import is_s19k_board_target
    from dcent_toolbox.core.s19k_track1_runtime import locate_s19k_track1_runtime_binary

    if is_s19k_board_target(board_target) or "s19k" in (board_target or "").lower():
        found = locate_s19k_track1_runtime_binary()
        return str(found) if found is not None else None

    env_path = os.environ.get("DCENT_RUNTIME_BINARY", "").strip()
    if env_path:
        path = Path(env_path).expanduser()
        return str(path) if path.is_file() else None

    target = (
        "aarch64-unknown-linux-musl"
        if board_family == "amlogic"
        else "armv7-unknown-linux-musleabihf"
    )
    candidate = (
        Path(__file__).resolve().parents[4]
        / "dcentos"
        / "dcentrald"
        / "target"
        / target
        / "release"
        / "dcentrald"
    )
    return str(candidate) if candidate.is_file() else None


def _parse_runtime_http_port(config_text: str) -> int:
    """Parse api.http_port from a dcentrald config, defaulting to 80."""
    match = re.search(r"(?m)^\s*http_port\s*=\s*(\d+)\s*$", config_text)
    if not match:
        return 80
    port = int(match.group(1))
    if port <= 0 or port > 65535:
        raise ValueError(f"Invalid http_port in config: {port}")
    return port


def _add_unique(items: list[str], value: str) -> None:
    if value and value not in items:
        items.append(value)


def _target_sysupgrade_package_sha256(package: InstallPackage | None) -> str | None:
    """Hash the exact sysupgrade tar bytes the target writer uploads."""

    if package is None:
        return None
    try:
        payload = package.verified_source_archive_bytes()
    except (AttributeError, TypeError, ValueError):
        return None
    return hashlib.sha256(payload).hexdigest()


def _bind_install_package_identity(
    plan: InstallPlan,
    package: InstallPackage,
) -> None:
    """Bind a plan to the exact validated package it was created with."""

    plan.package_version = str(package.manifest.version or "")
    plan.package_board_target = package.manifest.board_target or ""
    plan.package_rootfs_sha256 = package.rootfs_sha256
    plan.package_kernel_sha256 = package.kernel_sha256 or ""
    plan.package_fpga_sha256 = package.fpga_sha256 or ""
    try:
        archive = package.verified_source_archive_bytes()
    except (AttributeError, TypeError, ValueError):
        # Raw/directory inputs have no immutable archive identity. They remain
        # usable on legacy/local routes, but cannot satisfy release-capstone
        # evidence that explicitly requires an archive SHA256.
        plan.package_archive_sha256 = ""
    else:
        plan.package_archive_sha256 = hashlib.sha256(archive).hexdigest()


def _install_package_identity_error(
    plan: InstallPlan,
    package: InstallPackage | None,
) -> str:
    """Return a fail-closed reason when execution input differs from the plan."""

    expected = {
        "archive_sha256": plan.package_archive_sha256,
        "version": plan.package_version,
        "rootfs_sha256": plan.package_rootfs_sha256,
        "kernel_sha256": plan.package_kernel_sha256,
    }
    if not any(expected.values()):
        # Compatibility for hand-constructed plans predating this evidence
        # contract. Public release evidence separately requires all fields.
        return ""
    if package is None:
        return "Install package identity changed after planning: package is missing."

    component_binding = plan.package_fpga_sha256 is not None
    if component_binding:
        expected["fpga_sha256"] = plan.package_fpga_sha256

    actual_archive_sha256 = ""
    if plan.package_archive_sha256 or (component_binding and package.source_archive_bytes is not None):
        try:
            archive = package.verified_source_archive_bytes()
        except (AttributeError, TypeError, ValueError) as exc:
            return (
                "Install package identity changed after planning: immutable "
                f"source archive is unavailable or invalid ({exc})."
            )
        actual_archive_sha256 = hashlib.sha256(archive).hexdigest()

    actual = {
        "archive_sha256": actual_archive_sha256,
        "version": str(package.manifest.version or ""),
        "rootfs_sha256": package.rootfs_sha256,
        "kernel_sha256": package.kernel_sha256 or "",
    }
    if component_binding:
        actual["fpga_sha256"] = package.fpga_sha256 or ""
    for field_name, expected_value in expected.items():
        if (component_binding or expected_value) and actual[field_name] != expected_value:
            return f"Install package identity changed after planning: {field_name} mismatch."
    return ""


def _materialize_target_sysupgrade_archive(
    package: InstallPackage,
    destination: Path,
) -> str:
    """Write and revalidate the exact archive snapshot used by the planner."""

    try:
        payload = package.verified_source_archive_bytes()
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("install package has no valid source archive identity") from exc
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    with destination.open("wb") as stream:
        stream.write(payload)
        stream.flush()
    size = destination.stat().st_size
    if size != len(payload):
        raise ValueError("materialized sysupgrade archive size mismatch")
    with destination.open("rb") as stream:
        materialized = stream.read(len(payload) + 1)
    if len(materialized) != len(payload):
        raise ValueError("materialized sysupgrade archive length changed while reading")
    if hashlib.sha256(materialized).hexdigest() != expected_sha256:
        raise ValueError("materialized sysupgrade archive identity mismatch")
    return expected_sha256


# ─── CE-018: central fail-closed restore-verified write gate ─────────────────
#
# The operative install-write gate — a per-artifact restore_manifest.json that
# promotes to `artifact_state == "restore_verified"` — was DECENTRALIZED across
# two platform-specific inspectors (`inspect_amlogic_artifact_state` and
# `inspect_am2_artifact_state` in unlocks/firmware_backup.py), each called
# inline by its own method branch in `execute_install`. With no single
# chokepoint, a persistent-write method that forgets to call its inspector — or
# a board_family nesting hole like the one the TARGET_SYSUPGRADE branch's inline
# `if plan.board_family == "am2"` guard creates — could reach a destructive write
# without restore-verified evidence.
#
# This map + `require_restore_verified_for_write` add ONE central layer that
# routes strictly by `plan.method` (NOT board_family) so that nesting hole
# cannot recur. It is ADDITIVE defense-in-depth: every existing inline inspector
# check stays in place, and a plan whose method is not restore-gated is a no-op
# (byte-identical behavior).
#
# NOTE: This is distinct from core/restore_manifest.py (build_manifest /
# check_manifest_integrity), which verifies the held stock-firmware CORPUS — a
# different trust domain. Do NOT wire that one into install writes.
#
# CV1835 has no install route or writer: its generated enablement policy denies
# install and its only artifact kind is offline_analysis. Any future writer
# requires a policy change and must also enter this independent restore gate.
_METHODS_REQUIRING_RESTORE_VERIFIED: dict[InstallMethod, str] = {
    InstallMethod.AMLOGIC_ROOTFS_WINDOW: "amlogic",
    InstallMethod.TARGET_SYSUPGRADE: "am2",
}

# The exact terminal state string every restore-manifest inspector returns for a
# fully proven (restore-to-stock validated) artifact set.
_RESTORE_VERIFIED_STATE = "restore_verified"


def amlogic_recovery_steps() -> tuple[str, ...]:
    return (
        "1. Capture the exact-target backup: dcent backup amlogic-backup <ip> --output-dir <dir>",
        "2. Prove restore before any write: dcent backup amlogic-restore <ip> --artifact-dir <dir> --lab-only --i-have-recovery",
        "3. Only after artifact_state=restore_verified, rerun install --dry-run with the same --artifact-dir.",
    )


def require_restore_verified_for_write(
    plan: InstallPlan,
    *,
    expected_package_sha256: str | None = None,
) -> str | None:
    """Central fail-closed restore-verified gate for persistent writes.

    Returns ``None`` iff the plan's METHOD is not restore-gated OR a
    ``restore_verified`` artifact exists for THIS exact miner (write may
    proceed). Otherwise returns a human-readable refusal string.

    Routing is by ``plan.method`` (NOT ``plan.board_family``) so the
    TARGET_SYSUPGRADE board_family nesting hole — where the inline
    ``if plan.board_family == "am2"`` inspector call is skipped for any other
    family — cannot recur.

    This is an ADDED central defense-in-depth layer; it does not replace the
    per-method inline inspector checks already in ``execute_install``.
    """
    inspector_key = _METHODS_REQUIRING_RESTORE_VERIFIED.get(plan.method)
    if inspector_key is None:
        # Method is not restore-gated → no-op, byte-identical behavior.
        return None

    method_label = plan.method.value if plan.method is not None else str(plan.method)

    handoff = ""
    if inspector_key == "amlogic":
        handoff = " " + " ".join(amlogic_recovery_steps()).replace("<ip>", plan.miner.ip)
    artifact_dir = (plan.artifact_dir or "").strip()
    if not artifact_dir:
        return (
            f"Central restore-verified gate: {method_label} is a "
            "persistent/destructive write and requires --artifact-dir with "
            f"restore_verified evidence for this exact miner before any write.{handoff}"
        )

    art_path = Path(artifact_dir)
    if inspector_key == "amlogic":
        state, guidance = inspect_amlogic_artifact_state(plan.miner, art_path)
    elif inspector_key == "am2":
        state, guidance = inspect_am2_artifact_state(
            plan.miner,
            art_path,
            expected_package_sha256=expected_package_sha256,
        )
    else:  # pragma: no cover - defensive; unknown inspector key registered
        return (
            "Central restore-verified gate: unknown inspector key "
            f"{inspector_key!r} for method {method_label}."
        )

    if state != _RESTORE_VERIFIED_STATE:
        return (
            f"Central restore-verified gate: {method_label} refused — "
            f"artifact_state={state!r} (need {_RESTORE_VERIFIED_STATE!r}) for "
            f"this exact miner. {guidance}{handoff}"
        )
    return None


def _plan_has_ssh_access(plan: InstallPlan) -> bool:
    return "auth-ssh" in plan.available_capabilities


def _has_evidence_gap_override(plan: InstallPlan) -> bool:
    return "route:ssh-evidence-gap" in plan.planner_evidence


_RUNTIME_ONLY_IGNORED_BLOCKERS = {
    "Persistent install blocked",
    "NAND block 0 bad",
    "Missing NAND tools",
}


def _runtime_preflight_size(runtime_binary_path: str, runtime_config_path: str) -> int:
    """Estimate upload size for runtime-only planning instead of rootfs sizing."""
    total = 512 * 1024  # small transfer headroom for runtime deploys

    for raw_path in (runtime_binary_path, runtime_config_path):
        if not raw_path:
            continue
        path = Path(raw_path).expanduser()
        if path.is_file():
            total += path.stat().st_size

    return total


def _parse_runtime_cmdline(cmdline_text: str) -> list[str]:
    """Parse `/proc/<pid>/cmdline` text captured via NUL-to-newline conversion."""
    return [line for line in cmdline_text.splitlines() if line]


def _extract_runtime_config_arg(argv: list[str]) -> str:
    """Extract a runtime config path from argv if present."""
    for index, arg in enumerate(argv):
        if arg == "--config" and index + 1 < len(argv):
            return argv[index + 1]
        if arg.startswith("--config="):
            return arg.split("=", 1)[1]
    return ""


def _infer_board_family_from_detected_model(model: str) -> str:
    lowered = model.lower()
    # WhatsMiner / Innosilicon / BitAxe model hints. Match BEFORE
    # Bitmain model checks because the model strings are distinctive.
    if any(token in lowered for token in ("m60s", "m60", "whatsminer")):
        return "whatsminer-h616"
    if any(token in lowered for token in ("t2tz", "t3+", "innosilicon")):
        return "innosilicon-armv7"
    if any(token in lowered for token in ("bitaxe", "axeos")):
        return "esp32-s3"
    # NEW (Phase H.2): BM1366-family Amlogic models (S19K Pro NoPic, S19 XP,
    # S19J XP) all live on the am3-aml control board family. Match BEFORE
    # the generic "s19" → "am2" fallback so they don't get misrouted to
    # Zynq am2.
    if any(token in lowered for token in ("s19k", "s19 xp", "s19xp", "s19j xp", "s19jxp")):
        return "amlogic"
    if any(token in lowered for token in ("s21", "s19j")):
        return "amlogic"
    if any(token in lowered for token in ("s17", "t17", "s19", "t19")):
        return "am2"
    if any(token in lowered for token in ("s9", "t9", "r4")):
        return "am1"
    return "unknown"


def _looks_like_s9se(value: str) -> bool:
    """True for S9 SE / am1-s9se markers. Must win before the generic 's9' collapse."""
    compact = (value or "").lower().replace(" ", "").replace("-", "").replace("_", "")
    return "s9se" in compact


def _looks_like_s9k(value: str) -> bool:
    """True only for explicit S9k markers; it is not a classic-S9 alias."""

    compact = re.sub(r"[^a-z0-9]", "", value.lower())
    return "s9k" in compact


# ── Canaan Avalon K210 product-string detection (signpost-only) ────────────
# ``core.detector`` classifies any CGMiner ``version`` record whose PROD (or
# MODEL/HWTYPE/Type) begins with "AvalonMiner" as FirmwareType.STOCK_CANAAN
# and stores the full product string in ``miner.model`` (e.g.
# "AvalonMiner 1246"; the gauntlet manifest uses the "AvalonMiner A1246"
# spelling). Only the exact 1246/1246N model tokens map to a named K210
# board_target; every OTHER AvalonMiner product string resolves to the coarse
# ``avalon-stock`` target so the generic avalon evidence-gap signpost answers
# — never a wrong-model claim. A model string without an "avalon" token
# makes no claim at all (a bare "1246" from an unrelated vendor is ignored).
_AVALON_K210_MODEL_RE = re.compile(r"(?i)(?<![0-9])1246(n(?![0-9a-z]))?(?![0-9a-z])")


def _avalon_k210_product_target(model: str) -> str:
    """Map an AvalonMiner product string to an exact K210 board_target (``""`` if none)."""
    text = (model or "").strip().lower()
    if not text or "avalon" not in text:
        return ""
    match = _AVALON_K210_MODEL_RE.search(text)
    if match is None:
        return ""
    if match.group(1):
        return "avalon-k210-a1246n"
    return "avalon-k210-a1246"


def _resolve_avalon_stock_canaan_detection(plan: InstallPlan) -> tuple[str, tuple[str, ...]]:
    """Resolve a stock-canaan AvalonMiner product string to a signpost target.

    Returns ``(board_target, evidence)``; ``("", ())`` makes no claim. Only a
    STOCK_CANAAN detection with a real AvalonMiner product string resolves.
    The generic capability profile cannot pin an Avalon board_target (there
    is no SSH SoC evidence on stock Canaan and no catalog SKU token match),
    so this mapping is what turns a detected A1246 from the generic
    board=unknown dead end into its exact named evidence-gap route. All
    targets it can return are non-executable signposts — it can never arm an
    install method.
    """
    miner = plan.miner
    firmware_value = getattr(miner.firmware, "value", "") or ""
    if (
        firmware_value != FirmwareType.STOCK_CANAAN.value
        and (plan.source_firmware or "") != FirmwareType.STOCK_CANAAN.value
    ):
        return "", ()
    model = (getattr(miner, "model", "") or "").strip()
    if not model or "avalon" not in model.lower():
        # No usable product string: no model claim at all. board_target stays
        # unknown so the generic planner message asks for more evidence.
        return "", ()
    exact = _avalon_k210_product_target(model)
    if exact:
        return exact, (f"avalon-k210:product-string={model}",)
    return "avalon-stock", (f"avalon:model-unmapped={model}",)


def _canonical_board_target(value: str) -> str:
    lowered = (value or "").strip().lower()
    # Exact Amlogic profiles must survive the generic S19j/XP substrings.
    # These aliases name the same controller-qualified profile; marketing
    # strings alone cannot select a controller or borrow a base model's policy.
    if lowered in {"am3-s19jproa", "am3-aml-s19jproa", "amlogic-s19jproa"}:
        return "am3-s19jproa"
    if lowered in {"am3-s19xp-plus", "amlogic-s19xp-plus", "amlogic-s19xpplus"}:
        return "am3-s19xp-plus"
    variant = exact_s21_variant_target(lowered)
    if variant:
        # An explicit controller-qualified key is an identity; a marketing
        # name alone cannot choose its controller for package matching.
        return variant if lowered in S21_VARIANT_TARGETS else "unknown"
    # These registered AM1 models have distinct denied matrix identities.
    # Package/fact equivalence must not erase them via the classic-S9 match.
    if lowered in {"am1-s9d", "am1-s9-hydro"}:
        return lowered
    explicit_am2 = explicit_am2_board_target(lowered)
    if explicit_am2:
        # Only same-board legacy classifier spellings may collapse. Keep
        # every other exact target (including unknown future suffixes) intact
        # so package/route matching cannot borrow a base model's writer.
        return {
            "am2-s17p": "am2-s17",
            "am2-s17pro": "am2-s17",
            "am2-s17pro-zynq": "am2-s17",
            "am2-xil-s17": "am2-s17",
            "am2-xil-t17": "am2-t17",
            "am2-xil-s19": "am2-s19",
            "am2-s19j": "am2-s19jpro-zynq",
            "am2-s19jpro": "am2-s19jpro-zynq",
            "am2-xil-s19jpro": "am2-s19jpro-zynq",
            "am2-s19pro-zynq": "am2-s19pro",
            "am2-xil-s19pro": "am2-s19pro",
        }.get(explicit_am2, explicit_am2)
    if lowered in ("amlogic-stock", "am3-stock"):
        return "amlogic-stock"
    # Phase 2C (2026-05-15) — CV1835 (Cvitek/Sophgo) carriers MUST be
    # canonicalised BEFORE the generic Amlogic `s19j`/`s19k`/`s19xp`/`s21`
    # collapses below. The classifier in `preflight.detect_board_target`
    # emits `cv1835-{s19jpro,s19kpro,s19xp,t21,s21}`, and every one of
    # those strings contains an `s19j`/`s19k`/`s19xp`/`s21` substring that
    # the later Amlogic branches would otherwise swallow (e.g.
    # `cv1835-s19jpro` → `amlogic-s19j`, `cv1835-s21` → `amlogic-s21`,
    # `cv1835-t21` → `unknown`). That collapse is exactly the "silent
    # classifier→policy mismatch" the v2 preparedness sweep flagged.
    # Preserve each carrier so the generated deny/offline-analysis policy is
    # applied to the correct SoC rather than silently becoming an Amlogic lane.
    # CV1835 is a distinct
    # SoC family from Amlogic (no FPGA, eMMC-first, PIC1704 voltage) — see
    # /
    # .
    if lowered.startswith("cv1835-"):
        return explicit_cv_target(lowered) or "unknown"
    # AM335x BB (S19j Pro BB variant) is a distinct platform from
    # both Zynq am2 and Amlogic am3. Memory rule
    # project_am335x_port_phase0_complete_2026_04_29.
    if lowered in ("am3-bb", "am3-bb-s19jpro") or "am335" in lowered:
        return "am3-bb-s19jpro" if "s19j" in lowered or lowered != "am3-bb" else "am3-bb"
    # WhatsMiner H616 platform.
    if "whatsminer-m60" in lowered or "m60s" in lowered:
        return "whatsminer-m60s"
    # Innosilicon T2Tz.
    if "innosilicon" in lowered or "t2tz" in lowered:
        return "innosilicon-t2tz"
    # Canaan Avalon lines:
    # - K210 industrial line (A1246/A1246N) via exact product-string helper
    # - K230 line (Nano 3, Nano 3S, Avalon Q) canonicalized to their exact
    #   board_targets instead of collapsing to "unknown"
    # - Unmapped AvalonMiner models stay "unknown" so planner-side mapping
    #   routes them to the coarse ``avalon-stock`` signpost rather than
    #   borrowing a wrong model.
    if "avalon" in lowered:
        k210_target = _avalon_k210_product_target(lowered)
        if k210_target:
            return k210_target
        if lowered == "avalon-stock":
            return "avalon-stock"
        avalon_compact = re.sub(r"[^a-z0-9]", "", lowered)
        if "nano3s" in avalon_compact:
            return "avalon-nano3s"
        if "nano3" in avalon_compact:
            return "avalon-nano3"
        if "avalonq" in avalon_compact:
            return "avalon-q-k230"
    if "gt-touch" in lowered or "gt_touch" in lowered or "gttouch" in lowered or "turbo-touch" in lowered or "turbo touch" in lowered:
        return "bitaxe-gt-touch"
    if "gamma-duo" in lowered or "gamma_duo" in lowered or "gamma duo" in lowered or "gammaduo" in lowered:
        return "bitaxe-gamma-duo"
    if "gammaturbo" in lowered or "gamma-turbo" in lowered or "gamma turbo" in lowered:
        return "bitaxe-gt"
    # Nerd / NerdAxe / NerdQaxe ESP32-S3 boards (canonicalize ++ -> pp, + -> plus).
    if "nerd" in lowered:
        nerd_norm = (
            lowered.replace("++", "-pp")
            .replace("+", "-plus")
            .replace("_", "-")
            .replace(" ", "-")
        )
        nerd_compact = nerd_norm.replace("-", "")
        if "nerdoctaxegamma" in nerd_compact:
            return "nerdoctaxe-gamma"
        if "nerdoctaxeplus" in nerd_compact or "nerdoctaxe" in nerd_compact:
            return "nerdoctaxe-plus"
        if "nerdhaxegamma" in nerd_compact or "nerdhaxe" in nerd_compact:
            return "nerdhaxe-gamma"
        if "nerdqaxepp" in nerd_compact:
            return "nerdqaxe-pp"
        if "nerdqaxeplus" in nerd_compact:
            return "nerdqaxe-plus"
        if "nerdqaxe" in nerd_compact:
            return "nerdqaxe"
        if "nerdqx" in nerd_compact:
            return "nerdqx"
        if "nerdeko" in nerd_compact:
            return "nerdeko"
        if "nerdaxegamma" in nerd_compact:
            return "nerdaxe-gamma"
        if "nerdnos" in nerd_compact:
            return "nerdnos"
        if "nerdaxe" in nerd_compact:
            return "nerdaxe"
    # DCENT_OS for ESP devices / Bitaxe-class boards. Preserve exact board
    # targets (most-specific variants first!) so GT-Touch, Gamma Duo, Touch,
    # GT, Hex, and base models never misroute onto each other.
    if "bitaxe" in lowered or lowered.startswith("esp32"):
        normalized = lowered.replace("_", "-").replace(" ", "-")
        if "gt-touch" in normalized or "gttouch" in normalized or "turbo-touch" in normalized:
            return "bitaxe-gt-touch"
        if "gamma-duo" in normalized or "gammaduo" in normalized:
            return "bitaxe-gamma-duo"
        if "touch" in normalized:
            return "bitaxe-touch"
        if "hex-supra" in normalized or "suprahex" in normalized:
            return "bitaxe-hex-supra"
        if "hex-ultra" in normalized or "ultrahex" in normalized:
            return "bitaxe-hex-ultra"
        if normalized.endswith("-gt") or "-gt-" in normalized or normalized == "bitaxe-gt":
            return "bitaxe-gt"
        if "gammaturbo" in normalized or "gamma-turbo" in normalized or "gamma turbo" in normalized:
            return "bitaxe-gt"
        if "gamma" in normalized:
            return "bitaxe-gamma"
        if "supra" in normalized:
            return "bitaxe-supra"
        if "ultra" in normalized:
            return "bitaxe-ultra"
        if "max" in normalized:
            return "bitaxe-max"
        return "bitaxe-esp32-s3"
    # S9 SE before generic S9: "am1-s9se" contains "am1-s9"; "s9 se" contains "s9".
    if _looks_like_s9se(lowered):
        return "am1-s9se"
    if _looks_like_s9k(lowered):
        return "am1-s9k"
    if "am1-s9" in lowered or "s9" in lowered:
        return "am1-s9"
    # S11 / S15 (am1-class Zynq, BM1390P/BM1391). Preserve the named target
    # so the per-model evidence-gap signpost fact resolves instead of falling
    # through to `unknown`. Checked before the s17/s19/s21 tokens below.
    if "am1-s11" in lowered or "s11" in lowered:
        return "am1-s11"
    if exact_t15_identity(lowered):
        return "am1-t15"
    if "am1-s15" in lowered or "s15" in lowered:
        return "am1-s15"
    # 2026-08-27 armada (B2): the distinct BM1397 17-series SKUs get exact
    # targets BEFORE the generic s17 collapse so a 3x65 S17+ / 3x30 T17 /
    # 3x44 T17+ never resolves to the 3x48 S17 route (wrong-model geometry).
    if re.search(r"\bs17\s*e(?=$|[^a-z0-9])", lowered):
        return "am2-s17e"
    if re.search(r"\bt17\s*e(?=$|[^a-z0-9])", lowered):
        return "am2-t17e"
    if re.search(r"\bs17\s*(?:plus|\+)(?=$|[^a-z0-9])", lowered):
        return "am2-s17plus"
    if re.search(r"\bt17\s*(?:plus|\+)(?=$|[^a-z0-9])", lowered):
        return "am2-t17plus"
    if "am2-t17" in lowered or "t17" in lowered:
        return "am2-t17"
    if "am2-s17" in lowered or "s17" in lowered:
        return "am2-s17"
    # am2 Zynq sub-variants (S19j Pro Zynq BM1362,
    # S19 Pro Zynq BM1398). Match these BEFORE the generic Amlogic
    # s21 / s19j / s19k cases so a raw "s19jpro-zynq" or "am2-s19jpro"
    # does not get mis-routed to amlogic-s19j. The `-zynq` suffix
    # disambiguates from `am3-bb-s19jpro` (BeagleBone) and
    # `amlogic-s19j` (Amlogic). Also accept the bare "am2-s19jpro"
    # / "s19j-zynq" forwards-compat aliases.
    if (
        "am2-s19jpro" in lowered
        or "s19jpro-zynq" in lowered
        or "s19j-zynq" in lowered
        or "am2-s19j" in lowered
    ):
        return "am2-s19jpro-zynq"
    if "am2-s19pro" in lowered or "s19pro" in lowered or "s19 pro" in lowered:
        return "am2-s19pro"
    # Base S19 (am2 Zynq) — matched AFTER am2-s19jpro / am2-s19pro so the
    # more-specific Pro / J targets win; only a bare `am2-s19` reaches here.
    # Guarded on the `am2-` prefix so it cannot swallow the amlogic s19j /
    # s19k / s19xp carriers below (those carry no `am2-` prefix).
    if "am2-s19" in lowered:
        return "am2-s19"
    # NEW (Phase H.2): match S19K / S19 XP / S19J XP BEFORE the generic
    # s21 / s19j matches. They share the am3-aml board family but use
    # BM1366 chip with a distinct geometry (77 vs 108 chips).
    if "s19k" in lowered:
        return "amlogic-s19k"
    if (
        "s19jproplus" in lowered
        or "s19jpro+" in lowered
        or "s19j pro+" in lowered
        or "s19j pro plus" in lowered
    ):
        return "amlogic-s19jproplus"
    if "s19jxp" in lowered or "s19j xp" in lowered:
        return "amlogic-s19jxp"
    if "s19xp" in lowered or "s19 xp" in lowered:
        return "amlogic-s19xp"
    # Phase 2B (v2 sweep, 2026-05-15): S21 Pro / S21 XP carry BM1370,
    # NOT the BM1368 of the base S21. They must NOT silently fall
    # through to the `amlogic-s21` (BM1368) route. Match the more
    # specific Pro/XP tokens BEFORE the generic "s21" so the bare-S21
    # branch can never swallow them. Order also matters relative to
    # "s21xp"/"s21 xp" vs "s21pro"/"s21 pro" — both are explicit.
    if "s21xp" in lowered or "s21 xp" in lowered:
        return "amlogic-s21xp"
    if "s21pro" in lowered or "s21 pro" in lowered:
        return "amlogic-s21pro"
    if "t21" in lowered:
        return "amlogic-t21"
    if "s21" in lowered:
        return "amlogic-s21"
    if "s19j" in lowered:
        return "amlogic-s19j"
    return "unknown"


def _canonical_board_family(value: str) -> str:
    lowered = (value or "").lower()
    if lowered in ("am3", "am3-aml") or "amlogic" in lowered:
        return "amlogic"
    # AM335x BB platform — Bitmain BeagleBone (S19j Pro BB).
    if lowered in ("am3-bb",) or "am335" in lowered:
        return "am3-bb"
    # WhatsMiner H616 platform.
    if "whatsminer" in lowered or "h616" in lowered:
        return "whatsminer-h616"
    # Innosilicon ARMv7 platform (T2Tz et al.).
    if "innosilicon" in lowered:
        return "innosilicon-armv7"
    # Bitaxe/DCENT_OS ESP platform — `dcent install` autoroutes running devices
    # to OTA; first flash uses the USB-serial `dcent flash` rail.
    if "esp32" in lowered or "bitaxe" in lowered:
        return "esp32-s3"
    if lowered.startswith("am2"):
        return "am2"
    if lowered.startswith("am1"):
        return "am1"
    return lowered or "unknown"


def _package_target_matches_detected(manifest_target: str, detected_target: str) -> bool:
    manifest_canon = _canonical_board_target(manifest_target)
    detected_canon = _canonical_board_target(detected_target)
    if manifest_canon == "unknown":
        if (manifest_target or "").strip().lower().startswith("cv1835-"):
            return False
        return manifest_target == detected_target
    if manifest_canon == detected_canon:
        return True
    # Stock Amlogic firmware can report only the canonical 7-partition stock
    # layout, especially after wrong-model stock recovery. Treat the package's
    # am3/amlogic target as the precise intended target while keeping the route
    # itself evidence-gated elsewhere.
    return detected_canon == "amlogic-stock" and (
        manifest_canon.startswith("amlogic-")
        or manifest_canon in {"am3-s19jproa", "am3-s19xp-plus"}
    )


def _amlogic_product_hint(value: str) -> str:
    variant = exact_s21_variant_target(value)
    if variant:
        return variant.removeprefix("amlogic-")
    lowered = (value or "").lower().replace(" ", "").replace("-", "").replace("_", "")
    # Phase 2K (SE-F2, 2026-05-15): the coarse product hint is now
    # BM1370-aware. S21 Pro / S21 XP carry BM1370 silicon (NOT the
    # BM1368 of the base S21) — they MUST be distinguished from bare
    # "s21" so `_validate_amlogic_rootfs_window_route` (the LAST gate
    # once the planner commits to AMLOGIC_ROOTFS_WINDOW) cannot accept
    # a BM1368 sysupgrade manifest against a BM1370 target. These two
    # BM1370 checks run BEFORE the bare-"s21" return. T21 remains its own
    # BM1368 product token and is policy-denied before route assignment. The
    # s19 collapses are intentionally LEFT COARSE: within the s19 family
    # the rootfs-window writer is mechanically identical (BM1362
    # BHB42xxx) and the legacy fixtures rely on s19j/s19k equivalence
    # here; the BM1368-vs-BM1370 split is the only load-bearing
    # distinction for this validator (SE-F2 explicitly offers this as
    # the alternative to repointing at `_amlogic_product_family_hint`).
    if "s21xp" in lowered:
        return "s21xp"
    if "s21pro" in lowered:
        return "s21pro"
    if "s21" in lowered:
        return "s21"
    if "s19jproplus" in lowered or "s19jpro+" in lowered:
        return "s19jproplus"
    if "s19jxp" in lowered:
        return "s19jxp"
    if "s19xp" in lowered:
        return "s19xp"
    if "s19k" in lowered:
        return "s19k"
    if "s19jpro" in lowered or "s19j" in lowered:
        return "s19j"
    if "s19" in lowered:
        return "s19"
    if "t21" in lowered:
        return "t21"
    return ""


def _amlogic_product_family_hint(value: str) -> str:
    """Wave 2B (B4, 2026-05-09): finer-grained product hint for the
    `InstallSupportFact.product_family` discriminator.

    Where `_amlogic_product_hint` collapses S19j/S19k/S19 Pro into "s19",
    this helper preserves the carrier discriminator so the planner can
    pick the right route_id when multiple Amlogic facts share
    (source, board_target, install_method).

    Returns: "s19j", "s19jproplus", "s19k", "s19xp", "s19jxp", "s21pro", "s21xp", "s21", "t21", "" (unknown).

    Phase 2B (v2 sweep, 2026-05-15): "s21pro" / "s21xp" are distinct
    from the base "s21" because S21 Pro / S21 XP carry BM1370 silicon
    (vs BM1368 on the base S21). They MUST be checked before the
    generic "s21" so the BM1370 SKUs don't collapse into the BM1368
    bucket and silently route through the S21 install/restore path.
    """
    variant = exact_s21_variant_target(value)
    if variant:
        return variant.removeprefix("amlogic-")
    lowered = (value or "").lower().replace(" ", "").replace("-", "").replace("_", "")
    # Order matters: check the more-specific BHB / model substrings first.
    # TD-003: S19 XP / S19j XP are BM1366 NoPic carriers and must not be
    # swallowed by the S19j or generic stock-Amlogic route.
    if "s19jxp" in lowered or "bhb56804" in lowered:
        return "s19jxp"
    if "s19xp" in lowered:
        return "s19xp"
    if "s19jproplus" in lowered or "s19jpro+" in lowered or "bhb42612" in lowered:
        return "s19jproplus"
    # Match "s19j" / "antminers19jpro" / "am3-s19j" / "amlogic-s19j" / "bhb42xxx"
    # without false-matching "s19" or "s19k".
    if "s19j" in lowered or "bhb426" in lowered or "bhb425" in lowered:
        return "s19j"
    if "s19k" in lowered or "bhb569" in lowered or "bhb568" in lowered:
        return "s19k"
    # BM1370 SKUs first (more specific than bare "s21").
    if "s21xp" in lowered:
        return "s21xp"
    if "s21pro" in lowered:
        return "s21pro"
    if "s21" in lowered or "bhbs21" in lowered:
        return "s21"
    if "t21" in lowered:
        return "t21"
    return ""


# WP-36 has not published a current-digest decision for this direct intake.
# An empty set keeps even a correctly signed historical tar out of this writer.
_CURRENT_S21_WINDOW_ARCHIVES: frozenset[str] = frozenset()


def _validate_amlogic_rootfs_window_payload(package: InstallPackage, plan: InstallPlan | None = None) -> str | None:
    if package.rootfs[:4] != UIMAGE_MAGIC:
        return "Amlogic rootfs-window install requires a uImage rootfs payload."
    if len(package.rootfs) > AMLOGIC_ROOTFS_WINDOW_BYTES:
        return (
            "Amlogic rootfs-window rootfs payload exceeds rootfs window: "
            f"{len(package.rootfs)} > {AMLOGIC_ROOTFS_WINDOW_BYTES}"
        )
    package_s21 = _canonical_board_target(package.manifest.board_target) == "amlogic-s21"
    target_s21 = plan is not None and (
        plan.route_id == "amlogic-s21-stock-rootfs_window_lab"
        or _canonical_board_target(plan.board_target) == "amlogic-s21"
        or _amlogic_product_family_hint(plan.identity.model or plan.miner.model) == "s21"
    )
    if package_s21 or target_s21:
        if _target_sysupgrade_package_sha256(package) not in _CURRENT_S21_WINDOW_ARCHIVES:
            return ("Direct S21 rootfs-window intake lacks a current release digest decision. "
                    "Use the exact vendor SD/USB recovery procedure. A signature or a lab flag "
                    "cannot establish whether this archive has been superseded.")
    return None


def _validate_amlogic_rootfs_window_route(plan: InstallPlan, package: InstallPackage) -> str | None:
    # The VNish-on-Amlogic rootfs-window route
    # (`amlogic-vnish-rootfs_window_lab`) reuses this exact
    # validator + the shared `write_amlogic_rootfs_window` writer. The
    # discriminator vs the stock-Amlogic routes is `source_firmware=
    # "vnish"` (PLUS two extra gates: VnishCgminer state + the
    # --accept-vnish-aml-rootfs-window flag) — NOT the board_target.
    # The board_target IS `amlogic-stock` for both the stock and the
    # VNish routes because VNish preserves Bitmain's canonical
    # 7-partition NAND layout, so `detect_board_target` returns
    # `amlogic-stock`. Branch the source/route checks; everything else
    # (planner outcome, manifest contract, product family) is identical
    # so the 40 MiB-window safety contract is shared with the stock routes.
    is_vnish_route = plan.route_id == "amlogic-vnish-rootfs_window_lab"
    is_braiinsos_route = plan.route_id in (
        "braiinsos-amlogic-s21-rootfs_window_lab",
        "braiinsos-amlogic-s21pro-rootfs_window_lab",
        "braiinsos-amlogic-s21xp-rootfs_window_lab",
        "braiinsos-amlogic-s19k-rootfs_window_lab",
        "braiinsos-amlogic-s19xp-rootfs_window_lab",
        "braiinsos-amlogic-s19jxp-rootfs_window_lab",
    )
    if is_vnish_route:
        if plan.source_firmware != "vnish":
            return "VNish-Amlogic rootfs-window install requires a vnish source firmware plan."
        if _canonical_board_family(plan.board_family) != "amlogic":
            return "Amlogic rootfs-window install requires an Amlogic board-family plan."
        # VNish-on-Amlogic keeps Bitmain's canonical 7-partition layout,
        # so `detect_board_target` returns `amlogic-stock`. The
        # `source_firmware="vnish"` check above is what separates this
        # route from the stock-Amlogic routes — NOT the board_target.
        if _canonical_board_target(plan.board_target) != "amlogic-stock":
            return "VNish-Amlogic rootfs-window install requires board_target=amlogic-stock."
        if "vnish-cgminer-detected" not in plan.available_capabilities:
            return (
                "VNish-Amlogic rootfs-window install requires the "
                "VnishCgminer firmware state (cgminer + S11board) to be "
                "detected at preflight."
            )
        if not getattr(plan, "vnish_aml_rootfs_window_accepted", False):
            return (
                "VNish-Amlogic rootfs-window install requires the "
                "explicit --accept-vnish-aml-rootfs-window operator flag."
            )
    elif is_braiinsos_route:
        if plan.source_firmware != "braiinsos":
            return "BraiinsOS-Amlogic 6-MTD rootfs-window install requires a braiinsos source firmware plan."
        if _canonical_board_family(plan.board_family) != "amlogic":
            return "Amlogic rootfs-window install requires an Amlogic board-family plan."
        canonical_target = _canonical_board_target(plan.board_target)
        if not canonical_target.startswith("amlogic-"):
            return "BraiinsOS-Amlogic rootfs-window install requires an exact Amlogic board_target."
    else:
        if plan.source_firmware != "stock":
            return "Amlogic rootfs-window install requires a stock source firmware plan."
        if _canonical_board_family(plan.board_family) != "amlogic":
            return "Amlogic rootfs-window install requires an Amlogic board-family plan."
        canonical_target = _canonical_board_target(plan.board_target)
        if canonical_target != "amlogic-stock" and not canonical_target.startswith("amlogic-"):
            return "Amlogic rootfs-window install requires an Amlogic stock-layout or exact Amlogic product board_target."
        # Wave 2B (B4, 2026-05-09): the S19j Pro Amlogic carrier has its own
        # route key (`amlogic-s19jpro-stock-rootfs_window_lab`) that is mechanically
        # identical to the legacy S21/S19k route. Both are accepted here; the
        # planner picks the correct one based on detected product family.
        if plan.route_id not in (
            "stock-amlogic-stock-rootfs_window_lab",
            "amlogic-s19k-stock-rootfs_window_lab",
            "amlogic-s21-stock-rootfs_window_lab",
            "amlogic-s21pro-stock-rootfs_window_lab",
            "amlogic-s19jpro-stock-rootfs_window_lab",
            "amlogic-s19jproplus-stock-rootfs_window_lab",
        ):
            return "Amlogic rootfs-window install requires the restore-verified stock-Amlogic lab route."
    if plan.planner_outcome != "supported":
        return "Amlogic rootfs-window install requires a supported planner outcome."
    if not package.has_manifest:
        return "Amlogic rootfs-window install requires a sysupgrade package manifest with host-driven contract metadata."

    manifest = package.manifest
    if manifest.package_type and manifest.package_type != "sysupgrade":
        return "Amlogic rootfs-window install requires a sysupgrade package manifest."
    if manifest.target_side_sysupgrade is not False:
        return "Amlogic rootfs-window package must declare target_side_sysupgrade=false."
    if manifest.toolbox_target_side_sysupgrade is not False:
        return "Amlogic rootfs-window package toolbox.target_side_sysupgrade must be false."
    if manifest.toolbox_install_mode != "host_driven_rootfs_window_lab":
        return "Amlogic rootfs-window package must declare toolbox.install_mode=host_driven_rootfs_window_lab."
    if manifest.board_family and _canonical_board_family(manifest.board_family) != "amlogic":
        return (
            "Amlogic rootfs-window package board_family does not match "
            f"Amlogic: {manifest.board_family}"
        )
    if manifest.board_target and not _package_target_matches_detected(
        manifest.board_target, plan.board_target
    ):
        return (
            "Amlogic rootfs-window package board_target does not match "
            f"{plan.board_target}: {manifest.board_target}"
        )
    # Phase 2K (SE-F2, 2026-05-15): `_amlogic_product_hint` is now
    # BM1370-aware (returns "s21pro" / "s21xp" distinctly from bare
    # "s21" — see the helper). Before this, the coarse hint collapsed
    # S21 / S21 Pro / S21 XP all into "s21", so this validator (the
    # LAST gate once the planner commits to AMLOGIC_ROOTFS_WINDOW)
    # would compare target_hint="s21" (an S21 Pro / BM1370 model)
    # against a BM1368 "amlogic-s21" sysupgrade manifest and return a
    # match — passing a BM1368 image onto BM1370 silicon. Keeping the
    # coarse hint (rather than the finer `_amlogic_product_family_hint`)
    # preserves the intentional s19j/s19k equivalence the rootfs-window
    # writer relies on, while still closing the BM1368-vs-BM1370 hole.
    target_hint = _amlogic_product_hint(plan.identity.model or plan.miner.model)
    package_hint = _amlogic_product_hint(manifest.board_target or manifest.model)
    if target_hint and package_hint and target_hint != package_hint:
        return (
            "Amlogic rootfs-window package product family does not match "
            f"target model {plan.identity.model or plan.miner.model}: {manifest.board_target or manifest.model}"
        )

    return None


def _find_install_support_fact(route_id: str) -> InstallSupportFact | None:
    # Risk-gated lanes are resolvable by id; the planner's risk gate (in
    # ``_finalize_plan``) owns the acknowledgement requirement.
    for fact in iter_install_support_facts(accept_risk=True):
        if fact.route_id == route_id:
            return fact
    return None


def _detected_model_for_plan(plan: InstallPlan) -> str:
    if plan.identity and getattr(plan.identity, "model", ""):
        return plan.identity.model
    if getattr(plan.miner, "model", ""):
        return plan.miner.model
    return ""


def _product_family_hint_for_plan(plan: InstallPlan) -> str:
    board_family = _canonical_board_family(plan.board_family)
    board_target = _canonical_board_target(plan.board_target)
    if board_family == "esp32-s3" and (
        board_target.startswith("bitaxe-") or board_target.startswith("nerd")
    ):
        return board_target
    if board_family == "amlogic":
        return _amlogic_product_family_hint(_detected_model_for_plan(plan))
    return ""


def _specific_sibling_for_product_family(
    fact: InstallSupportFact,
    product_hint: str,
) -> InstallSupportFact | None:
    if not product_hint or fact.product_family:
        return None
    for candidate in iter_install_support_facts(accept_risk=True):
        if candidate is fact:
            continue
        if candidate.product_family != product_hint:
            continue
        if candidate.source_firmware != fact.source_firmware:
            continue
        if candidate.board_family != fact.board_family:
            continue
        if candidate.board_target != fact.board_target:
            continue
        if candidate.install_method != fact.install_method:
            continue
        return candidate
    return None


def _install_fact_target_matches_detected(
    fact: InstallSupportFact,
    detected_target: str,
) -> bool:
    fact_target = _canonical_board_target(fact.board_target)
    if fact_target == detected_target:
        return True
    route_targets = _POLICY_ROUTE_TARGETS.get(fact.route_id)
    if route_targets is not None:
        policy_target = _POLICY_TARGET_ALIASES.get(detected_target, detected_target)
        if policy_target not in route_targets:
            return False
    # Stock Bitmain Amlogic probes can report either the exact product target
    # (amlogic-s21pro, amlogic-s19xp, ...) or the shared canonical NAND-layout
    # target (amlogic-stock). The rootfs-window writer is the only method where
    # that layout/product split is valid, and it is still narrowed by
    # product_family plus _POLICY_ROUTE_TARGETS.
    return (
        fact.install_method == InstallMethod.AMLOGIC_ROOTFS_WINDOW.value
        and fact_target == "amlogic-stock"
        and detected_target.startswith("amlogic-")
        and detected_target != "amlogic-stock"
    )


def _fact_matches_product_family(plan: InstallPlan, fact: InstallSupportFact) -> bool:
    product_hint = _product_family_hint_for_plan(plan)
    if fact.product_family:
        return bool(product_hint and fact.product_family == product_hint)
    return _specific_sibling_for_product_family(fact, product_hint) is None


def _route_override_mismatch_detail(plan: InstallPlan, fact: InstallSupportFact) -> str:
    source = plan.source_firmware or "unknown"
    board_family = _canonical_board_family(plan.board_family)
    board_target = _canonical_board_target(plan.board_target)
    method = plan.method.value if plan.method is not None else ""
    product_hint = _product_family_hint_for_plan(plan)

    if source == "unknown":
        return "source firmware has not been detected"
    if fact.source_firmware != source:
        return f"source firmware is {source}, route expects {fact.source_firmware}"
    if board_family == "unknown":
        return "board family has not been detected"
    if fact.board_family != board_family:
        return f"board family is {board_family}, route expects {fact.board_family}"
    if board_target == "unknown":
        return "board target has not been detected"
    if not _install_fact_target_matches_detected(fact, board_target):
        return f"board target is {board_target}, route expects {fact.board_target}"
    if fact.product_family:
        if not product_hint:
            return f"route requires product family {fact.product_family}, but the detected model did not identify one"
        if fact.product_family != product_hint:
            return f"product family is {product_hint}, route expects {fact.product_family}"

    sibling = _specific_sibling_for_product_family(fact, product_hint)
    if sibling is not None:
        return f"detected product family {product_hint} has exact route {sibling.route_id}"

    if fact.install_method:
        if not method:
            return f"route requires install method {fact.install_method}, but its safety gates are not armed"
        if fact.install_method != method:
            return f"install method is {method}, route expects {fact.install_method}"
    return "route safety gates are not armed for the detected target"


def _apply_route_override_compatibility_gate(plan: InstallPlan) -> None:
    override = getattr(plan, "_route_id_override", None)
    if not override:
        return
    if override in _RETIRED_INSTALL_ROUTE_IDS:
        product_hint = _product_family_hint_for_plan(plan)
        replacement = {
            "s19j": "amlogic-s19jpro-stock-rootfs_window_lab",
            "s19jpro": "amlogic-s19jpro-stock-rootfs_window_lab",
            "s19jproplus": "amlogic-s19jproplus-stock-rootfs_window_lab",
            "s21": "amlogic-s21-stock-rootfs_window_lab",
            "s21pro": "amlogic-s21pro-stock-rootfs_window_lab",
        }.get(product_hint, "an exact product route")
        _add_unique(
            plan.blockers,
            f"--route {override} is retired and cannot authorize an install; select {replacement}.",
        )
        _add_unique(plan.planner_evidence, f"route_override:retired={override}")
        return
    fact = _find_install_support_fact(override)
    if fact is None:
        return
    if _matched_install_support_fact(plan) is not None:
        return
    detail = _route_override_mismatch_detail(plan, fact)
    _add_unique(
        plan.blockers,
        f"--route {override} does not match the detected install plan: {detail}.",
    )
    _add_unique(plan.planner_evidence, f"route_override:mismatch={override}")


def _matched_install_support_fact(plan: InstallPlan) -> InstallSupportFact | None:
    # Explicit operator-supplied route_id_override narrows normal matching
    # to that route. It never bypasses detected source/target/method,
    # product-family, restore-verified, or accept-*-lab gates.
    override = getattr(plan, "_route_id_override", None)
    route_id_filter = override
    source = plan.source_firmware or "unknown"
    target = _canonical_board_target(plan.board_target)
    method = plan.method.value if plan.method is not None else ""

    if target == "unknown":
        return None

    # Wave 2B (B4, 2026-05-09): a `product_family` hint is now used to
    # disambiguate Amlogic carriers that share `board_target=amlogic-stock`.
    # The hint comes from the detected/declared model — same source the
    # `_validate_amlogic_*_route` payload checks already use, but we use
    # the finer-grained `_amlogic_product_family_hint` so S19j is not
    # collapsed into the generic "s19" bucket (which would match
    # S19/S19k Pro too and let the legacy route win incorrectly).
    product_hint = _product_family_hint_for_plan(plan)

    fallback: InstallSupportFact | None = None
    # Match against the risk-widened set: a lane held back only by its
    # maturity tier is still the honest route for this hardware. The risk
    # gate in ``_finalize_plan`` then blocks it until acknowledged.
    for fact in iter_install_support_facts(accept_risk=True):
        if route_id_filter and fact.route_id != route_id_filter:
            continue
        if fact.install_method == "s9_stock95_sysupgrade":
            if (method != "s9_stock95_sysupgrade"
                    or "stock95-signed-capsule" not in plan.available_capabilities):
                continue
        if fact.source_firmware != source or not _install_fact_target_matches_detected(
            fact, target
        ):
            continue
        if method:
            if not fact.install_method or fact.install_method != method:
                continue
        elif fact.install_method in (
            InstallMethod.AMLOGIC_ROOTFS_WINDOW.value,
            InstallMethod.AM2_FIRST_INSTALL.value,
            InstallMethod.AM2_STOCK8_FIRST_INSTALL.value,
        ):
            continue

        # The VNish-on-Amlogic rootfs-window route is opt-in. Skip it
        # unless the operator passed the explicit flag AND the VnishCgminer
        # state was detected AND the artifact + root-ssh gates are all
        # green. Without all four we leave the
        # `vnish-amlogic-s19j-evidence-gap` fact as the match (it has
        # install_method="" so it only survives when the planner did NOT
        # commit to AMLOGIC_ROOTFS_WINDOW — i.e. exactly when the gates
        # failed), so planner behavior for ungated VNish-AML units is
        # unchanged. This mirrors the am2 persistent-lab gate below.
        if fact.route_id == "amlogic-vnish-rootfs_window_lab":
            if not getattr(plan, "vnish_aml_rootfs_window_accepted", False):
                continue
            if "vnish-cgminer-detected" not in plan.available_capabilities:
                continue
            if plan.artifact_state != "restore_verified":
                continue
            if "root-ssh" not in plan.available_capabilities:
                continue
            # Match: the gated VNish-AML rootfs-window route wins.
            return fact

        # AM2 persistent intent is opt-in. The historical operator/artifact
        # gates select the exact route fact, but the fact remains authoritative
        # about executability: vendor-source facts are evidence gaps with no
        # method, while DCENT_OS-source facts may bind the self-update method.
        # Without these gates the non-destructive runtime fact stays selected.
        if fact.route_id in (
            "braiinsos-am2-s19jpro-zynq-persistent-lab",
            "braiinsos-am2-s19pro-zynq-persistent-lab",
            "dcentos-am2-s19jpro-zynq-persistent-lab",
            "dcentos-am2-s19pro-zynq-persistent-lab",
        ):
            if not _am2_persistent_gate_satisfied(plan):
                continue
            if not getattr(plan, "am2_recovery_staged", False):
                continue
            if plan.artifact_state != "restore_verified":
                continue
            if "root-ssh" not in plan.available_capabilities:
                continue
            # Match the persistent-intent fact over the runtime fact. This does
            # not promote an evidence-gap fact or synthesize an install method.
            return fact

        # Prefer a product-family-specific fact when the hint matches.
        if fact.product_family:
            if _fact_matches_product_family(plan, fact):
                return fact
            # product-family-specific fact didn't match — keep scanning.
            continue

        # Generic fact (no product_family). Hold as fallback so a more
        # specific match later in the iteration wins.
        if _specific_sibling_for_product_family(fact, product_hint) is not None:
            continue
        if fallback is None:
            fallback = fact

    return fallback


def _deployment_state_from_detected_facts(
    board_family: str, board_target: str
) -> tuple[DeploymentState, str]:
    """Best-effort deployment state from non-SSH platform facts."""
    target = (board_target or "").lower()

    if board_family == "am1" and any(token in target for token in ("s9", "am1-s9")):
        return (
            DeploymentState.SAFE_TO_DEPLOY,
            "Validated AM1/S9 target. The planner can select the proven install path for the current firmware state.",
        )
    if board_family == "am1":
        return (
            DeploymentState.BLOCKED,
            "AM1 board detected, but only exact AM1/S9 targets are currently validated for persistent install.",
        )
    if board_family == "am2":
        return (
            DeploymentState.RUNTIME_ONLY,
            "Persistent install is blocked. Use runtime-only or lab SD boot validation until AM2 recovery/rollback is proven.",
        )
    if board_family == "amlogic":
        return (
            DeploymentState.RUNTIME_ONLY,
            "Persistent install is blocked. Use runtime-only validation until Amlogic recovery and flash semantics are proven.",
        )
    if board_family == "avalon":
        return (
            DeploymentState.BLOCKED,
            "Canaan Avalon platform: DCENT_OS install is disabled for the "
            "avalon device family (K210 gauntlet: 0 production gates "
            "qualified). Only non-executable evidence-gap signposts exist; "
            "stock Canaan management backends are separate.",
        )
    return (
        DeploymentState.BLOCKED,
        "Unknown platform. No persistent or runtime deployment contract is defined.",
    )


def _am2_s19pro_runtime_lane_matched(plan: InstallPlan) -> bool:
    """True when the REGISTERED braiinsos-source runtime-only lane resolves
    for this exact plan (``braiinsos-am2-s19pro-runtime``).

    Structured provenance, NOT the raw ``--runtime-binary`` flag (C1 F2,
    2026-09-15): fact matching itself requires the detected source firmware
    to be ``braiinsos`` and the canonical target to be ``am2-s19pro``, so a
    stock / LuxOS / VNish S19 Pro runtime request resolves its own
    vendor-source row (or none) and never passes here. This mirrors how
    the S19k Track1 carve-out resolves a structured track instead of
    trusting the request flag. The registered fact carries exactly
    ``planner_outcome="runtime-only"`` / ``install_method="runtime"`` — a
    lane that writes nothing persistent — so no new trust is invented.
    """
    matched = _matched_install_support_fact(plan)
    return bool(
        matched is not None
        and matched.route_id == "braiinsos-am2-s19pro-runtime"
        and matched.planner_outcome == "runtime-only"
        and matched.install_method == "runtime"
    )


def _am2_s19pro_designed_route_context(plan: InstallPlan) -> bool:
    """True when this plan's request context is one of the two DESIGNED
    non-first-install routes for the live `lab unit` S19 Pro fleet shape.

    2026-09-15 adjudication (brief 3): the stock-first-install SKU veto for
    ``SKU_S19_PRO`` stays fully intact for every first-install-shaped
    request. Only the two registered InstallSupportFact routes are exempt:

    (i) the runtime-only lane (``braiinsos-am2-s19pro-runtime``): an
        explicit ``--runtime-binary`` request for which the REGISTERED
        braiinsos-source runtime fact itself resolves
        (``_am2_s19pro_runtime_lane_matched``; C1 F2, 2026-09-15 — the raw
        CLI flag alone is not provenance and used to fire for ANY firmware
        type). It writes nothing persistent (reversible bench runs stage
        ``dcentrald`` to ``/tmp``), mirroring the S19k Track1 carve-out's
        "Never authorizes a write" reasoning.
    (ii) the DCENT_OS→DCENT_OS persistent-lab refresh
         (``dcentos-am2-s19pro-zynq-persistent-lab``): mirrors the early
         gate terms of the planner's own dcentos persistent-lab branch —
         a dcentos source unit, ``--accept-am2-persistent-lab`` plus
         ``--i-have-recovery``, root SSH, and a supplied artifact dir.
         The branch itself still re-validates restore-verified evidence,
         signed-package identity, and the determinable-consistent slot
         AFTER this point, so the exemption only lets the plan REACH gates
         that are strictly stronger identification than the SKU heuristic
         (the same reasoning as ``guarded_amlogic_route``).

    The exemption deliberately does NOT fire for the braiinsos-source
    persistent path: route (ii) requires ``firmware_type == "dcentos"``,
    and route (i) requires the runtime fact whose source is braiinsos —
    fact matching resolves the vendor persistent-lab evidence-gap row
    instead when the accept gates are armed — so a vendor-source request
    keeps its first-install SKU blocker AND the planner's independent
    BraiinsOS first-install refusal.
    """

    if _canonical_board_target(plan.board_target) != "am2-s19pro":
        return False
    if getattr(plan, "_runtime_binary_request", False) and (
        _am2_s19pro_runtime_lane_matched(plan)
    ):
        return True
    state = getattr(plan, "miner_state", None)
    return bool(
        getattr(state, "firmware_type", "") == "dcentos"
        and _am2_persistent_gate_satisfied(plan)
        and getattr(plan, "am2_recovery_staged", False)
        and "root-ssh" in plan.available_capabilities
        and getattr(plan, "_artifact_dir_request", False)
    )


def _attach_capability_profile(plan: InstallPlan, *, registered_s21_window: bool = False) -> None:
    """Stamp the fail-closed Identify profile onto the install plan.

    Marketing names never become ``board_target``. The profile is report-only
    for route selection after a real SSH gather; it *is* the identity source
    when SSH is unavailable.
    """
    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        observations_from_miner,
    )

    miner = plan.miner
    if plan.board_target not in ("", "unknown"):
        miner.platform.board_target = plan.board_target
    if plan.board_family not in ("", "unknown"):
        miner.platform.board_family = plan.board_family
    profile = build_capability_profile(observations_from_miner(miner))
    plan.capability = profile.to_dict()
    from dcent_toolbox.core.prepare_access import plan_access_preparation

    prepare = plan_access_preparation(observations_from_miner(miner), profile=profile)
    plan.prepare = prepare.to_dict()
    from dcent_toolbox.core.artifact_fetch import build_artifact_stage

    stage = build_artifact_stage(observations_from_miner(miner), profile=profile)
    plan.artifact = stage.to_dict()
    from dcent_toolbox.core.stock_s19_first_install import (
        first_install_write_block,
        plan_stock_s19_first_install,
    )

    # The exact stock S21 layout has its own signed package, restore and write
    # gates. The base-S19 catalog answers a different installation question.
    if registered_s21_window:
        _add_unique(plan.planner_evidence, "storage:amlogic-six-mtd-rootfs-window")
    else:
        first_install = plan_stock_s19_first_install(observations_from_miner(miner), profile=profile)
        plan.first_install = first_install.to_dict()
        _add_unique(plan.planner_evidence, f"first_install:{first_install.status}")
        if first_install.route_id:
            _add_unique(plan.planner_evidence, f"first_install:{first_install.route_id}")
    write_block = first_install_write_block(
        plan.first_install,
        capability=plan.capability,
        miner=plan.miner,
        board_target=plan.board_target,
        guarded_amlogic_route=registered_s21_window,
    )
    _add_unique(plan.available_capabilities, f"prepare:{prepare.strategy}")
    _add_unique(plan.available_capabilities, f"artifact:{stage.locate.status}")
    _add_unique(plan.available_capabilities, f"fetch:{stage.fetch.status}")
    _add_unique(plan.planner_evidence, f"capability:{profile.status}")
    _add_unique(plan.planner_evidence, f"prepare:{prepare.state}:{prepare.strategy}")
    _add_unique(plan.planner_evidence, f"artifact:{stage.locate.status}")
    _add_unique(plan.planner_evidence, f"fetch:{stage.fetch.status}")
    if profile.board_target:
        _add_unique(plan.planner_evidence, f"capability:target={profile.board_target}")
    from dcent_toolbox.core.s19k_honesty import (
        is_s19k_board_target,
        plan_s19k_aml_dcentos_install,
    )

    if is_s19k_board_target(profile.board_target):
        s19k_aml = plan_s19k_aml_dcentos_install(observations_from_miner(miner), profile=profile)
        plan.s19k_aml_install = s19k_aml.to_dict()
        _add_unique(plan.planner_evidence, f"s19k_aml:{s19k_aml.route_id or s19k_aml.status}")
    if write_block:
        if (plan.s19k_aml_install or {}).get("track") == "track1_braiins":
            _add_unique(
                plan.planner_evidence,
                "first_install:refused-not-track1-blocker",
            )
        elif _am2_s19pro_designed_route_context(plan):
            # Scoped exemption (2026-09-15 adjudication, brief 3): the
            # am2-s19pro request is one of the two designed NON-first-install
            # routes (runtime-only / dcentos persistent-lab). The stock
            # first-install veto itself is untouched — see
            # _am2_s19pro_designed_route_context for why this cannot widen a
            # first-install or vendor-source persistent path.
            _add_unique(
                plan.planner_evidence,
                "first_install:refused-not-am2-s19pro-route-blocker",
            )
        else:
            _add_unique(plan.blockers, write_block)


def _apply_detected_platform_facts(plan: InstallPlan) -> None:
    """Seed planner fields from prior detection when SSH facts are unavailable."""
    miner = plan.miner

    if miner.firmware != FirmwareType.UNKNOWN:
        plan.source_firmware = miner.firmware.value
        miner.platform.firmware_family = platform_family_for_firmware(miner.firmware)

    _attach_capability_profile(plan)
    profile = plan.capability or {}
    identity = profile.get("identity") or {}
    profile_target = str(identity.get("board_target") or "")
    profile_family = str(identity.get("board_family") or "")
    profile_status = str(profile.get("status") or "")

    if profile_target:
        plan.board_target = profile_target
        if profile_family:
            plan.board_family = profile_family
    else:
        # Do not collapse "Antminer S19j Pro" into amlogic/am2.
        _add_unique(
            plan.planner_evidence,
            f"capability:no-unique-board ({profile_status or 'incomplete'})",
        )
        plan.board_target = plan.board_target if plan.board_target not in ("",) else "unknown"
        if profile_status in {"ambiguous", "incomplete"}:
            plan.board_family = "unknown"

    # Canaan Avalon K210 mapping (2026-08-23): a STOCK_CANAAN detection
    # carries the CGMiner ``version`` PROD string in ``miner.model``. The
    # capability profile above cannot resolve an Avalon board_target (no
    # SSH SoC evidence on stock Canaan, no catalog SKU token match), so
    # without this mapping a detected A1246 dead-ends at board=unknown with
    # the generic ssh-evidence-gap message. Exact 1246/1246N product
    # strings resolve their named K210 targets; any OTHER AvalonMiner
    # string resolves the coarse ``avalon-stock`` target so the generic
    # avalon evidence-gap signpost answers instead of a wrong-model claim.
    # Every reachable target is a non-executable evidence-gap signpost.
    if plan.board_target in ("", "unknown"):
        avalon_target, avalon_evidence = _resolve_avalon_stock_canaan_detection(plan)
        if avalon_target:
            plan.board_target = avalon_target
            plan.board_family = "avalon"
            for item in avalon_evidence:
                _add_unique(plan.planner_evidence, item)

    if plan.board_target not in ("", "unknown"):
        miner.platform.board_target = plan.board_target
    if plan.board_family not in ("", "unknown"):
        miner.platform.board_family = plan.board_family

    for capability in miner.platform.capabilities:
        _add_unique(plan.available_capabilities, capability)
    for evidence in miner.platform.evidence:
        _add_unique(plan.planner_evidence, evidence)

    if plan.board_family != "unknown" or plan.board_target != "unknown":
        plan.deployment_state, plan.deployment_guidance = _deployment_state_from_detected_facts(
            plan.board_family,
            plan.board_target,
        )
        plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
            plan
        )
        plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
            _runtime_action(plan)
        )
        plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )

    plan.identity = MinerIdentity(
        mac=miner.mac,
        hwid=miner.platform.board_target if miner.platform.board_target.startswith("am") else "",
        model=miner.model,
        hostname=miner.hostname,
    )


def _is_known_ssh_gated_install_route(plan: InstallPlan) -> bool:
    matched = _matched_install_support_fact(plan)
    return bool(
        matched is not None
        and matched.planner_outcome == "supported"
        and "persistent-install" in matched.required_capabilities
    )


def _apply_stock_updater_facts(plan: InstallPlan, state: MinerState) -> None:
    """Add read-only stock updater proof-ladder facts to the install plan."""
    if state.firmware_type != "stock":
        return

    if state.stock_daemonc_link:
        _add_unique(plan.planner_evidence, f"stock-updater:daemonc->{state.stock_daemonc_link}")
    if state.stock_update_daemon_present:
        _add_unique(plan.planner_evidence, "stock-updater:update-daemon-present")
    if state.stock_update_daemon_running:
        _add_unique(plan.planner_evidence, "stock-updater:update-daemon-running")
    else:
        _add_unique(plan.planner_evidence, "stock-updater:update-daemon-not-running")
    if state.stock_update_daemon_port_22322:
        _add_unique(plan.planner_evidence, "stock-updater:port-22322-listening")
    else:
        _add_unique(plan.planner_evidence, "stock-updater:port-22322-closed")
    if state.stock_updateporc_mode:
        _add_unique(
            plan.planner_evidence, f"stock-updater:updateporc={state.stock_updateporc_mode}"
        )
    if state.stock_updateporc_executable_by_user:
        _add_unique(plan.available_capabilities, "stock-bmu-root-flasher")
        _add_unique(plan.planner_evidence, "stock-updater:updateporc-executable-by-ssh-user")
    elif state.stock_updateporc_mode:
        _add_unique(plan.planner_evidence, "stock-updater:updateporc-not-executable-by-ssh-user")


def _avalon_signpost_blocker(plan: InstallPlan, context: str) -> None:
    """Name the exact avalon evidence-gap route and its gauntlet blockers.

    Scoped to ``board_family == "avalon"`` so no other family's planner text
    changes: without this, a detected stock-canaan Avalon whose exact model
    DID resolve to a named signpost still dead-ended in the generic "facts
    do not map to a repo-backed install route" message. The blocker repeats
    the matched fact's route id and its per-gate note verbatim; the note is
    informational only and grants no contact, flash, or install authority.
    """
    matched = _matched_install_support_fact(plan)
    if matched is None or matched.board_family != "avalon":
        return
    _add_unique(plan.planner_evidence, "route:ssh-evidence-gap")
    _add_unique(plan.planner_evidence, f"route:evidence-gap-fact={matched.route_id}")
    plan.blockers.append(
        f"{context} Detected {plan.source_firmware or 'unknown'} on "
        f"{plan.board_family}/{plan.board_target} resolves to named route "
        f"{matched.route_id} — a non-executable evidence-gap signpost "
        "(install stays refused by design; no install method exists):\n"
        f"    {matched.notes}"
    )


def canonical_external_media_target(board_target: str) -> str:
    """Resolve established exact AM2 spellings to their BoardDesc identity.

    Removable media and network planning must agree about physical aliases.
    Restrict this join to complete AM2 identifiers: the legacy general
    canonicaliser also recognises model substrings, which cannot select an SD
    image for an arbitrary or future product label.
    """
    target = (board_target or "").strip().lower()
    if explicit_am2_board_target(target):
        canonical = _canonical_board_target(target)
        return _POLICY_TARGET_ALIASES.get(canonical, canonical)
    return target


def external_media_inspection_hint(board_family: str, board_target: str) -> str:
    """Offer an existing offline SD inspector without granting a NAND route."""
    if (board_target or "").strip().lower() == "bcb100-s19jpro":
        return (
            "Verify the qualified BCB100 SD image and its revision locally with "
            "`dcent sdcard install --board-target bcb100-s19jpro "
            "--payload <bcb100-diagnostic.img> --dry-run`. "
            "Use --output for a local copy with complete readback. "
            "Physical boot qualification is pending."
        )
    if board_family in {"am3", "amlogic"}:
        from dcent_toolbox.core.amlogic_native_sd import TARGET as classic_target

        if (board_target or "").strip().lower() == classic_target:
            return (
                f"Verify the signed Classic release locally with `dcent sdcard install "
                f"--board-target {classic_target} --payload <signed-classic-bundle> --dry-run`. "
                "This reads ordinary files only. Physical boot through the exact resident "
                "loader's recovery entry still needs qualification."
            )
    if board_family not in {"am1", "am2"}:
        return ""
    policy_target = canonical_external_media_target(board_target)
    if not policy_target.startswith(board_family + "-"):
        return ""
    try:
        row = policy_for(policy_target)
    except EnablementMatrixError:
        return ""
    if row is None or not row.external_media_write_allowed:
        return ""
    if policy_target in {"am2-s17e", "am2-t17e"}:
        command = (
            f"dcent sdcard bm1396 inspect --board-target {policy_target} "
            "--image <signed-sd-image> --pubkey <trusted-release-key> "
            "--version <release-version>"
        )
    else:
        from dcent_toolbox.core.current_native_release import TARGETS

        if policy_target not in TARGETS:
            return ""
        command = (
            f"dcent sdcard install --board-target {policy_target} "
            "--payload <signed-sd-image> --release-version <release-version> --dry-run"
        )
    return (
        f"An independent SD-media route exists for {policy_target}. "
        f"Inspect its exact local image without SSH: `{command}`. "
        "This command writes no card or miner storage; physical boot qualification "
        "and release authentication remain separate. Persistent installation "
        "still requires its own route, recovery proof, and operator confirmation."
    )


def _handle_missing_ssh_access(plan: InstallPlan, *, issue: str) -> InstallPlan:
    """Finalize a truthful planner state when SSH is unavailable or unauthenticated."""
    _apply_detected_platform_facts(plan)
    media_hint = external_media_inspection_hint(plan.board_family, plan.board_target)
    if media_hint:
        _add_unique(plan.warnings, media_hint)
    capability_status = (plan.capability or {}).get("status")
    if plan.board_family in {"am2", "zynq", "unknown"} and capability_status != "ambiguous":
        from dcent_toolbox.core.flash_readiness import stock_boot_input_preview

        if preview := stock_boot_input_preview(plan.board_target):
            _add_unique(plan.warnings, f"For the {plan.board_target} controller, verify the exact stock boot "
                        f"inputs on this computer with `{preview['plan_command']}`. The preview uses ordinary files.")
    has_detected_facts = any(
        value not in ("", "unknown")
        for value in (plan.source_firmware, plan.board_family, plan.board_target)
    )
    matched_signpost = _matched_install_support_fact(plan)
    is_avalon_signpost = (
        matched_signpost is not None and matched_signpost.board_family == "avalon"
    )

    if issue == "closed":
        if plan.source_firmware == "stock" and _is_known_ssh_gated_install_route(plan):
            plan.blockers.append(
                "SSH port 22 is closed — stock install planning requires SSH after unlock.\n"
                f"    Fix: Run 'dcent unlock {plan.miner.ip} --plan' first to enable SSH,\n"
                "    then run 'dcent install' again."
            )
        elif _is_known_ssh_gated_install_route(plan):
            plan.blockers.append(
                f"SSH port 22 is closed — detected {plan.source_firmware} install planning still requires SSH access.\n"
                f"    Fix: Restore SSH access on {plan.miner.ip}, then rerun 'dcent install'."
            )
        elif not has_detected_facts:
            plan.blockers.append(
                "SSH port 22 is closed — miner has SSH disabled.\n"
                f"    Fix: Run 'dcent unlock {plan.miner.ip} --plan' first to enable SSH,\n"
                "    then run 'dcent install' again."
            )
        elif is_avalon_signpost:
            _avalon_signpost_blocker(
                plan, f"SSH port 22 is closed on {plan.miner.ip} —"
            )
        else:
            plan.blockers.append(
                "SSH port 22 is closed and current detector facts do not map to a repo-backed install route.\n"
                f"    Detected: firmware={plan.source_firmware or 'unknown'}, board={plan.board_family}/{plan.board_target}.\n"
                "    This target remains evidence-gap until route proof exists or SSH state can be inspected."
            )
            _add_unique(plan.planner_evidence, "route:ssh-evidence-gap")
        _add_unique(plan.planner_evidence, "ssh:closed")
        plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
            _runtime_action(plan)
        )
        plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )
        return _finalize_plan(plan)

    if _is_known_ssh_gated_install_route(plan):
        plan.blockers.append(
            "SSH port is open but all credentials were rejected.\n"
            f"    Fix: Rerun 'dcent install {plan.miner.ip} -f <firmware> -p <password>' with valid SSH credentials."
        )
    elif not has_detected_facts:
        plan.blockers.append(
            "SSH port is open but all credentials were rejected.\n"
            f"    Try: dcent install {plan.miner.ip} -f <firmware> -p <password>"
        )
    elif is_avalon_signpost:
        _avalon_signpost_blocker(
            plan, "SSH port is open but credentials were rejected —"
        )
    else:
        plan.blockers.append(
            "SSH port is open but credentials were rejected before the planner could confirm a repo-backed install route.\n"
            f"    Detected: firmware={plan.source_firmware or 'unknown'}, board={plan.board_family}/{plan.board_target}.\n"
            "    This target remains evidence-gap until SSH access or stronger route proof is available."
        )
        _add_unique(plan.planner_evidence, "route:ssh-evidence-gap")
    _add_unique(plan.planner_evidence, "ssh:auth-rejected")
    plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
        _runtime_action(plan)
    )
    plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
    plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
        _guarded_action(plan)
    )
    return _finalize_plan(plan)


def _infer_route_id(plan: InstallPlan) -> str:
    if plan._policy_denied_route_id:
        return plan._policy_denied_route_id

    matched = _matched_install_support_fact(plan)
    if matched is not None:
        return matched.route_id

    source = plan.source_firmware or "unknown"
    board = plan.board_family or "unknown"
    if plan.execution_mode == "runtime_only":
        return f"{source}-{board}-runtime"
    if plan.method is not None:
        return f"{source}-{board}-{plan.method.value}"
    if _has_evidence_gap_override(plan):
        return f"{source}-{board}-evidence-gap"
    if plan.blockers:
        if source == "unknown" and board == "unknown":
            return "unknown-unknown-blocked"
        return f"{source}-{board}-blocked"
    return f"{source}-{board}-unplanned"


def _planner_requirements(plan: InstallPlan) -> list[str]:
    matched = _matched_install_support_fact(plan)
    if matched is not None and matched.required_capabilities:
        return list(matched.required_capabilities)

    if plan.execution_mode == "runtime_only":
        return ["auth-ssh", "runtime-install"]
    if plan.method is not None or plan.deployment_state == DeploymentState.SAFE_TO_DEPLOY:
        return ["auth-ssh", "persistent-install"]

    return ["auth-ssh"]


def _planner_reason(plan: InstallPlan) -> str:
    matched = _matched_install_support_fact(plan)
    if plan.blockers:
        return plan.blockers[0]
    if matched is None:
        return "More repository-backed evidence is required before planning a route for this exact target."
    if matched.planner_outcome == "evidence-gap":
        return (
            matched.notes
            or "More repository-backed evidence is required before planning a route for this exact target."
        )
    if plan.execution_mode == "runtime_only":
        return (
            plan.runtime_action_guidance
            or plan.deployment_guidance
            or "Runtime-only planning is active."
        )
    if plan.deployment_state == DeploymentState.SAFE_TO_DEPLOY:
        return plan.deployment_guidance or "Persistent install is supported on this target."
    if plan.deployment_guidance:
        return plan.deployment_guidance
    return "More repository-backed evidence is required before planning a route."


def _refresh_planner_metadata(plan: InstallPlan) -> InstallPlan:
    """Update additive planner metadata without changing install behavior."""
    matched = _matched_install_support_fact(plan)
    required = _planner_requirements(plan)
    missing = [cap for cap in required if cap not in plan.available_capabilities]

    if _has_evidence_gap_override(plan):
        outcome = "evidence-gap"
    elif plan.blockers:
        outcome = "blocked"
    elif matched is not None:
        if matched.planner_outcome == "supported":
            if plan.method is not None and (
                not matched.install_method or matched.install_method == plan.method.value
            ):
                outcome = "supported"
            else:
                outcome = "evidence-gap"
        elif matched.planner_outcome == "runtime-only":
            if plan.execution_mode == "runtime_only":
                outcome = "runtime-only"
            else:
                outcome = "evidence-gap"
        else:
            outcome = matched.planner_outcome
    else:
        outcome = "evidence-gap"

    evidence = list(plan.planner_evidence)
    if plan.source_firmware:
        _add_unique(evidence, f"source:{plan.source_firmware}")
    if plan.board_family and plan.board_family != "unknown":
        _add_unique(evidence, f"board:{plan.board_family}")
    if plan.board_target and plan.board_target != "unknown":
        _add_unique(evidence, f"target:{plan.board_target}")
    if plan.method is not None:
        _add_unique(evidence, f"method:{plan.method.value}")
    if plan.deployment_state:
        _add_unique(evidence, f"deployment:{plan.deployment_state.value}")
    if plan.artifact_state:
        _add_unique(evidence, f"artifact:{plan.artifact_state}")
    for item in plan.miner.platform.evidence:
        _add_unique(evidence, item)

    plan.required_capabilities = required
    plan.missing_capabilities = missing
    plan.planner_outcome = outcome
    plan.route_id = _infer_route_id(plan)
    plan.planner_reason = _planner_reason(plan)
    plan.planner_evidence = evidence
    return plan


def _resolve_persistent_blocked_check(plan: InstallPlan) -> None:
    """Demote a now-inapplicable generic "Persistent install blocked"
    preflight check in ``plan.checks`` to an informational WARNING.

    F-1 sibling-gap closure (XIL lab unit production-readiness, 2026-05-17).
    The generic preflight (preflight.py:983-987) unconditionally emits a
    "Persistent install blocked" BLOCKER for ANY am2 family. When a
    persistent-lab planner branch has DEFINITIVELY armed the route
    (it set ``plan.method``/``plan.artifact_state`` and is about to
    ``return _finalize_plan(plan)``), that generic blocker no longer
    applies. The blocker-LIST suppression in ``create_install_plan``
    (the ``if check.label == "Persistent install blocked" and (matched
    is None or matched.planner_outcome != "supported"): continue``)
    already keeps it out of ``plan.blockers`` for this state — but the
    check stays a ``Severity.BLOCKER`` in ``plan.checks``, so EVERY
    ``plan.checks``-driven renderer (cli/commands/install.py:2934-2938)
    re-surfaces the stale ``BLOCKER: Persistent install blocked — 0x3``
    that the live lab unit dry-run kept showing despite ``plan.blockers``
    being empty.

    Mirrors the in-codebase ``accept_degraded_hardware`` precedent
    (``create_install_plan`` rebuilds ``plan.checks`` swapping a
    BLOCKER ``PreflightCheck`` for a downgraded one): swap ONLY the one
    ``Persistent install blocked`` BLOCKER for an informational WARNING
    so ``plan.checks`` is consistent with the already-suppressed
    ``plan.blockers``.

    ADDITIVE + FAIL-CLOSED: called ONLY from inside a persistent-lab
    branch that has already passed every gate (operator accept-flag +
    restore_verified + root-ssh + consistent slot) and set
    ``plan.method = TARGET_SYSUPGRADE``. If a branch never fires (any
    gate false) this is never called and the BLOCKER stays authoritative
    in ``plan.checks``. No write/flash/safety/Gate-8a/corruption-guarantee
    is affected — this only reconciles a display-state inconsistency.
    """
    resolved = []
    for c in plan.checks:
        if c.severity == Severity.BLOCKER and c.label == "Persistent install blocked":
            resolved.append(
                PreflightCheck(
                    severity=Severity.WARNING,
                    label="Persistent install supported (route ARMED)",
                    detail=(
                        "A supported persistent-lab route is armed for this "
                        "exact miner (restore-verified + accepted lab gate + "
                        "root SSH + consistent slot); the generic AM2 "
                        "persistent-blocked preflight no longer applies. "
                        f"Original: {c.detail}"
                    ),
                )
            )
        else:
            resolved.append(c)
    plan.checks = resolved


def _is_supported_destructive_plan(plan: InstallPlan) -> bool:
    if plan.execution_mode == "runtime_only" or plan.method is None:
        return False
    matched = _matched_install_support_fact(plan)
    return bool(matched is not None and matched.planner_outcome == "supported")


def _has_supported_persistent_route(plan: InstallPlan) -> bool:
    if plan.execution_mode == "runtime_only":
        return False
    matched = _matched_install_support_fact(plan)
    return bool(matched is not None and matched.planner_outcome == "supported")


def _unsigned_lab_override_applies(plan: InstallPlan) -> bool:
    """Return whether the operator flag accompanies the exact lab contract."""

    return bool(
        getattr(plan, "_accept_unsigned_package_lab_only", False)
        and getattr(plan, "_package_unsigned_lab_eligible", False)
        and getattr(plan, "_package_signature_status", "") == "unsigned"
    )


def _apply_package_signature_gate(plan: InstallPlan) -> None:
    """Require verified package signatures for supported destructive plans."""
    sig_status = getattr(plan, "_package_signature_status", "")
    if sig_status == "signed":
        return
    if not _has_supported_persistent_route(plan):
        return
    if not sig_status and plan.method in (
        InstallMethod.STOCK_PHASE1,
        InstallMethod.STOCK_PHASE2,
    ):
        return

    if not sig_status:
        _add_unique(plan.planner_evidence, "package_signature:missing")
        _add_unique(
            plan.blockers,
            "Target sysupgrade persistent install requires a firmware "
            "package so the signed release manifest can be verified.",
        )
        return

    _add_unique(plan.planner_evidence, f"package_signature:{sig_status}")
    if _unsigned_lab_override_applies(plan):
        _add_unique(plan.planner_evidence, f"package_signature:{sig_status}:lab-override")
        return

    if sig_status == "unsigned":
        if getattr(plan, "_package_unsigned_lab_eligible", False):
            blocker = (
                "Exact unsigned-lab/v1 firmware package requires "
                "--accept-unsigned-package-lab-only for lab validation."
            )
        else:
            blocker = (
                "Unsigned legacy or authority-profile firmware cannot use the "
                "lab override; use an exact structurally verified "
                "dcentos.sysupgrade-unsigned-lab/v1 package or re-build with "
                "a release signing key."
            )
    elif sig_status == "invalid":
        blocker = (
            "Firmware package signature is INVALID — package may be tampered. "
            "The unsigned-lab override never authorizes an invalid signature."
        )
    else:
        blocker = (
            "Firmware package signature is unverifiable. Production destructive "
            "install requires signature_status=signed; re-build with a release "
            "signing key and include the matching verifier key. The unsigned-lab "
            "override never authorizes an unverifiable signature."
        )
    _add_unique(plan.blockers, blocker)


_DESTRUCTIVE_INSTALL_METHODS = frozenset(
    {
        InstallMethod.SYSUPGRADE,
        InstallMethod.UBI_REPLACE,
        InstallMethod.UBI_CREATE,
        InstallMethod.UBI_CREATE_INACTIVE,
        InstallMethod.AMLOGIC_ROOTFS_WINDOW,
        InstallMethod.STOCK_PHASE1,
        InstallMethod.STOCK_PHASE2,
        InstallMethod.TARGET_SYSUPGRADE,
        InstallMethod.S9_STOCK95_SYSUPGRADE,
        InstallMethod.AM2_FIRST_INSTALL,
        InstallMethod.AM2_STOCK8_FIRST_INSTALL,
    }
)


def _apply_package_board_mismatch_override_gate(plan: InstallPlan) -> None:
    """Keep board-mismatch override diagnostic-only for destructive routes."""
    if not getattr(plan, "_package_board_mismatch_override", False):
        return
    _add_unique(plan.planner_evidence, "package_board_mismatch:override")
    if plan.execution_mode == "runtime_only" or plan.method is None:
        return
    if plan.method not in _DESTRUCTIVE_INSTALL_METHODS:
        return
    _add_unique(
        plan.blockers,
        "Package board mismatch override is diagnostic-only for destructive "
        "installs. Refusing to write NAND with a package whose manifest board "
        "identity does not match the detected miner; use a matching signed "
        "artifact or rebuild the package for this board.",
    )


def _selected_install_rail(plan: InstallPlan) -> str:
    if plan.method is None:
        return ""
    return _INSTALL_METHOD_RAIL.get(plan.method, "")


def _install_rail_result_for_plan(plan: InstallPlan) -> object | None:
    if (plan.source_firmware or "") != "stock":
        return None

    from dcent_toolbox.preflight.sig_bypass import classify_sig_bypass

    state = plan.miner_state
    board_family = _canonical_board_family(plan.board_family)
    board_class = _INSTALL_RAIL_BOARD_CLASS_BY_FAMILY.get(board_family)
    model = (
        getattr(state, "model", "")
        or getattr(plan.identity, "model", "")
        or getattr(plan.miner, "model", "")
    )
    fw_string = getattr(state, "firmware_version", "") or getattr(
        plan.miner.platform, "firmware_variant", ""
    )

    return classify_sig_bypass(
        board_class,
        model,
        fw_string=fw_string,
    )


def _apply_install_rail_gate(plan: InstallPlan) -> None:
    """Hard-gate stock destructive plans on the binary-confirmed rail table."""
    if not _is_supported_destructive_plan(plan):
        return

    result = _install_rail_result_for_plan(plan)
    if result is None:
        return

    verdict = getattr(getattr(result, "verdict", None), "value", getattr(result, "verdict", ""))
    selected_rail = _selected_install_rail(plan)
    target_rail = getattr(result, "target_rail", "") or getattr(result, "install_rail", "")
    row = getattr(result, "matched_row", None)
    row_text = f" table row {row}" if row else " conservative default"

    _add_unique(plan.planner_evidence, f"install_rail:{verdict}")
    if target_rail:
        _add_unique(plan.planner_evidence, f"install_rail_target:{target_rail}")
    if selected_rail:
        _add_unique(plan.planner_evidence, f"install_rail_selected:{selected_rail}")

    if verdict == "RSA_WALL":
        _add_unique(
            plan.blockers,
            (
                "Install rail blocked: RSA_WALL from the binary-confirmed "
                f"install-rail table ({row_text}). No persistent stock-rail "
                "bypass is known for this target; refusing destructive install. "
                f"Route={plan.route_id}, method={plan.method.value if plan.method else 'none'}, "
                f"rail={target_rail or 'n/a'}. {getattr(result, 'citation', '')}"
            ),
        )
    elif verdict == "UNKNOWN_NEEDS_HARDWARE":
        _add_unique(
            plan.blockers,
            (
                "Install rail blocked: UNKNOWN_NEEDS_HARDWARE from the "
                f"binary-confirmed install-rail table ({row_text}). Refusing "
                "destructive install until board class, model, and firmware build "
                "date place the target in a known flashability row. "
                f"Route={plan.route_id}, method={plan.method.value if plan.method else 'none'}. "
                f"{getattr(result, 'citation', '')}"
            ),
        )
    elif verdict == "RAIL_SHIFT" and target_rail and selected_rail != target_rail:
        _add_unique(
            plan.blockers,
            (
                "Install rail mismatch: classifier redirects this stock target "
                f"to {target_rail} ({row_text}), but the selected plan method "
                f"{plan.method.value if plan.method else 'none'} uses "
                f"{selected_rail or 'unknown'}. Refusing destructive install; "
                "use the redirected rail instead. "
                f"{getattr(result, 'citation', '')}"
            ),
        )


def _plan_committed_guarded_amlogic_route(plan: InstallPlan) -> bool:
    """True when the planner COMMITTED to the guarded Amlogic rootfs-window
    route with restore-verified evidence for this exact unit.

    This is the condition under which ``first_install_write_block`` skips
    its unstamped S19-lane SKU heuristic (see that function's docstring):
    the planner only sets ``method=AMLOGIC_ROOTFS_WINDOW`` AFTER the
    product-family + restore-verified-artifact + root-SSH gates passed, and
    ``execute_install`` re-validates every one of those gates (plus the
    payload window + package-board contract) after the write-block point.
    An ambiguous marketing-S21 unit never satisfies this (the planner
    refuses to commit a method), so it stays write-blocked.
    """

    if plan.method in (
        InstallMethod.AMLOGIC_7MTD_NVDATA_UBIFS,
        InstallMethod.CV1835_NVDATA_OVERLAY,
    ):
        return True
    if not (
        plan.method == InstallMethod.AMLOGIC_ROOTFS_WINDOW
        and plan.artifact_state == "restore_verified"
    ):
        return False
    matched = _matched_install_support_fact(plan)
    return (
        matched is not None
        and matched.planner_outcome == "supported"
        and matched.install_method == InstallMethod.AMLOGIC_ROOTFS_WINDOW.value
    )


def _s19k_track1_runtime_detected(plan: InstallPlan) -> bool:
    """True when this plan is the Braiins S19k AML Track1 /tmp lane."""

    from dcent_toolbox.core.s19k_honesty import (
        TRACK1_ALIAS,
        TRACK1_CANONICAL_ROUTE,
        is_s19k_board_target,
        s19k_track_for_firmware,
    )

    override = str(getattr(plan, "_route_id_override", "") or "")
    if override in {TRACK1_CANONICAL_ROUTE, TRACK1_ALIAS}:
        return True
    if (plan.s19k_aml_install or {}).get("track") == "track1_braiins":
        return True
    firmware = plan.source_firmware or str(
        getattr(plan.miner.firmware, "value", plan.miner.firmware) or ""
    )
    target = plan.board_target or str(getattr(plan.miner.platform, "board_target", "") or "")
    return is_s19k_board_target(target) and s19k_track_for_firmware(firmware) == "track1_braiins"


def _am2_s19pro_designed_route_detected(plan: InstallPlan) -> bool:
    """True when this plan is one of the two DESIGNED am2-s19pro
    non-first-install routes at EXECUTION time.

    Executor-side counterpart of the planning-layer exemption
    (``_am2_s19pro_designed_route_context``, brief 3 + C1 F1, 2026-09-15):
    ``execute_install`` / ``resume_install`` re-run
    ``first_install_write_block`` with only the S19k Track1 carve-out, so
    both designed am2-s19pro routes planned green and then died at
    execution on the stock-first-install SKU heuristic. This detector
    recognizes EXACTLY the structured shapes the planning layer admits —
    never more:

    (i) the registered runtime-only lane: a runtime-only plan (no method,
        resolved binary staged to ``/tmp``) for which the REGISTERED
        ``braiinsos-am2-s19pro-runtime`` fact itself resolves
        (``_am2_s19pro_runtime_lane_matched``). Never authorizes a write.
    (ii) the COMMITTED DCENT_OS→DCENT_OS persistent-lab refresh: the
        planner's gated branch only sets ``method=TARGET_SYSUPGRADE``
        after restore-verified evidence, signed-package identity
        (``package_archive_sha256``, bound from the exact validated
        archive), and the determinable-consistent active slot all passed,
        and the registered supported fact
        (``dcentos-am2-s19pro-zynq-persistent-lab``) must resolve — its
        match subsumes ``--accept-am2-persistent-lab`` +
        ``--i-have-recovery`` + root SSH + ``restore_verified``. The
        executor still re-validates package identity, the central
        restore-verified gate, and the source/live-route guards AFTER
        this point (mirroring ``_plan_committed_guarded_amlogic_route``).

    Every other shape returns False and keeps the
    ``first_install_write_block`` refusal — fail-closed default.
    """

    if _canonical_board_target(plan.board_target) != "am2-s19pro":
        return False
    if (
        plan.execution_mode == "runtime_only"
        and plan.method is None
        and bool(plan.runtime_binary_path)
        and _am2_s19pro_runtime_lane_matched(plan)
    ):
        return True
    if plan.method != InstallMethod.TARGET_SYSUPGRADE:
        return False
    if plan.source_firmware != "dcentos":
        return False
    matched = _matched_install_support_fact(plan)
    slot = plan.active_slot
    slot_consistent = bool(slot) and not (
        plan.ubi_mtd_num
        and (
            (slot == "1" and plan.ubi_mtd_num != "7")
            or (slot == "2" and plan.ubi_mtd_num != "8")
        )
    )
    return bool(
        matched is not None
        and matched.route_id == "dcentos-am2-s19pro-zynq-persistent-lab"
        and matched.planner_outcome == "supported"
        and matched.install_method == InstallMethod.TARGET_SYSUPGRADE.value
        and plan.artifact_state == "restore_verified"
        and bool(plan.package_archive_sha256)
        and slot_consistent
    )


def _detect_ssh_already_authenticated(plan: InstallPlan) -> bool:
    miner = plan.miner
    if miner.credentials:
        return True
    caps = getattr(miner.platform, "capabilities", ()) or ()
    if "auth-ssh" in caps:
        return True
    evidence = getattr(miner.platform, "evidence", ()) or ()
    return any(str(item).startswith("ssh:") and "@" in str(item) for item in evidence)


def _apply_s19k_track1_runtime_honesty(plan: InstallPlan) -> None:
    """Name Track1 as runtime-only. Do not treat stock first-install refuse
    or a second planner SSH miss as an evidence-gap after detect already
    authenticated. Never authorizes a write.
    """

    if not _s19k_track1_runtime_detected(plan):
        return
    plan.execution_mode = "runtime_only"
    if plan.deployment_state != DeploymentState.RUNTIME_ONLY:
        plan.deployment_state = DeploymentState.RUNTIME_ONLY
        if not plan.deployment_guidance:
            plan.deployment_guidance = (
                "Persistent install is blocked. Track1 Braiins /tmp is lab tryable_beta only."
            )
    _add_unique(plan.planner_evidence, "s19k:track1-runtime-honesty")
    from dcent_toolbox.core.s19k_track1_runtime import (
        locate_s19k_track1_runtime_binary,
        locate_s19k_track1_runtime_config,
    )

    located_bin = locate_s19k_track1_runtime_binary(
        Path(plan.runtime_binary_path) if plan.runtime_binary_path else None
    )
    located_cfg = locate_s19k_track1_runtime_config(
        Path(plan.runtime_config_local) if plan.runtime_config_local else None
    )
    if located_bin is not None:
        plan.runtime_binary_path = str(located_bin)
        _add_unique(plan.available_capabilities, "runtime-install")
        _add_unique(plan.planner_evidence, "s19k:track1-armhf-binary")
    if located_cfg is not None:
        plan.runtime_config_local = str(located_cfg)
        _add_unique(plan.planner_evidence, "s19k:track1-mining-off-config")
    plan.runtime_profile = "amlogic-s19k-track1"
    detect_authed = _detect_ssh_already_authenticated(plan)
    if detect_authed:
        _add_unique(plan.available_capabilities, "auth-ssh")
        _add_unique(plan.planner_evidence, "ssh:detect-authenticated")
    kept: list[str] = []
    for blocker in plan.blockers:
        low = blocker.lower()
        if "first_install status=" in low:
            _add_unique(plan.planner_evidence, "first_install:refused-not-track1-blocker")
            continue
        if "customer_writable=false refuses" in low:
            continue
        if "credentials were rejected" in low and detect_authed:
            _add_unique(plan.planner_evidence, "ssh:planner-session-unavailable")
            plan.planner_evidence = [
                item
                for item in plan.planner_evidence
                if item not in {"ssh:auth-rejected", "route:ssh-evidence-gap"}
            ]
            continue
        # Persistent-flash / empty-slot EEPROM gates do not apply to a
        # mining-off /tmp dashboard. 0x51/0x52 on lab unit are BHB56 headers;
        # 0x50 XX is an empty slot, not a reason to refuse Track1 stage.
        if "eeprom" in low and "untrusted header" in low:
            _add_unique(plan.planner_evidence, "preflight:eeprom-ignored-track1-tmp")
            continue
        if "missing nand tools" in low or "persistent install blocked" in low:
            _add_unique(plan.planner_evidence, "preflight:nand-ignored-track1-tmp")
            continue
        kept.append(blocker)
    plan.blockers = kept


def _policy_row_for_plan(plan: InstallPlan, *, strict: bool = False) -> Any:
    try:
        rows = load_enablement_matrix()
        # Package equivalence must not erase an existing detected model's policy.
        exact = policy_for((plan.board_target or "").strip().lower(), rows)
        if exact is not None:
            return exact
        target = _canonical_board_target(plan.board_target)
        if not target or target == "unknown":
            return None
        return policy_for(_POLICY_TARGET_ALIASES.get(target, target), rows)
    except EnablementMatrixError:
        if strict:
            raise
        return None


def _persistent_policy_block(plan: InstallPlan, *, executing: bool = False) -> str:
    if plan.execution_mode == "runtime_only" or plan.method not in _DESTRUCTIVE_INSTALL_METHODS:
        return ""
    try:
        row = _policy_row_for_plan(plan, strict=True)
    except EnablementMatrixError:
        return "Exact target policy: enablement policy is unavailable for persistent installation."
    if row is None or row.install_authorization != "denied":
        return ""
    # A family-level package alias cannot confer authority on a sibling.
    # Only the exact board, proven method and installable artifact can reach
    # the acknowledgement path. The executor independently checks its receipt.
    fact = _matched_install_support_fact(plan)
    if (row.artifact_kind == "sysupgrade" and fact is not None
            and row.board_target in _policy_targets_for_fact(fact)
            and fact.install_method == plan.method.value and fact.planner_outcome == "supported"
            and install_fact_is_risk_gated(fact)):
        warning = plan.risk_warning
        if not executing or (warning and warning.acknowledged and warning.acknowledgement_required
                             and warning.route_id == fact.route_id and warning.board_target == row.board_target):
            return ""
        from dcent_toolbox.core.install_risk import warning_for_row

        return warning_for_row(row, route_id=fact.route_id).blocker_text()
    guidance = " Its separate SD workflow remains available." if row.external_media_write_allowed else ""
    return (
        f"Exact target policy: persistent installation is not enabled for {row.board_target}."
        + guidance
    )


def _apply_persistent_policy_gate(plan: InstallPlan) -> None:
    plan.blockers[:] = [item for item in plan.blockers if not item.startswith("Exact target policy:")]
    blocker = _persistent_policy_block(plan)
    if blocker:
        _add_unique(plan.blockers, blocker)


def _apply_install_risk_gate(plan: InstallPlan) -> None:
    """Warn + acknowledge for maturity-tier policy (operator policy 2026-10-06).

    * Matched route admitted only behind its maturity tier -> attach a
      ``risk_warning`` that requires acknowledgement; without
      ``plan.accept_risk`` add exactly one acknowledgement blocker whose text
      says how to proceed.
    * Any other plan on a Lab-preview / Developer-preview target -> attach an
      informational warning (no extra acknowledgement: the route's own lab
      flags and the ``--yes`` confirmation already cover it).

    Idempotent; never touches integrity, identity, or hardware-safety gates.
    """
    from dcent_toolbox.core.install_risk import (
        ACK_METHOD_FLAG,
        RISK_ACK_BLOCKER_PREFIX,
        requires_acknowledgement,
        warning_for_row,
    )

    plan.blockers[:] = [
        blocker for blocker in plan.blockers if not blocker.startswith(RISK_ACK_BLOCKER_PREFIX)
    ]
    matched = _matched_install_support_fact(plan)
    if (
        matched is not None
        and install_fact_is_risk_gated(matched)
        # Only an executable lane is worth acknowledging: asking for an
        # acknowledgement that would still end in an evidence gap is a
        # refusal wearing a warning's clothes.
        and matched.planner_outcome in ("supported", "runtime-only")
    ):
        try:
            rows = load_enablement_matrix()
        except EnablementMatrixError:
            rows = ()
        policies = [policy_for(target, rows) for target in _policy_targets_for_fact(matched)]
        row = next(
            (
                policy
                for policy in policies
                if policy is not None
                and (
                    requires_acknowledgement(policy.install_authorization)
                    or not policy.public_beta_install
                )
            ),
            None,
        )
        if row is not None:
            tier = row.install_authorization
            if not requires_acknowledgement(tier):
                # Public-beta row whose first-install promotion is pending.
                tier = "lab_only"
            warning = warning_for_row(row, route_id=matched.route_id, tier=tier)
            if plan.accept_risk:
                plan.risk_warning = warning.acknowledge(ACK_METHOD_FLAG)
                _add_unique(plan.planner_evidence, "risk:acknowledged")
            else:
                plan.risk_warning = warning
                _add_unique(plan.blockers, warning.blocker_text())
                _add_unique(plan.planner_evidence, "risk:acknowledgement-required")
            return
    row = _policy_row_for_plan(plan)
    if row is not None and requires_acknowledgement(row.install_authorization):
        warning = warning_for_row(
            row, route_id=matched.route_id if matched is not None else ""
        )
        plan.risk_warning = replace(warning, acknowledgement_required=False)
    else:
        plan.risk_warning = None


def acknowledge_plan_risk(plan: InstallPlan, method: str) -> InstallPlan:
    """Record an operator acknowledgement (e.g. the TTY prompt) on a plan.

    Removes only the acknowledgement blocker; every other blocker stays.
    """
    from dcent_toolbox.core.install_risk import RISK_ACK_BLOCKER_PREFIX

    warning = plan.risk_warning
    if warning is None or not warning.pending:
        return plan
    plan.accept_risk = True
    plan.risk_warning = warning.acknowledge(method)
    plan.blockers[:] = [
        blocker for blocker in plan.blockers if not blocker.startswith(RISK_ACK_BLOCKER_PREFIX)
    ]
    plan.planner_evidence = [
        item for item in plan.planner_evidence if item != "risk:acknowledgement-required"
    ]
    _add_unique(plan.planner_evidence, "risk:acknowledged")
    plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
        _runtime_action(plan)
    )
    plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
    plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
        _guarded_action(plan)
    )
    return _refresh_planner_metadata(plan)


def plan_risk_ack_pending(plan: InstallPlan) -> bool:
    warning = getattr(plan, "risk_warning", None)
    return bool(warning is not None and warning.pending)


def _finalize_plan(plan: InstallPlan) -> InstallPlan:
    from dcent_toolbox.core.crash_cut_consent import TARGETS
    if plan.board_target in TARGETS:
        _add_unique(plan.warnings, f"After installation, check the running image's crash-cut status with "
                    f"dcent fleet rail --device {plan.miner.ip} --plan. A gap requires --accept-crash-cut-gap "
                    "for that device, revision, owner, route and image before mining.")
    if plan.board_family == "amlogic" and plan.artifact_state != "restore_verified":
        for step in amlogic_recovery_steps():
            _add_unique(plan.warnings, step.replace("<ip>", plan.miner.ip))
    _apply_s19k_track1_runtime_honesty(plan)
    _apply_persistent_policy_gate(plan)
    _apply_package_signature_gate(plan)
    _apply_package_board_mismatch_override_gate(plan)
    _apply_install_rail_gate(plan)
    _apply_route_override_compatibility_gate(plan)
    _apply_install_risk_gate(plan)
    plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
        _runtime_action(plan)
    )
    plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
    plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
        _guarded_action(plan)
    )
    plan = _refresh_planner_metadata(plan)
    if plan.assumed_origin and plan.origin_risk_accepted and not plan.is_blocked:
        plan._origin_binding = _origin_binding(plan, plan.miner)
    return plan


def _origin_binding(plan: InstallPlan, miner: Miner) -> tuple:
    return (
        miner.ip, miner.mac, miner.firmware.value, tuple(sorted(miner.origin_observations.items())),
        plan.source_firmware, plan.assumed_origin, plan.route_id, plan.method,
        plan.board_target, plan.package_archive_sha256, plan.package_rootfs_sha256,
        plan.package_kernel_sha256, plan.package_fpga_sha256, plan.artifact_dir,
        tuple(sorted(plan.origin_observations.items())),
    )


async def _origin_execution_error(plan, miner, package, password) -> str:
    from dcent_toolbox.core.vendor_origin import destructive_origin_error

    if miner.ip != plan.miner.ip:
        return "Target changed since planning. Replan before writing."
    observed = {**plan.origin_observations, **miner.origin_observations, "detector": miner.firmware.value,
                "planned route": plan.source_firmware}
    error = destructive_origin_error(observed, plan.source_firmware, plan.assumed_origin,
                                     plan.origin_risk_accepted, board_target=plan.board_target)
    if error:
        return error
    if plan.assumed_origin:
        if plan._origin_binding != _origin_binding(plan, miner):
            return "Target, origin or route changed since origin confirmation. Replan before writing."
        package_error = _install_package_identity_error(plan, package)
        if package_error:
            return package_error
        # Consent covers the observations presented to the operator. Re-read the
        # source and physical identity on the target before a fresh write or resume.
        from dcent_toolbox.core.detector import detect_firmware
        from dcent_toolbox.core.preflight import gather_miner_state
        from dcent_toolbox.core.vendor_origin import origin_reading_from_gather_state, origin_reading_from_miner

        fresh = await detect_firmware(Miner(ip=miner.ip), password=password or None)
        state = await gather_miner_state(fresh, password=password or None)
        if state is None or plan.miner_state is None:
            return "Cannot confirm the target and origin again. Replan before writing."
        observations = {**fresh.origin_observations, "detector": origin_reading_from_miner(fresh).origin,
                        "gather": origin_reading_from_gather_state(state).origin, **state.origin_markers}
        if (observations != plan.origin_observations or state.mac != plan.miner_state.mac
                or detect_board_target(state) != plan.board_target
                or state.mtd_lines != plan.miner_state.mtd_lines):
            return "Target, origin or layout changed since origin confirmation. Replan before writing."
    return ""


def _persistent_planner_state(plan: InstallPlan) -> tuple[str, str]:
    """Normalize persistent-planning readiness across board families."""
    if plan.deployment_state == DeploymentState.SAFE_TO_DEPLOY:
        return "persistent_supported", "Persistent install is supported on this validated target."

    if plan.board_family == "am2":
        # F-1 sibling-gap closure (XIL lab unit production-readiness,
        # 2026-05-17): the am2 branch had a `restore_verified` HOLE — it
        # only handled the two weaker am2 tiers and otherwise fell
        # through to `persistent_blocked`. The amlogic branch below has
        # the exact analog (`restore_verified` -> `persistent_lab_eligible`,
        # the strictly-strongest tier). This is the SAME am2-vs-amlogic
        # mirror-defect class F-1 itself was about: `b694ed11` fixed the
        # PRODUCER side (capture_am2_lab_evidence writing restore_manifest)
        # and the F-1 planner branch CONSUMES `restore_verified`, but this
        # readiness normaliser never gained the matching am2 case — so a
        # genuinely restore-verified am2 unit (the F-1 planner branch
        # already emitted TARGET_SYSUPGRADE / planner_outcome==supported)
        # still reported `persistent_blocked` here. Mirror the amlogic
        # `restore_verified` tier VERBATIM-structurally so the readiness
        # state matches the (already-supported) planner outcome.
        # ADDITIVE + FAIL-CLOSED: only the genuine `restore_verified`
        # terminal state (produced solely by the full operator/hardware
        # baseline+rollback+restore chain via inspect_am2_artifact_state)
        # promotes; every weaker/absent state still hits the unchanged
        # `persistent_blocked` returns below — no existing return changed.
        if plan.artifact_state == "restore_verified":
            return (
                "persistent_lab_eligible",
                "Lab-only persistent planning is eligible on this exact miner and restore has been verified. General persistent install remains blocked.",
            )
        if plan.artifact_state == "baseline_and_rollback_verified":
            return (
                "persistent_lab_candidate_guarded",
                "Matching baseline and rollback evidence exists for this exact miner. This supports SD boot and recovery validation only. Persistent NAND install/execution remains blocked.",
            )
        if plan.artifact_state == "baseline_and_rollback_unverified":
            return (
                "persistent_blocked",
                "Baseline and rollback manifests exist, but rollback proof is missing or failed verification. Persistent NAND install/execution remains blocked.",
            )
        return (
            "persistent_blocked",
            "AM2 recovery evidence is not yet complete. Capture both baseline and rollback evidence for this exact miner first. Persistent NAND install/execution remains blocked.",
        )

    if plan.board_family == "amlogic":
        if plan.artifact_state == "backup_captured":
            return (
                "persistent_lab_candidate_guarded",
                "Lab-only persistent planning is candidate-ready on this exact miner because a matching backup artifact exists. Restore is not yet proven. General persistent install remains blocked.",
            )
        if plan.artifact_state == "write_readback_verified":
            return (
                "persistent_lab_candidate_guarded",
                "Lab-only persistent planning is candidate-ready on this exact miner because candidate write/readback matched. Restore is not yet proven. General persistent install remains blocked.",
            )
        if plan.artifact_state == "restore_verified":
            return (
                "persistent_lab_eligible",
                "Lab-only persistent planning is eligible on this exact miner and restore has been verified. General persistent install remains blocked.",
            )
        return (
            "persistent_blocked",
            "Lab-only persistent planning is not yet eligible. Capture and verify a matching Amlogic artifact set first. General persistent install remains blocked.",
        )

    return "persistent_blocked", "Persistent install is not available for this target."


def _guarded_action(plan: InstallPlan) -> tuple[str, str, str]:
    """Describe whether a guarded destructive lab action exists for this plan."""
    if plan.board_family in ("am2", "amlogic") and not _plan_has_ssh_access(plan):
        return (
            "unavailable",
            "SSH access is required before any guarded persistent lab action can be planned for this target.",
            "",
        )

    if plan.board_family == "amlogic":
        if plan.persistent_planner_state == "persistent_lab_eligible":
            if "root-ssh" not in plan.available_capabilities:
                return (
                    "locked",
                    "Guarded persistent lab write is locked until root SSH is available for this exact miner.",
                    "",
                )
            artifact_arg = plan.artifact_dir or "<dir>"
            if plan.method == InstallMethod.AMLOGIC_ROOTFS_WINDOW:
                # The VNish-on-Amlogic rootfs-window route also needs
                # the explicit --accept-vnish-aml-rootfs-window flag.
                # Surface it in the rendered command so operators see
                # the full required invocation in `dcent install --dry-run`.
                extra_flag = ""
                if plan.route_id == "amlogic-vnish-rootfs_window_lab":
                    extra_flag = " --accept-vnish-aml-rootfs-window"
                command = (
                    f"dcent install {plan.miner.ip} -f <firmware> "
                    f"--artifact-dir {artifact_arg}{extra_flag} --yes"
                )
            else:
                command = (
                    f"dcent backup amlogic-write {plan.miner.ip} --image <uimage_rootfs.bin> "
                    f"--artifact-dir {artifact_arg} --lab-only --i-have-recovery --persistent-lab"
                )
            return (
                "available",
                "Guarded persistent lab write is available because restore has been verified for this exact miner/artifact set and root SSH is present.",
                command,
            )
        return (
            "locked",
            "Guarded persistent lab write is locked until restore is verified for this exact miner/artifact set.",
            "",
        )

    if plan.board_family == "am2":
        artifact_arg = plan.artifact_dir or "<dir>"
        command = (
            f"dcent install {plan.miner.ip} -f <signed-sysupgrade.tar> "
            f"--artifact-dir {artifact_arg} --accept-am2-persistent-lab "
            f"--i-have-recovery --yes"
        )
        if plan.artifact_state == "restore_verified":
            if not getattr(plan, "am2_recovery_staged", False):
                return (
                    "locked",
                    "AM2 restore plus full-NAND backup evidence is verified. Persistent lab install remains locked until serial/SD recovery is staged and --i-have-recovery is set.",
                    command,
                )
            sig_status = getattr(plan, "_package_signature_status", "")
            if sig_status != "signed":
                return (
                    "locked",
                    "AM2 restore plus full-NAND backup evidence is verified. Persistent lab install remains locked until a signed sysupgrade package is supplied.",
                    command,
                )
            if plan.method == InstallMethod.TARGET_SYSUPGRADE and _am2_persistent_gate_satisfied(plan):
                return (
                    "available",
                    "AM2 persistent lab install is available because restore has been verified, full-NAND backup/readback evidence is present, root SSH is available, and the operator lab gate is accepted. The writer uses the inactive dual-slot target_sysupgrade route; recovery still requires staged serial/SD access before power-cycle.",
                    command,
                )
            return (
                "locked",
                "AM2 restore plus full-NAND backup evidence is verified. Persistent lab install remains locked until a signed sysupgrade package is supplied and --accept-am2-persistent-lab is set.",
                command,
            )
        if plan.artifact_state in (
            "baseline_only",
            "baseline_and_rollback_verified",
            "baseline_and_rollback_unverified",
        ):
            return (
                "locked",
                "AM2 persistent lab install is locked until full-NAND backup/readback plus rollback and restore-verify evidence exist for this exact miner.",
                f"dcent backup prepare-am2-persistent-lab {plan.miner.ip} --artifact-dir {artifact_arg}",
            )
        return (
            "locked",
            "AM2 persistent lab install is locked until exact-miner baseline and full-NAND backup/readback evidence are captured.",
            f"dcent backup prepare-am2-persistent-lab {plan.miner.ip} [--artifact-dir <dir>]",
        )

    return ("n/a", "No separate guarded persistent lab action applies to this target.", "")


def _runtime_action(plan: InstallPlan) -> tuple[str, str, str]:
    """Describe the next runtime-only action for this plan."""
    matched = _matched_install_support_fact(plan)
    artifact_arg = f" --artifact-dir {plan.artifact_dir}" if plan.artifact_dir else ""
    command = (
        f"dcent install {plan.miner.ip} --runtime-only --runtime-binary <path/to/dcentrald>"
        f" [--runtime-config <config.toml>]{artifact_arg}"
    )
    if plan.board_target in {"am2-s19pro", "am2-s19jpro-zynq"}:
        guidance = (
            "Runtime validation can be run now. Persistent flash is a "
            "separate guarded lab route that requires restore-verified "
            "evidence and --accept-am2-persistent-lab --i-have-recovery."
        )
    else:
        guidance = "Runtime validation can be run now. Persistent install remains blocked."
    if _is_xil_quiet_runtime(plan):
        command = (
            f"dcent install {plan.miner.ip} --runtime-only --runtime-binary <path/to/dcentrald> "
            f"--runtime-config projects/dcentos/dcentrald/configs/dcentrald_s19jpro_xil.toml{artifact_arg}"
        )
        guidance = (
            "XIL runtime validation can be run only through the quiet handoff path: "
            "stage xil_fan_guard.sh, xil_prepare_dcentos_quiet.sh, and xil_quiet_stop.sh, "
            "stop bosminer through the prepare script, then launch dcentrald --s19j-hybrid. "
            "Persistent flash is a separate guarded lab route behind "
            "restore-verified evidence and --accept-am2-persistent-lab "
            "--i-have-recovery."
        )

    if plan.execution_mode == "runtime_only" and not plan.is_blocked:
        return (
            "available",
            guidance,
            command,
        )

    if (
        matched is not None
        and matched.planner_outcome == "runtime-only"
        and plan.deployment_state == DeploymentState.RUNTIME_ONLY
        and not plan.is_blocked
    ):
        return (
            "available",
            guidance,
            command,
        )

    if plan.deployment_state == DeploymentState.RUNTIME_ONLY and matched is None:
        return (
            "unavailable",
            "Runtime-only is not yet repo-backed for this exact target.",
            "",
        )

    if plan.deployment_state == DeploymentState.BLOCKED and plan.board_family in ("am2", "amlogic"):
        return (
            "locked",
            "Prepare exact-miner lab artifacts first, then use the runtime-only path.",
            command,
        )

    return ("unavailable", "Runtime-only is not the primary next action for this target.", "")


def _lab_action(plan: InstallPlan) -> tuple[str, str, str]:
    """Describe the next guarded lab action that is not a persistent NAND write."""
    artifact_arg = plan.artifact_dir or "<dir>"

    if plan.board_family in ("am2", "amlogic") and not _plan_has_ssh_access(plan):
        return (
            "unavailable",
            "SSH access is required before any guarded lab action can be planned for this target.",
            "",
        )

    if plan.board_family == "am2":
        if plan.artifact_state in ("baseline_only", "baseline_and_rollback_verified"):
            command = f"dcent sdcard am2-drill {plan.miner.ip} --artifact-dir {artifact_arg} [--runtime-config <config.toml>]"
            return (
                "available",
                "AM2 SD/recovery drill is available. This keeps NAND untouched and is the primary guarded AM2 lab action.",
                command,
            )
        if plan.artifact_state == "baseline_and_rollback_unverified":
            return (
                "locked",
                "AM2 rollback evidence exists but is not machine-verified yet. Re-capture rollback evidence on this exact miner before the next SD/recovery drill.",
                f"dcent backup rollback {plan.miner.ip} --artifact-dir {artifact_arg}",
            )
        return (
            "locked",
            "Capture baseline evidence for this exact miner before running the AM2 SD/recovery drill.",
            f"dcent backup prepare-lab {plan.miner.ip} [--artifact-dir <dir>]",
        )

    if plan.board_family == "amlogic":
        if plan.artifact_state in ("backup_captured", "write_readback_verified"):
            command = f"dcent backup amlogic-restore {plan.miner.ip} --artifact-dir {artifact_arg} --lab-only --i-have-recovery"
            return (
                "available",
                "Amlogic restore drill is available and should be completed before any guarded persistent write is unlocked.",
                command,
            )
        if plan.artifact_state == "restore_verified":
            return (
                "unavailable",
                "Amlogic restore drill is already verified for this exact miner/artifact set.",
                "",
            )
        return (
            "locked",
            "Capture a matching Amlogic backup for this exact miner before any restore drill can proceed.",
            f"dcent backup prepare-lab {plan.miner.ip} [--artifact-dir <dir>]",
        )

    return ("unavailable", "No separate guarded lab action applies to this target.", "")


def downgrade_advisory(
    source_firmware_type: str,
    installed_version: str,
    package_version: str,
) -> str | None:
    """Non-blocking downgrade advisory for `dcent install`, or None.

    Priority-5 (upgrade/rollback reliability). The daemon's browser-OTA path fails
    CLOSED on a downgrade (rollback-attack guard). Operator-driven `dcent install`
    intentionally does NOT block — rolling back to an earlier D-Central image is a
    legitimate operator choice — but a downgrade must be SURFACED so it is never
    silent. Only meaningful for DCENT_OS -> older DCENT_OS: version strings across
    different firmwares (BraiinsOS/LuxOS/VNish/stock) are not comparable, so a
    cross-firmware install never warns. Never fabricate a downgrade claim from an
    unparseable version.
    """
    if source_firmware_type != "dcentos":
        return None
    if not installed_version or not package_version:
        return None
    from dcent_toolbox.core.versions import compare_versions

    try:
        if compare_versions(package_version, installed_version) < 0:
            return (
                f"Downgrade: package DCENT_OS v{package_version} is OLDER than the "
                f"installed v{installed_version}. This is allowed (operator-chosen "
                f"rollback), but note the A/B slot cannot later auto-revert to a "
                f"version newer than what you install."
            )
    except (ValueError, AttributeError, TypeError):
        return None
    return None


async def create_install_plan(
    miner: Miner,
    package: InstallPackage | None,
    password: str = "",
    runtime_binary_path: str = "",
    runtime_config_path: str = "",
    artifact_dir: str = "",
    force_runtime_only: bool = False,
    accept_degraded_hardware: bool = False,
    accept_am2_persistent_beta: bool = False,
    am2_recovery_staged: bool = False,
    accept_bcb100_passthrough_lab: bool = False,
    accept_vnish_aml_rootfs_window: bool = False,
    accept_unsigned_package_lab_only: bool = False,
    accept_retired_target: bool = False,
    route_id_override: str | None = None,
    accept_risk: bool = False,
    assume_origin: str | None = None,
    origin_risk_accepted: bool | None = None,
    am2_first_install_capsule: str = "",
) -> InstallPlan:
    """SSH to miner, gather state, select install method.

    Does NOT write anything — read-only reconnaissance.
    Uses credential cycling to connect.

    When ``route_id_override`` is supplied it pins the planner to a
    specific ``route_id`` from :func:`iter_install_support_facts`. ALL
    safety gates (G5/G6/G7, restore-verified, dsPIC fw=0x86, EEPROM
    denylist, accept-*-lab flags) still apply — pinning a route NEVER
    bypasses them. If the pinned route's safety gates fail, the plan
    returns with explicit "blocked by gate X" blockers, not silent
    route-fallback.
    """
    plan = InstallPlan(miner=miner, method=None, source_firmware="unknown")
    plan.accept_risk = bool(accept_risk)
    plan.assumed_origin = assume_origin
    plan.origin_risk_accepted = accept_risk if origin_risk_accepted is None else origin_risk_accepted
    plan.origin_observations = {**miner.origin_observations, "detector": miner.firmware.value}
    plan.am2_persistent_beta_accepted = bool(accept_am2_persistent_beta)
    plan.am2_recovery_staged = bool(am2_recovery_staged)
    if plan.am2_recovery_staged:
        _add_unique(plan.available_capabilities, "recovery-staged")
    # Deprecated compatibility parameter: the generated enablement policy is
    # authoritative and CV1835 is offline-analysis-only. No flag or environment
    # variable may mint a persistent-install capability.
    plan.bcb100_passthrough_lab_accepted = bool(accept_bcb100_passthrough_lab)
    plan.vnish_aml_rootfs_window_accepted = bool(accept_vnish_aml_rootfs_window)
    # Route request context threaded for the am2-s19pro first-install
    # carve-out (brief 3): _attach_capability_profile runs before route
    # commit, so it can only see the request shape on the plan.
    plan._runtime_binary_request = bool(runtime_binary_path.strip())
    plan._artifact_dir_request = bool(artifact_dir.strip())
    # Phase 1E (2026-05-15) — operator opt-in to accept an unsigned
    # sysupgrade package in a lab context. Read by the package-signing
    # gate below.
    plan._accept_unsigned_package_lab_only = bool(accept_unsigned_package_lab_only)
    if package is not None:
        plan._package_signature_status = package.signature_status
        plan._package_unsigned_lab_eligible = package.is_unsigned_lab_planning_package
        _bind_install_package_identity(plan, package)
    # Explicit route pin from `dcent install --route <key>`. Validated
    # up-front against the registry; an unknown key short-circuits the
    # plan with a `route_override:unknown` blocker before any SSH contact.
    # P0 S19k: resolve additive aliases (braiins-ssh-tmp /
    # stock-bitmain-first-install) without renaming canonical route ids.
    raw_override = (route_id_override or "").strip() or None
    if raw_override:
        try:
            from dcent_toolbox.core.s19k_honesty import resolve_s19k_route_alias

            resolved = resolve_s19k_route_alias(raw_override)
        except Exception:  # noqa: BLE001
            resolved = raw_override
        if resolved != raw_override:
            _add_unique(
                plan.planner_evidence,
                f"route_alias:{raw_override}->{resolved}",
            )
        plan._route_id_override = resolved
    else:
        plan._route_id_override = None
    if plan._route_id_override:
        valid_ids = {f.route_id for f in iter_install_support_facts(accept_risk=True)}
        if plan._route_id_override not in valid_ids:
            plan.blockers.append(
                f"Unknown --route key: {plan._route_id_override!r}. "
                f"Run `dcent install --list-routes` to see the registry."
            )
            _add_unique(plan.planner_evidence, f"route_override:unknown={plan._route_id_override}")
            return _finalize_plan(plan)
        _add_unique(plan.planner_evidence, f"route_override:{plan._route_id_override}")

    # Connect with credential cycling and gather state
    session = None
    try:
        # Check if SSH port is even open before trying credentials
        ssh_open = await _check_ssh_port(miner.ip)
        if not ssh_open:
            return _handle_missing_ssh_access(plan, issue="closed")

        session = await _try_ssh_connect(miner.ip, password)
        if session is None:
            return _handle_missing_ssh_access(plan, issue="auth-rejected")

        _add_unique(plan.available_capabilities, "auth-ssh")
        _add_unique(plan.planner_evidence, "ssh:connected")
        if 22 not in miner.ports_open:
            miner.ports_open.append(22)
        session_user = getattr(session, "user", "")
        if session_user:
            _add_unique(plan.planner_evidence, f"ssh:user={session_user}")
            miner.credentials = (session_user, getattr(session, "password", password))
            if session_user == "root":
                _add_unique(plan.available_capabilities, "root-ssh")

        # Upload gather script as a file first, then execute it.
        # Stock S9 dropbear (2012.55) has a ~2048 byte command buffer limit
        # and will disconnect with EOFError if the command is too large.
        try:
            await session.upload_bytes(
                GATHER_STATE_CMD.encode("utf-8"),
                "/tmp/dcent_gather.sh",
                mode=0o755,
            )
            exit_code, output = await session.exec_command(
                "sh /tmp/dcent_gather.sh; rm -f /tmp/dcent_gather.sh",
                timeout=30.0,
            )
        except Exception as upload_err:
            # Fallback: try direct exec for newer dropbear that supports it.
            # Some stock dropbear/SFTP paths close the transport when upload
            # fails, so fall back to a fresh one-shot SSH command if the
            # persistent session is no longer usable.
            log.debug(f"Upload-then-exec failed ({upload_err}), trying direct exec")
            try:
                if getattr(session, "is_connected", True):
                    exit_code, output = await session.exec_command(GATHER_STATE_CMD, timeout=30.0)
                else:
                    raise RuntimeError("persistent session closed during gather upload")
            except Exception as direct_err:
                log.debug(
                    f"Direct exec on persistent session failed ({direct_err}), trying Node upload GATHER"
                )
                gather_user = session_user or getattr(session, "user", "root")
                gather_pwd = getattr(session, "password", password)

                # Legacy-dropbear fallback (e.g. lab unit dropbear_2025.88 that
                # paramiko's SSHSession.upload_bytes kills with EOFError).
                # This is the SAME exit-code-fidelity-checked Node-upload
                # GATHER routine `gather_miner_state` uses in preflight —
                # NOT a fork. Without it the empty one-shot below returns
                # `firmware_type=''`, the d93fc4a1 on-disk `/etc/dcentos/*`
                # detector fallback never fires, and a daemon-down DCENT_OS
                # unit is blocked as board_target=unknown. Mirrors
                # preflight's order: paramiko/working transport first,
                # Node strictly as the fallback.
                from dcent_toolbox.core.preflight import (
                    gather_state_via_node_fallback,
                )

                node_output = await gather_state_via_node_fallback(
                    miner.ip,
                    gather_user,
                    gather_pwd,
                    timeout=30.0,
                )
                if node_output is not None:
                    exit_code, output = 0, node_output
                else:
                    # A2c-4: last-resort inline one-shot. NOTE this is structurally
                    # incapable of delivering the ~12 KB GATHER_STATE_CMD over a
                    # buffer-limited dropbear (the primary paths upload the script
                    # as a FILE precisely to avoid that limit). It is retained only
                    # because it fails CLOSED — ssh_command returns None on failure
                    # and we re-raise the original error below, never a partial or
                    # false parse.
                    log.debug(
                        "Node upload GATHER failed, trying inline one-shot SSH (fail-closed last resort)"
                    )
                    from dcent_toolbox.transport.ssh import ssh_command

                    one_shot_output = await ssh_command(
                        miner.ip,
                        gather_user,
                        gather_pwd,
                        GATHER_STATE_CMD,
                        timeout=30.0,
                    )
                    if one_shot_output is None:
                        raise direct_err
                    exit_code, output = 0, one_shot_output

        if exit_code != 0:
            plan.blockers.append(f"State gathering failed (exit code {exit_code})")
            _add_unique(plan.planner_evidence, "state:gather-failed")
            return _finalize_plan(plan)
    except (OSError, RuntimeError, asyncio.TimeoutError, EOFError) as e:
        # Expected SSH / network failures: connection refused, auth error,
        # timeout, unexpected EOF from legacy dropbear. Surface as a planner
        # blocker rather than a traceback.  Unexpected programming errors
        # (AttributeError, KeyError, etc.) are NOT caught here so they
        # produce a visible traceback rather than a misleading
        # "SSH connection failed" blocker.
        log.debug("create_install_plan gather exception", exc_info=True)
        plan.blockers.append(f"SSH connection failed: {e}")
        _add_unique(plan.planner_evidence, "ssh:connect-error")
        return _finalize_plan(plan)
    finally:
        if session:
            session.close()

    # Fail closed on a truncated gather: the exit_code above reflects the
    # trailing `rm` (compound command), not the gather script, and the dsPIC/
    # EEPROM identity probes are emitted LATE — a stdout truncated mid-stream
    # (legacy-dropbear ~2048 B buffer / network hiccup) yields a fully-classified
    # target with EMPTY probe dicts, which would silently SKIP the fw=0x86 /
    # untrusted-EEPROM corruption BLOCKER (guarantee #4). The gather script ends
    # with a GATHER_DONE sentinel (mirrors gather_miner_state at preflight.py).
    if not output or "GATHER_DONE" not in output:
        plan.blockers.append(
            "State gathering missing GATHER_DONE sentinel (probe output "
            "truncated; cannot confirm dsPIC/EEPROM identity)"
        )
        _add_unique(plan.planner_evidence, "state:gather-truncated")
        return _finalize_plan(plan)

    state = parse_miner_state(output)
    # Pin raw state and recovered identity on the plan immediately so even
    # early-returning gates (e.g. origin confirmation review) preserve the
    # gathered MAC/HWID/model/hostname for operators and JSON surfaces.
    plan.miner_state = state
    plan.source_firmware = state.firmware_type or "unknown"
    plan.identity = MinerIdentity(
        mac=state.mac,
        hwid=state.hwid,
        model=state.model,
        hostname=state.hostname,
    )

    # Lane C9 origin preflight (2026-10-11): unify the GATHER_STATE answer
    # with the detector's independent fingerprint into one additive
    # "what is running here" check carrying the origin's revert posture.
    # Keep per-surface readings independent of owner declarations and the
    # technical install fact that must still match the board and writer.
    from dcent_toolbox.core.vendor_origin import (
        destructive_origin_error,
        origin_reading_from_gather_state,
        origin_reading_from_miner,
        reconcile_origin_readings,
    )

    _gather_origin = origin_reading_from_gather_state(state)
    _detector_origin = origin_reading_from_miner(miner)
    _origin_checks = reconcile_origin_readings(_gather_origin, _detector_origin)
    plan.checks.extend(_origin_checks)
    plan.origin_observations = {
        **miner.origin_observations,
        "detector": _detector_origin.origin,
        "gather": _gather_origin.origin,
        **state.origin_markers,
    }
    plan.board_family = detect_board_family(state)
    plan.board_target = detect_board_target(state)
    known_origins = set(plan.origin_observations.values()) - {"unknown", ""}
    if len(known_origins) > 1:
        plan.origin_agreement = "conflicting"
    elif "unknown" not in (_gather_origin.origin, _detector_origin.origin):
        plan.origin_agreement = "agree"
    elif known_origins:
        plan.origin_agreement = "single_surface"
    stock_marker_conflict = (plan.board_target == "am1-s9" and assume_origin == "stock"
                             and plan.source_firmware in {"braiinsos", "vnish", "stock_canaan"})
    uncertain = (plan.origin_agreement == "conflicting" or bool(known_origins & {"dirtyos", "awesome"})
                 or plan.source_firmware == "unknown")
    if (plan.origin_risk_accepted and assume_origin in {"stock", "vnish"}
            and plan.board_target not in {"", "unknown"} and "dcentos" not in known_origins
            and (uncertain or stock_marker_conflict)):
        # Keep the original GATHER and independent board identity for all later
        # checks. Only the route classifier consumes the owner's declaration.
        state = replace(state, firmware_type=assume_origin)
        plan.source_firmware = assume_origin
    if plan.board_target == "am1-s9" and plan.source_firmware == "stock":
        signals = ", ".join(f"{name}={value}" for name, value in plan.origin_observations.items())
        severity = "SEVERE: " if any(v != "stock" for v in known_origins) else ""
        plan.warnings.append(f"{severity}Unverified stock S9 first-install origin for {miner.ip}: {signals}. "
                             "The stock S9 first-install writer depends on this declaration. "
                             "Use model-matched SD recovery if uncertain.")
    origin_error = destructive_origin_error(
        plan.origin_observations, plan.source_firmware, assume_origin, plan.origin_risk_accepted, board_target=plan.board_target,
    )
    if origin_error:
        plan.blockers.append(origin_error)
        return _finalize_plan(plan)
    _identified = next(
        (r for r in (_gather_origin, _detector_origin) if r.origin != "unknown"), None
    )
    if _identified is not None:
        _add_unique(plan.planner_evidence, f"origin:{_identified.origin}")
        _add_unique(
            plan.planner_evidence,
            f"origin:surfaces={'+'.join(sorted({_gather_origin.surface, _detector_origin.surface}))}",
        )

    # Anti-downgrade advisory (non-blocking; DCENT_OS -> older DCENT_OS only).
    _downgrade = downgrade_advisory(
        state.firmware_type or "",
        state.firmware_version or "",
        getattr(package.manifest, "version", "") if package is not None else "",
    )
    if _downgrade:
        plan.warnings.append(_downgrade)

    miner.platform.board_family = plan.board_family
    miner.platform.board_target = plan.board_target
    stock_base_s21 = (
        state.firmware_type == "stock"
        and plan.board_family == "amlogic"
        and state.model.strip().casefold() in {"s21", "antminer s21"}
    )
    registered_s21_window = stock_base_s21 and has_registered_amlogic_rootfs_map(state.mtd_lines, state.mtd_count)
    s21_window_package = (
        package is not None
        and package.has_manifest
        and _canonical_board_target(package.manifest.board_target) == "amlogic-s21"
        and package.manifest.toolbox_install_mode == "host_driven_rootfs_window_lab"
    )
    _attach_capability_profile(plan, registered_s21_window=registered_s21_window and s21_window_package)
    plan.deployment_state, plan.deployment_guidance = deployment_state_for_target(state)
    _apply_stock_updater_facts(plan, state)

    # Route matching needs the model/product identity recovered by this same
    # gather. Preserve it before matching support facts so an exact T21
    # evidence-gap row cannot fall through to a generic Amlogic route.
    plan.identity = MinerIdentity(
        mac=state.mac,
        hwid=state.hwid,
        model=state.model,
        hostname=state.hostname,
    )

    # Surface the VNish-on-Amlogic firmware-state probe as a planner
    # capability. This is the canonical VnishCgminer detection (cgminer +
    # S11board both present); it is one of the two extra gates (alongside
    # --accept-vnish-aml-rootfs-window) on the
    # `amlogic-vnish-rootfs_window_lab` route. Read-only signal — adding
    # the capability never selects the route on its own.
    if getattr(state, "vnish_cgminer_detected", False):
        _add_unique(plan.available_capabilities, "vnish-cgminer-detected")
        _add_unique(plan.planner_evidence, "vnish-state:cgminer+s11board")

    # CV1835 policy is a typed unconditional refusal, not an operator gate.
    # The dedicated producer emits only `offline_analysis`; persistent update
    # and recovery are NOT_IMPLEMENTED. Environment variables, JSON receipts,
    # and compatibility arguments cannot change this policy.
    if plan.board_family == "cv1835":
        _add_unique(plan.planner_evidence, "cv1835:offline-analysis-only")
        _add_unique(plan.planner_evidence, "cv1835:update-maturity:not-implemented")
        blocker = (
            "CV1835 persistent install is NOT_IMPLEMENTED: the only DCENT_OS "
            "artifact is a non-installable offline-analysis bundle, and no "
            "eMMC update or recovery writer is authorized."
        )
        if blocker not in plan.blockers:
            plan.blockers.append(blocker)

    matched_support_fact = _matched_install_support_fact(plan)

    # T21 has a typed evidence-gap row and a non-installable package recipe,
    # but no Amlogic storage, boot-selection, or rollback contract. Refuse the
    # exact product before generic Amlogic route or payload logic can assign a
    # rootfs-window method. This is policy denial, not an operator-overridable
    # validation failure.
    package_only_product = _product_family_hint_for_plan(plan)
    if not package_only_product and package is not None:
        package_only_product = _amlogic_product_family_hint(
            package.manifest.board_target or package.manifest.model
        )
    package_only_routes = {
        "s19xp": "stock-amlogic-s19xp-evidence-gap",
        "s19jxp": "stock-amlogic-s19jxp-evidence-gap",
        "s21xp": "stock-amlogic-s21xp-evidence-gap",
        "t21": "amlogic-t21-stock-evidence-gap",
    }
    if (
        plan.board_family == "amlogic"
        and package_only_product in package_only_routes
        and (package_only_product == "t21" or state.firmware_type not in ("dcentos", "braiinsos"))
    ):
        plan._policy_denied_route_id = package_only_routes[package_only_product]
        plan.route_id = plan._policy_denied_route_id
        plan.planner_outcome = "evidence-gap"
        _add_unique(
            plan.planner_evidence,
            f"{package_only_product}:package-only-install-denied",
        )
        _add_unique(
            plan.blockers,
            f"{package_only_product} Amlogic install is policy-denied: the package "
            "is non-installable and exact storage, boot, rollback, recovery, "
            "and safe hardware-lifecycle contracts remain evidence gaps.",
        )
        plan.method = None
        return _finalize_plan(plan)

    _braiins_amlogic_persistent_request = (
        state.firmware_type == "braiinsos"
        and plan.board_family == "amlogic"
        and package is not None
        and bool(artifact_dir.strip())
        and not force_runtime_only
        and not runtime_binary_path.strip()
    )
    runtime_only_requested = force_runtime_only or (
        matched_support_fact is not None
        and matched_support_fact.planner_outcome == "runtime-only"
        and not _braiins_amlogic_persistent_request
    )
    if stock_base_s21 and s21_window_package and not registered_s21_window and not runtime_only_requested:
        plan.blockers.insert(
            0,
            "The S21 rootfs-window route requires the registered six-partition NAND layout "
            "with the system partition at mtd5. Check the controller's matching SD and recovery path.",
        )
    resolved_runtime_binary = ""
    if runtime_only_requested:
        candidate = runtime_binary_path.strip()
        if candidate:
            runtime_path = Path(candidate).expanduser()
            if runtime_path.is_file():
                resolved_runtime_binary = str(runtime_path)
        else:
            auto_binary = _default_runtime_binary(plan.board_family, plan.board_target)
            if auto_binary:
                resolved_runtime_binary = auto_binary

    # Run preflight checks
    artifact_size = len(package.rootfs) if package is not None else 16 * 1024 * 1024
    if runtime_only_requested:
        artifact_size = _runtime_preflight_size(
            resolved_runtime_binary, runtime_config_path.strip()
        )
    checks = run_preflight_checks(state, artifact_size)
    # Hardware-identity preflight (added 2026-04-29 corruption-prevention).
    # If --accept-degraded-hardware was passed, downgrade those specific
    # BLOCKERs to WARNINGs so the operator can proceed at their own risk.
    # Only the hardware-identity blockers are downgradeable; all other
    # blockers (firmware/board/SSH/etc.) remain authoritative.
    if accept_degraded_hardware:
        downgraded = []
        for c in checks:
            if c.severity == Severity.BLOCKER and c.override_flag == "--accept-degraded-hardware":
                downgraded.append(replace(
                    c, severity=Severity.WARNING, override_acknowledged=True, label=f"OVERRIDDEN: {c.label}",
                    detail=f"--accept-degraded-hardware: {c.detail}",
                ))
            else:
                downgraded.append(c)
        checks = downgraded
    plan.checks = checks

    plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
        plan
    )
    plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
        _runtime_action(plan)
    )
    plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
    plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
        _guarded_action(plan)
    )
    miner.platform.board_family = plan.board_family
    miner.platform.board_target = plan.board_target
    if state.firmware_type:
        miner.platform.firmware_family = platform_family_for_firmware(state.firmware_type)
    if state.firmware_version and not miner.platform.firmware_variant:
        miner.platform.firmware_variant = state.firmware_version
    miner.platform.detection_confidence = "high"
    _add_unique(miner.platform.transports, "ssh")
    _add_unique(miner.platform.capabilities, "auth-ssh")
    _add_unique(miner.platform.evidence, f"preflight:fw={_gather_origin.origin}")
    _add_unique(miner.platform.evidence, f"preflight:board={plan.board_family}")

    for check in checks:
        if check.severity == Severity.BLOCKER:
            if runtime_only_requested and check.label in _RUNTIME_ONLY_IGNORED_BLOCKERS:
                continue
            if check.label == "Persistent install blocked" and (
                matched_support_fact is None or matched_support_fact.planner_outcome != "supported"
            ):
                continue
            plan.blockers.append(f"{check.label}: {check.detail}")
        elif check.severity == Severity.WARNING:
            plan.warnings.append(f"{check.label}: {check.detail}")

    # Preserve identity
    plan.identity = MinerIdentity(
        mac=state.mac,
        hwid=state.hwid,
        model=state.model,
        hostname=state.hostname,
    )
    if state.mac and not miner.mac:
        miner.mac = state.mac
    # Post-GATHER retired-MAC re-check: the install.py pre-contact gate can only
    # block when the MAC is known up-front (CSV mac column / pre-resolved). For
    # IP/CIDR/range installs the MAC is unknown until GATHER, so re-check here so
    # a retired/bricked unit (e.g. the lab unit EEPROM-corruption class) is refused
    # instead of flashed. Honors the operator's explicit --accept-retired-target.
    if miner.mac and not accept_retired_target:
        from dcent_toolbox.preflight.retired import check_retired, format_block_message

        _retired = check_retired(miner.mac)
        if _retired is not None:
            plan.blockers.append(format_block_message(_retired))
            _add_unique(plan.planner_evidence, "target:retired")
    if state.model and not miner.model:
        miner.model = state.model
    if state.hostname and not miner.hostname:
        miner.hostname = state.hostname

    allow_board_mismatch = os.environ.get("DCENT_ALLOW_PACKAGE_BOARD_MISMATCH") == "1"
    detected_board_family = plan.board_family
    detected_board_target = plan.board_target
    if package is not None:
        manifest = package.manifest
    else:
        manifest = None

    if package is not None and package.has_manifest:
        if not manifest.package_type and not allow_board_mismatch:
            plan.blockers.append("Package manifest is missing package_type")
        family_missing = not manifest.board_family
        target_missing = not manifest.board_target
        family_mismatch = bool(
            manifest.board_family
            and _canonical_board_family(manifest.board_family)
            != _canonical_board_family(detected_board_family)
        )
        target_mismatch = bool(
            manifest.board_target
            and not _package_target_matches_detected(manifest.board_target, detected_board_target)
        )
        if allow_board_mismatch and (
            family_missing or target_missing or family_mismatch or target_mismatch
        ):
            setattr(plan, "_package_board_mismatch_override", True)
            _add_unique(plan.planner_evidence, "package_board_mismatch:override")
        if family_missing and not allow_board_mismatch:
            plan.blockers.append("Package manifest is missing board_family")
        if family_mismatch and not allow_board_mismatch:
            plan.blockers.append(
                f"Package targets board_family={manifest.board_family}, but detected board_family={detected_board_family}."
            )
        if target_mismatch and not allow_board_mismatch:
            plan.blockers.append(
                f"Package targets board_target={manifest.board_target}, but detected board_target={detected_board_target}."
            )

    if plan.blockers:
        return _finalize_plan(plan)

    # AM1-A Drop-1 route scoping (owner adjudication
    # internal development notes
    # Option A, ratified 2026-09-15): a package whose manifest carries the
    # typed first-install-only contract has explicitly DENIED the
    # live-sysupgrade (self-update) route. Every already-DCENT_OS unit is by
    # definition the self-update side (this choke point sits above ALL
    # dcentos dispatch branches — the am2 persistent-lab TARGET_SYSUPGRADE
    # rail, the plain SYSUPGRADE branch, and the OTA update-fleet fan-out
    # over this same planner), so refuse such a package with a typed blocker
    # before any method is selected. First-install rails (stock /
    # vendor-source units below) are unaffected.
    if (
        package is not None
        and package.self_update_denied
        and state.firmware_type == "dcentos"
    ):
        plan.blockers.append(
            "Package manifest denies the self-update route "
            "(toolbox.install_mode=first_install_only; Drop-1 scoping per "
            "owner adjudication AM1_S9_ROOTFS_WINDOW_ADJUDICATION Option A): "
            "this already-DCENT_OS update path is not admitted for this "
            "package. Re-install from stock via the first-install route, or "
            "wait for the Drop-2 self-update artifact."
        )
        return _finalize_plan(plan)

    # A fully detached-signed stock95 capsule has its own S9-only owner. It
    # cannot fall into either AM2 TARGET_SYSUPGRADE or the legacy raw stage1.
    if package is not None and not runtime_only_requested:
        from dcent_toolbox.unlocks.s9_stock95_host import stock95_requested, verify_stock95_package
        try:
            _stock95_request = stock95_requested(package)
        except (ValueError, TypeError) as exc:
            plan.blockers.append(f"Malformed updater authority: {exc}")
            return _finalize_plan(plan)
        if _stock95_request:
            try:
                verify_stock95_package(package)
            except (ValueError, TypeError) as exc:
                plan.blockers.append(f"Stock95 capsule authority refused: {exc}")
                return _finalize_plan(plan)
            plan.method = InstallMethod.S9_STOCK95_SYSUPGRADE
            plan.active_slot = state.active_firmware_slot
            plan.ubi_mtd_num = state.ubi_mtd_num
            plan.needs_kernel = True
            plan.needs_uboot_env = False
            plan.artifact_dir = artifact_dir.strip() or str(
                Path.home() / ".local/state/dcent-toolbox/update-evidence" / miner.ip
            )
            source_error = _s9_stock95_source_error(plan)
            if source_error:
                plan.blockers.append(source_error)
            elif (not state.has_ubi or state.mtd_count != 10
                  or state.ubi_volume_names[:3] != ["kernel", "rootfs", "rootfs_data"]):
                plan.blockers.append("Stock95 requires the exact ten-partition/three-volume source cohort")
            else:
                for capability in ("stock95-signed-capsule", "persistent-install", "flash-ssh"):
                    _add_unique(plan.available_capabilities, capability)
                plan.deployment_guidance = (
                    "Signed S9 capsule selected; active health, session SafeOff and inactive fabric/storage "
                    "must still pass the device owner's attestation before mutation."
                )
            return _finalize_plan(plan)

    # BraiinsOS AM2 first-install evidence boundary. This runs before the
    # runtime-only default so a fully prepared operator receives the precise
    # missing capability instead of a misleading runtime-binary error. The
    # historical restore/signature/recovery gates are still evaluated, but
    # they cannot turn the DCENT_OS self-update writer into a vendor-source
    # first-install transaction. No install method or write capability is
    # emitted until a versioned capsule owns the complete runtime closure and
    # /overlay-to-/data migration.
    _f1_artifact_dir = artifact_dir.strip()
    _target_sysupgrade_sha = _target_sysupgrade_package_sha256(package)
    _am2_capsule_path = (am2_first_install_capsule or "").strip()
    if (
        not _am2_capsule_path
        and package is not None
        and package.has_manifest
        and package.manifest.package_type in ("am2_first_install", "am2_stock8_first_install")
        and getattr(package, "source_path", None)
    ):
        _am2_capsule_path = str(package.source_path)

    # Direct AM2 first-install execution via am2_first_install_executor
    # (BraiinsOS / LuxOS dual-UBI) or am2_stock8_executor (8-part stock) when
    # an AM2 first-install capsule is supplied alongside root SSH + artifact dir.
    if (
        _am2_capsule_path
        and plan.board_family == "am2"
        and _canonical_board_target(plan.board_target) in ("am2-s19jpro-zynq", "am2-s19pro")
        and "root-ssh" in plan.available_capabilities
        and _f1_artifact_dir
        and not force_runtime_only
    ):
        if state.firmware_type in ("braiinsos", "luxos"):
            plan.source_firmware = state.firmware_type
            plan.artifact_dir = _f1_artifact_dir
            plan.method = InstallMethod.AM2_FIRST_INSTALL
            plan.needs_kernel = False
            plan.needs_uboot_env = False
            plan._am2_first_install_capsule = _am2_capsule_path
            plan.deployment_guidance = (
                f"Direct AM2 {state.firmware_type} dual-UBI first install is ready via "
                "am2_first_install_executor: writes inactive slot, flips boot env via "
                "fw_setenv (never raw mtd4), and verifies commit readback without auto-reboot."
            )
            _add_unique(plan.available_capabilities, "backup")
            _add_unique(plan.available_capabilities, "persistent-install")
            _add_unique(plan.planner_evidence, "method:am2_first_install")
            _resolve_persistent_blocked_check(plan)
            return _finalize_plan(plan)
        if state.firmware_type == "stock" and (
            state.mtd_count == 8
            or (
                package is not None
                and package.has_manifest
                and package.manifest.package_type == "am2_stock8_first_install"
            )
        ):
            plan.source_firmware = "stock"
            plan.artifact_dir = _f1_artifact_dir
            plan.method = InstallMethod.AM2_STOCK8_FIRST_INSTALL
            plan.needs_kernel = False
            plan.needs_uboot_env = False
            plan._am2_first_install_capsule = _am2_capsule_path
            plan.deployment_guidance = (
                "Direct AM2 8-partition stock first install is ready via "
                "am2_stock8_executor: stages RAM recovery kernel and A7 idle config, "
                "verifies commit readback, and does not auto-reboot."
            )
            _add_unique(plan.available_capabilities, "backup")
            _add_unique(plan.available_capabilities, "persistent-install")
            _add_unique(plan.planner_evidence, "method:am2_stock8_first_install")
            _resolve_persistent_blocked_check(plan)
            return _finalize_plan(plan)

    if (
        state.firmware_type == "braiinsos"
        and plan.board_family == "am2"
        and plan.board_target in ("am2-s19jpro-zynq", "am2-s19pro")
        and _am2_persistent_gate_satisfied(plan)
        and getattr(plan, "am2_recovery_staged", False)
        and "root-ssh" in plan.available_capabilities
        and _f1_artifact_dir
    ):
        _f1_state, _f1_guidance = inspect_am2_artifact_state(
            miner,
            Path(_f1_artifact_dir),
            expected_package_sha256=_target_sysupgrade_sha,
        )
        plan.artifact_dir = _f1_artifact_dir
        plan.artifact_state = _f1_state
        plan.artifact_guidance = _f1_guidance
        if _target_sysupgrade_sha is None:
            _add_unique(
                plan.planner_evidence,
                "target_sysupgrade:package-archive-identity-missing",
            )
        if _f1_state == "restore_verified":
            plan.source_firmware = state.firmware_type
            plan.method = None
            if _target_sysupgrade_sha is None:
                _add_unique(
                    plan.blockers,
                    "BraiinsOS first-install planning requires a firmware "
                    "package with immutable archive identity; the first-install "
                    "capsule remains missing as an independent blocker.",
                )
            plan.deployment_guidance = (
                "BraiinsOS-to-DCENT_OS persistent first install remains an "
                "evidence gap. Historical restore, SSH, operator, and recovery "
                "gates cannot supply the missing authenticated first-install "
                "capsule or vendor persistent-state migration. The canonical "
                "target_sysupgrade writer is a "
                "DCENT_OS self-update transaction. No upload or target write "
                "is authorized from this plan."
            )
            _add_unique(
                plan.planner_evidence,
                "target_sysupgrade:first-install-capsule-missing",
            )
            _add_unique(
                plan.planner_evidence,
                "target_sysupgrade:writer-role=dcentos-self-update-only",
            )
            plan.persistent_planner_state, plan.persistent_planner_guidance = (
                _persistent_planner_state(plan)
            )
            plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
                _guarded_action(plan)
            )
            return _finalize_plan(plan)

    # XIL lab unit production-readiness (2026-05-17): DCENT_OS->DCENT_OS am2
    # persistent-lab A/B refresh planner branch. Unlike the vendor-source
    # evidence gap above, this source already supplies the canonical writer's
    # complete DCENT_OS runtime and persistent-state contract.
    #
    # ROOT CAUSE: the lab unit XIL S19j Pro was persistently flashed with
    # DCENT_OS at the original milestone, so `state.firmware_type` is now
    # "dcentos". The vendor-source evidence branch above gates on
    # `state.firmware_type == "braiinsos"`, so it is SKIPPED for lab unit.
    # The flow then skips the (non-runtime-only) `if runtime_only_requested:`
    # block and reaches the plain `if state.firmware_type == "dcentos":`
    # branch (~3500) which sets InstallMethod.SYSUPGRADE but NEVER sets
    # `plan.artifact_state` -> with no dcentos fact registered the matcher
    # returned None -> evidence-gap and `_persistent_planner_state`'s am2
    # block returned `persistent_blocked` (BLOCKER 0x3) forever, despite
    # genuine lab unit-own restore_verified evidence existing.
    #
    # This branch is the self-update path. It adds the plain dcentos branch's
    # genuine A/B slot-safety pre-conditions as
    # fail-closed GATE terms (NOT appended blockers): the active slot must
    # be determinable AND consistent with the mounted UBI mtd
    # (slot "1" => mtd7, slot "2" => mtd8 — replicated verbatim, inverted
    # to a "safe" predicate, from the plain dcentos branch). If the slot is
    # undeterminable or inconsistent, the branch does NOT fire and flow
    # falls through UNCHANGED to the plain dcentos branch, which safely
    # blocks (it appends the same slot-undeterminable / slot-mismatch
    # blockers). NEVER silently flashes an unknown/inconsistent slot.
    #
    # STRICTLY FAIL-CLOSED: this fires ONLY when firmware is dcentos, board is an
    # am2 persistent-lab target, --accept-am2-persistent-lab --i-have-recovery is set, root
    # SSH is present, an artifact dir was supplied, the active slot is
    # determinable AND consistent, AND `inspect_am2_artifact_state` returns
    # the genuine `restore_verified` terminal state. Same exact-target
    # gate strength as the historical lab contract, plus source-runtime
    # closure and active-slot consistency. All `--accept-*` gates and the
    # corruption-prevention guarantees remain in force.
    _dcentos_f1_active_slot = state.active_firmware_slot
    _dcentos_f1_slot_consistent = bool(_dcentos_f1_active_slot) and not (
        state.ubi_mtd_num
        and (
            (_dcentos_f1_active_slot == "1" and state.ubi_mtd_num != "7")
            or (_dcentos_f1_active_slot == "2" and state.ubi_mtd_num != "8")
        )
    )
    # The braiinsos F-1 branch above compares the *raw* plan.board_target
    # because a braiinsos unit resolves its target via the model/HWID
    # heuristic (bosminer model -d → "Antminer S19j Pro") which already
    # yields `am2-s19jpro-zynq`. A daemon-down DCENT_OS unit has no
    # bosminer and no /config/CONF_MINER_TYPE, so the heuristic returns
    # `unknown` and detect_board_target falls back to the authoritative
    # on-disk /etc/dcentos/board_target — which the am2-s19jpro post-build
    # writes as the DCENT_OS-canonical `am2-s19j`
    # (board/zynq/am2-s19jpro/post-build.sh:377; the package METADATA +
    # tar prefix are `am2-s19j` too). `am2-s19j` and `am2-s19jpro-zynq`
    # are two equally-canonical spellings of the SAME physical am2 Zynq
    # S19j Pro target. The fact-matcher already reconciles them via
    # `_canonical_board_target` (line ~2228: `am2-s19j` → `am2-s19jpro-zynq`),
    # so the dcentos persistent-lab fact DOES match — but this planner
    # branch's raw membership test does not, so it never fires and flow
    # falls through to the plain dcentos branch → persistent_blocked
    # (BLOCKER 0x3). Mirror the matcher's normalization here (the SAME
    # canonical function, NOT a new alias table) so the branch fires iff
    # the fact would match — identical gate strength, no widening. Still
    # fail-closed: an unrecognised target canonicalises to `unknown`,
    # which is not in the tuple, so the branch does not fire and the safe
    # block stands.
    _dcentos_f1_canonical_target = _canonical_board_target(plan.board_target)
    if (
        state.firmware_type == "dcentos"
        and plan.board_family == "am2"
        and _dcentos_f1_canonical_target in ("am2-s19jpro-zynq", "am2-s19pro")
        and _am2_persistent_gate_satisfied(plan)
        and getattr(plan, "am2_recovery_staged", False)
        and "root-ssh" in plan.available_capabilities
        and _f1_artifact_dir
        and _dcentos_f1_slot_consistent
    ):
        _dcentos_f1_state, _dcentos_f1_guidance = inspect_am2_artifact_state(
            miner,
            Path(_f1_artifact_dir),
            expected_package_sha256=_target_sysupgrade_sha,
        )
        plan.artifact_dir = _f1_artifact_dir
        plan.artifact_state = _dcentos_f1_state
        plan.artifact_guidance = _dcentos_f1_guidance
        if _target_sysupgrade_sha is None:
            _add_unique(
                plan.planner_evidence,
                "target_sysupgrade:package-archive-identity-missing",
            )
        if _target_sysupgrade_sha is not None and _dcentos_f1_state == "restore_verified":
            plan.source_firmware = state.firmware_type
            plan.active_slot = _dcentos_f1_active_slot
            plan.ubi_mtd_num = state.ubi_mtd_num
            plan.method = InstallMethod.TARGET_SYSUPGRADE
            plan.needs_kernel = False
            plan.needs_uboot_env = False
            plan.deployment_guidance = (
                "Guarded am2 DCENT_OS->DCENT_OS persistent-lab A/B "
                "refresh adapter is available: a verified sysupgrade "
                "round-trip restore is proven for this exact miner, the "
                "active firmware slot is determinable and consistent "
                "with the mounted UBI mtd, root SSH is present, and "
                "--accept-am2-persistent-lab plus --i-have-recovery are "
                "set. Execution writes "
                "the INACTIVE dual-slot (the on-device usr/sbin/"
                "sysupgrade selects the inactive mtd7/mtd8 itself), "
                "flips the firmware= U-Boot env via fw_setenv (NEVER "
                "raw mtd4), and does NOT auto-reboot; a V1-V14 "
                "cold-boot proof is required post-flash."
            )
            _add_unique(plan.available_capabilities, "persistent-install")
            _add_unique(plan.planner_evidence, "method:target_sysupgrade")
            plan.persistent_planner_state, plan.persistent_planner_guidance = (
                _persistent_planner_state(plan)
            )
            plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
                _guarded_action(plan)
            )
            # F-1 sibling-gap closure: this branch has DEFINITIVELY armed
            # the supported dcentos persistent-lab route (every gate
            # passed, method=TARGET_SYSUPGRADE). Reconcile the stale
            # generic AM2 "Persistent install blocked" preflight check in
            # plan.checks so plan.checks-driven renderers stop surfacing
            # the now-inapplicable BLOCKER 0x3 (plan.blockers is already
            # suppressed for this state). Only reached when the branch
            # fires — fail-closed.
            _resolve_persistent_blocked_check(plan)
            return _finalize_plan(plan)

    if runtime_only_requested:
        if not resolved_runtime_binary:
            plan.blockers.append(
                f"No runtime binary available for {plan.board_family}. Provide --runtime-binary or set DCENT_RUNTIME_BINARY."
            )
            _add_unique(plan.planner_evidence, "runtime:binary-missing")
            plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
                _runtime_action(plan)
            )
            return _finalize_plan(plan)

        plan.execution_mode = "runtime_only"
        plan.method = None
        plan.runtime_profile = plan.board_family
        plan.runtime_binary_path = resolved_runtime_binary
        plan.runtime_config_local = runtime_config_path.strip()
        plan.artifact_dir = artifact_dir.strip()
        _add_unique(plan.available_capabilities, "runtime-install")
        if plan.artifact_dir:
            _add_unique(plan.available_capabilities, "backup")
        if plan.board_family == "amlogic":
            plan.runtime_args = ["--serial-mining"]
            if plan.artifact_dir:
                artifact_state, artifact_guidance = inspect_amlogic_artifact_state(
                    miner, Path(plan.artifact_dir)
                )
                plan.artifact_state = artifact_state
                plan.artifact_guidance = artifact_guidance
                if artifact_state == "mismatch":
                    plan.blockers.append(artifact_guidance)
            else:
                plan.artifact_state = "none"
                plan.artifact_guidance = "No Amlogic lab artifact directory supplied; backup/restore proof is unknown. Runtime evidence will be auto-captured only."
        elif _is_xil_quiet_runtime(plan):
            plan.runtime_args = ["--s19j-hybrid"]
            if plan.artifact_dir:
                artifact_state, artifact_guidance = inspect_am2_artifact_state(
                    miner,
                    Path(plan.artifact_dir),
                    expected_package_sha256=_target_sysupgrade_sha,
                )
                plan.artifact_state = artifact_state
                plan.artifact_guidance = artifact_guidance
                if artifact_state == "mismatch":
                    plan.blockers.append(artifact_guidance)
            else:
                plan.artifact_state = "none"
                plan.artifact_guidance = "No AM2 lab artifact directory supplied; baseline/rollback proof is unknown. Runtime evidence will be auto-captured only."
        else:
            plan.runtime_args = []
            if plan.artifact_dir:
                artifact_state, artifact_guidance = inspect_am2_artifact_state(
                    miner,
                    Path(plan.artifact_dir),
                    expected_package_sha256=_target_sysupgrade_sha,
                )
                plan.artifact_state = artifact_state
                plan.artifact_guidance = artifact_guidance
                if artifact_state == "mismatch":
                    plan.blockers.append(artifact_guidance)
            else:
                plan.artifact_state = "none"
                plan.artifact_guidance = "No AM2 lab artifact directory supplied; baseline/rollback proof is unknown. Runtime evidence will be auto-captured only."
        plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
            plan
        )
        plan.runtime_action_state, plan.runtime_action_guidance, plan.runtime_action_command = (
            _runtime_action(plan)
        )
        plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )
        plan.warnings.append(plan.deployment_guidance)
        if plan.artifact_guidance and plan.artifact_state != "mismatch":
            plan.warnings.append(plan.artifact_guidance)
        if plan.blockers:
            return _finalize_plan(plan)
        return _finalize_plan(plan)

    if plan.board_family == "amlogic":
        plan.artifact_dir = artifact_dir.strip()
        if plan.artifact_dir:
            artifact_state, artifact_guidance = inspect_amlogic_artifact_state(
                miner,
                Path(plan.artifact_dir),
            )
            plan.artifact_state = artifact_state
            plan.artifact_guidance = artifact_guidance
            if artifact_state == "mismatch":
                plan.blockers.append(artifact_guidance)
                return _finalize_plan(plan)
            if artifact_state == "restore_verified":
                _add_unique(plan.available_capabilities, "backup")
                _add_unique(plan.available_capabilities, "restore-verified")
                _add_unique(plan.planner_evidence, "artifact:restore_verified")
            elif artifact_state != "none":
                _add_unique(plan.planner_evidence, f"artifact:{artifact_state}")

        plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
            plan
        )
        plan.lab_action_state, plan.lab_action_guidance, plan.lab_action_command = _lab_action(plan)
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )

    if package is None:
        if matched_support_fact is None or matched_support_fact.planner_outcome != "supported":
            return _finalize_plan(plan)
        plan.blockers.append("Persistent install requires --firmware")
        return _finalize_plan(plan)

    # ─── BraiinsOS-on-Amlogic 6-MTD persistent rootfs-window route ─────
    if (
        state.firmware_type == "braiinsos"
        and plan.board_family == "amlogic"
        and _canonical_board_target(plan.board_target).startswith("amlogic-")
        and plan.artifact_state == "restore_verified"
        and "root-ssh" in plan.available_capabilities
    ):
        if state.mtd_count > 0 and not has_registered_amlogic_rootfs_map(
            state.mtd_lines, state.mtd_count
        ):
            if has_registered_seven_mtd_stock_map(state.mtd_lines, state.mtd_count):
                plan.blockers.append(
                    "Detected 7-MTD stock/VNish Amlogic layout (mtd5=config, mtd6=nvdata); "
                    "BraiinsOS 6-MTD rootfs-window route requires the 6-MTD mtd5=system map."
                )
            else:
                plan.blockers.append(
                    "BraiinsOS Amlogic rootfs-window route requires the registered "
                    "six-partition NAND layout with the system partition at mtd5."
                )
            return _finalize_plan(plan)
        payload_error = _validate_amlogic_rootfs_window_payload(package, plan)
        if payload_error:
            plan.blockers.append(payload_error)
            return _finalize_plan(plan)
        plan.method = InstallMethod.AMLOGIC_ROOTFS_WINDOW
        plan.needs_kernel = False
        plan.needs_uboot_env = False
        plan.target_mtd = 5
        plan.deployment_guidance = (
            "Persistent 6-MTD BraiinsOS-on-Amlogic rootfs-window route is available: "
            "restore is verified for this exact miner, root SSH is present, and the "
            "package rootfs fits the 40 MiB mtd5 window. Execution uses bad-block-safe "
            "nandwrite -p, verifies SHA-256 + CRC32 readback, and atomically arms "
            "recovery flag 0x01 at 0x04D00000 + firstboot=1 (reboot not sent automatically)."
        )
        _add_unique(plan.available_capabilities, "persistent-install")
        _add_unique(plan.planner_evidence, "method:amlogic_rootfs_window")
        _add_unique(plan.planner_evidence, "storage:amlogic-six-mtd-rootfs-window")
        plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
            plan
        )
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )
        return _finalize_plan(plan)

    # ─── VNish-on-Amlogic rootfs-window lab ────────────────────────────
    # Mechanically identical to the stock-Amlogic branch below (same
    # writer, mtd5 offset 0x5100000, 40 MiB window, no auto-reboot) but
    # gated on TWO extra conditions so it can never behave like a
    # generic flasher:
    #   1. firmware-state probe detected VnishCgminer
    #      (`vnish-cgminer-detected` capability — cgminer + S11board).
    #   2. operator passed `--accept-vnish-aml-rootfs-window`.
    # Plus the SAME base gates as stock: restore-verified artifact +
    # root SSH. Without ALL of these we fall through to the
    # `vnish-amlogic-s19j-evidence-gap` fact (unchanged behavior), so a
    # VNish-AML unit without the flag is never silently flashed.
    if (
        state.firmware_type == "vnish"
        and plan.board_family == "amlogic"
        # `amlogic-stock` because VNish keeps Bitmain's canonical
        # 7-partition NAND layout — see the InstallSupportFact comment
        # above. `source_firmware="vnish"` is the actual discriminator
        # vs the stock-Amlogic branch below.
        and plan.board_target == "amlogic-stock"
        and plan.artifact_state == "restore_verified"
        and "root-ssh" in plan.available_capabilities
        and "vnish-cgminer-detected" in plan.available_capabilities
        and getattr(plan, "vnish_aml_rootfs_window_accepted", False)
    ):
        payload_error = _validate_amlogic_rootfs_window_payload(package, plan)
        if payload_error:
            plan.blockers.append(payload_error)
            return _finalize_plan(plan)
        plan.method = InstallMethod.AMLOGIC_ROOTFS_WINDOW
        plan.needs_kernel = False
        plan.needs_uboot_env = False
        plan.target_mtd = 5
        plan.deployment_guidance = (
            "Guarded VNish-on-Amlogic rootfs-window lab adapter is "
            "available: VnishCgminer firmware state was detected "
            "(cgminer + S11board), --accept-vnish-aml-rootfs-window was "
            "passed, restore is verified for this exact miner, root SSH "
            "is present, and the package rootfs fits the Amlogic rootfs "
            "window. Execution writes and readback-verifies the rootfs "
            "window but does not reboot automatically."
        )
        _add_unique(plan.available_capabilities, "persistent-install")
        _add_unique(plan.planner_evidence, "method:amlogic_rootfs_window")
        _add_unique(plan.planner_evidence, "route:amlogic-vnish-rootfs_window_lab")
        plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
            plan
        )
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )
        return _finalize_plan(plan)

    if (
        state.firmware_type == "stock"
        and plan.board_family == "amlogic"
        and _canonical_board_target(plan.board_target).startswith("amlogic-")
        and plan.artifact_state == "restore_verified"
        and "root-ssh" in plan.available_capabilities
    ):
        # Phase 2K (SE-F1, 2026-05-15): defense-in-depth product_family
        # gate. The preflight reorder (SE-F1 fix (a)) means a 7-partition
        # BM1370 unit now classifies as amlogic-s21pro / amlogic-s21xp
        # and never reaches this branch (which requires
        # board_target=="amlogic-stock"). But a model string that
        # *declares* BM1370 while the layout still resolves
        # `amlogic-stock` (e.g. a stale/partial probe, or a unit whose
        # model says "S21 Pro" but whose hwid+layout do not) would
        # otherwise fall into this BM1368-tuned rootfs-window writer
        # (distinct PLL search + frequency/voltage tables). Bail for any
        # BM1370 product hint so the destructive BM1368 writer can never
        # silently accept a BM1370 carrier — it falls through to the
        # BM1370 evidence-gap fact instead.
        _amlogic_model = ""
        if plan.identity and getattr(plan.identity, "model", ""):
            _amlogic_model = plan.identity.model
        elif getattr(plan.miner, "model", ""):
            _amlogic_model = plan.miner.model
        _amlogic_product = _amlogic_product_family_hint(_amlogic_model)
        if plan.route_id == "stock-amlogic-stock-rootfs_window_lab" and _amlogic_product not in (
            "s21",
            "s19k",
        ):
            plan.blockers.append(
                "Generic stock-Amlogic naming is not install authority: this "
                "route requires an exact S21 or S19k product identity before "
                "the am3-s21/am3-s19k policies and rootfs-window writer apply."
            )
            return _finalize_plan(plan)
        if _amlogic_product not in (
            "s19j",
            "s19jproplus",
            "s19jxp",
            "s19xp",
            "s19k",
            "s21",
            "s21pro",
            "s21xp",
        ):
            plan.blockers.append(
                "Amlogic rootfs-window route requires an exact supported "
                "product identity (S19j Pro, S19j Pro+, S19j XP, S19 XP, "
                "S19k Pro, S21, S21 Pro, or S21 XP)."
            )
            return _finalize_plan(plan)
        payload_error = _validate_amlogic_rootfs_window_payload(package, plan)
        if payload_error:
            plan.blockers.append(payload_error)
            return _finalize_plan(plan)
        plan.method = InstallMethod.AMLOGIC_ROOTFS_WINDOW
        plan.needs_kernel = False
        plan.needs_uboot_env = False
        plan.target_mtd = 5
        plan.deployment_guidance = (
            "Guarded stock-Amlogic lab adapter is available: restore is verified "
            "for this exact miner, root SSH is present, and the package rootfs "
            "fits the Amlogic rootfs window. Execution writes and readback-verifies "
            "the rootfs window but does not reboot automatically."
        )
        _add_unique(plan.available_capabilities, "persistent-install")
        _add_unique(plan.planner_evidence, "method:amlogic_rootfs_window")
        plan.persistent_planner_state, plan.persistent_planner_guidance = _persistent_planner_state(
            plan
        )
        plan.guarded_action_state, plan.guarded_action_guidance, plan.guarded_action_command = (
            _guarded_action(plan)
        )
        return _finalize_plan(plan)

    if matched_support_fact is not None and matched_support_fact.planner_outcome == "evidence-gap":
        return _finalize_plan(plan)

    if matched_support_fact is None and not force_runtime_only:
        return _finalize_plan(plan)

    # Determine install method based on firmware + NAND state
    plan.source_firmware = state.firmware_type
    plan.active_slot = state.active_firmware_slot

    inactive_mtd = None
    if state.active_firmware_slot == "1":
        inactive_mtd = 8
    elif state.active_firmware_slot == "2":
        inactive_mtd = 7

    # Track where UBI is currently attached (for slot verification)
    # Gathered from /sys/class/ubi/ubi0/mtd_num in GATHER_STATE_CMD
    plan.ubi_mtd_num = state.ubi_mtd_num

    if state.firmware_type == "dcentos":
        # (First-install-only packages were already refused with a typed
        # blocker at the planner choke point above; every dcentos branch
        # here is a self-update dispatch.)
        if plan.board_family == "amlogic":
            # Amlogic DCENT_OS -> DCENT_OS self-update uses on-target
            # /usr/sbin/sysupgrade on the mtd5 rootfs window (no Zynq A/B
            # mtd7/mtd8 UBI slots).
            plan.method = InstallMethod.SYSUPGRADE
            plan.needs_kernel = False
            plan.needs_uboot_env = False
            plan.target_mtd = 5
            _add_unique(plan.available_capabilities, "persistent-install")
            _add_unique(plan.planner_evidence, "method:sysupgrade:amlogic")
        else:
            # Zynq DCENT_OS → sysupgrade (A/B slot swap)
            if not state.active_firmware_slot:
                plan.blockers.append(
                    "Cannot determine active firmware slot (fw_printenv unavailable). "
                    "Cannot safely select inactive slot for sysupgrade."
                )
            elif state.ubi_mtd_num and (
                (state.active_firmware_slot == "1" and state.ubi_mtd_num != "7")
                or (state.active_firmware_slot == "2" and state.ubi_mtd_num != "8")
            ):
                plan.blockers.append(
                    f"Active firmware slot {state.active_firmware_slot} does not match mounted UBI mtd{state.ubi_mtd_num}. "
                    "Refusing sysupgrade because the live slot cannot be trusted."
                )
            plan.method = InstallMethod.SYSUPGRADE
            plan.needs_kernel = False
            plan.needs_uboot_env = True

    elif state.firmware_type == "braiinsos":
        # BraiinsOS → in-place A/B install onto the INACTIVE firmware slot.
        # Safest direct (no revert-to-stock) path: the running BraiinsOS slot
        # stays byte-intact as a rollback, and a FRESH correctly-sized rootfs
        # volume is built on the inactive slot — which also fixes the
        # UBI_REPLACE failure where the DCENT_OS rootfs is larger than
        # BraiinsOS's pre-sized rootfs volume. Requires a known inactive slot
        # (10-partition A/B layout); the fresh slot's kernel comes from the
        # package, else the bundled BraiinsOS fit.itb fallback at execute time.
        if state.has_ubi and state.ubi_volumes >= 3:
            if not (len(state.ubi_volume_names) >= 2 and state.ubi_volume_names[1] == "rootfs"):
                plan.blockers.append(
                    f"UBI volume 1 is not 'rootfs' (got: {state.ubi_volume_names}). "
                    "Non-standard BraiinsOS layout — manual inspection needed."
                )
            elif (
                state.ubi_mtd_num
                and state.ubi_mtd_num.isdigit()
                and int(state.ubi_mtd_num) == inactive_mtd
            ):
                # Defense-in-depth (review C8): active_firmware_slot says the
                # inactive slot is mtdN, but the running rootfs UBI is ATTACHED
                # on that same mtdN — the slot signals disagree, so we cannot
                # trust which slot is safe to reformat. Refuse (the stage1
                # running-slot guard is the runtime backstop; this blocks before
                # any contact).
                plan.blockers.append(
                    f"Inactive-slot target mtd{inactive_mtd} matches the mtd the "
                    f"running rootfs UBI is attached on (ubi0=mtd{state.ubi_mtd_num}); "
                    "active firmware slot and live UBI disagree — refusing to pick "
                    "an inactive slot. Manual inspection needed."
                )
            elif inactive_mtd is not None:
                plan.method = InstallMethod.UBI_CREATE_INACTIVE
                plan.needs_kernel = True
                plan.needs_uboot_env = False  # firmware slot flipped via fw_setenv
                plan.target_mtd = inactive_mtd
            else:
                # No identifiable inactive slot — fall back to in-place replace
                # (only succeeds if the DCENT_OS rootfs fits the existing volume;
                # the rootfs-size preflight blocks it otherwise).
                plan.method = InstallMethod.UBI_REPLACE
                plan.needs_kernel = False
                plan.needs_uboot_env = False
                plan.target_mtd = 7
                plan.warnings.append(
                    "BraiinsOS inactive firmware slot could not be identified; "
                    "falling back to in-place UBI rootfs replace (only succeeds "
                    "if the DCENT_OS rootfs fits the existing volume)."
                )
        else:
            plan.blockers.append(
                f"BraiinsOS detected but UBI not attached or has {state.ubi_volumes} volumes (expected >=3)"
            )

    elif state.firmware_type == "vnish":
        if state.has_ubi and state.ubi_volumes >= 3:
            # VNish with UBI (was installed over BraiinsOS) — verify volume name
            if len(state.ubi_volume_names) >= 2 and state.ubi_volume_names[1] == "rootfs":
                plan.method = InstallMethod.UBI_REPLACE
                plan.needs_kernel = False
                plan.needs_uboot_env = False
            else:
                plan.blockers.append(
                    f"UBI volume 1 is not 'rootfs' (got: {state.ubi_volume_names})"
                )
        elif state.has_ubi and state.ubi_volumes < 3:
            # VNish with UBI attached but non-standard volume count
            plan.blockers.append(
                f"VNish has UBI with {state.ubi_volumes} volumes "
                f"(names: {state.ubi_volume_names}). Non-standard layout — manual inspection needed."
            )
        elif state.mtd_count >= 10:
            # VNish with BraiinsOS partition layout but no UBI attached
            if inactive_mtd is None:
                plan.blockers.append(
                    "VNish 10-partition layout detected but active firmware slot is unknown. "
                    "Cannot safely choose an inactive target MTD for UBI creation."
                )
            else:
                plan.method = InstallMethod.UBI_CREATE
                plan.needs_kernel = package.kernel is not None
                plan.needs_uboot_env = True
                plan.target_mtd = inactive_mtd
        else:
            # VNish on stock NAND layout (3 partitions) — use two-reboot flow
            # NAND operations identical to stock; VNish doesn't change partition layout
            from dcent_toolbox.core.braiins_installer import find_bundled_package

            if find_bundled_package() is None:
                plan.warnings.append(
                    "BraiinsOS boot components are not cached locally — the toolbox will\n"
                    "    download + SHA256-verify the upstream Braiins package from\n"
                    "    https://feeds.braiins-os.com/ at install time (fail-closed)."
                )
            plan.method = InstallMethod.STOCK_PHASE1
            plan.needs_kernel = False
            plan.needs_uboot_env = False
            plan.warnings.append(
                "VNish on stock NAND layout — will use two-reboot direct install.\n"
                "    Phase 1: Flash boot chain → reboot for 10-partition layout\n"
                "    Phase 2: Create UBI + write DCENT_OS rootfs → reboot into DCENT_OS"
            )

    elif state.firmware_type == "stock":
        if state.mtd_count >= 10:
            # Stock with BraiinsOS partitions (unusual but possible)
            if inactive_mtd is None:
                plan.blockers.append(
                    "Stock 10-partition layout detected but active firmware slot is unknown. "
                    "Cannot safely choose an inactive target MTD for UBI creation."
                )
            else:
                plan.method = InstallMethod.UBI_CREATE
                plan.needs_kernel = package.kernel is not None
                plan.needs_uboot_env = True
                plan.target_mtd = inactive_mtd
        else:
            # Stock Bitmain (3 partitions) — use two-reboot stock-direct install.
            # Phase 1: flash BraiinsOS boot chain, reboot for 10-partition layout.
            # Phase 2: create UBI + write DCENT_OS rootfs.
            # Check if bundled BraiinsOS package is available.
            from dcent_toolbox.core.braiins_installer import find_bundled_package

            if find_bundled_package() is None:
                plan.warnings.append(
                    "BraiinsOS boot components are not cached locally — the toolbox will\n"
                    "    download + SHA256-verify the upstream Braiins package from\n"
                    "    https://feeds.braiins-os.com/ at install time (fail-closed)."
                )
            plan.method = InstallMethod.STOCK_PHASE1
            plan.needs_kernel = False  # Kernel comes from BraiinsOS package
            plan.needs_uboot_env = False  # Env is built internally
            plan.warnings.append(
                "Stock firmware detected — will use two-reboot direct install.\n"
                "    Phase 1: Flash boot chain (BraiinsOS components) → reboot\n"
                "    Phase 2: Create UBI + write DCENT_OS rootfs → reboot\n"
                "    Total time: ~5-8 minutes. DO NOT power off during install."
            )

    else:
        plan.blockers.append(f"Unrecognized firmware: {state.firmware_type}")

    if plan.method is not None:
        _add_unique(plan.available_capabilities, "flash-ssh")
        _add_unique(plan.available_capabilities, "persistent-install")

    return _finalize_plan(plan)


async def _probe_free_ubi_dev(session) -> int:
    """Return the lowest free UBI device number >= 1.

    The running firmware of a live custom-fw unit (BraiinsOS / LuxOS /
    VNish-on-UBI) owns ubi0, so the INACTIVE slot we are about to (re)format
    must attach to a different device number. We enumerate the currently
    attached UBI devices via sysfs and pick the lowest free index >= 1, so the
    generated stage1.sh attaches and writes a deterministic ubiN throughout.
    """
    used: set[int] = set()
    exit_code, out = await session.exec_command(
        "ls -d /sys/class/ubi/ubi[0-9]* 2>/dev/null",
        timeout=10.0,
    )
    if exit_code == 0 and out:
        for tok in out.split():
            base = tok.rsplit("/", 1)[-1]  # "ubiN" or "ubiN_M"
            if base.startswith("ubi") and "_" not in base:
                num = base[3:]
                if num.isdigit():
                    used.add(int(num))
    dev = 1
    while dev in used:
        dev += 1
    return dev


async def _commit_inactive_slot_firmware(session, target_slot: int) -> tuple[bool, str]:
    """Atomically flip the U-Boot ``firmware`` slot var via ``fw_setenv`` AND
    arm the A/B auto-recovery net.

    This is the COMMIT POINT of an inactive-slot A/B install: DCENT_OS has
    already been written and verified on the inactive slot; flipping
    ``firmware`` is what makes the unit boot it next time. We use ``fw_setenv``
    (libubootenv, redundant-copy-atomic) which BraiinsOS / LuxOS / VNish all
    ship — NEVER a raw /dev/mtd4 erase on a live unit (that is the lab units
    corruption class). Until this runs, the unit still boots the intact running
    firmware, so a failure here is non-destructive (re-runnable / manual flip).

    CRITICAL (DCENT_EE/CE review HIGH-1, 2026-06-05): we set ``upgrade_stage=0``
    BEFORE flipping ``firmware``. The running BraiinsOS U-Boot ``auto_recovery``
    only arms when ``upgrade_stage`` is present (``0``/``1``); with it absent
    U-Boot hits its ``else exit 0`` and does NOT self-revert. DCENT_OS's own
    ``S99upgrade`` health-gate is likewise keyed on ``upgrade_stage`` being
    present. So WITHOUT this, a bad first boot of the new slot strands a unit
    that has no NAND backup. Setting ``upgrade_stage=0`` arms both nets:
    U-Boot auto-reverts to the known-good slot if the new slot fails its first
    boot, and ``S99upgrade`` only makes the new slot permanent after a sustained
    healthy boot. The proven manual S9 flow sets BOTH vars; we deliberately set
    ``upgrade_stage`` FIRST so the firmware flip is never committed without the
    rollback net (a power loss between the two writes then boots the intact OLD
    slot with recovery armed, rather than the new slot with no rollback).

    Returns ``(ok, detail)``.
    """
    chk_exit, chk_out = await session.exec_command(
        "command -v fw_setenv >/dev/null 2>&1 && echo yes || echo no",
        timeout=10.0,
    )
    if chk_exit != 0 or "yes" not in (chk_out or ""):
        return False, (
            "fw_setenv (libubootenv) not found on target — refusing a raw mtd4 "
            "env-flip on a live unit. Flip the slot manually once fw_setenv is "
            f"available: fw_setenv upgrade_stage 0 && fw_setenv firmware {target_slot}."
        )
    # Env-sanity (review C5): a corrupt env makes fw_printenv emit "Bad CRC /
    # using default environment" to stderr and serve DEFAULTS — flipping the
    # slot on top of that would be unsafe (the readback could spuriously match
    # a default). Refuse on a corrupt env rather than commit onto it.
    crc_exit, crc_out = await session.exec_command(
        "fw_printenv 2>&1 | head -5",
        timeout=10.0,
    )
    if crc_out and ("bad crc" in crc_out.lower() or "default environment" in crc_out.lower()):
        return False, (
            "U-Boot environment is corrupt (fw_printenv reports bad CRC / "
            "default environment). Refusing to flip the boot slot on a corrupt "
            f"env — resolve the env first. Output: {crc_out.strip()[:200]}"
        )
    _, before = await session.exec_command(
        "fw_printenv firmware upgrade_stage 2>/dev/null",
        timeout=10.0,
    )
    # Arm auto-recovery FIRST so the firmware flip is never committed without
    # the rollback net in place.
    stage_exit, stage_out = await session.exec_command(
        "fw_setenv upgrade_stage 0",
        timeout=20.0,
    )
    if stage_exit != 0:
        return False, (
            f"fw_setenv upgrade_stage 0 failed: {stage_out}. Did NOT flip the "
            "firmware slot — the unit still boots the intact running firmware."
        )
    set_exit, set_out = await session.exec_command(
        f"fw_setenv firmware {target_slot}",
        timeout=20.0,
    )
    if set_exit != 0:
        return False, f"fw_setenv firmware {target_slot} failed: {set_out}"
    verify_exit, after = await session.exec_command(
        "fw_printenv firmware upgrade_stage 2>/dev/null",
        timeout=10.0,
    )
    after = after or ""
    if verify_exit != 0 or f"firmware={target_slot}" not in after:
        return False, (f"fw_setenv firmware {target_slot} did not stick (fw_printenv -> {after!r})")
    if "upgrade_stage=0" not in after:
        return False, (
            "auto-recovery net (upgrade_stage=0) did not arm "
            f"(fw_printenv -> {after!r}); refusing to leave the slot flipped "
            "without A/B rollback. Re-run or set both vars manually."
        )
    return True, (
        f"firmware slot committed with A/B auto-recovery armed: "
        f"[{before.strip().replace(chr(10), ' ') or '?'}] -> "
        f"firmware={target_slot}, upgrade_stage=0"
    )


# ────────────────────────────────────────────────────────────────────────────
# Post-reboot MAC re-discovery (INST: new-DHCP-lease false-negative fix)
#
# After the install reboot a unit very commonly pulls a NEW DHCP lease (the
# MAC may change too on a firmware swap, but the on-box eth0 MAC does not —
# it is the burned NIC address). The old verify reconnected ONLY to the
# original IP and, if it didn't come back, reported "could not verify — miner
# may have new IP or failed to boot" — a FALSE NEGATIVE when DCENT_OS was
# actually up and healthy at the new IP (live .135 -> .100 install, 2026-06-05).
#
# These helpers re-find the unit by the MAC the planner already captured in
# GATHER_STATE (plan.identity.mac, read from /sys/class/net/eth0/address) and
# re-verify the SAME honest contract at the new IP: /etc/dcentos-version present
# + (for the A/B inactive-slot flip) the firmware slot. The host ARP cache is
# used as a cheap candidate hint; a bounded port-22 sweep of the original /24
# is the fallback. The AUTHORITATIVE match is always the MAC read off the unit
# over SSH (never the host's possibly-stale ARP MAC), and success still REQUIRES
# the dcentos-version proof — we never claim success on a bare SSH reconnect.
# ────────────────────────────────────────────────────────────────────────────


def _normalize_mac(mac: str) -> str:
    """Lower-case hex MAC with separators stripped, for robust comparison.

    Accepts ``02:00:00:00:00:01`` / ``02-00-00-00-00-01`` / ``020000 000001``
    forms and returns ``020000000001``. Returns ``""`` for anything that
    isn't a 12-hex-digit MAC so a junk value can never spuriously match.
    """
    if not mac:
        return ""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac).lower()
    return cleaned if len(cleaned) == 12 else ""


def _arp_table_ips(subnet_prefix: str) -> list[str]:
    """Best-effort list of IPs in *subnet_prefix* (``a.b.c.``) from the host
    ARP/neighbour cache. Cheap candidate hint only — never raises, returns
    ``[]`` on any failure (no arp tool, permission, parse error, sandbox).
    """
    import subprocess

    candidates: list[str] = []
    # Windows: ``arp -a``; Linux/macOS: ``ip neigh`` then ``arp -n``. Try each;
    # the first that produces output wins. stdout lines all contain the IP as a
    # dotted quad, so a single IP regex over the raw output is enough.
    for argv in (["arp", "-a"], ["ip", "neigh"], ["arp", "-n"]):
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=5.0,
            )
        except (OSError, subprocess.TimeoutExpired, ValueError):
            continue
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if not out.strip():
            continue
        for m in re.finditer(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", out):
            ip = m.group(1)
            if ip.startswith(subnet_prefix):
                candidates.append(ip)
        if candidates:
            break
    # De-dupe, preserve order.
    seen: set[str] = set()
    ordered: list[str] = []
    for ip in candidates:
        if ip not in seen:
            seen.add(ip)
            ordered.append(ip)
    return ordered


async def _probe_unit_identity(
    ip: str,
    verify_creds: list[tuple[str, str]],
    expected_slot: int | None,
) -> tuple[str, str, str] | None:
    """SSH to *ip*, read (eth0 MAC, /etc/dcentos-version, fw slot line) in one
    roundtrip. Returns ``(mac, dcentos_version, fw_line)`` on a successful SSH,
    or ``None`` if the host couldn't be reached with any candidate credential.

    All three fields may be empty strings even on success (e.g. a reachable
    non-DCENT_OS host returns its MAC but an empty dcentos_version). The caller
    decides what counts as a match.
    """
    session = await _try_ssh_connect(
        ip,
        credentials=verify_creds,
        include_stock_s9_default=False,
    )
    if session is None:
        return None
    try:
        _, output = await session.exec_command(
            "cat /sys/class/net/eth0/address 2>/dev/null; "
            "echo '---DCENT---'; "
            "cat /etc/dcentos-version 2>/dev/null; "
            "echo '---DCENT---'; "
            "fw_printenv firmware 2>/dev/null",
            timeout=10.0,
        )
        sections = output.split("---DCENT---")
        mac = sections[0].strip() if sections else ""
        dcentos_version = sections[1].strip() if len(sections) > 1 else ""
        fw_line = sections[2].strip() if len(sections) > 2 else ""
        return mac, dcentos_version, fw_line
    except Exception:
        return None
    finally:
        try:
            session.close()
        except Exception:
            pass
    return None


async def _rediscover_dcentos_by_mac(
    plan: InstallPlan,
    original_ip: str,
    verify_creds: list[tuple[str, str]],
    expected_slot: int | None,
    progress: Callable[[int, str], None] | None = None,
    rescan_limit: int = 254,
) -> tuple[str, str] | None:
    """Re-find the just-installed unit by its known MAC at a NEW IP and verify
    the DCENT_OS contract there.

    Returns ``(new_ip, post_verify)`` when a host whose eth0 MAC matches
    ``plan.identity.mac`` is found AND it reports a non-empty
    ``/etc/dcentos-version`` (slot confirmed/advisory note appended for the
    A/B flip, exactly as the original-IP verify does). Returns ``None`` when
    the MAC is unknown, no host matched, or the matched host did not present
    the dcentos-version proof (honest contract — never a false green).
    """
    want_mac = _normalize_mac(plan.identity.mac)
    if not want_mac:
        # No identity captured (e.g. GATHER_STATE couldn't read eth0/address) —
        # we have nothing to match against, so we cannot safely re-find it.
        return None

    try:
        subnet_prefix = original_ip.rsplit(".", 1)[0] + "."
    except Exception:
        return None

    def _emit(pct: int, msg: str) -> None:
        if progress:
            progress(pct, msg)

    # Candidate ordering: ARP-cache hits in the target /24 first (cheap and
    # most likely to hold the fresh lease), then a bounded port-22 sweep of the
    # rest of the /24. The original IP is excluded — it already failed verify.
    arp_hits = [ip for ip in _arp_table_ips(subnet_prefix) if ip != original_ip]

    candidates: list[str] = list(arp_hits)
    if len(candidates) < rescan_limit:
        _emit(98, f"Re-finding unit by MAC {plan.identity.mac} on {subnet_prefix}0/24")
        # Port-22 sweep of the /24 to discover hosts the ARP cache missed.
        sweep_ips = parse_network(f"{subnet_prefix}0/24")
        open_ssh = await asyncio.gather(*(check_port(ip, 22, timeout=1.0) for ip in sweep_ips))
        for ip, is_open in zip(sweep_ips, open_ssh):
            if is_open and ip != original_ip and ip not in candidates:
                candidates.append(ip)

    candidates = candidates[:rescan_limit]
    # A1a-4: bound the sequential probe sweep with a coarse aggregate wall-clock
    # budget so a corrupt-MAC read or a busy subnet can't stall a tester for
    # minutes right after a flash (each _probe_unit_identity already has its own
    # per-connection timeout; this caps the worst-case total).
    import time as _time

    _rediscover_deadline = _time.monotonic() + 180.0
    for ip in candidates:
        if _time.monotonic() > _rediscover_deadline:
            break
        probe = await _probe_unit_identity(ip, verify_creds, expected_slot)
        if probe is None:
            continue
        mac, dcentos_version, fw_line = probe
        if _normalize_mac(mac) != want_mac:
            continue
        # MAC matched — this is OUR unit at a new IP. Now require the honest
        # DCENT_OS proof before reporting success.
        if not dcentos_version:
            # The unit is reachable at the new IP but is NOT DCENT_OS (e.g. it
            # auto-reverted to the BraiinsOS rollback slot). Surface this as a
            # non-match so the caller reports the honest rollback failure
            # rather than a false green.
            return None
        slot_note = ""
        if expected_slot is not None and fw_line:
            slot_note = (
                f" (firmware slot {expected_slot} confirmed)"
                if f"firmware={expected_slot}" in fw_line
                else f" (WARNING: {fw_line!r} != expected slot {expected_slot})"
            )
        new_ip_note = f" [re-found at new IP {ip} via MAC {plan.identity.mac}]"
        return ip, dcentos_version + slot_note + new_ip_note
    return None


def _s9_stock95_source_error(plan: InstallPlan) -> str:
    """Narrow host source boundary; device attestation remains mandatory."""
    model = " ".join((plan.identity.model or plan.miner.model or "").casefold().split())
    if (plan.source_firmware != "dcentos" or plan.board_family != "am1"
            or plan.board_target != "am1-s9" or model not in {"s9", "antminer s9"}
            or plan.execution_mode == "runtime_only" or "root-ssh" not in plan.available_capabilities):
        return "Stock95 capsule requires an exact DCENT_OS-source plain S9 with root SSH"
    if (plan.active_slot not in ("1", "2")
            or plan.ubi_mtd_num != str(6 + int(plan.active_slot))):
        return "Stock95 source selector and active UBI identity must agree"
    return ""


def _target_sysupgrade_source_error(plan: InstallPlan) -> str:
    """Return the shared fail-closed source error for AM2 target sysupgrade.

    Both fresh execution and resume must apply this guard before opening a
    target session. Keeping the decision here prevents an early resume-state
    success from bypassing the executor's vendor-source refusal.
    """
    if plan.method != InstallMethod.TARGET_SYSUPGRADE:
        return ""
    if plan.source_firmware != "dcentos":
        return (
            "Target sysupgrade is executable only as a DCENT_OS self-update. "
            "Vendor-to-DCENT_OS first install remains EXPERIMENTAL / "
            "EVIDENCE-GAP until an authenticated, versioned first-install "
            "capsule supplies the complete runtime and persistent-state "
            "migration contract. No target session was opened. No package "
            "upload or target write was attempted."
        )

    live_route_error = am2_target_sysupgrade_miner_error(plan.miner)
    if live_route_error:
        return (
            "Target sysupgrade live route identity does not match the "
            f"admitted self-update route. {live_route_error} "
            "No target session was opened. No package upload or target "
            "write was attempted."
        )

    plan_target = _canonical_board_target(plan.board_target)
    plan_target_allowed = plan_target == "am2-s19pro" or plan_target.startswith("am2-s19j")
    if plan.board_family != "am2" or not plan_target_allowed:
        return (
            "Target sysupgrade plan is not an admitted AM2 S19 Pro/S19j "
            f"Pro self-update route: board_family={plan.board_family!r}, "
            f"board_target={plan.board_target!r}. No target session was "
            "opened. No package upload or target write was attempted."
        )
    return ""


async def _execute_s19k_track1_tmp(
    miner: Miner,
    plan: InstallPlan,
    progress: Callable[[int, str], None],
    start_time: float,
) -> InstallResult:
    """Track1 /tmp stage. Never flashes. Never stops bosminer."""

    from dcent_toolbox.core.s19k_track1_runtime import (
        locate_s19k_track1_runtime_binary,
        locate_s19k_track1_runtime_config,
        stage_s19k_track1_tmp,
    )

    binary = locate_s19k_track1_runtime_binary(
        Path(plan.runtime_binary_path) if plan.runtime_binary_path else None
    )
    config = locate_s19k_track1_runtime_config(
        Path(plan.runtime_config_local) if plan.runtime_config_local else None
    )
    if binary is None:
        return InstallResult(
            success=False,
            plan=plan,
            error=(
                "Track1 needs an ELF32 ARM hard-float dcentrald "
                "(armv7-unknown-linux-musleabihf). aarch64 is refused. "
                "Set DCENT_S19K_RUNTIME_BINARY. No NAND write was attempted."
            ),
            duration_seconds=time.time() - start_time,
        )
    if config is None:
        return InstallResult(
            success=False,
            plan=plan,
            error=(
                "Track1 needs a mining-off am3-s19k config "
                "(dcentrald_s19k_braiins_http8080.toml). "
                "Set DCENT_S19K_RUNTIME_CONFIG. No NAND write was attempted."
            ),
            duration_seconds=time.time() - start_time,
        )
    progress(10, "Track1 host-key /tmp stage (bosminer left running)")
    staged = await stage_s19k_track1_tmp(miner.ip, binary=binary, config=config, start=True)
    progress(90, staged.get("reason") or "track1-stage")
    return InstallResult(
        success=bool(staged.get("success")),
        plan=plan,
        error="" if staged.get("success") else str(staged.get("reason") or "track1-stage-failed"),
        post_verify=(
            f"track1 tmp {staged.get('remote_dir')} pid={staged.get('pid')} "
            f"admission={staged.get('admission') or 'unknown'} "
            f"flash_allowed=false mining_claimed=false bosminer_touched=false"
        ),
        runtime_pid=str(staged.get("pid") or ""),
        stage1_log=str(staged.get("log_tail") or ""),
        duration_seconds=time.time() - start_time,
    )


async def execute_install(
    miner: Miner,
    plan: InstallPlan,
    package: InstallPackage | None,
    password: str = "",
    on_progress: ProgressCallback | None = None,
    braiins_package_path: str | None = None,
    *,
    am2_first_install_inputs: Any = None,
    am2_transport: Any = None,
    am2_session_path: Path | None = None,
) -> InstallResult:
    """Execute the install plan: upload files, run stage1.sh, reboot, verify.

    SAFETY: stage1.sh is launched via nohup so it survives SSH disconnect.
    Progress is monitored by tailing the log file.

    Args:
        miner: Target miner.
        plan: Pre-created install plan.
        package: Validated firmware package.
        password: SSH password.
        on_progress: Optional callback for progress updates.

    Returns:
        InstallResult with success status and stage1 log.
    """
    start_time = time.time()
    stage1_log = ""

    def _progress(pct: int, msg: str):
        if on_progress:
            on_progress(pct, msg)

    source_error = _target_sysupgrade_source_error(plan)
    if source_error:
        return InstallResult(success=False, plan=plan, error=source_error,
                             duration_seconds=time.time() - start_time)

    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block

    if plan.method == InstallMethod.AMLOGIC_ROOTFS_WINDOW:
        executor_fact = _matched_install_support_fact(plan)
        if (
            executor_fact is None
            or executor_fact.planner_outcome != "supported"
            or executor_fact.install_method != InstallMethod.AMLOGIC_ROOTFS_WINDOW.value
        ):
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    "Amlogic rootfs-window executor policy refused this plan: "
                    "the exact detected target and route do not resolve to a "
                    "supported install fact."
                ),
                duration_seconds=time.time() - start_time,
            )

    policy_block = _persistent_policy_block(plan, executing=True)
    if policy_block:
        return InstallResult(
            success=False, plan=plan, error=policy_block,
            duration_seconds=time.time() - start_time,
        )

    write_block = first_install_write_block(
        plan.first_install,
        capability=plan.capability,
        miner=plan.miner,
        board_target=plan.board_target,
        guarded_amlogic_route=_plan_committed_guarded_amlogic_route(plan),
    )
    if (
        write_block
        and not _s19k_track1_runtime_detected(plan)
        and not _am2_s19pro_designed_route_detected(plan)
    ):
        return InstallResult(
            success=False,
            plan=plan,
            error=write_block,
            duration_seconds=time.time() - start_time,
        )

    if _s19k_track1_runtime_detected(plan):
        return await _execute_s19k_track1_tmp(miner, plan, _progress, start_time)

    if plan.is_blocked:
        return InstallResult(
            success=False,
            plan=plan,
            error=f"Blocked: {'; '.join(plan.blockers)}",
            duration_seconds=time.time() - start_time,
        )

    origin_error = await _origin_execution_error(plan, miner, package, password)
    if origin_error:
        return InstallResult(success=False, plan=plan, error=origin_error,
                             duration_seconds=time.time() - start_time)

    if plan.planner_outcome not in ("supported", "runtime-only"):
        return InstallResult(
            success=False,
            plan=plan,
            error=f"Planner outcome {plan.planner_outcome} is not executable.",
            duration_seconds=time.time() - start_time,
        )

    if plan.execution_mode == "runtime_only":
        evidence_dir: Path | None = None
        deploy_meta: dict = {}
        log_tail = ""
        config_used = ""
        runtime_pid = ""
        recovery_armed = False
        prior_service_running = False
        prior_runtime_running = False
        prior_runtime_exe = ""
        prior_runtime_argv: list[str] = []
        prior_runtime_config_path = ""
        prior_runtime_backup = ""
        prior_runtime_config_backup = ""
        recovery_plan = _runtime_service_recovery_plan(plan)
        session: SSHSession | None = None

        async def _capture_runtime_evidence_safe(
            error_msg: str, log_text: str, recovery_note: str = ""
        ) -> str:
            if evidence_dir is None:
                return ""
            try:
                evidence = await capture_runtime_deploy_evidence(
                    miner,
                    evidence_dir,
                    {
                        **deploy_meta,
                        "outcome": "failed",
                        "error": error_msg,
                        "recovery": recovery_note,
                    },
                    log_text,
                    password=password,
                )
                return evidence.get("artifact_dir", str(evidence_dir))
            except Exception:
                return str(evidence_dir)

        async def _restore_runtime_failure() -> str:
            if session is None or not recovery_armed:
                return ""

            if runtime_pid:
                await session.exec_command(
                    f"kill -TERM {runtime_pid} 2>/dev/null || true; sleep 2; "
                    f"kill -0 {runtime_pid} 2>/dev/null && kill -9 {runtime_pid} 2>/dev/null || true"
                )

            if _is_xil_quiet_runtime(plan):
                await session.exec_command("/tmp/xil_quiet_stop.sh >/dev/null 2>&1 || true")
                return "XIL quiet stop executed; reboot is recommended to restore BraiinsOS"

            if prior_runtime_running:
                if not prior_runtime_backup:
                    return "previous runtime was active before deploy and may need manual restart"
                await session.exec_command(
                    f"mv {prior_runtime_backup} {plan.runtime_binary_remote} 2>/dev/null || true"
                )
                if prior_runtime_config_backup and prior_runtime_config_path:
                    await session.exec_command(
                        f"mv {prior_runtime_config_backup} {prior_runtime_config_path} 2>/dev/null || true"
                    )
                if not prior_runtime_argv:
                    return "previous runtime was active before deploy and may need manual restart"
                restore_cmd = "nohup " + " ".join(shlex.quote(arg) for arg in prior_runtime_argv)
                exit_code, restored_pid = await session.exec_command(
                    f"{restore_cmd} >{plan.runtime_log_remote} 2>&1 & echo $!"
                )
                if exit_code == 0 and restored_pid.strip():
                    exit_code, alive = await session.exec_command(
                        f"kill -0 {restored_pid.strip()} 2>/dev/null && echo alive || echo dead"
                    )
                    if exit_code == 0 and alive.strip() == "alive":
                        return "previous runtime restart confirmed"
                return "previous runtime restart attempted but not confirmed"

            if not prior_service_running:
                return ""

            await session.exec_command(recovery_plan.restart_cmd)
            exit_code, running = await session.exec_command(
                f"if {recovery_plan.check_cmd}; then echo running; else echo stopped; fi"
            )
            if exit_code == 0 and running.strip() == "running":
                return f"previous {recovery_plan.label} restart confirmed"
            return f"previous {recovery_plan.label} restart attempted but not confirmed"

        async def _runtime_failure(error_msg: str, log_text: str = "") -> InstallResult:
            recovery_note = ""
            if recovery_armed:
                try:
                    recovery_note = await _restore_runtime_failure()
                except Exception as recovery_err:
                    recovery_note = f"recovery failed ({recovery_err})"

            evidence_dir_str = await _capture_runtime_evidence_safe(
                error_msg, log_text, recovery_note
            )
            final_error = (
                error_msg if not recovery_note else f"{error_msg} Recovery: {recovery_note}"
            )
            return InstallResult(
                success=False,
                plan=plan,
                error=final_error,
                stage1_log=log_text,
                runtime_pid=runtime_pid,
                evidence_dir=evidence_dir_str,
                duration_seconds=time.time() - start_time,
            )

        try:
            session = await _try_ssh_connect(miner.ip, password)
        except Exception as e:
            return InstallResult(
                success=False,
                plan=plan,
                error=f"Runtime-only deploy failed: {e}",
                duration_seconds=time.time() - start_time,
            )

        if session is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="SSH connection failed — all credentials rejected",
                duration_seconds=time.time() - start_time,
            )

        try:
            ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            evidence_dir = (
                Path(plan.artifact_dir)
                if plan.artifact_dir
                else Path("artifacts") / f"runtime-deploy-{miner.ip.replace('.', '_')}-{ts}"
            )
            runtime_binary = Path(plan.runtime_binary_path)
            deploy_meta = {
                "execution_mode": plan.execution_mode,
                "deployment_state": plan.deployment_state.value,
                "board_family": plan.board_family,
                "board_target": plan.board_target,
                "runtime_profile": plan.runtime_profile,
                "binary_local_path": str(runtime_binary),
                "binary_remote_path": plan.runtime_binary_remote,
                "binary_sha256": hashlib.sha256(runtime_binary.read_bytes()).hexdigest(),
                "binary_size": runtime_binary.stat().st_size,
                "args": plan.runtime_args,
            }
            _progress(5, "Preparing runtime staging area")
            await session.exec_command(f"mkdir -p $(dirname {plan.runtime_binary_remote})")

            config_text = ""
            uploaded_config_text = ""
            if plan.runtime_config_local:
                config_path = Path(plan.runtime_config_local).expanduser()
                if not config_path.is_file():
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error=f"Runtime config not found: {config_path}",
                        duration_seconds=time.time() - start_time,
                    )
                config_text = config_path.read_text(encoding="utf-8")
                uploaded_config_text = config_text
                config_used = plan.runtime_config_remote
                deploy_meta["config_source"] = "uploaded_local"
            else:
                exit_code, config_output = await session.exec_command(
                    "if [ -f /data/dcentrald.toml ]; then echo /data/dcentrald.toml; "
                    "elif [ -f /etc/dcentrald.toml ]; then echo /etc/dcentrald.toml; "
                    "elif [ -f /tmp/dcentrald.runtime.toml ]; then echo /tmp/dcentrald.runtime.toml; fi"
                )
                config_used = config_output.strip() if exit_code == 0 else ""
                if not config_used:
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error="No runtime config found on target. Provide --runtime-config.",
                        duration_seconds=time.time() - start_time,
                    )
                if config_used == "/tmp/dcentrald.runtime.toml":
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error="Only /tmp/dcentrald.runtime.toml is present on target. Provide --runtime-config or move a validated config into /data or /etc.",
                        duration_seconds=time.time() - start_time,
                    )
                exit_code, config_contents = await session.exec_command(f"cat {config_used}")
                config_text = config_contents if exit_code == 0 else ""
                if not config_text.strip():
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error=f"Selected runtime config is unreadable or empty: {config_used}",
                        duration_seconds=time.time() - start_time,
                    )
                deploy_meta["config_source"] = "remote_existing"

            try:
                api_port = _parse_runtime_http_port(config_text)
            except ValueError as e:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error=str(e),
                    duration_seconds=time.time() - start_time,
                )
            deploy_meta["config_used"] = config_used
            deploy_meta["config_sha256"] = hashlib.sha256(config_text.encode("utf-8")).hexdigest()
            deploy_meta["api_port"] = api_port

            if _is_xil_quiet_runtime(plan):
                _progress(18, "Staging XIL quiet handoff scripts")
                await _stage_xil_quiet_scripts(session)
                deploy_meta["xil_quiet_handoff"] = "staged"

            _progress(20, "Stopping existing daemons")
            exit_code, runtime_pids = await session.exec_command(
                "pidof dcentrald dcentrald_runtime 2>/dev/null || true"
            )
            if exit_code == 0 and runtime_pids.strip():
                prior_runtime_running = True
                first_pid = runtime_pids.split()[0]
                _, prior_runtime_exe = await session.exec_command(
                    f"readlink /proc/{first_pid}/exe 2>/dev/null || true"
                )
                prior_runtime_exe = prior_runtime_exe.strip()
                _, prior_cmdline = await session.exec_command(
                    f"tr '\0' '\n' </proc/{first_pid}/cmdline 2>/dev/null || true"
                )
                prior_runtime_argv = _parse_runtime_cmdline(prior_cmdline)
                prior_runtime_config_path = _extract_runtime_config_arg(prior_runtime_argv)

            exit_code, running_output = await session.exec_command(
                f"if {recovery_plan.check_cmd}; then echo running; else echo stopped; fi"
            )
            prior_service_running = exit_code == 0 and running_output.strip() == "running"
            recovery_armed = True

            await session.exec_command(
                "for pid in $(pidof dcentrald 2>/dev/null); do kill -TERM $pid 2>/dev/null || true; done; sleep 1; "
                "for pid in $(pidof dcentrald 2>/dev/null); do kill -9 $pid 2>/dev/null || true; done; true"
            )

            if _is_xil_quiet_runtime(plan):
                exit_code, stop_output = await session.exec_command(
                    recovery_plan.stop_cmd, timeout=70.0
                )
                if exit_code != 0:
                    return await _runtime_failure(
                        "XIL quiet handoff failed; dcentrald was not launched",
                        stop_output,
                    )
            else:
                await session.exec_command(recovery_plan.stop_cmd)

            exit_code, still_running = await session.exec_command(
                f"if {recovery_plan.check_cmd}; then echo running; else echo stopped; fi"
            )
            if exit_code != 0 or still_running.strip() != "stopped":
                return await _runtime_failure(
                    "Existing mining daemons could not be stopped cleanly"
                )

            _progress(35, f"Uploading runtime binary ({runtime_binary.stat().st_size // 1024}KB)")
            if prior_runtime_running:
                backup_source = prior_runtime_exe or plan.runtime_binary_remote
                candidate_backup = plan.runtime_binary_remote + ".bak"
                exit_code, backup_output = await session.exec_command(
                    f"cp {backup_source} {candidate_backup} 2>/dev/null && echo ok || echo fail"
                )
                if exit_code == 0 and backup_output.strip() == "ok":
                    prior_runtime_backup = candidate_backup

                if (
                    plan.runtime_config_local
                    and prior_runtime_config_path == plan.runtime_config_remote
                ):
                    candidate_config_backup = plan.runtime_config_remote + ".bak"
                    exit_code, backup_output = await session.exec_command(
                        f"cp {prior_runtime_config_path} {candidate_config_backup} 2>/dev/null && echo ok || echo fail"
                    )
                    if exit_code == 0 and backup_output.strip() == "ok":
                        prior_runtime_config_backup = candidate_config_backup

            if plan.runtime_config_local:
                _progress(10, "Uploading runtime config")
                await session.upload_bytes(
                    uploaded_config_text.encode("utf-8"),
                    plan.runtime_config_remote,
                )

            await session.upload_bytes(
                runtime_binary.read_bytes(),
                plan.runtime_binary_remote + ".new",
                mode=0o755,
            )
            exit_code, _ = await session.exec_command(
                f"chmod +x {plan.runtime_binary_remote}.new && mv {plan.runtime_binary_remote}.new {plan.runtime_binary_remote}"
            )
            if exit_code != 0:
                return await _runtime_failure("Failed to stage runtime binary on target")

            exit_code, _ = await session.exec_command(f": > {plan.runtime_log_remote}")
            if exit_code != 0:
                return await _runtime_failure(
                    f"Failed to prepare runtime log {plan.runtime_log_remote}"
                )

            args = " ".join(plan.runtime_args)
            config_arg = f"--config {config_used}" if config_used else ""
            launch_cmd = f"nohup {plan.runtime_binary_remote} {config_arg} {args} >{plan.runtime_log_remote} 2>&1 & echo $!"
            _progress(55, "Starting runtime binary")
            exit_code, pid_output = await session.exec_command(launch_cmd)
            runtime_pid = pid_output.strip() if exit_code == 0 else ""
            if not runtime_pid:
                return await _runtime_failure("Failed to start runtime binary")
            deploy_meta["pid"] = runtime_pid

            fatal_markers = [
                "panicked",
                "thread 'main' panicked",
                "dcentrald exited with error",
                "dcentrald (serial) exited with error",
                "Failed to bind HTTP server",
                "HTTP server exited with error",
                "failed to parse config file",
                "Failed to parse config",
                "Address already in use",
                "Permission denied",
                "No such file or directory",
            ]
            ready_markers = ["HTTP API server listening", "API servers started"]
            if plan.runtime_profile == "amlogic":
                ready_markers.append("Entering SERIAL mining mode (--serial-mining)")

            api_ready = False
            marker_ready = False
            log_tail = ""
            deadline = time.time() + 30.0
            while time.time() < deadline:
                exit_code, alive = await session.exec_command(
                    f"kill -0 {runtime_pid} 2>/dev/null && echo alive || echo dead"
                )
                if exit_code != 0 or alive.strip() != "alive":
                    _, log_tail = await session.exec_command(
                        f"tail -80 {plan.runtime_log_remote} 2>/dev/null || true"
                    )
                    return await _runtime_failure(
                        "Runtime binary exited before becoming ready", log_tail
                    )

                exit_code, exe_path = await session.exec_command(
                    f"readlink /proc/{runtime_pid}/exe 2>/dev/null || true"
                )
                if plan.runtime_binary_remote not in exe_path.strip():
                    _, log_tail = await session.exec_command(
                        f"tail -80 {plan.runtime_log_remote} 2>/dev/null || true"
                    )
                    return await _runtime_failure(
                        f"Runtime PID is not executing {plan.runtime_binary_remote}", log_tail
                    )

                _, log_tail = await session.exec_command(
                    f"tail -120 {plan.runtime_log_remote} 2>/dev/null || true"
                )
                if any(marker in log_tail for marker in fatal_markers):
                    return await _runtime_failure(
                        "Fatal startup marker detected in runtime log", log_tail
                    )
                marker_ready = any(marker in log_tail for marker in ready_markers)

                _, http_probe = await session.exec_command(
                    f"wget -q -O - http://127.0.0.1:{api_port}/api/auth/status 2>/dev/null || true"
                )
                api_ready = "password_set" in http_probe
                if not api_ready:
                    payload = await http_get_json(
                        f"http://{miner.ip}:{api_port}/api/auth/status",
                        timeout=2.0,
                    )
                    api_ready = auth_status_password_set(payload)

                if api_ready and marker_ready:
                    break
                await asyncio.sleep(2)

            if not marker_ready:
                return await _runtime_failure("Runtime log never reached a ready state", log_tail)
            if not api_ready:
                return await _runtime_failure(
                    f"Runtime API never became ready on port {api_port}", log_tail
                )

            _progress(90, "Runtime deploy active")
            evidence_dir_str = ""
            if evidence_dir is not None:
                try:
                    evidence = await capture_runtime_deploy_evidence(
                        miner,
                        evidence_dir,
                        {**deploy_meta, "outcome": "success"},
                        log_tail,
                        password=password,
                    )
                    evidence_dir_str = evidence.get("artifact_dir", str(evidence_dir))
                except Exception:
                    evidence_dir_str = str(evidence_dir)
            if prior_runtime_backup:
                await session.exec_command(f"rm -f {prior_runtime_backup} 2>/dev/null || true")
            if prior_runtime_config_backup:
                await session.exec_command(
                    f"rm -f {prior_runtime_config_backup} 2>/dev/null || true"
                )
            return InstallResult(
                success=True,
                plan=plan,
                stage1_log=log_tail,
                post_verify=f"runtime-only active (pid={runtime_pid}, config={config_used}, api_port={api_port})",
                runtime_pid=runtime_pid,
                evidence_dir=evidence_dir_str,
                duration_seconds=time.time() - start_time,
            )
        except Exception as e:
            return await _runtime_failure(f"Runtime-only deploy failed: {e}", log_tail)
        finally:
            try:
                session.close()
            except Exception:
                pass

    # ── CE-018: central fail-closed restore-verified chokepoint ──────────────
    # Bind the destructive executor to the same immutable package captured by
    # the plan. This runs before any persistent route opens a target session.
    package_identity_error = _install_package_identity_error(plan, package)
    if package_identity_error:
        return InstallResult(
            success=False,
            plan=plan,
            error=package_identity_error,
            duration_seconds=time.time() - start_time,
        )

    if plan.method == InstallMethod.S9_STOCK95_SYSUPGRADE:
        from dcent_toolbox.unlocks.s9_stock95_host import write_stock95_sysupgrade
        source_error = _s9_stock95_source_error(plan)
        if source_error or package is None or not plan.artifact_dir:
            return InstallResult(
                success=False, plan=plan,
                error=source_error or "Stock95 requires its exact signed package and evidence directory",
                duration_seconds=time.time() - start_time,
            )
        # This route never reaches AM2 restore/lab gates or any stage1 writer.
        # Full detached authority is reverified inside the sole host executor.
        result = await write_stock95_sysupgrade(
            plan.miner, package, Path(plan.artifact_dir), password=password,
        )
        return InstallResult(
            success=result.get("match") is True, plan=plan,
            stage1_log=json.dumps(result, indent=2),
            post_verify=("Stock95 opposite-slot boot, positive health and exact committed transaction verified"
                         if result.get("match") is True else ""),
            error=result.get("verify_error", ""), evidence_dir=plan.artifact_dir,
            duration_seconds=time.time() - start_time,
        )

    # Single pre-dispatch gate for every restore-gated persistent/destructive
    # write method, routed by plan.method (NOT board_family) so the
    # TARGET_SYSUPGRADE board_family nesting hole cannot recur. Runs BEFORE any
    # method-specific executor dispatches below. This is an ADDED central layer:
    # the per-method inline inspector checks in each branch stay in place
    # (defense-in-depth). For a non-restore-gated method it is a no-op
    # (byte-identical). Reached only for persistent installs — the runtime-only
    # (/tmp, reversible) path above always returns before here.
    _central_expected_sha = (
        _target_sysupgrade_package_sha256(package)
        if plan.method == InstallMethod.TARGET_SYSUPGRADE
        else None
    )
    _central_refusal = require_restore_verified_for_write(
        plan, expected_package_sha256=_central_expected_sha
    )
    if _central_refusal:
        return InstallResult(
            success=False,
            plan=plan,
            error=_central_refusal,
            evidence_dir=plan.artifact_dir,
            duration_seconds=time.time() - start_time,
        )

    # Direct AM2 first-install executors (BraiinsOS / LuxOS dual-UBI & 8-part stock)
    if plan.method in (InstallMethod.AM2_FIRST_INSTALL, InstallMethod.AM2_STOCK8_FIRST_INSTALL):
        from dcent_toolbox.core.am2_first_install_executor import (
            Am2FirstInstallError,
            ParamikoAm2TargetTransport,
            execute_am2_first_install,
        )
        from dcent_toolbox.core.am2_stock8_executor import execute_am2_stock8_first_install

        if am2_first_install_inputs is None:
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    f"{plan.method.value} requires explicit Am2FirstInstallInputs / "
                    "Am2Stock8Inputs (capsule, artifact_dir, recovery_image, recovery_sha256, config)."
                ),
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        session_file = (
            Path(am2_session_path)
            if am2_session_path is not None
            else Path(plan.artifact_dir or ".") / f"{plan.method.value}-session.json"
        )
        transport = am2_transport
        if transport is None:
            user = (miner.credentials[0] if miner.credentials else "root")
            pwd = password or (miner.credentials[1] if miner.credentials else "")
            transport = ParamikoAm2TargetTransport(
                target_host=miner.ip,
                username=user,
                password=pwd or None,
                known_hosts=Path(plan.artifact_dir or ".") / "known_hosts",
            )
        _progress(15, f"Executing {plan.method.value}")
        try:
            if plan.method == InstallMethod.AM2_STOCK8_FIRST_INSTALL:
                session_receipt = execute_am2_stock8_first_install(
                    am2_first_install_inputs,
                    transport,
                    session_file,
                    confirm=True,
                )
            else:
                session_receipt = execute_am2_first_install(
                    am2_first_install_inputs,
                    transport,
                    session_file,
                    confirm=True,
                )
        except (Am2FirstInstallError, OSError, ValueError) as exc:
            return InstallResult(
                success=False,
                plan=plan,
                error=f"{plan.method.value} failed: {exc}",
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        _progress(100, f"{plan.method.value} committed and verified")
        return InstallResult(
            success=True,
            plan=plan,
            stage1_log=json.dumps(session_receipt, indent=2),
            post_verify=f"{plan.method.value} committed and verified; reboot not sent",
            evidence_dir=plan.artifact_dir,
            duration_seconds=time.time() - start_time,
        )

    if plan.method == InstallMethod.AMLOGIC_7MTD_NVDATA_UBIFS:
        from dcent_toolbox.core.amlogic_7mtd_install import (
            Aml7MtdError,
            stage_7mtd_nvdata_bundle,
        )
        from dcent_toolbox.core.install_package import _load_release_pubkey_bytes

        if package is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic 7-MTD UBIFS nvdata install requires a signed bundle/package",
                duration_seconds=time.time() - start_time,
            )
        if not plan.artifact_dir:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic 7-MTD UBIFS nvdata install requires --artifact-dir with verified 7-MTD backup evidence",
                duration_seconds=time.time() - start_time,
            )
        if "root-ssh" not in plan.available_capabilities:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic 7-MTD UBIFS nvdata install requires root SSH",
                duration_seconds=time.time() - start_time,
            )
        pubkey_bytes = _load_release_pubkey_bytes()
        if not pubkey_bytes:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic 7-MTD UBIFS nvdata install requires a trusted Ed25519 release public key",
                duration_seconds=time.time() - start_time,
            )
        bundle_dir = Path(getattr(package, "bundle_dir", "") or Path(package.archive_path).parent)
        ssh_user, ssh_pwd = (
            plan.miner.credentials
            if getattr(plan.miner, "credentials", None)
            else ("root", password)
        )
        try:
            _progress(15, "Staging signed 7-MTD UBIFS nvdata A/B bundle (mtd0..mtd5 untouched)")
            res = await stage_7mtd_nvdata_bundle(
                plan.miner,
                bundle_dir=bundle_dir,
                artifact_dir=Path(plan.artifact_dir),
                release_pubkey=pubkey_bytes,
                board_target=_canonical_board_target(plan.board_target),
                version=package.manifest.version,
                manifest_sha256=package.archive_sha256,
                user=ssh_user,
                password=ssh_pwd or password,
                dry_run=dry_run,
            )
        except (Aml7MtdError, OSError, ValueError) as exc:
            return InstallResult(
                success=False,
                plan=plan,
                error=str(exc),
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        _progress(100, "7-MTD UBIFS nvdata A/B bundle staged and rollback armed")
        return InstallResult(
            success=True,
            plan=plan,
            stage1_log=json.dumps(res, indent=2),
            post_verify="7-MTD UBIFS nvdata A/B bundle staged, readback verified, and rollback armed; mtd0..mtd5 untouched",
            evidence_dir=plan.artifact_dir,
            duration_seconds=time.time() - start_time,
        )

    if plan.method == InstallMethod.CV1835_NVDATA_OVERLAY:
        from dcent_toolbox.core.cv1835_nvdata_runtime import (
            Cv1835RuntimeRefused,
            plan_cv1835_runtime_staging,
        )

        if package is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="CV1835 reversible /nvdata/p3 overlay install requires a signed package",
                duration_seconds=time.time() - start_time,
            )
        bundle_dir = Path(getattr(package, "bundle_dir", "") or Path(package.archive_path).parent)
        try:
            _progress(25, "Validating reversible CV1835 /nvdata overlay plan (fip.bin/gpt.img/p1 untouched)")
            staged_plan = plan_cv1835_runtime_staging(
                target=plan.board_target,
                bundle_dir=bundle_dir,
            )
        except (Cv1835RuntimeRefused, OSError, ValueError) as exc:
            return InstallResult(
                success=False,
                plan=plan,
                error=str(exc),
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        _progress(100, "CV1835 reversible /nvdata overlay verified")
        return InstallResult(
            success=True,
            plan=plan,
            stage1_log=json.dumps(staged_plan, indent=2),
            post_verify="CV1835 reversible /nvdata overlay verified (fip.bin, gpt.img, and p1 boot.emmc untouched)",
            evidence_dir=plan.artifact_dir,
            duration_seconds=time.time() - start_time,
        )

    # Stock-direct two-reboot flow — delegate to stock_installer
    if plan.method == InstallMethod.AMLOGIC_ROOTFS_WINDOW:
        if package is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic rootfs-window install requires a firmware package",
                duration_seconds=time.time() - start_time,
            )
        route_error = _validate_amlogic_rootfs_window_route(plan, package)
        if route_error:
            return InstallResult(
                success=False,
                plan=plan,
                error=route_error,
                duration_seconds=time.time() - start_time,
            )
        if not plan.artifact_dir:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic rootfs-window install requires --artifact-dir with restore_verified evidence",
                duration_seconds=time.time() - start_time,
            )
        if "root-ssh" not in plan.available_capabilities:
            return InstallResult(
                success=False,
                plan=plan,
                error="Amlogic rootfs-window install requires root SSH",
                duration_seconds=time.time() - start_time,
            )
        artifact_state, artifact_guidance = inspect_amlogic_artifact_state(
            plan.miner, Path(plan.artifact_dir)
        )
        if artifact_state != "restore_verified":
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    "Amlogic rootfs-window install requires restore_verified "
                    f"artifact evidence: {artifact_guidance}"
                ),
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        payload_error = _validate_amlogic_rootfs_window_payload(package, plan)
        if payload_error:
            return InstallResult(
                success=False,
                plan=plan,
                error=payload_error,
                duration_seconds=time.time() - start_time,
            )

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "wb",
                prefix="dcent-amlogic-rootfs-",
                suffix=".uimage",
                delete=False,
            ) as tmp:
                tmp.write(package.rootfs)
                tmp_path = Path(tmp.name)

            _progress(10, "Writing Amlogic rootfs window")
            evidence = Path(plan.artifact_dir)
            try:
                result = await write_amlogic_rootfs_window(plan.miner, tmp_path, evidence, password=password)
            except OSError:
                if not os.path.lexists(evidence / AMLOGIC_WINDOW_PENDING):
                    raise
                result = None
            if not result:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error=("Amlogic rootfs-window write or readback did not complete. "
                           "Keep power on. Confirm the writer stopped and verify the window before retrying or rebooting."),
                    write_outcome=("indeterminate" if os.path.lexists(evidence / AMLOGIC_WINDOW_PENDING) else ""),
                    evidence_dir=plan.artifact_dir,
                    duration_seconds=time.time() - start_time,
                )
            stage1_log = json.dumps(result, indent=2)
            if not result.get("match"):
                return InstallResult(
                    success=False,
                    plan=plan,
                    stage1_log=stage1_log,
                    error="Amlogic rootfs-window write readback mismatched. Do not reboot.",
                    evidence_dir=plan.artifact_dir,
                    duration_seconds=time.time() - start_time,
                )
            _progress(100, "Amlogic rootfs readback verified and recovery flag armed")
            post_verify_msg = (
                "Amlogic rootfs window nandwrite -p + SHA/CRC readback verified "
                "and recovery flag 0x01 at 0x04D00000 + firstboot=1 armed; reboot not sent"
                if result.get("recovery_flag_armed")
                else "Amlogic rootfs window write/readback verified; reboot not sent"
            )
            return InstallResult(
                success=True,
                plan=plan,
                stage1_log=stage1_log,
                post_verify=post_verify_msg,
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    if plan.method in (InstallMethod.STOCK_PHASE1, InstallMethod.STOCK_PHASE2):
        from dcent_toolbox.core.stock_installer import install_stock_to_dcentos, resume_stock_carrier_phase2
        stock_executor = (resume_stock_carrier_phase2 if plan.method == InstallMethod.STOCK_PHASE2
                          else install_stock_to_dcentos)
        stock_result = await stock_executor(
            ip=miner.ip,
            password=password or "",
            dcentos_package=package,
            braiins_package_path=braiins_package_path,
            install_origin=plan.source_firmware,
            on_progress=on_progress,
        )
        stock_phase_summary = (
            f"Phase1={'OK' if stock_result.phase1_complete else 'FAIL'} "
            f"Phase2={'OK' if stock_result.phase2_complete else 'FAIL'}"
        )
        stock_post_verify = (
            f"{stock_phase_summary}; {stock_result.post_verify}"
            if stock_result.post_verify
            else stock_phase_summary
        )
        return InstallResult(
            success=stock_result.success,
            plan=plan,
            stage1_log=stock_result.log,
            post_verify=stock_post_verify,
            error=stock_result.error,
            discovered_ip=stock_result.discovered_ip,
            duration_seconds=stock_result.duration_seconds,
        )

    # AM2 target_sysupgrade is currently a DCENT_OS self-update transaction.
    # Vendor-source first install requires a separately authenticated capsule
    # with complete runtime, trust, and persistent-state migration ownership.
    # Refuse before package materialization, upload, or any target write even
    # when a caller constructs a synthetic method-bearing plan.
    if plan.method == InstallMethod.TARGET_SYSUPGRADE:
        if package is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="Target sysupgrade install requires a firmware package",
                duration_seconds=time.time() - start_time,
            )
        if not plan.artifact_dir:
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    "Target sysupgrade install requires --artifact-dir with "
                    "restore_verified evidence"
                ),
                duration_seconds=time.time() - start_time,
            )
        if "root-ssh" not in plan.available_capabilities:
            return InstallResult(
                success=False,
                plan=plan,
                error="Target sysupgrade install requires root SSH",
                duration_seconds=time.time() - start_time,
            )
        if not _am2_persistent_gate_satisfied(plan):
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    "Target sysupgrade install requires the explicit "
                    "--accept-am2-persistent-lab operator opt-in"
                ),
                duration_seconds=time.time() - start_time,
            )
        if not getattr(plan, "am2_recovery_staged", False):
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    "Target sysupgrade install requires --i-have-recovery "
                    "after serial/SD recovery is staged. This route does "
                    "not provide automatic rollback after power-cycle."
                ),
                duration_seconds=time.time() - start_time,
            )
        # G5 / Gate 8a (Sweep-v3 XIL-goal): the documented "ed25519-signed
        # sysupgrade package" contract on this route was DESCRIBED in the
        # InstallSupportFact notes but NOT enforced — the F-1 planner
        # branch sets TARGET_SYSUPGRADE and early-returns BEFORE the
        # planner-level signature gate (installer.py ~3047), and this
        # executor had no signature guard, so an UNSIGNED package would
        # be flashed to a home miner's inactive NAND slot. Enforce Gate 8a
        # here — the unmissable last line before the destructive write,
        # consistent with this branch's other 4 hard guards. Require a
        # *verified* signature ("signed"). The explicit lab override is valid
        # only for a loader-verified unsigned-lab/v1 package; it can never
        # authorize invalid, unverifiable, authority-profile, or legacy input.
        _sig_status = package.signature_status
        _lab_override = bool(
            getattr(plan, "_accept_unsigned_package_lab_only", False)
            and package.is_unsigned_lab_planning_package
            and _sig_status == "unsigned"
        )
        if _sig_status != "signed" and not _lab_override:
            return InstallResult(
                success=False,
                plan=plan,
                error=(
                    "Target sysupgrade install requires an ed25519-signed "
                    "package (pre_flash_validate.sh Gate 8a) before the "
                    f"persistent NAND flash — package signature_status="
                    f"{_sig_status}. Re-build with a release signing key, or "
                    "use an exact unsigned-lab/v1 package with the explicit "
                    "lab override."
                ),
                duration_seconds=time.time() - start_time,
            )

        tmp_path: Path | None = None
        try:
            _expected_target_sha = _target_sysupgrade_package_sha256(package)
            if _expected_target_sha is None:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error=(
                        "Target sysupgrade package has no valid immutable source "
                        "archive identity. Reload the original tar package."
                    ),
                    duration_seconds=time.time() - start_time,
                )
            if plan.board_family == "am2" and plan.artifact_dir:
                artifact_state, artifact_guidance = inspect_am2_artifact_state(
                    plan.miner,
                    Path(plan.artifact_dir),
                    expected_package_sha256=_expected_target_sha,
                )
                if artifact_state != "restore_verified":
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error=(
                            "AM2 restore-action proof is not bound to the "
                            "selected sysupgrade package. "
                            f"{artifact_guidance}"
                        ),
                        evidence_dir=plan.artifact_dir,
                        duration_seconds=time.time() - start_time,
                    )
            with tempfile.NamedTemporaryFile(
                "wb",
                prefix="dcent-target-sysupgrade-",
                suffix=".tar",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
            try:
                materialized_sha = _materialize_target_sysupgrade_archive(
                    package,
                    tmp_path,
                )
            except ValueError as exc:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error=f"Target sysupgrade archive materialization failed: {exc}",
                    duration_seconds=time.time() - start_time,
                )
            if materialized_sha != _expected_target_sha:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error="Target sysupgrade archive changed after planning",
                    duration_seconds=time.time() - start_time,
                )

            _progress(10, "Uploading target sysupgrade tarball")
            # The PROVEN am2 A/B NAND writer's raw-squashfs lab path
            # needs BOTH lab env keys
            # (DCENT_PACKAGE_STATUS=unvalidated_target_sysupgrade +
            # DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1); key 1 alone makes it
            # `exit 1`. Thread the operator's EXISTING explicit
            # authorization — this is exactly the Gate-8a "writer
            # reached" predicate enforced just above (a *verified*
            # signature OR the explicit
            # --accept-unsigned-package-lab-only override). It is the
            # IDENTICAL condition under which this code path runs at
            # all; the runner gates BOTH keys on it together, so a
            # non-authorized run never reaches here and, if it did,
            # neither key would be emitted and the proven writer would
            # default-refuse (gate intact — never a standalone bypass).
            # Current rule: signed release/beta tars run with NO
            # unsigned-lab env. Only the explicit unsigned-package lab
            # override sets allow_unsigned_lab=True.
            _allow_unsigned_lab = _lab_override
            result = await write_target_sysupgrade(
                plan.miner,
                tmp_path,
                Path(plan.artifact_dir),
                password=password,
                allow_unsigned_lab=_allow_unsigned_lab,
            )
            if not result:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error="Target sysupgrade write failed (transport/auth)",
                    duration_seconds=time.time() - start_time,
                )
            stage1_log = json.dumps(result, indent=2)
            if not result.get("match"):
                err = result.get("verify_error") or (
                    "Target sysupgrade V1-V14 verification failed. Do not promote this miner."
                )
                return InstallResult(
                    success=False,
                    plan=plan,
                    stage1_log=stage1_log,
                    error=err,
                    evidence_dir=plan.artifact_dir,
                    duration_seconds=time.time() - start_time,
                )
            _progress(100, "Target sysupgrade V1-V14 verified")
            return InstallResult(
                success=True,
                plan=plan,
                stage1_log=stage1_log,
                post_verify=(
                    "Target sysupgrade dual-slot inactive-slot flash + "
                    "V1-V14 verified; reboot not sent — power-cycle the unit "
                    "to boot the new slot"
                ),
                evidence_dir=plan.artifact_dir,
                duration_seconds=time.time() - start_time,
            )
        finally:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)

    try:
        if package is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="Persistent install requires a firmware package",
                duration_seconds=time.time() - start_time,
            )
        session = await _try_ssh_connect(miner.ip, password)
        if session is None:
            return InstallResult(
                success=False,
                plan=plan,
                error="SSH connection failed — all credentials rejected",
                duration_seconds=time.time() - start_time,
            )

        try:
            # /data free-space preflight — staging on /tmp blew the 64 MB
            # tmpfs on S9 historically.
            # rootfs.squashfs (~21 MB) + kernel.bin + env + intent must fit
            # with headroom. Require at least 50 MB free on /data.
            _progress(3, "Preparing /data staging root")
            prep_exit, _ = await session.exec_command("mkdir -p /data", timeout=10.0)
            if prep_exit != 0:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error="/data staging root could not be created on the target.",
                    duration_seconds=time.time() - start_time,
                )

            _progress(4, "Checking /data free space for staging")
            df_exit, df_out = await session.exec_command(
                "df -Pk /data 2>/dev/null | awk 'NR==2 {print $4}'",
                timeout=10.0,
            )
            data_free_kb = 0
            if df_exit == 0:
                try:
                    data_free_kb = int(df_out.strip())
                except (ValueError, AttributeError):
                    data_free_kb = 0
            required_kb = max(51200, (len(package.rootfs) + 16 * 1024 * 1024) // 1024)
            # Refusal vocabulary is shared with the F-05 staging preflight
            # (core/staging_preflight.py) so every flash route reports the
            # same need/have/path numbers.
            if data_free_kb < required_kb:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error=(
                        f"staging preflight refused at /data: "
                        f"need {required_kb // 1024} MiB "
                        f"({required_kb * 1024} bytes), have "
                        f"{data_free_kb // 1024} MiB "
                        f"({data_free_kb * 1024} bytes) free. Clear "
                        f"/data/dcent_install or other staged artifacts "
                        f"first."
                    ),
                    duration_seconds=time.time() - start_time,
                )
            # Verify /data is writable
            wr_exit, wr_out = await session.exec_command(
                "touch /data/.dcent_stage_check 2>/dev/null && rm -f /data/.dcent_stage_check && echo yes || echo no",
                timeout=10.0,
            )
            if wr_exit != 0 or wr_out.strip() != "yes":
                return InstallResult(
                    success=False,
                    plan=plan,
                    error="/data is not writable on the target — sysupgrade staging requires a writable /data.",
                    duration_seconds=time.time() - start_time,
                )

            # Create staging directory
            _progress(5, "Preparing staging area")
            await session.exec_command("mkdir -p /data/dcent_install")

            # Upload rootfs
            _progress(10, f"Uploading rootfs ({len(package.rootfs) // 1024}KB)")
            await session.upload_bytes(package.rootfs, "/data/dcent_install/rootfs.squashfs")

            install_intent = build_install_intent(
                install_origin=plan.source_firmware,
                bootstrap_transport="ssh",
                install_method=plan.method.value,
                target_ip=miner.ip,
                model=plan.identity.model,
                hostname=plan.identity.hostname,
                mac=plan.identity.mac,
                hwid=plan.identity.hwid,
                package_version=package.manifest.version,
                package_model=package.manifest.model,
                board_family=package.manifest.board_family,
                board_target=package.manifest.board_target,
                package_type=package.manifest.package_type,
            )
            install_intent_sha256 = hashlib.sha256(install_intent).hexdigest()
            _progress(15, "Uploading install metadata")
            await session.upload_bytes(
                install_intent,
                "/data/dcent_install/install_intent.json",
            )

            # Upload kernel. The inactive-slot A/B install builds a FRESH UBI on
            # the target slot, so it must write a BOOTABLE kernel into the new
            # slot's kernel volume. The S9 boot does `ubi read kernel && bootm`,
            # which ONLY accepts a uImage (0x27051956) or FIT (0xd00dfeed) — a
            # bare ARM zImage is rejected ("Bad Magic Number") and the unit HANGS
            # at boot. THIS IS THE .135 BRICK: the 118 package shipped a bare
            # zImage. So we REQUIRE the package's own kernel to be bootm-able and
            # REFUSE otherwise BEFORE any NAND write — never substitute a
            # different/mismatched-version kernel (e.g. the bundled BraiinsOS
            # fit.itb is 4.4.0-xilinx, but the DCENT_OS rootfs modules are 4.4.92).
            kernel_bytes = package.kernel
            kernel_sha = package.kernel_sha256
            have_kernel = bool(plan.needs_kernel and kernel_bytes)
            if plan.method == InstallMethod.UBI_CREATE_INACTIVE:
                _BOOTM_MAGICS = (b"\x27\x05\x19\x56", b"\xd0\x0d\xfe\xed")  # uImage, FIT
                if not kernel_bytes:
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error=(
                            "Inactive-slot install needs a bootable kernel in the "
                            "DCENT_OS package, but it ships none. Supply a package "
                            "whose kernel is a uImage/FIT (not a bare zImage)."
                        ),
                        duration_seconds=time.time() - start_time,
                    )
                if kernel_bytes[:4] not in _BOOTM_MAGICS:
                    return InstallResult(
                        success=False,
                        plan=plan,
                        error=(
                            "Refusing install: the DCENT_OS package kernel is NOT a "
                            f"bootm-able image (magic=0x{kernel_bytes[:4].hex()}; "
                            "expected uImage 0x27051956 or FIT 0xd00dfeed). A bare "
                            "zImage is rejected by U-Boot `bootm` and HANGS the slot "
                            "at boot — this is the .135 brick. Rebuild the package "
                            "with a proper FIT kernel (4.4.92 + S9 DTB)."
                        ),
                        duration_seconds=time.time() - start_time,
                    )
            if have_kernel:
                _progress(
                    25,
                    f"Uploading kernel ({len(kernel_bytes) // 1024}KB, "
                    f"bootm-format 0x{kernel_bytes[:4].hex()} verified)",
                )
                await session.upload_bytes(kernel_bytes, "/data/dcent_install/kernel.bin")

            # Build and upload U-Boot env if needed
            env_sha256 = None
            if plan.needs_uboot_env:
                _progress(30, "Building U-Boot environment")
                # Read existing env from mtd4
                existing_env = None
                if plan.method in (InstallMethod.SYSUPGRADE, InstallMethod.UBI_CREATE):
                    exit_code, env_output = await session.exec_command(
                        "nanddump /dev/mtd4 -l 131072 --bb=skipbad 2>/dev/null | base64",
                        timeout=30.0,
                    )
                    if exit_code == 0 and env_output.strip():
                        try:
                            env_data = base64.b64decode(env_output.strip())
                            if len(env_data) >= ENV_SIZE:
                                existing_env = env_data
                            else:
                                log.warning(
                                    f"U-Boot env dump short: {len(env_data)} bytes "
                                    f"(expected {ENV_SIZE}), building env from scratch"
                                )
                        except Exception:
                            log.warning("Failed to decode existing U-Boot env")

                # Determine firmware slot
                if plan.method == InstallMethod.SYSUPGRADE:
                    target_slot = 2 if plan.active_slot == "1" else 1
                else:
                    target_slot = 1  # Default to slot 1 for fresh installs

                env_bin = build_install_env(
                    firmware_slot=target_slot,
                    mac=plan.identity.mac or None,
                    hwid=plan.identity.hwid or None,
                    existing_env=existing_env,
                )
                env_sha256 = hashlib.sha256(env_bin).hexdigest()

                _progress(35, "Uploading U-Boot environment")
                await session.upload_bytes(env_bin, "/data/dcent_install/uboot_env.bin")

            # Inactive-slot A/B install: probe a free UBI device number (the
            # running firmware owns ubi0) and size the fresh rootfs volume well
            # above the payload — the firmware partition is 95 MiB, so the old
            # 20 MiB hardcode (only ~0.4 MiB over a 19.57 MiB rootfs) becomes a
            # comfortable margin with room for future rootfs growth.
            ubi_dev = 0
            rootfs_vol_size = "20MiB"
            if plan.method == InstallMethod.UBI_CREATE_INACTIVE:
                ubi_dev = await _probe_free_ubi_dev(session)
                want_mib = max(28, (len(package.rootfs) // (1024 * 1024)) + 8)
                rootfs_vol_size = f"{want_mib}MiB"
                _progress(
                    38,
                    f"Inactive slot mtd{plan.target_mtd} -> ubi{ubi_dev}, "
                    f"rootfs volume {rootfs_vol_size}",
                )

            # Generate stage1.sh
            _progress(40, "Generating install script")
            stage1_script = build_stage1(
                method=plan.method,
                rootfs_sha256=package.rootfs_sha256,
                kernel_sha256=kernel_sha,
                env_sha256=env_sha256,
                install_intent_sha256=install_intent_sha256,
                target_mtd=plan.target_mtd,
                active_slot=plan.active_slot or "1",
                has_kernel=have_kernel,
                has_uboot_env=plan.needs_uboot_env,
                has_install_intent=True,
                ubi_dev=ubi_dev,
                rootfs_vol_size=rootfs_vol_size,
                # Defense-in-depth: build_stage1 refuses to emit a raw
                # /dev/mtd4 env-flip for a weak-ECC family (am2). The planner
                # already routes am2 to TARGET_SYSUPGRADE/runtime, so this is
                # belt-and-suspenders against a future planner regression.
                board_family=plan.board_family,
            )

            # Validate stage1 safety
            violations = validate_stage1_safety(
                stage1_script,
                method=plan.method,
                target_mtd=plan.target_mtd,
            )
            if violations:
                return InstallResult(
                    success=False,
                    plan=plan,
                    error=f"Stage1 safety violations: {'; '.join(violations)}",
                    duration_seconds=time.time() - start_time,
                )

            # Upload stage1.sh
            _progress(45, "Uploading install script")
            await session.upload_bytes(
                stage1_script.encode("utf-8"),
                "/data/dcent_install/stage1.sh",
                mode=0o755,
            )

            # Execute stage1.sh via nohup (SSH-drop safe)
            # The script runs detached from SSH — if connection drops, it continues.
            # Progress is monitored by tailing the log file.
            _progress(50, "Running install script on miner (SSH-drop safe)")

            # Launch stage1 detached, then tail its log for progress
            launch_cmd = (
                "if command -v nohup >/dev/null 2>&1; then "
                "  nohup sh /data/dcent_install/stage1.sh "
                ">/data/dcent_install/stage1.log 2>&1 & "
                "elif command -v setsid >/dev/null 2>&1; then "
                "  setsid sh /data/dcent_install/stage1.sh "
                ">/data/dcent_install/stage1.log 2>&1 & "
                "else "
                "  ( trap '' HUP; sh /data/dcent_install/stage1.sh "
                ">/data/dcent_install/stage1.log 2>&1 ) & "
                "fi; "
                "STAGE1_PID=$!; "
                "echo DCENT_LAUNCHED_PID=$STAGE1_PID; "
                # Tail the log, following until the process exits.
                # BusyBox tail doesn't support --pid, so we poll.
                "while kill -0 $STAGE1_PID 2>/dev/null; do "
                "  sleep 1; "
                "done; "
                "wait $STAGE1_PID 2>/dev/null; "
                "echo DCENT_EXIT_CODE=$?; "
                "cat /data/dcent_install/stage1.log"
            )

            def _on_stage1_line(line: str):
                """Parse progress markers from stage1 stdout."""
                if line.startswith("DCENT_PROGRESS:"):
                    parts = line.split(":", 2)
                    if len(parts) >= 3:
                        try:
                            pct = int(parts[1])
                            _progress(pct, parts[2])
                        except ValueError:
                            pass
                elif line.startswith("DCENT_ERROR:"):
                    log.error(f"stage1 error: {line}")
                elif line.startswith("DCENT_STAGE:"):
                    log.info(f"stage1: {line.split(':', 1)[1]}")

            exit_code, raw_output = await session.exec_streaming(
                launch_cmd,
                on_line=_on_stage1_line,
                timeout=600.0,
            )

            # Parse the actual stage1 exit code from output
            stage1_exit_code = exit_code
            for out_line in raw_output.splitlines():
                if out_line.startswith("DCENT_EXIT_CODE="):
                    try:
                        stage1_exit_code = int(out_line.split("=", 1)[1])
                    except ValueError:
                        pass

            # Extract stage1 log (everything after DCENT_LAUNCHED_PID line)
            stage1_log = raw_output

            if stage1_exit_code != 0:
                # For the inactive-slot route, a failure after the ubiformat
                # leaves the SPARE slot blank — but the running firmware (and the
                # U-Boot `firmware` var, which we have NOT flipped) are intact, so
                # the unit still boots normally. Tell the operator so they don't
                # later flip onto a blank slot (review MEDIUM-2).
                inactive_note = ""
                if plan.method == InstallMethod.UBI_CREATE_INACTIVE:
                    inactive_note = (
                        " | NOTE: the inactive slot (mtd"
                        f"{plan.target_mtd}) may now be reformatted/blank, but the "
                        "running firmware is UNTOUCHED and still boots (the boot "
                        "slot was NOT flipped). Re-run the install to repopulate "
                        "the spare slot before any firmware-slot flip."
                    )
                for log_line in stage1_log.splitlines():
                    if log_line.startswith("DCENT_ERROR:"):
                        return InstallResult(
                            success=False,
                            plan=plan,
                            stage1_log=stage1_log,
                            error=log_line.split(":", 1)[1] + inactive_note,
                            duration_seconds=time.time() - start_time,
                        )
                return InstallResult(
                    success=False,
                    plan=plan,
                    stage1_log=stage1_log,
                    error=f"stage1.sh exited with code {stage1_exit_code}{inactive_note}",
                    duration_seconds=time.time() - start_time,
                )

            # Inactive-slot A/B install COMMIT POINT: DCENT_OS is written +
            # verified on the inactive slot; the running firmware is still
            # intact on its slot. Flip the U-Boot `firmware` var atomically via
            # fw_setenv (NEVER a raw mtd4 erase on a live unit). Until this
            # succeeds the unit boots the unchanged running firmware, so a
            # failure here strands nothing — it just leaves DCENT_OS staged on
            # the spare slot, re-runnable / manually flippable.
            if plan.method == InstallMethod.UBI_CREATE_INACTIVE:
                target_slot = 2 if plan.target_mtd == 8 else 1
                _progress(90, f"Committing boot to firmware slot {target_slot} (fw_setenv)")
                flip_ok, flip_detail = await _commit_inactive_slot_firmware(
                    session,
                    target_slot,
                )
                if not flip_ok:
                    return InstallResult(
                        success=False,
                        plan=plan,
                        stage1_log=stage1_log,
                        error=(
                            "DCENT_OS was written and verified on the inactive "
                            f"slot (mtd{plan.target_mtd}), but committing the boot "
                            f"slot failed: {flip_detail}. The unit still boots the "
                            "intact running firmware — nothing was lost. Re-run the "
                            "install or flip manually with "
                            f"`fw_setenv firmware {target_slot}`."
                        ),
                        duration_seconds=time.time() - start_time,
                    )
                log.info(f"inactive-slot commit: {flip_detail}")

            _progress(95, "Install complete — rebooting")

        finally:
            session.close()

    except Exception as e:
        # Fail safe: if SSH monitoring drops while stage1 may still be writing NAND,
        # do NOT force a reboot from the host side. Let the operator reconnect after
        # the miner settles and inspect the staged install state manually.
        log.warning(
            f"SSH monitoring lost ({e}), refusing to force reboot while stage1 state is unknown"
        )
        stage1_log = f"SSH monitoring lost: {e}"
        return InstallResult(
            success=False,
            plan=plan,
            stage1_log=stage1_log,
            error="SSH monitoring lost while stage1 state was unknown. Wait for the miner to settle, reconnect over SSH, and inspect /data/dcent_install/stage1.log before rebooting.",
            duration_seconds=time.time() - start_time,
        )

    # Reboot — try multiple methods because stock S9 BusyBox doesn't have
    # `reboot` in PATH, and different firmwares have different init systems.
    try:
        session = await _try_ssh_connect(miner.ip, password)
        if session:
            try:
                # Method 1: /sbin/reboot (explicit path, works on most Linux)
                exit_code, _ = await session.exec_command("/sbin/reboot", timeout=5.0)
                if exit_code != 0:
                    raise OSError("reboot returned non-zero")
            except Exception:
                try:
                    # Method 2: SIGTERM to init (PID 1) — works on stock S9 BusyBox
                    await session.exec_command("kill -15 1", timeout=5.0)
                except Exception:
                    try:
                        # Method 3: Zynq SLCR software reset via devmem (hardware reset)
                        # 0xF8000200 = PSS_RST_CTRL, writing 1 triggers full system reset
                        await session.exec_command(
                            "devmem 0xF8000008 32 0xDF0D 2>/dev/null; "  # Unlock SLCR
                            "devmem 0xF8000200 32 0x1 2>/dev/null",  # PSS software reset
                            timeout=5.0,
                        )
                    except Exception:
                        pass  # All methods exhausted — miner may still reboot from stage1
            finally:
                session.close()
    except Exception:
        pass

    # Wait and verify — require POSITIVE DCENT_OS evidence, never a bare SSH
    # reconnect (DCENT_EE/CE + DevOps/QA review C1, 2026-06-05). The original
    # BraiinsOS password is in verify_creds, so for the inactive-slot A/B flip a
    # reachable unit may have AUTO-REVERTED to the intact BraiinsOS rollback
    # slot — a SAFE outcome, but NOT an install success. The HARD success
    # requirement is /etc/dcentos-version present and non-empty (BraiinsOS has
    # no such file, so an auto-revert is reported as failure). For the A/B flip
    # the booted firmware slot is additionally read back as ADVISORY context
    # (a mismatch is surfaced as a warning string, not a failure, since
    # DCENT_OS being up already proves the install succeeded; it also degrades
    # gracefully if the booted DCENT_OS lacks fw_printenv).
    _progress(97, "Waiting for reboot (60s)")
    await asyncio.sleep(60)

    # Try DCENTos default credentials, then the original password
    verify_creds = [("root", "dcentral")]
    if password and password != "dcentral":
        verify_creds.append(("root", password))

    expected_slot = None
    if plan.method == InstallMethod.UBI_CREATE_INACTIVE:
        expected_slot = 2 if plan.target_mtd == 8 else 1

    reachable_not_dcentos = False
    for attempt in range(5):
        for user, pwd in verify_creds:
            try:
                verify_session = await _try_ssh_connect(
                    miner.ip,
                    credentials=[(user, pwd)],
                    include_stock_s9_default=False,
                )
                if verify_session is None:
                    continue
                try:
                    _, output = await verify_session.exec_command(
                        "cat /etc/dcentos-version 2>/dev/null; echo '---DCENT---'; "
                        "fw_printenv firmware 2>/dev/null; echo '---DCENT---'; uname -r",
                        timeout=10.0,
                    )
                    sections = output.split("---DCENT---")
                    dcentos_version = sections[0].strip() if sections else ""
                    fw_line = sections[1].strip() if len(sections) > 1 else ""
                    if dcentos_version:
                        # Positive proof: DCENT_OS booted.
                        slot_note = ""
                        if expected_slot is not None and fw_line:
                            slot_note = (
                                f" (firmware slot {expected_slot} confirmed)"
                                if f"firmware={expected_slot}" in fw_line
                                else f" (WARNING: {fw_line!r} != expected slot {expected_slot})"
                            )
                        post_verify = dcentos_version + slot_note
                        _progress(100, f"Verified DCENT_OS: {post_verify}")
                        return InstallResult(
                            success=True,
                            plan=plan,
                            stage1_log=stage1_log,
                            post_verify=post_verify,
                            duration_seconds=time.time() - start_time,
                        )
                    # Reachable but NOT DCENT_OS — may still be rebooting, or
                    # (inactive-slot) auto-reverted to the BraiinsOS rollback.
                    reachable_not_dcentos = True
                finally:
                    try:
                        verify_session.close()
                    except Exception:
                        pass
            except Exception:
                pass
        if attempt < 4:
            await asyncio.sleep(15)

    # The original IP never came back as DCENT_OS. Before reporting failure,
    # RE-FIND the unit by its known MAC (plan.identity.mac, captured in
    # GATHER_STATE) — a new DHCP lease across the reboot is the common cause of
    # this branch, not a failed boot (live .135 -> .100, 2026-06-05). The
    # re-discovery re-verifies the SAME honest contract (/etc/dcentos-version
    # [+ slot]) at the new IP, so it can never produce a false green. If the MAC
    # turns up running DCENT_OS at a different IP, the original-IP responder
    # (if any) was a red herring (its old lease got reassigned), so this also
    # takes priority over the reachable-but-not-DCENT_OS auto-revert verdict.
    if plan.method == InstallMethod.UBI_CREATE_INACTIVE:
        rediscovered = await _rediscover_dcentos_by_mac(
            plan,
            miner.ip,
            verify_creds,
            expected_slot,
            progress=_progress,
        )
        if rediscovered is not None:
            new_ip, post_verify = rediscovered
            _progress(100, f"Verified DCENT_OS at {new_ip}: {post_verify}")
            return InstallResult(
                success=True,
                plan=plan,
                stage1_log=stage1_log,
                post_verify=post_verify,
                discovered_ip=new_ip,
                duration_seconds=time.time() - start_time,
            )

    # Could NOT confirm DCENT_OS — report failure honestly (never a false green).
    if reachable_not_dcentos and plan.method == InstallMethod.UBI_CREATE_INACTIVE:
        return InstallResult(
            success=False,
            plan=plan,
            stage1_log=stage1_log,
            post_verify="",
            error=(
                "Reachable over SSH but /etc/dcentos-version is absent: the unit "
                "did NOT boot DCENT_OS — it most likely auto-reverted to the "
                "intact BraiinsOS rollback slot (the A/B safety net doing its "
                "job). The running firmware is fine and DCENT_OS remains staged "
                "on the spare slot. Capture the new-slot boot logs and "
                "investigate before retrying; do NOT assume success."
            ),
            duration_seconds=time.time() - start_time,
        )
    if reachable_not_dcentos:
        return InstallResult(
            success=False,
            plan=plan,
            stage1_log=stage1_log,
            post_verify="",
            error=(
                "Reachable over SSH but /etc/dcentos-version is absent — the unit "
                "did not come up as DCENT_OS. Investigate before assuming success."
            ),
            duration_seconds=time.time() - start_time,
        )
    _mac_note = (
        f" (also searched the {miner.ip.rsplit('.', 1)[0]}.0/24 subnet for MAC "
        f"{plan.identity.mac} and did not find a DCENT_OS unit)"
        if plan.method == InstallMethod.UBI_CREATE_INACTIVE and _normalize_mac(plan.identity.mac)
        else ""
    )
    return InstallResult(
        success=False,
        plan=plan,
        stage1_log=stage1_log,
        post_verify="",
        error=(
            "Install completed but could not verify — miner may have a new IP "
            "or failed to boot" + _mac_note
        ),
        duration_seconds=time.time() - start_time,
    )


# ────────────────────────────────────────────────────────────────────────────
# W5 OTA — resume / idempotent install (2026-06-02)
#
# An OTA/install can die partway: SSH drops after the inactive-slot NAND
# write but BEFORE the U-Boot `firmware=` env flip; or after a stock
# phase-1 boot-chain rewrite (10-partition layout created) but before the
# phase-2 UBI+rootfs write; or after the env flip but before the final
# V1-V14 cold-boot proof. Naively re-running `execute_install` from the
# top would re-do destructive steps that already succeeded — re-erasing a
# slot that already holds a good rootfs, or (worst case) re-touching the
# active slot if the planner's slot bookkeeping drifted after a partial
# write.
#
# `resume_install` is the clean, idempotent re-drive entrypoint. It:
#   1. Probes the on-target install state to learn WHICH checkpoint the
#      partial run actually reached (read-only, fail-closed).
#   2. Maps that to a resume decision in the proof-ladder vocabulary.
#   3. Re-drives ONLY the remaining work; it never re-runs a destructive
#      step that already committed.
#   4. Refuses (fail-closed, no write) when the on-target state is
#      AMBIGUOUS — an unknown state is treated as unsafe, never as
#      "probably fine, just redo it".
#
# Detection is per-method and keys off the SAME on-target evidence the
# writers themselves use (so there is one source of truth, not a parallel
# re-implementation):
#   * TARGET_SYSUPGRADE (am2 A/B): the runner's own on-target log
#     (`/tmp/dcent_target_sysupgrade.log` — sentinel + `[5/5] Update
#     complete`) plus the live durable `fw_printenv firmware /
#     upgrade_stage`, exactly the `_corroborate_target_sysupgrade_on_target`
#     conjunction. The atomic commit point is the `fw_setenv` env flip.
#   * SYSUPGRADE / UBI (generic Zynq): stage1.sh writes the inactive slot
#     first and the U-Boot env LAST (the documented "atomic commit
#     point", stage1_builder `_UBOOT_ENV_FLASH`). Live `fw_printenv
#     firmware` tells us whether that commit happened.
#   * STOCK two-reboot: phase 1 creates the 10-partition BraiinsOS NAND
#     layout; phase 2 writes UBI + rootfs. The exact-map validation
#     (`stock_installer.validate_s9_braiins_partition_map`) is the
#     phase-1 checkpoint the stock installer itself enforces.
# ────────────────────────────────────────────────────────────────────────────


class ResumePhase(str, Enum):
    """The furthest install checkpoint a partial run is proven to have
    reached on the target, as detected by a read-only probe.

    Ordering (low → high) is meaningful: a higher phase strictly implies
    every lower destructive step already committed.
    """

    NOT_STARTED = "not_started"
    # Boot-chain / first destructive prep done but the slot payload write
    # has NOT begun. For the stock two-reboot flow this is "phase 1
    # complete: 10-partition layout exists, but the UBI rootfs (phase 2)
    # is not yet written".
    PHASE1_COMPLETE = "phase1_complete"
    # The inactive-slot payload (rootfs / UBI volumes) is written on-target
    # but the atomic commit point (U-Boot `firmware=` env flip) has NOT
    # happened yet — the unit still boots the OLD slot.
    SLOT_WRITTEN = "slot_written"
    # The atomic commit point committed (U-Boot env flipped, durable +
    # CRC-valid) but the post-flash V1-V14 cold-boot proof has not yet
    # been observed.
    COMMITTED = "committed"
    # Fully verified — env flipped AND V1-V14 cold-boot proof observed.
    # Nothing left to do.
    VERIFIED = "verified"
    # The on-target state could not be read, or the evidence is internally
    # inconsistent. UNKNOWN == UNSAFE; resume is refused (fail-closed).
    AMBIGUOUS = "ambiguous"


# Resume decisions in the proof-ladder truth vocabulary. These are the
# only values `ResumeState.resume_decision` takes; downstream JSON/CSV and
# the CLI map them to operator guidance.
RESUME_NOT_NEEDED = "resume_not_started_fresh_install"
RESUME_FROM_PHASE2 = "resume_from_phase2_slot_write"
RESUME_SKIP_COMPLETED = "resume_skip_completed_commit_env"
RESUME_ALREADY_COMPLETE = "resume_already_complete_verified"
RESUME_AMBIGUOUS_BLOCKED = "resume_ambiguous_blocked_failclosed"

_RESUME_DECISION_MEANINGS = {
    RESUME_NOT_NEEDED: (
        "No partial install state detected on target. A resume run is "
        "equivalent to a fresh install — re-drive from the top."
    ),
    RESUME_FROM_PHASE2: (
        "Phase 1 (boot-chain / layout) already committed on target. Skip "
        "the phase-1 destructive steps and resume from the phase-2 slot "
        "write — re-running phase 1 is refused."
    ),
    RESUME_SKIP_COMPLETED: (
        "The inactive-slot payload is already written on target. Skip the "
        "slot write and resume from the atomic commit / verification step "
        "only — the slot is NOT re-erased or re-written."
    ),
    RESUME_ALREADY_COMPLETE: (
        "Install already committed AND verified on target (env flipped, "
        "V1-V14 proof present). Nothing to resume; reporting success "
        "without re-touching NAND."
    ),
    RESUME_AMBIGUOUS_BLOCKED: (
        "On-target install state is unreadable or internally inconsistent. "
        "Refusing to resume — re-running a destructive step against an "
        "unknown state is unsafe. Inspect the target manually."
    ),
}


def resume_decision_meaning(decision: str) -> str:
    return _RESUME_DECISION_MEANINGS.get(decision, "")


@dataclass
class ResumeState:
    """Result of probing the on-target state of a partially-completed
    install, plus the safe resume decision derived from it."""

    phase: ResumePhase
    resume_decision: str
    safe_to_resume: bool
    method: InstallMethod | None = None
    detail: str = ""
    evidence: list[str] = field(default_factory=list)
    # The slot/firmware the target's durable U-Boot env currently points
    # at, when known (e.g. "1"/"2"). Empty when not determinable.
    committed_slot: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase.value,
            "resume_decision": self.resume_decision,
            "resume_decision_meaning": resume_decision_meaning(self.resume_decision),
            "safe_to_resume": self.safe_to_resume,
            "method": self.method.value if self.method is not None else None,
            "detail": self.detail,
            "evidence": list(self.evidence),
            "committed_slot": self.committed_slot,
        }


# fw_printenv signatures that mean "this durable env is NOT trustworthy"
# — the same criterion U-Boot itself (and the canonical am2 writer's
# verify gate) use. Mirrors `firmware_backup._FW_PRINTENV_BAD_ENV_SIGNATURES`
# but kept local so this module has no new hard import coupling.
_RESUME_FW_PRINTENV_BAD_ENV = ("Bad CRC", "using default environment")
_RESUME_FW_RE = re.compile(r"^firmware=([0-9]+)\s*$", re.MULTILINE)
_RESUME_STAGE_RE = re.compile(r"^upgrade_stage=([0-9]+)\s*$", re.MULTILINE)
_RESUME_FWFLIP_LOG_RE = re.compile(r"U-Boot env updated:\s*firmware=([0-9]+)")


async def _probe_resume_target_sysupgrade(
    session: SSHSession,
    plan: InstallPlan,
) -> ResumeState:
    """Detect resume state for the am2 A/B TARGET_SYSUPGRADE route.

    Reads ONLY the runner's own on-target evidence — the runner log
    (sentinel + `[5/5] Update complete`), the live durable
    `fw_printenv firmware / upgrade_stage`, and the staged sysupgrade
    tarball — and the published V1-V14 verify JSON. Every read is
    fail-closed: a transport error / missing file / inconsistent pair
    collapses to AMBIGUOUS, never to a confident "completed".
    """
    from dcent_toolbox.unlocks.firmware_backup import (
        TARGET_SYSUPGRADE_COMPLETE_MARKER,
        TARGET_SYSUPGRADE_LOG_REMOTE,
        TARGET_SYSUPGRADE_REMOTE,
        TARGET_SYSUPGRADE_SENTINEL,
        TARGET_SYSUPGRADE_VERIFY_REMOTE,
    )

    evidence: list[str] = []

    # (1) The live durable U-Boot env — the atomic commit point. If it is
    # readable AND CRC-valid we can trust the firmware= / upgrade_stage
    # pair; an unreadable / Bad-CRC env is AMBIGUOUS (we cannot know
    # whether the flip committed).
    try:
        rc, fwp = await session.exec_command(
            "fw_printenv firmware upgrade_stage 2>&1", timeout=30.0
        )
    except Exception as exc:  # pragma: no cover - defensive
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=InstallMethod.TARGET_SYSUPGRADE,
            detail=f"fw_printenv probe raised ({exc}); fail-closed",
            evidence=evidence,
        )

    env_readable = rc == 0 and bool(fwp)
    env_bad = any(sig in (fwp or "") for sig in _RESUME_FW_PRINTENV_BAD_ENV)
    committed_slot = ""
    if env_readable and not env_bad:
        _fw = _RESUME_FW_RE.search(fwp)
        _stg = _RESUME_STAGE_RE.search(fwp)
        if _fw is not None:
            committed_slot = _fw.group(1)
            evidence.append(f"fw_printenv firmware={committed_slot}")
        if _stg is not None:
            evidence.append(f"fw_printenv upgrade_stage={_stg.group(1)}")

    # (2) The runner's own on-target log. Sentinel + `[5/5] Update
    # complete` means the canonical writer reached its env-flip step.
    try:
        rc_log, log_out = await session.exec_command(
            f"cat {TARGET_SYSUPGRADE_LOG_REMOTE} 2>/dev/null", timeout=30.0
        )
    except Exception:
        rc_log, log_out = 1, ""
    log_out = log_out or ""
    writer_completed = (
        rc_log == 0
        and TARGET_SYSUPGRADE_SENTINEL in log_out
        and TARGET_SYSUPGRADE_COMPLETE_MARKER in log_out
    )
    flip_log = _RESUME_FWFLIP_LOG_RE.search(log_out)
    if writer_completed:
        evidence.append("runner log: sentinel + [5/5] Update complete")

    # (3) The published V1-V14 verify JSON (post-flash cold-boot proof).
    verify_match = False
    try:
        rc_v, vout = await session.exec_command(
            f"cat {TARGET_SYSUPGRADE_VERIFY_REMOTE} 2>/dev/null", timeout=30.0
        )
        if rc_v == 0 and vout and vout.strip().startswith("{"):
            vpayload = json.loads(vout)
            if isinstance(vpayload.get("all_passed"), bool):
                verify_match = bool(vpayload["all_passed"])
            else:
                checks = vpayload.get("checks", {})
                if isinstance(checks, dict) and checks:
                    verify_match = all(
                        isinstance(v, dict) and bool(v.get("passed", False))
                        for v in checks.values()
                    )
            evidence.append(f"s99verify.json present (all_passed={verify_match})")
    except Exception:
        verify_match = False

    # (4) Is the sysupgrade tarball still staged? (distinguishes
    # NOT_STARTED from a run that at least uploaded.)
    try:
        rc_t, _ = await session.exec_command(
            f"test -s {TARGET_SYSUPGRADE_REMOTE} && echo STAGED", timeout=15.0
        )
        tarball_staged = rc_t == 0 and "STAGED" in (_ or "")
    except Exception:
        tarball_staged = False

    # ── Decide the phase, fail-closed on inconsistency ──────────────────
    #
    # The env is the source of truth for the atomic commit. If the writer
    # log says it flipped to slot N, the live env MUST agree; a
    # disagreement (or an unreadable/bad env when the log claims success)
    # is internally inconsistent → AMBIGUOUS.
    if writer_completed and flip_log is not None:
        intended = flip_log.group(1)
        if not env_readable or env_bad:
            return ResumeState(
                phase=ResumePhase.AMBIGUOUS,
                resume_decision=RESUME_AMBIGUOUS_BLOCKED,
                safe_to_resume=False,
                method=InstallMethod.TARGET_SYSUPGRADE,
                detail=(
                    "runner log records a completed env flip but the live "
                    "durable env is unreadable / Bad-CRC — cannot confirm "
                    "the commit; fail-closed"
                ),
                evidence=evidence,
            )
        if committed_slot != intended:
            return ResumeState(
                phase=ResumePhase.AMBIGUOUS,
                resume_decision=RESUME_AMBIGUOUS_BLOCKED,
                safe_to_resume=False,
                method=InstallMethod.TARGET_SYSUPGRADE,
                detail=(
                    f"runner log flipped to firmware={intended} but live env "
                    f"firmware={committed_slot or '?'} — inconsistent; "
                    "fail-closed"
                ),
                evidence=evidence,
            )
        # Env flip is corroborated by the log AND the live durable env.
        if verify_match:
            return ResumeState(
                phase=ResumePhase.VERIFIED,
                resume_decision=RESUME_ALREADY_COMPLETE,
                safe_to_resume=True,
                method=InstallMethod.TARGET_SYSUPGRADE,
                detail="env flip committed + V1-V14 cold-boot proof present",
                evidence=evidence,
                committed_slot=committed_slot,
            )
        return ResumeState(
            phase=ResumePhase.COMMITTED,
            resume_decision=RESUME_SKIP_COMPLETED,
            safe_to_resume=True,
            method=InstallMethod.TARGET_SYSUPGRADE,
            detail=(
                "env flip committed (durable + CRC-valid) but no V1-V14 "
                "proof yet — resume only re-polls verification"
            ),
            evidence=evidence,
            committed_slot=committed_slot,
        )

    # The writer did NOT reach its env-flip step. For the dual-slot atomic
    # writer this means the inactive-slot write did not complete either
    # (the env flip is strictly AFTER the slot write + readback in the
    # canonical script), so a clean re-drive of the whole writer is safe —
    # it recomputes INACTIVE on-target and only ever touches the inactive
    # slot. But we must be sure the live env is sane (else we cannot trust
    # the "did not commit" conclusion).
    if not env_readable or env_bad:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=InstallMethod.TARGET_SYSUPGRADE,
            detail=(
                "live durable U-Boot env is unreadable / Bad-CRC and the "
                "runner log shows no completed flip — cannot determine "
                "commit state; fail-closed"
            ),
            evidence=evidence,
        )

    if tarball_staged:
        evidence.append("sysupgrade tarball still staged on target")
        detail = (
            "partial run: tarball staged, no committed env flip — re-drive "
            "the writer (inactive-slot only; never touches the active slot)"
        )
    else:
        detail = "no committed env flip and no staged tarball — equivalent to a fresh install"
    return ResumeState(
        phase=ResumePhase.NOT_STARTED,
        resume_decision=RESUME_NOT_NEEDED,
        safe_to_resume=True,
        method=InstallMethod.TARGET_SYSUPGRADE,
        detail=detail,
        evidence=evidence,
        committed_slot=committed_slot,
    )


async def _probe_resume_sysupgrade(
    session: SSHSession,
    plan: InstallPlan,
) -> ResumeState:
    """Detect resume state for the generic Zynq SYSUPGRADE / UBI path.

    stage1.sh writes the inactive slot first and the U-Boot env LAST (the
    atomic commit point). The live durable `fw_printenv firmware` tells us
    whether the env flip committed; the planner's own `target_slot`
    (computed from `active_slot`) tells us what the flip TARGET was.
    """
    try:
        rc, fwp = await session.exec_command("fw_printenv firmware 2>&1", timeout=30.0)
    except Exception as exc:  # pragma: no cover - defensive
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail=f"fw_printenv probe raised ({exc}); fail-closed",
        )

    fwp = fwp or ""
    if rc != 0 or any(sig in fwp for sig in _RESUME_FW_PRINTENV_BAD_ENV):
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail=(
                "live durable U-Boot env unreadable / Bad-CRC — cannot "
                "determine whether the env flip committed; fail-closed"
            ),
        )
    _fw = _RESUME_FW_RE.search(fwp)
    if _fw is None:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail="fw_printenv did not yield a parseable firmware= line",
        )
    live_slot = _fw.group(1)

    # The slot the in-progress install intended to flip TO (mirrors the
    # executor's `target_slot` computation for SYSUPGRADE).
    if plan.method == InstallMethod.SYSUPGRADE:
        target_slot = "2" if (plan.active_slot or "1") == "1" else "1"
    elif plan.method == InstallMethod.UBI_CREATE_INACTIVE:
        # The inactive-slot A/B install flips to the slot whose mtd it
        # reformatted (mtd8 -> slot 2, mtd7 -> slot 1). MUST mirror the
        # executor's commit (2 if target_mtd == 8 else 1); otherwise a resume
        # after a successful flip-to-slot-2 would read firmware=2, compare it
        # against a wrong target_slot="1", conclude "not committed", and
        # re-drive the DESTRUCTIVE stage1 over a slot that already holds
        # verified DCENT_OS (review C3).
        target_slot = "2" if plan.target_mtd == 8 else "1"
    else:
        target_slot = "1"  # UBI_CREATE fresh installs default to slot 1

    evidence = [f"fw_printenv firmware={live_slot}", f"intended_slot={target_slot}"]
    if live_slot == target_slot:
        # The atomic commit point already committed. The slot payload is
        # written; only verification remains.
        return ResumeState(
            phase=ResumePhase.COMMITTED,
            resume_decision=RESUME_SKIP_COMPLETED,
            safe_to_resume=True,
            method=plan.method,
            detail=(
                "U-Boot env already points at the install target slot — the "
                "atomic commit point committed; resume re-verifies only, "
                "NAND is not re-written"
            ),
            evidence=evidence,
            committed_slot=live_slot,
        )

    # Env still points at the OLD slot → the atomic commit did NOT happen.
    # stage1.sh is itself idempotent (it re-stages, re-verifies SHA, and
    # only ever writes the inactive slot + env), so a full re-drive is
    # safe — it cannot have half-committed because the env flip is the
    # last, all-or-nothing step.
    return ResumeState(
        phase=ResumePhase.SLOT_WRITTEN,
        resume_decision=RESUME_FROM_PHASE2,
        safe_to_resume=True,
        method=plan.method,
        detail=(
            "U-Boot env still points at the prior slot — the atomic commit "
            "did not happen; re-drive stage1.sh (idempotent: re-stages, "
            "writes only the inactive slot, env flip is the last step)"
        ),
        evidence=evidence,
        committed_slot=live_slot,
    )


async def _probe_resume_stock(
    session: SSHSession,
    plan: InstallPlan,
) -> ResumeState:
    """Detect resume state for the stock S9 two-reboot flow.

    Phase 1 rewrites the boot chain and reboots into the 10-partition
    BraiinsOS NAND layout; phase 2 creates UBI + writes rootfs. RESUME_FROM_
    PHASE2 is returned ONLY for the exact expected map
    (``stock_installer.validate_s9_braiins_partition_map`` — the same
    strict-exact model as the AM2 ``validate_partition_map`` pin): resuming
    phase 2 drives ``ubiformat /dev/mtd7``, and on any other geometry —
    e.g. the Braiins OS 26.10 twelve-partition Zynq map, where mtd7 is
    ``stock1`` and mtd8 is ``antminer_configs`` (the recover-to-stock
    regions) — that write would destroy the stock-preserve regions, so
    every unexpected map is AMBIGUOUS/BLOCKED fail-closed.
    """
    from dcent_toolbox.core.stock_installer import (
        StockPartitionMapError,
        parse_proc_mtd,
        validate_s9_braiins_partition_map,
    )

    try:
        rc, out = await session.exec_command(
            "cat /proc/mtd 2>/dev/null", timeout=15.0
        )
    except Exception as exc:  # pragma: no cover - defensive
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=InstallMethod.STOCK_PHASE1,
            detail=f"/proc/mtd probe raised ({exc}); fail-closed",
        )
    if rc != 0:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=InstallMethod.STOCK_PHASE1,
            detail="could not read /proc/mtd; fail-closed",
        )
    try:
        mtd_rows = parse_proc_mtd(out or "")
    except ValueError:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=InstallMethod.STOCK_PHASE1,
            detail="unparseable /proc/mtd partition map; fail-closed",
        )

    mtd_count = len(mtd_rows)
    evidence = [f"mtd_count={mtd_count}"]
    if mtd_count == 3:
        return ResumeState(
            phase=ResumePhase.NOT_STARTED,
            resume_decision=RESUME_NOT_NEEDED,
            safe_to_resume=True,
            method=InstallMethod.STOCK_PHASE1,
            detail="stock 3-partition layout — phase 1 not yet done",
            evidence=evidence,
        )
    try:
        validate_s9_braiins_partition_map(out or "")
    except StockPartitionMapError as error:
        # Anything that is not the exact S9 BraiinsOS 10-partition map —
        # off-by-one row counts, other vendors' geometries, and the Braiins
        # 26.10 twelve-partition stock-preserving layout — is unknown and
        # unsafe: phase 2 would ubiformat mtd7 blind. Never resume.
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=InstallMethod.STOCK_PHASE1,
            detail=f"unexpected partition map; fail-closed ({error})",
            evidence=evidence,
        )
    from dcent_toolbox.core.stock_installer import read_carrier_source
    try:
        await read_carrier_source(session)
    except (OSError, ValueError) as error:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS, resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False, method=InstallMethod.STOCK_PHASE1,
            detail=f"exact map lacks authenticated RAM carrier source: {error}", evidence=evidence,
        )
    return ResumeState(
        phase=ResumePhase.PHASE1_COMPLETE,
        resume_decision=RESUME_FROM_PHASE2,
        safe_to_resume=True,
        method=InstallMethod.STOCK_PHASE2,
        detail=(
            "exact S9 BraiinsOS 10-partition map present — phase 1 (boot "
            "chain) already committed; resume from phase 2 (UBI + rootfs), "
            "do NOT re-run the destructive boot-chain rewrite"
        ),
        evidence=evidence + ["exact_map=validated", "carrier_source=authenticated"],
    )


async def detect_install_resume_state(
    miner: Miner,
    plan: InstallPlan,
    password: str = "",
    session_factory: Callable[[str, str], Any] | None = None,
) -> ResumeState:
    """Probe the on-target state of a partially-completed install.

    READ-ONLY. Opens one SSH session (via the planner's credential-cycling
    `_try_ssh_connect`, or an injected ``session_factory`` for tests),
    dispatches to the per-method probe, and returns a :class:`ResumeState`.

    Fail-closed by construction: an unreachable target, an unsupported
    method, or any probe that cannot read a consistent state returns
    ``ResumePhase.AMBIGUOUS`` / ``RESUME_AMBIGUOUS_BLOCKED`` /
    ``safe_to_resume=False``. Unknown is NEVER treated as "safe to redo".

    ``session_factory(ip, password)`` is an async callable returning a
    duck-typed SSH session (the 3-method ``exec_command`` / ``close`` /
    ``is_connected`` surface the probes use). It exists so tests can drive
    the detection without contacting a live miner; production passes
    ``None`` and the planner's ``_try_ssh_connect`` is used.
    """
    if plan.method not in (
        InstallMethod.TARGET_SYSUPGRADE,
        InstallMethod.SYSUPGRADE,
        InstallMethod.UBI_CREATE,
        InstallMethod.UBI_CREATE_INACTIVE,
        InstallMethod.UBI_REPLACE,
        InstallMethod.STOCK_PHASE1,
        InstallMethod.STOCK_PHASE2,
    ):
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail=(
                f"resume is not supported for install method "
                f"{plan.method.value if plan.method else None!r}; fail-closed"
            ),
        )

    connect = session_factory or _try_ssh_connect
    try:
        session = await connect(miner.ip, password)
    except Exception as exc:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail=f"SSH connect for resume probe failed ({exc}); fail-closed",
        )
    if session is None:
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail=(
                "SSH connect for resume probe returned no session "
                "(all credentials rejected); fail-closed"
            ),
        )
    try:
        if plan.method == InstallMethod.TARGET_SYSUPGRADE:
            return await _probe_resume_target_sysupgrade(session, plan)
        if plan.method in (InstallMethod.STOCK_PHASE1, InstallMethod.STOCK_PHASE2):
            return await _probe_resume_stock(session, plan)
        return await _probe_resume_sysupgrade(session, plan)
    except Exception as exc:  # pragma: no cover - defensive
        return ResumeState(
            phase=ResumePhase.AMBIGUOUS,
            resume_decision=RESUME_AMBIGUOUS_BLOCKED,
            safe_to_resume=False,
            method=plan.method,
            detail=f"resume probe raised ({exc}); fail-closed",
        )
    finally:
        try:
            session.close()
        except Exception:
            pass


async def resume_install(
    miner: Miner,
    plan: InstallPlan,
    package: InstallPackage | None,
    password: str = "",
    on_progress: ProgressCallback | None = None,
    braiins_package_path: str | None = None,
    session_factory: Callable[[str, str], Any] | None = None,
    execute_install_fn: Callable[..., Any] | None = None,
) -> InstallResult:
    """Idempotently re-drive an install that died partway.

    Detects the on-target install checkpoint, then resumes ONLY the
    remaining work — never re-running a destructive step that already
    committed:

      * ``VERIFIED``  → report success without touching NAND (already
        committed + V1-V14 proven).
      * ``COMMITTED`` → the env flip already committed; re-drive only the
        non-destructive verification (the inactive slot is NOT re-written).
        For TARGET_SYSUPGRADE the proven writer re-polls verification; for
        generic SYSUPGRADE the executor's verify path runs.
      * ``SLOT_WRITTEN`` / ``PHASE1_COMPLETE`` → resume from the next
        phase. The proven writers are themselves idempotent (they only
        ever touch the inactive slot and flip the env last), so re-driving
        ``execute_install`` cannot half-commit; the executor recomputes the
        inactive slot on-target.
      * ``NOT_STARTED`` → equivalent to a fresh install; re-drive.
      * ``AMBIGUOUS``  → REFUSE, fail-closed (no write).

    The blocked / non-executable plan guards from ``execute_install`` are
    inherited (a blocked plan never resumes).

    ``session_factory`` / ``execute_install_fn`` are injectable seams for
    mocked tests; production passes ``None`` for both.
    """
    start_time = time.time()

    def _progress(pct: int, msg: str):
        if on_progress:
            on_progress(pct, msg)

    # Inherit the same up-front gates the fresh executor enforces — a
    # blocked or non-executable plan must never resume.
    from dcent_toolbox.core.stock_s19_first_install import first_install_write_block

    write_block = first_install_write_block(
        plan.first_install,
        capability=plan.capability,
        miner=plan.miner,
        board_target=plan.board_target,
        guarded_amlogic_route=_plan_committed_guarded_amlogic_route(plan),
    )
    if (
        write_block
        and not _s19k_track1_runtime_detected(plan)
        and not _am2_s19pro_designed_route_detected(plan)
    ):
        return InstallResult(
            success=False,
            plan=plan,
            error=write_block,
            duration_seconds=time.time() - start_time,
        )
    if plan.is_blocked:
        return InstallResult(
            success=False,
            plan=plan,
            error=f"Blocked: {'; '.join(plan.blockers)}",
            duration_seconds=time.time() - start_time,
        )
    if plan.planner_outcome not in ("supported", "runtime-only"):
        return InstallResult(
            success=False,
            plan=plan,
            error=f"Planner outcome {plan.planner_outcome} is not executable.",
            duration_seconds=time.time() - start_time,
        )
    source_error = _target_sysupgrade_source_error(plan)
    if source_error:
        return InstallResult(
            success=False,
            plan=plan,
            error=source_error,
            duration_seconds=time.time() - start_time,
        )

    origin_error = await _origin_execution_error(plan, miner, package, password)
    if origin_error:
        return InstallResult(success=False, plan=plan, error=origin_error,
                             duration_seconds=time.time() - start_time)

    _progress(2, "Probing on-target install state for resume")
    state = await detect_install_resume_state(
        miner, plan, password=password, session_factory=session_factory
    )

    # Surface the resume decision through the proof-ladder vocabulary on
    # the plan's warnings so JSON/CSV/the CLI can read it back uniformly.
    plan.warnings.append(
        f"resume_decision={state.resume_decision} phase={state.phase.value} "
        f"safe_to_resume={state.safe_to_resume}"
    )

    # ── AMBIGUOUS → fail-closed, no write ───────────────────────────────
    if not state.safe_to_resume or state.phase == ResumePhase.AMBIGUOUS:
        return InstallResult(
            success=False,
            plan=plan,
            error=(
                "Resume refused (fail-closed): on-target install state is "
                f"ambiguous. {state.detail}"
            ),
            post_verify=state.resume_decision,
            duration_seconds=time.time() - start_time,
        )

    # ── VERIFIED → already complete, nothing to do ──────────────────────
    if state.phase == ResumePhase.VERIFIED:
        _progress(100, "Install already complete + verified — nothing to resume")
        return InstallResult(
            success=True,
            plan=plan,
            post_verify=state.resume_decision,
            stage1_log="; ".join(state.evidence),
            duration_seconds=time.time() - start_time,
        )

    # ── COMMITTED + inactive-slot A/B → VERIFY ONLY, never re-drive ──────
    # For UBI_CREATE_INACTIVE, COMMITTED means the env is already flipped to the
    # target slot and the slot was written + verified BEFORE the flip. Re-driving
    # execute_install would regenerate the DESTRUCTIVE stage1; on a unit now
    # booted into DCENT_OS on the target slot, U-Boot attaches that slot's mtd as
    # ubi0, so the stage1 running-slot guard reads ubi0/mtd_num == target_mtd and
    # refuses — returning a FALSE FAILURE (and the "spare slot may be blank" note)
    # on a perfectly healthy mining unit (review MEDIUM). So probe DCENT_OS
    # directly and never touch NAND.
    if state.phase == ResumePhase.COMMITTED and plan.method == InstallMethod.UBI_CREATE_INACTIVE:
        _progress(90, "Committed — verifying DCENT_OS booted (no NAND re-write)")
        connect = session_factory or _try_ssh_connect
        target_slot = 2 if plan.target_mtd == 8 else 1
        dcentos_version, fw_line = "", ""
        for pwd in ("dcentral", password or ""):
            try:
                vsession = await connect(miner.ip, pwd)
            except Exception:
                vsession = None
            if vsession is None:
                continue
            try:
                _, out = await vsession.exec_command(
                    "cat /etc/dcentos-version 2>/dev/null; echo '---DCENT---'; "
                    "fw_printenv firmware 2>/dev/null",
                    timeout=10.0,
                )
                secs = (out or "").split("---DCENT---")
                dcentos_version = secs[0].strip() if secs else ""
                fw_line = secs[1].strip() if len(secs) > 1 else ""
            finally:
                try:
                    vsession.close()
                except Exception:
                    pass
            if dcentos_version:
                break
        if dcentos_version:
            note = (
                f"firmware slot {target_slot} confirmed"
                if f"firmware={target_slot}" in fw_line
                else f"slot readback {fw_line!r}"
            )
            _progress(100, f"Resume verify-only: DCENT_OS up ({dcentos_version})")
            return InstallResult(
                success=True,
                plan=plan,
                post_verify=f"{state.resume_decision}: {dcentos_version} ({note})",
                stage1_log="; ".join(state.evidence),
                duration_seconds=time.time() - start_time,
            )
        # Committed env but DCENT_OS not confirmed booted — do NOT re-drive the
        # destructive stage1. Report non-destructively (the unit may simply not
        # have rebooted yet, or auto-reverted to the intact BraiinsOS slot).
        return InstallResult(
            success=False,
            plan=plan,
            error=(
                "Resume: env is committed to the target slot but DCENT_OS was "
                "not confirmed booted (no /etc/dcentos-version). The slot was "
                "written + verified before the flip, so do NOT re-install. "
                "Power-cycle and re-check; if the unit reverted to BraiinsOS, "
                "the A/B auto-recovery fired and the new slot needs investigation."
            ),
            post_verify=state.resume_decision,
            duration_seconds=time.time() - start_time,
        )

    # ── Everything else re-drives execute_install. The proven writers are
    # idempotent and only ever touch the inactive slot (env flip is the
    # last, all-or-nothing step), so re-running from the COMMITTED /
    # SLOT_WRITTEN / PHASE1_COMPLETE / NOT_STARTED checkpoint is safe and
    # never re-commits a step that already succeeded. ─────────────────────
    _progress(
        5,
        f"Resuming install ({state.resume_decision}; phase={state.phase.value})",
    )
    executor_plan = plan
    if state.phase == ResumePhase.PHASE1_COMPLETE and plan.method == InstallMethod.STOCK_PHASE1:
        executor_plan = replace(plan)
        executor_plan.method = InstallMethod.STOCK_PHASE2
        executor_plan.route_id = "stock-am1-s9-stock_phase2-resume"
        executor_plan.needs_kernel = True
        executor_plan.needs_uboot_env = True
        executor_plan.target_mtd = 7
        executor_plan.planner_outcome = "supported"
        executor_plan.missing_capabilities = []
        executor_plan.available_capabilities = list(plan.available_capabilities)
        _add_unique(executor_plan.available_capabilities, "persistent-install")
        executor_plan.warnings = list(plan.warnings)
        _add_unique(
            executor_plan.warnings,
            "resume_from_phase2: stock Phase 1 layout already present; running STOCK_PHASE2 only",
        )

    executor = execute_install_fn or execute_install
    result = await executor(
        miner,
        executor_plan,
        package,
        password=password,
        on_progress=on_progress,
        braiins_package_path=braiins_package_path,
    )
    # Tag the result's post_verify with the resume decision so callers can
    # see this was a resume (not a fresh run) without losing the executor's
    # own verification string.
    if result.post_verify:
        result.post_verify = f"{state.resume_decision}: {result.post_verify}"
    else:
        result.post_verify = state.resume_decision
    return result


def parse_progress_line(line: str) -> tuple[int, str] | None:
    """Parse a DCENT_PROGRESS:pct:msg line. Returns (pct, msg) or None."""
    if not line.startswith("DCENT_PROGRESS:"):
        return None
    parts = line.split(":", 2)
    if len(parts) < 3:
        return None
    try:
        return int(parts[1]), parts[2]
    except ValueError:
        return None


def parse_error_line(line: str) -> str | None:
    """Parse a DCENT_ERROR:msg line. Returns msg or None."""
    if not line.startswith("DCENT_ERROR:"):
        return None
    return line.split(":", 1)[1] if ":" in line else None
