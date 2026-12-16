# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""install command - DCENT_OS deployment planner.

Installs or stages DCENT_OS on route-backed Antminer targets and
autoroutes running Bitaxe-class DCENT_OS-for-ESP targets to the OTA
transport. Auto-detects current firmware and board family, then either
selects the safest persistent install method, routes into runtime-only
validation, or hands ESP32 package updates to the ESP OTA command.

All NAND operations run as a local stage1.sh on the miner — SSH drop
during flash does NOT brick the device.

Usage:
    dcent install 203.0.113.97 -f rootfs.squashfs
    dcent install 203.0.113.97 -f dcentos-v0.3.0-s9.dcent
    dcent install 192.168.1.50 -f dcentaxe-bitaxe-gamma-update.bin --dry-run
    dcent install --plan 203.0.113.97 -f rootfs.squashfs
    dcent install 192.168.1.100-110 -f rootfs.squashfs --concurrency 1
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import csv
import io
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.artifact_contract import (
    MAX_ARCHIVE_MEMBERS,
    ArtifactInspectionError,
    NonInstallableArtifactError,
)
from dcent_toolbox.core.batch import BatchResult, run_batch
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS
from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash
from dcent_toolbox.core.install_package import InstallPackage, MAX_INSTALL_ARCHIVE_SIZE
from dcent_toolbox.core.installer import (
    InstallPlan,
    create_install_plan,
    execute_install,
    resume_install,
)
from dcent_toolbox.core.route_registry import (
    find_route_by_id,
    list_routes,
    render_route_table,
    route_cell,
    route_table_columns,
    suggest_similar_route_ids,
)
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.preflight import (
    PreflightCheck,
    Severity,
    check_sig_bypass_visibility,
)
from dcent_toolbox.core.stage1_builder import InstallMethod
from dcent_toolbox.core.install_risk import INSTALL_ISSUE_URL, INSTALL_SUPPORT_COMMAND
from dcent_toolbox.core.vendor_origin import destructive_origin_error
from dcent_toolbox.core.verify_admission import looks_like_t21
from dcent_toolbox.preflight.retired import (
    RetirementInfo,
    check_retired,
    format_block_message as format_retired_block_message,
)
from dcent_toolbox.preflight.hashcore_root import detect_hashcore_root_hash
from dcent_toolbox.preflight.secure_boot_blob import detect_secure_boot_blob
from dcent_toolbox.preflight.vnish_iocs import (
    detect_atlas_key,
    detect_hotelfee,
)
from dcent_toolbox.unlocks.vnish_security_audit import (
    AuditReport,
    audit_firmware_artifact,
    audit_miner,
)
from dcent_toolbox.unlocks.firmware_backup import (
    capture_am2_full_nand_backup,
    capture_am2_lab_evidence,
    capture_am2_restore_action_proof,
    inspect_am2_artifact_state,
)
from dcent_toolbox.transport.http import http_get_json
from dcent_toolbox.transport.ssh import ssh_command
from dcent_toolbox.utils.logging import log


INSTALL_STATE_DRY_RUN_READY = "dry_run_ready"
INSTALL_STATE_BLOCKED = "blocked"
INSTALL_STATE_NOT_READY = "not_ready"
INSTALL_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
INSTALL_STATE_EXECUTED = "executed"
INSTALL_STATE_FAILED = "failed"

EXECUTION_STATE_NOT_STARTED = "not_started"
EXECUTION_STATE_COMPLETED = "completed"
EXECUTION_STATE_FAILED = "failed"

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

PROOF_LADDER_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
PROOF_LADDER_ROLLBACK_COMMITTED = "rollback_committed"
PROOF_LADDER_MINING_PROOF_OBSERVED = "mining_proof_observed"
PROOF_LADDER_UPLOAD_ACCEPTED = "upload_accepted"
PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD = "device_online_after_upload"

PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY = "management_reachable_only"
PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY = "execution_attempted_only"
PROOF_SCOPE_EXACT_TARGET_LAB_ONLY = "exact_target_lab_only"
PROOF_SCOPE_EVIDENCE_GAP_TARGET_BLOCKED = "evidence_gap_target_blocked"

# ── CLI-level evidence-gap target gate (Phase 1 install safety) ────────────
#
# Single-sourced from `dcent_toolbox.core.evidence_gap.EVIDENCE_GAP_TARGETS`
# — a TUI-independent core module (no optional-dependency imports), so a
# standalone CLI install resolves it fine. The TUI's `confirm.py` re-exports
# the SAME object, so the CLI and TUI sentinels can never drift. This
# replaces the old hand-copied literal (the "TUI is optional, so duplicate"
# rationale only argued against importing from the TUI, not from core).
# NEVER widen beyond `203.0.113.78` — the stock-Amlogic lab unit lab unit is
# the only IP whose evidence-gap posture is currently load-bearing (non-root
# `miner:miner`, no restore-verified artifacts, see root the project docs "Active
# Bench State"). Pinned by tests/test_evidence_gap_single_source.py.
EVIDENCE_GAP_IPS = EVIDENCE_GAP_TARGETS

# Typed-acknowledge template mirrors the `factory_reset.py --acknowledge`
# pattern: the operator must type the exact string, which carries the
# target IP. Single-Y must NOT clear this gate.
EVIDENCE_GAP_ACK_TEMPLATE = "INSTALL EVIDENCE-GAP {ip}"

GUIDED_AM2_PERSISTENT_TARGETS = frozenset(
    {
        "am2-s19j",
        "am2-s19jpro",
        "am2-s19jpro-zynq",
        "am2-s19pro",
    }
)

INSTALL_UNPROVEN_BEFORE_EXECUTION = (
    "install execution, firmware write, boot, rollback, thermal safety, "
    "pool health, accepted-share proof"
)
INSTALL_UNPROVEN_AFTER_EXECUTION = (
    "expected firmware version, rollback commitment, thermal safety, "
    "pool health, accepted-share proof"
)
REVERT_UNPROVEN_BEFORE_EXECUTION = (
    "uninstall execution, reboot, stock web UI observation, rollback commitment, "
    "thermal safety, mining proof"
)
REVERT_UNPROVEN_AFTER_EXECUTION = "thermal safety, pool health, accepted-share proof"


class _MinerStateShim:
    """Minimal duck-typed stand-in for MinerState (PR-018-FU1).

    Used by the report-only sig-bypass visibility gate when
    GATHER_STATE did not run (e.g. SSH closed on a stock unit — the
    exact case where the operator most needs the web-sig-rail
    visibility up front). Carries only the two attributes
    :func:`check_sig_bypass_visibility` consumes. Side-effect-free;
    never touches the target.
    """

    __slots__ = ("model", "firmware_version")

    def __init__(self, model: str = "", firmware_version: str = "") -> None:
        self.model = model or ""
        self.firmware_version = firmware_version or ""


def _user_level(plan: InstallPlan) -> tuple[str, str]:
    """Map internal planner state to a user-facing deployment level."""
    if plan.is_blocked:
        if plan.planner_outcome == "evidence-gap":
            return "Evidence-gap", "Current facts do not yet map to a repo-backed install route."
        return "Blocked", "A required prerequisite is missing before install can proceed."
    if getattr(plan, "proof_scope", "") == "exact_target_lab_only":
        return (
            "Persistent-lab-candidate",
            "This exact miner has matching lab evidence for cautious persistent testing. Persistent install is still not generally supported.",
        )
    if plan.planner_outcome == "supported":
        return "Persistent-supported", "Persistent install is supported on this validated target."
    if plan.board_family == "amlogic" and plan.persistent_planner_state in (
        "persistent_lab_candidate_guarded",
        "persistent_lab_eligible",
    ):
        return (
            "Persistent-lab-candidate",
            "This exact miner has matching lab evidence for cautious persistent testing. Persistent install is still not generally supported.",
        )
    if plan.planner_outcome == "runtime-only":
        return (
            "Runtime-ready",
            "Runtime validation can be run now. Persistent install is still blocked.",
        )
    if plan.planner_outcome == "evidence-gap":
        return (
            "Evidence-gap",
            "More repository-backed evidence is required before a route can be planned for this exact target.",
        )
    return (
        "Not ready",
        "More evidence or board validation is required before runtime or persistent workflows can proceed.",
    )


def _json_error(
    code: str, message: str, phase: str, ip: str | None = None, details: object | None = None
) -> dict:
    return {
        "code": code,
        "message": message,
        "phase": phase,
        "ip": ip,
        "details": details,
    }


INSTALL_STATE_MEANINGS = {
    INSTALL_STATE_DRY_RUN_READY: (
        "Plan-only checks passed for at least one target; execution was not "
        "attempted and --yes is still required."
    ),
    INSTALL_STATE_BLOCKED: ("A safety gate, missing artifact, or input error blocked execution."),
    INSTALL_STATE_NOT_READY: (
        "The target maps to an evidence-gap route; collect more route evidence before execution."
    ),
    INSTALL_STATE_CONFIRMATION_REQUIRED: (
        "Planning completed, but destructive execution is waiting for an "
        "explicit --yes acknowledgement."
    ),
    INSTALL_STATE_EXECUTED: (
        "Execution ran; use proof_ladder_state to distinguish upload/readback "
        "from post-reboot reachability."
    ),
    INSTALL_STATE_FAILED: (
        "Execution or planning failed; stop automation and review evidence before retrying."
    ),
}

EXECUTION_STATE_MEANINGS = {
    EXECUTION_STATE_NOT_STARTED: "No install executor, writer, or reboot path was started.",
    EXECUTION_STATE_COMPLETED: "The executor returned success for the attempted route.",
    EXECUTION_STATE_FAILED: "The executor returned failure or a non-final result.",
}

CONFIRMATION_STATE_MEANINGS = {
    CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN: (
        "Dry-run/plan mode never requires --yes because it does not execute."
    ),
    CONFIRMATION_STATE_REQUIRED: (
        "A destructive route is ready but blocked until --yes or an explicit "
        "interactive confirmation is supplied."
    ),
    CONFIRMATION_STATE_ACKNOWLEDGED_YES: "--yes was supplied for execution.",
}


def _install_state_meaning(state: str) -> str:
    return INSTALL_STATE_MEANINGS.get(state, "")


def _execution_state_meaning(state: str) -> str:
    return EXECUTION_STATE_MEANINGS.get(state, "")


def _confirmation_state_meaning(state: str) -> str:
    return CONFIRMATION_STATE_MEANINGS.get(state, "")


def _plan_is_route_pinned(plan: InstallPlan | None) -> bool:
    if plan is None:
        return False
    return any(
        str(item).startswith("route_override:")
        for item in getattr(plan, "planner_evidence", []) or []
    )


def _route_registry_info(plan: InstallPlan | None):
    if plan is None:
        return None
    return find_route_by_id(getattr(plan, "route_id", "") or "")


def _route_choice_guidance_for_plan(plan: InstallPlan | None) -> str:
    if plan is None:
        return "No route was available for this target."
    prefix = (
        "Pinned route requested; safety gates still apply. "
        if _plan_is_route_pinned(plan)
        else "Auto-selected from detected firmware, board, and artifact facts. "
    )
    info = _route_registry_info(plan)
    if info is not None:
        return prefix + info.route_choice_guidance
    if getattr(plan, "planner_outcome", "") == "evidence-gap":
        return prefix + "No executable route is proven for this exact target yet."
    if getattr(plan, "execution_mode", "") == "runtime_only":
        return prefix + "Runtime-only validation route; no persistent NAND write."
    return prefix + "Review route_id, package manifest, and preflight gates before execution."


def _recovery_first_step_for_plan(plan: InstallPlan | None) -> str:
    if plan is None:
        return "Run `dcent doctor <ip>` and `dcent fingerprint <ip>` before retrying."
    info = _route_registry_info(plan)
    if info is not None:
        return info.recovery_first_step
    if _is_exact_target_rootfs_window_plan(plan):
        return (
            "Keep the restore_verified artifact directory intact and confirm "
            "Amlogic recovery media before rerunning with --yes."
        )
    if getattr(plan, "planner_outcome", "") == "evidence-gap":
        return (
            "Run `dcent doctor <ip>`, `dcent fingerprint <ip>`, and "
            "`dcent install --list-routes --explain <ip>`."
        )
    return "Prepare board-specific recovery media, then rerun --dry-run/--plan."


def _artifact_device_guidance_for_plan(plan: InstallPlan | None) -> str:
    if plan is None:
        return "No artifact or device guidance is available because planning failed."
    info = _route_registry_info(plan)
    if info is not None:
        return info.artifact_guidance
    if _is_exact_target_rootfs_window_plan(plan):
        return (
            "Use a uImage rootfs payload inside the 40 MiB Amlogic window and "
            "an artifact dir whose restore_manifest.json is restore_verified."
        )
    if getattr(plan, "artifact_guidance", ""):
        return plan.artifact_guidance
    if getattr(plan, "planner_outcome", "") == "evidence-gap":
        return "Evidence-gap route: no artifact authorizes execution yet."
    return "Use a package whose manifest board_family and board_target match the target."


def _is_exact_target_rootfs_window_plan(plan: InstallPlan | None) -> bool:
    # Admitted S21/S19j Amlogic routes share the same proof scope, stage fields, and
    # post-execute UX. They are mechanically identical except for the
    # route_id that surfaces to the operator.
    # Phase v2-2A (2026-05-15): the VNish-on-Amlogic rootfs-window route
    # (W15.D) reuses the same writer + proof scope; only the extra
    # VnishCgminer + --accept-vnish-aml-rootfs-window gates differ.
    return (
        bool(plan)
        and getattr(plan, "method", None) == InstallMethod.AMLOGIC_ROOTFS_WINDOW
        and getattr(plan, "route_id", "")
        in (
            "stock-amlogic-stock-rootfs_window_lab",
            "amlogic-s19jpro-stock-rootfs_window_lab",
            "amlogic-s19jproplus-stock-rootfs_window_lab",
            "amlogic-s21-stock-rootfs_window_lab",
            "amlogic-s21pro-stock-rootfs_window_lab",
            "amlogic-vnish-rootfs_window_lab",
        )
        and getattr(plan, "planner_outcome", "") == "supported"
        and getattr(plan, "artifact_state", "") == "restore_verified"
        and "root-ssh" in getattr(plan, "available_capabilities", [])
    )


def _is_no_reboot_inactive_slot_plan(plan: InstallPlan | None) -> bool:
    """True for write-and-verify routes that issue NO reboot or re-probe.

    Both the Amlogic rootfs-window lab route and the am2-zynq persistent
    `TARGET_SYSUPGRADE` route write + verify the target image (the latter
    also flips the U-Boot `firmware=` slot env on its own readback) but DO
    NOT reboot the unit — the live miner is still running its PREVIOUS
    firmware until the operator power-cycles. The honest ladder term is
    therefore `upload_accepted` (image written + slot env flipped, boot
    proof-pending), NOT `device_online_after_upload` (which would falsely claim
    the freshly written firmware came back online).
    """
    if _is_exact_target_rootfs_window_plan(plan):
        return True
    return bool(plan) and getattr(plan, "method", None) == InstallMethod.TARGET_SYSUPGRADE


def _proof_scope_for_plan(plan: InstallPlan) -> str:
    if _is_exact_target_rootfs_window_plan(plan):
        return PROOF_SCOPE_EXACT_TARGET_LAB_ONLY
    return PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY


def _proof_scope_for_result(result: BatchResult) -> str:
    if result.success:
        plan = result.data.plan if result.data else None
        if _is_exact_target_rootfs_window_plan(plan):
            return PROOF_SCOPE_EXACT_TARGET_LAB_ONLY
        return PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY
    return PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY


def _aggregate_proof_scope(scopes: list[str]) -> str:
    present = [scope for scope in scopes if scope]
    if not present:
        return PROOF_SCOPE_NOT_TARGET_CONTACTED
    first = present[0]
    if all(scope == first for scope in present):
        return first
    if PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY in present:
        return PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY
    return PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY


def _proof_scope_for_plans(plans: list[tuple[Miner, InstallPlan]]) -> str:
    return _aggregate_proof_scope([_proof_scope_for_plan(plan) for _, plan in plans])


def _proof_scope_for_results(results: list[BatchResult]) -> str:
    return _aggregate_proof_scope([_proof_scope_for_result(result) for result in results])


def _proof_ladder_state_for_result(result: BatchResult) -> str:
    """Route-aware proof ladder term for a finished install result.

    No-reboot write routes (the Amlogic rootfs-window lab route AND the
    am2-zynq persistent `TARGET_SYSUPGRADE` route) do not reboot, so the new
    firmware has not been online yet — `upload_accepted` (image written +
    slot env flipped, verification pending) is the honest term, not
    `device_online_after_upload`. This keeps `dcent install` reconciled with
    `dcent ota update-fleet`, which already classifies the same A/B write as
    `upload_accepted` (ota.py `_fleet_proof_ladder_state`).
    """
    if not result.success:
        return INSTALL_STATE_FAILED
    plan = getattr(getattr(result, "data", None), "plan", None)
    if _is_s19k_track1_plan(plan):
        # /tmp dashboard on the still-running Braiins image. Not a
        # firmware come-back, not mining-proof.
        return PROOF_LADDER_UPLOAD_ACCEPTED
    if _is_no_reboot_inactive_slot_plan(plan):
        return PROOF_LADDER_UPLOAD_ACCEPTED
    return PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD


def _proof_ladder_state_for_results(results: list[BatchResult]) -> str:
    if not results:
        return INSTALL_STATE_FAILED
    if not all(r.success for r in results):
        return INSTALL_STATE_FAILED
    terms = {_proof_ladder_state_for_result(r) for r in results}
    if terms == {PROOF_LADDER_UPLOAD_ACCEPTED}:
        return PROOF_LADDER_UPLOAD_ACCEPTED
    return PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD


def _post_execute_ssh_hint(result: BatchResult) -> str:
    """Operator-facing SSH hint for a successful install result.

    The hint is route-aware:
    - rootfs-window: rootfs was written + readback-verified but no reboot was
      issued. The miner is still running its previous firmware, so DCENT_OS
      default creds do not apply yet — tell the operator to reboot manually.
    - runtime-only: dcentrald was deployed onto the EXISTING host firmware
      (BraiinsOS/VNish/stock). The host's own SSH creds still apply, not
      `dcentral`. Suggest using the existing firmware credentials and the
      runtime API port for verification.
    - generic supported (sysupgrade/UBI replace/etc.): the install path
      reboots into DCENT_OS, so the default `root:dcentral` is correct.
    """
    plan = getattr(getattr(result, "data", None), "plan", None)
    if _is_exact_target_rootfs_window_plan(plan):
        return f"Reboot manually when ready, then: ssh root@{result.miner.ip} (password: dcentral)"
    if plan is not None and getattr(plan, "method", None) == InstallMethod.TARGET_SYSUPGRADE:
        # The am2-zynq persistent route writes + verifies the INACTIVE NAND
        # slot and flips the U-Boot `firmware=` env, but issues NO reboot —
        # the unit is still on its previous firmware (BraiinsOS/VNish), whose
        # SSH creds (not root:dcentral) currently apply. The operator must
        # power-cycle to cold-boot the freshly written DCENT_OS slot first.
        return (
            f"Power-cycle the unit to boot the new slot, then: "
            f"ssh root@{result.miner.ip} (password: dcentral)"
        )
    if plan is not None and getattr(plan, "execution_mode", "") == "runtime_only":
        return (
            f"Runtime-only deploy — connect with the host firmware's existing SSH credentials "
            f"(ssh <user>@{result.miner.ip}); dcentrald is running as a process, not a fresh OS"
        )
    # If verify re-found the unit at a new DHCP lease, point SSH at the new IP.
    ssh_ip = getattr(getattr(result, "data", None), "discovered_ip", "") or result.miner.ip
    return f"ssh root@{ssh_ip} (password: dcentral)"


def _install_stage_fields_for_plan(plan: InstallPlan) -> dict[str, str]:
    if _is_s19k_track1_plan(plan):
        return {
            "attempted": "target detection, management preflight, and route planning",
            "observed": (
                "Track1 Braiins S19k plan is named; flash_allowed=false; "
                "password dry-run is not ready"
            ),
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": _s19k_track1_next_action(plan),
        }
    state = _install_state_for_plan(plan)
    if state == INSTALL_STATE_DRY_RUN_READY:
        if _is_exact_target_rootfs_window_plan(plan):
            return {
                "attempted": "target detection, management preflight, artifact verification, and route planning",
                "observed": "exact-target rootfs-window lab route is ready; write/readback execution was not attempted and no reboot was sent",
                "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                "next_action": "review restore artifacts and recovery media, then rerun with --yes to write and readback-verify the rootfs window",
            }
        return {
            "attempted": "target detection, management preflight, and route planning",
            "observed": "management route is ready; install execution was not attempted",
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": "review plan and recovery media, then rerun with --yes to execute",
        }
    if state == INSTALL_STATE_BLOCKED:
        return {
            "attempted": "target detection, management preflight, and route planning",
            "observed": "blocking prerequisite or safety condition was observed",
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": "resolve blockers and rerun --dry-run/--plan before execution",
        }
    return {
        "attempted": "target detection, management preflight, and route planning",
        "observed": "route evidence is missing required proof; install execution was not attempted",
        "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
        "next_action": "collect missing route evidence and rerun --dry-run/--plan",
    }


def _install_stage_fields_for_confirmation(plan: InstallPlan | None = None) -> dict[str, str]:
    if _is_exact_target_rootfs_window_plan(plan):
        return {
            "attempted": "planning completed; Amlogic rootfs-window execution was not attempted",
            "observed": "--yes acknowledgement is missing; no rootfs write/readback was attempted and no reboot was sent",
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": "review restore artifacts and recovery media, then rerun with --yes to write and readback-verify the rootfs window",
        }
    return {
        "attempted": "planning completed; destructive execution was not attempted",
        "observed": "--yes acknowledgement is missing",
        "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
        "next_action": "review plan and rerun with --yes only when recovery media is ready",
    }


def _install_stage_fields_for_confirmation_summary(
    plans: list[tuple[Miner, InstallPlan]],
) -> dict[str, str]:
    if plans and all(_is_exact_target_rootfs_window_plan(plan) for _, plan in plans):
        return {
            "attempted": "planning completed; Amlogic rootfs-window execution was not attempted",
            "observed": "--yes acknowledgement is missing for all rootfs-window lab routes; no rootfs write/readback was attempted and no reboot was sent",
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": "review restore artifacts and recovery media, then rerun with --yes to write and readback-verify the rootfs window",
        }
    return _install_stage_fields_for_confirmation()


def _install_stage_fields_for_result(result: BatchResult) -> dict[str, str]:
    if result.success:
        plan = getattr(getattr(result, "data", None), "plan", None)
        if _is_exact_target_rootfs_window_plan(plan):
            return {
                "attempted": "Amlogic rootfs-window write and readback verification",
                "observed": "rootfs-window readback matched; reboot was not sent automatically",
                "unproven": "post-reboot boot, DCENT_OS services, rollback state, thermal safety, pool health, accepted-share proof",
                "next_action": "preserve artifacts, confirm recovery media, then reboot manually only when the operator is ready",
            }
        if _is_no_reboot_inactive_slot_plan(plan):
            return {
                "attempted": "target sysupgrade dual-slot inactive-slot write and V1-V14 verification",
                "observed": "inactive-slot V1-V14 verified and the boot env was flipped; reboot was not sent — the unit is still running its previous firmware",
                "unproven": "post-power-cycle boot of the new slot, DCENT_OS services, rollback state, thermal safety, pool health, accepted-share proof",
                "next_action": "power-cycle the unit to boot the new slot, then verify expected version, rollback state, thermals, pool health, and accepted shares",
            }
        return {
            "attempted": "install execution was attempted",
            "observed": "post-execution management reachability was observed",
            "unproven": INSTALL_UNPROVEN_AFTER_EXECUTION,
            "next_action": "verify expected version, rollback state, thermals, pool health, and accepted shares",
        }
    return {
        "attempted": "install execution was attempted",
        "observed": "failure or a non-final execution result was reported",
        "unproven": INSTALL_UNPROVEN_AFTER_EXECUTION,
        "next_action": "stop automation; review logs, evidence, and recovery path before retrying",
    }


def _install_stage_fields_for_results_summary(results: list[BatchResult]) -> dict[str, str]:
    if results and all(result.success for result in results):
        plans = [getattr(getattr(result, "data", None), "plan", None) for result in results]
        if all(_is_exact_target_rootfs_window_plan(plan) for plan in plans):
            return {
                "attempted": "Amlogic rootfs-window write and readback verification",
                "observed": "all rootfs-window writes reported matching readback; reboot was not sent automatically",
                "unproven": "post-reboot boot, DCENT_OS services, rollback state, thermal safety, pool health, accepted-share proof",
                "next_action": "preserve artifacts, confirm recovery media, then reboot manually only when the operator is ready",
            }
        if all(_is_no_reboot_inactive_slot_plan(plan) for plan in plans):
            return {
                "attempted": "target sysupgrade dual-slot inactive-slot write and V1-V14 verification",
                "observed": "all inactive-slot writes reported V1-V14 verified and the boot env flipped; reboot was not sent — the units are still running their previous firmware",
                "unproven": "post-power-cycle boot of the new slot, DCENT_OS services, rollback state, thermal safety, pool health, accepted-share proof",
                "next_action": "power-cycle each unit to boot the new slot, then verify expected version, rollback state, thermals, pool health, and accepted shares",
            }
        return {
            "attempted": "install execution was attempted",
            "observed": "all results reported post-execution management reachability",
            "unproven": INSTALL_UNPROVEN_AFTER_EXECUTION,
            "next_action": "verify expected version, rollback state, thermals, pool health, and accepted shares",
        }
    return {
        "attempted": "install execution was attempted",
        "observed": "one or more results reported failure or a non-final execution result",
        "unproven": INSTALL_UNPROVEN_AFTER_EXECUTION,
        "next_action": "stop automation; review logs, evidence, and recovery path before retrying",
    }


def _install_stage_fields_for_error(phase: str, message: str) -> dict[str, str]:
    return {
        "attempted": f"{phase} validation",
        "observed": message,
        "unproven": "target identity, install execution, boot, rollback, thermal safety, pool health, accepted-share proof",
        "next_action": "fix the reported issue and rerun --dry-run/--plan before execution",
    }


# ---------------------------------------------------------------------------
# Vendor-IOC preflight (DCENT-2026-008..015) — added 2026-05-04 (W5-E)
# ---------------------------------------------------------------------------
#
# , the
# `dcent install` GATHER_STATE preflight is the canonical place to slot
# new identity-grade preflight gates. This block plugs the static
# tarball-mode IOC audit (DCENT-2026-008..015 detectors in
# vnish_security_audit.py) into that same gate. Decision matrix:
#
#   Severity   Default behavior                       --accept-vendor-warnings
#   --------   ------------------------------------   -------------------------
#   CRITICAL   Review per-source consent. Signed official findings stop distribution.
#   HIGH       BLOCK install                          PROCEED (warn)
#   MEDIUM     PROCEED (warn)                         PROCEED (warn)
#   LOW        PROCEED (info)                         PROCEED (info)
#
# DCENT-2026-010 (SECURE_BOOT_SET) is hard-coded as un-overrideable inside
# the iocs.json schema (`no_override: true`). Even with the flag, that
# specific finding hard-blocks. The eFuse burn is irreversible.
DCENT_NO_OVERRIDE_IDS: tuple[str, ...] = ("DCENT-2026-010",)


def _snapshot_firmware_directory(root: Path, destination: Path) -> str:
    from dcent_toolbox.core.native_sd_image import direct_path, direct_path_stat, read_direct_snapshot

    root, _ = direct_path(root, label="firmware directory")
    pending = [root]
    directories = {}
    members = {}
    count = total = 0
    while pending:
        directory = pending.pop()
        before = direct_path_stat(directory, label="firmware directory")
        if not stat.S_ISDIR(before.st_mode):
            raise ValueError("firmware input changed directory type")
        directories[directory] = before
        for entry in directory.iterdir():
            count += 1
            if count > MAX_ARCHIVE_MEMBERS:
                raise ValueError("firmware directory exceeds inspection limit")
            info = direct_path_stat(entry, label="firmware member")
            name = entry.relative_to(root).as_posix()
            dest = destination / name
            if stat.S_ISDIR(info.st_mode):
                dest.mkdir()
                members[name] = None
                pending.append(entry)
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("firmware directory contains a link or special file")
            remaining = MAX_INSTALL_ARCHIVE_SIZE - total
            if info.st_size > remaining:
                raise ValueError("firmware directory exceeds inspection limit")
            data = read_direct_snapshot(entry, remaining, label="firmware member") if info.st_size else b""
            final = entry.lstat()
            if not os.path.samestat(info, final) or info.st_ctime_ns != final.st_ctime_ns:
                raise ValueError("firmware member changed during inspection")
            dest.write_bytes(data)
            members[name] = hashlib.sha256(data).hexdigest()
            total += len(data)
    for directory, before in directories.items():
        after = direct_path_stat(directory, label="firmware directory")
        if not os.path.samestat(before, after) or before.st_ctime_ns != after.st_ctime_ns:
            raise ValueError("firmware directory changed during inspection")
    return hashlib.sha256(json.dumps(members, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _ioc_audit_firmware_path(firmware_path: str, *, archive_bytes: bytes | None = None) -> tuple[AuditReport | None, str]:
    """Run the tarball-mode IOC audit against the install firmware path.

    Accepts a directory, .dcent/.tar/.tar.gz tarball, or a single
    rootfs.squashfs file. Returns (report, error_detail). Either field
    may be empty/None depending on outcome:

      - Successful directory scan: (report, "").
      - Successful tar extraction + scan: (report, "").
      - Tar extraction failure: (None, "<error message>").
      - Path missing: (None, "<error message>").
      - Single squashfs file: (None, "")  — we don't extract squashfs
        in-process; report=None means "no IOCs detected because we
        couldn't introspect the artifact". This is honest: the audit
        was not attempted, not "clean".

    The detector itself runs against an extracted directory tree, so a
    tarball is extracted to a TemporaryDirectory for the duration of
    the call and discarded on exit. No files are written to disk
    outside the temp dir.
    """
    src = Path(firmware_path)
    if archive_bytes is None and not src.exists():
        return None, f"firmware path does not exist: {firmware_path}"
    if archive_bytes is None and src.is_dir():
        try:
            with tempfile.TemporaryDirectory(prefix="dcent-install-ioc-") as tmp:
                snapshot = Path(tmp)
                digest = _snapshot_firmware_directory(src, snapshot)
                report = audit_firmware_artifact(snapshot)
                report.tree_sha256 = digest
                return report, ""
        except Exception as exc:  # pragma: no cover - defensive
            return None, f"firmware audit raised: {exc}"
    suffix = "".join(src.suffixes).lower()
    is_tar_like = (
        src.suffix in (".dcent", ".gz", ".tgz", ".tar")
        or suffix.endswith(".tar.gz")
        or suffix.endswith(".tar.bz2")
        or suffix.endswith(".tar.xz")
    )
    if archive_bytes is None and not is_tar_like and not tarfile.is_tarfile(src):
        # Single squashfs/img/raw blob — we can't introspect without an
        # external squashfs unpacker; honest answer is "audit not
        # attempted". Return (None, "") so the caller treats this as
        # informational rather than blocking.
        return None, ""
    try:
        with tempfile.TemporaryDirectory(prefix="dcent-install-ioc-") as tmp:
            tmp_path = Path(tmp)
            stream = io.BytesIO(archive_bytes) if archive_bytes is not None else None
            with tarfile.open(src if stream is None else None, "r:*", fileobj=stream) as tf:
                total = 0
                for index, member in enumerate(tf, 1):
                    relative = Path(member.name)
                    total += member.size
                    if index > MAX_ARCHIVE_MEMBERS or total > MAX_INSTALL_ARCHIVE_SIZE:
                        raise tarfile.TarError("archive exceeds firmware inspection limits")
                    if relative.is_absolute() or ".." in relative.parts or relative.drive:
                        raise tarfile.TarError("unsafe firmware archive member path")
                    dest = tmp_path / relative
                    if member.isdir():
                        dest.mkdir(parents=True, exist_ok=True)
                        continue
                    if not member.isfile() or member.size < 0:
                        raise tarfile.TarError("firmware archive contains a link or special file")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with tf.extractfile(member) as source, dest.open("xb") as output:
                        shutil.copyfileobj(source, output)
            return audit_firmware_artifact(tmp_path), ""
    except (tarfile.TarError, OSError) as exc:
        return None, f"tarball extraction failed: {exc}"
    except Exception as exc:  # pragma: no cover - defensive
        return None, f"firmware audit raised: {exc}"


def _ioc_preflight_decision(
    report: AuditReport | None, accept_vendor_warnings: bool, *,
    compromised_scope: str = "", accepted_scopes=(), signed_official: bool = False,
) -> tuple[bool, list[str], list[str]]:
    """Classify an observed IOC independently of package and board admission."""
    if report is None or not report.findings:
        return False, [], []

    blockers: list[str] = []
    warnings: list[str] = []

    for finding in report.findings:
        line = f"{finding.id} ({finding.severity}): {finding.title}"
        if finding.id in DCENT_NO_OVERRIDE_IDS:
            blockers.append(f"NO-OVERRIDE — {line}")
            continue
        if finding.severity == "CRITICAL":
            if signed_official:
                blockers.append(f"{line}. Stop signing and distribution and contact DCENT_SEC.")
            elif compromised_scope:
                warning = (f"{line}. The installer or installed image may run on a compromised OS. "
                           "Independently verify the result. Use SD or stock-revert recovery for a clean install. "
                           f"To accept this finding use --accept-compromised-source {compromised_scope}.")
                if compromised_scope in accepted_scopes:
                    warnings.append(warning)
                else:
                    blockers.append(warning)
            else:
                blockers.append(line)
            continue
        if finding.severity == "HIGH":
            if accept_vendor_warnings:
                warnings.append(f"OVERRIDDEN (--accept-vendor-warnings): {line}")
            else:
                blockers.append(line)
            continue
        # MEDIUM, LOW, INFO -> warning only.
        warnings.append(line)

    return bool(blockers), blockers, warnings


def _artifact_ioc_preflight(path, package, accept_vendor_warnings, accepted_scopes=()):
    """Inspect the same archive snapshot the installer will consume."""
    from dcent_toolbox.preflight.secure_boot_blob import blocked_blob_digest

    for name in ("rootfs", "kernel", "fpga"):
        payload = getattr(package, name, None)
        if isinstance(payload, bytes) and blocked_blob_digest(payload):
            return [f"NO-OVERRIDE — DCENT-2026-010: eFuse blob in retained {name}"], []
    archive = getattr(package, "source_archive_bytes", None)
    if isinstance(archive, bytes):
        report, error = _ioc_audit_firmware_path(str(path), archive_bytes=archive)
    else:
        report, error = _ioc_audit_firmware_path(str(path))
    if error:
        return [f"Artifact IOC inspection incomplete: {error}"], []
    if report is None:
        return [], ["Opaque artifact: enclosed filesystem was not inspected for vendor IOCs."]
    signed = getattr(package, "signature_status", "") == "signed"
    scope = ""
    if not signed and isinstance(archive, bytes) and archive:
        scope = hashlib.sha256(archive).hexdigest()
    elif not signed and report.tree_sha256:
        # A tree can change after the loader has retained its components.
        # Bind the decision to both the audited tree and the actual payloads.
        subject = {"tree": report.tree_sha256}
        for name in ("rootfs", "kernel", "fpga"):
            payload = getattr(package, name, None)
            if isinstance(payload, bytes):
                subject[name] = hashlib.sha256(payload).hexdigest()
        scope = hashlib.sha256(json.dumps(subject, sort_keys=True).encode()).hexdigest()
    _, blockers, warnings = _ioc_preflight_decision(
        report, accept_vendor_warnings, compromised_scope=scope, accepted_scopes=accepted_scopes,
        signed_official=signed,
    )
    if not signed and not scope and any(f.severity == "CRITICAL" for f in report.findings):
        blockers.append("For an owner-built image, review the exact packaged archive to acknowledge a heuristic IOC.")

    return blockers, warnings


# ---------------------------------------------------------------------------
# Live-target IOC scan (W13-C, 2026-05-05)
# ---------------------------------------------------------------------------
#
# The static IOC preflight (DCENT-2026-008..015) only inspects the source
# firmware artifact. It cannot detect IOCs that exist on the live target
# (e.g. an atlas SSH key the operator added by hand, a daemons:22322
# binding live, a hostname-injection-still-vulnerable lighttpd CGI, or a
# devfee pool that was injected post-flash).
#
# `audit_miner` is the existing live SSH-based scanner; we wire its
# findings through the same DCENT_NO_OVERRIDE_IDS / accept_vendor_warnings
# decision matrix so the install gate behaves consistently between
# tarball-mode and live-mode IOCs.
#
# The live scan is opt-in via --audit-live. Without that flag we skip
# entirely so install behaviour stays unchanged on existing pipelines.


async def _audit_miner_live(
    miner: Miner,
    password: str,
) -> tuple[AuditReport | None, str]:
    """Run the live SSH-based security audit against `miner`.

    Returns (report, error_detail). Either field may be empty/None
    depending on outcome:

      - Successful audit: (report, "").
      - SSH-impossible / no creds: (None, "<reason>").
      - Audit raised: (None, "<error message>").

    The live audit performs DCENT-2026-001..007 checks. It does not
    reuse the tarball-mode DCENT-2026-008..015 detectors (those are
    artifact-only by design).
    """
    try:
        report = await audit_miner(miner, password=password or None)
    except Exception as exc:  # pragma: no cover - defensive
        return None, f"live audit raised: {exc}"
    if report is None:
        return None, "live audit returned no report"
    return report, ""


def _live_audit_decision(
    report: AuditReport | None, accept_vendor_warnings: bool, *, device: str = "", accepted_scopes=(),
) -> tuple[bool, list[str], list[str]]:
    return _ioc_preflight_decision(report, accept_vendor_warnings, compromised_scope=device or getattr(report, "ip", ""),
                                   accepted_scopes=accepted_scopes)


# Per-firmware revert route descriptor.
#
# Each entry describes how a given source firmware is reverted to stock
# Bitmain. The shape is generalized (W3, 2026-06-02) so the SSH runner is no
# longer hard-wired to ``/uninstall.sh``:
#
#   transport  — "ssh" (run an on-miner command) or "vnish_api" (REST
#                /api/v1/firmware/remove via backends/vnish.py auth).
#   command    — the on-miner command to run (SSH transport only).
#   route_id   — stable machine-readable route identifier surfaced in output.
#   guard      — a shell test that must succeed before ``command`` runs. For
#                DCENTOS/LUXOS this preserves the original ``[ -f /uninstall.sh ]``
#                presence check byte-for-byte; BraiinsOS/VNish carry their own
#                presence guard (restore2factory.py / remove_firmware helper).
#   needs_recovery — True when the SSH command itself is only a *recovery-mode
#                entry* (BraiinsOS) and the live recovery-restore drive is NOT
#                implemented yet. Used to mark the route honestly as
#                live-validation-pending rather than letting an operator
#                believe the SSH command alone lands the unit on stock.
class _RevertRoute:
    __slots__ = (
        "transport",
        "command",
        "route_id",
        "guard",
        "needs_recovery",
        "control_board_hint",
    )

    def __init__(
        self,
        *,
        transport: str,
        route_id: str,
        command: str = "",
        guard: str = "",
        needs_recovery: bool = False,
        control_board_hint: str | None = None,
    ) -> None:
        self.transport = transport
        self.route_id = route_id
        self.command = command
        self.guard = guard
        self.needs_recovery = needs_recovery
        self.control_board_hint = control_board_hint


def _revert_route_for_firmware(firmware: FirmwareType) -> _RevertRoute | None:
    """Resolve the evidence-backed revert-to-stock route for a source firmware.

    DCENTOS + LUXOS are SSH /uninstall.sh routes (behavior unchanged from the
    original two-firmware implementation). BraiinsOS uses the upstream
    ``restore2factory.py`` recovery-mode SSH restore (RE'd in
    ``core/braiins_revert.py``). VNish uses the dashd REST
    ``POST /api/v1/firmware/remove`` (RE'd in
    ``unlocks/vnish_api_install.py``); the on-miner ``remove_firmware`` helper
    is the SSH-equivalent fallback.
    """
    if firmware == FirmwareType.DCENTOS:
        return _RevertRoute(
            transport="ssh",
            command="sh /uninstall.sh --confirm-uninstall",
            route_id="dcentos-uninstall.sh",
            guard="[ -f /uninstall.sh ]",
        )
    if firmware == FirmwareType.LUXOS:
        return _RevertRoute(
            transport="ssh",
            command="sh /uninstall.sh",
            route_id="luxos-uninstall.sh",
            guard="[ -f /uninstall.sh ]",
        )
    if firmware == FirmwareType.BRAIINSOS:
        # BraiinsOS reverts via restore2factory.py, which drives a recovery-mode
        # NAND rewrite. The on-miner entry point is `miner run_recovery` after
        # `fw_setenv` re-points the recovery mtdparts; the actual stock restore
        # runs inside the Braiins recovery rootfs. The SSH command below is the
        # *recovery-mode entry trigger only* — guarded on the presence of the
        # `miner` helper + fw_setenv. The full recovery-restore drive is NOT yet
        # validated against live hardware (see core/braiins_revert.py
        # LIVE-EXECUTION BOUNDARY), so needs_recovery=True keeps the route
        # honestly marked as live-validation-pending.
        return _RevertRoute(
            transport="ssh",
            command="miner run_recovery",
            route_id="braiinsos-restore2factory-recovery",
            guard="command -v miner >/dev/null 2>&1 && command -v fw_setenv >/dev/null 2>&1",
            needs_recovery=True,
        )
    if firmware == FirmwareType.VNISH:
        # VNish reverts via the dashd REST API (POST /api/v1/firmware/remove).
        # The on-miner /usr/sbin/remove_firmware helper is the SSH-equivalent
        # fallback (used only when the REST transport is unavailable). Default
        # transport is the REST API per the RE findings.
        return _RevertRoute(
            transport="vnish_api",
            command="remove_firmware || /usr/sbin/remove_firmware",
            route_id="vnish-firmware-remove",
            guard="command -v remove_firmware >/dev/null 2>&1 || [ -x /usr/sbin/remove_firmware ]",
        )
    return None


def _revert_command_for_firmware(firmware: FirmwareType) -> tuple[str, str] | None:
    """Back-compat shim: return ``(command, route_id)`` for SSH revert routes.

    Retained so existing callers / tests that only need the SSH command +
    route id keep working. Returns ``None`` for non-SSH (VNish API) routes and
    for unsupported firmware.
    """
    route = _revert_route_for_firmware(firmware)
    if route is None or route.transport != "ssh":
        return None
    return route.command, route.route_id


async def _run_revert_ssh_command(
    miner: Miner,
    password: str,
    command: str,
    guard: str = "[ -f /uninstall.sh ]",
) -> tuple[bool, str]:
    """Run a per-firmware revert command over SSH, gated on a presence guard.

    The ``guard`` is a shell test that must succeed before ``command`` runs
    (e.g. ``[ -f /uninstall.sh ]`` for DCENTOS/LUXOS, or a ``command -v``
    presence check for BraiinsOS/VNish helpers). The default applies the
    DCENTOS/LUXOS ``/uninstall.sh`` test; an explicit empty string means "no
    guard — always launch the command" (it is NOT silently replaced with the
    ``/uninstall.sh`` test). The command is backgrounded with nohup (so an SSH
    drop during the reboot doesn't abort it) and a ``DCENT_REVERT_DONE``
    sentinel confirms the guard passed and the command was launched. On a guard
    miss the runner reports ``DCENT_REVERT_MISSING`` and the caller treats it
    as a failed route.

    Returns ``(launched, auth_label)`` where ``auth_label`` is ``user@ip`` of
    the credential pair that authenticated, or ``("", "")`` on failure.
    """
    creds: list[tuple[str, str]] = []
    if miner.credentials:
        creds.append(miner.credentials)
    for cred in get_credentials(miner.firmware, password=password or None):
        if cred not in creds:
            creds.append(cred)

    launch = (
        "if command -v nohup >/dev/null 2>&1; then "
        f"nohup {command} >/tmp/dcent_revert.log 2>&1 </dev/null & "
        "else "
        f"{command} >/tmp/dcent_revert.log 2>&1 </dev/null & "
        "fi; "
        "echo DCENT_REVERT_DONE"
    )
    for user, pwd in creds:
        if guard:
            remote_cmd = f"if {guard}; then {launch}; else echo DCENT_REVERT_MISSING; exit 127; fi"
        else:
            # No guard requested → launch unconditionally.
            remote_cmd = launch
        output = await ssh_command(miner.ip, user, pwd, remote_cmd, timeout=30.0)
        if output and "DCENT_REVERT_DONE" in output:
            miner.credentials = (user, pwd)
            return True, f"{user}@{miner.ip}"
    return False, ""


async def _wait_for_stock_bitmain(
    ip: str,
    password: str,
    timeout_s: float,
    poll_interval_s: float,
) -> Miner | None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while loop.time() < deadline:
        await asyncio.sleep(poll_interval_s)
        probe = Miner(ip=ip)
        await detect_firmware(probe, password=password or None)
        if probe.firmware == FirmwareType.STOCK_BITMAIN:
            return probe
    return None


def _owner_route_source(miner, assumed, acknowledged):
    source = miner.firmware
    if (source in {FirmwareType.DIRTY_OS, FirmwareType.AWESOME} and acknowledged
            and assumed in {"vnish", "stock"} and assumed in miner.origin_observations.values()
            and miner.platform.board_target not in {"", "unknown"}):
        return FirmwareType(assumed)
    return source


async def _revert_to_stock_one(
    miner: Miner,
    password: str,
    timeout_s: float = 300.0,
    poll_interval_s: float = 5.0,
    dry_run: bool = False,
    accept_unvalidated_recovery: bool = False,
    assume_origin: str | None = None,
    accept_risk: bool = False,
) -> dict[str, object]:
    await detect_firmware(miner, password=password or None)
    source = miner.firmware
    observations = {**miner.origin_observations, "detector": source.value}
    route_source = _owner_route_source(miner, assume_origin, accept_risk)
    origin_error = destructive_origin_error(observations, route_source.value, assume_origin, accept_risk,
                                           board_target=miner.platform.board_target if route_source.value != "stock" else "")
    payload: dict[str, object] = {
        "ip": miner.ip,
        "source_firmware": source.value,
        "origin_observations": observations,
        "intended_route_source": route_source.value,
        "assumed_origin": assume_origin,
        "origin_acknowledged": bool(assume_origin and accept_risk and not origin_error),
        "model": miner.model,
        "success": False,
        "revert_state": "not_ready",
        "proof_ladder_state": "not_started",
        "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        "attempted": "target detection",
        "observed": f"source firmware detected as {source.value}",
        "unproven": REVERT_UNPROVEN_BEFORE_EXECUTION,
        "next_action": "resolve route evidence before attempting revert",
        "detail": "",
    }

    if origin_error and source != FirmwareType.UNKNOWN:
        payload.update(revert_state="origin_confirmation_required", detail=origin_error,
                       next_action=origin_error)
        return payload

    if source == FirmwareType.STOCK_BITMAIN:
        payload.update(
            {
                "success": True,
                "revert_state": "already_stock",
                "proof_ladder_state": PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
                "observed": "target already fingerprints as stock Bitmain",
                "unproven": REVERT_UNPROVEN_AFTER_EXECUTION,
                "next_action": "no revert action required",
                "detail": "Already running stock Bitmain firmware.",
            }
        )
        return payload

    board_target = (miner.platform.board_target or "").strip().lower()
    if looks_like_t21(miner.model, board_target):
        payload.update(
            {
                "revert_state": "evidence_gap",
                "proof_ladder_state": "not_started",
                "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
                "attempted": "target detection only; no revert transport created",
                "observed": "exact T21 identity has no qualified stock-revert writer",
                "unproven": (
                    "T21 stock-revert storage, boot-selection, recovery, and rollback "
                    "contracts remain evidence gaps"
                ),
                "next_action": (
                    "retain the unit unchanged and reconstruct an exact T21 recovery "
                    "transaction before adding a revert executor"
                ),
                "detail": "T21 revert-to-stock is policy-denied before route lookup.",
            }
        )
        return payload

    route = _revert_route_for_firmware(route_source)
    if route is None:
        payload.update(
            {
                "revert_state": "evidence_gap",
                "proof_ladder_state": "not_started",
                "detail": (
                    f"No evidence-backed revert trigger is registered for {source.value}. "
                    "DCENT_OS, LuxOS, BraiinsOS, and VNish are supported."
                ),
            }
        )
        return payload

    route_id = route.route_id
    payload["route_id"] = route_id
    payload["command"] = route.command
    payload["transport"] = route.transport
    payload["next_action"] = "rerun with --skip-confirm or --yes to execute the revert trigger"

    if dry_run:
        observed = f"route {route_id} is available; revert was not executed"
        next_action = "review the route and rerun with --skip-confirm or --yes when ready"
        if route.needs_recovery:
            # BraiinsOS recovery-mode restore requires hardware confirmation.
            # Be explicit in the dry-run that the SSH command is only the
            # recovery-entry trigger and that the full restore drive is pending.
            observed += (
                " (recovery-mode entry only; the BraiinsOS recovery-restore "
                "drive requires hardware confirmation)"
            )
            next_action += (
                "; the full restore2factory recovery drive requires hardware "
                "confirmation before execution"
            )
        payload.update(
            {
                "success": True,
                "revert_state": "dry_run_ready",
                "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
                "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
                "attempted": "target detection and revert route planning",
                "observed": observed,
                "next_action": next_action,
            }
        )
        return payload

    # ---- LIVE-EXECUTION BOUNDARY ----
    # Everything below contacts the miner.
    #
    # HS-1 safety gate: a route flagged needs_recovery (BraiinsOS
    # `miner run_recovery`) only ENTERS recovery mode — its full
    # restore2factory drive requires hardware confirmation and carries no
    # verified-NAND-backup gate. Firing it can reboot a working BraiinsOS unit
    # into a non-mining recovery rootfs with no rollback artifact (strands the
    # unit). Refuse before ANY contact unless an explicit lab override is set,
    # mirroring core/braiins_revert.py's no_nand_backup / NotImplementedError
    # discipline.
    if route.needs_recovery and not accept_unvalidated_recovery:
        payload.update(
            {
                "success": False,
                "revert_state": "blocked_needs_live_validation",
                "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                "attempted": "none (refused before any miner contact)",
                "observed": (
                    f"route {route_id} only ENTERS recovery mode; its full "
                    "restore2factory drive requires hardware confirmation and has "
                    "no verified NAND-backup gate"
                ),
                "next_action": (
                    "Refused to protect the unit: firing `miner run_recovery` here "
                    "could strand a working BraiinsOS miner in a non-mining recovery "
                    "rootfs with no rollback. Use the disciplined "
                    "core/braiins_revert.py flow with a verified install-time NAND "
                    "backup, or pass --accept-preview-recovery-revert (lab only) "
                    "to override."
                ),
                "detail": (
                    "needs_recovery route refused without --accept-preview-recovery-revert."
                ),
            }
        )
        return payload

    if route.transport == "vnish_api":
        return await _revert_vnish_api(miner, payload, route, timeout_s, poll_interval_s)

    ok, auth_label = await _run_revert_ssh_command(
        miner,
        password,
        route.command,
        guard=route.guard,
    )
    if not ok:
        payload.update(
            {
                "revert_state": "failed",
                "proof_ladder_state": INSTALL_STATE_FAILED,
                "attempted": "revert trigger over SSH",
                "observed": "SSH command did not report DCENT_REVERT_DONE (guard missed or auth failed)",
                "next_action": "verify SSH credentials and the route's presence guard, then rerun",
                "detail": "Failed to invoke revert trigger over SSH.",
            }
        )
        return payload

    stock = await _wait_for_stock_bitmain(miner.ip, password, timeout_s, poll_interval_s)
    if stock is None:
        payload.update(
            {
                "revert_state": "unknown_after_uninstall",
                "proof_ladder_state": INSTALL_STATE_FAILED,
                "attempted": "uninstall trigger over SSH and stock UI polling",
                "observed": f"uninstall trigger accepted via {auth_label}; stock Bitmain UI was not observed before timeout",
                "next_action": "manually check power/network state and rerun dcent detect",
                "detail": "Uninstall was triggered, but stock firmware was not confirmed.",
            }
        )
        return payload

    payload.update(
        {
            "success": True,
            "revert_state": "stock_observed",
            "proof_ladder_state": PROOF_LADDER_ROLLBACK_COMMITTED,
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
            "attempted": "uninstall trigger over SSH and post-reboot stock detection",
            "observed": f"stock Bitmain detected after uninstall via {auth_label}",
            "unproven": REVERT_UNPROVEN_AFTER_EXECUTION,
            "next_action": "run dcent detect or the next install dry-run for target-specific planning",
            "detail": f"Reverted to stock Bitmain ({stock.model or 'model unknown'}).",
            "post_revert_firmware": stock.firmware.value,
            "post_revert_model": stock.model,
        }
    )
    return payload


async def _revert_vnish_api(
    miner: Miner,
    payload: dict[str, object],
    route: "_RevertRoute",
    timeout_s: float,
    poll_interval_s: float,
    *,
    _auth_fn=None,
    _remove_fn=None,
) -> dict[str, object]:
    """Execute a VNish revert-to-stock via the dashd REST API.

    Reuses ``backends/vnish.py`` auth (``vnish_authenticate``) to obtain a
    Bearer token, then fires ``POST /api/v1/firmware/remove`` (the dashd
    ``firmwareRemove`` operation). This is the proven VNish revert transport
    per the RE findings; the on-miner ``remove_firmware`` helper is the SSH
    fallback (not used on this REST path).

    IMPORTANT HONESTY CONTRACT: the VNish network revert is a PARTIAL,
    bootloader-only restore (re-flashes MLO + u-boot from /etc/factory/boot
    and wipes the AnthillOS overlay; it does NOT restore the stock
    kernel/ramdisk) and is brick-prone on boards without a complete
    /etc/factory stock image. A 200 means the command was ACCEPTED, never
    that the unit verifiably landed on stock. We only report
    ``rollback_committed`` after re-fingerprinting the unit as stock Bitmain.

    The ``_auth_fn`` / ``_remove_fn`` seams let tests inject fakes so the
    orchestration is exercised with NO network/hardware contact.
    """
    # Lazy imports keep the module import cheap and avoid pulling httpx at
    # CLI-import time when the revert path is unused.
    auth_fn = _auth_fn
    if auth_fn is None:
        from dcent_toolbox.unlocks.vnish_api_install import vnish_authenticate as auth_fn  # type: ignore
    remove_fn = _remove_fn
    if remove_fn is None:
        from dcent_toolbox.unlocks.vnish_api_install import vnish_remove_firmware as remove_fn  # type: ignore

    password = ""
    if miner.credentials:
        # VNish web/API password is the second element of the cred pair when
        # present; fall back to the documented default below.
        password = miner.credentials[1] or ""
    api_password = password or "admin"

    payload["next_action"] = (
        "VNish network revert is PARTIAL (bootloader only) — stage an SD/USB "
        "stock recovery image before relying on it"
    )

    token = await auth_fn(miner.ip, api_password)
    if not token:
        payload.update(
            {
                "revert_state": "failed",
                "proof_ladder_state": INSTALL_STATE_FAILED,
                "attempted": "VNish API authentication (POST /api/v1/unlock)",
                "observed": "VNish API auth failed (wrong password or API unreachable)",
                "next_action": "verify the VNish web password (default 'admin') and that the API is reachable",
                "detail": "Could not authenticate to the VNish dashd API.",
            }
        )
        return payload

    accepted, msg = await remove_fn(miner.ip, api_password)
    if not accepted:
        payload.update(
            {
                "revert_state": "failed",
                "proof_ladder_state": INSTALL_STATE_FAILED,
                "attempted": "POST /api/v1/firmware/remove",
                "observed": f"VNish firmware/remove was not accepted: {msg}",
                "next_action": (
                    "check that this model supports 'remove firmware' (400 'This "
                    "model has no remove firmware' on unsupported boards) and that "
                    "an SD/USB recovery image is staged"
                ),
                "detail": "VNish firmware/remove command was not accepted.",
            }
        )
        return payload

    # Command accepted. The unit reboots toward (partial) stock. Verify by
    # re-fingerprinting — only stock Bitmain earns rollback_committed.
    payload.update(
        {
            "revert_state": "revert_accepted",
            "proof_ladder_state": PROOF_LADDER_UPLOAD_ACCEPTED,
            "attempted": "POST /api/v1/firmware/remove",
            "observed": f"VNish firmware/remove accepted ({msg}); unit rebooting toward stock",
            "detail": (
                "VNish firmware/remove accepted. NOTE: this is a PARTIAL "
                "bootloader-only restore; a complete stock image needs the SD/USB "
                "recovery flash. Awaiting post-reboot stock confirmation."
            ),
        }
    )

    stock = await _wait_for_stock_bitmain(miner.ip, password, timeout_s, poll_interval_s)
    if stock is None:
        payload.update(
            {
                "revert_state": "unknown_after_uninstall",
                "proof_ladder_state": INSTALL_STATE_FAILED,
                "attempted": "POST /api/v1/firmware/remove and post-reboot stock polling",
                "observed": (
                    "VNish firmware/remove accepted; stock Bitmain was not observed "
                    "before timeout (partial revert may have brick-looped without "
                    "an SD/USB recovery image)"
                ),
                "next_action": (
                    "flash the model+control-board SD/USB stock recovery image to "
                    "complete the revert, then rerun dcent detect"
                ),
                "detail": "VNish revert accepted, but stock firmware was not confirmed.",
            }
        )
        return payload

    payload.update(
        {
            "success": True,
            "revert_state": "stock_observed",
            "proof_ladder_state": PROOF_LADDER_ROLLBACK_COMMITTED,
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
            "attempted": "POST /api/v1/firmware/remove and post-reboot stock detection",
            "observed": f"stock Bitmain detected after VNish firmware/remove ({miner.ip})",
            "unproven": REVERT_UNPROVEN_AFTER_EXECUTION,
            "next_action": "run dcent detect or the next install dry-run for target-specific planning",
            "detail": f"Reverted to stock Bitmain ({stock.model or 'model unknown'}).",
            "post_revert_firmware": stock.firmware.value,
            "post_revert_model": stock.model,
        }
    )
    return payload


def _print_revert_csv(rows: list[dict[str, object]]) -> None:
    fields = [
        "ip",
        "success",
        "source_firmware",
        "revert_state",
        "proof_ladder_state",
        "proof_scope",
        "route_id",
        "attempted",
        "observed",
        "unproven",
        "next_action",
        "detail",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    print(out.getvalue(), end="")


# Source firmwares that --auto-unlock must first revert to stock Bitmain
# before the normal stock->DCENT_OS install/unlock cascade can run. A
# DCENT_OS source is upgraded in place (A/B sysupgrade), and a STOCK_BITMAIN
# source needs no revert — neither is in this set.
AUTO_UNLOCK_REVERT_SOURCES = frozenset(
    {
        FirmwareType.BRAIINSOS,
        FirmwareType.VNISH,
        FirmwareType.LUXOS,
    }
)


def _auto_unlock_classify(firmware: FirmwareType) -> str:
    """Classify how --auto-unlock should treat a detected source firmware.

    Returns one of:
      "revert_then_install" — custom OS that must be reverted to stock first.
      "install_direct"      — stock Bitmain (proceed straight to the cascade).
      "upgrade_in_place"    — DCENT_OS source (A/B sysupgrade; no revert).
      "unknown"             — firmware not classified (proceed direct, planner
                              will surface the real route/blockers).
    """
    if firmware in AUTO_UNLOCK_REVERT_SOURCES:
        return "revert_then_install"
    if firmware == FirmwareType.STOCK_BITMAIN:
        return "install_direct"
    if firmware == FirmwareType.DCENTOS:
        return "upgrade_in_place"
    return "unknown"


def _auto_unlock_plan_row(miner: Miner, dry_run: bool) -> dict[str, object]:
    """Build the per-target chained auto-unlock plan row (no execution).

    Detection has already populated ``miner.firmware``. This row describes the
    chained sequence the operator gets: (optional) revert-to-stock first, then
    the normal stock->DCENT_OS install cascade.
    """
    source = miner.firmware
    classification = _auto_unlock_classify(source)
    row: dict[str, object] = {
        "ip": miner.ip,
        "source_firmware": source.value,
        "model": miner.model,
        "auto_unlock_classification": classification,
        "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
        "unproven": REVERT_UNPROVEN_BEFORE_EXECUTION,
    }
    if classification == "revert_then_install":
        route = _revert_route_for_firmware(source)
        revert_route_id = route.route_id if route else "evidence_gap"
        row["revert_route_id"] = revert_route_id
        row["revert_transport"] = route.transport if route else ""
        row["chained_steps"] = [
            f"revert {source.value} -> stock Bitmain (route {revert_route_id})",
            "wait for stock Bitmain fingerprint",
            "run stock -> DCENT_OS install/unlock cascade",
        ]
        row["attempted"] = "auto-unlock chained revert + install planning"
        row["observed"] = (
            f"{source.value} source requires revert-to-stock before install; "
            f"chained plan built (route {revert_route_id})"
        )
        row["next_action"] = (
            "rerun with --yes to execute the chained revert -> wait-for-stock -> install cascade"
        )
        if route is not None and route.needs_recovery:
            row["observed"] += (
                " — NOTE: BraiinsOS recovery-restore drive requires hardware confirmation"
            )
    elif classification == "upgrade_in_place":
        row["chained_steps"] = ["upgrade DCENT_OS in place (A/B sysupgrade); no revert"]
        row["attempted"] = "auto-unlock classification"
        row["observed"] = "DCENT_OS source — upgraded in place, no revert needed"
        row["next_action"] = "rerun with --yes to execute the in-place upgrade"
    elif classification == "install_direct":
        row["chained_steps"] = ["run stock -> DCENT_OS install/unlock cascade (no revert)"]
        row["attempted"] = "auto-unlock classification"
        row["observed"] = "stock Bitmain source — no revert needed, install direct"
        row["next_action"] = "rerun with --yes to execute the install cascade"
    else:  # unknown
        row["chained_steps"] = ["run install planner (source firmware unclassified)"]
        row["attempted"] = "auto-unlock classification"
        row["observed"] = (
            f"source firmware '{source.value}' is not classified for "
            "auto-unlock; the install planner will surface the route/blockers"
        )
        row["next_action"] = "review the install plan; the planner determines the route"
    return row


# ---------------------------------------------------------------------------
# P2-B — locked-stock SSH-enable orchestration for --auto-unlock (2026-06-02)
# ---------------------------------------------------------------------------
#
# THE KEYSTONE that closes the "install assumes SSH" gap. Before W3, a STOCK
# Bitmain source with SSH closed classified `install_direct`, fell through to
# create_install_plan, hit `_handle_missing_ssh_access` (installer.py), and
# was BLOCKED with a generic "run unlock first" message. P2-B makes
# --auto-unlock dispatch the BOARD-APPROPRIATE SSH-enable BEFORE GATHER_STATE:
#
#   (a) Zynq/XIL (S9/S17/S19-class web-CGI rail)  → run the EXISTING
#       unlock.py web-bypass cascade (signature bypass → ssh_enabler, or
#       network_diag ping-injection) to enable SSH+root, then continue
#       straight into the normal install flow.
#   (b) BeagleBone / Amlogic / CVitek            → surface an HONEST,
#       fail-closed proof-ladder next-step (needs_manual_unlock /
#       needs_otg_downgrade / needs_sd_boot / evidence_gap) with the exact
#       operator action — NOT a generic "run unlock first" blocker, and
#       NEVER a false success.
#
# Default OFF (only runs under --auto-unlock). Dry-run shows the chained
# ssh-enable → install plan with NO target contact beyond the fast SSH-port
# probe. Execution is --yes gated. Reuses unlock.py's `enable_ssh_via_web_bypass`
# entry point — the bypasses are NEVER reimplemented here.

# SSH-enable proof-ladder vocabulary for the board-specific next-steps.
SSH_ENABLE_STATE_SSH_ALREADY_OPEN = "ssh_already_open"
SSH_ENABLE_STATE_ENABLED_VIA_UNLOCK = "ssh_enabled_via_unlock"
SSH_ENABLE_STATE_NEEDS_WEB_BYPASS = "needs_web_bypass"
SSH_ENABLE_STATE_FAILED = "ssh_enable_failed"
SSH_ENABLE_STATE_NEEDS_MANUAL_UNLOCK = "needs_manual_unlock"
SSH_ENABLE_STATE_NEEDS_OTG_DOWNGRADE = "needs_otg_downgrade"
SSH_ENABLE_STATE_NEEDS_SD_BOOT = "needs_sd_boot"
SSH_ENABLE_STATE_EVIDENCE_GAP = "evidence_gap"

# BB root-privesc proof-ladder vocabulary (P2-C, 2026-06-02). On a stock
# BeagleBone, SSH is normally ALREADY ON as the non-root ``miner:miner``
# account; the missing primitive for a persistent NAND install is ROOT, not
# SSH-enable. These states describe the chained 22322-privesc -> install rung:
SSH_ENABLE_STATE_ALREADY_ROOT = "already_root"
SSH_ENABLE_STATE_ROOT_OBTAINED_VIA_PRIVESC = "root_obtained_via_privesc"
SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC = "needs_root_privesc"
SSH_ENABLE_STATE_NEEDS_MANUAL_UBOOT = "needs_manual_uboot"

# Credentials the stock BeagleBone ships with — used both to detect that the
# authenticated user is NON-ROOT and to read the root-proof marker back over
# the existing session after the 22322 escalation. miner:miner is the stock
# default (uid 1000).
_BB_STOCK_SSH_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("miner", "miner"),
    ("root", "root"),
    ("root", "admin"),
)

# Board classes whose locked-stock SSH-enable is a software web-CGI rail we
# can drive end-to-end. Everything else surfaces an honest manual/physical
# next-step instead of a generic blocker.
_SSH_ENABLE_WEB_BYPASS_FAMILIES = frozenset({"am1", "am2", "zynq"})


def _classify_ssh_enable_board(miner: Miner) -> tuple[str, str]:
    """Best-effort control-board class for the SSH-enable decision (no SSH).

    Returns ``(board_class, evidence)`` where ``board_class`` is one of:
    ``zynq`` (web-CGI bypass rail), ``beaglebone`` (AM335x — SSH normally
    already on as miner:miner, no software enabler/root), ``amlogic``
    (A113D — USB-OTG physical downgrade), ``cvitek`` (CV1835 — eFuse-locked,
    no path for anyone), or ``unknown``.

    This runs when SSH is closed, so it leans on the model string + any
    platform facts the firmware detector already populated (HTTP/CGMiner
    fingerprint). It is intentionally CONSERVATIVE: an ambiguous S19j-class
    model resolves to ``amlogic`` (the safer "physical OTG" advice) rather
    than wrongly promising a web bypass that the BB/Amlogic rail does not
    support. The downstream planner re-derives the true board over SSH once
    a foothold exists; this only chooses the SSH-enable strategy.
    """
    bf = (getattr(miner.platform, "board_family", "") or "").lower()
    bt = (getattr(miner.platform, "board_target", "") or "").lower()
    model = (miner.model or "").lower()

    # 1) Trust an explicit platform board_family when the detector set one.
    if bf in ("am3-bb",) or "beaglebone" in bf or "am335" in bf:
        return "beaglebone", f"platform.board_family={bf or '?'}"
    if bf == "cv1835" or "cvitek" in bf:
        return "cvitek", f"platform.board_family={bf or '?'}"
    if bf == "amlogic":
        return "amlogic", f"platform.board_family={bf or '?'}"
    if bf in ("am1", "am2", "zynq"):
        return "zynq", f"platform.board_family={bf}"
    if "s19j" in bt and ("bb" in bt or "beaglebone" in bt):
        return "beaglebone", f"platform.board_target={bt}"

    # 2) Fall back to the model string. Zynq web-CGI rail covers the classic
    #    S9 / S17 / S19 (non-j) line; CVitek and Amlogic carry the newer
    #    eFuse-locked / signed boards. S19j-class is ambiguous between BB and
    #    Amlogic from the model alone → take the conservative physical advice.
    if any(tok in model for tok in ("s9", "s9i", "s9j", "t9", "r4", "l3")):
        return "zynq", f"model~{model or '?'} (S9/T9/L3-class Zynq)"
    if any(tok in model for tok in ("s17", "t17")):
        return "zynq", f"model~{model} (S17/T17-class Zynq)"
    if "s19j" in model:
        # S19j Pro ships on either BeagleBone (BB18) or Amlogic. Neither has a
        # software web-bypass rail, so the exact split doesn't change the
        # advice class: surface the physical path. Prefer beaglebone label
        # because that's the canonical S19j Pro control board.
        return "beaglebone", f"model~{model} (S19j-class — BB18/Amlogic, no web rail)"
    if any(tok in model for tok in ("s21", "s19xp", "s19 xp", "ks3", "ks5")):
        return "amlogic", f"model~{model} (S21/S19XP-class — Amlogic/CVitek signed)"
    if "s19k" in model:
        return "amlogic", f"model~{model} (S19k Pro-class — Amlogic/CVitek)"
    if any(tok in model for tok in ("s19", "t19")):
        return "zynq", f"model~{model} (S19/T19-class Zynq)"

    return "unknown", f"model~{model or '?'}, platform={bf or '?'}/{bt or '?'}"


def _ssh_enable_next_step_for_board(board_class: str, ip: str) -> dict[str, str]:
    """Honest, fail-closed SSH-enable next-step for a non-Zynq board class.

    NEVER reports a success rung. Each returns a proof-ladder ``state`` plus
    the exact operator action — replacing the old generic "run unlock first"
    blocker with board-specific truth.
    """
    if board_class == "beaglebone":
        # The toolbox DOES ship a BB root privesc now (the tcp/22322
        # unauth-RCE-as-root listener, wired into --auto-unlock via
        # bitmain_bb_access.escalate_to_root). It needs an EXISTING SSH
        # session to read the root-proof marker back, so it only applies when
        # port 22 is reachable as miner:miner. With port 22 CLOSED here, the
        # miner:miner foothold the privesc rides on is gone, so the operator
        # must first restore SSH out-of-band; the auto root privesc then fires
        # on the rerun.
        return {
            "state": SSH_ENABLE_STATE_NEEDS_MANUAL_UNLOCK,
            "detail": (
                "BeagleBone/AM335x (S19j Pro BB18): stock normally ships SSH "
                "ON as non-root miner:miner — port 22 closed here means it was "
                "disabled. The toolbox's root privesc (tcp/22322 unauth-RCE "
                "listener) needs that existing miner:miner SSH session to read "
                "its root-proof back, so it cannot run while port 22 is closed; "
                "NAND install still needs root."
            ),
            "operator_action": (
                "Restore/enable the stock miner:miner SSH out-of-band (web UI "
                "system page, or UART J1 U-Boot console), then rerun "
                f"`dcent install {ip} --auto-unlock --yes`. With SSH back up, "
                "--auto-unlock auto-escalates miner:miner to root via the "
                "tcp/22322 listener before installing."
            ),
        }
    if board_class == "amlogic":
        return {
            "state": SSH_ENABLE_STATE_NEEDS_OTG_DOWNGRADE,
            "detail": (
                "Amlogic A113D (S19k Pro / S21 / S19 XP): Mar-2024+ stock is "
                "signed/locked with no software SSH-enable rail. Like every "
                "vendor (Braiins/VNish/Luxor), the only foothold is a physical "
                "USB-OTG downgrade to a pre-lock signed Bitmain image."
            ),
            "operator_action": (
                f"Plan the OTG downgrade with `dcent amlogic-unlock {ip} "
                "--plan`; drive the live USB-OTG burn only with `--yes "
                "--live-burn` after the strict pre-burn gates pass, "
                "then rerun install. Sept-2025+ micro-USB-fused boards are "
                "hard-blocked (control-board swap only)."
            ),
        }
    if board_class == "cvitek":
        return {
            "state": SSH_ENABLE_STATE_EVIDENCE_GAP,
            "detail": (
                "CVitek CV1835 (S19k Pro / S21 / KS3 / KS5): RSA+AES eFuse-locked "
                "FIP with no software SSH-enable path for ANYONE (Luxor performs "
                "these over the customer's VPN). DCENT keeps this evidence-gapped "
                "pending a bench unit."
            ),
            "operator_action": (
                "No software SSH-enable exists for CV1835. For guaranteed "
                "persistence, recommend a control-board swap to a Zynq/AM335x "
                "board; otherwise keep this target read-only."
            ),
        }
    # unknown
    return {
        "state": SSH_ENABLE_STATE_EVIDENCE_GAP,
        "detail": (
            "Control board could not be classified from the model/HTTP facts "
            "while SSH is closed, so no SSH-enable strategy can be chosen safely."
        ),
        "operator_action": (
            f"Run `dcent fingerprint {ip}` and `dcent doctor {ip}` to identify "
            "the control board, then choose the board-appropriate unlock path."
        ),
    }


def _ssh_enable_plan_row(
    miner: Miner, board_class: str, evidence: str, ip: str
) -> dict[str, object]:
    """Build the dry-run SSH-enable plan row for a locked stock target."""
    row: dict[str, object] = {
        "ip": ip,
        "source_firmware": miner.firmware.value,
        "model": miner.model,
        "auto_unlock_classification": "install_direct_locked_stock",
        "ssh_enable_board_class": board_class,
        "ssh_enable_evidence": evidence,
        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
        "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
        "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
    }
    if board_class == "zynq":
        row["ssh_enable_state"] = SSH_ENABLE_STATE_NEEDS_WEB_BYPASS
        row["chained_steps"] = [
            f"SSH closed on stock {miner.model or 'Zynq'} — run web-bypass cascade "
            "(signature bypass -> ssh_enabler, or network_diag ping-injection)",
            "verify SSH port 22 opened after the bypass",
            "run stock -> DCENT_OS install/unlock cascade over the new SSH foothold",
        ]
        row["attempted"] = "auto-unlock SSH-enable + install planning (Zynq web-bypass)"
        row["observed"] = (
            "stock Zynq with SSH closed; the web-CGI bypass rail can enable "
            "SSH+root in software, then install proceeds"
        )
        row["next_action"] = (
            "rerun with --yes to run the web-bypass cascade, then the install "
            "cascade against the now-reachable SSH"
        )
    else:
        step = _ssh_enable_next_step_for_board(board_class, ip)
        row["ssh_enable_state"] = step["state"]
        row["chained_steps"] = [
            f"SSH closed on stock {miner.model or board_class} — {step['detail']}",
            f"operator action: {step['operator_action']}",
        ]
        row["attempted"] = "auto-unlock SSH-enable planning (non-Zynq board)"
        row["observed"] = step["detail"]
        row["next_action"] = step["operator_action"]
        # Honest: a non-Zynq locked board has no software ssh-enable, so the
        # chained plan is NOT dry_run_ready for execution — it surfaces the
        # manual/physical/evidence-gap next-step.
        row["proof_ladder_state"] = INSTALL_STATE_NOT_READY
    return row


async def _ssh_port_open(ip: str, timeout: float = 3.0) -> bool:
    """Fast, side-effect-free TCP probe of port 22. Mirrors installer._check_ssh_port."""
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, 22),
            timeout=timeout,
        )
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # pragma: no cover - defensive
            pass
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# P2-C — BeagleBone root privesc wired into --auto-unlock (2026-06-02)
# ---------------------------------------------------------------------------
#
# Stock Bitmain BB (AM335x, S19j / S19j Pro) ships dropbear SSH ALREADY ON, but
# only as the non-root ``miner:miner`` account (uid 1000), with NO secure boot.
# So unlike a locked Zynq (web-bypass to ENABLE SSH) or a locked Amlogic (USB-
# OTG downgrade), the BB's ONLY missing primitive for a persistent NAND install
# is ROOT. The W1 integrate explicitly deferred wiring the 22322 privesc; P2-C
# does it.
#
# bitmain_bb_access.escalate_to_root drives the documented on-board
# unauth-RCE-as-root listener (tcp/22322, DCENT-2026-012) into a verified
# uid=0 readback over the EXISTING miner:miner session, then mints a durable
# root foothold so the subsequent install runs as root. It is honest by
# construction: the ONLY success rung is a verified uid=0 readback; anything
# weaker is privesc_unavailable (fail-closed).
#
# CONTRACT (load-bearing): the privesc is destructive-adjacent (gains root on a
# live unit), so it is --yes gated, dry-run shows the chained privesc -> install
# plan with only a fast SSH probe (no privesc attempt), and a privesc FAILURE
# DROPS the target with an honest next-step — install NEVER proceeds against a
# non-root unit. All transport (RawTcpConnector + SSH) is injectable for tests.


async def _bb_authenticated_uid(
    miner: Miner,
    password: str,
    *,
    _ssh_command=None,
) -> tuple[int | None, tuple[str, str] | None]:
    """Probe whether the BB target has a reachable SSH session and its uid.

    Tries the operator password (if any) first, then the stock BB defaults
    (miner:miner is the canonical stock account). Returns
    ``(uid, (user, password))`` for the first credential pair that
    authenticates and yields a numeric ``id -u`` — or ``(None, None)`` when no
    pair authenticates (SSH closed / wrong creds).

    ``uid == 0`` means the target is ALREADY root (no privesc needed).
    ``uid > 0`` means a non-root foothold exists (the privesc target case).

    The ``_ssh_command`` seam lets tests inject a fake transport so no live SSH
    session is opened.
    """
    ssh_fn = _ssh_command or ssh_command
    creds: list[tuple[str, str]] = []
    if miner.credentials and miner.credentials not in creds:
        creds.append(miner.credentials)
    if password:
        for pair in (("root", password), ("miner", password)):
            if pair not in creds:
                creds.append(pair)
    for pair in _BB_STOCK_SSH_CREDENTIALS:
        if pair not in creds:
            creds.append(pair)

    for user, pwd in creds:
        out = await ssh_fn(miner.ip, user, pwd, "id -u", timeout=10.0)
        if out is None:
            continue
        token = out.strip().splitlines()[-1].strip() if out.strip() else ""
        if token.isdigit():
            miner.credentials = (user, pwd)
            return int(token), (user, pwd)
    return None, None


def _bb_privesc_next_step(state: str, ip: str) -> dict[str, str]:
    """Honest operator next-step for a non-success BB privesc outcome."""
    if state == SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC:
        return {
            "detail": (
                "BeagleBone/AM335x has a reachable non-root SSH session "
                "(miner:miner) but the tcp/22322 root privesc did not return a "
                "verified uid=0 — the listener may be patched/absent/silent. "
                "FAIL-CLOSED: install was NOT attempted against a non-root unit."
            ),
            "operator_action": (
                "Confirm the stock tcp/22322 update listener is present "
                f"(`dcent audit {ip}` flags it as DCENT-2026-012), or use the "
                "vetted DirtyCow (CVE-2016-5195) fallback "
                "(bitmain_bb_access.plan_dirtycow_fallback — operator-reviewed, "
                "never auto-fired), then rerun "
                f"`dcent install {ip} --auto-unlock --yes`."
            ),
        }
    # needs_manual_uboot — SSH not reachable at all.
    return {
        "detail": (
            "BeagleBone/AM335x has no reachable SSH session (miner:miner), so "
            "the tcp/22322 root privesc — which reads its uid=0 proof back over "
            "an existing session — cannot run. Install needs root and was NOT "
            "attempted."
        ),
        "operator_action": (
            "Restore stock miner:miner SSH out-of-band (web UI system page or "
            f"UART J1 U-Boot console), then rerun `dcent install {ip} "
            "--auto-unlock --yes` so the auto root privesc can fire."
        ),
    }


def _bb_privesc_plan_row(
    miner: Miner, ip: str, *, ssh_reachable: bool | None = None
) -> dict[str, object]:
    """Dry-run plan row for the chained BB root-privesc -> install path.

    Contacts NOTHING beyond the fast SSH-port probe already done by the caller
    (``ssh_reachable`` carries that probe result). It surfaces the chained
    plan; the live privesc attempt only happens in the --yes execute path.
    """
    # Lazy import keeps bitmain_bb deps off the install import path and lets the
    # plan describe the real listener port without a hard dependency.
    from dcent_toolbox.bitmain_bb.bitmain_bb_access import plan_root_privesc

    plan = plan_root_privesc(ip)
    row: dict[str, object] = {
        "ip": ip,
        "source_firmware": miner.firmware.value,
        "model": miner.model,
        "auto_unlock_classification": "install_direct_bb_root_privesc",
        "ssh_enable_board_class": "beaglebone",
        "ssh_enable_evidence": "beaglebone (AM335x) — root privesc via tcp/22322",
        "ssh_enable_state": SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC,
        "privesc_port": plan.port,
        "privesc_vector": f"unauth-rce-listener-{plan.port}",
        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
        "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
        "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
        "chained_steps": [
            "stock BeagleBone ships SSH ON as non-root miner:miner; the missing "
            "primitive for a persistent NAND install is ROOT (no secure boot)",
            f"escalate miner:miner -> root via the tcp/{plan.port} unauth-RCE "
            "listener (DCENT-2026-012), verified by a uid=0 readback over the "
            "existing SSH session",
            "on verified root: mint a durable root foothold, then run the "
            "stock -> DCENT_OS install cascade as root",
            "on privesc failure: DROP the target (needs_root_privesc) — install "
            "NEVER proceeds against a non-root unit",
        ],
        "attempted": (
            "auto-unlock SSH-port probe and chained BB root-privesc planning "
            "(no privesc attempt in dry-run)"
        ),
        "observed": (
            "stock BeagleBone target — the chained tcp/"
            f"{plan.port} root privesc -> install plan is ready"
        ),
        "next_action": (
            f"rerun with --yes to attempt the tcp/{plan.port} root privesc, then install as root"
        ),
    }
    return row


async def _bb_run_root_privesc(
    miner: Miner,
    password: str,
    *,
    _ssh_command=None,
    _escalate=None,
    _connector=None,
) -> dict[str, object]:
    """Live BB root-privesc drive (--yes path). Returns a structured outcome.

    Steps:
      1. Probe the miner:miner SSH session + current uid.
         * no session            -> needs_manual_uboot (DROP)
         * uid == 0 (already root)-> already_root (PROCEED)
      2. Non-root session: drive bitmain_bb_access.escalate_to_root over an
         SSH closure bound to the discovered creds (it reads the uid=0 proof
         back through that session). The transport (RawTcpConnector + SSH) is
         injectable for tests.
         * ROOT_OBTAINED          -> root_obtained_via_privesc (PROCEED)
         * anything weaker        -> needs_root_privesc (DROP, fail-closed)

    NEVER returns success for a non-root unit. The ``_ssh_command`` /
    ``_escalate`` / ``_connector`` seams keep this fully offline in tests.
    """
    escalate = _escalate
    if escalate is None:
        from dcent_toolbox.bitmain_bb.bitmain_bb_access import escalate_to_root as escalate

    uid, creds = await _bb_authenticated_uid(miner, password, _ssh_command=_ssh_command)
    if uid is None:
        step = _bb_privesc_next_step(SSH_ENABLE_STATE_NEEDS_MANUAL_UBOOT, miner.ip)
        return {
            "ip": miner.ip,
            "success": False,
            "root_capable": False,
            "ssh_enable_state": SSH_ENABLE_STATE_NEEDS_MANUAL_UBOOT,
            "proof_ladder_state": INSTALL_STATE_NOT_READY,
            "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
            "outcome": "unreachable",
            "detail": step["detail"],
            "next_action": step["operator_action"],
        }

    if uid == 0:
        # Already root — no privesc needed.
        return {
            "ip": miner.ip,
            "success": True,
            "root_capable": True,
            "ssh_enable_state": SSH_ENABLE_STATE_ALREADY_ROOT,
            # A1e-1: this state only proved an authenticated root SSH session (no
            # flash/boot/mining), so it must NOT claim the mining_proof_observed
            # rung. Use a management-reachable-appropriate state (value is unused
            # downstream, but a misapplied top rung is a future-refactor footgun).
            "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
            "outcome": "already_root",
            "detail": (
                "BeagleBone SSH session authenticated as root (uid=0); no "
                "privesc needed — proceeding to install as root."
            ),
            "next_action": "proceed with the install cascade as root",
        }

    # Non-root foothold — drive the 22322 privesc. Build an SshExec closure over
    # the existing session (synchronous, as the escalator expects). The closure
    # runs the async ssh_command in a fresh event loop slice — safe because this
    # coroutine is itself driven from a dedicated asyncio.run() in the phase
    # (the escalator's _read_proof is the only caller and it runs synchronously).
    ssh_fn = _ssh_command or ssh_command
    user, pwd = creds if creds else ("miner", "miner")

    def _ssh_exec(cmd: str, *, timeout: float = 10.0):
        # Run the async SSH transport synchronously for the escalator's
        # uid=0 readback. A nested loop is required because escalate_to_root
        # is synchronous; we drive it off-thread from the phase to keep the
        # outer event loop free.
        return asyncio.run(ssh_fn(miner.ip, user, pwd, cmd, timeout=timeout))

    def _drive() -> "object":
        # escalate_to_root is synchronous; run it off the event loop thread so
        # the nested asyncio.run() in _ssh_exec has a clean loop.
        return escalate(
            miner.ip,
            ssh_exec=_ssh_exec,
            connector=_connector,
            confirm=True,
            mint_foothold=True,
        )

    result = await asyncio.to_thread(_drive)

    if getattr(result, "root_obtained", False):
        # Verified uid=0 — root foothold minted. Re-point the miner creds to
        # root so the downstream install SSH uses the now-root account. The
        # 22322 privesc grants a root shell without changing the root password,
        # so carry the same password that proved reachable (e.g. miner:miner) —
        # NOT an empty string. A keyed/foothold credential is handled separately
        # by mint_foothold=True inside escalate_to_root.
        miner.credentials = ("root", pwd)
        return {
            "ip": miner.ip,
            "success": True,
            "root_capable": True,
            "ssh_enable_state": SSH_ENABLE_STATE_ROOT_OBTAINED_VIA_PRIVESC,
            "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
            "outcome": getattr(getattr(result, "outcome", None), "value", "root_obtained"),
            "privesc_path": getattr(result, "privesc_path", None),
            "detail": (
                "Verified uid=0 via the tcp/22322 listener and minted a durable "
                "root foothold — proceeding to install as root."
            ),
            "next_action": "proceed with the install cascade as root",
        }

    # Fail-closed: attempt made, no verified root.
    step = _bb_privesc_next_step(SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC, miner.ip)
    return {
        "ip": miner.ip,
        "success": False,
        "root_capable": False,
        "ssh_enable_state": SSH_ENABLE_STATE_NEEDS_ROOT_PRIVESC,
        "proof_ladder_state": INSTALL_STATE_NOT_READY,
        "proof_scope": PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY,
        "outcome": getattr(getattr(result, "outcome", None), "value", "privesc_unavailable"),
        "detail": step["detail"],
        "next_action": step["operator_action"],
    }


def _print_bb_privesc_csv(rows: list[dict[str, object]]) -> None:
    fields = [
        "ip",
        "source_firmware",
        "model",
        "ssh_enable_board_class",
        "ssh_enable_state",
        "privesc_port",
        "privesc_vector",
        "proof_ladder_state",
        "proof_scope",
        "attempted",
        "observed",
        "unproven",
        "next_action",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    print(out.getvalue(), end="")


def _run_bb_root_privesc_subphase(
    args: argparse.Namespace,
    console: Console,
    miners: list[Miner],
    fmt: str,
    password: str,
    dry_run: bool,
    open_bb_stock: list[Miner],
) -> str:
    """P2-C: chained BB root-privesc -> install for SSH-OPEN stock BeagleBones.

    The stock BeagleBone foothold is a reachable but NON-ROOT miner:miner SSH
    session; a persistent NAND install needs ROOT, so this drives the tcp/22322
    unauth-RCE root privesc (bitmain_bb_access.escalate_to_root) before
    install:

      * already root        -> mark root-capable, target PROCEEDS to install.
      * non-root + privesc OK-> root foothold minted, target PROCEEDS as root.
      * privesc fails / no   -> target DROPPED from `miners` with an honest
        SSH session         next-step. Install NEVER proceeds against a non-root unit.

    DRY-RUN emits the chained privesc -> install plan with NO privesc attempt
    (only the fast SSH-port probe already done by the caller). EXECUTE is --yes
    gated. Returns "emitted" (output already printed; run() must stop) or
    "proceed_install" (survivors pruned in `miners`).
    """
    yes_set = bool(getattr(args, "yes", False) or getattr(args, "skip_confirm", False))

    # ---- DRY-RUN: chained privesc -> install plan (no privesc attempt) ----
    if dry_run:
        rows = [_bb_privesc_plan_row(m, m.ip) for m in open_bb_stock]
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": True,
                        "mode": "auto-unlock-bb-root-privesc-plan",
                        "state": INSTALL_STATE_DRY_RUN_READY,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
                            "confirmation_state": CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                            "targets": len(rows),
                            "requires_root_privesc": True,
                            "attempted": (
                                "auto-unlock SSH-port probe and chained BB root-privesc "
                                "planning (no privesc attempt in dry-run)"
                            ),
                            "observed": (
                                f"{len(rows)} stock BeagleBone target(s) with SSH open as "
                                "non-root miner:miner; the chained tcp/22322 root privesc "
                                "-> install plan is ready"
                            ),
                            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": (
                                "rerun with --yes to attempt the tcp/22322 root privesc, "
                                "then install as root"
                            ),
                        },
                        "plans": rows,
                    },
                    indent=2,
                )
            )
        elif fmt == "csv":
            _print_bb_privesc_csv(rows)
        else:
            console.print(
                "[bold]Auto-unlock BB root-privesc plan (dry-run — only a TCP "
                "port-22 probe was made):[/bold]"
            )
            for r in rows:
                console.print(
                    f"  [cyan]{r['ip']}[/cyan] ({r['source_firmware']}, "
                    f"board=beaglebone): {r['ssh_enable_state']}"
                )
                for step in r.get("chained_steps", []):  # type: ignore[union-attr]
                    console.print(f"      - {step}")
        return "emitted"

    # ---- EXECUTE path (--yes gated) ----
    if not yes_set:
        rows = [_bb_privesc_plan_row(m, m.ip) for m in open_bb_stock]
        for r in rows:
            r["proof_ladder_state"] = INSTALL_STATE_CONFIRMATION_REQUIRED
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": False,
                        "mode": "auto-unlock-bb-root-privesc",
                        "state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                            "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                            "attempted": "none",
                            "observed": (
                                "--yes is required to run the BB root privesc + install chain"
                            ),
                            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": "rerun with --dry-run first, then --yes to execute",
                        },
                        "plans": rows,
                    },
                    indent=2,
                )
            )
        elif fmt == "csv":
            _print_bb_privesc_csv(rows)
        else:
            console.print(
                "[bold yellow]--auto-unlock would escalate miner:miner -> root via "
                f"the tcp/22322 listener on {len(open_bb_stock)} stock BeagleBone "
                "target(s), then install.[/bold yellow]"
            )
            console.print(
                "[yellow]Gaining root on a live unit is destructive-adjacent. "
                "Rerun with --yes to execute.[/yellow]"
            )
        return "emitted"

    # --yes present: drive the privesc per BB target.
    async def _privesc_all() -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for m in open_bb_stock:
            out.append(await _bb_run_root_privesc(m, password))
        return out

    outcomes = asyncio.run(_privesc_all())
    root_capable_ips: set[str] = set()
    for outcome in outcomes:
        ip = str(outcome["ip"])
        if outcome.get("root_capable"):
            root_capable_ips.add(ip)
            if fmt == "table":
                console.print(
                    f"[green]Auto-unlock: {ip} is root-capable "
                    f"({outcome.get('ssh_enable_state')}) — proceeding to install.[/green]"
                )
        else:
            if fmt == "table":
                console.print(
                    f"[red]Auto-unlock: BB root privesc did not succeed on {ip} "
                    f"({outcome.get('ssh_enable_state')}). Dropping from install "
                    f"list.[/red]"
                )
                console.print(f"  [yellow]{outcome.get('detail', '')}[/yellow]")
                console.print(f"  [cyan]Next: {outcome.get('next_action', '')}[/cyan]")
            else:
                log.warning(
                    f"auto-unlock bb-root-privesc {ip}: "
                    f"{outcome.get('ssh_enable_state')} — {outcome.get('next_action', '')}"
                )

    # Drop BB targets that did NOT become root-capable. Install must never run
    # against a non-root BeagleBone.
    open_bb_ips = {m.ip for m in open_bb_stock}
    survivors = [m for m in miners if m.ip not in open_bb_ips or m.ip in root_capable_ips]
    miners[:] = survivors
    return "proceed_install"


def _run_auto_unlock_ssh_enable_phase(
    args: argparse.Namespace,
    console: Console,
    miners: list[Miner],
    fmt: str,
    password: str,
    dry_run: bool,
) -> str:
    """P2-B: enable SSH on locked STOCK targets before GATHER_STATE.

    Runs for STOCK_BITMAIN targets only (custom-OS targets already went
    through the revert phase; DCENT_OS upgrades in place). For each stock
    target whose SSH port is closed:

      * Zynq/XIL  → (dry-run) emit the chained web-bypass -> install plan;
        (execute, --yes) run unlock.py's `enable_ssh_via_web_bypass` cascade,
        re-probe port 22, and DROP the target if it never opened (so install
        never proceeds against a still-locked unit).
      * non-Zynq  → surface the honest manual/physical/evidence-gap
        next-step and DROP the target from the install list (no false
        success, no generic "run unlock first" blocker).

    Targets whose SSH is already open are left untouched (the normal flow
    handles them). Returns a control signal:
      "emitted"          — output already printed; ``run()`` must return now.
      "proceed_install"  — continue into the normal install flow with the
                           surviving (now-reachable) targets.
    """
    yes_set = bool(getattr(args, "yes", False) or getattr(args, "skip_confirm", False))

    # Only stock Bitmain targets are in scope for SSH-enable (custom-OS were
    # reverted upstream; DCENT_OS/unknown fall through unchanged).
    stock_targets = [m for m in miners if m.firmware == FirmwareType.STOCK_BITMAIN]
    if not stock_targets:
        return "proceed_install"

    # Probe SSH for the stock targets (fast TCP, no auth, no payload).
    async def _probe_all() -> dict[str, bool]:
        results: dict[str, bool] = {}
        for m in stock_targets:
            results[m.ip] = await _ssh_port_open(m.ip)
        return results

    ssh_open_map = asyncio.run(_probe_all())

    # ---- P2-C: BeagleBone root-privesc sub-phase (SSH-OPEN stock BB) --------
    #
    # A stock BeagleBone normally ships SSH ON as the non-root miner:miner
    # account, so it WON'T appear in closed_stock — but a NAND install still
    # needs ROOT. Split out the SSH-OPEN stock BB targets and run the chained
    # 22322 root-privesc -> install path. A BB whose SSH is CLOSED falls through
    # to the existing closed-SSH handling below (which surfaces the honest
    # restore-SSH-first next-step). This sub-phase NEVER touches the Zynq /
    # Amlogic / CVitek logic.
    open_bb_stock = [
        m
        for m in stock_targets
        if ssh_open_map.get(m.ip, False) and _classify_ssh_enable_board(m)[0] == "beaglebone"
    ]
    if open_bb_stock:
        bb_signal = _run_bb_root_privesc_subphase(
            args,
            console,
            miners,
            fmt,
            password,
            dry_run,
            open_bb_stock,
        )
        if bb_signal == "emitted":
            return "emitted"
        # bb_signal == "proceed_install": survivors already pruned in `miners`.

    closed_stock = [m for m in stock_targets if not ssh_open_map.get(m.ip, False)]
    if not closed_stock:
        # All remaining stock targets already reachable — nothing to enable.
        if fmt == "table" and not open_bb_stock:
            console.print(
                "[green]Auto-unlock: stock targets already have SSH open; "
                "proceeding with install.[/green]"
            )
        return "proceed_install"

    # Classify each closed-SSH stock target's control board (no SSH).
    classified = [(m, *_classify_ssh_enable_board(m)) for m in closed_stock]

    # ---- DRY-RUN: emit the chained ssh-enable -> install plan ----
    if dry_run:
        rows = [
            _ssh_enable_plan_row(m, board_class, evidence, m.ip)
            for (m, board_class, evidence) in classified
        ]
        any_web_bypass = any(
            r["ssh_enable_state"] == SSH_ENABLE_STATE_NEEDS_WEB_BYPASS for r in rows
        )
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": True,
                        "mode": "auto-unlock-ssh-enable-plan",
                        "state": INSTALL_STATE_DRY_RUN_READY,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
                            "confirmation_state": CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                            "targets": len(rows),
                            "requires_web_bypass": any_web_bypass,
                            "attempted": "auto-unlock SSH-port probe and chained SSH-enable planning",
                            "observed": (
                                f"{len(rows)} stock target(s) with SSH closed classified; "
                                f"{'at least one' if any_web_bypass else 'no'} target maps to "
                                "the software web-bypass rail"
                            ),
                            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": (
                                "rerun with --yes to run the per-board SSH-enable, then "
                                "the install cascade"
                            ),
                        },
                        "plans": rows,
                    },
                    indent=2,
                )
            )
        elif fmt == "csv":
            _print_ssh_enable_csv(rows)
        else:
            console.print(
                "[bold]Auto-unlock SSH-enable plan (dry-run — only a TCP port-22 "
                "probe was made):[/bold]"
            )
            for r in rows:
                console.print(
                    f"  [cyan]{r['ip']}[/cyan] ({r['source_firmware']}, "
                    f"board={r['ssh_enable_board_class']}): {r['ssh_enable_state']}"
                )
                for step in r.get("chained_steps", []):  # type: ignore[union-attr]
                    console.print(f"      - {step}")
        return "emitted"

    # ---- EXECUTE path (--yes gated) ----
    if not yes_set:
        rows = [
            _ssh_enable_plan_row(m, board_class, evidence, m.ip)
            for (m, board_class, evidence) in classified
        ]
        for r in rows:
            r["proof_ladder_state"] = INSTALL_STATE_CONFIRMATION_REQUIRED
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": False,
                        "mode": "auto-unlock-ssh-enable",
                        "state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                            "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                            "attempted": "none",
                            "observed": (
                                "--yes is required to run the SSH-enable web-bypass + install chain"
                            ),
                            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": "rerun with --dry-run first, then --yes to execute",
                        },
                        "plans": rows,
                    },
                    indent=2,
                )
            )
        elif fmt == "csv":
            _print_ssh_enable_csv(rows)
        else:
            console.print(
                "[bold yellow]--auto-unlock would run the per-board SSH-enable for "
                f"{len(closed_stock)} locked stock target(s), then install.[/bold yellow]"
            )
            console.print(
                "[yellow]Zynq targets get the web-bypass cascade (uploads an unlock "
                "payload). This is destructive. Rerun with --yes to execute.[/yellow]"
            )
        return "emitted"

    # --yes present: run the per-board SSH-enable.
    web_bypass_targets = [m for (m, board_class, _ev) in classified if board_class == "zynq"]
    non_zynq = [
        (m, board_class, ev) for (m, board_class, ev) in classified if board_class != "zynq"
    ]

    # Surface the honest non-Zynq next-steps. These targets are dropped below
    # by the survivor filter (they are in closed_stock_ips but never enter
    # enabled_ips) — no software SSH-enable, no false success, no generic
    # blocker.
    for m, board_class, _ev in non_zynq:
        step = _ssh_enable_next_step_for_board(board_class, m.ip)
        if fmt == "table":
            console.print(
                f"[yellow]Auto-unlock: {m.ip} ({board_class}) has no software "
                f"SSH-enable — {step['state']}.[/yellow]"
            )
            console.print(f"  [yellow]{step['detail']}[/yellow]")
            console.print(f"  [cyan]Next: {step['operator_action']}[/cyan]")
        else:
            log.warning(
                f"auto-unlock ssh-enable {m.ip}: {step['state']} — {step['operator_action']}"
            )

    # Run the Zynq web-bypass cascade. Lazy import keeps unlock.py's deps off
    # the install import path.
    enabled_ips: set[str] = set()
    if web_bypass_targets:
        from dcent_toolbox.cli.commands.unlock import enable_ssh_via_web_bypass

        web_password = password or "root"

        async def _enable_one(m: Miner) -> BatchResult:
            outcome = await enable_ssh_via_web_bypass(m.ip, web_password, "auto")
            return BatchResult(
                miner=m,
                success=bool(outcome.get("success")),
                data=outcome,
            )

        enable_results = asyncio.run(
            run_batch(
                web_bypass_targets,
                _enable_one,
                concurrency=1,
                label="Auto-unlock: enabling SSH (Zynq web-bypass)",
                show_progress=(fmt == "table"),
            )
        )
        for res in enable_results:
            outcome = res.data if isinstance(res.data, dict) else {}
            ip = res.miner.ip
            if outcome.get("success"):
                enabled_ips.add(ip)
                if 22 not in res.miner.ports_open:
                    res.miner.ports_open.append(22)
                if fmt == "table":
                    console.print(
                        f"[green]Auto-unlock: SSH enabled on {ip} "
                        f"({outcome.get('unlock_state')}, "
                        f"method={outcome.get('method_used') or 'pre_existing'}).[/green]"
                    )
            else:
                if fmt == "table":
                    console.print(
                        f"[red]Auto-unlock: SSH-enable FAILED on {ip} "
                        f"({outcome.get('unlock_state')}). "
                        f"{outcome.get('detail', '')} Dropping from install list.[/red]"
                    )
                else:
                    log.warning(
                        f"auto-unlock ssh-enable failed for {ip}: {outcome.get('unlock_state')}"
                    )

    # Keep targets that did NOT need SSH-enable (already open or not stock)
    # plus the Zynq targets that are now reachable. Drop non-Zynq locked
    # targets and Zynq targets whose bypass did not open port 22.
    closed_stock_ips = {m.ip for m in closed_stock}
    survivors = [m for m in miners if m.ip not in closed_stock_ips or m.ip in enabled_ips]
    miners[:] = survivors
    return "proceed_install"


def _print_ssh_enable_csv(rows: list[dict[str, object]]) -> None:
    fields = [
        "ip",
        "source_firmware",
        "model",
        "ssh_enable_board_class",
        "ssh_enable_state",
        "ssh_enable_evidence",
        "proof_ladder_state",
        "proof_scope",
        "attempted",
        "observed",
        "unproven",
        "next_action",
    ]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    print(out.getvalue(), end="")


def _run_auto_unlock_revert_phase(
    args: argparse.Namespace,
    console: Console,
    miners: list[Miner],
    fmt: str,
    password: str,
    dry_run: bool,
) -> str:
    """Auto-unlock pre-install phase: detect source fw and (if custom) revert.

    Returns a control signal for ``run()``:
      "emitted"          — output already printed; ``run()`` must return now
                           (dry-run plan, or a confirmation-required gate).
      "proceed_install"  — revert phase done (or not needed); ``run()`` should
                           continue into the normal install flow.

    DRY-RUN: detect each target's firmware, emit a chained
    revert->wait-for-stock->install plan, and return "emitted" (the plan IS
    the deliverable; we do not proceed to a separate install dry-run pass).

    EXECUTE: gated on --yes. For each custom-OS target, run the revert and wait
    for stock Bitmain; targets that fail to reach stock are dropped from the
    install list (their failure is surfaced). Returns "proceed_install" so the
    normal install flow runs against the now-stock (or already-stock) targets.
    """
    yes_set = bool(getattr(args, "yes", False) or getattr(args, "skip_confirm", False))
    timeout_s = float(getattr(args, "revert_timeout", 300))
    poll_interval_s = float(getattr(args, "revert_poll_interval", 5.0))

    # Detect source firmware for every target up front (no destructive action).
    async def _detect_all() -> None:
        async def _detect_one(m: Miner) -> BatchResult:
            await detect_firmware(m, password=password or None)
            return BatchResult(miner=m, success=True, data=None)

        await run_batch(
            miners,
            _detect_one,
            concurrency=5,
            label="Auto-unlock: detecting source firmware",
            show_progress=(fmt == "table"),
        )

    asyncio.run(_detect_all())

    if dry_run:
        rows = [_auto_unlock_plan_row(m, dry_run=True) for m in miners]
        any_revert = any(r["auto_unlock_classification"] == "revert_then_install" for r in rows)
        # P2-B: if NO target needs a revert (all stock / DCENT_OS / unknown),
        # the revert plan has nothing to add — defer to the SSH-enable phase
        # so it owns the chained ssh-enable -> install dry-run plan for locked
        # stock targets. Only emit the revert plan here when at least one
        # custom-OS target actually requires a revert.
        if not any_revert:
            return "proceed_install"
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": True,
                        "mode": "auto-unlock-plan",
                        "state": INSTALL_STATE_DRY_RUN_READY,
                        "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_DRY_RUN_READY,
                            "confirmation_state": CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                            "targets": len(rows),
                            "requires_revert": any_revert,
                            "attempted": "auto-unlock source detection and chained planning",
                            "observed": (
                                f"{len(rows)} target(s) classified; "
                                f"{'at least one' if any_revert else 'no'} target needs "
                                "a revert-to-stock before install"
                            ),
                            "unproven": REVERT_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": "rerun with --yes to execute the chained revert + install",
                        },
                        "plans": rows,
                    },
                    indent=2,
                )
            )
        elif fmt == "csv":
            _print_revert_csv(rows)
        else:
            console.print(
                "[bold]Auto-unlock chained plan (dry-run — no contact beyond detection):[/bold]"
            )
            for r in rows:
                console.print(
                    f"  [cyan]{r['ip']}[/cyan] ({r['source_firmware']}): "
                    f"{r['auto_unlock_classification']}"
                )
                for step in r.get("chained_steps", []):  # type: ignore[union-attr]
                    console.print(f"      - {step}")
        return "emitted"

    origin_errors = []
    revert_targets = []
    assumed = getattr(args, "assume_origin", None) if len(miners) == 1 else None
    acknowledged = getattr(args, "accept_risk", False)
    for miner in miners:
        observed = {**miner.origin_observations, "detector": miner.firmware.value}
        intended = _owner_route_source(miner, assumed, acknowledged)
        error = destructive_origin_error(observed, intended.value, assumed, acknowledged,
                                         board_target=miner.platform.board_target)
        if _auto_unlock_classify(intended) == "revert_then_install":
            revert_targets.append(miner)
        if error:
            origin_errors.append({"ip": miner.ip, "success": False, "detail": error,
                                  "revert_state": "origin_confirmation_required"})
    if origin_errors:
        if fmt == "json":
            print(json.dumps({"success": False, "state": "origin_confirmation_required", "results": origin_errors}))
        elif fmt == "csv":
            _print_revert_csv(origin_errors)
        else:
            for row in origin_errors:
                console.print(f"{row['ip']}: {row['detail']}", markup=False)
        return "emitted"

    # ---- execute path ----
    if revert_targets and not yes_set:
        # Destructive chained revert+install requires --yes. Fail-closed.
        rows = [_auto_unlock_plan_row(m, dry_run=False) for m in miners]
        for r in rows:
            r["proof_ladder_state"] = INSTALL_STATE_CONFIRMATION_REQUIRED
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": False,
                        "mode": "auto-unlock",
                        "state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                            "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                            "attempted": "none",
                            "observed": "--yes is required to execute the auto-unlock revert + install chain",
                            "unproven": REVERT_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": "rerun with --dry-run first, then --yes to execute",
                        },
                        "plans": rows,
                    },
                    indent=2,
                )
            )
        elif fmt == "csv":
            _print_revert_csv(rows)
        else:
            console.print(
                "[bold yellow]--auto-unlock would revert "
                f"{len(revert_targets)} custom-firmware target(s) to stock "
                "Bitmain, then install DCENT_OS.[/bold yellow]"
            )
            console.print("[yellow]This is destructive. Rerun with --yes to execute.[/yellow]")
        return "emitted"

    if not revert_targets:
        # Nothing to revert — proceed straight into the normal install flow.
        if fmt == "table":
            console.print(
                "[green]Auto-unlock: no custom-firmware targets need a revert; "
                "proceeding with install.[/green]"
            )
        return "proceed_install"

    # Execute the revert for each custom-OS target, then wait for stock.
    async def _revert_op(miner: Miner) -> BatchResult:
        payload = await _revert_to_stock_one(
            miner,
            password=password,
            timeout_s=timeout_s,
            poll_interval_s=poll_interval_s,
            dry_run=False,
            **({"assume_origin": args.assume_origin, "accept_risk": getattr(args, "accept_risk", False)}
               if getattr(args, "assume_origin", None) and len(miners) == 1 else {}),
            accept_unvalidated_recovery=bool(
                getattr(args, "accept_unvalidated_recovery_revert", False)
            ),
        )
        return BatchResult(
            miner=miner,
            success=bool(payload.get("success")),
            data=payload,
            message=str(payload.get("detail", "")),
        )

    results = asyncio.run(
        run_batch(
            revert_targets,
            _revert_op,
            concurrency=1,
            label="Auto-unlock: reverting to stock",
            show_progress=(fmt == "table"),
        )
    )

    reverted_ok = {r.miner.ip for r in results if r.success}
    failed = [r for r in results if not r.success]
    for r in failed:
        data = r.data if isinstance(r.data, dict) else {}
        msg = data.get("detail") or data.get("observed") or r.error or "revert failed"
        if fmt == "table":
            console.print(
                f"[red]Auto-unlock: revert FAILED for {r.miner.ip} — {msg}. "
                "Dropping from install list.[/red]"
            )
        else:
            log.warning(f"auto-unlock revert failed for {r.miner.ip}: {msg}")

    # Keep targets that did NOT need a revert plus those whose revert reached
    # stock. Drop custom-OS targets whose revert did not confirm stock — we
    # must not install DCENT_OS over a unit still on its custom firmware.
    revert_ips = {m.ip for m in revert_targets}
    survivors = [m for m in miners if m.ip not in revert_ips or m.ip in reverted_ok]
    miners[:] = survivors
    return "proceed_install"


def _run_revert_to_stock(
    args: argparse.Namespace,
    console: Console,
    miners: list[Miner],
    fmt: str,
    password: str,
    dry_run: bool,
) -> None:
    acknowledged = bool(getattr(args, "skip_confirm", False) or getattr(args, "yes", False))
    if not dry_run and not acknowledged:
        if fmt == "json":
            print(
                json.dumps(
                    {
                        "success": False,
                        "mode": "revert-to-stock",
                        "state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "summary": {
                            "execution_state": EXECUTION_STATE_NOT_STARTED,
                            "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                            "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                            "attempted": "none",
                            "observed": "--skip-confirm or --yes acknowledgement is missing",
                            "unproven": REVERT_UNPROVEN_BEFORE_EXECUTION,
                            "next_action": "rerun with --dry-run first, then --skip-confirm or --yes to execute",
                        },
                    },
                    indent=2,
                )
            )
            return
        if fmt == "csv":
            _print_revert_csv(
                [
                    {
                        "success": False,
                        "revert_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "proof_scope": PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        "detail": "Revert-to-stock execution requires --skip-confirm or --yes.",
                    }
                ]
            )
            return
        console.print(
            "[bold yellow]About to revert target firmware back to stock Bitmain.[/bold yellow]"
        )
        console.print(
            "[yellow]This runs the installed firmware's uninstall trigger and may reboot the miner.[/yellow]"
        )
        confirm = console.input("\nProceed? (yes/no): ")
        if confirm.strip().lower() != "yes":
            console.print("Aborted.")
            return

    timeout_s = float(getattr(args, "revert_timeout", 300))
    poll_interval_s = float(getattr(args, "revert_poll_interval", 5.0))

    async def revert_op(miner: Miner) -> BatchResult:
        payload = await _revert_to_stock_one(
            miner,
            password=password,
            timeout_s=timeout_s,
            poll_interval_s=poll_interval_s,
            dry_run=dry_run,
            **({"assume_origin": args.assume_origin, "accept_risk": getattr(args, "accept_risk", False)}
               if getattr(args, "assume_origin", None) and len(miners) == 1 else {}),
            accept_unvalidated_recovery=bool(
                getattr(args, "accept_unvalidated_recovery_revert", False)
            ),
        )
        return BatchResult(
            miner=miner,
            success=bool(payload.get("success")),
            data=payload,
            message=str(payload.get("detail", "")),
            error="" if payload.get("success") else str(payload.get("detail", "")),
        )

    results = asyncio.run(
        run_batch(
            miners,
            revert_op,
            concurrency=1,
            label="Reverting to stock" if not dry_run else "Planning revert",
            show_progress=(fmt == "table"),
        )
    )
    rows = [r.data for r in results if isinstance(r.data, dict)]
    success = all(bool(row.get("success")) for row in rows) if rows else False

    if fmt == "json":
        print(
            json.dumps(
                {
                    "success": success,
                    "mode": "revert-to-stock",
                    "state": (
                        PROOF_LADDER_ROLLBACK_COMMITTED
                        if success and not dry_run
                        else INSTALL_STATE_DRY_RUN_READY
                        if success
                        else INSTALL_STATE_FAILED
                    ),
                    "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
                    "results": rows,
                },
                indent=2,
            )
        )
        return
    if fmt == "csv":
        _print_revert_csv(rows)
        return

    for row in rows:
        color = "green" if row.get("success") else "red"
        console.print(
            f"[{color}]{row.get('ip')}: {row.get('revert_state')} - {row.get('detail') or row.get('observed')}[/{color}]"
        )


def _install_plan_payloads(plans: list[tuple[Miner, InstallPlan]]) -> list[dict[str, object]]:
    payloads = []
    for _, plan in plans:
        install_state = _install_state_for_plan(plan)
        payload = dict(plan.to_dict())
        payload.setdefault("install_state", install_state)
        payload.setdefault("execution_state", EXECUTION_STATE_NOT_STARTED)
        payload.setdefault("confirmation_state", CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN)
        payload.setdefault("proof_scope", _proof_scope_for_plan(plan))
        payload.setdefault("proof_ladder_state", install_state)
        payload.setdefault("state_meaning", _install_state_meaning(install_state))
        payload.setdefault(
            "execution_state_meaning", _execution_state_meaning(EXECUTION_STATE_NOT_STARTED)
        )
        payload.setdefault(
            "confirmation_state_meaning",
            _confirmation_state_meaning(CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN),
        )
        payload.setdefault("route_choice_guidance", _route_choice_guidance_for_plan(plan))
        payload.setdefault("recovery_first_step", _recovery_first_step_for_plan(plan))
        payload.setdefault("artifact_device_guidance", _artifact_device_guidance_for_plan(plan))
        payload.update(_install_stage_fields_for_plan(plan))
        payloads.append(payload)
    return payloads


def _install_result_payload(result: BatchResult) -> dict[str, object]:
    if result.data:
        payload = dict(result.data.to_dict())
    else:
        payload = {
            "success": result.success,
            "post_verify": result.message,
            "error": result.error,
            "runtime_pid": "",
            "evidence_dir": "",
            "duration_seconds": 0.0,
            "stage1_log": "",
            "plan": {"ip": result.miner.ip},
        }
    install_state = INSTALL_STATE_EXECUTED if result.success else INSTALL_STATE_FAILED
    execution_state = EXECUTION_STATE_COMPLETED if result.success else EXECUTION_STATE_FAILED
    plan = getattr(getattr(result, "data", None), "plan", None)
    payload.setdefault("install_state", install_state)
    payload.setdefault("execution_state", execution_state)
    payload.setdefault("confirmation_state", CONFIRMATION_STATE_ACKNOWLEDGED_YES)
    payload.setdefault("proof_ladder_state", _proof_ladder_state_for_result(result))
    payload.setdefault("proof_scope", _proof_scope_for_result(result))
    payload.setdefault("state_meaning", _install_state_meaning(install_state))
    payload.setdefault("execution_state_meaning", _execution_state_meaning(execution_state))
    payload.setdefault(
        "confirmation_state_meaning",
        _confirmation_state_meaning(CONFIRMATION_STATE_ACKNOWLEDGED_YES),
    )
    payload.setdefault("route_choice_guidance", _route_choice_guidance_for_plan(plan))
    payload.setdefault("recovery_first_step", _recovery_first_step_for_plan(plan))
    payload.setdefault("artifact_device_guidance", _artifact_device_guidance_for_plan(plan))
    payload.update(_install_stage_fields_for_result(result))
    return payload


def _install_json_envelope(
    *,
    success: bool,
    mode: str,
    state: str = "",
    summary: dict | None = None,
    plans: list[dict] | None = None,
    results: list[dict] | None = None,
    errors: list[dict] | None = None,
    proof_scope: str = PROOF_SCOPE_NOT_TARGET_CONTACTED,
) -> str:
    summary_payload = dict(summary or {})
    if (mode == "execute" and results) or any(
        plan.get("risk_acknowledged") or plan.get("origin_acknowledged") for plan in plans or []
    ):
        summary_payload.update(issue_url=INSTALL_ISSUE_URL, support_command=INSTALL_SUPPORT_COMMAND)
    if proof_scope:
        summary_payload.setdefault("proof_scope", proof_scope)
    if state:
        summary_payload.setdefault("state_meaning", _install_state_meaning(state))
    execution_state = summary_payload.get("execution_state")
    if isinstance(execution_state, str):
        summary_payload.setdefault(
            "execution_state_meaning",
            _execution_state_meaning(execution_state),
        )
    confirmation_state = summary_payload.get("confirmation_state")
    if isinstance(confirmation_state, str):
        summary_payload.setdefault(
            "confirmation_state_meaning",
            _confirmation_state_meaning(confirmation_state),
        )
    return json.dumps(
        {
            "success": success,
            "mode": mode,
            "state": state,
            "proof_scope": proof_scope,
            "summary": summary_payload,
            "plans": plans or [],
            "results": results or [],
            "errors": errors or [],
        },
        indent=2,
    )


def _method_name(plan: InstallPlan) -> str:
    if plan.execution_mode == "runtime_only":
        runtime_method = "runtime_only"
    else:
        runtime_method = "not_planned"
    method_names = {
        InstallMethod.UBI_REPLACE: "ubi_replace",
        InstallMethod.UBI_CREATE: "ubi_create",
        InstallMethod.UBI_CREATE_INACTIVE: "ubi_create_inactive",
        InstallMethod.SYSUPGRADE: "sysupgrade",
        InstallMethod.STOCK_PHASE1: "stock_phase1",
        InstallMethod.STOCK_PHASE2: "stock_phase2",
        InstallMethod.AMLOGIC_ROOTFS_WINDOW: "amlogic_rootfs_window",
        InstallMethod.TARGET_SYSUPGRADE: "target_sysupgrade",
        None: runtime_method,
    }
    return method_names.get(plan.method, str(plan.method))


def _is_s19k_track1_plan(plan: InstallPlan | None) -> bool:
    """Braiins S19k AML Track1 — password dry-run is never ready."""

    if plan is None:
        return False
    aml = getattr(plan, "s19k_aml_install", None) or {}
    if aml.get("track") == "track1_braiins":
        return True
    return str(getattr(plan, "route_id", "") or "") == "braiinsos-amlogic-s19k-runtime"


def _s19k_track1_next_action(plan: InstallPlan | None = None) -> str:
    helper = "scripts/dcentrald_s19k_tmp_deploy.sh"
    aml = getattr(plan, "s19k_aml_install", None) or {}
    if aml.get("host_helper"):
        helper = str(aml["host_helper"])
    ip = "<miner-ip>"
    if plan is not None and getattr(plan, "miner", None) is not None:
        ip = getattr(plan.miner, "ip", None) or ip
    binary = getattr(plan, "runtime_binary_path", "") if plan is not None else ""
    config = getattr(plan, "runtime_config_local", "") if plan is not None else ""
    if binary and config:
        return (
            f"dcent install {ip} --route braiinsos-amlogic-s19k-runtime "
            f"--runtime-only --runtime-binary {binary} --runtime-config {config} "
            "(host-key /tmp only; does not stop bosminer; flash_allowed=false; "
            "password dry-run is never ready; do not execute a NAND write)."
        )
    return (
        f"Lab Track1 helper: {helper} (host-key SSH, scp -O, armhf /tmp). "
        "flash_allowed=false; password dry-run is never ready; do not execute a write."
    )


def _install_state_for_plan(plan: InstallPlan) -> str:
    if plan.is_blocked:
        return INSTALL_STATE_BLOCKED
    if _is_s19k_track1_plan(plan):
        return INSTALL_STATE_NOT_READY
    if plan.planner_outcome in ("supported", "runtime-only"):
        return INSTALL_STATE_DRY_RUN_READY
    return INSTALL_STATE_NOT_READY


def _install_plan_counts(plans: list[tuple[Miner, InstallPlan]]) -> dict[str, int]:
    return {
        "ready": sum(
            1 for _, plan in plans if _install_state_for_plan(plan) == INSTALL_STATE_DRY_RUN_READY
        ),
        "blocked": sum(
            1 for _, plan in plans if _install_state_for_plan(plan) == INSTALL_STATE_BLOCKED
        ),
        "not_ready": sum(
            1 for _, plan in plans if _install_state_for_plan(plan) == INSTALL_STATE_NOT_READY
        ),
    }


def _aggregate_plan_state(counts: dict[str, int]) -> str:
    if counts.get("ready", 0) > 0:
        return INSTALL_STATE_DRY_RUN_READY
    if counts.get("blocked", 0) > 0:
        return INSTALL_STATE_BLOCKED
    if counts.get("not_ready", 0) > 0:
        return INSTALL_STATE_NOT_READY
    return INSTALL_STATE_BLOCKED


def _install_plan_rows(plans: list[tuple[Miner, InstallPlan]]) -> list[dict[str, object]]:
    rows = []
    for miner, plan in plans:
        install_state = _install_state_for_plan(plan)
        stage = _install_stage_fields_for_plan(plan)
        rows.append(
            {
                "ip": miner.ip,
                "success": install_state == INSTALL_STATE_DRY_RUN_READY,
                "mode": "plan",
                "install_state": install_state,
                "planning_state": plan.planner_outcome,
                "execution_state": EXECUTION_STATE_NOT_STARTED,
                "proof_ladder_state": install_state,
                "proof_scope": _proof_scope_for_plan(plan),
                "confirmation_state": CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                "route_id": plan.route_id,
                "board_family": plan.board_family,
                "board_target": plan.board_target,
                "method": _method_name(plan),
                "detail": plan.planner_reason,
                "state_meaning": _install_state_meaning(install_state),
                "route_choice_guidance": _route_choice_guidance_for_plan(plan),
                "recovery_first_step": _recovery_first_step_for_plan(plan),
                "artifact_device_guidance": _artifact_device_guidance_for_plan(plan),
                **stage,
            }
        )
    return rows


def _install_confirmation_rows(plans: list[tuple[Miner, InstallPlan]]) -> list[dict[str, object]]:
    rows = []
    for miner, plan in plans:
        stage = _install_stage_fields_for_confirmation(plan)
        rows.append(
            {
                "ip": miner.ip,
                "success": False,
                "mode": "execute",
                "install_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                "planning_state": plan.planner_outcome,
                "execution_state": EXECUTION_STATE_NOT_STARTED,
                "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                "proof_scope": _proof_scope_for_plan(plan),
                "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                "route_id": plan.route_id,
                "board_family": plan.board_family,
                "board_target": plan.board_target,
                "method": _method_name(plan),
                "detail": "Install execution requires --yes after reviewing the plan.",
                "state_meaning": _install_state_meaning(INSTALL_STATE_CONFIRMATION_REQUIRED),
                "route_choice_guidance": _route_choice_guidance_for_plan(plan),
                "recovery_first_step": _recovery_first_step_for_plan(plan),
                "artifact_device_guidance": _artifact_device_guidance_for_plan(plan),
                **stage,
            }
        )
    return rows


def _install_result_rows(results: list[BatchResult]) -> list[dict[str, object]]:
    rows = []
    for result in results:
        plan = result.data.plan if result.data else None
        install_state = INSTALL_STATE_EXECUTED if result.success else INSTALL_STATE_FAILED
        stage = _install_stage_fields_for_result(result)
        rows.append(
            {
                "ip": result.miner.ip,
                "success": result.success,
                "mode": "execute",
                "install_state": install_state,
                "planning_state": plan.planner_outcome if plan else "unknown",
                "execution_state": EXECUTION_STATE_COMPLETED
                if result.success
                else EXECUTION_STATE_FAILED,
                "proof_ladder_state": _proof_ladder_state_for_result(result),
                "proof_scope": _proof_scope_for_result(result),
                "confirmation_state": CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                "route_id": plan.route_id if plan else "",
                "board_family": plan.board_family if plan else "",
                "board_target": plan.board_target if plan else "",
                "method": _method_name(plan) if plan else "",
                "detail": result.message or result.error,
                "state_meaning": _install_state_meaning(install_state),
                "route_choice_guidance": _route_choice_guidance_for_plan(plan),
                "recovery_first_step": _recovery_first_step_for_plan(plan),
                "artifact_device_guidance": _artifact_device_guidance_for_plan(plan),
                **stage,
            }
        )
    return rows


def _print_install_csv(rows: list[dict[str, object]]) -> None:
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=[
            "ip",
            "success",
            "mode",
            "install_state",
            "planning_state",
            "execution_state",
            "proof_ladder_state",
            "proof_scope",
            "confirmation_state",
            "route_id",
            "board_family",
            "board_target",
            "method",
            "detail",
            "state_meaning",
            "route_choice_guidance",
            "recovery_first_step",
            "artifact_device_guidance",
            "attempted",
            "observed",
            "unproven",
            "next_action",
        ],
    )
    writer.writeheader()
    writer.writerows(rows)
    print(output.getvalue().rstrip())


def _print_install_error_csv(
    *,
    mode: str,
    state: str,
    code: str,
    message: str,
    phase: str,
    proof_scope: str = PROOF_SCOPE_NOT_TARGET_CONTACTED,
    execution_state: str = EXECUTION_STATE_NOT_STARTED,
) -> None:
    stage = _install_stage_fields_for_error(phase, message)
    _print_install_csv(
        [
            {
                "ip": "",
                "success": False,
                "mode": mode,
                "install_state": state,
                "planning_state": phase,
                "execution_state": execution_state,
                "proof_ladder_state": state,
                "proof_scope": proof_scope,
                "confirmation_state": CONFIRMATION_STATE_REQUIRED
                if state == INSTALL_STATE_CONFIRMATION_REQUIRED
                else "",
                "route_id": "",
                "board_family": "",
                "board_target": "",
                "method": "",
                "detail": f"{code}: {message}",
                "state_meaning": _install_state_meaning(state),
                "route_choice_guidance": "",
                "recovery_first_step": "",
                "artifact_device_guidance": "",
                **stage,
            }
        ]
    )


def register(subparsers: argparse._SubParsersAction) -> None:
    from dcent_toolbox.cli.commands.install_from_stock import (
        register_from_stock_arguments,
    )

    p = subparsers.add_parser(
        "install",
        help="Install or stage DCENT_OS on Antminer or ESP targets",
        description=(
            "Install DCENT_OS firmware on validated Antminer targets and "
            "autoroute DCENT_OS-for-ESP packages on Bitaxe-class miners to "
            "HTTP OTA. Auto-detects current firmware and board family, then "
            "either selects the safest persistent install method, switches to "
            "a runtime-only validation path on experimental families, or "
            "dispatches ESP32 updates to the OTA transport. "
            "Structured output uses the proof ladder vocabulary: local_artifact_only, dry_run_ready, confirmation_required, upload_accepted, device_online_after_upload, expected_version_observed, rollback_committed, mining_proof_observed. "
            "Install table/JSON/CSV output includes attempted, observed, proof-pending, and next_action fields so automation can keep proof states separate from procedural success. "
            "JSON/CSV output reports state only; it never bypasses --yes for destructive execution. "
            "Use --runtime-only to force the non-destructive runtime path on any target. "
            "All NAND writes run locally on the miner (SSH-drop safe). "
            "S19k Pro: Lab tryable beta — not customer install / not stock. Dual-track aliases "
            "braiins-ssh-tmp / stock-bitmain-first-install; see "
            "internal development notes"
        ),
    )
    p.add_argument(
        "targets",
        nargs="*",
        help=(
            "Target IPs, CIDR ranges, or CSV files. May be empty when "
            "running --list-routes or --route ... --explain-only."
        ),
    )
    p.add_argument(
        "--firmware",
        "-f",
        help=("Firmware package (.dcent, directory, rootfs.squashfs, or ESP update/factory .bin)"),
    )
    p.add_argument("--release-board-target", metavar="BOARD",
                   help="Select the exact signed sysupgrade archive when --firmware is a published release folder")
    p.add_argument(
        "--image",
        help=(
            "Guided ('Homer friendly') install entry: a local image path "
            "(capsule .tar / SD media .img) or a model key (s9, s19j-pro, "
            "s17, t17, s19k-pro, ...). A model key never auto-downloads — "
            "it prints the route catalog's live publish state and the "
            "expected artifact name; published drops live on the GitHub "
            "releases page, and not every model has an image yet. Use "
            "`--image list` to see every known key with its live route "
            "state. Local-image + admitted pairings continue into the "
            "standard pipeline (all gates, --dry-run, --yes unchanged)."
        ),
    )
    p.add_argument(
        "--guide",
        action="store_true",
        help=(
            "The fully guided installer ('Homer friendly'): the toolbox "
            "finds your miner, names its control-board class and shows the "
            "honest choices for THAT exact model (Certified / Upgrade path "
            "/ Try from SD / Not yet supported), with every install rail "
            "(network / removable media / recovery) honestly classified "
            "from the generated enablement matrix, runs the "
            "before-we-start checks in plain "
            "language, prints a KEEP-THIS backup card, asks for a typed "
            "go-ahead, and finishes with a what-you-should-see card. "
            "Plan-only by default; combine with --dry-run for the full "
            "plan with zero questions, --yes for scripted operation, "
            "--verbose for the technical detail behind every plain "
            "sentence. A confirmed admitted pairing with a local firmware "
            "file hands off to the standard pipeline (every gate stays "
            "in force)."
        ),
    )
    p.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "With --guide: also print the full technical detail behind "
            "each plain-language check (check names, findings, exact "
            "next commands)."
        ),
    )
    p.add_argument("--first-install-capsule", metavar="PATH",
                   help="Signed AM2 first-install capsule; detects the exact source and captures a new --artifact-dir before deployment")
    p.add_argument("--recovery-image", metavar="PATH", help="Recovery image for first install")
    p.add_argument("--recovery-sha256", help="Optional cross-check digest of the recovery image; when omitted it is hashed automatically (drift is still refused at execution)")
    p.add_argument("--install-config", metavar="PATH", help="Mining configuration to retain on the installed image")
    p.add_argument("--known-hosts", metavar="PATH", help="Pinned SSH host keys for first install")
    p.add_argument("--identity-file", metavar="PATH", help="SSH private key for first install")
    p.add_argument("--install-session", metavar="PATH", help="Retained first-install session (defaults beneath artifact directory)")
    p.add_argument("--resume-first-install", action="store_true", help="Resume the retained AM2 journey with the same capsule/config and explicit --yes")
    p.add_argument("--first-install-stop-after-commit", action="store_true", help="Stop the AM2 journey after checked target commit; leave reboot/verification pending")
    p.add_argument(
        "--runtime-binary",
        help="Local dcentrald binary for runtime-only deploys on AM2/Amlogic",
    )
    p.add_argument(
        "--runtime-only",
        action="store_true",
        help="Force runtime-only validation mode instead of persistent install planning",
    )
    p.add_argument(
        "--runtime-config",
        help="Optional local config for runtime-only deploys on AM2/Amlogic",
    )
    p.add_argument(
        "--artifact-dir",
        help="Optional artifact/evidence directory for AM2/Amlogic lab workflows",
    )
    p.add_argument(
        "--source",
        choices=["auto", "braiinsos", "vnish", "stock", "dcentos"],
        default="auto",
        help="Source firmware type (default: auto-detect)",
    )
    p.add_argument(
        "--assume-origin",
        choices=["braiinsos", "vnish", "stock", "dcentos", "luxos"],
        help="Confirm the route origin for one target with --accept-risk when observations conflict",
    )
    p.add_argument(
        "--skip-backup",
        action="store_true",
        help="Skip config backup before install",
    )
    p.add_argument(
        "--revert-to-stock",
        action="store_true",
        help=(
            "Run an evidence-backed revert trigger to return a custom-firmware "
            "target (DCENT_OS / LuxOS / BraiinsOS / VNish) to stock Bitmain"
        ),
    )
    p.add_argument(
        "--auto-unlock",
        action="store_true",
        help=(
            "Universal onboarding: if the source firmware is a custom OS "
            "(BraiinsOS / VNish / LuxOS), first revert it to stock Bitmain, "
            "wait for stock, THEN proceed with the normal stock->DCENT_OS "
            "install/unlock cascade. DCENT_OS sources are upgraded in place "
            "(no revert). Default OFF. Honors --dry-run/--plan (chained plan "
            "only, no contact) and requires --yes to execute the destructive "
            "revert+install chain."
        ),
    )
    p.add_argument(
        "--skip-confirm",
        action="store_true",
        help="Skip the interactive confirmation prompt for --revert-to-stock",
    )
    p.add_argument(
        "--accept-preview-recovery-revert",
        dest="accept_unvalidated_recovery_revert",
        action="store_true",
        help=(
            "LAB OVERRIDE (HS-1): allow a revert route that only ENTERS "
            "recovery mode (BraiinsOS `miner run_recovery`) whose full "
            "restore2factory drive requires hardware confirmation and has no "
            "verified-NAND-backup gate. Without this flag such a route is "
            "refused before any contact to avoid stranding a working unit in "
            "recovery mode."
        ),
    )
    p.add_argument(
        "--accept-unvalidated-recovery-revert",
        dest="accept_unvalidated_recovery_revert",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    p.add_argument(
        "--revert-timeout",
        type=int,
        default=300,
        help="Seconds to wait for stock Bitmain UI after --revert-to-stock (default: 300)",
    )
    p.add_argument(
        "--revert-poll-interval",
        type=float,
        default=5.0,
        help=argparse.SUPPRESS,
    )
    p.add_argument(
        "--dry-run",
        "--plan",
        "--print-plan",
        action="store_true",
        help="Create a plan only: run pre-flight checks, no NAND writes",
    )
    p.add_argument(
        "--post-install-posture",
        choices=("mining", "idle"),
        default="mining",
        help="Post-install operating posture (default: mining per A7; pass idle for staged commissioning)",
    )
    p.add_argument(
        "--wait",
        action="store_true",
        help=(
            "For DCENT_OS-for-ESP route/autoroute only: wait after OTA upload "
            "for post-reboot expected-version and model observation."
        ),
    )
    p.add_argument(
        "--accept-unsigned-esp-lab-only",
        action="store_true",
        default=False,
        help=(
            "LAB ONLY: allow unsigned/raw ESP32 images without a companion signed "
            "manifest when dispatching through `dcent install` to ESP OTA."
        ),
    )
    p.add_argument(
        "--resume",
        action="store_true",
        help=(
            "W5 OTA: idempotently re-drive an install that died partway. "
            "Probes the on-target install checkpoint (read-only, fail-closed) "
            "and resumes ONLY the remaining work — a destructive step that "
            "already committed is never re-run. A fully verified target "
            "reports success without re-touching NAND; an AMBIGUOUS on-target "
            "state REFUSES to resume. Honors --dry-run/--plan (plan only, no "
            "contact) and requires --yes to execute, same as a fresh install. "
            "Resume decisions surface in JSON/CSV via the proof-ladder "
            "vocabulary (resume_not_started_fresh_install, "
            "resume_from_phase2_slot_write, resume_skip_completed_commit_env, "
            "resume_already_complete_verified, resume_ambiguous_blocked_failclosed)."
        ),
    )
    p.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Acknowledge and execute a destructive install after reviewing the plan",
    )
    p.add_argument(
        "--confirm-non-fan-install",
        action="store_true",
        help=(
            "For the exact lab unit AM2/S19j Pro fan incident target, acknowledge "
            "that install/runtime execution is for a firmware update or runtime "
            "validation, not fan quieting. Fan quieting must use the fan-only "
            "diagnostic/sweep."
        ),
    )
    p.add_argument(
        "--install-concurrency",
        type=int,
        default=1,
        help="Max parallel installs (default: 1 — sequential is safer)",
    )
    p.add_argument(
        "--braiins-package",
        help="Path to BraiinsOS SSH package (for stock S9 install). Auto-found if bundled.",
    )
    p.add_argument(
        "--accept-degraded-hardware",
        action="store_true",
        help=(
            "Acknowledge a severe hardware finding for this install: measured "
            "dsPIC fw=0x86, an explicit dsPIC slot NACK, or an untrusted EEPROM header. "
            "A missing or damaged board may never power up. Runtime voltage protections still apply."
        ),
    )
    p.add_argument(
        "--accept-retired-target",
        action="store_true",
        help=(
            "Override the retired-unit preflight gate (added 2026-05-07 W1.6). "
            "By default, dcent install REFUSES to proceed if the target's MAC "
            "appears in the host-side retired-unit registry "
            "(dcent_toolbox.preflight.retired.RETIRED_MACS). Retired units are "
            "blocked by hardware faults no flash can repair (corrupted EEPROM, "
            "fw=0x86 dsPIC lockout, missing PSU telemetry, etc.). Set this flag "
            "ONLY for lab/research scenarios — recovery requires physical "
            "ICSP rework, not software."
        ),
    )
    # Phase 1 install safety (2026-05-22) — CLI-level evidence-gap IP gate.
    # Mirrors the TUI's `EVIDENCE_GAP_TARGETS` double-gate (visible flag
    # + typed acknowledgement). Specifically protects lab unit (the stock
    # Amlogic / non-root `miner:miner` evidence-gap install target — see
    # root the project docs "Live-Hardware Safety" and "Active Bench State").
    # Single-Y must NOT clear this gate; both --accept-evidence-gap-target
    # AND a matching --acknowledge-evidence-gap "INSTALL EVIDENCE-GAP <ip>"
    # AND --yes are required before any destructive flow contacts the
    # target. NEVER expand EVIDENCE_GAP_IPS beyond lab unit without operator
    # sign-off.
    p.add_argument(
        "--accept-evidence-gap-target",
        action="store_true",
        help=(
            "Phase 1 install safety: acknowledge an install against a "
            "known evidence-gap target IP (currently only "
            f"{', '.join(sorted(EVIDENCE_GAP_IPS))}). Without BOTH this "
            'flag AND --acknowledge-evidence-gap "INSTALL EVIDENCE-GAP '
            '<ip>" AND --yes, install refuses with '
            "proof_ladder_state=confirmation_required, "
            "proof_scope=evidence_gap_target_blocked, and no target "
            "contact. Single-Y does NOT clear this gate."
        ),
    )
    p.add_argument(
        "--acknowledge-evidence-gap",
        metavar="STRING",
        default=None,
        help=(
            "Phase 1 install safety: typed acknowledgement string for "
            "evidence-gap targets. Must match exactly "
            '"INSTALL EVIDENCE-GAP <ip>" (e.g. '
            '--acknowledge-evidence-gap "INSTALL EVIDENCE-GAP '
            '203.0.113.78"). Required together with '
            "--accept-evidence-gap-target and --yes. Mirrors the "
            "`factory_reset.py --acknowledge` typed-ack pattern."
        ),
    )
    p.add_argument(
        "--accept-vendor-warnings",
        action="store_true",
        help=(
            "Override HIGH-severity firmware IOC findings from the static "
            "vendor-IOC preflight (DCENT-2026-008..015 family). Without this "
            "flag, install REFUSES to proceed when the source firmware "
            "contains atlas SSH keys, hotelfee.json devfee, Hashcore root "
            "hash, or other HIGH IOCs. CRITICAL findings are NEVER "
            "overrideable; in particular DCENT-2026-010 (SECURE_BOOT_SET "
            "eFuse-burning blob) hard-blocks regardless of any flag because "
            "the eFuse burn is permanent. MEDIUM/LOW findings always log "
            "and continue."
        ),
    )
    p.add_argument("--accept-compromised-source", action="append", default=[], metavar="DEVICE_OR_SHA256",
                   help="Accept the severe IOC warning for this live target or this exact owner-built archive")
    p.add_argument(
        "--audit-live",
        action="store_true",
        help=(
            "Run the live SSH-based security audit (audit_miner / DCENT-2026-001..007) "
            "against the target before proceeding with install. Surfaces IOCs that "
            "only manifest at runtime: atlas SSH key in the running .ssh/authorized_keys, "
            "monitor-ipsig phone-home process, devfee pool redirector, "
            "daemons:22322 listener live-bound, etc. CRITICAL no-override findings "
            "(DCENT-2026-010) hard-block. HIGH findings block unless "
            "--accept-vendor-warnings. MEDIUM/LOW warn. Adds one SSH roundtrip "
            "per target."
        ),
    )
    # W8.2 — circuit-profile preflight gate (added 2026-05-07).
    p.add_argument(
        "--circuit-profile",
        default=None,
        help=(
            "Circuit profile name (e.g. '120v-15a', '240v-30a'). When set, "
            "dcent install gates flagship miners (S19 Pro 3250 W, S21 3500 W, "
            "etc.) against the declared circuit's NEC continuous-load budget "
            "(volts × amps × 0.9 PSU eff × 0.8 derate). Override with "
            "--accept-breaker-risk for lab use. Without this flag the gate "
            "is silent (operator opt-in)."
        ),
    )
    p.add_argument(
        "--circuit-volts",
        type=int,
        default=None,
        help="Circuit voltage in volts (overrides --circuit-profile if both set).",
    )
    p.add_argument(
        "--circuit-amps",
        type=int,
        default=None,
        help="Breaker amperage in amps (overrides --circuit-profile if both set).",
    )
    p.add_argument(
        "--circuit-derate",
        type=float,
        default=None,
        help=(
            "NEC continuous-load derate factor in [0.5, 1.0]. Default 0.8 (NEC "
            "210.20(A) for 3-hour continuous loads). Lower this only if you "
            "really know what you're doing."
        ),
    )
    p.add_argument(
        "--accept-breaker-risk",
        action="store_true",
        help=(
            "Override the circuit-profile preflight gate (W8.2). Without this "
            "flag, install REFUSES to flash an S19 Pro / S21-class miner on a "
            "120 V/15 A residential circuit because stock factory power "
            "(~3250-3500 W) would trip the breaker, melt connectors, or "
            "start a fire. Set this flag ONLY for lab/research scenarios "
            "or when you've verified the autotuner power cap is below the "
            "safe ceiling. Operator owns the breaker."
        ),
    )
    # W13.B7 — SKU x PSU compatibility gate (added 2026-05-10).
    p.add_argument(
        "--accept-sku-psu-mismatch",
        action="store_true",
        help=(
            "Override legacy SKU x PSU mismatches in lab/research cases. "
            "This flag cannot authorize identity-only BHB42701/BHB428xx "
            "rows: those remain blocked until exact model, PSU, topology, "
            "and writer evidence exists."
        ),
    )
    # Phase 4H — XIL persistent-install gates G5 / G6 / G7 (added 2026-05-15).
    # Wave-23 (2026-05-22): added 'bare-apw3' as UX synonym for
    # 'override' (recommended for new fleet builds); 'override' kept
    # as legacy alias. Both map to the byte-identical Rust
    # [power.psu_override] block at runtime.
    p.add_argument(
        "--psu-config",
        choices=["loki", "bare-apw3", "override"],
        default=None,
        help=(
            "G5 (Phase 4H): declare the AM2/XIL PSU configuration. "
            "'bare-apw3' = APW3 with [power.psu_override] enabled, NO Loki "
            "board (recommended for new fleet builds). "
            "'loki' = APW3 + Loki spoof board (test bench / lab unit). "
            "'override' = legacy alias for 'bare-apw3'. "
            "Required for any am2-s19jpro-zynq install; the package's "
            "baked psu_config_mode must match (the 'bare-apw3' synonym "
            "matches 'override'-baked packages). Mixing the loki and "
            "override paths silently bricks the first mining attempt "
            "(~30s rail self-disable). See "
            "internal review notes Q7 and "
            "internal review notes"
            "SE-DevOps-install-workflow.md."
        ),
    )
    p.add_argument(
        "--accept-partial-yield-lab-only",
        action="store_true",
        help=(
            "G6 (Phase 4H): override the partial-yield install gate. "
            "Without this flag, AM2/XIL install REFUSES to proceed if "
            "the runtime proof produced fewer unique_chip_replies than "
            "the configured partial_yield_floor (default 22 chips for "
            "the XIL lab-only posture). Set this flag ONLY for "
            "lab/research scenarios until Phase 3B closes the chain "
            "count (currently 28/126 ~ 22%% yield on XIL). See QA "
            "report Q6 Option C."
        ),
    )
    p.add_argument(
        "--accept-ac-cycle-per-attempt-lab-only",
        "--accept-no-ac-recovery-proof",
        action="store_true",
        dest="accept_ac_cycle_per_attempt_lab_only",
        help=(
            "G7 (Phase 4F): override the AC-cycle-recovery proof gate. "
            "Without this flag, AM2/XIL install REFUSES to proceed "
            "unless Phase 3A is closed (5 consecutive in-software "
            "re-init cycles without an AC cycle, marker file at "
            "/etc/dcentos/ac_recovery_proven). AC-cycle-per-attempt "
            "is a production-blocking class defect (QA report Q5): "
            "unattended fleet mode and OTA are impossible without "
            "software-driven recovery. Set this flag ONLY for "
            "lab/research scenarios. The shorter "
            "--accept-no-ac-recovery-proof spelling is an alias for "
            "compatibility with the Phase 4F preparedness-sweep plan."
        ),
    )
    p.add_argument(
        "--accept-am2-persistent-lab",
        "--accept-am2-persistent-route",
        action="store_true",
        dest="accept_am2_persistent_beta",
        help=(
            "Acknowledge the guarded AM2 S19j Pro/S19 Pro persistent-lab "
            "contract. This flag never supplies missing implementation "
            "capabilities: target_sysupgrade is executable only for a "
            "DCENT_OS-source self-update. Vendor-source first install remains "
            "evidence-gap until an authenticated first-install capsule exists."
        ),
    )
    p.add_argument(
        "--accept-am2-persistent-beta",
        "--beta-persistent",
        action="store_true",
        dest="accept_am2_persistent_beta",
        help=argparse.SUPPRESS,
    )
    p.add_argument(
        "--accept-risk",
        action="store_true",
        dest="accept_risk",
        help=(
            "Acknowledge the maturity-tier warning for a Lab preview or "
            "Developer preview (hardware validation pending) target and "
            "proceed. Without it the install stops after showing the warning "
            "(an interactive terminal is asked to type yes instead). Also "
            "implies the route-specific maturity acknowledgements "
            "(--accept-am2-persistent-lab, --accept-vnish-aml-rootfs-window). "
            "It never waives signature/integrity checks, wrong-target identity "
            "checks, or hardware-safety guards (--accept-degraded-hardware, "
            "--accept-retired-target and the evidence-gap double gate keep "
            "their own explicit overrides)."
        ),
    )
    p.add_argument(
        "--guided-am2-persistent-lab",
        "--guided-persistent",
        action="store_true",
        dest="guided_am2_persistent_beta",
        help=(
            "Guided S19j Pro/S19 Pro AM2 persistent lab flow. In --dry-run "
            "mode this remains plan-only. It can prepare evidence for either "
            "source, but only an already-running DCENT_OS source may reach the "
            "target_sysupgrade self-update executor. Vendor-source first "
            "install refuses before upload/write until its capsule contract is "
            "implemented. It never satisfies recovery acknowledgement "
            "automatically."
        ),
    )
    p.add_argument(
        "--guided-am2-persistent-beta",
        action="store_true",
        dest="guided_am2_persistent_beta",
        help=argparse.SUPPRESS,
    )
    p.add_argument(
        "--i-have-recovery",
        action="store_true",
        help=(
            "Required acknowledgement for AM2 persistent lab installs: "
            "serial/SD recovery is physically staged for this miner. This "
            "does not claim automatic rollback."
        ),
    )
    # Phase 1F (2026-05-15) — BCB100 passthrough lab route gate.
    p.add_argument(
        "--accept-bcb100-passthrough-lab",
        action="store_true",
        help=(
            "Phase 1F: acknowledge the `bcb100-s19jpro-passthrough-lab` "
            "lab scaffold. NO-OP for route selection since 2026-08-02: "
            "DCENT_OS registers bcb100-s19jpro with "
            "install_authorization=denied, so no install route is "
            "published for this target and neither this flag nor "
            "DCENT_BCB100_ACCEPT_UNVERIFIED=1 can unlock one. BCB100 is "
            "the STM32MP15 Braiins replacement control board; "
            "passthrough-only — no eMMC or OTP writer ships. lab-only."
        ),
    )
    # Phase v2-2A (2026-05-15) — VNish-on-Amlogic rootfs-window lab gate.
    p.add_argument(
        "--accept-vnish-aml-rootfs-window",
        action="store_true",
        help=(
            "Phase v2-2A: unlock the `amlogic-vnish-rootfs_window_lab` "
            "install route (W15.D). Without this flag, a VNish-on-Amlogic "
            "S19j Pro stays evidence-gap. With this flag AND the "
            "firmware-state probe detecting VnishCgminer (cgminer + "
            "S11board) AND a restore-verified Amlogic artifact directory "
            "AND root SSH AND a uImage rootfs that fits the 40 MiB "
            "Amlogic rootfs window, the planner selects the guarded "
            "VNish-Amlogic rootfs-window lab adapter (shared writer, "
            "mtd5 offset 0x5100000, no auto-reboot). Applies only over "
            "a VNish-installed boot chain (the AMLCtrl AES blocker is "
            "VNish's, not ours — docs/security/AMLCTRL_BOUNDARY.md "
            "§2.1). Bench-only; NEVER set on a stock-Bitmain Amlogic "
            "unit."
        ),
    )
    # Phase 1E (2026-05-15) — Ed25519 signing gate lab override.
    p.add_argument(
        "--accept-unsigned-package-lab-only",
        action="store_true",
        help=(
            "Phase 1E: accept an unsigned or signature-invalid "
            "sysupgrade package in a lab context. Without this flag "
            "the planner refuses to plan an install if "
            "`_verify_signature()` reports `unsigned` or `invalid`. "
            "NEVER set this on a production miner."
        ),
    )
    # ─── transparent route registry ───────────────────────────────────
    p.add_argument(
        "--list-routes",
        action="store_true",
        help=(
            "List every install route in the planner registry as a "
            "table (no target needed). Pair with --explain <ip> to "
            "see per-route match/no-match reasons for that target. "
            "Pair with --json or --csv for machine-readable output."
        ),
    )
    p.add_argument(
        "--wide",
        action="store_true",
        help=(
            "Used with --list-routes: show all columns "
            "(source/family/method) in the terminal table. The default "
            "compact view keeps route_id/class/target/outcome/proof_scope "
            "readable. --json/--csv always carry full fidelity."
        ),
    )
    p.add_argument(
        "--explain",
        metavar="IP",
        default=None,
        help=(
            "Used with --list-routes: gather state for IP and annotate "
            "each route with the match-reason from the route classifier."
        ),
    )
    p.add_argument(
        "--route",
        metavar="ROUTE_ID",
        default=None,
        help=(
            "Pin the planner to a specific route_id from the registry "
            "(see --list-routes for valid keys). Unknown keys fail with "
            "a did-you-mean suggestion before any SSH contact. ALL "
            "safety gates still apply — pinning a route NEVER bypasses "
            "--accept-*-lab, restore-verified, dsPIC fw=0x86, etc."
        ),
    )
    p.add_argument(
        "--explain-only",
        action="store_true",
        help=(
            "Used with --route: print the route's gates, transports, "
            "and proof refs and exit without running. Local-only — "
            "no target contact."
        ),
    )
    # Homer-friendly one-flow explainer. Local-only, no device contact: prints
    # the plain-language install plan (recommended method + honest confidence +
    # safety checklist + rollback) for a board target. Backed by
    # core.install_ux / core.install_methods so it can never overclaim.
    p.add_argument(
        "--simple",
        action="store_true",
        help=(
            "Show the plain-language 'Install DCENT_OS' plan from a board "
            "token (--board) or observed facts (--from-facts). Local-only, "
            "no device contact. Model name alone never selects a control "
            "board when more than one family still fits. S19k Pro boards "
            "render Lab tryable beta — not customer install / not stock "
            "with dual-track gates. See "
            "internal development notes"
        ),
    )
    p.add_argument(
        "--board",
        metavar="TARGET",
        default=None,
        help="Board target for --simple (e.g. am1-s9, am2-s19jpro-zynq).",
    )
    p.add_argument(
        "--from-facts",
        metavar="PATH",
        default=None,
        help=(
            "Used with --simple: local JSON facts for one miner (model, "
            "firmware, board_family, SoC, SKU, SSH state). No device "
            "contact. The same engine also accepts an explicit --board."
        ),
    )
    p.add_argument(
        "--assume-offline",
        action="store_true",
        help=(
            "Used with --simple: assume the miner is NOT reachable over the "
            "network, so the plan recommends the SD-card / UART fallback."
        ),
    )
    from dcent_toolbox.core.esp_rail_risk import add_ds4432u_argument
    add_ds4432u_argument(p)
    p.set_defaults(func=run)

    # ─── stock on-ramp (STOCK_ONRAMP_BLUEPRINT, 2026-08-25) ───────────
    # --from-stock wires S1-S6 + the S3/S7 gates behind the same plan-first
    # / --yes conventions; C4 needs the separate --c4-authorization token.
    register_from_stock_arguments(p)


# ---------------------------------------------------------------------------
# BitAxe autoroute (W13-C, 2026-05-05)
# ---------------------------------------------------------------------------
#
# `dcent install <ip>` should auto-dispatch to `dcent ota update <ip>` when
# the target is a BitAxe-class device. ESP-Miner / AxeOS firmware updates
# use the OTA HTTP-upload flow, not the SSH/sysupgrade NAND flow used by
# Antminers, so calling install on a BitAxe is operator confusion at best
# and a hard error at worst (no SSH on BitAxe).
#
# Detection probe: HTTP GET /api/system/info on port 80. ESP-Miner returns
# a JSON payload with a stable shape — we look for the `ASICModel` key and
# at least one ESP-specific field (`freeHeap` / `flashSize` / `version`).
# Network errors / non-JSON / unknown-shape => uncertain => fall through
# to the regular install flow with a debug log line.
#
# Mock-friendly: returns a tuple (is_bitaxe: bool, evidence: str). The
# evidence string is the dispatch reason passed to the operator.

# Keys ESP-Miner /api/system/info reliably exposes (sample response from
# AxeOS 2.x; checked across 5+ firmware versions).
_BITAXE_INFO_REQUIRED_KEY = "ASICModel"
_BITAXE_INFO_HINT_KEYS = ("freeHeap", "flashSize", "version", "boardVersion")


@dataclass(frozen=True)
class BitaxeProbeResult:
    """Bitaxe autoroute probe result.

    Iteration intentionally yields the historical two-tuple shape so existing
    call sites and tests that unpack `(is_bitaxe, evidence)` keep working while
    newer code can consume observed board/package metadata.
    """

    is_bitaxe: bool
    evidence: str
    board_target: str = ""
    device_model: str = ""

    def __iter__(self):
        yield self.is_bitaxe
        yield self.evidence


def _normalise_probe_token(value: object) -> str:
    text = str(value or "").strip().lower()
    text = text.replace("++", "pp").replace("+", "plus")
    return text.replace(" ", "").replace("-", "").replace("_", "")


def _canonical_probe_device_model(value: object) -> str:
    token = _normalise_probe_token(value)
    aliases = {
        "max": "max",
        "bitaxemax": "max",
        "ultra": "ultra",
        "bitaxeultra": "ultra",
        "supra": "supra",
        "bitaxesupra": "supra",
        "gamma": "gamma",
        "bitaxegamma": "gamma",
        "hexultra": "hexultra",
        "bitaxehexultra": "hexultra",
        "suprahex": "suprahex",
        "hexsupra": "suprahex",
        "bitaxehexsupra": "suprahex",
        "gammaduo": "gammaduo",
        "bitaxegammaduo": "gammaduo",
        "gt": "gammaturbo",
        "bitaxegt": "gammaturbo",
        "gammaturbo": "gammaturbo",
        "bitaxegammaturbo": "gammaturbo",
        "touch": "touch",
        "bitaxetouch": "touch",
        "gttouch": "gt_touch",
        "bitaxegttouch": "gt_touch",
        "turbotouch": "gt_touch",
        "bitaxeturbotouch": "gt_touch",
        "nerdnos": "nerdnos",
        "nerdaxe": "nerdaxe",
        "nerdaxegamma": "nerdaxegamma",
        "nerdqaxe": "nerdqaxe",
        "nerdqaxeplus": "nerdqaxeplus",
        "nerdqaxepp": "nerdqaxepp",
        "nerdoctaxeplus": "nerdoctaxeplus",
        "nerdoctaxegamma": "nerdoctaxegamma",
        "nerdqx": "nerdqx",
        "nerdhaxegamma": "nerdhaxegamma",
        "nerdeko": "nerdeko",
    }
    return aliases.get(token, token)


def _extract_bitaxe_probe_metadata(data: dict) -> tuple[str, str]:
    dcentaxe = data.get("dcentaxe")
    if not isinstance(dcentaxe, dict):
        dcentaxe = {}

    board_target = str(
        dcentaxe.get("runtimeBoardTarget")
        or dcentaxe.get("buildBoardTarget")
        or data.get("runtimeBoardTarget")
        or data.get("buildBoardTarget")
        or data.get("boardTarget")
        or data.get("board_target")
        or ""
    ).strip()
    board_target = board_target.lower()

    device_model = str(
        dcentaxe.get("runtimeDeviceModel")
        or dcentaxe.get("buildDeviceModel")
        or data.get("runtimeDeviceModel")
        or data.get("buildDeviceModel")
        or data.get("deviceModel")
        or data.get("model")
        or ""
    ).strip()
    device_model = _canonical_probe_device_model(device_model)

    if board_target and not device_model:
        device_model = _ESP_ROUTE_DEVICE_MODELS.get(board_target, "")

    return board_target, device_model


def _coerce_bitaxe_probe_result(value: object) -> BitaxeProbeResult:
    if isinstance(value, BitaxeProbeResult):
        return value
    if isinstance(value, tuple) and len(value) >= 2:
        return BitaxeProbeResult(bool(value[0]), str(value[1]))
    return BitaxeProbeResult(False, f"invalid-probe-result: {value!r}")


def _looks_like_dcentos_info(data: dict) -> bool:
    """True when an `/api/system/info` payload is a DCENT_OS daemon, not a BitAxe.

    DCENT_OS exposes an AxeOS-compatible `/api/system/info` on purpose (it
    carries `ASICModel`, `axeOSVersion`, `deviceModel`, `version` so pyasic /
    ESP-Miner-ecosystem tools can read it). That makes a DCENT_OS unit collide
    with the BitAxe probe below. DCENT_OS carries DISTINGUISHING markers a real
    ESP-Miner board never emits — check them so a 23 MB DCENT_OS sysupgrade is
    never routed to the 3 MB BitAxe/ESP OTA path:

      * ``firmware == "DCENTos"`` — the literal DCENT_OS daemon banner.
      * a ``dcentSwarm`` object — emitted only by ``dcentrald``.
      * ``deviceModel == "Antminer"`` (or any "Antminer ..." model string) —
        ESP-Miner reports a BitAxe board name, never an Antminer.
      * ``api_version`` paired with ``axeOSVersion`` — the dcentrald REST shape.
    """
    firmware = str(data.get("firmware", "")).strip().lower()
    if firmware == "dcentos":
        return True
    if isinstance(data.get("dcentSwarm"), dict):
        return True
    device_model = str(data.get("deviceModel", "")).strip().lower()
    model = str(data.get("model", "")).strip().lower()
    if device_model == "antminer" or model.startswith("antminer"):
        return True
    # dcentrald pairs the AxeOS-compat `axeOSVersion` with its own
    # `api_version` banner; a real ESP-Miner board exposes neither together.
    if "axeOSVersion" in data and "api_version" in data:
        return True
    return False


async def _probe_bitaxe(ip: str, timeout: float = 3.0) -> BitaxeProbeResult:
    """Probe `http://<ip>/api/system/info`.

    A positive detection requires the response to be JSON, contain
    `ASICModel`, AND at least one of the ESP-Miner hint keys. A bare
    `ASICModel` field on its own is too easy to spoof / collide with
    other dashboards.

    Antminer DCENT_OS exposes an AxeOS-compatible `/api/system/info` (with
    `ASICModel` + `version`) for pyasic/ESP-Miner ecosystem compatibility,
    so it would otherwise false-positive here and route a 23 MB DCENT_OS
    sysupgrade to the 3 MB BitAxe OTA path. We reject DCENT_OS FIRST via
    its distinguishing markers (`firmware=="DCENTos"`, `dcentSwarm`,
    `deviceModel=="Antminer"`) — a real BitAxe emits none of them.

    Network failure, non-JSON, missing keys: returns (False, reason).
    Caller should treat False as "fall through to the regular install
    flow", not as "definitely not a BitAxe".
    """
    try:
        data = await http_get_json(
            f"http://{ip}/api/system/info",
            timeout=timeout,
        )
    except Exception as exc:  # pragma: no cover - defensive
        return BitaxeProbeResult(False, f"probe-error: {exc}")

    if not isinstance(data, dict):
        return BitaxeProbeResult(False, "no-json-response")
    # DCENT_OS marker check MUST precede the BitAxe verdict: a DCENT_OS unit
    # carries ASICModel + version (AxeOS-compat) but is NOT a BitAxe.
    if _looks_like_dcentos_info(data):
        return BitaxeProbeResult(False, "dcentos-not-bitaxe")
    if _BITAXE_INFO_REQUIRED_KEY not in data:
        return BitaxeProbeResult(False, "no-asicmodel-field")
    matched_hints = [k for k in _BITAXE_INFO_HINT_KEYS if k in data]
    if not matched_hints:
        return BitaxeProbeResult(False, "asicmodel-only-no-hints")

    asic_model = str(data.get(_BITAXE_INFO_REQUIRED_KEY, ""))
    board_target, device_model = _extract_bitaxe_probe_metadata(data)
    metadata = []
    if board_target:
        metadata.append(f"boardTarget={board_target}")
    if device_model:
        metadata.append(f"deviceModel={device_model}")
    metadata_text = f", {', '.join(metadata)}" if metadata else ""
    return BitaxeProbeResult(
        True,
        f"dcentos-esp-compatible: ASICModel={asic_model}, hints={matched_hints}{metadata_text}",
        board_target=board_target,
        device_model=device_model,
    )


def _is_bitaxe_target_ip(ip: str, timeout: float = 3.0) -> BitaxeProbeResult:
    """Synchronous wrapper around `_probe_bitaxe` for the install entry point."""
    try:
        return asyncio.run(_probe_bitaxe(ip, timeout))
    except Exception as exc:  # pragma: no cover - defensive
        return BitaxeProbeResult(False, f"probe-wrapper-error: {exc}")


def _route_info_is_esp_ota(route_info) -> bool:
    """Return True when a registry row is the DCENT_OS-for-ESP OTA/USB rail."""
    if route_info is None:
        return False
    return (
        getattr(route_info, "route_class", "") == "esp32_ota_usb"
        or getattr(route_info, "install_method", "") == "esp32_ota_usb"
        or getattr(route_info, "board_family", "") == "esp32-s3"
    )


_ESP_ROUTE_DEVICE_MODELS = {
    "bitaxe-max": "max",
    "bitaxe-ultra": "ultra",
    "bitaxe-supra": "supra",
    "bitaxe-gamma": "gamma",
    "bitaxe-hex-ultra": "hexultra",
    "bitaxe-hex-supra": "suprahex",
    "bitaxe-gamma-duo": "gammaduo",
    "bitaxe-gt": "gammaturbo",
    "bitaxe-touch": "touch",
    "bitaxe-gt-touch": "gt_touch",
    "nerdnos": "nerdnos",
    "nerdaxe": "nerdaxe",
    "nerdaxe-gamma": "nerdaxegamma",
    "nerdqaxe": "nerdqaxe",
    "nerdqaxe-plus": "nerdqaxeplus",
    "nerdqaxe-pp": "nerdqaxepp",
    "nerdoctaxe-plus": "nerdoctaxeplus",
    "nerdoctaxe-gamma": "nerdoctaxegamma",
    "nerdqx": "nerdqx",
    "nerdhaxe-gamma": "nerdhaxegamma",
    "nerdeko": "nerdeko",
}


def _esp_public_target_summary() -> str:
    targets = ", ".join(_ESP_ROUTE_DEVICE_MODELS)
    models = ", ".join(sorted(set(_ESP_ROUTE_DEVICE_MODELS.values())))
    return f"boardTarget in {{{targets}}}; deviceModel in {{{models}}}"


def _esp_route_expected_metadata(route_info) -> tuple[str, str]:
    if not _route_info_is_esp_ota(route_info):
        return "", ""
    board_target = str(getattr(route_info, "board_target", "") or "")
    return board_target, _ESP_ROUTE_DEVICE_MODELS.get(board_target, "")


def _emit_esp_route_input_error(
    console: Console,
    fmt: str,
    *,
    code: str,
    message: str,
    details: dict | None = None,
) -> None:
    """Emit an ESP route-selection error and keep it out of the SSH planner."""
    if fmt == "json":
        print(
            _install_json_envelope(
                success=False,
                mode="esp_route",
                state=INSTALL_STATE_BLOCKED,
                errors=[_json_error(code, message, "input", details=details or {})],
            )
        )
    elif fmt == "csv":
        _print_install_error_csv(
            mode="esp_route",
            state=INSTALL_STATE_BLOCKED,
            code=code,
            message=message,
            phase="input",
        )
    else:
        console.print(f"[red]{message}[/red]")


def _dispatch_install_to_bitaxe_ota(
    args: argparse.Namespace,
    console: Console,
    *,
    fmt: str,
    evidence: str,
    route_id: str | None = None,
    expected_board_target: str = "",
    expected_device_model: str = "",
) -> None:
    """Build an OTA-shaped namespace from install args and run OTA update."""
    targets = getattr(args, "targets", None) or []
    target_label = ", ".join(str(t) for t in targets) or "<no target>"

    if fmt == "table":
        if route_id:
            console.print(
                f"[cyan]DCENT_OS ESP route {route_id} selected for {target_label} "
                f"({evidence}); routing to OTA update flow.[/cyan]"
            )
        else:
            console.print(
                f"[cyan]Bitaxe/DCENT_OS ESP target detected on {target_label} "
                f"({evidence}); routing to OTA update flow.[/cyan]"
            )
    log.info(
        "DCENT_OS ESP install->ota dispatch: "
        f"targets={target_label}, route={route_id or 'auto'}, evidence={evidence}"
    )

    from dcent_toolbox.cli.commands import ota as ota_command

    route_info = find_route_by_id(route_id) if route_id else None
    route_board_target, route_device_model = _esp_route_expected_metadata(route_info)
    expected_board_target = expected_board_target or route_board_target
    expected_device_model = expected_device_model or route_device_model

    ota_args = argparse.Namespace()
    ota_args.targets = list(targets)
    ota_args.accept_ds4432u_risk = getattr(args, "accept_ds4432u_risk", ())
    ota_args.firmware = args.firmware
    ota_args.dry_run = bool(getattr(args, "dry_run", False))
    ota_args.wait = bool(getattr(args, "wait", False))
    ota_args.timeout = 120
    ota_args.output_format = fmt
    ota_args.password = getattr(args, "password", None)
    ota_args.route_id = route_id or ""
    ota_args.expected_board_target = expected_board_target
    ota_args.expected_device_model = expected_device_model
    ota_args.post_install_posture = getattr(args, "post_install_posture", "mining")
    ota_args.accept_unsigned_esp_lab_only = bool(
        getattr(args, "accept_unsigned_esp_lab_only", False)
    )
    if hasattr(args, "yes"):
        ota_args.yes = getattr(args, "yes")
    ota_args.concurrency = getattr(args, "install_concurrency", 5)

    ota_command.run_update(ota_args)


def _maybe_dispatch_bitaxe_to_ota(args: argparse.Namespace, console: Console) -> bool:
    """Detect Bitaxe/DCENT_OS ESP targets and dispatch to `dcent ota update`.

    Returns True if dispatch happened (caller must return immediately).
    Returns False if no dispatch (regular install flow continues).

    Detection rules:
      - An explicit `--route dcentos-esp-...-ota-usb` dispatches directly
        to OTA without probing. Route pinning a non-ESP route disables
        Bitaxe autoroute so the operator's explicit route choice is honored.
      - Otherwise, requires a single target string in `args.targets` that looks like
        a bare IP/hostname (not a CIDR/range/CSV file). Multi-target
        install batches keep the regular flow because OTA dispatch is
        per-IP and the install batch UI is the better UX for those.
      - Requires `args.firmware` to be set (otherwise there's nothing
        to dispatch). Firmware presence is also required by
        `dcent ota update`.
      - The probe runs once. On positive detection, we log + dispatch.
      - On uncertain probes (network error, ambiguous response), we
        emit a debug log and fall through. We never block the regular
        install on probe ambiguity.
    """
    pinned_route = (getattr(args, "route", None) or "").strip()
    pinned_info = find_route_by_id(pinned_route) if pinned_route else None
    if pinned_route:
        if not _route_info_is_esp_ota(pinned_info):
            return False
        fmt = getattr(args, "output_format", "table")
        if not getattr(args, "firmware", None):
            _emit_esp_route_input_error(
                console,
                fmt,
                code="esp_route_requires_firmware",
                message=(
                    f"Route {pinned_route} is a DCENT_OS-for-ESP OTA/USB route; "
                    "provide -f/--firmware with the board update .bin."
                ),
                details={"route_id": pinned_route},
            )
            return True
        targets_for_route = getattr(args, "targets", None) or []
        if not targets_for_route:
            _emit_esp_route_input_error(
                console,
                fmt,
                code="esp_route_requires_target",
                message=(
                    f"Route {pinned_route} is a DCENT_OS-for-ESP OTA/USB route; "
                    "provide at least one target for OTA update."
                ),
                details={"route_id": pinned_route},
            )
            return True
        try:
            _dispatch_install_to_bitaxe_ota(
                args,
                console,
                fmt=fmt,
                evidence="explicit esp32_ota_usb route selection",
                route_id=pinned_route,
            )
        except SystemExit:
            raise
        except Exception as exc:  # pragma: no cover - defensive
            if fmt == "table":
                console.print(f"[red]BitAxe OTA dispatch failed: {exc}[/red]")
                console.print(
                    "[yellow]→ What to do next: keep the .bin next to its "
                    "companion signed manifest, set DCENT_OTA_PUBLIC_KEY_HEX "
                    "to the published key, and check the device still answers "
                    "`dcent info <ip>`; then retry.[/yellow]"
                )
            log.error(f"BitAxe OTA dispatch failed for route {pinned_route}: {exc}")
        return True

    targets = getattr(args, "targets", None) or []
    if len(targets) != 1:
        return False
    raw_target = str(targets[0]).strip()
    if not raw_target:
        return False
    # Only attempt detection on bare IP/hostname targets. CIDR/range/CSV
    # are caught by leading characters or specific punctuation.
    if any(ch in raw_target for ch in ("/", ",")) or raw_target.lower().endswith(".csv"):
        return False
    if not getattr(args, "firmware", None):
        return False

    probe = _coerce_bitaxe_probe_result(_is_bitaxe_target_ip(raw_target))
    if not probe.is_bitaxe:
        log.debug(f"DCENT_OS ESP autoroute: not detected on {raw_target} ({probe.evidence})")
        return False

    fmt = getattr(args, "output_format", "table")
    if probe.board_target and probe.board_target not in _ESP_ROUTE_DEVICE_MODELS:
        _emit_esp_route_input_error(
            console,
            fmt,
            code="unsupported_esp_board_target",
            message=(
                f"Detected DCENT_OS-for-ESP/Bitaxe boardTarget {probe.board_target!r}, "
                "which is not a public install target. Internal/lab targets require "
                f"explicit release promotion; supported public targets are {_esp_public_target_summary()}."
            ),
            details={
                "detected_board_target": probe.board_target,
                "detected_device_model": probe.device_model,
                "supported_board_targets": list(_ESP_ROUTE_DEVICE_MODELS),
                "supported_device_models": sorted(set(_ESP_ROUTE_DEVICE_MODELS.values())),
            },
        )
        return True
    if probe.device_model and probe.device_model not in set(_ESP_ROUTE_DEVICE_MODELS.values()):
        _emit_esp_route_input_error(
            console,
            fmt,
            code="unsupported_esp_device_model",
            message=(
                f"Detected DCENT_OS-for-ESP/Bitaxe deviceModel {probe.device_model!r}, "
                "which is not a public install target. Internal/lab targets require "
                f"explicit release promotion; supported public targets are {_esp_public_target_summary()}."
            ),
            details={
                "detected_board_target": probe.board_target,
                "detected_device_model": probe.device_model,
                "supported_board_targets": list(_ESP_ROUTE_DEVICE_MODELS),
                "supported_device_models": sorted(set(_ESP_ROUTE_DEVICE_MODELS.values())),
            },
        )
        return True
    try:
        _dispatch_install_to_bitaxe_ota(
            args,
            console,
            fmt=fmt,
            evidence=probe.evidence,
            route_id=None,
            expected_board_target=probe.board_target,
            expected_device_model=probe.device_model,
        )
    except SystemExit:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        if fmt == "table":
            console.print(f"[red]BitAxe OTA dispatch failed: {exc}[/red]")
            console.print(
                "[yellow]→ What to do next: keep the .bin next to its "
                "companion signed manifest, set DCENT_OTA_PUBLIC_KEY_HEX to "
                "the published key, and check the device still answers "
                "`dcent info <ip>`; then retry.[/yellow]"
            )
        log.error(f"BitAxe OTA dispatch failed for {raw_target}: {exc}")
        # Don't fall through to the regular install — that would be
        # wrong for a confirmed BitAxe target.
    return True


# ---------------------------------------------------------------------------
# Route registry handlers
# ---------------------------------------------------------------------------


def _emit_unknown_route_error(
    console: Console,
    fmt: str,
    typo: str,
    suggestions: list[str],
) -> None:
    """Emit a structured 'unknown route' error with did-you-mean hints."""
    msg = (
        f"Unknown --route: {typo!r}. Run `dcent install --list-routes` "
        "to see valid keys, or `dcent install --list-routes --explain <ip>` "
        "to see which route matches a target."
    )
    if fmt == "json":
        print(
            _install_json_envelope(
                success=False,
                mode="route_picker",
                state=INSTALL_STATE_BLOCKED,
                errors=[
                    _json_error(
                        "unknown_route",
                        msg,
                        "input",
                        details={
                            "typo": typo,
                            "did_you_mean": list(suggestions),
                            "next_action": (
                                "Run dcent install --list-routes --explain <ip>; "
                                "pin only a listed route_id after reviewing gates."
                            ),
                            "safety_note": (
                                "Route pinning never bypasses --accept-*-lab, "
                                "restore_verified, root SSH, package, or --yes gates."
                            ),
                        },
                    )
                ],
            )
        )
    elif fmt == "csv":
        _print_install_error_csv(
            mode="route_picker",
            state=INSTALL_STATE_BLOCKED,
            code="unknown_route",
            message=msg + (f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""),
            phase="input",
        )
    else:
        console.print(f"[red]{msg}[/red]")
        if suggestions:
            console.print("[yellow]Did you mean:[/yellow]")
            for s in suggestions:
                console.print(f"  [cyan]- {s}[/cyan]")
        console.print(
            "[yellow]Route pinning never bypasses --accept-*-lab, "
            "restore_verified, root SSH, package, or --yes gates.[/yellow]"
        )


def _evidence_gap_block_reason(args: argparse.Namespace, eg_ips: list[str]) -> str | None:
    """Return a refusal reason if the evidence-gap double-gate is NOT satisfied
    for ``eg_ips``, else ``None`` (fully authorized).

    Single source of truth for the ``--accept-evidence-gap-target`` +
    typed-ack + ``--yes`` triad. Used by the probing ``--list-routes
    --explain <ip>`` path so it enforces the SAME operator authorization the
    main install flow requires before contacting an evidence-gap target such
    as `lab unit` (per the DCENT_OS firmware repo § Live-Hardware Safety). The
    reason strings match the main-flow gate verbatim.
    """
    if not bool(getattr(args, "accept_evidence_gap_target", False)):
        return "--accept-evidence-gap-target was not supplied."
    ack_string = (getattr(args, "acknowledge_evidence_gap", None) or "").strip()
    expected_acks = {EVIDENCE_GAP_ACK_TEMPLATE.format(ip=ip) for ip in eg_ips}
    if not ack_string or ack_string not in expected_acks:
        return (
            "--acknowledge-evidence-gap was missing or did not "
            f"match the expected typed-ack string. Required one "
            f"of: {sorted(expected_acks)}."
        )
    if not bool(getattr(args, "yes", False)):
        return "--yes was not supplied (double-ack still requires --yes)."
    return None


def _emit_evidence_gap_block(
    console: Console,
    fmt: str,
    *,
    mode: str,
    targets: list[str],
    reason: str,
) -> None:
    """Emit the fail-closed evidence-gap refusal envelope.

    Used when ``EVIDENCE_GAP_IPS`` contains any target IP and the
    operator did NOT supply both ``--accept-evidence-gap-target`` AND a
    matching ``--acknowledge-evidence-gap "INSTALL EVIDENCE-GAP <ip>"``
    AND ``--yes``. Reports
    ``proof_ladder_state=confirmation_required`` /
    ``proof_scope=evidence_gap_target_blocked`` with NO target contact.

    Note: this gate is ADDITIVE to all existing
    ``--accept-degraded-hardware`` / ``--accept-am2-persistent-lab --i-have-recovery`` /
    ``--accept-vnish-aml-rootfs-window`` / etc. flags — it does NOT
    replace them.
    """
    message = (
        f"Install refused without the evidence-gap double-gate for "
        f"{', '.join(targets)}. {reason} Required flags: "
        f"--accept-evidence-gap-target AND --acknowledge-evidence-gap "
        f'"INSTALL EVIDENCE-GAP <ip>" AND --yes. Single -y/--yes '
        f"alone does NOT clear this gate. No target contact was made."
    )
    if fmt == "json":
        print(
            _install_json_envelope(
                success=False,
                mode=mode,
                state=INSTALL_STATE_CONFIRMATION_REQUIRED,
                proof_scope=PROOF_SCOPE_EVIDENCE_GAP_TARGET_BLOCKED,
                summary={
                    "execution_state": EXECUTION_STATE_NOT_STARTED,
                    "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                    "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                    "attempted": "input validation",
                    "observed": "evidence-gap target IP detected without double-ack",
                    "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                    "next_action": (
                        "Supply --accept-evidence-gap-target AND "
                        '--acknowledge-evidence-gap "INSTALL EVIDENCE-GAP '
                        '<ip>" AND --yes.'
                    ),
                },
                errors=[
                    _json_error(
                        "evidence_gap_target_blocked",
                        message,
                        "input",
                        details={
                            "targets": targets,
                            "required_flags": [
                                "--accept-evidence-gap-target",
                                f'--acknowledge-evidence-gap "{EVIDENCE_GAP_ACK_TEMPLATE.format(ip="<ip>")}"',
                                "--yes",
                            ],
                            "evidence_gap_ips": sorted(EVIDENCE_GAP_IPS),
                        },
                    )
                ],
            )
        )
    elif fmt == "csv":
        _print_install_error_csv(
            mode=mode,
            state=INSTALL_STATE_CONFIRMATION_REQUIRED,
            code="evidence_gap_target_blocked",
            message=message,
            phase="input",
            proof_scope=PROOF_SCOPE_EVIDENCE_GAP_TARGET_BLOCKED,
        )
    else:
        console.print(f"[red]{message}[/red]")


def _emit_xil25_non_fan_install_block(
    console: Console,
    fmt: str,
    *,
    mode: str,
    targets: list[str],
) -> None:
    message = (
        "Install/runtime planning and execution are refused for exact lab unit "
        "unless --confirm-non-fan-install is set. This target's active "
        "incident is fan noise; install is not a fan diagnostic. Use the "
        "May 18 dcentrald --get-fan/--fan-sweep procedure for fan quieting. "
        "No target contact was made."
    )
    if fmt == "json":
        print(
            _install_json_envelope(
                success=False,
                mode=mode,
                state=INSTALL_STATE_BLOCKED,
                errors=[
                    _json_error(
                        "xil25_non_fan_intent_required",
                        message,
                        "input",
                        details={
                            "targets": targets,
                            "required_flag": "--confirm-non-fan-install",
                        },
                    )
                ],
            )
        )
    elif fmt == "csv":
        _print_install_error_csv(
            mode=mode,
            state=INSTALL_STATE_BLOCKED,
            code="xil25_non_fan_intent_required",
            message=message,
            phase="input",
        )
    else:
        console.print(f"[red]{message}[/red]")


def _guided_am2_persistent_requested(args: argparse.Namespace) -> bool:
    return bool(getattr(args, "guided_am2_persistent_beta", False))


def _guided_am2_target_name(value: str) -> str:
    target = (value or "").strip().lower()
    if target == "am2-s19jpro":
        return "am2-s19jpro-zynq"
    return target


def _guided_am2_target_allowed(value: str) -> bool:
    target = _guided_am2_target_name(value)
    if target in GUIDED_AM2_PERSISTENT_TARGETS:
        return True
    return target.startswith("am2-s19j")


def _guided_am2_input_error(
    args: argparse.Namespace,
    miners: list[Miner],
    package: InstallPackage | None,
    *,
    dry_run: bool,
) -> dict[str, object] | None:
    """Validate guided AM2 inputs before proof producers can run."""

    if not _guided_am2_persistent_requested(args):
        return None

    if len(miners) != 1:
        return {
            "code": "guided_am2_single_target_required",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": "Guided AM2 persistent lab mode requires exactly one target.",
            "next_action": "Run one S19j Pro Xilinx miner per guided invocation.",
        }

    if bool(getattr(args, "runtime_only", False)):
        return {
            "code": "guided_am2_runtime_only_conflict",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": "Guided AM2 persistent lab mode cannot be combined with --runtime-only.",
            "next_action": "Remove --runtime-only or use the normal runtime validation path.",
        }

    if package is None:
        return {
            "code": "guided_am2_package_required",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": "Guided AM2 persistent lab mode requires -f/--firmware.",
            "next_action": "Pass the signed S19j Pro Xilinx sysupgrade package with -f.",
        }

    if not (getattr(args, "artifact_dir", None) or "").strip():
        return {
            "code": "guided_am2_artifact_dir_required",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": "Guided AM2 persistent lab mode requires --artifact-dir.",
            "next_action": "Reserve an artifact directory for this exact miner and rerun.",
        }

    manifest = getattr(package, "manifest", None)
    manifest_family = (getattr(manifest, "board_family", "") or "").strip().lower()
    manifest_target = (getattr(manifest, "board_target", "") or "").strip().lower()
    if manifest_family and manifest_family != "am2":
        return {
            "code": "guided_am2_package_family_mismatch",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": (
                "Guided AM2 persistent lab mode requires an am2 package; "
                f"manifest board_family={manifest_family!r}."
            ),
            "next_action": "Use the signed S19j Pro/S19 Pro Xilinx sysupgrade package.",
        }
    if manifest_target and not _guided_am2_target_allowed(manifest_target):
        return {
            "code": "guided_am2_package_target_mismatch",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": (
                "Guided AM2 persistent lab mode requires an S19j Pro/S19 Pro "
                f"AM2 package; manifest board_target={manifest_target!r}."
            ),
            "next_action": "Use the signed S19j Pro/S19 Pro Xilinx sysupgrade package.",
        }

    if bool(getattr(args, "accept_unsigned_package_lab_only", False)):
        return {
            "code": "guided_am2_unsigned_lab_override_refused",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": (
                "Guided AM2 persistent lab mode refuses --accept-unsigned-package-lab-only."
            ),
            "next_action": "Use a signed sysupgrade artifact and remove the lab override.",
        }

    if dry_run:
        return None

    if not bool(getattr(args, "yes", False)):
        return {
            "code": "guided_am2_confirmation_required",
            "state": INSTALL_STATE_CONFIRMATION_REQUIRED,
            "phase": "confirmation",
            "message": (
                "Guided AM2 persistent lab execution requires --yes after "
                "reviewing the dry-run plan."
            ),
            "next_action": "Run with --dry-run/--plan first, then rerun with --yes.",
        }

    if not bool(getattr(args, "accept_am2_persistent_beta", False)):
        return {
            "code": "guided_am2_lab_accept_required",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": (
                "Guided AM2 persistent lab execution requires --accept-am2-persistent-lab."
            ),
            "next_action": (
                "Rerun only after intentionally supplying --accept-am2-persistent-lab."
            ),
        }

    if not bool(getattr(args, "i_have_recovery", False)):
        return {
            "code": "guided_am2_recovery_required",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "input",
            "message": (
                "Guided AM2 persistent lab execution requires --i-have-recovery "
                "after serial/SD recovery is physically staged."
            ),
            "next_action": "Stage serial/SD recovery for this exact miner, then rerun.",
        }

    return None


def _emit_guided_am2_persistent_block(
    console: Console,
    fmt: str,
    *,
    mode: str,
    error: dict[str, object],
) -> None:
    state = str(error.get("state") or INSTALL_STATE_BLOCKED)
    code = str(error.get("code") or "guided_am2_persistent_blocked")
    message = str(error.get("message") or "Guided AM2 persistent lab flow blocked.")
    phase = str(error.get("phase") or "input")
    next_action = str(error.get("next_action") or "Resolve the reported blocker and rerun.")
    proof_scope = str(error.get("proof_scope") or PROOF_SCOPE_NOT_TARGET_CONTACTED)
    execution_state = (
        EXECUTION_STATE_FAILED
        if proof_scope == PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY
        else EXECUTION_STATE_NOT_STARTED
    )
    details = dict(error.get("details") or {})
    details.setdefault("next_action", next_action)
    details.setdefault(
        "safety_note",
        (
            "Guided mode does not auto-satisfy --i-have-recovery, does not "
            "bypass restore_verified, and does not claim automatic rollback."
        ),
    )
    confirmation_state = (
        CONFIRMATION_STATE_REQUIRED
        if state == INSTALL_STATE_CONFIRMATION_REQUIRED
        else CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN
    )
    if fmt == "json":
        print(
            _install_json_envelope(
                success=False,
                mode=mode,
                state=state,
                proof_scope=proof_scope,
                summary={
                    "execution_state": execution_state,
                    "proof_ladder_state": state,
                    "confirmation_state": confirmation_state,
                    "attempted": "guided AM2 persistent lab input/preproof gate",
                    "observed": message,
                    "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
                    "next_action": next_action,
                },
                errors=[_json_error(code, message, phase, details=details)],
            )
        )
    elif fmt == "csv":
        _print_install_error_csv(
            mode=mode,
            state=state,
            code=code,
            message=message,
            phase=phase,
            proof_scope=proof_scope,
            execution_state=execution_state,
        )
    else:
        style = "yellow" if state == INSTALL_STATE_CONFIRMATION_REQUIRED else "red"
        console.print(f"[{style}]{message}[/{style}]")
        console.print(f"[yellow]Next: {next_action}[/yellow]")


async def _run_guided_am2_persistent_preproof(
    args: argparse.Namespace,
    miner: Miner,
    package: InstallPackage,
    *,
    artifact_dir: Path,
    password: str,
    console: Console,
    fmt: str,
) -> dict[str, object]:
    """Capture AM2 guided proof artifacts, then let normal install planning run.

    This is intentionally a producer, not an alternate installer. It refuses
    hardware/identity preflight blockers, captures read-only baseline and
    full-NAND evidence, produces the existing guarded restore-action proof
    against the exact immutable package archive, and returns. The caller then
    falls through to normal create_install_plan/execute_install.
    """

    pre_plan = await create_install_plan(
        miner,
        package,
        password,
        artifact_dir=str(artifact_dir),
        accept_degraded_hardware=getattr(args, "accept_degraded_hardware", False),
        accept_am2_persistent_beta=True,
        am2_recovery_staged=True,
        accept_unsigned_package_lab_only=False,
        route_id_override=getattr(args, "route", None) or None,
    )

    preflight_blockers = [
        f"{check.label}: {check.detail}"
        for check in pre_plan.checks
        if check.severity == Severity.BLOCKER
    ]
    if preflight_blockers:
        return {
            "success": False,
            "code": "guided_am2_preflight_blocked",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preflight",
            "message": (
                "Guided AM2 persistent lab preproof refused before evidence "
                "capture because hardware/identity preflight has blockers."
            ),
            "next_action": "Resolve hardware/identity blockers before rerunning.",
            "details": {"blockers": preflight_blockers},
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        }

    if pre_plan.board_family != "am2" or not _guided_am2_target_allowed(pre_plan.board_target):
        return {
            "success": False,
            "code": "guided_am2_target_mismatch",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preflight",
            "message": (
                "Guided AM2 persistent lab preproof refused: detected target "
                f"{pre_plan.board_family}/{pre_plan.board_target}, expected "
                "am2 S19j Pro/S19 Pro Xilinx."
            ),
            "next_action": "Stop; use the route for the detected board instead.",
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        }

    if "root-ssh" not in pre_plan.available_capabilities:
        return {
            "success": False,
            "code": "guided_am2_root_ssh_required",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preflight",
            "message": "Guided AM2 persistent lab preproof requires root SSH.",
            "next_action": "Enable root SSH or run the documented unlock/recovery path first.",
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        }

    try:
        package_archive = package.verified_source_archive_bytes()
    except (AttributeError, TypeError, ValueError) as exc:
        return {
            "success": False,
            "code": "guided_am2_package_identity_invalid",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preflight",
            "message": (
                "Guided AM2 persistent lab preproof requires the immutable "
                f"source sysupgrade archive: {exc}."
            ),
            "next_action": "Reload the original typed sysupgrade tar package.",
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        }
    package_sha256 = package.source_archive_sha256

    if fmt == "table":
        console.print("[bold yellow]Guided AM2 persistent lab preproof[/bold yellow]")
        console.print("  Capturing baseline evidence and full-NAND backup/readback.")
        console.print("  Producing restore-action proof for the selected package payload.")
        console.print("  No reboot is sent by the preproof step.")

    baseline = await capture_am2_lab_evidence(
        miner,
        artifact_dir,
        password=password or None,
        phase="baseline",
    )
    if not baseline:
        return {
            "success": False,
            "code": "guided_am2_baseline_failed",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preproof",
            "message": "AM2 baseline evidence capture failed.",
            "next_action": "Review SSH credentials/connectivity and rerun.",
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        }

    full_nand = await capture_am2_full_nand_backup(
        miner,
        artifact_dir,
        password=password or None,
    )
    if not full_nand or full_nand.get("readback_verified") is not True:
        return {
            "success": False,
            "code": "guided_am2_full_nand_failed",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preproof",
            "message": "AM2 full-NAND backup/readback did not verify.",
            "next_action": (
                "Do not continue to persistent install; fix backup/readback "
                "evidence for mtd4, mtd7, and mtd8."
            ),
            "details": {"full_nand": full_nand or {}},
            "proof_scope": PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
        }

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            "wb",
            prefix="dcent-guided-am2-sysupgrade-",
            suffix=".tar",
            delete=False,
        ) as tmp:
            tmp.write(package_archive)
            tmp_path = Path(tmp.name)

        restore_action = await capture_am2_restore_action_proof(
            miner,
            artifact_dir,
            tmp_path,
            password=password or None,
            allow_unsigned_lab=False,
        )
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass

    proof = (restore_action or {}).get("restore_action_proof") or {}
    artifact_state, artifact_guidance = inspect_am2_artifact_state(
        miner,
        artifact_dir,
        expected_package_sha256=package_sha256,
    )
    if proof.get("verified") is not True or artifact_state != "restore_verified":
        return {
            "success": False,
            "code": "guided_am2_restore_action_not_verified",
            "state": INSTALL_STATE_BLOCKED,
            "phase": "preproof",
            "message": (
                "AM2 restore-action proof did not close restore_verified for the selected package."
            ),
            "next_action": (
                "Complete rollback + restore-verify evidence for this exact "
                "miner, then rerun guided mode."
            ),
            "details": {
                "artifact_state": artifact_state,
                "artifact_guidance": artifact_guidance,
                "restore_action_proof": proof,
            },
            "proof_scope": PROOF_SCOPE_EXECUTION_ATTEMPTED_ONLY,
        }

    if fmt == "table":
        console.print(
            f"[green]{miner.ip}: guided AM2 preproof produced restore_verified evidence[/green]"
        )
        console.print(f"  Artifacts: {artifact_dir}")
        console.print(f"  Package SHA256: {package_sha256}")

    return {
        "success": True,
        "artifact_state": artifact_state,
        "artifact_guidance": artifact_guidance,
        "artifact_dir": str(artifact_dir),
        "package_sha256": package_sha256,
    }


def _handle_list_routes(args: argparse.Namespace, console: Console, fmt: str) -> None:
    """`dcent install --list-routes [--explain <ip>]`.

    Listing alone is local-only. ``--explain <ip>`` gathers read-only target
    state unless a pre-contact protected-target gate has already refused it.
    """
    routes = list_routes()
    explain_ip = getattr(args, "explain", None) or ""

    # Per-route match-reasons keyed by route_id (only populated when
    # --explain <ip> is supplied AND state gathering succeeds).
    reasons: dict[str, str] = {}
    explain_meta: dict = {}
    if explain_ip:
        reasons, explain_meta = _compute_route_explain_reasons(
            explain_ip, getattr(args, "password", None) or ""
        )

    if fmt == "json":
        payload = {
            "success": True,
            "mode": "route_registry",
            "explain_ip": explain_ip,
            "routes": [
                {
                    **r.to_dict(),
                    "match_reason": reasons.get(r.route_id, ""),
                }
                for r in routes
            ],
        }
        if explain_meta:
            payload["explain"] = explain_meta
        print(json.dumps(payload, indent=2))
        return

    wide = getattr(args, "wide", False)

    if fmt == "csv":
        # Use the registry's CSV renderer; append a match-reason column
        # when --explain was supplied. CSV stays full fidelity (wide ignored).
        rendered = render_route_table(routes, fmt="csv")
        if explain_ip:
            lines = rendered.splitlines()
            lines[0] = lines[0] + ",match_reason"
            for i, r in enumerate(routes, 1):
                # CSV-escape the reason (comma / quote safety).
                buf = io.StringIO()
                csv.writer(buf).writerow([reasons.get(r.route_id, "")])
                rendered_reason = buf.getvalue().rstrip("\r\n")
                lines[i] = lines[i] + "," + rendered_reason
            rendered = "\n".join(lines)
        print(rendered)
        return

    if fmt == "md":
        rendered = render_route_table(routes, fmt="md")
        if explain_ip:
            # Append a match-reason column to the markdown table.
            lines = rendered.splitlines()
            lines[0] = lines[0].rstrip("|") + "| match_reason |"
            lines[1] = lines[1].rstrip("|") + "| --- |"
            for i, r in enumerate(routes, 2):
                if i < len(lines):
                    lines[i] = lines[i].rstrip("|") + f"| {reasons.get(r.route_id, '')} |"
            rendered = "\n".join(lines)
        print(rendered)
        return

    # Default: rich table. Compact decision columns by default so
    # class/outcome/proof_scope stay readable; --wide restores the full set
    # (source/family/method). JSON/CSV/MD above keep full fidelity.
    table = Table(
        title=(
            f"Install route registry ({len(routes)} routes)"
            + (f" — explain {explain_ip}" if explain_ip else "")
        ),
        show_lines=False,
    )
    _COLUMN_STYLES = {
        "route_id": {"style": "cyan", "no_wrap": True},
        "class": {"style": "magenta"},
        "source": {"style": "white"},
        "family": {"style": "white"},
        "target": {"style": "white"},
        "outcome": {"style": "green"},
            "install_state": {"style": "yellow"},
            "availability": {"style": "cyan"},
            "maturity": {"style": "yellow"},
            "proof_scope": {"style": "yellow"},
        "method": {"style": "white"},
    }
    columns = route_table_columns(wide)
    for column in columns:
        table.add_column(column, **_COLUMN_STYLES[column])
    if explain_ip:
        table.add_column("match_reason", style="yellow")
    for r in routes:
        cells = [route_cell(r, column) for column in columns]
        if explain_ip:
            cells.append(reasons.get(r.route_id, ""))
        table.add_row(*cells)
    console.print(table)
    if not wide:
        console.print(
            "[dim]Compact view - source/family/method hidden. "
            "Add --wide for all columns; --format json|csv for full fidelity.[/dim]"
        )
    console.print(
        "[dim]Route classes: persistent_supported can execute after gates; "
        "runtime_only is non-destructive validation; rootfs_window_lab and "
        "guarded_lab require restore_verified/exact-target evidence; "
        "sd_first_recovery means physical SD media, not a NAND writer; "
        "evidence_gap (and evidence_gap_lab) is not executable.[/dim]"
    )
    if explain_ip and explain_meta.get("error"):
        console.print(f"[yellow]Explain note: {explain_meta['error']}[/yellow]")


def _compute_route_explain_reasons(ip: str, password: str) -> tuple[dict[str, str], dict]:
    """Gather miner state for ``ip`` and tag every route with a reason.

    Returns (route_id → reason, meta_dict). When SSH/state gathering
    fails the meta_dict carries an explanatory ``error`` field and the
    reasons map is empty — the caller renders an empty match_reason
    column in that case.
    """
    from dcent_toolbox.tui.install import (
        RouteContext,
        classify_routes,
    )

    reasons: dict[str, str] = {}
    meta: dict = {"explain_ip": ip}

    miner = Miner(ip=ip)
    try:
        asyncio.run(detect_firmware(miner, password=password or None))
    except Exception as exc:  # noqa: BLE001
        meta["error"] = f"detect_firmware failed: {exc}"
        return reasons, meta

    # Build a best-effort plan WITHOUT writing — create_install_plan is
    # already read-only reconnaissance.
    try:
        plan = asyncio.run(create_install_plan(miner, package=None, password=password))
    except Exception as exc:  # noqa: BLE001
        meta["error"] = f"create_install_plan failed: {exc}"
        return reasons, meta

    meta["board_family"] = plan.board_family
    meta["board_target"] = plan.board_target
    meta["source_firmware"] = plan.source_firmware
    meta["planner_outcome"] = plan.planner_outcome
    meta["matched_route_id"] = plan.route_id

    # 1) The planner's own auto-pick: that route gets "matched (auto-picked)".
    for r in list_routes():
        if r.route_id == plan.route_id:
            reasons[r.route_id] = (
                f"matched (auto-picked): firmware={plan.source_firmware} + "
                f"family={plan.board_family} + target={plan.board_target}"
            )
            break

    # 2) Per-fact loop: explain why each route did / didn't match this
    # target.
    canonical_target = (plan.board_target or "").lower()
    for r in list_routes():
        if r.route_id in reasons:
            continue
        if r.source_firmware != plan.source_firmware:
            reasons[r.route_id] = (
                f"skipped: source_firmware={r.source_firmware} != detected="
                f"{plan.source_firmware or 'unknown'}"
            )
            continue
        if r.board_target.lower() != canonical_target:
            reasons[r.route_id] = (
                f"skipped: board_target={r.board_target} != detected={plan.board_target}"
            )
            continue
        # Same firmware + target but planner picked another route.
        reasons[r.route_id] = (
            f"eligible by firmware+target: outcome={r.planner_outcome}; not auto-picked"
        )

    # 3) Layer the TUI classifier's per-family RoutePlan match_reason on
    # top for the family that matched. This adds the "lab/safe/salvage"
    # context the registry rows don't carry.
    try:
        family = _classifier_family(plan.board_family, plan.board_target)
        if family:
            ctx = RouteContext(
                firmware_type=(plan.source_firmware or "").lower(),
                family=family,
                host=ip,
                has_root_ssh="root-ssh" in plan.available_capabilities,
                artifact_state=plan.artifact_state or "",
            )
            classifier_plans = classify_routes(ctx)
            # Hint by route_key — but registry route_ids carry the
            # planner key names directly, so we just look for substring
            # match.
            for cplan in classifier_plans:
                for r in list_routes():
                    if cplan.route_key in r.route_id and reasons.get(r.route_id, "").startswith(
                        "eligible"
                    ):
                        reasons[r.route_id] = cplan.match_reason
    except Exception as exc:  # noqa: BLE001
        meta["classifier_warning"] = str(exc)

    return reasons, meta


def _classifier_family(board_family: str, board_target: str) -> str:
    """Map planner board_family + board_target to TUI classifier family."""
    bf = (board_family or "").lower()
    bt = (board_target or "").lower()
    if bf == "am1":
        return "am1-s9"
    if bf == "am2":
        if "s17" in bt:
            return "am2-s17"
        if "s19jpro" in bt or "s19j" in bt:
            return "am2-s19jpro"
        if "s19pro" in bt:
            return "am2-s19pro"
        if "s19" in bt:
            return "am2-s19"
        return "am2-s17"
    if bf == "amlogic":
        if "s19jproplus" in bt:
            return "am3-aml-s19jproplus"
        if "s19jxp" in bt:
            return "am3-aml-s19jxp"
        if "s19xp" in bt:
            return "am3-aml-s19xp"
        if "s19j" in bt or "s19jpro" in bt:
            return "am3-aml-s19jpro"
        if "s19k" in bt:
            return "am3-aml-s19kpro"
        if "s21pro" in bt:
            return "am3-aml-s21pro"
        if "s21xp" in bt:
            return "am3-aml-s21xp"
        if "s21" in bt:
            return "am3-aml-s21"
        if "t21" in bt:
            return "am3-aml-t21"
        return ""
    if bf == "am3-bb":
        return "am3-bb-s19jpro"
    if bf == "cv1835":
        return "cv1835-s19jpro"
    return ""


def _handle_route_explain_only(
    args: argparse.Namespace,
    console: Console,
    fmt: str,
) -> None:
    """`dcent install --route <key> --explain-only` — print the route's
    gates / transports / proof refs without contacting any target.
    """
    pinned = getattr(args, "route", None) or ""
    info = find_route_by_id(pinned)
    if info is None:
        suggestions = suggest_similar_route_ids(pinned, limit=3)
        _emit_unknown_route_error(console, fmt, pinned, suggestions)
        sys.exit(2)

    if fmt == "json":
        envelope: dict[str, object] = {
            "success": True,
            "mode": "route_explain_only",
            "route": info.to_dict(),
            "execution_allowed": False,
        }
        from dcent_toolbox.core.s19k_honesty import (
            TRACK1_CANONICAL_ROUTE,
            TRACK2_CANONICAL_ROUTE,
            is_s19k_board_target,
            plan_s19k_aml_dcentos_install,
        )

        if is_s19k_board_target(info.board_target) or info.route_id in {
            TRACK1_CANONICAL_ROUTE,
            TRACK2_CANONICAL_ROUTE,
        }:
            from dcent_toolbox.core.device_capabilities import (
                build_capability_profile,
                observations_from_mapping,
            )

            fw = "braiinsos" if info.route_id == TRACK1_CANONICAL_ROUTE else "stock"
            obs = observations_from_mapping(
                {
                    "ip": "<miner-ip>",
                    "model": "Antminer S19k Pro",
                    "board_target": "amlogic-s19k",
                    "board_family": "amlogic",
                    "firmware": fw,
                    "network_reachable": True,
                }
            )
            envelope["s19k_aml_install"] = plan_s19k_aml_dcentos_install(
                obs, profile=build_capability_profile(obs)
            ).to_dict()
        print(json.dumps(envelope, indent=2))
        return

    if fmt == "csv":
        # Minimal CSV: one row per (key, value).
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["field", "value"])
        for k, v in info.to_dict().items():
            if isinstance(v, list):
                v = "|".join(v)
            w.writerow([k, v])
        print(buf.getvalue().rstrip("\r\n"))
        return

    panel_lines = [
        f"[bold cyan]Route:[/bold cyan] {info.route_id}",
        f"[bold]Source firmware:[/bold] {info.source_firmware}",
        f"[bold]Board family:[/bold] {info.board_family}",
        f"[bold]Board target:[/bold] {info.board_target}",
        f"[bold]Planner outcome:[/bold] {info.planner_outcome}",
        f"[bold]Install method:[/bold] {info.install_method or '-'}",
        f"[bold]Proof scope:[/bold] {info.proof_scope}",
    ]
    if info.product_family:
        panel_lines.append(f"[bold]Product family:[/bold] {info.product_family}")
    consent = info.to_dict()["mining_consent_review"]
    if consent:
        panel_lines.append(f"If the running image reports a crash-cut gap: {consent['warning']}")
        panel_lines.append("Review its binding with dcent fleet rail --device <ip> --dry-run "
                           f"before choosing {consent['flag']}.")
    if info.required_capabilities:
        panel_lines.append(
            "[bold]Required capabilities (gates):[/bold] " + ", ".join(info.required_capabilities)
        )
    if info.transports:
        panel_lines.append("[bold]Transports:[/bold] " + ", ".join(info.transports))
    if info.local_inputs:
        panel_lines.append("[bold]Local inputs:[/bold] " + ", ".join(info.local_inputs))
    if info.bundled_dependencies:
        panel_lines.append(
            "[bold]Bundled dependencies:[/bold] " + ", ".join(info.bundled_dependencies)
        )
    if info.proof:
        panel_lines.append("[bold]Proof refs:[/bold] " + ", ".join(info.proof))
    if info.notes:
        panel_lines.append("")
        panel_lines.append("[dim]" + info.notes + "[/dim]")
    panel_lines.append("")
    panel_lines.append("[bold]Route class:[/bold] " + info.route_class)
    panel_lines.append("[bold]Route choice:[/bold] " + info.route_choice_guidance)
    panel_lines.append("[bold]Recovery first step:[/bold] " + info.recovery_first_step)
    panel_lines.append("[bold]Artifact/device guidance:[/bold] " + info.artifact_guidance)
    console.print(
        Panel(
            "\n".join(panel_lines),
            title=f"--explain-only: {info.route_id}",
            border_style="cyan",
        )
    )


def _handle_simple_plan(args: argparse.Namespace, console: Console, fmt: str) -> None:
    """`dcent install --simple` — capability profile + plain-language plan.

    Local-only, contacts no device. Accepts ``--board`` and/or ``--from-facts``.
    Model-only facts that still fit more than one control-board family stay
    ambiguous instead of guessing.
    """
    from dataclasses import replace

    from dcent_toolbox.core.device_capabilities import (
        build_capability_profile,
        load_observations_from_path,
        observations_from_mapping,
    )

    board = (getattr(args, "board", None) or "").strip()
    facts_path = (getattr(args, "from_facts", None) or "").strip()
    if not board and not facts_path:
        msg = (
            "Add --board <target> (e.g. am1-s9, am2-s19jpro-zynq) or "
            "--from-facts <file.json>. Run `dcent install --list-routes` "
            "to see valid targets."
        )
        if fmt == "json":
            print(json.dumps({"error": "missing_board", "message": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        if facts_path:
            obs = load_observations_from_path(facts_path)
        else:
            obs = observations_from_mapping({"board_target": board})
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        msg = f"Could not read --from-facts: {exc}"
        if fmt == "json":
            print(json.dumps({"error": "invalid_facts", "message": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    if board:
        obs = replace(obs, board_target=board)
    if getattr(args, "assume_offline", False):
        obs = replace(obs, network_reachable=False)

    profile = build_capability_profile(obs)
    from dcent_toolbox.core.prepare_access import plan_access_preparation

    prepare = plan_access_preparation(obs, profile=profile)
    from dcent_toolbox.core.artifact_fetch import build_artifact_stage
    from dcent_toolbox.core.install_ux import build_homer_plan

    stage = build_artifact_stage(obs, profile=profile)
    from dcent_toolbox.core.stock_s19_first_install import plan_stock_s19_first_install

    first_install = plan_stock_s19_first_install(obs, profile=profile)
    from dcent_toolbox.core.packaging_readiness import assess_packaging_readiness

    packaging = assess_packaging_readiness()
    from dcent_toolbox.core.verify_admission import plan_verify_admission

    verify = plan_verify_admission(obs, profile=profile, first_install=first_install.to_dict())
    from dcent_toolbox.core.first_install_readiness import plan_first_install_readiness

    readiness = plan_first_install_readiness(
        obs,
        profile=profile,
        prepare=prepare,
        artifact=stage,
        first_install=first_install,
        verify=verify,
    )
    from dcent_toolbox.core.unlock_rehearsal import plan_unlock_rehearsal

    rehearsal = plan_unlock_rehearsal(obs, profile=profile, prepare=prepare)
    artifact = stage.locate
    plan = profile.homer
    if profile.board_target:
        plan = build_homer_plan(
            profile.board_target,
            network_reachable=obs.network_reachable,
            signed_artifact_available=(artifact.status == "found" and stage.inspect.inspect_ok),
            expected_filenames=artifact.expected_filenames,
            artifact_status=artifact.status,
            artifact_present=stage.inspect.present,
            artifact_inspected=stage.inspect.inspected,
            artifact_inspect_ok=stage.inspect.inspect_ok,
            fetch_status=stage.fetch.status,
            firmware=profile.firmware,
        )
    if fmt == "json":
        payload = (
            plan.to_dict()
            if plan is not None
            else {
                "board_target": profile.board_target,
                "human_label": profile.model,
                "headline": profile.headline,
                "recommended_method": profile.install.get("recommended_method"),
                "recommended_method_display": profile.install.get("recommended_method_display", ""),
                "recommended_confidence": profile.install.get("recommended_confidence", ""),
                "method_options": {},
                "steps": [],
                "risk_warning": "",
                "rollback_note": "",
                "next_action": profile.next_action_display,
                "sd_instructions": [],
            }
        )
        payload["capability"] = profile.to_dict()
        payload["prepare"] = prepare.to_dict()
        payload["artifact"] = stage.to_dict()
        payload["first_install"] = first_install.to_dict()
        payload["packaging"] = packaging.to_dict()
        payload["verify"] = verify.to_dict()
        payload["readiness"] = readiness.to_dict()
        payload["unlock_rehearsal"] = rehearsal.to_dict()
        from dcent_toolbox.core.s19k_honesty import (
            is_s19k_board_target,
            is_s19k_model_token,
            plan_s19k_aml_dcentos_install,
        )

        if is_s19k_board_target(profile.board_target) or is_s19k_model_token(obs.model):
            payload["s19k_aml_install"] = plan_s19k_aml_dcentos_install(
                obs, profile=profile
            ).to_dict()
        print(json.dumps(payload, indent=2))
        return
    if fmt == "csv":
        import csv as _csv
        import io as _io

        buf = _io.StringIO()
        w = _csv.writer(buf)
        w.writerow(["number", "title", "status", "detail"])
        if plan is not None:
            for s in plan.steps:
                w.writerow([s.number, s.title, s.status, s.detail])
        else:
            w.writerow([0, "identify", profile.status, profile.headline])
        sys.stdout.write(buf.getvalue())
        return
    console.print(f"Status: {profile.status} ({profile.confidence} confidence)")
    if profile.board_target:
        identity = profile.board_target
        if profile.asic:
            identity = f"{identity} · {profile.asic}"
        console.print(f"Identity: {identity}")
    if profile.candidate_board_families and profile.status == "ambiguous":
        console.print("Candidate control boards: " + ", ".join(profile.candidate_board_families))
    if plan is not None:
        for line in plan.render_lines():
            console.print(line)
        console.print("")
        console.print(f"Artifact: {artifact.status} · {artifact.board_target or '(none)'}")
        console.print(artifact.reason)
        if artifact.expected_filenames:
            console.print("Expected signed package:")
            for name in artifact.expected_filenames:
                console.print(f"  · {name}")
        if artifact.matches:
            console.print("Found (filename match, not a signature):")
            for match in artifact.matches:
                console.print(f"  · {match.get('path', '')}")
        if artifact.next_action:
            console.print(f"Artifact next: {artifact.next_action}")
        console.print(
            f"Inspect: {stage.inspect.status} · present={stage.inspect.present} "
            f"ok={stage.inspect.inspect_ok}"
        )
        console.print(
            f"Fetch: {stage.fetch.status} · url={stage.fetch.url or '(none)'} "
            f"download={stage.fetch.download}"
        )
        console.print(
            f"Packaging: {packaging.status} · "
            f"python_required={packaging.python_runtime_required} · "
            f"downloadable={packaging.customer_downloadable}"
        )
        console.print(
            f"First-install: {first_install.status} · "
            f"sku={first_install.sku_class or '(none)'} · "
            f"stock_route={first_install.stock_route_id or first_install.route_id or '(none)'} · "
            f"capsule={not first_install.no_customer_stock_capsule}"
        )
        console.print(
            f"Verify: {verify.status} · "
            f"mining_proof_allowed={verify.mining_proof_allowed} · "
            f"floor={verify.yield_floor_status}"
        )
        console.print(
            f"Readiness: {readiness.status} · "
            f"plan={readiness.ready_for_plan} · "
            f"write={readiness.write_allowed} · "
            f"ed25519={readiness.ed25519_verified}"
        )
        console.print(
            f"Unlock rehearsal: {rehearsal.status} · "
            f"method={rehearsal.method or '(none)'} · "
            f"uploaded={rehearsal.uploaded}"
        )
        return
    console.print(profile.headline)
    if profile.required_next_observations:
        console.print("Still needed:")
        for item in profile.required_next_observations:
            console.print(f"  · {item}")
    if profile.next_action_display:
        console.print(f"Next: {profile.next_action_display}")


def _load_validated_install_package(
    path: str, console: Console, fmt: str, *, release_board_target: str | None = None,
) -> tuple[InstallPackage | None, bool]:
    """Load and validate an install artifact before target-side activity.

    Returns ``(package, failed)`` so callers cannot confuse a blocked load with
    an intentionally absent package. Typed noninstallable artifacts receive a
    distinct error code instead of falling into a rootfs parser or traceback.
    """

    if fmt == "table":
        console.print(f"\n[bold]Loading firmware package:[/bold] {path}")
    try:
        if release_board_target is not None:
            if not path:
                raise ValueError("--release-board-target requires --firmware")
            package = InstallPackage.load(path, release_board_target=release_board_target)
        else:
            package = InstallPackage.load(path)
    except (
        ArtifactInspectionError,
        NonInstallableArtifactError,
        FileNotFoundError,
        ValueError,
        tarfile.TarError,
        OSError,
    ) as exc:
        noninstallable = isinstance(exc, NonInstallableArtifactError)
        code = "artifact_not_installable" if noninstallable else "package_load_failed"
        message = (
            f"Artifact is not installable: {exc}"
            if noninstallable
            else f"Failed to load package: {exc}"
        )
        if fmt == "json":
            print(
                _install_json_envelope(
                    success=False,
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    errors=[_json_error(code, message, "input", details={
                        "failed_check": str(exc), "archive_sha256": getattr(exc, "archive_sha256", None),
                        "requested_board": release_board_target, "observed_target": None,
                        "route": "local-package-intake",
                    })],
                )
            )
        elif fmt == "csv":
            _print_install_error_csv(
                mode="plan",
                state=INSTALL_STATE_BLOCKED,
                code=code,
                message=message,
                phase="input",
            )
        else:
            console.print(f"[red]{message}[/red]")
        return None, True

    errors = package.validate()
    if errors:
        if fmt == "json":
            print(
                _install_json_envelope(
                    success=False,
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    summary={"route": "local-package-intake", "observed_target": None,
                             "expected_board": package.manifest.board_target,
                             "archive_sha256": package.source_archive_sha256 or None,
                             "rootfs_sha256": package.rootfs_sha256, "signature": package.signature_status},
                    errors=[
                        _json_error(
                            "package_validation_failed",
                            "Package validation failed",
                            "input",
                            details=errors,
                        )
                    ],
                )
            )
        elif fmt == "csv":
            _print_install_error_csv(
                mode="plan",
                state=INSTALL_STATE_BLOCKED,
                code="package_validation_failed",
                message="Package validation failed",
                phase="input",
            )
        else:
            console.print(
                "[red]Package validation failed: the firmware file cannot be "
                "used as-is.[/red]"
            )
            for error in errors:
                console.print(f"  [red]- {error}[/red]")
            console.print(
                "[yellow]→ What to do next: inspect the file with `dcent "
                "package inspect <path>` and fix or re-download the artifact "
                "before any install, OTA or flash. Nothing was changed on "
                "any device.[/yellow]"
            )
        return None, True
    return package, False


def _apply_accept_risk_aliases(args: argparse.Namespace) -> None:
    """``--accept-risk`` is the one generic maturity acknowledgement.

    It implies the older route-specific maturity acknowledgements (the same
    set beta enrollment fills). Physical-recovery preconditions such as
    ``--i-have-recovery`` and hardware-safety overrides are NOT implied.
    """
    if not getattr(args, "accept_risk", False):
        return
    for name in ("accept_am2_persistent_beta", "accept_vnish_aml_rootfs_window"):
        if hasattr(args, name):
            setattr(args, name, True)


def _risk_pending_plans(
    plans: list[tuple[Miner, InstallPlan]],
) -> list[tuple[Miner, InstallPlan]]:
    from dcent_toolbox.core.installer import plan_risk_ack_pending

    return [(miner, plan) for miner, plan in plans if plan_risk_ack_pending(plan)]


def _resolve_plan_risk_acknowledgements(
    console: Console,
    fmt: str,
    plans: list[tuple[Miner, InstallPlan]],
    *,
    dry_run: bool,
    interactive: bool | None = None,
) -> None:
    """Warn + acknowledge step for maturity-tier plans (policy 2026-10-06).

    Plans planned with ``--accept-risk`` arrive already acknowledged. For the
    rest, an interactive table session is shown the warning and asked to type
    ``yes``; otherwise the plan keeps its single acknowledgement blocker whose
    text names ``--accept-risk``. Machine-readable output never prompts.
    """
    from dcent_toolbox.core.install_risk import (
        ACK_METHOD_PROMPT,
        RISK_ACK_BLOCKER_PREFIX,
        resolve_acknowledgement,
        stdin_is_interactive,
    )
    from dcent_toolbox.core.installer import acknowledge_plan_risk

    pending = _risk_pending_plans(plans)
    if not pending or fmt != "table" or dry_run:
        return
    if interactive is None:
        interactive = stdin_is_interactive()
    if not interactive:
        return
    for miner, plan in pending:
        other_blockers = [
            blocker
            for blocker in plan.blockers
            if not blocker.startswith(RISK_ACK_BLOCKER_PREFIX)
        ]
        if other_blockers:
            # Acknowledging would not unblock this plan; do not ask.
            continue
        console.print(f"\n[bold yellow]{miner.ip}: maturity-tier warning[/bold yellow]")
        resolved = resolve_acknowledgement(
            plan.risk_warning,
            accept_risk=False,
            interactive=True,
            prompt=console.input,
            emit=lambda line: console.print(f"[yellow]{line}[/yellow]"),
        )
        if resolved.acknowledged:
            acknowledge_plan_risk(plan, ACK_METHOD_PROMPT)
            console.print(f"[green]{miner.ip}: risk acknowledged; continuing.[/green]")
        else:
            console.print(
                f"[yellow]{miner.ip}: not acknowledged — re-run with --accept-risk "
                "to proceed non-interactively.[/yellow]"
            )


def _risk_acknowledgement_json_error(
    plans: list[tuple[Miner, InstallPlan]],
) -> dict[str, object] | None:
    pending = _risk_pending_plans(plans)
    if not pending:
        return None
    return _json_error(
        "risk_acknowledgement_required",
        "One or more targets are Lab preview / Developer preview tier. Review "
        "each plan's risk_warning, then re-run with --accept-risk to proceed.",
        "risk_acknowledgement",
        details={
            "flag": "--accept-risk",
            "targets": [miner.ip for miner, _ in pending],
            "tiers": {
                miner.ip: plan.risk_warning.tier_label for miner, plan in pending
            },
        },
    )


def run(args: argparse.Namespace) -> None:
    from dcent_toolbox.core.beta_enrollment import apply_enrollment
    apply_enrollment(args)
    if getattr(args, "reviewed_risks", None) is None:
        _apply_accept_risk_aliases(args)
    console = Console()
    fmt = getattr(args, "output_format", "table")
    confirm_non_fan_install = getattr(args, "confirm_non_fan_install", False)

    # ─── local-environment preflight (C12 install UX) ─────────────────────
    # Cheap, offline, read-only: if the operator's own computer is missing
    # something an install needs (old Python, no SSH library), say it in
    # plain language up front instead of letting it surface as a traceback
    # mid-install. FIX rows are advisory here — the install pipeline's own
    # gates remain the authority.
    if fmt == "table" and not getattr(args, "quiet", False):
        try:
            from dcent_toolbox.core.install_preflight import (
                PreflightStatus,
                check_python_version,
                check_ssh_transport,
            )

            for _check in (check_python_version(), check_ssh_transport()):
                if _check.status == PreflightStatus.FIX:
                    console.print(
                        f"[red]{_check.name}: {_check.summary}[/red]\n"
                        f"[yellow]→ {_check.guidance}[/yellow]"
                    )
        except Exception:  # noqa: BLE001 — advisory only, never block install
            pass

    if getattr(args, "first_install_capsule", None):
        from dcent_toolbox.cli.commands.am2_install_entry import run_am2_capsule_install
        capsule_targets = list(getattr(args, "targets", None) or [])
        if "203.0.113.25" in capsule_targets and not confirm_non_fan_install:
            _emit_xil25_non_fan_install_block(console, fmt, mode="am2_first_install", targets=capsule_targets)
            return
        if any(target in EVIDENCE_GAP_IPS for target in capsule_targets):
            reason = _evidence_gap_block_reason(args, capsule_targets)
            if reason is not None:
                _emit_evidence_gap_block(console, fmt, mode="am2_first_install", targets=capsule_targets, reason=reason)
                return
        run_am2_capsule_install(args, console, fmt)
        return

    # ─── wave-9 Homer guided installer: --guide ─────────────────────────────
    # The full question-driven walkthrough (DETECT -> PICK -> PREFLIGHT ->
    # BACKUP -> CONFIRM -> POST-INSTALL). Plan-only by default; a confirmed
    # admitted pairing with a LOCAL firmware file falls through into this
    # command's standard pipeline (args.firmware set below) so every gate,
    # the --dry-run posture and --yes authority stay in force.
    if getattr(args, "guide", False):
        from dcent_toolbox.core.homer_guide import handle_guide_flag

        if handle_guide_flag(args, console, fmt):
            return
        # fall-through: args.firmware holds the confirmed local image path.

    # ─── Homer-friendly plain-language plan (local-only, no device contact) ──
    if getattr(args, "simple", False):
        _handle_simple_plan(args, console, fmt)
        return

    # ─── C2 guided install: --image <path|model> ────────────────────────────
    # Local-only front gate: resolves the image, runs the honest compat gate
    # (train route catalog x generated enablement matrix), renders the guided
    # plan. Only an admitted pairing with a LOCAL capsule falls through into
    # this command's standard pipeline (args.firmware set below); every
    # standard gate, the --dry-run posture and --yes authority stay in force.
    image_spec = (getattr(args, "image", None) or "").strip()
    if image_spec:
        from dcent_toolbox.core.guided_install import handle_image_flag

        if handle_image_flag(args, console, fmt, image_spec):
            return
        # fall-through: args.firmware now holds the resolved local image path.

    # ─── stock on-ramp: --from-stock has its own plan-first pipeline ──
    # (STOCK_ONRAMP_BLUEPRINT S1-S6 + S3/S7 gates; without --yes this only
    # fingerprints read-only + verifies the signed local artifact + renders
    # the plan. C4 needs the separate --c4-authorization token.)
    if getattr(args, "from_stock", False):
        from dcent_toolbox.cli.commands.install_from_stock import handle_from_stock

        handle_from_stock(args, console, fmt)
        return

    # ─── transparent route registry ─────────────────────────────────
    # --list-routes without --explain and --route ... --explain-only are
    # local-only short circuits. --list-routes --explain <ip> may probe, so
    # the exact lab unit protected-target gate runs before the handler.
    if getattr(args, "list_routes", False):
        explain_ip = (getattr(args, "explain", None) or "").strip()
        if explain_ip == "203.0.113.25" and not confirm_non_fan_install:
            _emit_xil25_non_fan_install_block(
                console,
                fmt,
                mode="route_registry",
                targets=[explain_ip],
            )
            return
        # --list-routes --explain <ip> is NOT local-only: _handle_list_routes
        # -> _compute_route_explain_reasons runs detect_firmware +
        # create_install_plan, and create_install_plan issues the SSH
        # GATHER_STATE dsPIC I2C probe. So an evidence-gap target (lab unit) must
        # clear the SAME double-gate the destructive flow requires (below,
        # ~L5100) before this probing path may contact it — otherwise
        # `--list-routes --explain 203.0.113.78` fingerprints + I2C-probes a
        # protected unit with none of --accept-evidence-gap-target/typed-ack/-y.
        if explain_ip and explain_ip in EVIDENCE_GAP_IPS:
            eg_reason = _evidence_gap_block_reason(args, [explain_ip])
            if eg_reason is not None:
                _emit_evidence_gap_block(
                    console,
                    fmt,
                    mode="route_registry",
                    targets=[explain_ip],
                    reason=eg_reason,
                )
                return
        _handle_list_routes(args, console, fmt)
        return
    if getattr(args, "route", None) and getattr(args, "explain_only", False):
        _handle_route_explain_only(args, console, fmt)
        return
    pinned_route = getattr(args, "route", None) or ""
    if pinned_route:
        # P0 S19k additive aliases → canonical ids (do not rename registry rows).
        try:
            from dcent_toolbox.core.s19k_honesty import resolve_s19k_route_alias

            canonical = resolve_s19k_route_alias(pinned_route)
            if canonical != pinned_route:
                args.route = canonical
                pinned_route = canonical
        except Exception:  # noqa: BLE001
            pass
        # Validate up-front so a typo bails before SSH contact.
        if find_route_by_id(pinned_route) is None:
            suggestions = suggest_similar_route_ids(pinned_route, limit=3)
            _emit_unknown_route_error(console, fmt, pinned_route, suggestions)
            sys.exit(2)

    # Persistent-install artifacts are local authority inputs. Parse and
    # validate them before target resolution, Bitmain probes, auto-unlock, or
    # any other target-side action. A signed ESP update is also authenticated
    # locally before the Bitaxe target probe selects its transport.
    package: InstallPackage | None = None
    firmware_arg = (getattr(args, "firmware", None) or "").strip()
    release_board = getattr(args, "release_board_target", None)
    if release_board is not None and not getattr(args, "revert_to_stock", False):
        package, package_failed = _load_validated_install_package(
            firmware_arg, console, fmt, release_board_target=release_board,
        )
        if package_failed:
            return
        firmware_arg = args.firmware = package.source_path
    firmware_path = Path(firmware_arg) if firmware_arg and package is None else None
    firmware_is_tar = bool(
        firmware_path and firmware_path.is_file() and tarfile.is_tarfile(firmware_path)
    )
    esp_magic = False
    if firmware_path and firmware_path.is_file() and not firmware_is_tar:
        try:
            with firmware_path.open("rb") as stream:
                esp_magic = stream.read(1) == b"\xe9"
        except OSError:
            esp_magic = False

    deferred_esp_input = False
    if esp_magic:
        expected_board_target = ""
        expected_device_model = ""
        pinned_info = find_route_by_id(pinned_route) if pinned_route else None
        if _route_info_is_esp_ota(pinned_info):
            expected_board_target, expected_device_model = _esp_route_expected_metadata(pinned_info)
        gate = validate_dcentaxe_esp_flash(
            firmware_path,
            required_payload_name="update",
            accept_unsigned_esp_lab_only=False,
            expected_board_target=expected_board_target or None,
            expected_device_model=expected_device_model or None,
        )
        if not gate.ok:
            _emit_esp_route_input_error(
                console,
                fmt,
                code="esp_artifact_refused",
                message=f"ESP update artifact refused before target probe: {gate.detail}",
                details={"firmware": firmware_arg, "route_id": pinned_route},
            )
            return
        deferred_esp_input = True
    elif firmware_path and firmware_path.suffix.lower() == ".elf":
        _emit_esp_route_input_error(
            console,
            fmt,
            code="esp_elf_not_ota_installable",
            message=(
                "ESP ELF developer binaries are not OTA install artifacts; "
                "use the USB serial flash workflow with an explicit lab gate."
            ),
            details={"firmware": firmware_arg, "route_id": pinned_route},
        )
        return
    if firmware_arg and package is None and not deferred_esp_input and not getattr(args, "revert_to_stock", False):
        package, package_failed = _load_validated_install_package(firmware_arg, console, fmt)
        if package_failed:
            return

    # ------------------------------------------------------------------
    # Vendor-IOC preflight (DCENT-2026-008..015) — added 2026-05-04 (W5-E)
    # ------------------------------------------------------------------
    # Pre-flight static IOC scan of the source firmware artifact. Runs
    # against args.firmware (directory or tar) before any plan creation
    # or NAND write. CRITICAL findings BLOCK the install. HIGH findings
    # BLOCK unless --accept-vendor-warnings is set. MEDIUM/LOW findings
    # log and continue. DCENT-2026-010 (SECURE_BOOT_SET) is hard-coded
    # un-overrideable — eFuse burn is permanent.
    accept_vendor_warnings = bool(getattr(args, "accept_vendor_warnings", False))
    if firmware_arg:
        ioc_blockers, ioc_warnings = _artifact_ioc_preflight(
            firmware_arg, package, accept_vendor_warnings, getattr(args, "accept_compromised_source", ()),
        )
        # Visualize warnings in table mode regardless of block decision.
        if fmt == "table" and ioc_warnings:
            console.print("[yellow]Vendor IOC preflight — warnings (continuing):[/yellow]")
            for w in ioc_warnings:
                console.print(f"  [yellow]- {w}[/yellow]")
            console.print()
        if fmt != "table":
            for warning in ioc_warnings:
                log.warning(warning)
        if ioc_blockers:
            block_message = (
                "Vendor IOC preflight refused install — see findings above. "
                "Review the scoped finding. HIGH findings can be acknowledged "
                "with --accept-vendor-warnings except DCENT-2026-010 (eFuse "
                "burn is irreversible)."
            )
            details = {
                "blockers": ioc_blockers,
                "warnings": ioc_warnings,
                "hint": (
                    "If the findings are HIGH and you "
                    "understand the risk, rerun with --accept-vendor-warnings. "
                    "DCENT-2026-010 cannot be overridden under any flag."
                ),
            }
            if fmt == "json":
                print(
                    _install_json_envelope(
                        success=False,
                        mode="plan",
                        state=INSTALL_STATE_BLOCKED,
                        errors=[
                            _json_error(
                                "vendor_ioc_preflight_blocked",
                                block_message,
                                "input",
                                details=details,
                            )
                        ],
                    )
                )
            elif fmt == "csv":
                _print_install_error_csv(
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    code="vendor_ioc_preflight_blocked",
                    message=block_message,
                    phase="input",
                )
            else:
                console.print(
                    "[red]Install refused: this miner's current firmware "
                    "shows vendor indicators of compromise (see the findings "
                    "above).[/red]"
                )
                for b in ioc_blockers:
                    console.print(f"  [red]- {b}[/red]")
                console.print(
                    "[yellow]→ If the findings are HIGH-only and you "
                    "understand the risk, re-run with "
                    "--accept-vendor-warnings. Irreversible eFuse findings "
                    "cannot be bypassed under any flag.[/yellow]"
                )
            return

    miners = get_targets(args)
    if not miners:
        no_targets_message = (
            "No targets specified. Start with `dcent doctor <ip>` or "
            "`dcent install --list-routes --explain <ip>` when choosing a route."
        )
        if fmt == "json":
            print(
                _install_json_envelope(
                    success=False,
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    errors=[
                        _json_error(
                            "no_targets",
                            no_targets_message,
                            "input",
                            details={
                                "route_registry": "dcent install --list-routes",
                                "route_explain": "dcent install --list-routes --explain <ip>",
                            },
                        )
                    ],
                )
            )
        elif fmt == "csv":
            _print_install_error_csv(
                mode="plan",
                state=INSTALL_STATE_BLOCKED,
                code="no_targets",
                message=no_targets_message,
                phase="input",
            )
        else:
            console.print(f"[red]{no_targets_message}[/red]")
        return

    dry_run = getattr(args, "dry_run", False)
    exact_xil25_targets = [
        miner
        for miner in miners
        if miner.ip == "203.0.113.25"
        or (getattr(miner, "mac", "") or "").lower() == "aa:bb:cc:dd:ee:ff"
    ]
    if exact_xil25_targets and not confirm_non_fan_install:
        mode = "plan" if dry_run else "execute"
        _emit_xil25_non_fan_install_block(
            console,
            fmt,
            mode=mode,
            targets=[miner.ip for miner in exact_xil25_targets],
        )
        return

    # ------------------------------------------------------------------
    # Evidence-gap target gate (Phase 1, 2026-05-22) — CLI mirror of the
    # TUI's `EVIDENCE_GAP_TARGETS` double-gate. ADDITIVE to all the other
    # --accept-*-lab gates; this fires BEFORE any destructive flow, with
    # no target contact, even in --dry-run mode (a dry-run still needs
    # the double-ack so automation can't smuggle a destructive --yes in
    # later under the same shell invocation). NEVER expand
    # EVIDENCE_GAP_IPS beyond lab unit in this wave.
    # ------------------------------------------------------------------
    evidence_gap_targets = [m for m in miners if m.ip in EVIDENCE_GAP_IPS]
    if evidence_gap_targets:
        accept_evidence_gap = bool(getattr(args, "accept_evidence_gap_target", False))
        ack_string_raw = getattr(args, "acknowledge_evidence_gap", None) or ""
        ack_string = ack_string_raw.strip()
        yes_set = bool(getattr(args, "yes", False))
        eg_ips = [m.ip for m in evidence_gap_targets]
        # Build the set of expected ack strings — one per evidence-gap
        # target IP. The operator only acknowledges one IP per
        # invocation; multi-target batches that mix evidence-gap and
        # normal IPs are refused with an explicit reason rather than
        # silently honouring a single ack for several IPs.
        expected_acks = {EVIDENCE_GAP_ACK_TEMPLATE.format(ip=ip) for ip in eg_ips}
        mode = "plan" if dry_run else "execute"
        if not accept_evidence_gap:
            _emit_evidence_gap_block(
                console,
                fmt,
                mode=mode,
                targets=eg_ips,
                reason="--accept-evidence-gap-target was not supplied.",
            )
            return
        if not ack_string or ack_string not in expected_acks:
            _emit_evidence_gap_block(
                console,
                fmt,
                mode=mode,
                targets=eg_ips,
                reason=(
                    "--acknowledge-evidence-gap was missing or did not "
                    f"match the expected typed-ack string. Required one "
                    f"of: {sorted(expected_acks)}."
                ),
            )
            return
        if not yes_set:
            _emit_evidence_gap_block(
                console,
                fmt,
                mode=mode,
                targets=eg_ips,
                reason="--yes was not supplied (double-ack still requires --yes).",
            )
            return
        # Both flags + typed-ack + --yes are present: log a loud
        # warning to every supported output and continue. The other
        # --accept-*-lab gates still apply per their own logic below.
        warn_msg = (
            f"WARNING: --accept-evidence-gap-target overriding the "
            f"evidence-gap CLI gate for {', '.join(eg_ips)} "
            f"(typed-ack={ack_string!r}). All other --accept-*-lab "
            f"gates and proof scopes still apply."
        )
        if fmt == "table":
            console.print(f"[yellow][bold]{warn_msg}[/bold][/yellow]")
        else:
            log.warning(warn_msg)

    # BitAxe autoroute: if the single target is a confirmed ESP-Miner
    # device, dispatch to the OTA update flow instead of the SSH/NAND
    # install flow. Probe is best-effort; ambiguous results fall through.
    if _maybe_dispatch_bitaxe_to_ota(args, console):
        return

    if firmware_arg and package is None and not getattr(args, "revert_to_stock", False):
        package, package_failed = _load_validated_install_package(firmware_arg, console, fmt)
        if package_failed:
            return

    # ------------------------------------------------------------------
    # Retired-unit preflight (W1.6, 2026-05-07) — earliest possible gate.
    # ------------------------------------------------------------------
    # Runs BEFORE GATHER_STATE / I²C probing / package load. Targets
    # whose MAC is pinned in dcent_toolbox.preflight.retired.RETIRED_MACS
    # are refused install with no target contact. Override:
    # --accept-retired-target (lab-only). See
    # the DCENT_OS firmware repo § RETIRED UNITS — DO NOT TARGET.
    accept_retired = bool(getattr(args, "accept_retired_target", False))
    retired_blockers: list[tuple[Miner, RetirementInfo]] = []
    for miner in miners:
        info = check_retired(miner.mac)
        if info is not None:
            retired_blockers.append((miner, info))
    if retired_blockers:
        if accept_retired:
            # Lab override path. Emit a loud warning to every supported
            # output format so automation cannot silently ignore it.
            for miner, info in retired_blockers:
                warn_msg = (
                    f"WARNING: --accept-retired-target overriding retired "
                    f"unit {info.label} (MAC {miner.mac or info.mac}). "
                    f"Reason: {info.reason}"
                )
                if fmt == "table":
                    console.print(f"[yellow][bold]{warn_msg}[/bold][/yellow]")
                else:
                    log.warning(warn_msg)
        else:
            block_lines = [format_retired_block_message(info) for _, info in retired_blockers]
            details = {
                "blockers": block_lines,
                "retired_units": [
                    {
                        "ip": miner.ip,
                        "mac": miner.mac or info.mac,
                        "label": info.label,
                        "incident_date": info.incident_date,
                        "recovery_path": info.recovery_path,
                        "docs_anchor": info.docs_anchor,
                    }
                    for miner, info in retired_blockers
                ],
                "hint": (
                    "Recovery is physical (ICSP + replacement dsPIC + "
                    "EEPROM re-flash). Do not flash, mine, autotune, or "
                    "run continuous diagnostics on retired units."
                ),
            }
            if fmt == "json":
                print(
                    _install_json_envelope(
                        success=False,
                        mode="plan",
                        state=INSTALL_STATE_BLOCKED,
                        errors=[
                            _json_error(
                                "retired_target_blocked",
                                "Target is on the retired-unit registry (W1.6).",
                                "input",
                                details=details,
                            )
                        ],
                    )
                )
            elif fmt == "csv":
                _print_install_error_csv(
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    code="retired_target_blocked",
                    message=block_lines[0] if block_lines else "Retired target",
                    phase="input",
                )
            else:
                console.print(
                    "[red]Install refused: this unit is marked retired "
                    "(retired-unit preflight).[/red]"
                )
                for line in block_lines:
                    console.print(f"  [red]- {line}[/red]")
                console.print(
                    "[yellow]→ Override with --accept-retired-target "
                    "(lab-only). Recovery is physical rework, not "
                    "software.[/yellow]"
                )
            return

    password = getattr(args, "password", None) or ""
    dry_run = getattr(args, "dry_run", False)
    concurrency = getattr(args, "install_concurrency", 1)
    runtime_binary = getattr(args, "runtime_binary", None) or ""
    runtime_only = bool(getattr(args, "runtime_only", False))
    runtime_config = getattr(args, "runtime_config", None) or ""
    artifact_dir = getattr(args, "artifact_dir", None) or ""

    if getattr(args, "revert_to_stock", False):
        _run_revert_to_stock(args, console, miners, fmt, password, dry_run)
        return

    # ------------------------------------------------------------------
    # --auto-unlock universal onboarding (W3, 2026-06-02)
    # ------------------------------------------------------------------
    # When set, detect each target's source firmware; for custom-OS sources
    # (BraiinsOS / VNish / LuxOS) first revert to stock Bitmain and wait for
    # stock, THEN fall through into the normal stock->DCENT_OS install/unlock
    # cascade below. DRY-RUN emits the chained plan and returns. EXECUTE is
    # gated on --yes. This runs AFTER the evidence-gap / retired / xil25 gates
    # so all the existing safety walls still apply to every contacted target.
    if getattr(args, "auto_unlock", False):
        signal = _run_auto_unlock_revert_phase(
            args,
            console,
            miners,
            fmt,
            password,
            dry_run,
        )
        if signal == "emitted":
            return
        if not miners:
            # Every custom-OS target failed its revert and was dropped; nothing
            # left to install. Surface a clean blocked envelope.
            blocked_msg = (
                "auto-unlock: all targets were dropped (revert to stock did not "
                "confirm). No install was attempted."
            )
            if fmt == "json":
                print(
                    _install_json_envelope(
                        success=False,
                        mode="execute",
                        state=INSTALL_STATE_BLOCKED,
                        errors=[_json_error("auto_unlock_no_survivors", blocked_msg, "revert")],
                    )
                )
            elif fmt == "csv":
                _print_install_error_csv(
                    mode="execute",
                    state=INSTALL_STATE_BLOCKED,
                    code="auto_unlock_no_survivors",
                    message=blocked_msg,
                    phase="revert",
                )
            else:
                console.print(f"[red]{blocked_msg}[/red]")
            return

        # P2-B (2026-06-02): the KEYSTONE. After the revert phase, any
        # surviving target that is now-stock (or was stock to begin with)
        # may still have SSH CLOSED. Before GATHER_STATE (which would
        # otherwise hit installer.py's "run unlock first" blocker), dispatch
        # the BOARD-APPROPRIATE SSH-enable: Zynq runs the web-bypass cascade;
        # non-Zynq surfaces an honest manual/physical/evidence-gap next-step.
        # Dry-run emits the chained ssh-enable -> install plan; execution is
        # --yes gated. Targets with no software SSH-enable (non-Zynq) and
        # Zynq targets whose bypass failed are DROPPED so install never
        # proceeds against a still-locked unit.
        ssh_signal = _run_auto_unlock_ssh_enable_phase(
            args,
            console,
            miners,
            fmt,
            password,
            dry_run,
        )
        if ssh_signal == "emitted":
            return
        if not miners:
            blocked_msg = (
                "auto-unlock: all targets were dropped (SSH-enable did not "
                "produce a reachable foothold, or the board has no software "
                "SSH-enable path). No install was attempted."
            )
            if fmt == "json":
                print(
                    _install_json_envelope(
                        success=False,
                        mode="execute",
                        state=INSTALL_STATE_BLOCKED,
                        errors=[
                            _json_error(
                                "auto_unlock_no_ssh_foothold",
                                blocked_msg,
                                "ssh-enable",
                            )
                        ],
                    )
                )
            elif fmt == "csv":
                _print_install_error_csv(
                    mode="execute",
                    state=INSTALL_STATE_BLOCKED,
                    code="auto_unlock_no_ssh_foothold",
                    message=blocked_msg,
                    phase="ssh-enable",
                )
            else:
                console.print(f"[red]{blocked_msg}[/red]")
            return
        # proceed_install — fall through to the normal install flow below.

    if package is not None:
        # Package info
        pkg_table = Table(show_header=False, box=None, padding=(0, 2))
        pkg_table.add_row(
            "Rootfs", f"{len(package.rootfs):,} bytes ({len(package.rootfs) // 1024}KB)"
        )
        pkg_table.add_row("SHA256", package.rootfs_sha256[:16] + "...")
        if package.kernel:
            pkg_table.add_row("Kernel", f"{len(package.kernel):,} bytes")
        if package.fpga:
            pkg_table.add_row("FPGA", f"{len(package.fpga):,} bytes")
        if package.manifest.version:
            pkg_table.add_row("Version", package.manifest.version)
        if package.manifest.model:
            pkg_table.add_row("Model", package.manifest.model)
        if package.manifest.board_family:
            pkg_table.add_row("Board family", package.manifest.board_family)
        if package.manifest.board_target:
            pkg_table.add_row("Board target", package.manifest.board_target)
        if package.manifest.package_type:
            pkg_table.add_row("Package type", package.manifest.package_type)
        sig_status = package.signature_status
        if sig_status == "signed":
            pkg_table.add_row("Signature", "[green]Verified (D-Central signed)[/green]")
        elif sig_status == "unverifiable":
            pkg_table.add_row(
                "Signature", "[red]UNVERIFIABLE — release key or verifier missing[/red]"
            )
        elif sig_status == "invalid":
            pkg_table.add_row("Signature", "[red]INVALID — package may be tampered[/red]")
        else:
            pkg_table.add_row("Signature", "[yellow]Unsigned (community/dev build)[/yellow]")
        if fmt == "table":
            console.print(pkg_table)
            console.print()

        allow_unsigned = os.environ.get("DCENT_ALLOW_UNSIGNED_INSTALL") == "1"
        if sig_status != "signed" and not allow_unsigned:
            if fmt == "json":
                print(
                    _install_json_envelope(
                        success=False,
                        mode="plan",
                        state=INSTALL_STATE_BLOCKED,
                        errors=[
                            _json_error(
                                "unsigned_package_blocked",
                                "Unsigned install packages are blocked by default for live-board safety.",
                                "input",
                                details={
                                    "hint": "Set DCENT_ALLOW_UNSIGNED_INSTALL=1 only for controlled lab/dev workflows."
                                },
                            )
                        ],
                    )
                )
            elif fmt == "csv":
                _print_install_error_csv(
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    code="unsigned_package_blocked",
                    message="Unsigned install packages are blocked by default for live-board safety.",
                    phase="input",
                )
            else:
                console.print(
                    "[red]Unsigned install packages are blocked by default for live-board safety.[/red]"
                )
                console.print(
                    "[yellow]Set DCENT_ALLOW_UNSIGNED_INSTALL=1 only for controlled lab/dev workflows.[/yellow]"
                )
            return
    elif runtime_binary:
        if fmt == "table":
            console.print(f"\n[bold]Runtime-only binary:[/bold] {runtime_binary}")
            if runtime_config:
                console.print(f"[bold]Runtime config:[/bold] {runtime_config}")
            console.print()

    guided_error = _guided_am2_input_error(
        args,
        miners,
        package,
        dry_run=dry_run,
    )
    if guided_error is not None:
        _emit_guided_am2_persistent_block(
            console,
            fmt,
            mode="plan" if dry_run else "execute",
            error=guided_error,
        )
        return

    if _guided_am2_persistent_requested(args) and not dry_run:
        guided_result = asyncio.run(
            _run_guided_am2_persistent_preproof(
                args,
                miners[0],
                package,
                artifact_dir=Path(artifact_dir),
                password=password,
                console=console,
                fmt=fmt,
            )
        )
        if not guided_result.get("success"):
            _emit_guided_am2_persistent_block(
                console,
                fmt,
                mode="execute",
                error=guided_result,
            )
            return

    if dry_run:
        if fmt == "table":
            console.print(
                "[bold yellow]DRY RUN — pre-flight checks only, no NAND writes[/bold yellow]\n"
            )

    # Create plans for all targets
    if fmt == "table":
        console.print(f"[bold]Creating install plans for {len(miners)} miner(s)...[/bold]")

    plans: list[tuple[Miner, InstallPlan]] = []

    async def plan_op(miner):
        await detect_firmware(miner, password=password or None)
        reviewed = getattr(args, "reviewed_risks", None)
        origin_review = getattr(args, "reviewed_origin", None)
        acknowledged = getattr(args, "accept_risk", False) is True and (reviewed is None or miner.ip in reviewed)
        plan = await create_install_plan(
            miner,
            package,
            password,
            runtime_binary_path=runtime_binary,
            runtime_config_path=runtime_config,
            artifact_dir=artifact_dir,
            force_runtime_only=runtime_only,
            accept_degraded_hardware=getattr(args, "accept_degraded_hardware", False),
            accept_am2_persistent_beta=acknowledged or getattr(args, "accept_am2_persistent_beta", False),
            am2_recovery_staged=getattr(args, "i_have_recovery", False),
            accept_bcb100_passthrough_lab=getattr(args, "accept_bcb100_passthrough_lab", False),
            accept_vnish_aml_rootfs_window=acknowledged or getattr(args, "accept_vnish_aml_rootfs_window", False),
            accept_unsigned_package_lab_only=getattr(
                args, "accept_unsigned_package_lab_only", False
            ),
            accept_retired_target=bool(getattr(args, "accept_retired_target", False)),
            **({"assume_origin": args.assume_origin}
               if len(miners) == 1 and getattr(args, "assume_origin", None) else {}),
            **({"origin_risk_accepted": origin_review.get("ip") == miner.ip and len(miners) == 1}
               if origin_review is not None else {}),
            route_id_override=getattr(args, "route", None) or None,
            accept_risk=acknowledged,
        )
        if origin_review is not None and (
            origin_review.get("ip") != miner.ip or origin_review.get("origin") != plan.source_firmware
            or origin_review.get("observations") != plan.origin_observations
            or origin_review.get("board_target") != plan.board_target
            or origin_review.get("package") != plan.to_dict()["package"]
        ):
            plan.blockers.append("The target, origin evidence or package changed. Review a new plan.")
        checked_plans = getattr(args, "reviewed_plans", None)
        if checked_plans is not None or (reviewed is not None and miner.ip in reviewed):
            from dcent_toolbox.core.install_risk import risk_review_subject

            expected = checked_plans if checked_plans is not None else reviewed
            if expected.get(miner.ip) != risk_review_subject(plan.to_dict()):
                plan.blockers.append("The reviewed target, package, route or risk changed. Review a new plan.")
        return BatchResult(miner=miner, success=not plan.is_blocked, data=plan)

    plan_results = asyncio.run(
        run_batch(
            miners,
            plan_op,
            concurrency=5,
            label="Planning",
            show_progress=(fmt == "table"),
        )
    )

    for result in plan_results:
        plan: InstallPlan = result.data
        if plan is None:
            if fmt == "table":
                console.print(
                    f"  [red]{result.miner.ip}: Failed to create plan — {result.error}[/red]"
                )
            continue

        grants = getattr(args, "nano3s_grants", {})
        if plan.miner.ip in grants:
            try:
                from dcent_toolbox.core.nano3s_install_warning import warning_identity
            except ImportError:
                warning_identity = None
            from dcent_toolbox.core.installer import acknowledge_plan_risk
            binding = warning_identity(plan.to_dict()) if warning_identity is not None else None
            if binding is not None and binding == grants[plan.miner.ip]:
                acknowledge_plan_risk(plan, "tui")
            else:
                plan.blockers.append("The reviewed Nano 3S plan changed. Review a fresh plan.")
        post_install_posture = getattr(args, "post_install_posture", "mining") or "mining"
        from dcent_toolbox.core.installer import apply_post_install_posture
        apply_post_install_posture(plan, post_install_posture)

        # Display plan
        if fmt == "table":
            _display_plan(console, plan)
        plans.append((result.miner, plan))

    # ------------------------------------------------------------------
    # W8.2 — Circuit-profile preflight (added 2026-05-07)
    # ------------------------------------------------------------------
    # Refuse to install a known flagship miner (S19 Pro 3250 W, S21 3500 W,
    # etc.) onto a declared 120 V/15 A residential circuit. Override via
    # --accept-breaker-risk for lab scenarios or when the operator has
    # already configured a Space Heater profile that caps power below the
    # circuit budget.
    from dcent_toolbox.preflight.circuit_profile import (
        check_circuit_profile,
        resolve_circuit_profile,
    )

    circuit_budget = resolve_circuit_profile(
        getattr(args, "circuit_profile", None),
        getattr(args, "circuit_volts", None),
        getattr(args, "circuit_amps", None),
        getattr(args, "circuit_derate", None),
    )
    accept_breaker_risk = bool(getattr(args, "accept_breaker_risk", False))
    if circuit_budget is not None and plans:
        for miner, plan in plans:
            circuit_checks = check_circuit_profile(
                plan.board_target,
                circuit_budget,
                accept_breaker_risk=accept_breaker_risk,
            )
            for chk in circuit_checks:
                plan.checks.append(chk)
                if chk.severity == Severity.BLOCKER:
                    plan.blockers.append(f"{chk.label}: {chk.detail}")
            if fmt == "table":
                for chk in circuit_checks:
                    if chk.severity == Severity.BLOCKER:
                        console.print(f"[red]Circuit gate BLOCKS {miner.ip}: {chk.label}[/red]")
                    elif chk.severity == Severity.WARNING:
                        console.print(
                            f"[yellow]Circuit gate WARNING on {miner.ip}: {chk.label}[/yellow]"
                        )

    # ------------------------------------------------------------------
    # W13.B7 — SKU x PSU-class compatibility preflight (added 2026-05-10)
    # ------------------------------------------------------------------
    # Exact BHB42701/BHB428xx identities remain install-blocked for every PSU
    # class because their model/PSU/topology/writer tuple is unresolved.
    # The legacy override cannot bypass that evidence ceiling.
    #
    # The check is host-side: it consumes the SKU + PSU classification
    # already resolved by the existing GATHER_STATE preflight (bosminer
    # model probe + EEPROM probe). When neither side can be classified
    # the gate emits a single INFO row and does not block.
    from dcent_toolbox.preflight.sku_psu_compat import (
        resolve_sku_psu_facts,
        verify_sku_psu_compatibility,
    )

    accept_sku_psu_mismatch = bool(getattr(args, "accept_sku_psu_mismatch", False))
    if plans:
        for miner, plan in plans:
            # ``state`` lives on the planner-built MinerState only when
            # GATHER_STATE succeeded; we tolerate older plans that don't
            # carry it by re-using ``plan.identity`` + the in-memory
            # MinerState already absorbed into ``plan.checks`` upstream.
            state_obj = getattr(plan, "miner_state", None)
            if state_obj is None:
                continue
            facts = resolve_sku_psu_facts(
                state_obj,
                topol_conf_text=getattr(plan, "topol_conf_text", "") or "",
            )
            sku_psu_checks = verify_sku_psu_compatibility(
                facts,
                accept_sku_psu_mismatch=accept_sku_psu_mismatch,
            )
            for chk in sku_psu_checks:
                plan.checks.append(chk)
                if chk.severity == Severity.BLOCKER:
                    plan.blockers.append(f"{chk.label}: {chk.detail}")
            if fmt == "table":
                for chk in sku_psu_checks:
                    if chk.severity == Severity.BLOCKER:
                        console.print(f"[red]SKUxPSU gate BLOCKS {miner.ip}: {chk.label}[/red]")
                    elif chk.severity == Severity.WARNING:
                        console.print(
                            f"[yellow]SKUxPSU gate WARNING on {miner.ip}: {chk.label}[/yellow]"
                        )

    # ------------------------------------------------------------------
    # Phase 4H — XIL persistent-install gates G5 / G6 / G7 (added 2026-05-15)
    # ------------------------------------------------------------------
    # AM2/XIL-only: refuses persistent flash unless the operator declares
    # the PSU configuration (G5), provides a runtime yield proof at or
    # above the partial-yield floor (G6, override
    # --accept-partial-yield-lab-only), AND Phase 3A is closed (G7,
    # override --accept-ac-cycle-per-attempt-lab-only). See
    # internal review notes Q5/Q6/Q7.
    from dcent_toolbox.preflight.xil_install_gates import (
        build_inputs as build_xil_inputs,
        is_am2_xil_target,
        run_xil_install_gates,
    )

    declared_psu_config = getattr(args, "psu_config", None)
    accept_partial_yield = bool(getattr(args, "accept_partial_yield_lab_only", False))
    accept_ac_cycle = bool(getattr(args, "accept_ac_cycle_per_attempt_lab_only", False))
    if plans:
        for miner, plan in plans:
            if not is_am2_xil_target(getattr(plan, "board_target", "") or ""):
                continue
            if getattr(plan, "execution_mode", "") == "runtime_only":
                continue
            # The package manifest's psu_config_mode hint is the canonical
            # target side of G5; fall through to ``None`` when the manifest
            # didn't declare (xil_install_gates defaults to legacy 'loki').
            # PackageManifest.psu_config_mode defaults to "" (absent in the
            # manifest JSON) — normalize that empty string to None so G5's
            # legacy-default path still fires for packages without the key.
            manifest = getattr(package, "manifest", None) if package is not None else None
            target_psu_mode = (
                getattr(manifest, "psu_config_mode", None) if manifest is not None else None
            )
            if not target_psu_mode:
                target_psu_mode = None
            # Yield evidence is captured by the runtime proof harness and
            # surfaced through the planner's runtime evidence dictionary
            # when present. ``runtime_unique_chip_replies`` is the canonical
            # key. None means no proof has been captured for this binary.
            runtime_evidence = getattr(plan, "runtime_evidence", None) or {}
            yield_value = runtime_evidence.get("runtime_unique_chip_replies")
            if yield_value is not None:
                try:
                    yield_value = int(yield_value)
                except (TypeError, ValueError):
                    yield_value = None
            xil_inputs = build_xil_inputs(
                board_target=plan.board_target,
                declared_psu_config=declared_psu_config,
                target_psu_config=target_psu_mode,
                runtime_unique_chip_replies=yield_value,
                accept_partial_yield_lab_only=accept_partial_yield,
                accept_ac_cycle_per_attempt_lab_only=accept_ac_cycle,
            )
            xil_checks = run_xil_install_gates(xil_inputs)
            for chk in xil_checks:
                plan.checks.append(chk)
                if chk.severity == Severity.BLOCKER:
                    plan.blockers.append(f"{chk.label}: {chk.detail}")
            if fmt == "table":
                for chk in xil_checks:
                    if chk.severity == Severity.BLOCKER:
                        console.print(f"[red]XIL gate BLOCKS {miner.ip}: {chk.label}[/red]")
                    elif chk.severity == Severity.WARNING:
                        console.print(
                            f"[yellow]XIL gate WARNING on {miner.ip}: {chk.label}[/yellow]"
                        )

    # ------------------------------------------------------------------
    # PR-018-FU1 — Stock web-signature-bypass visibility (added 2026-05-16)
    # ------------------------------------------------------------------
    # REPORT-ONLY. Consults the host-side, device_contact:none
    # `preflight.sig_bypass_matrix.classify_sig_bypass` matrix (PR-018)
    # so the operator sees, BEFORE any attempt, which Bitmain
    # web-signature-bypass method (if any) the detected
    # (model, firmware_version) resolves to — instead of flying blind
    # into the trial-and-error build_signature_bypass →
    # build_july2019_bypass sequence in cli/commands/unlock.py.
    #
    # This block is strictly additive and follows the established
    # circuit_profile / sku_psu_compat / xil_install_gates pattern, with
    # ONE load-bearing difference: the sig-bypass gate is REPORT-ONLY,
    # so it NEVER appends to `plan.blockers` and NEVER emits a
    # Severity.BLOCKER. A NOT_BYPASSABLE / UNKNOWN verdict surfaces a
    # conservative WARNING (verify-first / not flashable via web-sig
    # rail) so the plan is MORE cautious — it never relaxes a gate,
    # bypasses --yes, auto-attempts a bypass, or downgrades the planner
    # to "try anyway silently". The trial-and-error sequence remains the
    # *execution* fallback when the operator explicitly proceeds; this
    # only adds the up-front *visibility*. Plan proof-ladder state /
    # --yes confirmation / destructive gates are byte-identical with or
    # without this block (it touches only `plan.checks` +
    # `plan.sig_bypass_decision`, never `plan.blockers` /
    # `plan.planner_outcome`).
    from dcent_toolbox.preflight.sig_bypass_matrix import classify_sig_bypass

    if plans:
        for miner, plan in plans:
            state_obj = getattr(plan, "miner_state", None)
            model = ""
            fw_version = ""
            if state_obj is not None:
                model = getattr(state_obj, "model", "") or ""
                fw_version = getattr(state_obj, "firmware_version", "") or ""
            # Fall back to plan identity when GATHER_STATE did not run
            # (e.g. SSH closed on a stock unit — the exact case where the
            # operator most needs the web-sig-rail visibility up front).
            if not model:
                model = getattr(plan.identity, "model", "") or plan.miner.model or ""
            sig_checks = check_sig_bypass_visibility(
                state_obj if state_obj is not None else _MinerStateShim(model, fw_version),
                plan.board_family,
            )
            # Attach the resolved decision to the plan for the
            # machine-readable JSON/CSV consumers (report-only metadata).
            try:
                family_hint = {
                    "am1": "zynq",
                    "am2": "zynq",
                    "zynq": "zynq",
                    "am3-bb": "beaglebone",
                    "amlogic": "amlogic",
                    "cv1835": "cvitek",
                }.get((plan.board_family or "").lower())
                plan.sig_bypass_decision = classify_sig_bypass(
                    model,
                    fw_version,
                    explicit_board_class=family_hint,
                )
            except Exception:
                # Pure-data classifier; on any unexpected error leave the
                # decision unset (None) rather than ever fail the plan.
                plan.sig_bypass_decision = None
            for chk in sig_checks:
                # REPORT-ONLY contract: the helper never returns a
                # BLOCKER, but assert-by-construction that we never feed
                # plan.blockers here even if a future edit regresses the
                # helper. This is the load-bearing safety line.
                if chk.severity == Severity.BLOCKER:  # pragma: no cover - defensive
                    chk = PreflightCheck(
                        Severity.WARNING,
                        f"(report-only) {chk.label}",
                        chk.detail,
                    )
                plan.checks.append(chk)
            if fmt == "table":
                for chk in sig_checks:
                    if chk.severity == Severity.WARNING:
                        console.print(
                            f"[yellow]Sig-bypass visibility on {miner.ip}: {chk.label}[/yellow]"
                        )
                    else:
                        console.print(
                            f"[cyan]Sig-bypass visibility on {miner.ip}: {chk.label}[/cyan]"
                        )

    # ------------------------------------------------------------------
    # Live-target IOC scan (--audit-live, W13-C 2026-05-05)
    # ------------------------------------------------------------------
    # Opt-in live SSH-based audit. Only runs when --audit-live is set
    # AND the planner already established SSH connectivity (auth-ssh in
    # available_capabilities). Findings flow through the same severity
    # ladder as the static IOC preflight.
    if getattr(args, "audit_live", False) and plans:

        async def _live_audit_op(miner_plan: tuple[Miner, InstallPlan]):
            miner, plan = miner_plan
            if "auth-ssh" not in plan.available_capabilities:
                return (miner, plan, None, "no-ssh-capability")
            report, error = await _audit_miner_live(miner, password)
            return (miner, plan, report, error)

        async def audit_targets():
            return await asyncio.gather(*(_live_audit_op(item) for item in plans))

        live_audit_results = asyncio.run(audit_targets())
        for miner, plan, report, error in live_audit_results:
            if error:
                # Soft-skip: log + continue. Live audit is best-effort.
                if fmt == "table":
                    console.print(f"[yellow]Live IOC scan skipped on {miner.ip}: {error}[/yellow]")
                continue
            should_block, blockers, warnings = _live_audit_decision(
                report, accept_vendor_warnings, device=miner.ip,
                accepted_scopes=getattr(args, "accept_compromised_source", ()),
            )
            plan.warnings.extend(warnings)
            if fmt == "table" and warnings:
                console.print(
                    f"[yellow]Live IOC scan — warnings on {miner.ip} (continuing):[/yellow]"
                )
                for w in warnings:
                    console.print(f"  [yellow]- {w}[/yellow]")
            if should_block:
                # Append the live-audit findings as plan blockers so the
                # downstream blocked/viable split treats them uniformly.
                for b in blockers:
                    plan.blockers.append(f"Live IOC: {b}")
                if fmt == "table":
                    console.print(f"[red]Live IOC scan blocks install on {miner.ip}:[/red]")
                    for b in blockers:
                        console.print(f"  [red]- {b}[/red]")

    if not plans:
        if fmt == "json":
            print(
                _install_json_envelope(
                    success=False,
                    mode="plan",
                    state=INSTALL_STATE_BLOCKED,
                    errors=[
                        _json_error(
                            "no_viable_install_plans", "No viable install plans", "planning"
                        )
                    ],
                    proof_scope=PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
                )
            )
        elif fmt == "csv":
            _print_install_error_csv(
                mode="plan",
                state=INSTALL_STATE_BLOCKED,
                code="no_viable_install_plans",
                message="No viable install plans",
                phase="planning",
                proof_scope=PROOF_SCOPE_MANAGEMENT_REACHABLE_ONLY,
            )
        else:
            console.print(
                "\n[red]No viable install plans: none of the toolbox's install "
                "routes match this miner, its current firmware, and the "
                "package you supplied.[/red]"
            )
            console.print(
                "[yellow]→ See every route and why each one does not apply: "
                "`dcent install --list-routes --explain <ip>`. If you are not "
                "sure your model is supported, run `dcent preflight <ip> "
                "--model <model>` first.[/yellow]"
            )
        return

    # Warn + acknowledge (operator policy 2026-10-06): maturity-tier plans
    # stop on one acknowledgement blocker unless --accept-risk was passed or
    # an interactive operator types yes at the warning prompt.
    _resolve_plan_risk_acknowledgements(console, fmt, plans, dry_run=dry_run)

    # Check for blockers and non-executable evidence gaps
    blocked = [ip for ip, plan in plans if plan.is_blocked]
    unready = [
        ip
        for ip, plan in plans
        if not plan.is_blocked and plan.planner_outcome not in ("supported", "runtime-only")
    ]
    viable = [
        (ip, plan)
        for ip, plan in plans
        if not plan.is_blocked and plan.planner_outcome in ("supported", "runtime-only")
    ]

    if blocked or unready:
        if fmt == "table":
            console.print(
                f"\n[red]{len(blocked) + len(unready)} miner(s) cannot install "
                "— the per-miner reasons are listed below; the viable "
                "miners continue.[/red]"
            )
            for miner, plan in plans:
                if not plan.is_blocked and plan.planner_outcome in ("supported", "runtime-only"):
                    continue
                hint = ""
                if "auth-ssh" in plan.available_capabilities:
                    if (
                        plan.runtime_action_state in ("available", "locked")
                        and plan.runtime_action_guidance
                    ):
                        hint = plan.runtime_action_guidance
                        if plan.runtime_action_command:
                            hint += f" Next: {plan.runtime_action_command}"
                    elif (
                        plan.lab_action_state in ("available", "locked")
                        and plan.lab_action_guidance
                    ):
                        hint = plan.lab_action_guidance
                        if plan.lab_action_command:
                            hint += f" Next: {plan.lab_action_command}"
                    elif (
                        plan.guarded_action_state in ("available", "locked")
                        and plan.guarded_action_guidance
                    ):
                        hint = plan.guarded_action_guidance
                        if plan.guarded_action_command:
                            hint += f" Next: {plan.guarded_action_command}"
                if hint:
                    console.print(f"  [yellow]{miner.ip}: {hint}[/yellow]")
                elif plan.planner_reason:
                    console.print(f"  [yellow]{miner.ip}: {plan.planner_reason}[/yellow]")

    if not viable:
        counts = _install_plan_counts(plans)
        aggregate_state = _aggregate_plan_state(counts)
        summary_stage = {
            "attempted": "target detection, management preflight, and route planning",
            "observed": f"{counts['ready']} ready, {counts['blocked']} blocked, {counts['not_ready']} not ready",
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": (
                "resolve blockers and rerun --dry-run/--plan before execution"
                if aggregate_state == INSTALL_STATE_BLOCKED
                else "collect missing route evidence and rerun --dry-run/--plan"
            ),
        }
        if fmt == "json":
            print(
                _install_json_envelope(
                    success=False,
                    mode="plan",
                    state=aggregate_state,
                    summary={
                        **counts,
                        "execution_state": EXECUTION_STATE_NOT_STARTED,
                        "proof_ladder_state": aggregate_state,
                        "confirmation_state": CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                        **summary_stage,
                    },
                    plans=_install_plan_payloads(plans),
                    errors=[
                        _json_error(
                            "no_viable_miners", "No miners can proceed with install", "planning"
                        )
                    ]
                    + [
                        error
                        for error in (_risk_acknowledgement_json_error(plans),)
                        if error is not None
                    ],
                    proof_scope=_proof_scope_for_plans(plans),
                )
            )
        elif fmt == "csv":
            _print_install_csv(_install_plan_rows(plans))
        else:
            console.print(
                "[red]No miners can proceed with install — every plan was "
                "blocked or not ready. See each miner's reason above.[/red]"
            )
            if _risk_pending_plans(plans):
                console.print(
                    "[yellow]→ Maturity-tier warning not acknowledged. Review "
                    "the warning above, then re-run with --accept-risk to "
                    "proceed.[/yellow]"
                )
            else:
                console.print(
                    "[yellow]→ Start over with `dcent preflight <ip> "
                    "--model <model>` or `dcent install --list-routes "
                    "--explain <ip>` to see why no route applies.[/yellow]"
                )
        return

    if dry_run:
        counts = _install_plan_counts(plans)
        track1_only = bool(plans) and all(_is_s19k_track1_plan(plan) for _, plan in plans)
        if track1_only:
            envelope_state = INSTALL_STATE_NOT_READY
            next_action = _s19k_track1_next_action(plans[0][1])
        else:
            envelope_state = INSTALL_STATE_DRY_RUN_READY
            next_action = "review ready rows and rerun with --yes only when recovery media is ready"
        summary_stage = {
            "attempted": "target detection, management preflight, and route planning",
            "observed": f"{counts['ready']} ready, {counts['blocked']} blocked, {counts['not_ready']} not ready",
            "unproven": INSTALL_UNPROVEN_BEFORE_EXECUTION,
            "next_action": next_action,
        }
        if fmt == "json":
            print(
                _install_json_envelope(
                    success=True,
                    mode="plan",
                    state=envelope_state,
                    summary={
                        **counts,
                        "execution_state": EXECUTION_STATE_NOT_STARTED,
                        "proof_ladder_state": envelope_state,
                        "confirmation_state": CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                        **summary_stage,
                    },
                    plans=_install_plan_payloads(plans),
                    proof_scope=_proof_scope_for_plans(plans),
                )
            )
        elif fmt == "csv":
            _print_install_csv(_install_plan_rows(plans))
        else:
            console.print(f"  State: {envelope_state} - {_install_state_meaning(envelope_state)}")
            console.print(
                f"  Execution: {EXECUTION_STATE_NOT_STARTED} - {_execution_state_meaning(EXECUTION_STATE_NOT_STARTED)}"
            )
            console.print(f"  Confirmation: {CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN}")
            console.print(f"  Next: {next_action}")
            console.print(
                f"\n[bold green]Dry run complete — {len(viable)} miner(s) named for route action[/bold green]"
            )
            console.print(
                "[green]Runtime-only routes do not write NAND; persistent routes still require route-specific recovery proof.[/green]"
            )
        return

    # Confirmation. Machine-readable output must not become an implicit
    # confirmation bypass for destructive installs.
    if not getattr(args, "yes", False):
        if fmt == "json":
            summary_stage = _install_stage_fields_for_confirmation_summary(plans)
            print(
                _install_json_envelope(
                    success=False,
                    mode="execute",
                    state=INSTALL_STATE_CONFIRMATION_REQUIRED,
                    summary={
                        "execution_state": EXECUTION_STATE_NOT_STARTED,
                        "proof_ladder_state": INSTALL_STATE_CONFIRMATION_REQUIRED,
                        "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                        **summary_stage,
                    },
                    plans=_install_plan_payloads(plans),
                    errors=[
                        _json_error(
                            "confirmation_required",
                            "Install execution requires explicit acknowledgement: type yes interactively or supply --yes after reviewing the plan. Review and acknowledge any route-specific risks separately.",
                            "confirmation",
                            details={
                                "hint": "Run with --dry-run/--plan first, then rerun with --yes to execute.",
                                "execution_state": EXECUTION_STATE_NOT_STARTED,
                                "confirmation_state": CONFIRMATION_STATE_REQUIRED,
                                "safety_note": (
                                    "Machine-readable output never implies confirmation; "
                                    "--yes is still required for destructive actions."
                                ),
                            },
                        )
                    ],
                    proof_scope=_proof_scope_for_plans(plans),
                )
            )
            return
        if fmt == "csv":
            _print_install_csv(_install_confirmation_rows(plans))
            return
        console.print(
            f"\n[bold yellow]About to execute DCENT_OS route action on {len(viable)} miner(s).[/bold yellow]"
        )
        console.print(
            "[yellow]Persistent routes may modify NAND/eMMC/SD; runtime-only routes stage validation on the running firmware and do not persist across reboot.[/yellow]"
        )
        console.print(
            "[yellow]Proceed only if the chosen route's board-specific recovery media and rollback proof are already prepared.[/yellow]"
        )
        console.print(
            "[bold yellow]EXPERIMENTAL routes are installable but not yet live-validated; typing yes explicitly acknowledges that maturity.[/bold yellow]"
        )
        console.print(
            f"[yellow]State: {INSTALL_STATE_CONFIRMATION_REQUIRED}; execution_state={EXECUTION_STATE_NOT_STARTED}; confirmation_state={CONFIRMATION_STATE_REQUIRED}.[/yellow]"
        )
        console.print(
            "[yellow]Review the recovery first step, artifact/device guidance, and route maturity in the plan output before confirming.[/yellow]"
        )
        confirm = console.input("\nProceed? (yes/no): ")
        if confirm.strip().lower() != "yes":
            console.print("Aborted.")
            return

    # Execute installs
    if fmt != "json":
        Console(stderr=fmt == "csv").print(
            f"Report an issue at {INSTALL_ISSUE_URL}. Attach evidence with {INSTALL_SUPPORT_COMMAND}.",
            markup=False,
        )
    if fmt == "table":
        console.print(
            f"\n[bold]Installing on {len(viable)} miner(s) (concurrency={concurrency})...[/bold]\n"
        )

    plan_by_ip = {m.ip: p for m, p in viable}
    braiins_pkg = getattr(args, "braiins_package", None)
    resume = bool(getattr(args, "resume", False))

    async def install_op(miner):
        plan = plan_by_ip.get(miner.ip)
        if plan is None:
            return BatchResult(miner=miner, success=False, error="No plan found")

        def on_progress(pct, msg):
            log.info(f"{miner.ip}: [{pct}%] {msg}")

        if resume:
            # W5 OTA: idempotent re-drive. resume_install probes the
            # on-target checkpoint (read-only, fail-closed), skips
            # destructive steps that already committed, and refuses to
            # resume an AMBIGUOUS state. It inherits the same blocked /
            # non-executable plan guards as execute_install.
            result = await resume_install(
                miner,
                plan,
                package,
                password=password,
                on_progress=on_progress,
                braiins_package_path=braiins_pkg,
            )
        else:
            result = await execute_install(
                miner,
                plan,
                package,
                password,
                on_progress,
                braiins_package_path=braiins_pkg,
            )
        return BatchResult(
            miner=miner,
            success=result.success,
            message=result.post_verify,
            error=result.error,
            data=result,
        )

    install_miners = [m for m, _ in viable]
    results = asyncio.run(
        run_batch(
            install_miners,
            install_op,
            concurrency=concurrency,
            label="Installing DCENTos",
            show_progress=(fmt == "table"),
        )
    )

    if fmt == "json":
        planning_errors = []
        for pr in plan_results:
            if pr.data is None:
                planning_errors.append(
                    _json_error(
                        "plan_creation_failed",
                        pr.error or "Failed to create plan",
                        "planning",
                        ip=pr.miner.ip,
                    )
                )

        result_payload = [_install_result_payload(r) for r in results]
        result_proof_scope = _proof_scope_for_results(results)
        summary_stage = _install_stage_fields_for_results_summary(results)
        summary_ladder = _proof_ladder_state_for_results(results)

        print(
            _install_json_envelope(
                success=all(r.success for r in results),
                mode="execute",
                state=INSTALL_STATE_EXECUTED
                if all(r.success for r in results)
                else INSTALL_STATE_FAILED,
                summary={
                    "execution_state": EXECUTION_STATE_COMPLETED
                    if all(r.success for r in results)
                    else EXECUTION_STATE_FAILED,
                    "proof_ladder_state": summary_ladder,
                    "confirmation_state": CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                    **summary_stage,
                },
                plans=_install_plan_payloads(plans),
                results=result_payload,
                errors=planning_errors,
                proof_scope=result_proof_scope,
            )
        )
        return

    if fmt == "csv":
        _print_install_csv(_install_result_rows(results))
        return

    # Results summary
    console.print("\n[bold]Results:[/bold]")
    for r in results:
        level, meaning = _user_level(r.data.plan) if r.data else ("Not ready", "")
        if r.success:
            console.print(f"  [green]{r.miner.ip}: {level} — {r.message}[/green]")
            console.print(f"    Meaning: {meaning}")
            discovered_ip = getattr(r.data, "discovered_ip", "") if r.data else ""
            if discovered_ip and discovered_ip != r.miner.ip:
                console.print(
                    f"    [yellow]New IP: the unit pulled a new DHCP lease across "
                    f"the reboot — it is now at {discovered_ip} (was {r.miner.ip}). "
                    f"Use {discovered_ip} for SSH and the dashboard.[/yellow]"
                )
            console.print(f"    SSH: {_post_execute_ssh_hint(r)}")
            if r.data and getattr(r.data, "evidence_dir", ""):
                console.print(f"    Evidence: {r.data.evidence_dir}")
        else:
            console.print(f"  [red]{r.miner.ip}: {level} — FAILED — {r.error}[/red]")
            console.print(f"    Meaning: {meaning}")
            if r.data and getattr(r.data, "evidence_dir", ""):
                console.print(f"    Evidence: {r.data.evidence_dir}")

    success_count = sum(1 for r in results if r.success)
    console.print(f"\n[bold]{success_count}/{len(results)} completed[/bold]")


def _display_plan(console: Console, plan: InstallPlan) -> None:
    """Display an install plan with checks."""
    ip = plan.miner.ip
    runtime_method = (
        "Runtime-only dcentrald deploy"
        if plan.execution_mode == "runtime_only"
        else "Not yet planned"
    )
    method_names = {
        InstallMethod.UBI_REPLACE: "UBI rootfs replace (safest)",
        InstallMethod.UBI_CREATE: "Create new UBI (full repartition)",
        InstallMethod.UBI_CREATE_INACTIVE: "Inactive-slot repartition (A/B, keeps rollback)",
        InstallMethod.SYSUPGRADE: "A/B sysupgrade",
        InstallMethod.STOCK_PHASE1: "Stock-direct two-reboot install",
        InstallMethod.STOCK_PHASE2: "Stock Phase 2 (UBI + rootfs)",
        InstallMethod.AMLOGIC_ROOTFS_WINDOW: "Amlogic rootfs-window lab write",
        InstallMethod.TARGET_SYSUPGRADE: "AM2 target sysupgrade (inactive-slot A/B)",
        None: runtime_method,
    }

    level, meaning = _user_level(plan)
    console.print(f"\n  [bold]{ip}[/bold] — [cyan]{level}[/cyan]")
    console.print(f"    Source: {plan.source_firmware}")
    console.print(f"    Board:  {plan.board_family} / {plan.board_target}")
    console.print(f"    Meaning: {meaning}")
    console.print(f"    Route:  {plan.route_id}")
    console.print(f"    Method: {method_names.get(plan.method, plan.method)}")
    console.print(f"    Route choice: {_route_choice_guidance_for_plan(plan)}")
    console.print(f"    Recovery first step: {_recovery_first_step_for_plan(plan)}")
    console.print(f"    Artifact/device guidance: {_artifact_device_guidance_for_plan(plan)}")
    stage = _install_stage_fields_for_plan(plan)
    console.print(f"    Proof ladder: {_install_state_for_plan(plan)}")
    console.print(f"    Proof scope: {_proof_scope_for_plan(plan)}")
    console.print(f"    Attempted: {stage['attempted']}")
    console.print(f"    Observed: {stage['observed']}")
    console.print(f"    Proof pending: {stage['unproven']}")
    console.print(f"    Next action: {stage['next_action']}")
    if plan.deployment_guidance:
        console.print(f"    Guidance: {plan.deployment_guidance}")
    if plan.artifact_state:
        console.print(f"    Artifact state: {plan.artifact_state}")
    if plan.artifact_guidance:
        console.print(f"    Artifact guidance: {plan.artifact_guidance}")
    if plan.persistent_planner_state:
        console.print(f"    Persistent planning: {plan.persistent_planner_state}")
    if plan.persistent_planner_guidance:
        console.print(f"    Persistent guidance: {plan.persistent_planner_guidance}")
    if plan.runtime_action_state:
        console.print(f"    Next runtime action: {plan.runtime_action_state}")
    if plan.runtime_action_guidance:
        console.print(f"    Runtime guidance: {plan.runtime_action_guidance}")
    if plan.runtime_action_command:
        console.print(f"    Runtime command: {plan.runtime_action_command}")
    if plan.lab_action_state:
        console.print(f"    Next guarded lab action: {plan.lab_action_state}")
    if plan.lab_action_guidance:
        console.print(f"    Lab guidance: {plan.lab_action_guidance}")
    if plan.lab_action_command:
        console.print(f"    Lab command: {plan.lab_action_command}")
    if plan.guarded_action_state:
        console.print(f"    Next guarded persistent action: {plan.guarded_action_state}")
    if plan.guarded_action_guidance:
        console.print(f"    Persistent action guidance: {plan.guarded_action_guidance}")
    if plan.guarded_action_command:
        console.print(f"    Persistent action command: {plan.guarded_action_command}")

    if plan.identity.mac:
        console.print(f"    MAC: {plan.identity.mac}")

    risk_warning = getattr(plan, "risk_warning", None)
    if risk_warning is not None:
        for line in risk_warning.render_lines():
            console.print(f"    [yellow]{line}[/yellow]")

    # Display blockers from install plan (firmware-type logic)
    for blocker in plan.blockers:
        # Check if this blocker came from a preflight check (avoid dupes)
        if not any(blocker == f"{c.label}: {c.detail}" for c in plan.checks):
            console.print(f"    [red]BLOCKER: {blocker}[/red]")

    # Display preflight checks (deduplicated — don't re-show blockers already shown above)
    shown_blockers = set(plan.blockers)
    for check in plan.checks:
        check_str = f"{check.label}: {check.detail}"
        if check.severity == Severity.BLOCKER:
            if check_str not in shown_blockers:
                console.print(f"    [red]BLOCKER: {check.label} — {check.detail}[/red]")
        elif check.severity == Severity.WARNING:
            console.print(f"    [yellow]WARNING: {check.label} — {check.detail}[/yellow]")
