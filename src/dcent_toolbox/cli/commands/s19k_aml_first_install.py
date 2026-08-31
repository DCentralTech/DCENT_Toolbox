# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent s19k-aml-first-install` — typed S19k Pro Amlogic (A113D/AXG)
first-install capsule contract, offline capsule inspection, the staged
NAND first-install plan, and the refuse-by-default production apply gate.

Subcommands:

* ``contract`` — print the typed capsule contract the image-builder
  project builds against (offline).
* ``inspect``  — offline verdict for a candidate transition capsule
  (Ed25519 ``MANIFEST.sig`` against the pinned D-Central release key +
  exact AML/NAND geometry agreement with the dcentos contract). Exit 0
  only on ``capsule_ready``.
* ``plan``     — the staged ladder for the S19k Pro target + source
  dialect: Track-1 precedent → capsule → live layout capture → full-mtd5
  backup + restore proof → dry-run → the CLEAR_FOR_FLASH apply gate.
  Plan-only; never contacts a miner, never authorizes a write.
* ``backup``   — plan by default; the explicit read-only execution flag
  launches the byte-pinned packaged dcentos ``--backup-only`` bundle. Its
  output is a physical backup candidate, not a stock-recovery rehearsal or
  production-executor admission.
* ``apply``    — offline refusal by default. ``--execute`` selects the
  production-shaped executor: exact capsule/image/stage1 + per-unit recovery
  admission, one-shot authority, strict pinned-host-key SSH, target preflight,
  transfer/readback, install/commit, and recovery. It intentionally stops
  before reboot because the authenticated postboot witness is not built.
  Both independent flash interlocks are false today, so target contact remains
  unreachable. ``--export-stage1-requests`` creates the exact offline signing
  bundle; the online Toolbox accepts detached signatures only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core import s19k_aml_backup as backup_core
from dcent_toolbox.core import s19k_aml_first_install as sfi_core
from dcent_toolbox.core import s19k_aml_install_executor as production_executor

from dcent_toolbox.core.s19k_aml_first_install import (
    MECHANISM_MTD5_ROOTFS_WINDOW_FLAG_COMMIT,
    SOURCE_LAYOUTS,
    S19K_AML_TARGET,
    S19kAmlApplyAuthorization,
    apply_s19k_aml_first_install,
    inspect_s19k_aml_capsule,
    plan_s19k_aml_first_install,
    s19k_aml_first_install_contract,
)

_VERDICT_COLORS = {
    "capsule_ready": "green",
    "capsule_missing": "red",
    "capsule_unreadable": "red",
    "capsule_manifest_invalid": "red",
    "capsule_signature_untrusted": "red",
    "capsule_geometry_mismatch": "yellow",
    "capsule_checksum_mismatch": "yellow",
    "capsule_contract_mismatch": "yellow",
    "capsule_test_fixture": "yellow",
    "capsule_production_image_unverified": "yellow",
    "capsule_stage1_unapproved": "yellow",
    "capsule_not_published": "yellow",
}

_STAGE_COLORS = {
    "satisfied_precedent_not_authority": "cyan",
    "satisfied": "green",
    "ready_for_operator": "cyan",
    "blocked_by_capsule": "yellow",
    "blocked_until_witnessed": "yellow",
    "refused_clear_for_flash_false": "yellow",
}

_APPLY_STATE_COLORS = {
    "refused_clear_for_flash_false": "yellow",
    "refused_toolbox_clear_for_flash_false": "yellow",
    "refused_dcentos_clear_for_flash_false": "yellow",
    "refused_production_execution_not_ready": "yellow",
    "stage1_signing_requests_exported_offline": "cyan",
    "install_commit_verified_no_reboot_postboot_witness_required": "yellow",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "s19k-aml-first-install",
        help="S19k Pro AML NAND first-install capsule contract + gated production executor",
        description=(
            "The typed contract for the Antminer S19k Pro Amlogic (A113D/"
            "AXG) NAND first-install transition capsule (the campaign step "
            "after the 2026-08-29 bounded Track-1 work proof completed with "
            "both UARTs credited: a released, signed DCENT_OS image "
            "installable via the toolbox), an offline capsule inspector "
            "with exact AML/NAND geometry agreement against the dcentos "
            "contract modules, the staged plan, and a refuse-by-default "
            "production executor. Both independent flash interlocks remain "
            "false, so today's apply path stops before target contact."
        ),
        epilog=(
            "Examples:\n"
            "  dcent s19k-aml-first-install contract\n"
            "  dcent s19k-aml-first-install inspect --capsule DCENT_FIRSTINSTALL_AM3_S19kPro_v1.tar.gz\n"
            "  dcent s19k-aml-first-install plan --board-target am3-s19kpro --source braiins-aml-s19k\n"
            "  dcent s19k-aml-first-install backup <ip> --artifact-dir <new-dir> --known-hosts <file>\n"
            "  dcent s19k-aml-first-install apply --capsule <tar.gz> --artifact-dir <dir>   # refuses: no authority\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    subs.add_parser(
        "contract",
        help="Print the typed S19k Pro AML capsule contract (offline)",
    )

    inspect = subs.add_parser(
        "inspect",
        help="Offline verdict for a candidate S19k Pro AML transition capsule",
    )
    inspect.add_argument(
        "--capsule",
        required=True,
        metavar="PATH",
        help="Candidate capsule (.tar.gz) to inspect offline",
    )

    plan = subs.add_parser("plan", help="Staged S19k Pro AML first-install plan (plan-only)")
    plan.add_argument(
        "--board-target",
        required=True,
        help=f"Board target ({S19K_AML_TARGET}; aliases am3-s19k, am3-aml-s19kpro)",
    )
    plan.add_argument(
        "--source",
        required=True,
        help=f"Source firmware dialect ({', '.join(sorted(SOURCE_LAYOUTS))}; Bitmain stock is refused)",
    )
    plan.add_argument(
        "--capsule",
        metavar="PATH",
        help="Optional candidate capsule to bind into the plan",
    )

    backup = subs.add_parser(
        "backup",
        help="Packaged exact S19k backup-only capture (plan unless explicitly authorized)",
    )
    backup.add_argument("target", metavar="IP", help="Exact S19k Pro bridge-firmware IPv4")
    backup.add_argument(
        "--artifact-dir",
        required=True,
        metavar="NEW_DIR",
        help="New no-clobber private directory for per-unit backup evidence",
    )
    backup.add_argument(
        "--known-hosts",
        required=True,
        metavar="PATH",
        help="Existing non-empty non-symlink OpenSSH known_hosts file",
    )
    backup.add_argument(
        "--password-env",
        default="DCENT_S19K_SSH_PASSWORD",
        metavar="NAME",
        help=(
            "Environment variable containing the root SSH password; omitted values use "
            "the SSH agent/default keys and secrets never enter argv"
        ),
    )
    backup.add_argument(
        "--execute-read-only-backup",
        action="store_true",
        help=(
            "Explicitly authorize target contact for the exact packaged --backup-only "
            "capture; grants no NAND write or recovery claim"
        ),
    )
    backup.add_argument(
        "--accept-braiins-model-soc-identity",
        action="store_true",
        help=(
            "BraiinsOS units ship no readable carrier-PCB source (no /config, no "
            "cXX device-tree token, no sysfs eeprom). Explicitly admit the "
            "alternative evidence tuple: exact BOS_MODEL S19k Pro model + A113D/"
            "AXG SoC + zero PCB tokens in any stock channel + a conflict-free "
            "BHB56 (05:11) hashboard EEPROM observation. The identity receipt "
            "records pcb_observation=unavailable-braiins."
        ),
    )

    apply = subs.add_parser(
        "apply",
        help="Offline gate by default; --execute selects the dual-interlocked production executor",
    )
    apply.add_argument(
        "--capsule",
        required=True,
        metavar="PATH",
        help="Capsule to admit (must inspect capsule_ready)",
    )
    apply.add_argument(
        "--artifact-dir",
        required=True,
        metavar="DIR",
        help="Rollback artifact dir (nand_env.bak + mtd5_pre_install.bin + nandrecovery_env.bin)",
    )
    apply.add_argument(
        "--execute",
        action="store_true",
        help="Select production execution (still blocked before transport while either interlock is false)",
    )
    apply.add_argument(
        "--export-stage1-requests",
        metavar="DIR",
        help=(
            "Create a new exact per-unit request bundle for an offline "
            "release-key custodian; performs no target contact"
        ),
    )
    apply.add_argument(
        "--stage1-signature-dir",
        metavar="DIR",
        help=(
            "Detached signing bundle containing the exact request files and "
            "their raw 64-byte .sig siblings; no private key is accepted"
        ),
    )
    apply.add_argument(
        "--source",
        choices=sorted(SOURCE_LAYOUTS),
        help="Exact currently running bridge-firmware source layout",
    )
    apply.add_argument(
        "--target",
        metavar="IP",
        help="Exact S19k Pro target IP",
    )
    apply.add_argument(
        "--target-host-key-sha256",
        default="",
        metavar="HEX",
        help="SHA-256 hex of the admitted SSH server public-key bytes",
    )
    apply.add_argument(
        "--target-identity-sha256",
        default="",
        metavar="HEX",
        help="SHA-256 of identity_tuple_pre.txt in this unit's backup evidence",
    )
    apply.add_argument(
        "--target-identity-profile",
        choices=[production_executor.CURRENT_CUSTODY_IDENTITY_PROFILE],
        help=(
            "Exact live hashboard population profile admitted by the reviewed "
            "custody/restart protocol (currently the .80 two-BHB56903 unit only)"
        ),
    )
    apply.add_argument(
        "--known-hosts",
        metavar="PATH",
        help="Existing strict known_hosts file (RejectPolicy; never TOFU)",
    )
    apply.add_argument(
        "--private-key",
        metavar="PATH",
        help="Optional root SSH private key",
    )
    apply.add_argument(
        "--password-env",
        default="DCENT_S19K_SSH_PASSWORD",
        metavar="NAME",
        help="Environment variable containing the root SSH password (never put it on argv)",
    )
    apply.add_argument(
        "--authorize-install",
        action="store_true",
        help="Operator authorizes this exact install (authority flag 1/3)",
    )
    apply.add_argument(
        "--acknowledge-rollback-rail",
        action="store_true",
        help="Operator acknowledges the recovery-flag 0x02 recover_to_stock rail (flag 2/3)",
    )
    apply.add_argument(
        "--accept-clear-for-flash",
        action="store_true",
        help="Operator accepts the CLEAR_FOR_FLASH boundary is deliberately still false (flag 3/3)",
    )
    apply.add_argument(
        "--acknowledge-safeoff-custody",
        action="store_true",
        help="Acknowledge independent cooling/power custody and GPIO437 SafeOff",
    )
    apply.add_argument(
        "--acknowledge-postboot-witness-required",
        action="store_true",
        help=(
            "Acknowledge that persistent reboot is a separate authenticated "
            "witness gate; this executor does not reboot the unit"
        ),
    )
    apply.add_argument(
        "--confirmation-token",
        default="",
        metavar="TOKEN",
        help="Legacy offline token or target/evidence-bound S19K-AML-INSTALL/V2 token with --execute",
    )
    parser.set_defaults(func=run)


def _print_contract(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        "[bold]S19k Pro AML first-install capsule contract[/bold] "
        f"(schema {payload['schema']}, package_type {payload['package_type']})"
    )
    console.print(f"  container: {payload['container']}")
    console.print(f"  signature: {payload['signature']}")
    console.print(f"  mechanism: {payload['transition_mechanism']}")
    console.print(f"  rollback rail: {payload['rollback_rail']}")
    console.print(f"  geometry authority: {payload['geometry_authority']}")
    console.print("  manifest fields:")
    for name, rule in payload["manifest_fields"].items():
        console.print(f"    [cyan]{name}[/cyan]: {rule}")
    console.print(f"  required members: {payload['required_members']}")
    console.print(f"  naming: {payload['naming_convention']}")
    console.print(f"  anti-forgery: {payload['anti_forgery']}")
    console.print(f"  flash gate: {payload['clear_for_flash']}")
    console.print(
        f"  [yellow]precedent, not authority:[/yellow] {payload['precedent_not_authority']}"
    )


def _print_capsule(report: dict[str, Any]) -> None:
    console = Console()
    verdict = report["verdict"]
    color = _VERDICT_COLORS.get(verdict, "yellow")
    console.print(f"[{color}]Capsule verdict: {verdict}[/{color}]")
    console.print(f"  path: {report['capsule_path']}")
    if report["capsule_sha256"]:
        console.print(f"  sha256: {report['capsule_sha256']} ({report['capsule_bytes']} bytes)")
    if report["board_target"]:
        console.print(
            f"  board: {report['board_target']} version={report['version'] or '-'} "
            f"mechanism={report['transition_mechanism'] or '-'}"
        )
    if report["accepted_source_layouts"]:
        console.print("  accepts: " + ", ".join(report["accepted_source_layouts"]))
    if report["members"]:
        console.print(
            f"  members: {', '.join(report['members'])} ({report['payload_bytes']} payload bytes)"
        )
    if report["signature_state"]:
        console.print(f"  signature: {report['signature_state']}")
    if report["geometry_state"]:
        console.print(f"  geometry: {report['geometry_state']}")
    for failure in report["failures"]:
        console.print(f"  [red]failure:[/red] {failure}")


def _print_plan(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]S19k Pro AML first-install plan[/bold]: {payload['model']} "
        f"from {payload['source_layout']}"
    )
    console.print(f"  mechanism: {payload['transition_mechanism']}")
    console.print(f"  rollback rail: {payload['rollback_rail']}")
    console.print(f"  expected capsule: {payload['expected_capsule']}")
    if payload["capsule"]:
        console.print(f"  capsule: {payload['capsule']['verdict']}")
    console.print(f"  apply gate: {payload['apply_gate']}")
    table = Table(title="Staged ladder (plan-only)")
    table.add_column("#")
    table.add_column("stage")
    table.add_column("state")
    table.add_column("plan command")
    for stage in payload["stages"]:
        color = _STAGE_COLORS.get(stage["state"], "yellow")
        table.add_row(
            str(stage["order"]),
            stage["name"],
            f"[{color}]{stage['state']}[/{color}]",
            stage["plan_command"],
        )
    Console().print(table)
    console.print("  preflight:")
    for item in payload["preflight"]:
        console.print(f"    - {item}")
    console.print("  blockers:")
    for item in payload["blockers"]:
        console.print(f"    [red]-[/red] {item}")
    console.print("  [yellow]precedent, not authority:[/yellow] " + payload["precedent_note"])
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']} | "
        f"live executor: {payload['live_executor']}"
    )


def _print_apply(report: dict[str, Any]) -> None:
    console = Console()
    state = report["state"]
    color = _APPLY_STATE_COLORS.get(state, "red")
    console.print(f"[{color}]Apply gate state: {state}[/{color}]")
    console.print(f"  capsule: {report.get('capsule_path', '-')}")
    console.print(f"  artifact dir: {report.get('artifact_dir', '-')}")
    if report.get("capsule_verdict"):
        console.print(
            f"  capsule verdict: {report['capsule_verdict']} "
            f"({report.get('capsule_sha256') or '-'})"
        )
    if report.get("expected_confirmation_token"):
        console.print(f"  expected token: {report['expected_confirmation_token']}")
    for failure in report.get("failures", []):
        console.print(f"  [red]refusal:[/red] {failure}")
    if report.get("planned_execution"):
        table = Table(title="Planned execution")
        table.add_column("step")
        table.add_column("action")
        table.add_column("target")
        for step in report["planned_execution"]:
            table.add_row(str(step["step"]), step["action"], step["target"])
        Console().print(table)
    console.print(
        f"  executed: {report.get('executed', False)} | device_contact: "
        f"{report.get('device_contact', 'none')} | clear_for_flash: "
        f"{report.get('clear_for_flash', False)}"
    )


def _emit_apply(payload: dict[str, Any], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    else:
        _print_apply(payload)


def _emit_backup(payload: dict[str, Any], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(payload, indent=2))
        return
    console = Console()
    console.print(f"[bold]S19k Pro packaged backup[/bold]: {payload['state']}")
    console.print(f"  target: {payload.get('target', '-')}")
    console.print(f"  artifact dir: {payload.get('artifact_dir', '-')}")
    console.print(f"  bundle: {payload.get('bundle_id', '-')}")
    console.print(
        f"  backup_only: {payload.get('backup_only', True)} | "
        f"clear_for_flash: {payload.get('clear_for_flash', False)} | "
        f"executor_admitted: {payload.get('executor_admitted', False)}"
    )
    for failure in payload.get("failures", []):
        console.print(f"  [red]refusal:[/red] {failure}")
    if payload.get("next_gate"):
        console.print(f"  [yellow]next gate:[/yellow] {payload['next_gate']}")


def _run_backup(args: argparse.Namespace, output_format: str) -> int:
    try:
        plan = backup_core.build_s19k_backup_capture_plan(
            args.target,
            args.artifact_dir,
            args.known_hosts,
            password_env=args.password_env,
            accept_braiins_model_soc_identity=bool(
                getattr(args, "accept_braiins_model_soc_identity", False)
            ),
        )
    except backup_core.S19kBackupCaptureError as exc:
        _emit_backup(
            {
                "state": "refused_backup_plan",
                "target": str(getattr(args, "target", "") or ""),
                "artifact_dir": str(getattr(args, "artifact_dir", "") or ""),
                "backup_only": True,
                "clear_for_flash": False,
                "nand_write_authorized": False,
                "executor_admitted": False,
                "device_contact": "none",
                "network_contact": "none",
                "failures": [str(exc)],
            },
            output_format,
        )
        return 2

    payload = plan.to_dict()
    payload.update(
        {
            "state": "refused_missing_read_only_backup_authority",
            "executed": False,
            "failures": [
                "pass --execute-read-only-backup to authorize this exact read-only target capture"
            ],
            "next_gate": (
                "capture remains separate from the independently witnessed stock-recovery "
                "rehearsal receipt required by executor admission"
            ),
        }
    )
    if not bool(args.execute_read_only_backup):
        _emit_backup(payload, output_format)
        return 1
    try:
        result = backup_core.execute_s19k_backup_capture(
            plan, authorize_read_only_backup=True
        )
    except backup_core.S19kBackupCaptureError as exc:
        payload.update(
            {
                "state": "backup_capture_refused_or_failed",
                "device_contact": f"{plan.target} may have been contacted after local gates",
                "network_contact": "strict pinned-known-hosts SSH may have been attempted",
                "failures": [str(exc)],
            }
        )
        _emit_backup(payload, output_format)
        return 1
    payload.update(result)
    payload["executed"] = True
    payload["failures"] = []
    _emit_backup(payload, output_format)
    return 0


def _production_apply_base(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "state": "refused_production_admission",
        "capsule_path": str(getattr(args, "capsule", "") or ""),
        "artifact_dir": str(getattr(args, "artifact_dir", "") or ""),
        "capsule_verdict": "",
        "capsule_sha256": "",
        "expected_confirmation_token": "",
        "failures": [],
        "planned_execution": [],
        "executed": False,
        "device_contact": "none",
        "network_contact": "none",
        "clear_for_flash": False,
        "production_execution_ready": (production_executor.PRODUCTION_EXECUTION_READY),
        "release_private_key_loaded": False,
    }


def _run_production_apply(args: argparse.Namespace, output_format: str) -> int:
    """Run offline preparation or the dual-interlocked production path."""

    payload = _production_apply_base(args)
    export_dir = str(getattr(args, "export_stage1_requests", "") or "")
    execute = bool(getattr(args, "execute", False))
    if execute and export_dir:
        payload["state"] = "refused_conflicting_production_modes"
        payload["failures"] = ["--execute and --export-stage1-requests are mutually exclusive"]
        _emit_apply(payload, output_format)
        return 2

    required = {
        "--source": getattr(args, "source", None),
        "--target": getattr(args, "target", None),
        "--target-host-key-sha256": getattr(args, "target_host_key_sha256", None),
        "--target-identity-sha256": getattr(args, "target_identity_sha256", None),
        "--target-identity-profile": getattr(args, "target_identity_profile", None),
    }
    missing = [name for name, value in required.items() if not value]
    if missing:
        payload["state"] = "refused_missing_production_inputs"
        payload["failures"] = ["required for production: " + ", ".join(missing)]
        _emit_apply(payload, output_format)
        return 2

    try:
        admission = production_executor.admit_s19k_production_install(
            args.capsule,
            args.artifact_dir,
            source_layout=str(args.source),
            target_host=str(args.target),
            target_host_key_sha256=str(args.target_host_key_sha256),
            target_identity_sha256=str(args.target_identity_sha256),
            target_identity_profile=str(args.target_identity_profile),
        )
    except production_executor.S19kExecutorError as exc:
        payload["failures"] = [str(exc)]
        _emit_apply(payload, output_format)
        return 1

    payload.update(
        {
            "capsule_verdict": "capsule_ready",
            "capsule_sha256": admission.capsule_sha256,
            "expected_confirmation_token": (
                production_executor.execution_confirmation_token(admission)
            ),
            "scope_id": admission.scope_id,
            "target": admission.target_host,
            "target_identity_sha256": admission.target_identity_sha256,
            "target_identity_profile": admission.target_identity_profile,
        }
    )

    if export_dir:
        try:
            exported = production_executor.export_stage1_signing_request(admission, export_dir)
        except production_executor.S19kExecutorError as exc:
            payload["state"] = "refused_stage1_signing_request_export"
            payload["failures"] = [str(exc)]
            _emit_apply(payload, output_format)
            return 1
        payload.update(exported)
        _emit_apply(payload, output_format)
        return 0

    authorization = production_executor.S19kExecutionAuthorization(
        scope_id=admission.scope_id,
        target_identity_sha256=admission.target_identity_sha256,
        allow_exact_install=bool(getattr(args, "authorize_install", False)),
        acknowledge_stock_restore=bool(getattr(args, "acknowledge_rollback_rail", False)),
        acknowledge_safeoff_custody=bool(getattr(args, "acknowledge_safeoff_custody", False)),
        acknowledge_postboot_witness_required=bool(
            getattr(args, "acknowledge_postboot_witness_required", False)
        ),
        accept_dual_clear_for_flash=bool(getattr(args, "accept_clear_for_flash", False)),
        confirmation_token=str(getattr(args, "confirmation_token", "") or ""),
    )
    try:
        production_executor.validate_execution_authorization(admission, authorization)
    except production_executor.S19kExecutorError as exc:
        payload["state"] = "refused_operator_authority_mismatched"
        payload["failures"] = [str(exc)]
        _emit_apply(payload, output_format)
        return 1

    # These are checked explicitly before constructing a transport.  Core
    # repeats the checks so direct library callers cannot bypass the CLI.
    if sfi_core.CLEAR_FOR_FLASH is not True:
        payload["state"] = "refused_toolbox_clear_for_flash_false"
        payload["failures"] = ["Toolbox CLEAR_FOR_FLASH is false"]
        _emit_apply(payload, output_format)
        return 1
    if production_executor.DCENTOS_MUTATION_CONTRACT.clear_for_flash is not True:
        payload["state"] = "refused_dcentos_clear_for_flash_false"
        payload["failures"] = ["dcentos mutation-contract CLEAR_FOR_FLASH is false"]
        _emit_apply(payload, output_format)
        return 1
    if production_executor.PRODUCTION_EXECUTION_READY is not True:
        payload["state"] = "refused_production_execution_not_ready"
        payload["failures"] = list(production_executor.PRODUCTION_EXECUTION_BLOCKERS)
        _emit_apply(payload, output_format)
        return 1

    signature_dir = str(getattr(args, "stage1_signature_dir", "") or "")
    known_hosts = str(getattr(args, "known_hosts", "") or "")
    if not signature_dir or not known_hosts:
        payload["state"] = "refused_missing_transport_inputs"
        payload["failures"] = ["--stage1-signature-dir and --known-hosts are required"]
        _emit_apply(payload, output_format)
        return 2
    password_env = str(getattr(args, "password_env", "DCENT_S19K_SSH_PASSWORD") or "")
    if not password_env or any(
        char not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_"
        for char in password_env
    ):
        payload["state"] = "refused_invalid_password_environment"
        payload["failures"] = ["--password-env is not an exact environment name"]
        _emit_apply(payload, output_format)
        return 2
    password = os.environ.get(password_env)
    private_key = getattr(args, "private_key", None)
    if not password and not private_key:
        payload["state"] = "refused_missing_ssh_authentication"
        payload["failures"] = [f"set {password_env} or provide --private-key for target SSH"]
        _emit_apply(payload, output_format)
        return 2
    try:
        stage1_authorization = production_executor.load_stage1_authorization(
            admission, signature_dir
        )
        transport = production_executor.ParamikoS19kTargetTransport(
            production_executor.StrictSshConfig(
                host=admission.target_host,
                host_key_sha256=admission.target_host_key_sha256,
                known_hosts=known_hosts,
                password=password,
                private_key=str(private_key) if private_key else None,
            )
        )
        result = production_executor.execute_s19k_production_install(
            admission, authorization, stage1_authorization, transport
        )
    except production_executor.S19kExecutorError as exc:
        payload["state"] = "execution_failed_or_recovery_required"
        payload["failures"] = [str(exc)]
        payload["device_contact"] = admission.target_host
        payload["network_contact"] = "strict pinned-host-key SSH attempted"
        _emit_apply(payload, output_format)
        return 1

    payload.update(result.to_dict())
    payload.update(
        {
            "executed": True,
            "device_contact": admission.target_host,
            "network_contact": "strict pinned-host-key SSH",
            "clear_for_flash": True,
            "stage1_authorization_receipt": (
                production_executor.stage1_authorization_receipt(stage1_authorization)
            ),
            "failures": [
                "authenticated persistent postboot witness remains required; "
                "the executor deliberately did not reboot"
            ],
        }
    )
    _emit_apply(payload, output_format)
    # A committed install without the separately authenticated reboot witness
    # is intentionally non-zero and is never reported as production complete.
    return 1


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.mode == "contract":
        payload = s19k_aml_first_install_contract()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_contract(payload)
        return 0

    if args.mode == "inspect":
        report = inspect_s19k_aml_capsule(args.capsule)
        if output_format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            _print_capsule(report.to_dict())
        return 0 if report.verdict == "capsule_ready" else 1

    if args.mode == "plan":
        try:
            plan = plan_s19k_aml_first_install(
                args.board_target, args.source, capsule_path=args.capsule
            )
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        payload = plan.to_dict()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_plan(payload)
        return 0

    if args.mode == "backup":
        return _run_backup(args, output_format)

    if bool(getattr(args, "execute", False)) or getattr(args, "export_stage1_requests", None):
        return _run_production_apply(args, output_format)

    # Legacy offline apply gate (run-dry; refuses by construction). No authority flags
    # at all -> the pure missing-authority refusal (authorization=None);
    # any flag present -> the typed authorization object is validated.
    authority_present = bool(
        getattr(args, "authorize_install", False)
        or getattr(args, "acknowledge_rollback_rail", False)
        or getattr(args, "accept_clear_for_flash", False)
        or getattr(args, "confirmation_token", "")
    )
    if not authority_present:
        report = apply_s19k_aml_first_install(args.capsule, args.artifact_dir)
    else:
        authorization = S19kAmlApplyAuthorization(
            authorize_install=bool(getattr(args, "authorize_install", False)),
            acknowledge_rollback_rail=bool(getattr(args, "acknowledge_rollback_rail", False)),
            accept_clear_for_flash=bool(getattr(args, "accept_clear_for_flash", False)),
            confirmation_token=str(getattr(args, "confirmation_token", "") or ""),
        )
        report = apply_s19k_aml_first_install(
            args.capsule, args.artifact_dir, authorization=authorization
        )
    payload = report.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    else:
        _print_apply(payload)
    # Every reachable apply state today is a refusal (run-dry gate): the
    # command never exits 0 because nothing is ever applied. Automation
    # must key on `state`, not the exit code.
    return 1
