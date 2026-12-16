# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent am2-first-install` — typed first-install capsule contract, offline
capsule inspection, and the staged AM2/XIL vendor-source first-install plan
(Wave 3 of the stock→DCENT_OS OTA roadmap).

Subcommands:

* ``contract`` — print the typed capsule contract the firmware project
  builds against (offline).
* ``inspect`` — offline verdict for a candidate first-install capsule
  (Ed25519 ``MANIFEST.sig`` against the pinned D-Central release key).
  Exit 0 only on ``capsule_ready``.
* ``plan``    — the staged ladder for one board target + source layout:
  capsule → recovery media → full-NAND backup → dry-run → witnessed
  capstone. Plan-only; never contacts a miner, never authorizes a write.
* ``execute`` — confirmed dual-UBI transaction through pinned root SSH.
* ``resume`` — status, interrupted-write resume, or saved boot-tuple rollback.
* ``prepare-unit-evidence`` — explicitly read a Lux unit against an existing backup.
* ``inspect-unit-evidence`` — inspect its retained unsigned public record offline.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.am2_xil_first_install import (
    FIRST_INSTALL_TARGETS,
    SOURCE_LAYOUTS,
    first_install_capsule_contract,
    inspect_am2_first_install_capsule,
    plan_am2_first_install,
)

_VERDICT_COLORS = {
    "capsule_ready": "green",
    "capsule_missing": "red",
    "capsule_unreadable": "red",
    "capsule_manifest_invalid": "red",
    "capsule_signature_untrusted": "red",
    "capsule_contract_mismatch": "yellow",
    "capsule_checksum_mismatch": "yellow",
    "capsule_not_published": "yellow",
}

_STAGE_COLORS = {
    "satisfied": "green",
    "ready_for_operator": "cyan",
    "blocked_by_capsule": "yellow",
    "operator_gated_executor_not_built": "yellow",
    "executor_inputs_incomplete": "yellow",
    "ready_for_qualified_tester": "cyan",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "am2-first-install",
        help="AM2/XIL first-install capsule, plan, dual-UBI execution and rollback",
        description=(
            "Inspect and plan AM2/XIL first-install capsules offline. "
            "The execute command installs a qualified tester's exact dual-UBI "
            "capsule through authenticated SSH with a full NAND backup and "
            "recovery image. Resume can inspect, continue or roll back the "
            "retained transaction. No command reboots automatically."
        ),
        epilog=(
            "Examples:\n"
            "  dcent am2-first-install contract\n"
            "  dcent am2-first-install inspect --capsule DCENT_FIRSTINSTALL_XIL3_S19jPro_v1.tar.gz\n"
            "  dcent am2-first-install plan --board-target am2-s19jpro-zynq --source braiins-dual-ubi-mtd7-mtd8\n"
            "  dcent am2-first-install plan --board-target am2-s19pro --source stock-3part-single-slot --capsule <path>\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    subs.add_parser(
        "contract",
        help="Print the typed first-install capsule contract (offline)",
    )

    inspect = subs.add_parser(
        "inspect",
        help="Offline verdict for a candidate first-install capsule",
    )
    inspect.add_argument(
        "--capsule",
        required=True,
        metavar="PATH",
        help="Candidate capsule (.tar.gz) to inspect offline",
    )

    plan = subs.add_parser("plan", help="Staged first-install plan (plan-only)")
    plan.add_argument(
        "--board-target",
        required=True,
        help=(
            "AM2 first-install board target "
            f"({', '.join(sorted(FIRST_INSTALL_TARGETS))}; aliases accepted)"
        ),
    )
    plan.add_argument(
        "--source",
        required=True,
        help=f"Source firmware layout ({', '.join(sorted(SOURCE_LAYOUTS))})",
    )
    plan.add_argument(
        "--capsule",
        metavar="PATH",
        help="Optional candidate capsule to bind into the plan",
    )
    execute = subs.add_parser(
        "execute", help="Execute an admitted dual-UBI or stock8 transition capsule; no reboot",
        description="Requires full NAND backup and physically usable recovery media. "
                    "--yes confirms this experimental first install; no prior DCENT boot proof is required.",
    )
    for flag in ("capsule", "board-target", "source", "mac", "hwid", "artifact-dir",
                 "recovery-image", "recovery-sha256", "config", "session"):
        execute.add_argument("--" + flag, required=True)
    execute.add_argument("--network-config", type=Path,
                         help="Stock8 explicit IP/MASK/GW/DNS data; empty file preserves DHCP")
    prepare_evidence = subs.add_parser(
        "prepare-unit-evidence",
        help="Read a Lux unit against an existing full backup and save public evidence; no install",
        description="Explicit read-only SSH observation and complete NAND hash comparison. "
                    "Uses an EXISTING backup; does not capture NAND or authorize installation. "
                    "Record publication requires a supported POSIX host.",
    )
    inspect_evidence = subs.add_parser(
        "inspect-unit-evidence", help="Inspect retained Lux public evidence and local artifacts offline",
    )
    for command in (prepare_evidence, inspect_evidence):
        for flag in ("board-target", "capsule", "artifact-dir"):
            command.add_argument("--" + flag, required=True)
    prepare_evidence.add_argument("--output", required=True, type=Path,
                                  help="New absolute public-evidence JSON path; never overwrites")
    prepare_evidence.add_argument("--host", required=True)
    prepare_evidence.add_argument("--known-hosts", required=True, type=Path,
                                  help="Operator-pinned SSH known_hosts; new keys are rejected")
    prepare_evidence.add_argument("--identity-file")
    prepare_evidence.add_argument("--password-env", default="DCENT_MINER_PASSWORD")
    prepare_evidence.add_argument("--confirm-read-only-contact", action="store_true",
                                  help="Explicitly authorize observation and NAND hashes; no write/reboot")
    prepare_evidence.add_argument("--confirm-non-fan-install", action="store_true",
                                  help="Separate existing protected-unit non-fan-operation acknowledgement")
    inspect_evidence.add_argument("--evidence", required=True, type=Path)
    resume = subs.add_parser("resume", help="Inspect, resume or roll back a retained first-install session")
    resume.add_argument("--session", required=True)
    resume.add_argument("--action", choices=("status", "install", "rollback", "restore-kernel", "restore-stock-kernel"), default="status")
    resume.add_argument("--postboot", action="store_true",
                        help="Use dual-UBI preserved /data transaction and saved recovery SSH credential")
    resume.add_argument("--recovery-boot", action="store_true",
                        help="Stock8: reconnect to the authenticated RAM recovery stage with the saved SSH credential")
    backup = subs.add_parser("backup-stock8", help="Read all eight stock NAND partitions and capture the original serial")
    for flag in ("board-target", "mac", "artifact-dir"):
        backup.add_argument("--" + flag, required=True)
    restore = subs.add_parser("restore-stock8", help="Restore full retained stock NAND from RAM recovery; kernel last, no reboot")
    for flag in ("session", "artifact-dir", "capsule", "restore-session"):
        restore.add_argument("--" + flag, required=True)
    for command in (execute, resume, backup, restore):
        command.add_argument("--host", required=True)
        command.add_argument("--known-hosts", required=True,
                             help="Operator-pinned SSH known_hosts file; new keys are rejected")
        command.add_argument("--identity-file", help="SSH private-key file")
        command.add_argument("--password-env", default="DCENT_MINER_PASSWORD",
                             help="Environment variable containing SSH password")
        command.add_argument("--yes", action="store_true")
    parser.set_defaults(func=run)


def _print_contract(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        "[bold]AM2/XIL first-install capsule contract[/bold] "
        f"(schema {payload['schema']}, package_type {payload['package_type']})"
    )
    console.print(f"  container: {payload['container']}")
    console.print(f"  signature: {payload['signature']}")
    console.print("  manifest fields:")
    for name, rule in payload["manifest_fields"].items():
        console.print(f"    [cyan]{name}[/cyan]: {rule}")
    console.print("  required members:")
    for mechanism, rule in payload["required_members"].items():
        console.print(f"    [cyan]{mechanism}[/cyan]: {rule}")
    console.print(f"  naming: {payload['naming_convention']}")
    console.print(f"  anti-forgery: {payload['anti_forgery']}")
    console.print(
        f"  [yellow]precedent, not authority:[/yellow] "
        f"{payload['precedent_not_authority']}"
    )


def _print_capsule(report: dict[str, Any]) -> None:
    console = Console()
    verdict = report["verdict"]
    color = _VERDICT_COLORS.get(verdict, "yellow")
    console.print(f"[{color}]Capsule verdict: {verdict}[/{color}]")
    console.print(f"  path: {report['capsule_path']}")
    if report["capsule_sha256"]:
        console.print(
            f"  sha256: {report['capsule_sha256']} ({report['capsule_bytes']} bytes)"
        )
    if report["board_target"]:
        console.print(
            f"  board: {report['board_target']} version={report['version'] or '-'} "
            f"mechanism={report['transition_mechanism'] or '-'}"
        )
    if report["accepted_source_layouts"]:
        console.print(
            "  accepts: " + ", ".join(report["accepted_source_layouts"])
        )
    if report["signature_state"]:
        console.print(f"  signature: {report['signature_state']}")
    for failure in report["failures"]:
        console.print(f"  [red]failure:[/red] {failure}")


def _print_plan(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]AM2/XIL first-install plan[/bold]: {payload['model']} "
        f"from {payload['source_layout']}"
    )
    console.print(
        f"  mechanism: {payload['transition_mechanism']} "
        f"(hosts DCENT in place: {payload['can_host_dc_in_place']})"
    )
    if not payload["dialect_proven"]:
        console.print(
            f"  [yellow]source dialect unproven:[/yellow] {payload['dialect_note']}"
        )
    console.print(f"  expected capsule: {payload['expected_capsule']}")
    if payload["capsule"]:
        console.print(
            f"  capsule: {payload['capsule']['verdict']}"
        )
    console.print(f"  env flip policy: {payload['env_flip_policy']}")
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
    console.print(
        "  [yellow]precedent, not authority:[/yellow] "
        + payload["precedent_note"]
    )
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']} | "
        f"live executor: {payload['live_executor']}"
    )


def _run_unit_evidence(args: argparse.Namespace) -> int:
    # Preparation is separate from --yes/install, and inspection has no SSH path.
    try:
        if args.mode == "prepare-unit-evidence" and getattr(args, "confirm_read_only_contact", False) is not True:
            raise ValueError("explicit --confirm-read-only-contact is required")
        from dcent_toolbox.core.am2_unit_layout_evidence import (
            inspect_am2_unit_layout_evidence, prepare_am2_unit_layout_evidence,
        )
        if args.mode == "inspect-unit-evidence":
            result = inspect_am2_unit_layout_evidence(
                Path(args.evidence), artifact_dir=Path(args.artifact_dir),
                capsule_path=Path(args.capsule), expected_target=args.board_target,
                expected_source="luxos-dual-ubi-mtd7-mtd8",
            )
        else:
            from dcent_toolbox.core.am2_first_install_executor import ParamikoAm2TargetTransport
            transport = ParamikoAm2TargetTransport(
                target_host=args.host, known_hosts=Path(args.known_hosts),
                password=os.environ.get(args.password_env), key_filename=args.identity_file,
            )
            # The preparation API owns its open/close and primary+close errors.
            result = prepare_am2_unit_layout_evidence(
                transport=transport, target=args.board_target, capsule_path=Path(args.capsule),
                artifact_dir=Path(args.artifact_dir), output_path=Path(args.output),
                confirm_read_only_contact=True,
                confirm_non_fan_install=getattr(args, "confirm_non_fan_install", False),
            )
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    # JSON remains valid at narrow terminal widths; flags retain their API values.
    print(json.dumps(result.to_dict(), indent=2))
    return 0


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.mode in {"prepare-unit-evidence", "inspect-unit-evidence"}:
        return _run_unit_evidence(args)

    if args.mode in {"execute", "resume", "backup-stock8", "restore-stock8"}:
        from dcent_toolbox.core.am2_first_install_executor import (
            Am2FirstInstallInputs, ParamikoAm2TargetTransport,
            execute_am2_first_install, resume_am2_first_install,
        )
        transport = ParamikoAm2TargetTransport(
            target_host=args.host, known_hosts=Path(args.known_hosts),
            password=os.environ.get(args.password_env), key_filename=args.identity_file,
        )
        try:
            if args.mode == "backup-stock8":
                from dcent_toolbox.core.am2_stock_backup_capture import capture_am2_stock8_backup
                result = capture_am2_stock8_backup(transport, Path(args.artifact_dir), args.board_target, args.mac)
            elif args.mode == "restore-stock8":
                from dcent_toolbox.core.am2_stock_restore import execute_am2_stock8_restore
                result = execute_am2_stock8_restore(Path(args.session), transport,
                    artifact_dir=Path(args.artifact_dir), capsule=Path(args.capsule),
                    restore_session=Path(args.restore_session), confirm=args.yes)
            elif args.mode == "execute":
                from dcent_toolbox.core.am2_stock8_executor import Am2Stock8Inputs, SOURCE, execute_am2_stock8_first_install
                stock = args.source == SOURCE
                input_class = Am2Stock8Inputs if stock else Am2FirstInstallInputs
                options = {"network_config": getattr(args, "network_config", None)} if stock else {}
                inputs = input_class(
                    capsule=Path(args.capsule), board_target=args.board_target,
                    source_layout=args.source, mac=args.mac, hwid=args.hwid,
                    artifact_dir=Path(args.artifact_dir), recovery_image=Path(args.recovery_image),
                    recovery_sha256=args.recovery_sha256, config=Path(args.config), **options,
                )
                executor = execute_am2_stock8_first_install if stock else execute_am2_first_install
                result = executor(inputs, transport, Path(args.session), confirm=args.yes)
            else:
                from dcent_toolbox.core.am2_first_install_executor import _load_json
                from dcent_toolbox.core.am2_stock8_executor import SESSION_SCHEMA, resume_am2_stock8_first_install
                session = Path(args.session)
                if _load_json(session).get("schema") == SESSION_SCHEMA:
                    if args.postboot:
                        raise ValueError("stock8 uses --recovery-boot for its RAM recovery phase")
                    result = resume_am2_stock8_first_install(session, transport,
                        action=args.action, confirm=args.yes, recovery_boot=getattr(args, "recovery_boot", False))
                else:
                    if getattr(args, "recovery_boot", False):
                        raise ValueError("--recovery-boot requires a stock8 session")
                    result = resume_am2_first_install(session, transport,
                        action=args.action, confirm=args.yes, postboot=args.postboot)
        except (ValueError, OSError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0

    if args.mode == "contract":
        payload = first_install_capsule_contract()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_contract(payload)
        return 0

    if args.mode == "inspect":
        report = inspect_am2_first_install_capsule(args.capsule)
        if output_format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            _print_capsule(report.to_dict())
        return 0 if report.verdict == "capsule_ready" else 1

    # plan mode
    try:
        plan = plan_am2_first_install(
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
