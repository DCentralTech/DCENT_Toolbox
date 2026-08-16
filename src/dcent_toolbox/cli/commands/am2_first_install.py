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
"""

from __future__ import annotations

import argparse
import json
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
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "am2-first-install",
        help="AM2/XIL vendor-source first-install capsule contract + staged plan",
        description=(
            "The typed contract for the AM2/XIL first-install capsule "
            "(the Wave-3 evidence gap), an offline capsule inspector, and "
            "the staged plan (capsule → recovery media → backup → dry-run → "
            "witnessed capstone). Fail-closed and plan-only: no device "
            "contact, no write authorization."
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


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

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
