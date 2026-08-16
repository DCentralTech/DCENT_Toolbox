# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent bb-nand-first-install` — typed BB NAND transition capsule
contract, offline capsule inspection, and the staged AM335x BeagleBone
S19j Pro NAND OTA first-install plan (Wave 4 of the stock→DCENT_OS OTA
roadmap).

Subcommands:

* ``contract`` — print the typed capsule contract the firmware project
  builds against (offline).
* ``inspect`` — offline verdict for a candidate transition capsule
  (Ed25519 ``MANIFEST.sig`` against the pinned D-Central release key).
  Exit 0 only on ``capsule_ready``.
* ``plan``    — the staged ladder for the BB S19j Pro target + source
  layout: SD cold-boot witness → capsule → live layout capture →
  full-NAND backup + restore proof → dry-run → witnessed capstone.
  Plan-only; never contacts a miner, never authorizes a write.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.am3_bb_nand_first_install import (
    BB_NAND_TARGET,
    SOURCE_LAYOUTS,
    bb_nand_first_install_contract,
    inspect_am3_bb_nand_capsule,
    plan_am3_bb_nand_first_install,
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
    "blocked_until_witnessed": "yellow",
    "operator_gated_executor_not_built": "yellow",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "bb-nand-first-install",
        help="BB S19j Pro NAND OTA first-install capsule contract + staged plan",
        description=(
            "The typed contract for the AM335x BeagleBone S19j Pro NAND "
            "OTA transition capsule (the Wave-4 typed gap: network access "
            "is solved on BB, the NAND lane is not), an offline capsule "
            "inspector, and the staged plan (SD cold-boot witness → "
            "capsule → layout capture → backup → dry-run → witnessed "
            "capstone). Fail-closed and plan-only: no device contact, no "
            "write authorization."
        ),
        epilog=(
            "Examples:\n"
            "  dcent bb-nand-first-install contract\n"
            "  dcent bb-nand-first-install inspect --capsule DCENT_FIRSTINSTALL_BB3_S19jPro_v1.tar.gz\n"
            "  dcent bb-nand-first-install plan --board-target am3-bb-s19jpro --source stock-bbctrl-12part\n"
            "  dcent bb-nand-first-install plan --board-target am3-bb-s19jpro --source luxos-bb-nvdata-rootfs --capsule <path>\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    subs.add_parser(
        "contract",
        help="Print the typed BB NAND capsule contract (offline)",
    )

    inspect = subs.add_parser(
        "inspect",
        help="Offline verdict for a candidate BB NAND transition capsule",
    )
    inspect.add_argument(
        "--capsule",
        required=True,
        metavar="PATH",
        help="Candidate capsule (.tar.gz) to inspect offline",
    )

    plan = subs.add_parser("plan", help="Staged BB NAND first-install plan (plan-only)")
    plan.add_argument(
        "--board-target",
        required=True,
        help=f"BB NAND first-install board target ({BB_NAND_TARGET}; aliases accepted)",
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
        "[bold]BB S19j Pro NAND first-install capsule contract[/bold] "
        f"(schema {payload['schema']}, package_type {payload['package_type']})"
    )
    console.print(f"  container: {payload['container']}")
    console.print(f"  signature: {payload['signature']}")
    console.print(f"  mechanism: {payload['transition_mechanism']}")
    console.print(f"  boot env policy: {payload['boot_env_policy']}")
    console.print("  manifest fields:")
    for name, rule in payload["manifest_fields"].items():
        console.print(f"    [cyan]{name}[/cyan]: {rule}")
    console.print(f"  required members: {payload['required_members']}")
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
        f"[bold]BB S19j Pro NAND first-install plan[/bold]: {payload['model']} "
        f"from {payload['source_layout']}"
    )
    console.print(
        f"  mechanism: {payload['transition_mechanism']} "
        f"(nvdata window: {payload['nvdata_mtd']}; preserved: "
        f"{', '.join(payload['preserved_mtds'])})"
    )
    if not payload["dialect_proven"]:
        console.print(
            f"  [yellow]source dialect unproven:[/yellow] {payload['dialect_note']}"
        )
    console.print(f"  layout expectation: {payload['layout_expectation']}")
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
        payload = bb_nand_first_install_contract()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_contract(payload)
        return 0

    if args.mode == "inspect":
        report = inspect_am3_bb_nand_capsule(args.capsule)
        if output_format == "json":
            print(json.dumps(report.to_dict(), indent=2))
        else:
            _print_capsule(report.to_dict())
        return 0 if report.verdict == "capsule_ready" else 1

    # plan mode
    try:
        plan = plan_am3_bb_nand_first_install(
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
