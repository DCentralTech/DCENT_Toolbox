# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""migrate command — honest migrate-wizard inventory + plan (C2 lane).

``dcent migrate --from <fw> [--dry-run] [ip]`` reports what migration
machinery actually exists for the source firmware and prints the real plan
as exact commands. It contacts no miner and executes nothing; unimplemented
paths (ePIC) are refused with the reason instead of pretending.

Distinct from ``dcent migrate-config`` (the local-only config-file
translator this plan points at) and from ``dcent install --auto-unlock``
(the implemented chained device-level onboarding).
"""

# proof-ladder-positive-test: skip — planner only; contacts no device and
# emits no write/proof-ladder envelope.

from __future__ import annotations

import argparse
import json

from rich.console import Console

from dcent_toolbox.core.migrate_inventory import (
    MIGRATE_SOURCES,
    build_migrate_inventory,
    migrate_row_for,
    render_inventory_table,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "migrate",
        help="Honest migrate-wizard inventory + plan (planner only, contacts no miner)",
        description=(
            "Report what migration machinery actually exists for a source "
            "firmware (stock / braiinsos / luxos / vnish / epic) and print "
            "the real plan as exact commands. ePIC is refused honestly: no "
            "ePIC backend exists. Local-only planner — contacts no miner, "
            "executes nothing; every named command keeps its own "
            "--dry-run / --yes gates. See also: dcent migrate-config "
            "(config-file translator), dcent install --auto-unlock "
            "(chained device-level onboarding)."
        ),
    )
    p.add_argument(
        "--from",
        dest="source_firmware",
        default="",
        help=(
            "Source firmware (stock/braiinsos/luxos/vnish/epic). "
            "Omit to print the full inventory table."
        ),
    )
    p.add_argument(
        "ip",
        nargs="?",
        default="",
        help="Optional miner IP — used only to fill <ip> into the printed plan",
    )
    p.add_argument(
        "--dry-run",
        "--plan",
        action="store_true",
        help="Explicit plan mode (the default posture: plan-only, no contact)",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    source = (getattr(args, "source_firmware", "") or "").strip().lower()
    ip = (getattr(args, "ip", "") or "").strip() or "<ip>"

    if not source:
        if fmt == "json":
            payload = {
                "planner": "local_only_no_contact",
                "rows": [row.to_dict() for row in build_migrate_inventory()],
            }
            print(json.dumps(payload, indent=2))
        else:
            console.print(render_inventory_table())
        return 0

    row = migrate_row_for(source)
    if row is None:
        msg = (
            f"unknown source firmware {source!r} — known: "
            + ", ".join(MIGRATE_SOURCES)
        )
        if fmt == "json":
            print(json.dumps({"error": "unknown_source", "message": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return 2

    plan_lines = [line.replace("<ip>", ip).replace("<path|model>", "<path|model>") for line in row.plan]
    if fmt == "json":
        payload = row.to_dict()
        payload["planner"] = "local_only_no_contact"
        payload["plan_rendered"] = plan_lines
        print(json.dumps(payload, indent=2))
    else:
        console.print(
            f"migrate --from {row.firmware}  (planner only — contacts no miner)"
        )
        console.print(f"overall: {row.overall}")
        if row.refusal_reason:
            console.print(f"[red]REFUSED: {row.refusal_reason}[/red]")
        for cap in row.capabilities:
            console.print(f"  {cap.name:22s} {cap.state:14s} {cap.detail}")
        if row.overall != "refused":
            console.print("")
            console.print("Plan (each command keeps its own --dry-run/--yes gates):")
            for line in plan_lines:
                console.print(f"  {line}")
        console.print(
            "\nDCENT_OS is 0% fee by default — no mandatory fee, ever. "
            "Support the work: https://d-central.tech/fund/"
        )
    return 0 if row.overall != "refused" else 2
