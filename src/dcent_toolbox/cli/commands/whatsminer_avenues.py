# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent whatsminer-avenues` — typed stock→DCENT_OS install lanes for
MicroBT Whatsminer control boards.

Prints the offline, corpus-pinned scoreboard: per control-board
generation (CB6/H616 today, older H6os/H3 boards typed as decoded
research), every install lane (SD CHIPSENIMA, SD IMAGEWTY, BTMiner
update_firmware API, UART Phase-0 recon, FEL USB, SSH, the
incumbent-firmware source dialect), its honest state, the single named
missing piece, and the firmware-side phase ladder. Plan-only: no miner
contact, no execution authorization.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.whatsminer_install_avenues import (
    build_whatsminer_install_avenues,
)

_STATE_COLORS = {
    "lane_shape_proven_build_pending": "cyan",
    "auth_solved_container_pending": "cyan",
    "phase0_prerequisite": "yellow",
    "unproven_pending_phase0": "yellow",
    "removed_on_current_stock": "red",
    "source_dialect_typed": "green",
    "research_decoded_no_build_target": "dim",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "whatsminer-avenues",
        help="Whatsminer stock→DCENT_OS install lanes (typed, offline)",
        description=(
            "The typed, offline scoreboard of every Whatsminer install "
            "avenue: which lane exists per control-board generation, its "
            "honest state, the single named missing piece, and the "
            "firmware-side phase ladder. No miner contact; nothing here "
            "authorizes execution."
        ),
        epilog=(
            "Examples:\n"
            "  dcent whatsminer-avenues\n"
            "  dcent whatsminer-avenues --board cb6-h616 --lane api-update-firmware\n"
            "  dcent whatsminer-avenues --json\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    parser.add_argument(
        "--board",
        help="filter by control-board generation (cb6-h616, cb-h6os, bt1000-h3-zynq)",
    )
    parser.add_argument("--lane", help="filter by lane id suffix (e.g. api-update-firmware)")
    parser.set_defaults(func=run)


def _matches(filters: dict[str, str], row: dict) -> bool:
    if filters.get("board") and row["board"] != filters["board"]:
        return False
    if filters.get("lane") and not row["lane_id"].endswith(f"/{filters['lane']}"):
        return False
    return True


def _print_table(payload: dict, rows: list[dict]) -> None:
    console = Console()
    console.print(f"[bold]{payload['question']}[/bold]")
    console.print(f"  [dim]{payload['parity_note']}[/dim]")
    table = Table(title="Whatsminer install avenues (plan-only)")
    table.add_column("lane")
    table.add_column("board / models")
    table.add_column("kind")
    table.add_column("state")
    for row in rows:
        color = _STATE_COLORS.get(row["state"], "yellow")
        table.add_row(
            row["lane_id"],
            f"{row['board']}\n{row['models']}",
            row["lane_kind"],
            f"[{color}]{row['state']}[/{color}]",
        )
    console.print(table)
    console.print("[bold]Firmware-side ladder (dcentos-whatsminer):[/bold]")
    for step in payload["dcentos_side_ladder"]:
        console.print(
            f"  Phase {step['phase']} — {step['name']}: {step['gates']} "
            f"[dim]({step['status']})[/dim]"
        )
    console.print(f"  [yellow]precedent, not authority:[/yellow] {payload['precedent_not_authority']}")
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']}"
    )


def _print_csv(rows: list[dict]) -> None:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["lane_id", "board", "soc", "models", "source", "lane_kind", "state",
         "missing", "plan_command"]
    )
    for row in rows:
        writer.writerow(
            [row["lane_id"], row["board"], row["soc"], row["models"], row["source"],
             row["lane_kind"], row["state"], row["missing"], row["plan_command"]]
        )
    print(buffer.getvalue(), end="")


def run(args: argparse.Namespace) -> int:
    payload = build_whatsminer_install_avenues()
    filters = {"board": getattr(args, "board", "") or "", "lane": getattr(args, "lane", "") or ""}
    rows = [row for row in payload["rows"] if _matches(filters, row)]
    if (filters.get("board") or filters.get("lane")) and not rows:
        print("no lanes match the filter", file=sys.stderr)
        return 2
    if filters.get("board") or filters.get("lane"):
        payload = dict(payload)
        payload["rows"] = rows

    output_format = getattr(args, "output_format", "table")
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    elif output_format == "csv":
        _print_csv(rows)
    else:
        _print_table(payload, rows)
    return 0
