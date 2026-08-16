# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent whatsminer-dialect` — Whatsminer firmware source-dialect
classification + per-model install playbook (offline).

Two plan-only modes:

* ``dcent whatsminer-dialect <file>`` — classify a local firmware
  artifact into the container dialects the held corpus knows (stock
  Gen-1/2a/2b, incumbent fat-mixed bundle, CHIPSENIMA SD, IMAGEWTY SD,
  RAR kit outer) using the shipped parser vocabulary. Host-only: reads
  local bytes, contacts no miner, authorizes nothing.
* ``dcent whatsminer-dialect --playbook`` — advisor-style rows keyed
  off the 191-model spec CSV (K-series chip, hashboard geometry)
  joined live to the W-WM1 install-avenue lane states.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.whatsminer_source_dialect import (
    WhatsminerDialectError,
    build_whatsminer_model_playbook,
    classify_whatsminer_firmware,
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
        "whatsminer-dialect",
        help="Whatsminer firmware dialect classifier + model playbook (offline)",
        description=(
            "Classify a local Whatsminer firmware artifact by container "
            "dialect (stock Gen-1/2a/2b, incumbent ASICDip fat-mixed, "
            "CHIPSENIMA SD, IMAGEWTY SD, RAR kit outer), or print the "
            "per-model install playbook keyed off the 191-model spec CSV. "
            "Host-only and plan-only: structural evidence never proves "
            "payload authenticity and never authorizes an install."
        ),
        epilog=(
            "Examples:\n"
            "  dcent whatsminer-dialect Whatsminer-all-20251209.16.bin\n"
            "  dcent whatsminer-dialect --playbook --model M60S\n"
            "  dcent whatsminer-dialect <image> --json\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="firmware artifact to classify (local file; no miner contact)",
    )
    parser.add_argument(
        "--playbook",
        action="store_true",
        help="print the 191-model playbook instead of classifying a file",
    )
    parser.add_argument(
        "--model",
        help="playbook filter: case-insensitive substring of the model name",
    )
    parser.set_defaults(func=run)


def _print_file_table(report: dict) -> None:
    console = Console()
    table = Table(title=f"Whatsminer firmware dialect — {report['source_path']}")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    order = (
        "dialect", "source_attribution", "attribution_state",
        "known_artifact_label", "parser_generation", "era",
        "readability", "install_lane", "magic_hex", "magic_family",
        "entry_count", "struct_version", "build_unix",
        "size_bytes", "sha256",
    )
    for key in order:
        value = report.get(key)
        if value in (None, ""):
            continue
        table.add_row(key, str(value))
    console.print(table)
    console.print(f"  [yellow]{report['note']}[/yellow]")
    console.print(
        f"  authorizes_execution: {report['authorizes_execution']} | "
        f"device_contact: {report['device_contact']} | "
        f"plan_only: {report['plan_only']}"
    )


def _print_playbook_table(payload: dict, rows: list[dict]) -> None:
    console = Console()
    console.print(f"[bold]{payload['question']}[/bold]")
    console.print(
        f"  [dim]{payload['csv_source']} — {payload['model_count']} models "
        f"(pin {payload['model_count_pin']}, match "
        f"{payload['model_count_matches_pin']})[/dim]"
    )
    table = Table(title="Whatsminer model playbook (plan-only)")
    table.add_column("model")
    table.add_column("chip", overflow="fold")
    table.add_column("boards x chips")
    table.add_column("board")
    table.add_column("first install", overflow="fold")
    table.add_column("OTA", overflow="fold")
    for row in rows:
        first_color = _STATE_COLORS.get(row["first_install_state"], "yellow")
        ota_color = _STATE_COLORS.get(row["ota_state"], "yellow")
        table.add_row(
            row["model"],
            f"{row['chip_id']}\n{row['chip_family']}\n"
            f"[dim]{row['chip_status']}[/dim]",
            f"{row['boards']} x {row['chips']}"
            + (f" ({row['columns']} col)" if row["columns"] else ""),
            row["board_class"],
            f"[{first_color}]{row['first_install_state']}[/{first_color}]",
            f"[{ota_color}]{row['ota_state']}[/{ota_color}]",
        )
    console.print(table)
    console.print(
        f"  [yellow]live-unit dialect:[/yellow] "
        f"{payload['live_unit_dialect_state']} — {payload['live_unit_dialect_note']}"
    )
    console.print(
        f"  authorizes_execution: {payload['authorizes_execution']} | "
        f"device_contact: {payload['device_contact']}"
    )


def _print_file_csv(report: dict) -> None:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["dialect", "source_attribution", "attribution_state", "sha256",
         "size_bytes", "parser_generation", "readability", "install_lane"]
    )
    writer.writerow(
        [report["dialect"], report["source_attribution"],
         report["attribution_state"], report["sha256"], report["size_bytes"],
         report["parser_generation"], report["readability"],
         report["install_lane"]]
    )
    print(buffer.getvalue(), end="")


def _print_playbook_csv(rows: list[dict]) -> None:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(
        ["model", "chip_id", "chip_family", "chip_status", "baud_rate",
         "boards", "chips", "columns", "board_class", "first_install_state",
         "ota_state", "plan_command"]
    )
    for row in rows:
        writer.writerow(
            [row["model"], row["chip_id"], row["chip_family"],
             row["chip_status"], row["baud_rate"], row["boards"],
             row["chips"], row["columns"], row["board_class"],
             row["first_install_state"], row["ota_state"],
             row["plan_command"]]
        )
    print(buffer.getvalue(), end="")


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")
    playbook = bool(getattr(args, "playbook", False))
    path = getattr(args, "path", None)

    if playbook:
        if path:
            print("choose one mode: a file to classify OR --playbook", file=sys.stderr)
            return 2
        payload = build_whatsminer_model_playbook()
        rows = payload["rows"]
        model_filter = (getattr(args, "model", "") or "").strip().lower()
        if model_filter:
            rows = [row for row in rows if model_filter in row["model"].lower()]
            if not rows:
                print("no models match the filter", file=sys.stderr)
                return 2
            payload = dict(payload)
            payload["rows"] = rows
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        elif output_format == "csv":
            _print_playbook_csv(rows)
        else:
            _print_playbook_table(payload, rows)
        return 0

    if not path:
        print(
            "pass a firmware file to classify, or --playbook for the model table",
            file=sys.stderr,
        )
        return 2
    try:
        report = classify_whatsminer_firmware(path)
    except WhatsminerDialectError as exc:
        print(f"classification failed closed: {exc}", file=sys.stderr)
        return 2
    payload = report.to_dict()
    if output_format == "json":
        print(json.dumps(payload, indent=2))
    elif output_format == "csv":
        _print_file_csv(payload)
    else:
        _print_file_table(payload)
    return 0
