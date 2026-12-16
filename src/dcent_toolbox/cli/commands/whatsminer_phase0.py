# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent whatsminer-phase0` — Phase-0 UART witness prep (plan-only).

Prints the pinned expected-outputs ceremony for the ONE operator-gated
bench session that closes the WhatsMiner CB6 identity gates (G1 secure
mode, G4/N3 PMU, G5 LUKS key, G2 SD order, G8 bootdelay, G6 FEL), and
classifies a captured boot log offline afterwards.  Plan-only: no serial
I/O lives in the toolbox (the capture tool stays
dcentos-whatsminer/tools/uart_capture.py, bench,
operator-gated), no device contact, no write authorization, ever.

Subcommands:

* ``plan``     — the session plan (gates + expected lines + P0→P3 command
  blocks + artifacts + the two nevers).
* ``gates``    — the gate decision tree (rich table; one row per gate with
  its outcome branches).
* ``classify`` — offline post-session: run the pinned-anchor matcher over
  a capture file the operator brings back and report which anchors hit
  and which gates gained evidence.  Reports anchor matches only — never a
  device verdict.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.whatsminer_phase0_witness import (
    PHASE0_GATES,
    classify_boot_line,
    plan_phase0_witness,
)

_GATE_COLORS = {
    "G1": "yellow",
    "G4/N3": "green",
    "G5": "green",
    "G2": "yellow",
    "G8": "yellow",
    "G6": "cyan",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "whatsminer-phase0",
        help="Whatsminer CB6 Phase-0 UART witness prep (plan-only)",
        description=(
            "The pinned expected-outputs table + gate decision tree for "
            "the single operator-gated Phase-0 bench session that closes "
            "the CB6 identity gates (G1 secure mode, G4/N3 PMU identity, "
            "G5 LUKS master key, G2 SD order, G8 bootdelay, G6 FEL "
            "observation). Every anchor cites its held binary + SHA-256. "
            "Plan-only: no serial I/O, no device contact, no execution "
            "authority."
        ),
        epilog=(
            "Examples:\n"
            "  dcent whatsminer-phase0 plan\n"
            "  dcent whatsminer-phase0 gates\n"
            "  dcent whatsminer-phase0 classify --log captures/uart_boot_20261107.log\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    subs = parser.add_subparsers(dest="mode", required=True)

    subs.add_parser(
        "plan",
        help="Print the full Phase-0 witness session plan (plan-only)",
    )
    subs.add_parser(
        "gates",
        help="Print the gate decision tree (rich table)",
    )
    classify = subs.add_parser(
        "classify",
        help="Offline: classify a captured boot log against the pinned anchors",
    )
    classify.add_argument(
        "--log",
        required=True,
        metavar="PATH",
        help="Captured UART boot log the operator brought back",
    )
    parser.set_defaults(func=run)


def _print_plan(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        "[bold]Whatsminer CB6 Phase-0 witness session plan[/bold] "
        f"(operator gate {payload['operator_gate']})"
    )
    console.print(
        f"  device_contact: {payload['device_contact']} | "
        f"execution_authorized: {payload['execution_authorized']} | "
        f"serial_io_in_toolbox: {payload['serial_io_in_toolbox']}"
    )
    console.print(
        f"  closes in one run: {', '.join(g['gate_id'] for g in payload['gates'])}"
    )

    expected = Table(title="Expected boot lines (pinned, SHA-cited)")
    expected.add_column("pattern", overflow="fold")
    expected.add_column("member")
    expected.add_column("gate")
    expected.add_column("decision", overflow="fold")
    for line in payload["boot0_expected_lines"] + payload["uboot_expected_lines"]:
        expected.add_row(
            line["pattern"],
            line["source_member"],
            f"[cyan]{line['closes_gate']}[/cyan]",
            line["decision"],
        )
    Console().print(expected)

    console.print("  env facts (held 24_env.fex):")
    for name, facts in payload["env_facts"].items():
        console.print(
            f"    [cyan]{name}[/cyan] = {facts['value']}  ({facts['tier']})"
        )

    blocks = Table(title="On-shell command blocks (checklist §4, P0→P3)")
    blocks.add_column("#")
    blocks.add_column("block")
    blocks.add_column("gate")
    blocks.add_column("first command", overflow="fold")
    for i, block in enumerate(payload["command_blocks"]):
        blocks.add_row(
            str(i),
            f"{block['priority']}: {block['block']}",
            block["closes_gate"],
            block["commands"][0],
        )
    Console().print(blocks)

    console.print("  artifacts to bring back:")
    for item in payload["expected_artifacts"]:
        console.print(f"    - {item}")
    for never in payload["nevers"]:
        console.print(f"  [red]{never}[/red]")


def _print_gates(payload: dict[str, Any]) -> None:
    console = Console()
    console.print(
        "[bold]Phase-0 gate decision tree[/bold] "
        "(what to watch for, and what each observation means)"
    )
    for gate in payload["gates"]:
        color = _GATE_COLORS.get(gate["gate_id"], "yellow")
        console.print(
            f"\n[bold {color}]{gate['gate_id']}[/bold {color}] — {gate['question']}"
        )
        console.print(f"  watch for: {gate['expected_evidence']}")
        console.print(f"  session step: {gate['session_step']}")
        for branch in gate["outcome_branches"]:
            console.print(f"    [cyan]{branch['branch']}[/cyan]: {branch['meaning']}")


def _print_classification(report: dict[str, Any]) -> None:
    console = Console()
    console.print(
        f"[bold]Pinned-anchor report[/bold] for {report['log_path']} "
        f"({report['line_count']} lines, {report['matched_line_count']} matched, "
        f"{report['unmatched_line_count']} unmatched)"
    )
    if report["matched"]:
        table = Table(title="Matched anchors (never a device verdict)")
        table.add_column("line #")
        table.add_column("captured line", overflow="fold")
        table.add_column("anchor")
        table.add_column("gate")
        for hit in report["matched"]:
            table.add_row(
                str(hit["line_number"]),
                hit["line"],
                hit["pattern"],
                f"[cyan]{hit['closes_gate']}[/cyan]",
            )
        Console().print(table)
    if report["gates_with_evidence"]:
        console.print(
            "  gates with matched evidence: "
            + ", ".join(
                f"{g_id} ({count} line(s))"
                for g_id, count in report["gates_with_evidence"]
            )
        )
    else:
        console.print("  no pinned anchor matched (transcribe and file the capture)")
    console.print(
        "  [yellow]anchor matches prove the pinned binaries can print those "
        "lines — they are not device-state verdicts[/yellow]"
    )


def _classify_log(log_path: str) -> dict[str, Any]:
    text = Path(log_path).read_text(encoding="utf-8", errors="replace")
    matched: list[dict[str, Any]] = []
    gates: dict[str, int] = {}
    line_count = 0
    matched_line_count = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        line_count += 1
        hits = classify_boot_line(raw)
        if not hits:
            continue
        matched_line_count += 1
        for anchor in hits:
            matched.append(
                {
                    "line_number": number,
                    "line": raw.rstrip(),
                    "pattern": anchor.pattern,
                    "closes_gate": anchor.closes_gate,
                }
            )
            gates[anchor.closes_gate] = gates.get(anchor.closes_gate, 0) + 1
    return {
        "log_path": log_path,
        "line_count": line_count,
        "matched_line_count": matched_line_count,
        "unmatched_line_count": line_count - matched_line_count,
        "matched": matched,
        "gates_with_evidence": sorted(gates.items()),
    }


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")

    if args.mode == "plan":
        payload = plan_phase0_witness().to_dict()
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_plan(payload)
        return 0

    if args.mode == "gates":
        payload = {"gates": [_gate_dict(g) for g in PHASE0_GATES]}
        if output_format == "json":
            print(json.dumps(payload, indent=2))
        else:
            _print_gates(payload)
        return 0

    # classify mode
    log = Path(args.log)
    if not log.is_file():
        print(f"error: capture log not found: {log}", file=sys.stderr)
        return 2
    report = _classify_log(args.log)
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        _print_classification(report)
    return 0


def _gate_dict(gate: Any) -> dict[str, Any]:
    return {
        "gate_id": gate.gate_id,
        "question": gate.question,
        "expected_evidence": gate.expected_evidence,
        "session_step": gate.session_step,
        "outcome_branches": [
            {"branch": b, "meaning": m} for b, m in gate.outcome_branches
        ],
    }
