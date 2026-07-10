# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""lifecycle command — show the toolbox's device-lifecycle coverage.

Local-only, never contacts a miner. Reports which of the canonical device
lifecycle stages (discovery → … → support-bundle) the toolbox implements and
with which commands — the machine-readable answer to "what can this toolbox do
across a device's life, and where are the gaps?".
"""

# proof-ladder-positive-test: skip — local-only static coverage report; contacts
# no device and emits no write/proof-ladder envelope.

from __future__ import annotations

import argparse
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.core.lifecycle import build_lifecycle_coverage, uncovered_stages


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "lifecycle",
        help="Show the toolbox's device-lifecycle stage coverage (local-only)",
        description=(
            "Report which canonical device-lifecycle stages the toolbox "
            "implements and with which commands. Local-only; contacts no miner. "
            "Coverage is command BREADTH, not per-platform depth."
        ),
    )
    p.add_argument("--gaps", action="store_true", help="List only uncovered stages")
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    gaps_only = getattr(args, "gaps", False)
    coverage = build_lifecycle_coverage()

    if gaps_only:
        gaps = uncovered_stages()
        if fmt == "json":
            print(json.dumps({"uncovered_stages": gaps}, indent=2))
        elif fmt == "csv":
            out = io.StringIO()
            w = csv.writer(out)
            w.writerow(["stage"])
            for g in gaps:
                w.writerow([g])
            print(out.getvalue().rstrip())
        else:
            if not gaps:
                console.print("[green]No lifecycle-stage gaps — every stage has a command.[/green]")
            else:
                console.print("[yellow]Uncovered lifecycle stages:[/yellow]")
                for g in gaps:
                    console.print(f"  [red]{g}[/red]")
        return 0

    if fmt == "json":
        print(json.dumps(coverage, indent=2))
        return 0
    if fmt == "csv":
        out = io.StringIO()
        w = csv.DictWriter(out, fieldnames=("stage", "covered", "command_count", "commands"))
        w.writeheader()
        for s in coverage["stages"]:
            w.writerow({
                "stage": s["stage"], "covered": s["covered"],
                "command_count": s["command_count"], "commands": ";".join(s["commands"]),
            })
        print(out.getvalue().rstrip())
        return 0

    console.print(
        f"[bold]Device-lifecycle coverage[/bold]: "
        f"{coverage['covered_stages']}/{coverage['total_stages']} stages "
        f"([green]{coverage['coverage_pct']}%[/green] breadth)"
    )
    for s in coverage["stages"]:
        mark = "[green]✓[/green]" if s["covered"] else "[red]✗[/red]"
        cmds = ", ".join(s["commands"]) if s["commands"] else "[red]— no command[/red]"
        console.print(f"  {mark} [cyan]{s['stage']}[/cyan]: {cmds}")
    console.print(f"\n[dim]{coverage['note']}[/dim]")
    return 0
