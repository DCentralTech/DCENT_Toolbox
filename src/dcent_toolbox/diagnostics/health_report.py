# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Diagnostic report generation — JSON and rich console output."""

from __future__ import annotations

import json
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from dcent_toolbox.diagnostics.hardware import DiagReport


def print_report(report: DiagReport, console: Console | None = None) -> None:
    """Print a diagnostic report to the console using rich formatting."""
    if console is None:
        console = Console()

    miner = report.miner
    console.print(Panel(
        f"[bold]{miner.ip}[/bold]  |  {miner.model or 'Unknown model'}  |  "
        f"{miner.firmware.value}  |  SSH: {report.ssh_user or 'N/A'}",
        title="[bold cyan]Hardware Diagnostics[/bold cyan]",
    ))

    for result in report.results:
        status = "[green]OK[/green]" if result.success else "[red]FAIL[/red]"
        console.print(f"\n  [bold]{result.name}[/bold] {status}")
        if result.output:
            for line in result.output.split("\n")[:8]:
                console.print(f"    {line}")
        elif not result.success:
            console.print("    [yellow](no output)[/yellow]")


def save_report_json(report: DiagReport, path: str | Path) -> None:
    """Save diagnostic report as JSON."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report.to_dict(), f, indent=2)


def print_summary_table(reports: list[DiagReport], console: Console | None = None) -> None:
    """Print a summary table of multiple diagnostic reports."""
    if console is None:
        console = Console()

    table = Table(title="Diagnostic Summary")
    table.add_column("IP", style="cyan")
    table.add_column("Model")
    table.add_column("Firmware")
    table.add_column("Checks", justify="right")
    table.add_column("Status")

    for report in reports:
        total = len(report.results)
        passed = sum(1 for r in report.results if r.success)
        status = "[green]PASS[/green]" if passed == total else f"[yellow]{passed}/{total}[/yellow]"
        table.add_row(
            report.miner.ip,
            report.miner.model or "?",
            report.miner.firmware.value,
            str(total),
            status,
        )

    console.print(table)
