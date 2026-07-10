# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Renderers for :class:`dcent_toolbox.core.doctor.DoctorReport`.

Three output formats:

* :func:`render_markdown` — operator-friendly support-bundle text.
* :func:`render_json` — automation-friendly JSON.
* :func:`render_rich` — Rich Console table for the CLI default.

The "suggested next commands" footer is load-bearing — it's the
hand-off from doctor to the next step in the workflow. Renderers MUST
emit it.
"""

from __future__ import annotations

import json
from typing import Iterable, Union

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from dcent_toolbox.core.doctor import (
    CheckStatus,
    DoctorCheckResult,
    DoctorReport,
)


# --- shared style ----------------------------------------------------------


# Map CheckStatus → Rich color tag + plain markdown badge.
_STATUS_RICH: dict[CheckStatus, str] = {
    CheckStatus.PASS: "[bold green]PASS[/bold green]",
    CheckStatus.FAIL: "[bold red]FAIL[/bold red]",
    CheckStatus.BLOCKER: "[bold red]BLOCKER[/bold red]",
    CheckStatus.WARNING: "[yellow]WARNING[/yellow]",
    CheckStatus.INFO: "[blue]INFO[/blue]",
    CheckStatus.ERROR: "[bold red]ERROR[/bold red]",
    CheckStatus.SKIPPED: "[dim]SKIPPED[/dim]",
}


_STATUS_MD: dict[CheckStatus, str] = {
    CheckStatus.PASS: "PASS",
    CheckStatus.FAIL: "FAIL",
    CheckStatus.BLOCKER: "BLOCKER",
    CheckStatus.WARNING: "WARNING",
    CheckStatus.INFO: "INFO",
    CheckStatus.ERROR: "ERROR",
    CheckStatus.SKIPPED: "SKIPPED",
}


def _as_reports(report: Union[DoctorReport, Iterable[DoctorReport]]) -> list[DoctorReport]:
    if isinstance(report, DoctorReport):
        return [report]
    return list(report)


# --- markdown --------------------------------------------------------------


def render_markdown(report: Union[DoctorReport, Iterable[DoctorReport]]) -> str:
    """Render one or many :class:`DoctorReport` objects as Markdown."""
    reports = _as_reports(report)
    parts: list[str] = []
    for rep in reports:
        parts.append(_one_report_markdown(rep))
    return "\n\n---\n\n".join(parts)


def _one_report_markdown(report: DoctorReport) -> str:
    counts = report.severity_counts
    lines: list[str] = []
    lines.append(f"# dcent doctor — {report.target_ip}")
    lines.append("")
    lines.append(f"- **timestamp**: {report.timestamp}")
    lines.append(f"- **mode**: {report.mode}")
    lines.append(f"- **board_family**: {report.board_family}")
    lines.append(f"- **firmware**: {report.firmware}")
    lines.append(
        f"- **severity_counts**: "
        f"blocker={counts.blocker} · warning={counts.warning} · "
        f"info={counts.info} · fail={counts.fail} · error={counts.error} · "
        f"pass={counts.pass_} · skipped={counts.skipped}"
    )
    lines.append("")
    lines.append("## Checks")
    lines.append("")
    lines.append("| Check | Status | Summary | Elapsed |")
    lines.append("| --- | --- | --- | --- |")
    for c in report.checks:
        badge = _STATUS_MD.get(c.status, c.status.value.upper())
        summary = (c.summary or "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {c.name} | {badge} | {summary} | {c.elapsed_s:.2f}s |"
        )
    lines.append("")

    # Per-check evidence: only emit when meaningful (not empty).
    rendered_evidence = False
    for c in report.checks:
        if not c.evidence:
            continue
        if not rendered_evidence:
            lines.append("## Evidence")
            lines.append("")
            rendered_evidence = True
        lines.append(f"### {c.name}")
        lines.append("")
        try:
            payload = json.dumps(c.evidence, indent=2, default=str, sort_keys=True)
        except Exception:
            payload = repr(c.evidence)
        lines.append("```json")
        lines.append(payload)
        lines.append("```")
        lines.append("")

    lines.append("## Suggested next commands")
    lines.append("")
    if report.suggested_next_commands:
        for cmd in report.suggested_next_commands:
            lines.append(f"- `{cmd}`")
    else:
        lines.append("- (none)")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# --- json ------------------------------------------------------------------


def render_json(report: Union[DoctorReport, Iterable[DoctorReport]]) -> str:
    """Render one or many :class:`DoctorReport` as JSON.

    Single-report input -> object with one report. Multi-report input
    -> ``{"reports": [...]}``. This keeps the schema stable for
    automation regardless of single vs batch use.
    """
    reports = _as_reports(report)
    if len(reports) == 1:
        return json.dumps(reports[0].to_dict(), indent=2, default=str)
    return json.dumps(
        {"reports": [r.to_dict() for r in reports]},
        indent=2,
        default=str,
    )


# --- rich ------------------------------------------------------------------


def render_rich(
    report: Union[DoctorReport, Iterable[DoctorReport]],
    console: Console,
) -> None:
    """Render to a Rich Console. Always prints the footer."""
    reports = _as_reports(report)
    for i, rep in enumerate(reports):
        if i > 0:
            console.rule()
        _one_report_rich(rep, console)


def _one_report_rich(report: DoctorReport, console: Console) -> None:
    counts = report.severity_counts
    header = (
        f"[bold cyan]dcent doctor[/bold cyan] — [bold]{report.target_ip}[/bold]\n"
        f"timestamp: {report.timestamp}  ·  mode: [bold]{report.mode}[/bold]\n"
        f"board_family: [bold]{report.board_family}[/bold]  ·  "
        f"firmware: [bold]{report.firmware}[/bold]\n"
        f"counts: [red]{counts.blocker} blocker[/red] · "
        f"[yellow]{counts.warning} warning[/yellow] · "
        f"[blue]{counts.info} info[/blue] · "
        f"[red]{counts.fail} fail[/red] · "
        f"[red]{counts.error} error[/red] · "
        f"[green]{counts.pass_} pass[/green] · "
        f"[dim]{counts.skipped} skipped[/dim]"
    )
    console.print(Panel(header, title="DCENT_Toolbox · doctor", expand=False))

    table = Table(
        title="Diagnostic Checks",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Check", style="bold", width=16)
    table.add_column("Status", width=10)
    table.add_column("Summary", overflow="fold")
    table.add_column("Elapsed", justify="right", width=8)
    for c in report.checks:
        badge = _STATUS_RICH.get(c.status, c.status.value.upper())
        table.add_row(
            c.name,
            badge,
            c.summary or "",
            f"{c.elapsed_s:.2f}s",
        )
    console.print(table)

    # Per-check error detail (only when something failed/errored).
    for c in report.checks:
        if c.status in (CheckStatus.ERROR, CheckStatus.FAIL) and c.error:
            console.print(f"  [red]{c.name}:[/red] {c.error}")

    # Footer — load-bearing.
    console.print()
    console.print("[bold]Suggested next commands:[/bold]")
    if report.suggested_next_commands:
        for cmd in report.suggested_next_commands:
            console.print(f"  [cyan]$[/cyan] {cmd}")
    else:
        console.print("  [dim](none)[/dim]")


__all__ = [
    "render_json",
    "render_markdown",
    "render_rich",
]
