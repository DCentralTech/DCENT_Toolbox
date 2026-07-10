# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""FleetSummaryTable — post-execute fleet result summary.

After a fleet op has run across N targets, each :class:`ToolResult` lands
here and gets rendered as a single row:

    target          proof_ladder_state           proof_scope                 summary
    1.2.3.4         completed                    target_observed_info_...    Info read
    1.2.3.5         failed                       not_target_contacted        ssh timeout
    1.2.3.6         expected_version_observed    expected_version_board_...  …

Colour-coded by ``_classify_terminal_state``. The OutputPanel's RichLog
gets a per-target line plus a final aggregate (N ok / M failed).

Per-target failures do NOT abort the fleet run — the caller collects
every result and feeds it through :meth:`append_results`.
"""

from __future__ import annotations

from typing import Iterable, Optional

from rich.table import Table
from rich.text import Text

from ..tools import ToolResult, ToolSpec
from .confirm import _classify_terminal_state


def build_fleet_summary_table(
    spec: ToolSpec,
    results: dict[str, ToolResult],
) -> Table:
    """Render a Rich Table summarising per-target outcomes.

    Caller is responsible for writing this into the OutputPanel's
    RichLog. We return a Table object rather than a string so colour +
    column alignment stays intact when RichLog renders it.
    """
    table = Table(
        title=f"Fleet result — {spec.title}",
        show_lines=False,
        expand=False,
        padding=(0, 1),
        header_style="bold cyan",
        border_style="dim",
    )
    table.add_column("Target", style="white", no_wrap=True)
    table.add_column("Proof state", no_wrap=True)
    table.add_column("Proof scope", no_wrap=True)
    table.add_column("Summary", overflow="fold")

    for target, result in results.items():
        color = _classify_terminal_state(result.proof_ladder_state, result.ok)
        state_text = Text(result.proof_ladder_state or "—", style=color)
        scope_text = Text(result.proof_scope or "—", style="cyan")
        summary_text = Text(
            (result.summary or "(no summary)")[:80],
            style=color,
        )
        table.add_row(target, state_text, scope_text, summary_text)

    return table


def summarise_fleet(
    results: dict[str, ToolResult],
) -> tuple[int, int]:
    """Count (ok, failed) per the result dict."""
    ok = sum(1 for r in results.values() if r.ok)
    failed = len(results) - ok
    return ok, failed


def render_fleet_summary_line(
    spec: ToolSpec,
    results: dict[str, ToolResult],
) -> str:
    """Compact one-line aggregate that can sit in the OutputPanel
    footer: ``fleet <name>: 4 ok · 1 failed across 5 targets``."""
    ok, failed = summarise_fleet(results)
    total = len(results)
    color_ok = "green" if ok == total else "yellow"
    color_failed = "red" if failed else "dim"
    return (
        f"fleet {spec.name}: "
        f"[bold {color_ok}]{ok} ok[/bold {color_ok}] · "
        f"[bold {color_failed}]{failed} failed[/bold {color_failed}] "
        f"across {total} target(s)"
    )


__all__ = [
    "build_fleet_summary_table",
    "summarise_fleet",
    "render_fleet_summary_line",
]
