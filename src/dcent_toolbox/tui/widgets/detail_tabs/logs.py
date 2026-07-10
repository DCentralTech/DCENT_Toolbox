# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 7 — Logs (kernel + miner daemon excerpts).

Calls ``diagnose`` for log excerpts. Read-only. ``/`` opens a filter
input that narrows the rendered lines.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Input, RichLog, Static

from .base import DetailTab


class LogsTab(DetailTab):
    """Logs tab — RichLog + search filter."""

    BINDINGS = [
        Binding("slash", "open_search", "Search", show=False),
    ]

    DEFAULT_CSS = ""

    def __init__(
        self,
        ip: str,
        *,
        run_tool=None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(ip, run_tool=run_tool, id=id, classes=classes)
        self._summary: Static | None = None
        self._log_widget: RichLog | None = None
        self._search_input: Input | None = None
        self._all_lines: list[str] = []
        self._filter: str = ""

    def compose_body(self) -> ComposeResult:
        self._summary = Static(
            "[dim](no log data — refresh in progress)[/dim]",
            classes="detail-tab-summary",
        )
        yield self._summary
        # Search row — Input is initially hidden until / pressed; we
        # keep it mounted to make the test path simple.
        with Horizontal(classes="detail-tab-search-row"):
            self._search_input = Input(
                placeholder="filter (/ to focus, Enter applies)",
                id=f"logs-search-{self._slug}",
                classes="detail-tab-search",
            )
            yield self._search_input
        self._log_widget = RichLog(
            id=f"logs-body-{self._slug}",
            classes="detail-tab-body logs-body",
            highlight=False,
            markup=True,
            wrap=False,
        )
        yield self._log_widget

    async def _do_refresh(self) -> None:
        result = await self._invoke("diagnose")
        self.last_result = result
        if not result.ok:
            if self._summary is not None:
                self._summary.update(
                    f"[red]diagnose failed:[/red] {result.summary}"
                )
            return
        rows = result.rows or []
        # diagnose may return rows[0]["log_excerpts"] or just raw_output
        first = rows[0] if rows else {}
        raw = (
            first.get("log_excerpts")
            or first.get("logs")
            or result.raw_output
            or ""
        )
        if isinstance(raw, list):
            lines = [str(line) for line in raw]
        else:
            lines = str(raw).splitlines() or [
                "(diagnose returned no log lines)"
            ]
        self._all_lines = lines
        if self._summary is not None:
            self._summary.update(
                "[bold]── LOGS ──[/bold]   "
                f"{len(lines)} line(s)   "
                "press [bold]/[/bold] to filter"
            )
        self._render_lines()

    # ------------------------------------------------------------------
    # Search / filter
    # ------------------------------------------------------------------

    def action_open_search(self) -> None:
        if self._search_input is not None:
            try:
                self._search_input.focus()
            except Exception:  # noqa: BLE001
                pass

    def on_input_submitted(self, event) -> None:
        """User pressed Enter inside the filter input."""
        try:
            self._filter = event.value or ""
        except AttributeError:
            self._filter = ""
        self._render_lines()

    def on_input_changed(self, event) -> None:
        # Live-filter as the user types; cheap because RichLog is
        # cleared + repopulated each call.
        try:
            self._filter = event.value or ""
        except AttributeError:
            return
        self._render_lines()

    def _render_lines(self) -> None:
        widget = self._log_widget
        if widget is None:
            return
        try:
            widget.clear()
        except Exception:  # noqa: BLE001
            return
        f = self._filter.lower().strip()
        shown = 0
        for line in self._all_lines:
            if f and f not in line.lower():
                continue
            try:
                widget.write(line)
            except Exception:  # noqa: BLE001
                continue
            shown += 1
        if shown == 0:
            try:
                widget.write(
                    f"[dim](no lines match filter '{self._filter}')[/dim]"
                )
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # Test helpers
    # ------------------------------------------------------------------

    def set_filter(self, term: str) -> int:
        """Apply a filter and return the count of visible lines (for
        tests)."""
        self._filter = term or ""
        self._render_lines()
        if not term:
            return len(self._all_lines)
        return sum(
            1 for line in self._all_lines
            if term.lower() in line.lower()
        )


__all__ = ["LogsTab"]
