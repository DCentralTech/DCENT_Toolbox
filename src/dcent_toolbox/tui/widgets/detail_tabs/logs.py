# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 7 — Logs (kernel + miner daemon excerpts).

Calls ``diagnose`` for log excerpts. Tab refresh is plan-only (no
live SSH). ``/`` opens a filter input that narrows the rendered lines.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Input, RichLog, Static

from .base import DetailTab, extract_diagnose_log_lines


class LogsTab(DetailTab):
    """Logs tab — RichLog + search filter."""

    BINDINGS = [
        Binding("slash", "open_search", "Search", show=False),
        Binding("y", "fetch_live", "Fetch live logs", show=False),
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
        self._live_fetched: bool = False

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
        if getattr(result, "device_contact", None) == "none" or getattr(
            result, "proof_ladder_state", ""
        ) == "dry_run_ready":
            if self._live_fetched and self._all_lines:
                return
            if self._summary is not None:
                self._summary.update(
                    "[yellow]Live diagnose is plan-gated on this tab.[/yellow] "
                    "Press [bold]Y[/bold] to authorise a live fetch into this tab."
                )
            self._all_lines = []
            self._render_lines()
            return
        if not result.ok:
            if self._summary is not None:
                self._summary.update(
                    f"[red]diagnose failed:[/red] {result.summary}"
                )
            return
        self._render_live_lines(extract_diagnose_log_lines(result))

    def action_fetch_live(self) -> None:
        """Y — ProofLadderConfirm then apply live diagnose into this tab."""
        self.request_authorized_live("diagnose")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "diagnose" or result is None:
            return
        self.last_result = result
        lines = extract_diagnose_log_lines(result)
        if not lines:
            if self._live_fetched and self._all_lines:
                return
            if self._summary is not None:
                self._summary.update(
                    "[yellow]Live fetch did not return log lines "
                    "(plan-only or cancelled).[/yellow]"
                )
            self._all_lines = []
            self._render_lines()
            return
        self._live_fetched = True
        self._render_live_lines(lines)

    def _render_live_lines(self, lines: list[str]) -> None:
        if not lines:
            lines = ["(diagnose returned no log lines)"]
        self._all_lines = list(lines)
        if self._summary is not None:
            self._summary.update(
                "[bold]── LOGS ──[/bold]   "
                f"{len(self._all_lines)} line(s)   "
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
