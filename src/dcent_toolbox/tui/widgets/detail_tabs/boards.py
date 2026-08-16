# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 5 — Boards (per-hashboard detail).

Tab refresh is plan-only. Live ``info`` (hashboard table) is Y after
Confirm. SKU comes from the info envelope when present. ``P`` probes
through ProofLadderConfirm.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Static

from .base import DetailTab, result_is_plan_gated, unwrap_info_row


class BoardsTab(DetailTab):
    """Per-hashboard detail tab."""

    BINDINGS = [
        Binding("p", "probe_board", "Probe", show=False),
        Binding("y", "fetch_live", "Fetch live boards", show=False),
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
        self._table: DataTable | None = None
        self._eeprom_excerpt: Static | None = None

    def compose_body(self) -> ComposeResult:
        self._summary = Static(
            "[dim](no board data — refresh in progress)[/dim]",
            classes="detail-tab-summary",
        )
        yield self._summary
        self._table = DataTable(
            id=f"boards-table-{self._slug}",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
            classes="detail-tab-body",
        )
        self._table.add_columns(
            "Chain", "SKU", "Chips", "Freq", "Status", "Errors"
        )
        yield self._table
        self._eeprom_excerpt = Static(
            "",
            classes="detail-tab-footer",
        )
        yield self._eeprom_excerpt

    async def _do_refresh(self) -> None:
        info_result = await self._invoke("info")
        if self._keep_authorized_live(info_result):
            return
        self.last_result = info_result
        if result_is_plan_gated(info_result):
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("info"))
            return
        self._apply_boards_result(info_result)

    def action_fetch_live(self) -> None:
        self.request_authorized_live("info")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "info" or result is None:
            return
        if result_is_plan_gated(result):
            if self._live_fetched:
                return
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("info"))
            return
        self.last_result = result
        self._apply_boards_result(result)

    def _apply_boards_result(self, info_result) -> None:
        self._mark_live_applied()
        sku = self._extract_sku(info_result)
        rows = getattr(info_result, "rows", None) or []
        first = unwrap_info_row(rows[0] if rows else {})
        boards = first.get("boards") or []
        if self._summary is not None:
            self._summary.update(
                "[bold]── BOARDS ──[/bold]   "
                f"{len(boards)} hashboard(s)   "
                f"[dim]SKU hint: {sku or '—'}[/dim]   "
                "press [bold]P[/bold] to probe · [bold]Y[/bold] live fetch"
            )
        if self._table is None:
            return
        self._table.clear()
        for board in boards:
            if not isinstance(board, dict):
                self._table.add_row(
                    "?", sku or "—", "—", "—", str(board), "—"
                )
                continue
            chain_id = board.get("chain_id", board.get("id", "?"))
            chips = board.get("chip_count", board.get("chips", "—"))
            freq = board.get("freq_mhz", board.get("frequency", "—"))
            status = board.get("status", "—")
            errors = board.get("errors", board.get("hw_errors", "—"))
            self._table.add_row(
                str(chain_id),
                str(board.get("sku", sku or "—")),
                str(chips),
                str(freq),
                str(status),
                str(errors),
            )
        if self._eeprom_excerpt is not None:
            self._eeprom_excerpt.update(
                "[dim]EEPROM read is opt-in via the eeprom CLI tool — "
                "not shown here to keep this tab read-only.[/dim]"
            )

    def _extract_sku(self, result) -> Optional[str]:
        if result is None:
            return None
        rows = getattr(result, "rows", None) or []
        if not rows:
            return None
        first = unwrap_info_row(rows[0])
        for key in ("sku", "hashboard_sku", "board_sku", "board"):
            if key in first and first[key]:
                return str(first[key])
        boards = first.get("boards") or []
        if boards and isinstance(boards[0], dict) and boards[0].get("sku"):
            return str(boards[0]["sku"])
        return None

    # ------------------------------------------------------------------
    # P — probe
    # ------------------------------------------------------------------

    def action_probe_board(self) -> None:
        try:
            from ...tools import list_tools
            from ..confirm import ProofLadderConfirm
        except Exception:  # noqa: BLE001
            return
        spec = next(
            (s for s in list_tools() if s.name == "probe"), None
        )
        if spec is None:
            return
        confirm = ProofLadderConfirm(spec, [self.ip], {})
        try:
            self.app.push_screen(confirm)
        except Exception:  # noqa: BLE001
            pass


__all__ = ["BoardsTab"]
