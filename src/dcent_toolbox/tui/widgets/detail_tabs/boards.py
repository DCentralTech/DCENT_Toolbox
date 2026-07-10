# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 5 — Boards (per-hashboard detail).

Calls ``fingerprint`` (for hashboard SKU) and ``info`` (for live status)
and renders a per-board table: chain ID, SKU, chip count, freq, status,
errors. Press ``R`` from the screen refreshes; ``P`` triggers a
``probe`` for fresh data.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Static

from .base import DetailTab


class BoardsTab(DetailTab):
    """Per-hashboard detail tab."""

    BINDINGS = [
        Binding("p", "probe_board", "Probe", show=False),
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
        # Pull info (boards), then fingerprint (SKU). Fingerprint is
        # tolerant of failure — boards rendering survives without it.
        info_result = await self._invoke("info")
        self.last_result = info_result
        fp_result = None
        try:
            fp_result = await self._invoke("fingerprint")
        except Exception:  # noqa: BLE001
            fp_result = None

        sku = self._extract_sku(fp_result) if fp_result else None
        rows = info_result.rows or []
        first = rows[0] if rows else {}
        boards = first.get("boards") or []
        if not info_result.ok and not boards:
            if self._summary is not None:
                self._summary.update(
                    f"[red]info failed:[/red] {info_result.summary}"
                )
            return
        if self._summary is not None:
            self._summary.update(
                "[bold]── BOARDS ──[/bold]   "
                f"{len(boards)} hashboard(s)   "
                f"[dim]SKU hint: {sku or '—'}[/dim]   "
                "press [bold]P[/bold] to probe"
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
        # Tiny read-only EEPROM excerpt — only show summary, never raw.
        if self._eeprom_excerpt is not None:
            self._eeprom_excerpt.update(
                "[dim]EEPROM read is opt-in via the eeprom CLI tool — "
                "not shown here to keep this tab read-only.[/dim]"
            )

    def _extract_sku(self, result) -> Optional[str]:
        if result is None or not result.ok:
            return None
        rows = result.rows or []
        if not rows:
            return None
        first = rows[0]
        for key in ("sku", "hashboard_sku", "board_sku", "board"):
            if key in first and first[key]:
                return str(first[key])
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
        # probe is read-risk → no ProofLadderConfirm, but we still push
        # the confirm so the operator sees the result panel.
        if spec.risk == "read":
            # Worker fires directly — kick refresh after.
            self.app.run_worker(
                self._direct_probe(),
                exclusive=False,
                name=f"detail-probe-{self.ip}",
            )
            return
        confirm = ProofLadderConfirm(spec, [self.ip], {})
        try:
            self.app.push_screen(confirm)
        except Exception:  # noqa: BLE001
            pass

    async def _direct_probe(self) -> None:
        try:
            await self._invoke("probe")
        except Exception:  # noqa: BLE001
            return
        # Re-pull boards after a successful probe.
        await self.refresh_data()


__all__ = ["BoardsTab"]
