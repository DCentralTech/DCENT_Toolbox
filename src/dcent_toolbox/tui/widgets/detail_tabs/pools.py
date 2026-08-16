# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 2 — Pools.

Calls the ``pools-get`` tool. Renders a :class:`DataTable` with rank /
URL / port / worker / priority / status. ``E`` opens an edit modal
that writes via ``pools-set`` (write risk → ProofLadderConfirm).

The edit modal is the same :class:`ArgPromptModal` the device action
menu uses — the tab does not invent its own form layout. After the
modal returns, the tab pushes :class:`ProofLadderConfirm` with the
``pools-set`` spec.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Static

from .base import DetailTab, result_is_plan_gated


class PoolsTab(DetailTab):
    """Pools tab — DataTable + E-key edit hook."""

    BINDINGS = [
        Binding("e", "edit_pools", "Edit pools", show=False),
        Binding("a", "add_pool", "Add pool", show=False),
        Binding("d", "del_pool", "Delete pool", show=False),
        Binding("y", "fetch_live", "Fetch live pools", show=False),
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
        self._table: DataTable | None = None
        self._summary: Static | None = None

    def compose_body(self) -> ComposeResult:
        self._summary = Static(
            "[dim](no pools loaded — refresh in progress)[/dim]",
            classes="detail-tab-summary",
        )
        yield self._summary
        self._table = DataTable(
            id=f"pools-table-{self._slug}",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
            classes="detail-tab-body",
        )
        self._table.add_columns(
            "#", "URL", "Port", "Worker", "Priority", "Status", "Last share"
        )
        yield self._table

    async def _do_refresh(self) -> None:
        result = await self._invoke("pools-get")
        if self._keep_authorized_live(result):
            return
        self.last_result = result
        if result_is_plan_gated(result):
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("pools-get"))
            return
        self._apply_pools_result(result)

    def action_fetch_live(self) -> None:
        self.request_authorized_live("pools-get")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "pools-get" or result is None:
            return
        if result_is_plan_gated(result):
            if self._live_fetched:
                return
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("pools-get"))
            return
        self.last_result = result
        self._apply_pools_result(result)

    def _apply_pools_result(self, result) -> None:
        self._mark_live_applied()
        pool_list = self._extract_pools(getattr(result, "rows", None) or [])
        if self._summary is not None:
            self._summary.update(
                f"[bold]── POOLS ──[/bold]  {len(pool_list)} pool(s) configured · "
                "press [bold]E[/bold] to edit · [bold]A[/bold] add · "
                "[bold]D[/bold] delete · [bold]Y[/bold] live fetch"
            )
        if self._table is None:
            return
        self._table.clear()
        for idx, pool in enumerate(pool_list):
            url = str(pool.get("url") or "")
            port = ""
            host = url
            if ":" in url.rsplit("/", 1)[-1]:
                head = url.rsplit("/", 1)[-1]
                host_part, _, port = head.partition(":")
                host = url.replace(head, host_part) if host_part else url
            self._table.add_row(
                str(idx),
                host,
                port or "—",
                str(pool.get("worker") or "—"),
                str(pool.get("priority", idx)),
                self._status_label(pool, idx),
                str(pool.get("last_share") or "—"),
            )

    def _extract_pools(self, rows: list[dict]) -> list[dict]:
        """Pool rows can show up nested under ``rows[0]["pools"]`` (full
        info call), or directly as rows (pools-get). Handle both.
        """
        if not rows:
            return []
        first = rows[0]
        if "pools" in first and isinstance(first["pools"], list):
            return list(first["pools"])
        # rows is itself the pool list — keep as-is if each row has url.
        if all(isinstance(r, dict) and "url" in r for r in rows):
            return list(rows)
        return []

    def _status_label(self, pool: dict, idx: int) -> str:
        explicit = pool.get("status")
        if explicit:
            return str(explicit)
        if idx == 0:
            return "active"
        return "backup"

    # ------------------------------------------------------------------
    # Edit action — push ArgPrompt → ProofLadderConfirm
    # ------------------------------------------------------------------

    def action_edit_pools(self) -> None:
        self._open_edit_modal()

    def action_add_pool(self) -> None:
        self._open_edit_modal()

    def action_del_pool(self) -> None:
        # Pools delete via setting fewer URLs — we route through the
        # same edit modal; explicit destructive removal is out of scope
        # for the read-only pools-set wrapper today.
        self._open_edit_modal()

    def _open_edit_modal(self) -> None:
        """Push ArgPrompt; on submit, run ProofLadderConfirm with
        pools-set."""
        try:
            from ...tools import list_tools
            from ..arg_prompt import ArgPromptModal
            from ..confirm import ProofLadderConfirm
        except Exception:  # noqa: BLE001
            return
        spec = next(
            (s for s in list_tools() if s.name == "pools-set"), None
        )
        if spec is None:
            return

        def on_args(args: Optional[dict]) -> None:
            if args is None:
                return
            confirm = ProofLadderConfirm(spec, [self.ip], args)
            try:
                self.app.push_screen(confirm)
            except Exception:  # noqa: BLE001
                pass

        modal = ArgPromptModal(spec.title, spec.args)
        try:
            self.app.push_screen(modal, on_args)
        except Exception:  # noqa: BLE001
            pass


__all__ = ["PoolsTab"]
