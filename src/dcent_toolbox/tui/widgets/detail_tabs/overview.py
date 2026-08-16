# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 1 — Overview.

Calls the ``info`` tool from the bridge. Renders:

* Hashrate (5s / avg)
* Accepted / rejected / stale shares
* Hashboard count + per-board state
* Fans count + RPM range
* Temps (PCB / chip / max)
* Power (W) if backend exposes it
* Worker name + current pool
* Last share time (if known)

The tab also accepts an optional ``data_source`` reference. When the
hosting screen passes the live :class:`MinerDataSource`, the tab pulls
its cheap polled snapshot from that subscription before falling back
to a fresh ``run_tool("info", ...)`` call. This avoids duplicating
network traffic the live source already does every 5 s.
"""

from __future__ import annotations

import json
from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import Static

from .base import DetailTab, result_is_plan_gated, unwrap_info_row


class OverviewTab(DetailTab):
    """Overview tab — single-pane :class:`Static` that renders ``info``."""

    BINDINGS = [
        Binding("y", "fetch_live", "Fetch live info", show=False),
    ]

    DEFAULT_CSS = ""

    def __init__(
        self,
        ip: str,
        *,
        run_tool=None,
        data_source: Any = None,
        id: str | None = None,  # noqa: A002
        classes: str | None = None,
    ) -> None:
        super().__init__(ip, run_tool=run_tool, id=id, classes=classes)
        self._body: Static | None = None
        self._data_source = data_source

    def compose_body(self) -> ComposeResult:
        self._body = Static(
            "[dim](no data yet — refresh in progress)[/dim]",
            id=f"overview-body-{self._slug}",
            classes="detail-tab-body overview-body",
        )
        yield self._body

    async def _do_refresh(self) -> None:
        result = await self._invoke("info")
        if self._keep_authorized_live(result):
            return
        self.last_result = result
        if result_is_plan_gated(result):
            if self._body is not None:
                self._body.update(self._plan_gated_markup("info"))
            return
        self._apply_info_result(result)

    def action_fetch_live(self) -> None:
        self.request_authorized_live("info")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "info" or result is None:
            return
        if result_is_plan_gated(result):
            if self._live_fetched:
                return
            if self._body is not None:
                self._body.update(self._plan_gated_markup("info"))
            return
        self.last_result = result
        self._apply_info_result(result)

    def _apply_info_result(self, result) -> None:
        body = self._body
        rows = getattr(result, "rows", None) or []
        self._mark_live_applied()
        if body is None:
            return
        if rows:
            body.update(self._format(unwrap_info_row(rows[0]), source="run_tool"))
            return
        raw = getattr(result, "raw_output", "") or ""
        if raw and not str(raw).lstrip().startswith("{"):
            body.update(raw)
            return
        if not getattr(result, "ok", True):
            body.update(
                f"[red]info failed:[/red] {getattr(result, 'summary', '')}\n"
                f"{getattr(result, 'error', '') or ''}"
            )
            return
        body.update("[dim](no info returned)[/dim]")

    # ------------------------------------------------------------------
    # Data extraction
    # ------------------------------------------------------------------

    def _snapshot_from_data_source(self) -> Optional[dict]:
        """If the screen passed us a :class:`MinerDataSource`, find this
        miner and synthesize an info-shaped dict from its display row.
        """
        ds = self._data_source
        if ds is None:
            return None
        # ``devices()`` returns the display-shape Miner dataclass which
        # only carries hashrate_ths/temp_c/utilization. Live source has
        # the richer core Miner cache; use it if exposed.
        miners = getattr(ds, "_miners", None)
        if miners is None or self.ip not in miners:
            return None
        core_miner = miners[self.ip]
        status = getattr(core_miner, "status", None)
        pools = getattr(core_miner, "pools", []) or []
        primary_pool = pools[0] if pools else None
        return {
            "ip": getattr(core_miner, "ip", self.ip),
            "model": getattr(core_miner, "model", "") or "",
            "firmware": getattr(
                getattr(core_miner, "firmware", None), "value", "unknown"
            ),
            "hostname": getattr(core_miner, "hostname", "") or "",
            "hashrate_ghs": getattr(status, "hashrate_ghs", 0.0) if status else 0.0,
            "accepted": getattr(status, "accepted", 0) if status else 0,
            "rejected": getattr(status, "rejected", 0) if status else 0,
            "hw_errors": getattr(status, "hw_errors", 0) if status else 0,
            "uptime": getattr(status, "uptime", 0) if status else 0,
            "temps": list(getattr(status, "temps", []) or []) if status else [],
            "fan_speeds": list(getattr(status, "fan_speeds", []) or []) if status else [],
            "power_w": getattr(status, "power_w", 0.0) if status else 0.0,
            "pools": [
                {
                    "url": getattr(p, "url", "") or "",
                    "worker": getattr(p, "worker", "") or "",
                }
                for p in pools
            ],
            "primary_pool_url": getattr(primary_pool, "url", "") if primary_pool else "",
            "primary_pool_worker": getattr(primary_pool, "worker", "") if primary_pool else "",
            "boards": list(getattr(core_miner, "boards", []) or []),
        }

    # ------------------------------------------------------------------
    # Render
    # ------------------------------------------------------------------

    def _format(self, row: dict, *, source: str) -> str:
        hashrate_ghs = float(row.get("hashrate_ghs") or 0.0)
        hashrate_ths = hashrate_ghs / 1000.0
        accepted = int(row.get("accepted") or 0)
        rejected = int(row.get("rejected") or 0)
        hw_errors = int(row.get("hw_errors") or 0)
        temps = list(row.get("temps") or [])
        fans = list(row.get("fan_speeds") or row.get("fans") or [])
        power_w = float(row.get("power_w") or 0.0)
        boards = list(row.get("boards") or [])
        uptime = int(row.get("uptime") or 0)
        worker = (
            row.get("primary_pool_worker")
            or (row.get("pools", [{}])[0].get("worker") if row.get("pools") else "")
            or "—"
        )
        pool_url = (
            row.get("primary_pool_url")
            or (row.get("pools", [{}])[0].get("url") if row.get("pools") else "")
            or "—"
        )
        temp_part = "—"
        if temps:
            try:
                vals = [float(t) for t in temps if t is not None]
                if vals:
                    temp_part = (
                        f"max {max(vals):.0f}°C · "
                        f"min {min(vals):.0f}°C · "
                        f"avg {sum(vals)/len(vals):.0f}°C"
                    )
            except Exception:  # noqa: BLE001
                temp_part = ", ".join(str(t) for t in temps)
        fan_part = "—"
        if fans:
            try:
                vals = [int(f) for f in fans if f is not None]
                if vals:
                    fan_part = (
                        f"{len(vals)} fan(s) · "
                        f"{min(vals)}-{max(vals)} RPM"
                    )
            except Exception:  # noqa: BLE001
                fan_part = ", ".join(str(f) for f in fans)
        board_state = "—"
        if boards:
            board_state = (
                f"{len(boards)} board(s) detected · "
                + ", ".join(
                    str(b.get("status", "?")) if isinstance(b, dict) else "?"
                    for b in boards
                )
            )

        share_total = accepted + rejected
        share_pct = (accepted / share_total * 100.0) if share_total else 100.0
        uptime_str = _format_uptime(uptime) if uptime else "—"
        power_str = f"{power_w:.0f} W" if power_w else "—"

        return (
            "[bold cyan]── OVERVIEW ──[/bold cyan]\n"
            f"Hashrate:   {hashrate_ths:.1f} TH/s   "
            f"([dim]{hashrate_ghs:,.0f} GH/s[/dim])\n"
            f"Shares:     {accepted} accepted / {rejected} rejected "
            f"({share_pct:.1f}% accept)\n"
            f"HW errors:  {hw_errors}\n"
            f"Temps:      {temp_part}\n"
            f"Fans:       {fan_part}\n"
            f"Power:      {power_str}\n"
            f"Boards:     {board_state}\n"
            f"Worker:     {worker}\n"
            f"Pool:       {pool_url}\n"
            f"Uptime:     {uptime_str}\n"
            f"\n[dim]source: {source}[/dim]"
        )


def _format_uptime(seconds: int) -> str:
    """Render uptime as ``Nd HH:MM:SS``."""
    if seconds <= 0:
        return "—"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours:02d}:{mins:02d}:{secs:02d}"
    return f"{hours:02d}:{mins:02d}:{secs:02d}"


__all__ = ["OverviewTab"]
