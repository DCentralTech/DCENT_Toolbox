# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 6 — Security.

Calls ``audit`` and renders the 7 VNish audit findings (or N/A for
non-VNish firmware) with severity colors. Bindings:

* ``C`` — push the ``clean`` ProofLadderConfirm (VNish backdoor removal).
* ``H`` — push the ``harden`` ProofLadderConfirm (lockdown).

Both are write/destructive — they flow through the existing confirm
modal so the proof-ladder gate is respected.
"""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Static

from .base import DetailTab, result_is_plan_gated, unwrap_audit_findings


_SEVERITY_COLOR = {
    "critical": "red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "white",
    "ok": "green",
}


class SecurityTab(DetailTab):
    """Security tab — audit findings + clean/harden remediation links."""

    BINDINGS = [
        Binding("c", "remediate_clean", "Clean", show=False),
        Binding("h", "remediate_harden", "Harden", show=False),
        Binding("y", "fetch_live", "Fetch live audit", show=False),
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

    def compose_body(self) -> ComposeResult:
        self._summary = Static(
            "[dim](no audit yet — refresh in progress)[/dim]",
            classes="detail-tab-summary",
        )
        yield self._summary
        self._table = DataTable(
            id=f"security-table-{self._slug}",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
            classes="detail-tab-body",
        )
        self._table.add_columns(
            "Severity", "Finding", "Detail"
        )
        yield self._table

    async def _do_refresh(self) -> None:
        result = await self._invoke("audit")
        if self._keep_authorized_live(result):
            return
        self.last_result = result
        if result_is_plan_gated(result):
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("audit"))
            return
        self._apply_audit_result(result)

    def action_fetch_live(self) -> None:
        self.request_authorized_live("audit")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "audit" or result is None:
            return
        if result_is_plan_gated(result):
            if self._live_fetched:
                return
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("audit"))
            return
        self.last_result = result
        self._apply_audit_result(result)

    def _apply_audit_result(self, result) -> None:
        self._mark_live_applied()
        rows = getattr(result, "rows", None) or []
        findings = self._extract_findings(rows)
        if self._summary is not None:
            n_critical = sum(
                1 for f in findings
                if (f.get("severity", "") or "").lower() in {"critical", "high"}
            )
            firmware = (rows[0].get("firmware") if rows else None) or "?"
            self._summary.update(
                "[bold]── SECURITY ──[/bold]\n"
                f"Firmware: {firmware}   "
                f"findings: [bold red]{n_critical}[/bold red] critical/high, "
                f"{len(findings)} total\n"
                "press [bold]C[/bold] to clean backdoors · "
                "[bold]H[/bold] to harden · [bold]Y[/bold] live fetch"
            )
        if self._table is None:
            return
        self._table.clear()
        if not findings:
            reported = 0
            if rows:
                try:
                    reported = int(rows[0].get("findings_total") or 0)
                except (TypeError, ValueError):
                    reported = 0
            if reported > 0:
                self._table.add_row(
                    "[red]HIGH[/red]",
                    "findings present",
                    f"audit reported {reported} finding(s)",
                )
                return
            self._table.add_row(
                "[green]OK[/green]",
                "no findings",
                "(non-VNish firmware or clean audit)",
            )
            return
        for f in findings:
            sev = (f.get("severity") or "info").lower()
            color = _SEVERITY_COLOR.get(sev, "white")
            self._table.add_row(
                f"[{color}]{sev.upper()}[/{color}]",
                str(f.get("title") or f.get("name") or "?"),
                str(f.get("detail") or f.get("description") or "")[:120],
            )

    def _extract_findings(self, rows: list[dict]) -> list[dict]:
        if not rows:
            return []
        first = rows[0]
        extracted = unwrap_audit_findings(first)
        if extracted:
            return extracted
        if all(
            isinstance(r, dict) and ("severity" in r or "title" in r)
            for r in rows
        ):
            return list(rows)
        return []

    # ------------------------------------------------------------------
    # Remediation
    # ------------------------------------------------------------------

    def action_remediate_clean(self) -> None:
        self._push_remediation("clean")

    def action_remediate_harden(self) -> None:
        self._push_remediation("harden")

    def _push_remediation(self, name: str) -> None:
        try:
            from ...tools import list_tools
            from ..confirm import ProofLadderConfirm
        except Exception:  # noqa: BLE001
            return
        spec = next((s for s in list_tools() if s.name == name), None)
        if spec is None:
            return
        confirm = ProofLadderConfirm(spec, [self.ip], {})
        try:
            self.app.push_screen(confirm)
        except Exception:  # noqa: BLE001
            pass


__all__ = ["SecurityTab"]
