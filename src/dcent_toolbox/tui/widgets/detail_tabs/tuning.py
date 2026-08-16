# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 3 — Tuning.

Calls ``tune-get`` and renders:

* Current profile name (silent / eco / stock / turbo / custom)
* Per-chain frequency + voltage
* Autotuner state

Bindings:

* ``E`` — open ``tune-set`` form (ArgPrompt → ProofLadderConfirm).
* ``P`` — cycle the profile (``tune-profile``).
"""

from __future__ import annotations

from typing import Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.widgets import DataTable, Static

from .base import DetailTab, result_is_plan_gated, unwrap_tune_row


_PROFILES = ("silent", "eco", "stock", "turbo")


class TuningTab(DetailTab):
    """Tuning tab."""

    BINDINGS = [
        Binding("e", "edit_tune", "Edit tune", show=False),
        Binding("p", "cycle_profile", "Cycle profile", show=False),
        Binding("y", "fetch_live", "Fetch live tune", show=False),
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
        self._profile_line: Static | None = None
        self._table: DataTable | None = None
        self._current_profile: str = "stock"

    def compose_body(self) -> ComposeResult:
        self._profile_line = Static(
            "[dim](no tuning data — refresh in progress)[/dim]",
            classes="detail-tab-summary",
        )
        yield self._profile_line
        self._table = DataTable(
            id=f"tuning-table-{self._slug}",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
            classes="detail-tab-body",
        )
        self._table.add_columns(
            "Chain", "Freq (MHz)", "Voltage (mV)", "Status"
        )
        yield self._table

    async def _do_refresh(self) -> None:
        result = await self._invoke("tune-get")
        if self._keep_authorized_live(result):
            return
        self.last_result = result
        if result_is_plan_gated(result):
            if self._profile_line is not None:
                self._profile_line.update(self._plan_gated_markup("tune-get"))
            return
        self._apply_tune_result(result)

    def action_fetch_live(self) -> None:
        self.request_authorized_live("tune-get")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "tune-get" or result is None:
            return
        if result_is_plan_gated(result):
            if self._live_fetched:
                return
            if self._profile_line is not None:
                self._profile_line.update(self._plan_gated_markup("tune-get"))
            return
        self.last_result = result
        self._apply_tune_result(result)

    def _apply_tune_result(self, result) -> None:
        self._mark_live_applied()
        rows = getattr(result, "rows", None) or []
        first = unwrap_tune_row(rows[0] if rows else {})
        profile = (
            first.get("profile")
            or first.get("current_profile")
            or "custom"
        )
        autotuner = first.get("autotuner") or first.get("autotuner_state") or "—"
        self._current_profile = str(profile).lower()
        if self._profile_line is not None:
            self._profile_line.update(
                "[bold]── TUNING ──[/bold]\n"
                f"Profile:    [bold cyan]{profile}[/bold cyan]   "
                f"(press [bold]P[/bold] to cycle profile · "
                f"[bold]E[/bold] for advanced · [bold]Y[/bold] live fetch)\n"
                f"Autotuner:  {autotuner}"
            )
        chains = first.get("chains") or first.get("per_chain") or []
        if self._table is None:
            return
        self._table.clear()
        for ch in chains:
            chain_id = ch.get("id", ch.get("chain", "?"))
            freq = ch.get("freq_mhz", ch.get("frequency", "—"))
            voltage = ch.get("voltage_mv", ch.get("voltage", "—"))
            status = ch.get("status", "—")
            self._table.add_row(
                str(chain_id), str(freq), str(voltage), str(status)
            )

    # ------------------------------------------------------------------
    # E / P actions
    # ------------------------------------------------------------------

    def action_edit_tune(self) -> None:
        self._open_tune_set_modal()

    def action_cycle_profile(self) -> None:
        self._cycle_profile()

    def _cycle_profile(self) -> None:
        idx = (
            _PROFILES.index(self._current_profile)
            if self._current_profile in _PROFILES
            else 0
        )
        nxt = _PROFILES[(idx + 1) % len(_PROFILES)]
        try:
            from ...tools import list_tools
            from ..confirm import ProofLadderConfirm
        except Exception:  # noqa: BLE001
            return
        spec = next(
            (s for s in list_tools() if s.name == "tune-profile"), None
        )
        if spec is None:
            return
        confirm = ProofLadderConfirm(spec, [self.ip], {"profile": nxt})
        try:
            self.app.push_screen(confirm)
        except Exception:  # noqa: BLE001
            pass

    def _open_tune_set_modal(self) -> None:
        try:
            from ...tools import list_tools
            from ..arg_prompt import ArgPromptModal
            from ..confirm import ProofLadderConfirm
        except Exception:  # noqa: BLE001
            return
        spec = next(
            (s for s in list_tools() if s.name == "tune-set"), None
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


__all__ = ["TuningTab"]
