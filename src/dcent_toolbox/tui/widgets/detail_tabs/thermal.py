# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab 4 — Thermal (fans + temps).

Calls ``fan-get`` and renders per-fan RPM + PWM%, target temp, current
max temp, throttle state, fan mode.

Bindings:

* ``E`` reports that generic ``fan-set`` is disabled from this detail tab.
  Use firmware-filtered tools for stock/BraiinsOS/VNish, or RPM-backed
  dcentrald diagnostics on DCENT_OS AM2/XIL."""

from __future__ import annotations

from typing import Any, Optional

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import DataTable, Static

from .base import DetailTab, result_is_plan_gated, unwrap_fan_row


# Per the project docs memory rule.
PWM_HOME_MINING_MAX: int = 30


class FanPwmOverrideWarning(ModalScreen[Optional[bool]]):
    """Warning modal shown when the operator requests PWM > 30.

    The user can press ``Y`` to override (we return ``True``) or ``Esc``
    to cancel (we return ``False``).
    """

    BINDINGS = [
        Binding("escape", "dismiss(False)", "Cancel", show=False),
        Binding("y", "dismiss(True)", "Override", show=False),
        Binding("n", "dismiss(False)", "Cancel", show=False),
    ]

    DEFAULT_CSS = ""  # Reuses tui.tcss .confirm.* hooks.

    def __init__(self, requested_pwm: int) -> None:
        super().__init__(classes="confirm confirm-destructive")
        self._requested_pwm = requested_pwm

    def compose(self) -> ComposeResult:
        with Vertical(classes="confirm-root"):
            yield Static(
                "[bold red]── FAN PWM OVERRIDE ─ HOME MINING WARNING ──"
                "[/bold red]",
                classes="confirm-title",
            )
            yield Static(
                "[bold red]⚠ Home mining max PWM = 30 (D-Central home-unit "
                "safety cap).[/bold red]\n"
                f"You requested PWM={self._requested_pwm}.\n"
                "Going above 30 is OK on industrial floors but loud at home.\n"
                "User has been burned repeatedly by hardcoded fan blasts; "
                "this warning exists so the override is intentional.",
                classes="confirm-warning",
            )
            yield Static(
                "Press [bold]Y[/] to override · [bold]Esc[/] / [bold]N[/] "
                "to cancel",
                classes="confirm-prompt",
            )


class ThermalTab(DetailTab):
    """Thermal tab — fans + temps + safety override warning."""

    BINDINGS = [
        Binding("e", "edit_fan", "Edit fan", show=False),
        Binding("y", "fetch_live", "Fetch live fans", show=False),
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
        # Last observed fan mode — used by the cycle action.
        self._mode: str = "auto"

    def compose_body(self) -> ComposeResult:
        self._summary = Static(
            "[dim](no thermal data — refresh in progress)[/dim]",
            classes="detail-tab-summary",
        )
        yield self._summary
        self._table = DataTable(
            id=f"thermal-table-{self._slug}",
            show_cursor=True,
            cursor_type="row",
            zebra_stripes=False,
            classes="detail-tab-body",
        )
        self._table.add_columns(
            "Fan #", "RPM", "PWM %", "Status"
        )
        yield self._table

    async def _do_refresh(self) -> None:
        result = await self._invoke("fan-get")
        if self._keep_authorized_live(result):
            return
        self.last_result = result
        if result_is_plan_gated(result):
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("fan-get"))
            return
        self._apply_fan_result(result)

    def action_fetch_live(self) -> None:
        self.request_authorized_live("fan-get")

    def _apply_authorized_live(self, name: str, result) -> None:
        if name != "fan-get" or result is None:
            return
        if result_is_plan_gated(result):
            if self._live_fetched:
                return
            if self._summary is not None:
                self._summary.update(self._plan_gated_markup("fan-get"))
            return
        self.last_result = result
        self._apply_fan_result(result)

    def _apply_fan_result(self, result) -> None:
        self._mark_live_applied()
        rows = getattr(result, "rows", None) or []
        first = unwrap_fan_row(rows[0] if rows else {})
        mode = first.get("mode") or first.get("fan_mode") or "auto"
        target_temp = first.get("target_temp", first.get("target_c", "—"))
        current_max = first.get("max_temp", first.get("max_c", "—"))
        throttle = first.get("throttle", first.get("throttle_state", "—"))
        self._mode = str(mode).lower()
        if self._summary is not None:
            self._summary.update(
                "[bold]── THERMAL ──[/bold]\n"
                f"Mode:         [bold cyan]{mode}[/bold cyan]   "
                f"target {target_temp}°C   max {current_max}°C   "
                f"throttle {throttle}\n"
                "[dim]Generic fan writes are disabled here; use firmware-filtered tools or RPM-backed diagnostics.[/dim]"
            )
        fans = (
            first.get("fans")
            or first.get("fan_speeds")
            or []
        )
        if self._table is None:
            return
        self._table.clear()
        for idx, fan in enumerate(fans):
            if isinstance(fan, dict):
                rpm = fan.get("rpm", "—")
                pwm = fan.get("pwm", fan.get("pwm_pct", "—"))
                status = fan.get("status", "—")
            else:
                rpm = fan
                pwm = "—"
                status = "—"
            self._table.add_row(str(idx), str(rpm), str(pwm), str(status))

    # ------------------------------------------------------------------
    # E action — disabled generic fan writes from this detail tab
    # ------------------------------------------------------------------

    def action_edit_fan(self) -> None:
        self._open_fan_set_modal()

    def _open_fan_set_modal(self) -> None:
        if self._summary is not None:
            self._summary.update(
                "[yellow]Generic fan-set is disabled from the detail thermal "
                "tab. Use firmware-filtered tools for stock/BraiinsOS/VNish, "
                "or dcentrald RPM-backed diagnostics on DCENT_OS AM2/XIL.[/yellow]"
            )

    # ------------------------------------------------------------------
    # Public helpers for tests
    # ------------------------------------------------------------------

    def request_fan_set(self, args: dict) -> bool:  # noqa: ARG002
        """Fan-set is intentionally disabled in this tab; always returns False.

        Tests assert this to confirm the safety invariant: the detail thermal
        tab never writes fan PWM directly — use firmware-filtered CLI tools or
        the dcentrald RPM-backed path instead.
        """
        return False


def _extract_pwm(args: dict) -> Optional[int]:
    for key in ("pwm", "pwm_pct", "fan_pwm", "percent", "duty"):
        if key in args and args[key] is not None:
            try:
                return int(args[key])
            except (TypeError, ValueError):
                continue
    return None


__all__ = [
    "ThermalTab",
    "FanPwmOverrideWarning",
    "PWM_HOME_MINING_MAX",
]
