# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""TargetPickerModal — "pick a target" step for empty-target flows.

TUI-1: pressing ``I`` / ``Ctrl+N`` / a persona wizard with NO miner
selected used to be a SILENT no-op on first launch — the most damaging
"this tool is broken" first impression. This modal closes that cliff: any
target-requiring action that resolves zero targets opens this picker so
the operator is told *how* to get a target instead of getting a dead
keypress.

Three ways to get a target onto the DEVICES table:

* ``scan``   — scan the configured/auto-detected CIDR (press R)
* ``add``    — add a miner by IP without scanning (the A flow)
* ``listen`` — listen ~30 s for the control board's IP Report button

Dismiss value is one of ``"scan"`` / ``"add"`` / ``"listen"`` when the
operator picks a route, or ``None`` on Esc. The caller (MainScreen) maps
the choice onto the existing ``rescan`` / ``action_add_miner`` /
``action_listen_ip_report`` flows so there is exactly one implementation
of each.
"""

from __future__ import annotations

from typing import Optional

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from ..assets.scene import scene_header


# Stable option ids → dismiss value. Kept module-level so tests can
# assert the contract without driving the OptionList.
PICKER_CHOICES: tuple[tuple[str, str, str], ...] = (
    (
        "scan",
        "Scan the network",
        "Discover miners on your local subnet (same as pressing R).",
    ),
    (
        "add",
        "Add a miner by IP",
        "Type one IP — no scan needed (same as pressing A).",
    ),
    (
        "listen",
        "Listen for an IP Report",
        "Press the control board's IP Report button; auto-add it (Ctrl+L).",
    ),
)


class TargetPickerModal(ModalScreen[Optional[str]]):
    """Pick-a-target modal shown when an action has no target.

    Parameters
    ----------
    action_label
        Short human label of the action the operator was trying to run
        (e.g. ``"Install DCENT_OS"``). Shown in the title so the picker
        explains *why* it appeared.
    """

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Cancel", show=False),
    ]

    DEFAULT_CSS = ""  # CSS lives in tui.tcss .target-picker*.

    def __init__(self, action_label: str = "") -> None:
        super().__init__(classes="target-picker")
        self._action_label = (action_label or "").strip()
        self._option_list: OptionList | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="target-picker-root", classes="target-picker-root"):
            yield Static(
                scene_header("PICK A TARGET", "dcent-cyan"),
                classes="target-picker-title",
            )
            why = (
                f"[bold]{self._action_label}[/bold] needs a miner, but none "
                "is selected yet.\nChoose how to get one on the DEVICES "
                "table:"
                if self._action_label
                else "No miner is selected yet. Choose how to get one onto "
                "the DEVICES table:"
            )
            yield Static(Text.from_markup(why), classes="target-picker-why")
            self._option_list = OptionList(
                *self._render_options(),
                id="target-picker-list",
                classes="target-picker-list",
            )
            with VerticalScroll(classes="target-picker-body"):
                yield self._option_list
            yield Static(
                "Enter pick · Esc cancel",
                classes="target-picker-footer",
            )

    def on_mount(self) -> None:
        if self._option_list is not None:
            try:
                self._option_list.focus()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _render_options(self) -> list[Option]:
        opts: list[Option] = []
        for choice_id, title, desc in PICKER_CHOICES:
            body = f"[bold cyan]{title}[/bold cyan]\n  [dim]{desc}[/dim]"
            opts.append(Option(Text.from_markup(body), id=choice_id))
        return opts

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    @on(OptionList.OptionSelected, "#target-picker-list")
    def _on_option_selected(
        self, event: OptionList.OptionSelected
    ) -> None:
        choice = event.option.id
        valid = {c[0] for c in PICKER_CHOICES}
        if choice in valid:
            self.dismiss(choice)


__all__ = ["TargetPickerModal", "PICKER_CHOICES"]
