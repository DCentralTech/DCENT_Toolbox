# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""TaskLauncherModal — task-oriented "What do you want to do?" landing.

TUI-5: 95+ tools render as a flat list, so a first-time operator has no
idea *where to start*. This launcher answers the only question that
matters on first launch — "what are you trying to do?" — with six
plain-language goals, and routes each one to the right existing surface
(install wizard / device menu / fleet ops / persona wizards / palette).

It is intentionally tiny and opinionated: six verbs, no scrolling, every
row maps to a flow that already exists. It NEVER runs a tool itself — it
dismisses with a goal id and the caller (MainScreen) routes it.

Dismiss value is one of the ``LAUNCHER_GOALS`` ids, or ``None`` on Esc.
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


# (goal_id, title, one-liner). goal_id is the dismiss value MainScreen
# routes on. Order = the home-miner → fleet journey, most common first.
LAUNCHER_GOALS: tuple[tuple[str, str, str], ...] = (
    (
        "install",
        "Install DCENT_OS",
        "Put our open firmware on a miner (any vendor / locked stock).",
    ),
    (
        "diagnose",
        "Diagnose a miner",
        "Health check, fingerprint, deep hardware probe, support bundle.",
    ),
    (
        "tune",
        "Tune / heat",
        "Frequency, voltage, fans, space-heater profile (caps enforced).",
    ),
    (
        "secure",
        "Secure a miner",
        "Audit + clean backdoors, change creds, lock down telemetry.",
    ),
    (
        "fleet",
        "Manage the fleet",
        "Fleet-wide ops, the live fleet map, and the status matrix.",
    ),
    (
        "recover",
        "Recover a brick",
        "Guided recovery wizard: doctor → unlock → reflash → verify.",
    ),
)

_VALID_GOALS = {g[0] for g in LAUNCHER_GOALS}


class TaskLauncherModal(ModalScreen[Optional[str]]):
    """The "What do you want to do?" landing launcher."""

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Cancel", show=False),
    ]

    DEFAULT_CSS = ""  # CSS lives in tui.tcss .launcher*.

    def __init__(self) -> None:
        super().__init__(classes="launcher")
        self._option_list: OptionList | None = None

    # ------------------------------------------------------------------
    # Compose
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Vertical(id="launcher-root", classes="launcher-root"):
            yield Static(
                scene_header("WHAT DO YOU WANT TO DO?", "dcent-magenta"),
                classes="launcher-title",
            )
            yield Static(
                Text.from_markup(
                    "[dim]Pick a goal — we'll route you to the right "
                    "flow. Press [bold]Ctrl+P[/bold] any time for the full "
                    "command list.[/dim]"
                ),
                classes="launcher-hint",
            )
            self._option_list = OptionList(
                *self._render_options(),
                id="launcher-list",
                classes="launcher-list",
            )
            with VerticalScroll(classes="launcher-body"):
                yield self._option_list
            yield Static(
                "Enter pick · Esc close · Ctrl+P all commands",
                classes="launcher-footer",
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
        for goal_id, title, desc in LAUNCHER_GOALS:
            body = f"[bold cyan]{title}[/bold cyan]\n  [dim]{desc}[/dim]"
            opts.append(Option(Text.from_markup(body), id=goal_id))
        return opts

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------

    @on(OptionList.OptionSelected, "#launcher-list")
    def _on_option_selected(
        self, event: OptionList.OptionSelected
    ) -> None:
        goal = event.option.id
        if goal in _VALID_GOALS:
            self.dismiss(goal)


__all__ = ["TaskLauncherModal", "LAUNCHER_GOALS"]
