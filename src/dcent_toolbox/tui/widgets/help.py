# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""HelpModal — F1 binding reference.

Plain scrollable table listing every keybinding, F-key, and modal. Esc
to dismiss. This is the single source of truth for "what keys does
this TUI respond to"; if a new binding is added elsewhere, it should
be added here too.
"""

from __future__ import annotations

from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static

from rich.table import Table
from rich.text import Text

from ..assets.scene import scene_header


# Top-of-modal "QUICK GOALS" cheatsheet. Operators land on F1 and may
# need to scan a 60-row binding table to find the one chord they need —
# these goal-oriented rows answer the most common "I want to X" questions
# first. Keep this short; the full table below is the authoritative
# cheatsheet.
_QUICK_GOALS_ROWS: list[tuple[str, str]] = [
    ("I don't know where to start",          "F3 (menu)"),
    ("I want to install firmware",           "I"),
    ("I want to scan the network",           "R"),
    ("I want to find a specific miner",      "/"),
    ("I want to see the whole fleet",        "G (map)"),
    ("I want to recover a bricked miner",    "Ctrl+Shift+R"),
    ("I want to inspect a single miner",     "Shift+Enter"),
    ("I want to run a fleet op",             "F2"),
]


# Single source of truth for the help table. Each row is (key, action,
# context). Keep this aligned with app.py BINDINGS + screens/main.py
# bindings + every ModalScreen subclass.
_HELP_ROWS_BASE: list[tuple[str, str, str]] = [
    # Global app bindings
    ("F10",    "Quit",                          "global"),
    ("Ctrl+P", "Open command palette",          "global"),
    ("F1",     "Open this help",                "global"),
    ("M",      "Toggle chiptune mute",          "global"),
    ("B",      "Pause / resume demoscene FX",   "global"),
    ("L",      "Toggle banner logo",            "global"),
    ("R",      "Rescan network (live mode)",    "global"),
    ("P",      "Pause / resume polling",        "global"),
    ("F4",     "Focus DEVICES table",           "global"),
    # F2 → Fleet Ops menu.
    ("F2",     "Fleet Ops menu",                "global"),
    # Task launcher + fleet dashboards + quick-find.
    # F3/F5 were dead Wallet/Mine no-ops before this.
    ("F3",     "Task launcher (what do you want to do?)", "global"),
    ("G",      "Open the live fleet MAP",       "global"),
    ("F5",     "Open the fleet status MATRIX",  "global"),
    ("/",      "Quick-find a miner on the DEVICES table", "global"),
    # Install + detail bindings.
    ("I",       "Install DCENT_OS wizard",       "global"),
    ("Ctrl+Shift+A", "Install DCENT_axe wizard", "global"),
    ("Shift+Enter", "Open miner detail page",    "global"),
    ("D",       "Open miner detail page (alt)",  "DEVICES table"),
    # Wizard keybinds. The F1 modal is the self-declared single source of
    # truth for all wizard chords. The persona wizards use a consistent
    # Ctrl+Shift+* namespace (see tui/persona_bindings.py).
    # BMU/SD/NAND/SSH keep their app/screen-level chords. Every wizard
    # has an on-screen breadcrumb here (and most also surface in the
    # footer / palette).
    ("Ctrl+B",       "BMU wizard (parse/verify/decrypt)", "Wizards"),
    ("Ctrl+D",       "SD-card wizard (build/write/sign)", "Wizards"),
    ("Ctrl+N",       "NAND backup wizard (read-only)",    "Wizards"),
    ("Ctrl+U",       "SSH Enabler wizard (unlock)",       "Wizards"),
    ("Ctrl+Shift+R", "Recovery wizard (doctor→…→verify)", "Wizards"),
    ("Ctrl+Shift+H", "Space Heater wizard (capped)",      "Wizards"),
    ("Ctrl+Shift+F", "Fleet Onboarding wizard",           "Wizards"),
    ("Ctrl+Shift+B", "Revert-to-Stock wizard (typed ack)", "Wizards"),
    ("Ctrl+Shift+E", "RE Session wizard (read-only)",     "Wizards"),
    ("read-bitcoin-whitepaper", "Open the bundled Bitcoin whitepaper", "Palette"),
    (
        "read-cyberspace-independence",
        "Open the bundled Cyberspace Declaration",
        "Palette",
    ),
    # `dcent nfo` is a real registered subcommand but was absent from
    # every curated guide — a n00b only found the scene release NFO by
    # scrolling the raw `dcent --help` dump. Surface it here (the
    # self-declared single source of truth) + in the `re` /
    # `getting-started` help topics.
    ("dcent nfo", "Print the scene release NFO (greetz / group news)", "CLI"),
    # DEVICES table
    ("Enter",  "Open device action menu",       "DEVICES table"),
    ("Space",  "Toggle bulk-select row",        "DEVICES table"),
    ("↑ / ↓",  "Move row cursor",               "DEVICES table"),
    ("O",      "Open miner detail page",        "DEVICES table"),
    ("A",      "Add a miner by IP (manual)",    "DEVICES table"),
    ("Ctrl+L", "Listen for miner IP reports",   "DEVICES table"),
    # Command palette
    ("type",   "Filter the command list",       "Command palette"),
    ("Enter",  "Run the highlighted command",   "Command palette"),
    ("Esc",    "Close palette",                 "Command palette"),
    # Device menu
    ("Enter",  "Run the highlighted action",    "Device action menu"),
    ("Ctrl+A", "Toggle firmware filter",        "Device action menu"),
    ("Esc",    "Close menu",                    "Device action menu"),
    # Miner detail screen
    ("Tab / Shift+Tab", "Switch detail tabs",    "Miner detail"),
    ("R",      "Refresh active detail tab",      "Miner detail"),
    ("Esc",    "Return to fleet view",           "Miner detail"),
    ("E",      "Edit when the active tab supports writes", "Miner detail"),
    ("P",      "Probe boards / cycle tuning profile", "Miner detail"),
    ("C / H",  "Security clean / harden actions", "Miner detail"),
    ("/",      "Filter log excerpts",            "Miner detail"),
    # Arg prompt
    ("Tab",    "Next field",                    "Arg prompt"),
    ("Enter",  "Submit form",                   "Arg prompt"),
    ("Esc",    "Cancel form",                   "Arg prompt"),
    # Confirm modal
    ("Y",      "Authorise execution",           "Confirm modal"),
    ("Esc",    "Cancel / close",                "Confirm modal"),
    # Output panel
    ("Esc",    "Close output panel",            "Output panel"),
]


# Merge in Fleet Ops menu / Fleet Plan table rows. Done as a patch
# (rather than appending directly above) so the helper is idempotent if
# the integrator re-runs it, and so the patch source can be tested in
# isolation.
from ..wave4_fleet_help import patch_help_rows as _wave4_patch_help_rows

_HELP_ROWS: list[tuple[str, str, str]] = _wave4_patch_help_rows(
    _HELP_ROWS_BASE
)


class HelpModal(ModalScreen[None]):
    """F1 help — keybinding cheatsheet."""

    BINDINGS = [
        Binding("escape", "dismiss(None)", "Close", show=False),
        Binding("f1", "dismiss(None)", "Close", show=False),
    ]

    DEFAULT_CSS = ""  # CSS in tui.tcss .help-modal*.

    def __init__(self) -> None:
        super().__init__(classes="help-modal")

    def compose(self) -> ComposeResult:
        with Vertical(id="help-modal-root", classes="help-modal-root"):
            yield Static(
                f"{scene_header('░▒▓ HELP · KEYS · GOALS ▓▒░', 'dcent-amber')}  "
                "Esc / F1 to close",
                classes="help-modal-title",
            )
            with VerticalScroll(classes="help-modal-body"):
                # Prepend goal-oriented cheatsheet so the operator sees
                # the most-common answers before the full chord table.
                yield Static(
                    self._render_quick_goals(),
                    id="help-modal-quick-goals",
                )
                yield Static(self._render_table(), id="help-modal-table")
            yield Static(
                "DCENT_OS Toolbox · "
                "https://d-central.tech/  ·  "
                "GPL-3.0",
                classes="help-modal-footer",
            )

    def _render_quick_goals(self) -> Table:
        """Compact 5-row "QUICK GOALS" cheatsheet shown above the full
        keybinding table. Uses the same Rich Table style as
        :meth:`_render_table` so the two blend visually."""
        table = Table(
            show_lines=False,
            expand=True,
            padding=(0, 1),
            header_style="bold magenta",
            border_style="dim",
            title="░▒▓ QUICK GOALS ▓▒░",
            title_style="bold magenta",
        )
        table.add_column("Goal", style="white")
        table.add_column("Shortcut", style="bold yellow", no_wrap=True)
        for goal, shortcut in _QUICK_GOALS_ROWS:
            table.add_row(goal, shortcut)
        return table

    def _render_table(self) -> Table:
        table = Table(
            show_lines=False,
            expand=True,
            padding=(0, 1),
            header_style="bold",
            border_style="dim",
        )
        table.add_column("Key", style="bold yellow", no_wrap=True)
        table.add_column("Action", style="white")
        table.add_column("Context", style="cyan", no_wrap=True)
        last_context = ""
        for key, action, context in _HELP_ROWS:
            # Visually separate by adding an empty row when context changes.
            if last_context and context != last_context:
                table.add_row("", "", "")
            table.add_row(key, action, context)
            last_context = context
        return table


__all__ = ["HelpModal"]
