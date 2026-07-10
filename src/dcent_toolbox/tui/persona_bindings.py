# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""App-level keybindings for the 5 persona wizards.

Each binding opens a ModalScreen via the MainScreen's
``open_<wizard>_persona`` helper. The helpers are added as module-level
functions and spliced onto MainScreen at the bottom of
``screens/main.py``.

Key allocations:

The whole persona-wizard family is a single consistent ``Ctrl+Shift+*``
namespace. The original bindings used bare ``Ctrl+R/H/F/E`` with
``priority=True`` — that hijacked focused ``Input`` widgets because
``Ctrl+H`` is TTY/readline backspace, ``Ctrl+E`` is end-of-line,
``Ctrl+F`` is forward-char, and ``priority=True`` fires the binding
*before* the Input ever sees the key, destroying typed text inside a
wizard form. Fixed by (a) dropping
``priority=True`` so Inputs consume keys first, and (b) moving every
chord onto ``Ctrl+Shift+<letter>`` which collides with no
terminal/readline control char.

* ``Ctrl+Shift+R`` — Recovery Wizard. (was ``Ctrl+R`` — readline
  reverse-history-search; also bound inside the AxeInstallWizard modal).
* ``Ctrl+Shift+H`` — Space Heater Wizard. (was ``Ctrl+H`` — TTY/readline
  backspace; the most acute collision).
* ``Ctrl+Shift+F`` — Fleet Onboarding Wizard. (was ``Ctrl+F`` — readline
  forward-char).
* ``Ctrl+Shift+B`` — Revert to Stock Wizard. Unchanged — already safe
  (``Ctrl+B`` is the BMU wizard; ``Ctrl+Shift+B`` keeps them
  separate and never collided with a control char).
* ``Ctrl+Shift+E`` — RE Session Wizard. (was ``Ctrl+E`` — readline
  end-of-line).

None of these collide with the app-level binds in ``tui/app.py``
(``Ctrl+N`` nand, ``Ctrl+D`` sdcard, ``Ctrl+B`` bmu, ``Ctrl+P``
palette, ``Ctrl+Shift+A`` axe) or with Textual built-ins.
"""

from __future__ import annotations

from textual.binding import Binding


# NOTE: no ``priority=True`` on any persona binding. ``priority`` makes
# a binding pre-empt a focused widget — that hijacked wizard ``Input``
# fields. Without it, an Input consumes the keystroke first and these
# only fire on the main screen / unfocused contexts, which is correct.
PERSONA_BINDINGS = [
    Binding(
        "ctrl+shift+r",
        "open_recovery_wizard",
        "Recovery",
        show=False,
    ),
    Binding(
        "ctrl+shift+h",
        "open_space_heater_wizard",
        "Space heater",
        show=False,
    ),
    Binding(
        "ctrl+shift+f",
        "open_fleet_onboarding_wizard",
        "Fleet onboard",
        show=False,
    ),
    Binding(
        "ctrl+shift+b",
        "open_revert_to_stock_wizard",
        "Revert to stock",
        show=False,
    ),
    Binding(
        "ctrl+shift+e",
        "open_re_session_wizard",
        "RE session",
        show=False,
    ),
]


def app_action_open_recovery_wizard(app) -> None:
    """Delegate Ctrl+Shift+R to the MainScreen's open_recovery_persona."""
    screen = app.screen
    action = getattr(screen, "open_recovery_persona", None)
    if callable(action):
        action()


def app_action_open_space_heater_wizard(app) -> None:
    screen = app.screen
    action = getattr(screen, "open_space_heater_persona", None)
    if callable(action):
        action()


def app_action_open_fleet_onboarding_wizard(app) -> None:
    screen = app.screen
    action = getattr(screen, "open_fleet_onboarding_persona", None)
    if callable(action):
        action()


def app_action_open_revert_to_stock_wizard(app) -> None:
    screen = app.screen
    action = getattr(screen, "open_revert_to_stock_persona", None)
    if callable(action):
        action()


def app_action_open_re_session_wizard(app) -> None:
    screen = app.screen
    action = getattr(screen, "open_re_session_persona", None)
    if callable(action):
        action()


__all__ = [
    "PERSONA_BINDINGS",
    "app_action_open_recovery_wizard",
    "app_action_open_space_heater_wizard",
    "app_action_open_fleet_onboarding_wizard",
    "app_action_open_revert_to_stock_wizard",
    "app_action_open_re_session_wizard",
]
