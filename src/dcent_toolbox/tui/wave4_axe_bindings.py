# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-4 DCENT_axe keybindings (integrator-merged).

This file sits alongside :mod:`dcent_toolbox.tui.app` rather than
modifying it. The integrator running the wave-4 merge will splice
:data:`AXE_BINDINGS` into ``DcentToolboxTUI.BINDINGS`` and copy
:func:`action_open_axe_wizard` onto the App class (see the README at the
bottom of this file for the exact diff).

Why a separate file? The wave-3 ``DcentToolboxTUI`` already declares
``BINDINGS`` as a class-level constant; multiple agents touching the
same class trip the merge. Keeping the additions here lets agent A
(install-wizard-dcentos) and agent D (fleet-ops) each add their own
keybindings without conflicting.

One entry:

* ``Ctrl+Shift+A`` — quick-access "Install DCENT_axe…" wizard launcher.

The legacy ``Ctrl+I`` binding was REMOVED (wave-4 audit MED-6).
``Ctrl+I`` is ASCII ``\\t``; with ``priority=True`` it intercepted every
Tab keypress in every modal form, breaking field navigation. The axe
wizard is also reachable from the Ctrl+P palette under "Install
DCENT_axe…", so removing the shortcut isn't a regression.
"""

from __future__ import annotations

from typing import Any

from textual.binding import Binding


AXE_BINDINGS: tuple[Binding, ...] = (
    Binding(
        "ctrl+shift+a",
        "open_axe_wizard",
        "Install axe",
        show=True,
        priority=True,
    ),
)


def action_open_axe_wizard(app: Any) -> None:
    """Action body for the ``Ctrl+Shift+A`` binding.

    Designed to be assigned to ``DcentToolboxTUI`` as
    ``DcentToolboxTUI.action_open_axe_wizard``. The body delegates to
    the active screen's ``open_axe_install_wizard`` hook (added by
    :class:`WizardLauncherMixin` in
    :mod:`dcent_toolbox.tui.wave4_axe_screen_mixin`).
    """
    import logging

    logger = logging.getLogger(__name__)
    screen = app.screen
    opener = getattr(screen, "open_axe_install_wizard", None)
    if callable(opener):
        try:
            opener()
        except Exception as exc:  # noqa: BLE001
            logger.debug("open_axe_install_wizard suppressed: %s", exc)


__all__ = ["AXE_BINDINGS", "action_open_axe_wizard"]


# Integrator README
# -----------------
#
# To wire these bindings into the app, edit
# ``dcent_toolbox/tui/app.py``:
#
#   from .wave4_axe_bindings import AXE_BINDINGS, action_open_axe_wizard
#   ...
#   class DcentToolboxTUI(App):
#       BINDINGS = [
#           ...existing bindings...
#       ] + list(AXE_BINDINGS)
#
#       action_open_axe_wizard = lambda self: action_open_axe_wizard(self)
#
# That is the only edit needed. The mixin file
# (``wave4_axe_screen_mixin.py``) handles the screen-side hook.
