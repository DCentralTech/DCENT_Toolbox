# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave 4 add-on bindings for the Install Wizard.

The integrator merges :data:`BINDINGS` into ``DcentToolboxTUI.BINDINGS``
and adds the ``I Install`` token to the F-key footer string in
``screens.main``. This file exists so that the install-bindings module
does not touch ``tui.app`` or ``tui.screens.main`` directly — that
keeps the merge conflict surface to zero.

Wave-4 audit MED-7: this module used to export 4-tuples
``(key, action, description, show)``. Newer Textual versions only
accept either 3-tuples or :class:`Binding` objects from the ``BINDINGS``
shorthand. Aligned with the sibling wave-4 binding files
(``wave4_axe_bindings``, ``wave4_detail_bindings``,
``wave4_fleet_bindings``) which export ``tuple[Binding, ...]``.
"""

from __future__ import annotations

from textual.binding import Binding


BINDINGS: tuple[Binding, ...] = (
    Binding("i", "install_wizard", "Install", show=True),
)


# Token to merge into the f-key footer in screens.main.MainScreen.compose:
FKEY_FOOTER_TOKEN: str = "I Install"


__all__ = ["BINDINGS", "FKEY_FOOTER_TOKEN"]
