# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""BMU wizard keybinding.

The integrator merges :data:`BINDINGS` into ``DcentToolboxTUI.BINDINGS``
so Ctrl+B opens the wizard from any screen. The handler delegates to the
active screen's ``action_bmu_wizard`` (the BmuWizard-aware mixin in
``screens.main.MainScreen``).
"""

from __future__ import annotations

from textual.binding import Binding


BINDINGS: tuple[Binding, ...] = (
    Binding("ctrl+b", "bmu_wizard", "BMU", show=True),
)


# Token for the F-key footer if the integrator wants to surface it there.
FKEY_FOOTER_TOKEN: str = "Ctrl+B BMU"


__all__ = ["BINDINGS", "FKEY_FOOTER_TOKEN"]
