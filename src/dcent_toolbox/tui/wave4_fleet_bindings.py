# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Wave-4 integration helper for the F2 Fleet Ops binding.

The integrator merges this into ``app.py``. Two changes:

1. The ``BINDINGS`` list — repurpose F2 from ``action_noop`` to
   ``action_fleet_ops``. F3 and F5 stay as TODO no-ops (other waves).
2. Add an ``action_fleet_ops`` method on the App that delegates to the
   current screen's ``action_fleet_ops`` (which lives in the
   :mod:`wave4_fleet_screen_mixin` integrator file).

Usage in ``app.py``::

    from .wave4_fleet_bindings import (
        FLEET_OPS_BINDING,
        replace_f2_binding,
        app_action_fleet_ops,
    )

    BINDINGS = [
        # ... unchanged bindings ...
    ]
    BINDINGS = replace_f2_binding(BINDINGS)

    class DcentToolboxTUI(App):
        # ...
        action_fleet_ops = app_action_fleet_ops

This file is **not** imported by the App itself today — it documents
the diff. The integrator should copy the binding + method into
``app.py`` (or replace it with ``from`` imports if that's cleaner). We
keep this file standalone so the wave-4 lane stays out of ``app.py``
until the integrator merges everything.
"""

from __future__ import annotations

import logging
from typing import Iterable, Sequence

from textual.binding import Binding


_LOG = logging.getLogger(__name__)


# The replacement binding. Keep ``show=False`` to stay consistent with
# the existing F-key bindings; the visible F-key bar is rendered by the
# MainScreen footer (also updated in wave4_fleet_screen_mixin).
FLEET_OPS_BINDING: Binding = Binding(
    "f2", "fleet_ops", "Fleet", show=False
)


def replace_f2_binding(
    bindings: Sequence[Binding],
) -> list[Binding]:
    """Return a new bindings list with F2 rebound to fleet_ops.

    Idempotent: calling twice yields the same list. Preserves the order
    of all other bindings.
    """
    out: list[Binding] = []
    replaced = False
    for b in bindings:
        key = getattr(b, "key", None)
        if key == "f2":
            out.append(FLEET_OPS_BINDING)
            replaced = True
        else:
            out.append(b)
    if not replaced:
        out.append(FLEET_OPS_BINDING)
    return out


def app_action_fleet_ops(self) -> None:
    """App-level handler for F2.

    Delegates to the active screen's ``action_fleet_ops``. We use this
    same pattern as the existing F1/F4/Esc App actions (palette, help,
    focus_devices, close_output): the App is a thin proxy and the
    screen owns the actual flow.
    """
    screen = self.screen
    action = getattr(screen, "action_fleet_ops", None)
    if not callable(action):
        return
    try:
        action()
    except Exception as exc:  # noqa: BLE001
        _LOG.debug("action_fleet_ops suppressed: %s", exc)


__all__ = [
    "FLEET_OPS_BINDING",
    "replace_f2_binding",
    "app_action_fleet_ops",
]
