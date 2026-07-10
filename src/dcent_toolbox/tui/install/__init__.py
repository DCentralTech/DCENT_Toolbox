# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Install Wizard scaffolding.

Three building blocks live here:

* :mod:`tui.install.routes` — route classifier. Maps a discovered
  miner to one or more :class:`RoutePlan` entries with risk/prereq
  metadata. The wizard's Step 2 consumes this.
* :mod:`tui.install.wizard_steps` — one file per wizard step. The
  composite :class:`InstallWizard` modal pulls them together.
* :class:`InstallWizard` itself — defined in
  ``tui.widgets.install_wizard``; this package only exports the data
  contracts.
"""

from __future__ import annotations

from .routes import (
    RoutePlan,
    RiskLevel,
    RouteContext,
    classify_routes,
    replace_route_plan,
)


__all__ = [
    "RoutePlan",
    "RiskLevel",
    "RouteContext",
    "classify_routes",
    "replace_route_plan",
]
