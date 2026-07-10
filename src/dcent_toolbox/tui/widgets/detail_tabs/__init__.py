# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tab widgets for :class:`MinerDetailScreen`.

Each tab is a self-contained widget that owns:

* The :class:`run_tool` call that populates it (one tool per tab,
  occasionally two for cross-referenced views).
* Its own ``refresh()`` async method that re-fires the tool.
* A lazy-load flag so non-active tabs do not hit the network on mount.

The screen drives lifecycle:

1. ``mount()`` constructs every tab class but only the *active* tab
   gets its initial refresh.
2. When the user switches tabs, the screen's
   :meth:`MinerDetailScreen._on_tab_activated` calls ``refresh()`` on
   the newly-shown tab if it has not loaded yet.
3. The background ``set_interval(5, ...)`` only refreshes the active
   tab — never the off-screen ones.

Every tab inherits from :class:`DetailTab` for shared status-line +
refresh-token semantics.
"""

from __future__ import annotations

from .base import DetailTab
from .overview import OverviewTab
from .pools import PoolsTab
from .tuning import TuningTab
from .thermal import ThermalTab, PWM_HOME_MINING_MAX, FanPwmOverrideWarning
from .boards import BoardsTab
from .security import SecurityTab
from .logs import LogsTab
from .s99verify_tab import S99VerifyTab


__all__ = [
    "DetailTab",
    "OverviewTab",
    "PoolsTab",
    "TuningTab",
    "ThermalTab",
    "BoardsTab",
    "SecurityTab",
    "LogsTab",
    "S99VerifyTab",
    "PWM_HOME_MINING_MAX",
    "FanPwmOverrideWarning",
]
