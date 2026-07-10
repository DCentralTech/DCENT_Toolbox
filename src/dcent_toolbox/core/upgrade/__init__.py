# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""AutoUpgrade scheduler — schedule fleet-wide DCENT_OS upgrades in a randomised time-of-day window, capped by `max_concurrent`.

Schedule fleet-wide DCENT_OS upgrades inside a randomized time-of-day
window, capped by `max_concurrent`. Per-target state machine:

    pending → in_progress → done | failed | rolled_back

Persisted JSON at `~/.dcent/upgrade-schedule.json`.

The executor REUSES `dcent_toolbox.core.installer.create_install_plan`
+ `execute_install` for the actual flash — never reimplements a flash
path, never bypasses install safety gates.

D-Central Technologies, 2026
"""

from __future__ import annotations

from dcent_toolbox.core.upgrade.scheduler import (
    DEFAULT_SCHEDULE_PATH,
    ScheduleStore,
    UpgradeJob,
    UpgradeSchedule,
    UpgradeState,
    UpgradeTarget,
    compute_fire_time,
    pick_due_targets,
)

__all__ = [
    "DEFAULT_SCHEDULE_PATH",
    "ScheduleStore",
    "UpgradeJob",
    "UpgradeSchedule",
    "UpgradeState",
    "UpgradeTarget",
    "compute_fire_time",
    "pick_due_targets",
]
