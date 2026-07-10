# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Static adapters for stock Bitmain BeagleBone control boards.

The Wave 0e adapter package is deliberately plan-only until the hard
`dcent install` preflight surface is reviewed. These modules expose detection
helpers, transfer plans, backup manifests, and lab-gated diagnostic plans
without executing commands or mutating live hardware.
"""

from .common import (
    BB_BOARD_TARGET,
    BB_DEFAULT_SSH_CREDENTIALS,
    BB_PLATFORM,
    BB_STOCK_UPDATE_PORT,
    BB_STOCK_UPDATE_PORT_HEX,
    BB_TTY_MAP,
    CommandPlan,
    ForbiddenArtifact,
)

__all__ = [
    "BB_BOARD_TARGET",
    "BB_DEFAULT_SSH_CREDENTIALS",
    "BB_PLATFORM",
    "BB_STOCK_UPDATE_PORT",
    "BB_STOCK_UPDATE_PORT_HEX",
    "BB_TTY_MAP",
    "CommandPlan",
    "ForbiddenArtifact",
]
