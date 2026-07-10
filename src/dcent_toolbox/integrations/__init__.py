# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Optional third-party integrations for dcent-toolbox.

Modules:
    asic_rs — real ``pyasic_rs`` bindings (optional ``[asic-rs]`` extra,
        Python >= 3.11), rewritten against the verified v0.5.x API.
        The built-in scanner is the fallback when the extra is absent;
        pyasic is not a fallback (it is deprecated).
"""

from __future__ import annotations

from dcent_toolbox.integrations.asic_rs import (
    is_asic_rs_available,
    scan_with_asic_rs,
    ASIC_RS_NOT_INTEGRATED_MESSAGE,
)

__all__ = [
    "is_asic_rs_available",
    "scan_with_asic_rs",
    "ASIC_RS_NOT_INTEGRATED_MESSAGE",
]
