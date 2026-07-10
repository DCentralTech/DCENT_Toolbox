# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent_toolbox.parsers — host-side firmware container parsers.

Pure-Python parsers for vendor firmware container formats. Read-only on
the input artifact. No network contact, no privileged operations.

Modules:
    microbt_container -- MicroBT WhatsMiner stock firmware containers,
        all three known generations (Gen-1 XOR/gzip, Gen-2 fat bundle,
        Gen-3 single-SoC dual-A/B). Spec:.
"""

from __future__ import annotations
