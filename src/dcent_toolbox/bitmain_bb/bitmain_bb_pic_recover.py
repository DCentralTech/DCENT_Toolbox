# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Lab-gated PIC recovery placeholder for Bitmain BB units."""

from __future__ import annotations

from .common import CommandPlan


def plan_pic_recovery() -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-pic-recovery",
        commands=(),
        notes=(
            "No PIC recovery commands are emitted by the static adapter.",
            "RESET/JUMP/ERASE/SEND_DATA flows require explicit operator confirmation.",
            "Do not bypass dsPIC degraded-firmware voltage refusal from toolbox code.",
        ),
        requires_operator_confirmation=True,
    )


def plan_pic_read_only_diagnostics() -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-pic-read-only-diagnostics",
        commands=(),
        notes=(
            "Read-only PIC diagnostics are intentionally empty in this slice.",
            "Even probing is lab-gated until the BB PIC route is reviewed.",
        ),
        requires_operator_confirmation=True,
    )
