# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Recovery plans for Bitmain BB units."""

from __future__ import annotations

from .common import CommandPlan


def plan_sd_card_recovery(image_path: str) -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-sd-card-recovery",
        notes=(
            f"Recovery image artifact: {image_path}",
            "Use removable SD media first; do not depend on stock update daemons.",
            "NAND restore remains a separate live gate with explicit operator approval.",
        ),
    )


def plan_nand_recovery() -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-nand-recovery",
        commands=(),
        notes=(
            "No NAND recovery commands are emitted by the static adapter.",
            "Destructive recovery requires live-console procedure review and operator approval.",
        ),
        destructive=True,
        requires_operator_confirmation=True,
    )
