# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Lab-gated PSU test placeholder for Bitmain BB units."""

from __future__ import annotations

from .common import CommandPlan


def plan_psu_read_only_probe() -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-psu-read-only-probe",
        commands=(),
        notes=(
            "No PMBus commands are emitted by the static adapter.",
            "Voltage and PSU probing remain lab-gated until BB power mapping is reviewed.",
            "No set-voltage, reset, or write transaction is produced here.",
        ),
        requires_operator_confirmation=True,
    )


def plan_psu_voltage_test() -> CommandPlan:
    return CommandPlan(
        name="bitmain-bb-psu-voltage-test",
        commands=(),
        notes=(
            "Voltage testing is blocked by the hard dsPIC/PMBus safety gate.",
            "Operator confirmation is required before adding any executable route.",
        ),
        requires_operator_confirmation=True,
    )
