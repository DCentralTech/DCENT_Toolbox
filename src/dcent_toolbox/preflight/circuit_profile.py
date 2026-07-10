# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Circuit-profile preflight (W8.2, 2026-05-07).

North America's #1 home-mining gotcha: plug an S19 Pro (3250 W) into a
residential 120 V/15 A outlet without warning, trip the breaker, melt
connectors, possibly start a fire.

This module gates `dcent install` on circuit profile vs nominal miner
power draw. It is OFF by default — the operator has to opt in by
declaring the circuit profile via `--circuit-profile <name>` or
`--circuit-volts <V> --circuit-amps <A>`. When no profile is declared,
the gate is silent (we don't want to break headless deployments where
the operator has already done their homework).

Override: `--accept-breaker-risk`. Lab-only. Loud warning.

Profile name convention: lowercase, hyphenated, voltage first then amps,
e.g. `120v-15a`, `240v-30a`. Custom values can be passed via the
voltage/amperage flags directly.

Wattage budget formula (matches CircuitConfigStep.tsx):
    max_continuous_w = voltage * amps * PSU_EFFICIENCY * NEC_DERATE
                     = voltage * amps * 0.9 * 0.8

Nominal miner wattage table is derived from D-Central manuals,
Bitmain spec sheets, and live-fleet measurements. Numbers are wall-side
(post-PSU) and reflect stock factory tuning. Numbers BELOW the table
default to 1000 W when board_target classifies as a generic Bitmain
control board — this avoids false-positive blocks on hash board
swaps.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from dcent_toolbox.core.preflight import PreflightCheck, Severity


PSU_EFFICIENCY = 0.9          # Wall-to-DC efficiency floor
NEC_CONTINUOUS_LOAD_DERATE = 0.8


# board_target -> (nominal_wall_watts, friendly_name)
# These are stock-factory wall draws. Operators running underclocked
# (Space Heater) profiles will draw less, but we gate on factory
# nominal because the install path doesn't yet know the post-install
# autotuner profile.
NOMINAL_POWER_BY_BOARD_TARGET: dict[str, tuple[int, str]] = {
    # Antminer S9 family — 1300 W stock @ 13.5 TH/s
    "am1-s9": (1320, "Antminer S9"),
    # S17 family — variant-dependent, conservative midpoint
    "am2-s17": (2200, "Antminer S17/T17"),
    # S19 Pro Zynq — 3250 W stock @ 110 TH/s
    "am2-s19pro": (3250, "Antminer S19 Pro"),
    # S19j Pro Zynq — 3050 W stock @ 104 TH/s
    "am2-s19jpro-zynq": (3050, "Antminer S19j Pro (Zynq)"),
    # Amlogic-class flagships
    "amlogic-s21": (3500, "Antminer S21"),
    "amlogic-s19j": (3050, "Antminer S19j Pro (Amlogic)"),
    # BeagleBone S19j Pro
    "am3-bb-s19jpro": (3050, "Antminer S19j Pro (BB)"),
    # Stock Amlogic without disambiguation — assume worst-case S21
    "amlogic-stock": (3500, "Antminer Amlogic-stock (assumed S21-class)"),
}


# Named circuit presets. (volts, amps) -> internal key.
NAMED_CIRCUIT_PROFILES: dict[str, tuple[int, int]] = {
    "120v-15a": (120, 15),
    "120v-20a": (120, 20),
    "120v-30a": (120, 30),
    "240v-15a": (240, 15),
    "240v-20a": (240, 20),
    "240v-30a": (240, 30),
    "240v-40a": (240, 40),
    "240v-50a": (240, 50),
    # Common European
    "230v-16a": (230, 16),
    "230v-32a": (230, 32),
}


@dataclass
class CircuitBudget:
    voltage_v: int
    amperage_a: int
    psu_efficiency: float = PSU_EFFICIENCY
    derate: float = NEC_CONTINUOUS_LOAD_DERATE

    @property
    def max_continuous_watts(self) -> int:
        return int(self.voltage_v * self.amperage_a * self.psu_efficiency * self.derate)

    @property
    def label(self) -> str:
        return f"{self.voltage_v} V / {self.amperage_a} A"


def resolve_circuit_profile(
    profile: Optional[str],
    voltage: Optional[int],
    amperage: Optional[int],
    derate: Optional[float] = None,
) -> Optional[CircuitBudget]:
    """Resolve operator-supplied circuit declaration into a CircuitBudget.

    Resolution order:
      1. Named profile (e.g. "120v-15a"). Voltage/amps overrides win.
      2. Voltage + amps explicit pair.
      3. None — gate is silent.
    """
    derate_val = NEC_CONTINUOUS_LOAD_DERATE if derate is None else max(0.5, min(1.0, derate))

    v: Optional[int] = None
    a: Optional[int] = None

    if profile:
        key = profile.strip().lower()
        if key in NAMED_CIRCUIT_PROFILES:
            v, a = NAMED_CIRCUIT_PROFILES[key]

    if voltage is not None:
        v = voltage
    if amperage is not None:
        a = amperage

    if v is None or a is None or v <= 0 or a <= 0:
        return None

    return CircuitBudget(voltage_v=v, amperage_a=a, derate=derate_val)


def nominal_power_for_target(board_target: str) -> Optional[tuple[int, str]]:
    """Return (nominal_wall_watts, friendly_name) for a board_target."""
    return NOMINAL_POWER_BY_BOARD_TARGET.get(board_target)


def check_circuit_profile(
    board_target: str,
    budget: Optional[CircuitBudget],
    accept_breaker_risk: bool = False,
) -> list[PreflightCheck]:
    """Produce circuit-profile preflight checks.

    Behavior:
      - No budget declared -> single INFO that operator hasn't declared a
        circuit. Don't block.
      - Budget declared, miner power exceeds budget -> BLOCKER unless
        `accept_breaker_risk` is set, in which case downgrade to WARNING.
      - Budget declared, miner power within budget -> INFO confirming
        match.
      - Unknown board_target -> INFO note; no block.
    """
    out: list[PreflightCheck] = []

    if budget is None:
        out.append(PreflightCheck(
            Severity.INFO,
            "Circuit profile not declared",
            "No --circuit-profile / --circuit-volts/--circuit-amps "
            "supplied. Skipping breaker-risk gate. Recommended for "
            "first-time deployments: declare the circuit so DCENT_OS "
            "and dcent install agree on the safe wall-power ceiling.",
        ))
        return out

    nominal = nominal_power_for_target(board_target)
    if nominal is None:
        out.append(PreflightCheck(
            Severity.INFO,
            "Circuit profile (no power model)",
            f"{budget.label} declared. board_target={board_target!r} has no "
            f"nominal-wattage entry — gate is informational only. "
            f"Budget: {budget.max_continuous_watts} W continuous.",
        ))
        return out

    nominal_w, friendly_name = nominal
    safe_w = budget.max_continuous_watts

    if nominal_w <= safe_w:
        out.append(PreflightCheck(
            Severity.INFO,
            "Circuit profile OK",
            f"{friendly_name} (~{nominal_w} W stock) fits "
            f"{budget.label} budget ({safe_w} W continuous).",
        ))
        return out

    over_by = nominal_w - safe_w
    detail = (
        f"{friendly_name} draws ~{nominal_w} W stock at the wall. "
        f"Declared circuit {budget.label} only sustains {safe_w} W "
        f"continuous (NEC 80% derate, 90% PSU eff). "
        f"This install would exceed the breaker by ~{over_by} W. "
        f"Either move this unit to a higher-amperage circuit (240 V "
        f"recommended for S19/S21-class) or use Space Heater mode "
        f"with an explicit power cap before flashing."
    )

    if accept_breaker_risk:
        out.append(PreflightCheck(
            Severity.WARNING,
            "Circuit budget exceeded (accepted)",
            detail
            + " Override --accept-breaker-risk acknowledged — proceeding "
              "in lab/research mode. Operator owns the breaker.",
        ))
        return out

    out.append(PreflightCheck(
        Severity.BLOCKER,
        "Circuit budget exceeded",
        detail
        + " Override (lab/research only): --accept-breaker-risk.",
    ))
    return out
