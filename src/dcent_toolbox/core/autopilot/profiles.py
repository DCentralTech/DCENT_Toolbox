# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-miner tuning profile catalog for the autopilot engine.

A profile is a snapshot of the operating point a miner would run if the
autopilot picked it: nameplate hashrate, wall-plug wattage, ASIC voltage
(mV), frequency (MHz), and fan PWM ceiling. The autopilot multiplies
profile hashrate × hashprice and subtracts profile wattage × power-price
to score profitability per profile.

These are conservative defaults sourced from D-Central's catalog metadata
+ public Antminer / BitAxe published specs. They are NOT "the truth" —
they are a starting point that operators can override per-miner via
``autopilot.toml::[per_miner.<ip>] profile_lock`` or by editing this file.

The catalog is intentionally read-only at runtime: the engine reads but
never writes the catalog. Operator overrides flow through
:class:`AutopilotConfig` per-miner sections, not through mutating
``DEFAULT_PROFILES``.

D-Central Technologies, 2026.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping


@dataclass(frozen=True)
class MinerProfile:
    """Single tuning profile snapshot.

    Fields:
        name: stable identifier — ``silent`` / ``eco`` / ``stock`` /
            ``turbo``. Matches :class:`unlocks.freq_tuner.TuneProfile`
            so the engine can apply via the existing ``tune profile``
            backend wrapper.
        hashrate_ths: expected hashrate at this operating point, in TH/s.
        watts: expected wall-plug wattage (PSU input) at this operating
            point. Includes PSU efficiency loss; not chip-side power.
        voltage_mv: chip-side voltage in millivolts. Home-mode hard cap
            is 14500 mV (HOME_VOLTAGE_CAP_MV).
        frequency_mhz: chip-side frequency in MHz.
        fan_pwm: fan PWM ceiling (0-100). Home-mode hard cap is 30
            (HOME_FAN_CAP_PWM); profiles exceeding 30 are skipped in
            home mode.
    """

    name: str
    hashrate_ths: float
    watts: float
    voltage_mv: int
    frequency_mhz: int
    fan_pwm: int


# ---------------------------------------------------------------------------
# Default per-model profile catalog
# ---------------------------------------------------------------------------
#
# Each model maps a canonical key (matching freq_tuner.MODEL_PROFILES keys)
# to an ordered tuple of profiles (silent → eco → stock → turbo).
# Hashrate / watts are nameplate-class numbers for the modal SKU; per-unit
# variation is captured by the engine's profit-delta penalty knob, not
# here.

DEFAULT_PROFILES: dict[str, tuple[MinerProfile, ...]] = {
    "s9": (
        MinerProfile(
            "silent", hashrate_ths=7.0, watts=720, voltage_mv=8000, frequency_mhz=350, fan_pwm=25
        ),
        MinerProfile(
            "eco", hashrate_ths=11.0, watts=1100, voltage_mv=8500, frequency_mhz=500, fan_pwm=50
        ),
        MinerProfile(
            "stock", hashrate_ths=13.5, watts=1320, voltage_mv=9000, frequency_mhz=650, fan_pwm=80
        ),
        MinerProfile(
            "turbo", hashrate_ths=15.0, watts=1550, voltage_mv=9500, frequency_mhz=700, fan_pwm=100
        ),
    ),
    "s17": (
        MinerProfile(
            "silent", hashrate_ths=20.0, watts=900, voltage_mv=12000, frequency_mhz=250, fan_pwm=25
        ),
        MinerProfile(
            "eco", hashrate_ths=42.0, watts=1700, voltage_mv=13500, frequency_mhz=400, fan_pwm=50
        ),
        MinerProfile(
            "stock", hashrate_ths=53.0, watts=2200, voltage_mv=14000, frequency_mhz=500, fan_pwm=80
        ),
        MinerProfile(
            "turbo", hashrate_ths=60.0, watts=2700, voltage_mv=15000, frequency_mhz=550, fan_pwm=100
        ),
    ),
    "s19": (
        MinerProfile(
            "silent", hashrate_ths=40.0, watts=1300, voltage_mv=12000, frequency_mhz=300, fan_pwm=25
        ),
        MinerProfile(
            "eco", hashrate_ths=75.0, watts=2300, voltage_mv=13000, frequency_mhz=450, fan_pwm=50
        ),
        MinerProfile(
            "stock", hashrate_ths=100.0, watts=3250, voltage_mv=14000, frequency_mhz=550, fan_pwm=80
        ),
        MinerProfile(
            "turbo",
            hashrate_ths=115.0,
            watts=3850,
            voltage_mv=15000,
            frequency_mhz=625,
            fan_pwm=100,
        ),
    ),
    "s19k": (
        MinerProfile(
            "silent", hashrate_ths=50.0, watts=1500, voltage_mv=13000, frequency_mhz=200, fan_pwm=25
        ),
        MinerProfile(
            "eco", hashrate_ths=90.0, watts=2500, voltage_mv=13500, frequency_mhz=350, fan_pwm=50
        ),
        MinerProfile(
            "stock", hashrate_ths=120.0, watts=3300, voltage_mv=14000, frequency_mhz=475, fan_pwm=80
        ),
        MinerProfile(
            "turbo",
            hashrate_ths=136.0,
            watts=3850,
            voltage_mv=14500,
            frequency_mhz=525,
            fan_pwm=100,
        ),
    ),
    "s21": (
        MinerProfile(
            "silent", hashrate_ths=80.0, watts=1700, voltage_mv=12000, frequency_mhz=300, fan_pwm=25
        ),
        MinerProfile(
            "eco", hashrate_ths=140.0, watts=2700, voltage_mv=13000, frequency_mhz=450, fan_pwm=50
        ),
        MinerProfile(
            "stock", hashrate_ths=200.0, watts=3500, voltage_mv=14000, frequency_mhz=550, fan_pwm=80
        ),
        MinerProfile(
            "turbo",
            hashrate_ths=235.0,
            watts=4250,
            voltage_mv=15000,
            frequency_mhz=625,
            fan_pwm=100,
        ),
    ),
    # Exact XP platform authority is evidence-only. Empty catalogs make the
    # engine return NO_PROFILES_AVAILABLE instead of inheriting sibling
    # voltage/frequency values.
    "s19xp": (),
    "s19jxp": (),
    "s21xp": (),
    "bitaxe": (
        MinerProfile(
            "silent", hashrate_ths=0.4, watts=12, voltage_mv=1150, frequency_mhz=400, fan_pwm=25
        ),
        MinerProfile(
            "eco", hashrate_ths=0.7, watts=15, voltage_mv=1200, frequency_mhz=485, fan_pwm=50
        ),
        MinerProfile(
            "stock", hashrate_ths=1.1, watts=18, voltage_mv=1250, frequency_mhz=525, fan_pwm=80
        ),
        MinerProfile(
            "turbo", hashrate_ths=1.3, watts=22, voltage_mv=1300, frequency_mhz=575, fan_pwm=100
        ),
    ),
}


# Aliases for normalising model strings reported by detectors.
# Keys are lowercase, no spaces / underscores / dashes — the longest
# distinguishing suffix wins. Order in this dict doesn't matter; the
# resolver sorts by length descending.
_MODEL_ALIASES: dict[str, str] = {
    "s9j": "s9",
    "s9i": "s9",
    "s9": "s9",
    "s17pro": "s17",
    "s17+": "s17",
    "s17": "s17",
    # S19j Pro / S19k Pro family — must be checked BEFORE plain "s19".
    "s19jpro": "s19k",
    "s19kpro": "s19k",
    "s19j": "s19k",
    "s19k": "s19k",
    "s19pro": "s19",
    "s19xp": "s19xp",
    "s19jxp": "s19jxp",
    "s19": "s19",
    "s21pro": "s21",
    "s21xp": "s21xp",
    "s21": "s21",
    "bitaxe": "bitaxe",
    "gamma": "bitaxe",
    "supra": "bitaxe",
    "ultra": "bitaxe",
    "axe": "bitaxe",
    "hex": "bitaxe",
}


def _normalise_model(model: str) -> str:
    return model.strip().lower().replace("_", "").replace("-", "").replace(" ", "")


def get_model_key(model: str) -> str:
    """Normalise a free-form model string to a catalog key.

    Returns ``"s19"`` as a conservative default for unknown Antminer-class
    models — most operators have S19-class fleets and this gives a
    reasonable profit estimate while logging a warning is the caller's
    job.
    """
    if not model:
        return "s19"
    key = _normalise_model(model)
    if key in _MODEL_ALIASES:
        return _MODEL_ALIASES[key]
    # Substring scan — longest first to prefer "s19jpro" over "s19".
    for alias in sorted(_MODEL_ALIASES.keys(), key=len, reverse=True):
        if alias in key:
            return _MODEL_ALIASES[alias]
    return "s19"


def profiles_for_model(model: str) -> tuple[MinerProfile, ...]:
    """Return the ordered profile tuple for a model (silent → turbo).

    Unknown models retain the legacy S19 fallback. Exact evidence-only models
    may return an empty tuple so callers fail closed. Names are stable identifiers — pass through to
    :class:`unlocks.freq_tuner.TuneProfile`.
    """
    key = get_model_key(model)
    return DEFAULT_PROFILES.get(key, DEFAULT_PROFILES["s19"])


def profile_by_name(model: str, name: str) -> MinerProfile | None:
    """Look up a single profile by ``name`` for a given ``model``.

    Returns ``None`` if the name does not match any profile in the
    catalog — caller should treat that as "profile_lock points at a
    non-existent profile" and log a clear error.
    """
    profiles = profiles_for_model(model)
    needle = name.strip().lower()
    for p in profiles:
        if p.name == needle:
            return p
    return None
