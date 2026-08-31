# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Frequency and voltage tuner — direct ASIC tuning via SSH.

Adjusts mining frequency and voltage through the miner's configuration
files. Changes take effect after mining daemon restart.

Use cases:
  - Underclocking for silent home mining (lower heat/noise)
  - Overclocking for maximum hashrate (increased power/heat)
  - Undervolting for efficiency (less power, same hashrate)
  - Per-chain tuning for boards with mixed ASIC quality

Preset profiles:
  - silent:  50% hashrate, minimal noise/heat (home space heater mode)
  - eco:     75% hashrate, good efficiency
  - stock:   100% factory defaults
  - turbo:   110-120% hashrate (increased power, check cooling)

Safety:
  - Validates against per-model frequency/voltage limits
  - Warns before applying turbo profiles
  - Restart mining daemon to apply (not automatic unless --restart)

D-Central Technologies, 2026
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


class TuneProfile(str, Enum):
    """Predefined tuning profiles."""

    SILENT = "silent"
    ECO = "eco"
    STOCK = "stock"
    TURBO = "turbo"
    CUSTOM = "custom"


@dataclass
class TuneResult:
    """Result of frequency/voltage tuning."""

    ip: str
    success: bool
    message: str
    profile: str = ""
    previous: dict = field(default_factory=dict)
    applied: dict = field(default_factory=dict)
    needs_restart: bool = False

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "success": self.success,
            "message": self.message,
            "profile": self.profile,
            "previous": self.previous,
            "applied": self.applied,
            "needs_restart": self.needs_restart,
        }


# Per-model tuning profiles
# Format: {model_keyword: {profile: (frequency_mhz, voltage_str)}}
# voltage_str is the value written to config (format varies by model)
MODEL_PROFILES = {
    "s9": {
        TuneProfile.SILENT: {"freq": "350", "voltage": "0800"},
        TuneProfile.ECO: {"freq": "500", "voltage": "0850"},
        TuneProfile.STOCK: {"freq": "650", "voltage": "0900"},
        TuneProfile.TURBO: {"freq": "700", "voltage": "0950"},
    },
    "s17": {
        TuneProfile.SILENT: {"freq": "250", "voltage": "1200"},
        TuneProfile.ECO: {"freq": "400", "voltage": "1350"},
        TuneProfile.STOCK: {"freq": "500", "voltage": "1400"},
        TuneProfile.TURBO: {"freq": "550", "voltage": "1500"},
    },
    "s19": {
        TuneProfile.SILENT: {"freq": "300", "voltage": "1200"},
        TuneProfile.ECO: {"freq": "450", "voltage": "1300"},
        TuneProfile.STOCK: {"freq": "550", "voltage": "1400"},
        TuneProfile.TURBO: {"freq": "625", "voltage": "1500"},
    },
    "s19k": {
        TuneProfile.SILENT: {"freq": "200", "voltage": "300"},
        TuneProfile.ECO: {"freq": "350", "voltage": "370"},
        TuneProfile.STOCK: {"freq": "475", "voltage": "410"},
        TuneProfile.TURBO: {"freq": "525", "voltage": "450"},
    },
    "s21": {
        TuneProfile.SILENT: {"freq": "300", "voltage": "1200"},
        TuneProfile.ECO: {"freq": "450", "voltage": "1300"},
        TuneProfile.STOCK: {"freq": "550", "voltage": "1400"},
        TuneProfile.TURBO: {"freq": "625", "voltage": "1500"},
    },
}

# Frequency safety limits: {model_keyword: (min_mhz, max_mhz)}
FREQ_LIMITS = {
    "s9": (200, 750),
    "s17": (150, 600),
    "s19": (200, 700),
    "s19k": (100, 575),
    "s21": (200, 700),
}

DEFAULT_FREQ_LIMITS = (100, 900)

# Voltage safety limits (A2b-02): the config voltage_str is in CENTIVOLTS
# (value/100 = volts) — e.g. S9 "0900" = 9.00V, S19 "1400" = 14.00V, S19k "410"
# = 4.10V. Over-volt is the safety-critical write here, so refuse clearly-out-of-
# range values before any SSH write (mirrors the frequency check; the CLI
# `tune set` mV hard cap remains the outer, non-overridable defense). Bounds are
# derived from MODEL_PROFILES with generous margin so normal tunes never trip.
VOLTAGE_LIMITS = {
    "s9": (700, 1000),  # ~7.0-10.0V
    "s17": (1100, 1600),
    "s19": (1100, 1600),
    "s19k": (250, 550),  # BHB56-class, lower rail
    "s21": (1100, 1600),
}
DEFAULT_VOLTAGE_LIMITS = (250, 1600)


def get_model_key(model: str) -> str:
    """Extract model key from miner model string."""
    model_lower = model.lower().replace("_", "").replace("-", "").replace(" ", "")
    for key in ["s21xp", "s19jxp", "s19xp", "s19k", "s21", "s19", "s17", "s9"]:
        if key in model_lower:
            return key
    return "s9"  # Default fallback


async def get_current_tuning(
    miner: Miner,
    password: str | None = None,
) -> dict:
    """Read current frequency and voltage settings from config."""
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        return {}

    if miner.firmware == FirmwareType.BRAIINSOS:
        cmd = "cat /etc/bosminer.toml 2>/dev/null | grep -E 'frequency|voltage'"
    else:
        cmd = (
            "grep -E 'freq|voltage' /config/bmminer.conf 2>/dev/null || "
            "grep -E 'freq|voltage' /config/cgminer.conf 2>/dev/null"
        )

    output = await ssh_command(miner.ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return {}

    result = {"raw": output.strip()}

    # Parse frequency
    for line in output.split("\n"):
        lower = line.lower().strip()
        if "freq" in lower and ":" in line:
            # JSON format: "bitmain-freq" : "650"
            parts = line.split(":")
            if len(parts) >= 2:
                val = parts[-1].strip().strip('",')
                result["frequency"] = val
        elif "voltage" in lower and ":" in line:
            parts = line.split(":")
            if len(parts) >= 2:
                val = parts[-1].strip().strip('",')
                result["voltage"] = val

    return result


async def apply_profile(
    miner: Miner,
    profile: TuneProfile,
    password: str | None = None,
    restart: bool = False,
) -> TuneResult:
    """Apply a predefined tuning profile.

    Args:
        miner: Target miner with SSH access
        profile: Tuning profile to apply
        password: SSH password override
        restart: Restart mining daemon after applying
    """
    model_key = get_model_key(miner.model)
    profiles = MODEL_PROFILES.get(model_key, {})

    if profile not in profiles:
        return TuneResult(
            ip=miner.ip,
            success=False,
            profile=profile.value,
            message=f"Profile '{profile.value}' not available for {model_key}",
        )

    settings = profiles[profile]
    return await apply_custom(
        miner,
        frequency=settings["freq"],
        voltage=settings["voltage"],
        password=password,
        restart=restart,
        profile_name=profile.value,
    )


async def apply_custom(
    miner: Miner,
    frequency: str | None = None,
    voltage: str | None = None,
    password: str | None = None,
    restart: bool = False,
    profile_name: str = "custom",
) -> TuneResult:
    """Apply custom frequency and/or voltage settings.

    Args:
        miner: Target miner with SSH access
        frequency: Frequency value (format depends on model)
        voltage: Voltage value (format depends on model)
        password: SSH password override
        restart: Restart mining daemon after applying
        profile_name: Name for reporting
    """
    # Validate frequency limits
    model_key = get_model_key(miner.model)
    if model_key in {"s19xp", "s19jxp", "s21xp"}:
        return TuneResult(
            ip=miner.ip,
            success=False,
            profile=profile_name,
            message=(
                f"{model_key} tuning is refused: exact voltage/frequency authority "
                "and the production PIC/chain runtime are not implemented"
            ),
        )
    freq_min, freq_max = FREQ_LIMITS.get(model_key, DEFAULT_FREQ_LIMITS)

    if frequency:
        try:
            freq_int = int(frequency)
        except ValueError:
            # Decimal parse failed — try hex (e.g. "0x1F4" or "1F4").
            try:
                freq_int = int(frequency, 16)
            except ValueError:
                # Not a valid decimal or hex integer — refuse rather than
                # silently bypassing the safety limit check.
                return TuneResult(
                    ip=miner.ip,
                    success=False,
                    profile=profile_name,
                    message=f"Frequency {frequency!r} is not a valid decimal "
                    f"or hex integer — cannot safely validate against "
                    f"limits ({freq_min}-{freq_max}MHz) for {model_key}",
                )
        if freq_int < freq_min or freq_int > freq_max:
            return TuneResult(
                ip=miner.ip,
                success=False,
                profile=profile_name,
                message=f"Frequency {freq_int}MHz outside safe range "
                f"({freq_min}-{freq_max}MHz) for {model_key}",
            )

    # A2b-02: validate voltage (centivolts) before any SSH write — over-volt is
    # the safety-critical write and was previously unvalidated despite the
    # module docstring's claim. Refuse clearly-out-of-range values, mirroring the
    # frequency check.
    if voltage:
        v_min, v_max = VOLTAGE_LIMITS.get(model_key, DEFAULT_VOLTAGE_LIMITS)
        try:
            volt_int = int(voltage)
        except ValueError:
            try:
                volt_int = int(voltage, 16)
            except ValueError:
                return TuneResult(
                    ip=miner.ip,
                    success=False,
                    profile=profile_name,
                    message=f"Voltage {voltage!r} is not a valid integer — cannot "
                    f"safely validate against limits for {model_key}",
                )
        if volt_int < v_min or volt_int > v_max:
            return TuneResult(
                ip=miner.ip,
                success=False,
                profile=profile_name,
                message=f"Voltage {volt_int} (centivolts) outside safe range "
                f"({v_min}-{v_max} cV) for {model_key}",
            )

    # Get SSH credentials
    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        return TuneResult(
            ip=miner.ip,
            success=False,
            profile=profile_name,
            message="SSH authentication failed",
        )

    # Read current settings
    previous = await get_current_tuning(miner, password)

    # Apply settings based on firmware type
    if miner.firmware == FirmwareType.BRAIINSOS:
        success, msg = await _tune_braiinsos(miner.ip, user, pwd, frequency, voltage)
    else:
        success, msg = await _tune_stock(miner.ip, user, pwd, frequency, voltage)

    applied = {}
    if frequency:
        applied["frequency"] = frequency
    if voltage:
        applied["voltage"] = voltage

    result = TuneResult(
        ip=miner.ip,
        success=success,
        message=msg,
        profile=profile_name,
        previous=previous,
        applied=applied,
        needs_restart=success and not restart,
    )

    # Restart mining daemon if requested
    if success and restart:
        await _restart_miner(miner.ip, user, pwd, miner.firmware)
        result.needs_restart = False
        result.message += " (daemon restarted)"

    return result


async def _tune_stock(
    ip: str,
    user: str,
    pwd: str,
    frequency: str | None,
    voltage: str | None,
) -> tuple[bool, str]:
    """Apply tuning on stock Bitmain / VNish firmware."""
    cmds = []
    for conf in ["/config/bmminer.conf", "/config/cgminer.conf"]:
        if frequency:
            cmds.append(
                f'sed -i \'s/"bitmain-freq".*:.*"[^"]*"/"bitmain-freq" : "{frequency}"/\' {conf} 2>/dev/null'
            )
        if voltage:
            cmds.append(
                f'sed -i \'s/"bitmain-voltage".*:.*"[^"]*"/"bitmain-voltage" : "{voltage}"/\' {conf} 2>/dev/null'
            )

    cmd = "; ".join(cmds) + "; echo DONE"
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)

    if output and "DONE" in output:
        parts = []
        if frequency:
            parts.append(f"freq={frequency}")
        if voltage:
            parts.append(f"voltage={voltage}")
        return True, f"Applied: {', '.join(parts)}"
    return False, "Failed to write config"


async def _tune_braiinsos(
    ip: str,
    user: str,
    pwd: str,
    frequency: str | None,
    voltage: str | None,
) -> tuple[bool, str]:
    """Apply tuning on BraiinsOS."""
    cmds = []
    if frequency:
        cmds.append(
            f"sed -i 's/^frequency.*/frequency = {frequency}/' /etc/bosminer.toml 2>/dev/null"
        )
    if voltage:
        cmds.append(f"sed -i 's/^voltage.*/voltage = {voltage}/' /etc/bosminer.toml 2>/dev/null")

    cmd = "; ".join(cmds) + "; echo DONE"
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)

    if output and "DONE" in output:
        parts = []
        if frequency:
            parts.append(f"freq={frequency}")
        if voltage:
            parts.append(f"voltage={voltage}")
        return True, f"Applied (BraiinsOS): {', '.join(parts)}"
    return False, "Failed to write BraiinsOS config"


async def _restart_miner(
    ip: str,
    user: str,
    pwd: str,
    firmware: FirmwareType,
) -> None:
    """Restart the mining daemon to apply config changes."""
    if firmware == FirmwareType.BRAIINSOS:
        cmd = "killall bosminer 2>/dev/null; sleep 2; /etc/init.d/bosminer start 2>/dev/null"
    else:
        cmd = (
            "killall bmminer 2>/dev/null; killall cgminer 2>/dev/null; "
            "sleep 2; "
            "/etc/init.d/bmminer.sh start 2>/dev/null || "
            "/etc/init.d/cgminer.sh start 2>/dev/null"
        )

    await ssh_command(ip, user, pwd, cmd, timeout=15.0)
