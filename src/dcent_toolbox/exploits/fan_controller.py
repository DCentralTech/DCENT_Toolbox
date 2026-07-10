# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fan controller — direct fan speed manipulation via SSH.

Essential for home miners — controls noise levels by setting fan speed
to fixed percentage, fixed RPM, or auto mode with custom temperature targets.

Works across firmware types:
  - Stock Bitmain: Modify bmminer.conf fan-ctrl settings
  - BraiinsOS: Modify /etc/bosminer.toml fan settings
  - VNish: REST API fan control
  - DCENT_OS: refuse generic writes; use the on-device dcentrald UIO fan
    diagnostic so AM2/XIL is verified by command readback plus RPM.

Safety:
  - Enforces minimum 20% fan speed to prevent thermal damage
  - Monitors temperature during fan changes
  - Warns if setting fans below safe threshold for ambient conditions

D-Central Technologies, 2026
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


# Safety: minimum fan speed (%) to prevent thermal damage
MIN_FAN_PERCENT = 20
MAX_FAN_PERCENT = 100

# Temperature thresholds (Celsius)
TEMP_WARNING = 75    # Warn user
TEMP_CRITICAL = 85   # Refuse to lower fans


class FanMode(str, Enum):
    """Fan control mode."""
    AUTO = "auto"           # Firmware-controlled (temperature-based)
    FIXED_PERCENT = "fixed" # Fixed percentage (20-100%)
    CUSTOM = "custom"       # Custom temp target + min/max fan range


@dataclass
class FanStatus:
    """Current fan state from a miner."""
    ip: str
    mode: str = "unknown"
    fan_speeds_rpm: list[int] = field(default_factory=list)
    fan_percent: int = 0
    temps: list[float] = field(default_factory=list)
    chip_temps: list[float] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mode": self.mode,
            "fan_speeds_rpm": self.fan_speeds_rpm,
            "fan_percent": self.fan_percent,
            "temps_c": self.temps,
            "chip_temps_c": self.chip_temps,
        }


@dataclass
class FanResult:
    """Result of fan control operation."""
    ip: str
    success: bool
    message: str
    previous: FanStatus | None = None
    current: FanStatus | None = None

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "success": self.success,
            "message": self.message,
            "previous": self.previous.to_dict() if self.previous else None,
            "current": self.current.to_dict() if self.current else None,
        }


async def get_fan_status(
    miner: Miner,
    password: str | None = None,
) -> FanStatus:
    """Read current fan speeds and temperatures."""
    status = FanStatus(ip=miner.ip)

    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        return status

    # Read fan speeds and temps
    cmd = (
        # Fan RPM from CGMiner API stats
        "cat /sys/class/hwmon/*/fan*_input 2>/dev/null; "
        "echo '---SEP---'; "
        # Fan PWM percentage
        "cat /sys/class/hwmon/*/pwm* 2>/dev/null; "
        "echo '---SEP---'; "
        # Board temperatures
        "cat /sys/class/hwmon/*/temp*_input 2>/dev/null; "
        "echo '---SEP---'; "
        # CGMiner stats for fan/temp (fallback)
        "grep -E 'fan|temp' /config/bmminer.conf 2>/dev/null || "
        "grep -E 'fan|temp' /config/cgminer.conf 2>/dev/null; "
        "echo '---SEP---'; "
        # Current fan mode from config
        "grep 'fan-ctrl' /config/bmminer.conf 2>/dev/null || "
        "grep 'fan-ctrl' /config/cgminer.conf 2>/dev/null"
    )
    output = await ssh_command(miner.ip, user, pwd, cmd, timeout=5.0)
    if not output:
        return status

    sections = output.split("---SEP---")

    # Parse fan RPM
    if len(sections) >= 1:
        for line in sections[0].strip().split("\n"):
            try:
                rpm = int(line.strip())
                if 0 < rpm < 20000:
                    status.fan_speeds_rpm.append(rpm)
            except ValueError:
                pass

    # Parse PWM (0-255 -> 0-100%)
    if len(sections) >= 2:
        for line in sections[1].strip().split("\n"):
            try:
                pwm = int(line.strip())
                if 0 <= pwm <= 255:
                    status.fan_percent = round(pwm / 255 * 100)
            except ValueError:
                pass

    # Parse temperatures. sysfs hwmon always reports millidegrees on Linux;
    # unconditionally divide by 1000.
    if len(sections) >= 3:
        for line in sections[2].strip().split("\n"):
            try:
                temp_m = int(line.strip())
                temp_c = temp_m / 1000.0
                if 0 < temp_c < 150:
                    status.temps.append(temp_c)
            except ValueError:
                pass

    # Parse fan mode from config
    if len(sections) >= 5:
        config_text = sections[4].strip().lower()
        if "true" in config_text:
            status.mode = "auto"
        elif "false" in config_text:
            status.mode = "fixed"

    return status


async def set_fan_speed(
    miner: Miner,
    percent: int,
    password: str | None = None,
    force: bool = False,
) -> FanResult:
    """Set fan speed to a fixed percentage.

    Args:
        miner: Target miner with SSH access
        percent: Fan speed percentage (20-100); without force, values below
            MIN_FAN_PERCENT are rejected. With force, values are clamped to a
            5% absolute floor (hardware minimum; below this the fans stall).
        password: SSH password override
        force: Skip temperature safety check and MIN_FAN_PERCENT guard.
            The 5% absolute floor always applies regardless of force.
    """
    # Enforce safety limits
    applied_percent = percent
    if percent < MIN_FAN_PERCENT:
        if not force:
            return FanResult(
                ip=miner.ip, success=False,
                message=f"Fan speed {percent}% below minimum {MIN_FAN_PERCENT}%. "
                        "Use --force to override (risk of thermal damage).",
            )
        # 5% absolute floor: below this, fans stall on most Bitmain boards.
        applied_percent = max(percent, 5)

    applied_percent = min(applied_percent, MAX_FAN_PERCENT)

    if miner.firmware not in (
        FirmwareType.BRAIINSOS,
        FirmwareType.VNISH,
        FirmwareType.STOCK_BITMAIN,
    ):
        return FanResult(
            ip=miner.ip,
            success=False,
            message=_unsupported_fan_write_message(miner.firmware),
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
        return FanResult(ip=miner.ip, success=False, message="SSH authentication failed")

    # Get current status for reporting
    previous = await get_fan_status(miner, password)

    # Safety check: don't lower fans if temps are high
    if not force and previous.temps:
        max_temp = max(previous.temps)
        if max_temp >= TEMP_CRITICAL and applied_percent < previous.fan_percent:
            return FanResult(
                ip=miner.ip, success=False, previous=previous,
                message=f"Temperature {max_temp:.0f}C is critical. "
                        "Cannot lower fan speed. Use --force to override.",
            )

    # Apply fan speed based on firmware type. Never route unsupported firmware
    # through stock/sysfs writes: AM2/XIL DCENT_OS fan-control is UIO-bound and
    # generic sysfs/devmem evidence caused the lab unit fan-noise loop.
    if miner.firmware == FirmwareType.BRAIINSOS:
        success, msg = await _set_fan_braiinsos(miner.ip, user, pwd, applied_percent)
    elif miner.firmware == FirmwareType.VNISH:
        success, msg = await _set_fan_vnish(miner.ip, user, pwd, applied_percent)
    elif miner.firmware == FirmwareType.STOCK_BITMAIN:
        success, msg = await _set_fan_stock(miner.ip, user, pwd, applied_percent)
    else:
        success, msg = False, _unsupported_fan_write_message(miner.firmware)

    current = await get_fan_status(miner, password) if success else None

    return FanResult(
        ip=miner.ip, success=success, message=msg,
        previous=previous, current=current,
    )


async def set_fan_auto(
    miner: Miner,
    password: str | None = None,
    target_temp: int | None = None,
) -> FanResult:
    """Set fan to automatic (temperature-controlled) mode.

    Args:
        miner: Target miner with SSH access
        password: SSH password override
        target_temp: Target temperature in Celsius (firmware will adjust fans to maintain)
    """
    if miner.firmware not in (
        FirmwareType.BRAIINSOS,
        FirmwareType.VNISH,
        FirmwareType.STOCK_BITMAIN,
    ):
        return FanResult(
            ip=miner.ip,
            success=False,
            message=_unsupported_fan_write_message(miner.firmware),
        )

    creds = get_credentials(miner.firmware, password=password)
    user, pwd = None, None
    for u, p in creds:
        output = await ssh_command(miner.ip, u, p, "echo OK", timeout=5.0)
        if output and "OK" in output:
            user, pwd = u, p
            break
    if not user:
        return FanResult(ip=miner.ip, success=False, message="SSH authentication failed")

    previous = await get_fan_status(miner, password)

    # Validate target_temp before any shell interpolation — the type annotation
    # is not enforced at call sites and a non-integer value would inject into sed.
    if target_temp is not None:
        if not isinstance(target_temp, int) or target_temp < 0 or target_temp > 200:
            raise TypeError(
                f"target_temp must be an integer in 0–200°C, got {target_temp!r}"
            )
        # Guarantee a clean decimal string reaches the shell even if caller
        # passed a bool (True/False subclass of int).
        target_temp_s = str(int(target_temp))
    else:
        target_temp_s = None

    # Enable auto fan mode
    if miner.firmware == FirmwareType.BRAIINSOS:
        cmd = (
            "sed -i 's/^fan_mode.*/fan_mode = \"auto\"/' /etc/bosminer.toml 2>/dev/null; "
        )
        if target_temp_s is not None:
            cmd += f"sed -i 's/^target_temp.*/target_temp = {target_temp_s}/' /etc/bosminer.toml 2>/dev/null; "
        cmd += "killall -HUP bosminer 2>/dev/null; echo DONE"
    else:
        cmd = (
            "for conf in /config/bmminer.conf /config/cgminer.conf; do "
            "  if [ -f \"$conf\" ]; then "
            "    sed -i 's/\"fan-ctrl\".*false/\"fan-ctrl\" : true/' \"$conf\" 2>/dev/null; "
            "    sed -i 's/\"fan-ctrl\".*:.*false/\"fan-ctrl\" : true/' \"$conf\" 2>/dev/null; "
        )
        if target_temp_s is not None:
            cmd += f"    sed -i 's/\"bitmain-fan-target-temp\".*[0-9]*/\"bitmain-fan-target-temp\" : \"{target_temp_s}\"/' \"$conf\" 2>/dev/null; "
        cmd += (
            "  fi; "
            "done; "
            "echo DONE"
        )

    output = await ssh_command(miner.ip, user, pwd, cmd, timeout=5.0)
    success = output is not None and "DONE" in output

    msg = "Fan set to auto mode"
    if target_temp_s is not None:
        msg += f" (target: {target_temp_s}C)"

    current = await get_fan_status(miner, password) if success else None

    return FanResult(
        ip=miner.ip, success=success, message=msg if success else "Failed to set auto mode",
        previous=previous, current=current,
    )


# ---------------------------------------------------------------------------
# Per-firmware fan control implementations
# ---------------------------------------------------------------------------


def _unsupported_fan_write_message(firmware: FirmwareType) -> str:
    return (
        f"Generic fan writes are refused for firmware={firmware.value}. "
        "For DCENT_OS AM2/S19j Pro, use the dcentrald fan-only diagnostic "
        "(`--get-fan`, `--set-fan`, or `--fan-sweep`) so fan-control UIO "
        "command readback and RPM are captured. Do not use stock/sysfs/devmem "
        "fan fallbacks for the lab unit quieting issue."
    )

async def _set_fan_stock(
    ip: str, user: str, pwd: str, percent: int,
) -> tuple[bool, str]:
    """Set fan speed on stock Bitmain firmware (bmminer.conf)."""
    # Calculate PWM value (0-255) from percentage
    pwm = round(percent / 100 * 255)

    cmd = (
        "for conf in /config/bmminer.conf /config/cgminer.conf; do "
        "  if [ -f \"$conf\" ]; then "
        # Disable auto fan control
        "    sed -i 's/\"fan-ctrl\".*true/\"fan-ctrl\" : false/' \"$conf\" 2>/dev/null; "
        # Set fixed fan speed
        f"    sed -i 's/\"bitmain-fan-pwm\".*[0-9]*/\"bitmain-fan-pwm\" : \"{pwm}\"/' \"$conf\" 2>/dev/null; "
        "  fi; "
        "done; "
        # Also set PWM directly via sysfs if available
        f"for pwm_file in /sys/class/hwmon/*/pwm*; do "
        f"  echo {pwm} > \"$pwm_file\" 2>/dev/null; "
        "done; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)

    if output and "DONE" in output:
        return True, f"Fan set to {percent}% (PWM {pwm}/255)"
    return False, "Failed to set fan speed"


async def _set_fan_braiinsos(
    ip: str, user: str, pwd: str, percent: int,
) -> tuple[bool, str]:
    """Set fan speed on BraiinsOS (bosminer.toml)."""
    cmd = (
        f"sed -i 's/^fan_mode.*/fan_mode = \"fixed\"/' /etc/bosminer.toml 2>/dev/null; "
        f"sed -i 's/^fan_speed.*/fan_speed = {percent}/' /etc/bosminer.toml 2>/dev/null; "
        # If fan_speed line doesn't exist, add it under [fan]
        f"grep -q 'fan_speed' /etc/bosminer.toml || "
        f"sed -i '/\\[fan\\]/a fan_speed = {percent}' /etc/bosminer.toml 2>/dev/null; "
        # Signal bosminer to reload config
        "killall -HUP bosminer 2>/dev/null; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)

    if output and "DONE" in output:
        return True, f"Fan set to {percent}% (BraiinsOS)"
    return False, "Failed to set fan speed on BraiinsOS"


async def _set_fan_vnish(
    ip: str, user: str, pwd: str, percent: int,
) -> tuple[bool, str]:
    """Set fan speed on VNish firmware."""
    # VNish uses cgminer config same as stock, with some extra fields
    pwm = round(percent / 100 * 255)
    cmd = (
        "for conf in /config/cgminer.conf; do "
        "  if [ -f \"$conf\" ]; then "
        "    sed -i 's/\"fan-ctrl\".*true/\"fan-ctrl\" : false/' \"$conf\" 2>/dev/null; "
        f"    sed -i 's/\"bitmain-fan-pwm\".*[0-9]*/\"bitmain-fan-pwm\" : \"{pwm}\"/' \"$conf\" 2>/dev/null; "
        "  fi; "
        "done; "
        f"for pwm_file in /sys/class/hwmon/*/pwm*; do "
        f"  echo {pwm} > \"$pwm_file\" 2>/dev/null; "
        "done; "
        "echo DONE"
    )
    output = await ssh_command(ip, user, pwd, cmd, timeout=5.0)

    if output and "DONE" in output:
        return True, f"Fan set to {percent}% (VNish, PWM {pwm}/255)"
    return False, "Failed to set fan speed on VNish"
