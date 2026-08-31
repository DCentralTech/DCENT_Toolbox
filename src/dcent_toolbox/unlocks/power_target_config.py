# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Write the dcentrald [autotune.power_target] TOML block over SSH.

Sibling to the Rust controller at
`dcentos/dcentrald/dcentrald/src/autotune/mod.rs`. The Rust
side reads the `[autotune.power_target]` section of
`/data/dcentrald.toml`; this helper writes/updates that block in place
via SSH for DCENT_OS targets.

The helper is intentionally minimal:
- It refuses to engage on non-DCENT_OS firmware. LuxOS / BraiinsOS /
  VNish / stock Bitmain have their own (incompatible) tuning surfaces.
- It edits `/data/dcentrald.toml` idempotently — running it twice with
  the same target yields the same file content.
- HARD safety caps are enforced *client-side* before any write reaches
  the miner: target_watts >= 0, slew_rate_mhz <= 50, home_mode caps
  fan ceiling intent. The dcentrald daemon enforces the hard 14500 mV
  voltage clamp + ≤30 PWM home-mode fan clamp regardless of what is
  written.

D-Central Technologies, 2026
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.transport.ssh import ssh_command


CONFIG_PATH = "/data/dcentrald.toml"

# Default engineer-tunable values that mirror the Rust controller.
DEFAULT_KP = 2.0
DEFAULT_KI = 0.05
DEFAULT_SLEW_MHZ = 5
DEFAULT_TICK_SECONDS = 30
DEFAULT_FREQ_MIN_MHZ = 400
DEFAULT_FREQ_MAX_MHZ = 800

# Client-side sanity caps. The dcentrald daemon enforces additional
# HARD caps (voltage ≤14500 mV am2, fan ≤30 PWM home). These exist so
# a fat-finger CLI invocation doesn't shovel garbage to the miner.
MAX_SLEW_MHZ_INPUT = 50
MIN_TICK_SECONDS_INPUT = 5
MAX_TARGET_WATTS = 10_000


@dataclass
class PowerTargetResult:
    """Result of a power-target config write."""

    ip: str
    success: bool
    message: str
    target_watts: int = 0
    home_mode: bool = False
    needs_restart: bool = True


def _render_block(
    *,
    enabled: bool,
    target_watts: int,
    home_mode: bool,
    frequency_band_min_mhz: int = DEFAULT_FREQ_MIN_MHZ,
    frequency_band_max_mhz: int = DEFAULT_FREQ_MAX_MHZ,
    kp: float = DEFAULT_KP,
    ki: float = DEFAULT_KI,
    slew_rate_mhz: int = DEFAULT_SLEW_MHZ,
    tick_seconds: int = DEFAULT_TICK_SECONDS,
) -> str:
    """Render the [autotune.power_target] TOML block as a string."""
    return (
        "[autotune.power_target]\n"
        f"enabled = {str(enabled).lower()}\n"
        f"target_watts = {target_watts}\n"
        f"home_mode = {str(home_mode).lower()}\n"
        f"frequency_band_min_mhz = {frequency_band_min_mhz}\n"
        f"frequency_band_max_mhz = {frequency_band_max_mhz}\n"
        f"kp = {kp}\n"
        f"ki = {ki}\n"
        f"slew_rate_mhz = {slew_rate_mhz}\n"
        f"tick_seconds = {tick_seconds}\n"
    )


def _build_update_script(block: str) -> str:
    """Return a POSIX-sh script that idempotently replaces the
    [autotune.power_target] section in /data/dcentrald.toml.

    Strategy:
      1. If the file doesn't exist, create it with just our block.
      2. If it exists but has no [autotune.power_target] section,
         append our block.
      3. If it exists with a section, replace that section in place
         (everything from the `[autotune.power_target]` line up to
         but not including the next `[section]` header or EOF).

    The script uses awk for the replace path — no sed multi-line games,
    no Python on the miner.
    """
    quoted_block = shlex.quote(block)
    quoted_path = shlex.quote(CONFIG_PATH)
    return f"""set -e
NEW_BLOCK={quoted_block}
CFG={quoted_path}
mkdir -p "$(dirname \"$CFG\")"
if [ ! -f "$CFG" ]; then
  printf '%s\\n' "$NEW_BLOCK" > "$CFG"
  exit 0
fi
if ! grep -q '^\\[autotune.power_target\\]' "$CFG"; then
  printf '\\n%s\\n' "$NEW_BLOCK" >> "$CFG"
  exit 0
fi
TMP="$(mktemp)" || exit 1
awk -v BLOCK="$NEW_BLOCK" '
  BEGIN {{ in_block = 0; emitted = 0 }}
  /^\\[autotune.power_target\\]/ {{ print BLOCK; emitted = 1; in_block = 1; next }}
  in_block == 1 {{
    if (/^\\[/) {{ in_block = 0; print; next }}
    next
  }}
  {{ print }}
' "$CFG" > "$TMP"
mv "$TMP" "$CFG"
"""


def _validate(target_watts: int, slew_rate_mhz: int, tick_seconds: int) -> str | None:
    """Return an error message if any input fails client-side caps."""
    if target_watts < 0:
        return "target_watts must be >= 0"
    if target_watts > MAX_TARGET_WATTS:
        return f"target_watts {target_watts} exceeds CLI cap {MAX_TARGET_WATTS}"
    if slew_rate_mhz <= 0:
        return "slew_rate_mhz must be > 0"
    if slew_rate_mhz > MAX_SLEW_MHZ_INPUT:
        return (
            f"slew_rate_mhz {slew_rate_mhz} exceeds CLI cap "
            f"{MAX_SLEW_MHZ_INPUT} (controller defaults at {DEFAULT_SLEW_MHZ})"
        )
    if tick_seconds < MIN_TICK_SECONDS_INPUT:
        return (
            f"tick_seconds {tick_seconds} below CLI floor "
            f"{MIN_TICK_SECONDS_INPUT}"
        )
    return None


async def apply_power_target(
    miner: Miner,
    target_watts: int,
    *,
    home_mode: bool = False,
    password: str | None = None,
    slew_rate_mhz: int = DEFAULT_SLEW_MHZ,
    tick_seconds: int = DEFAULT_TICK_SECONDS,
    frequency_band_min_mhz: int = DEFAULT_FREQ_MIN_MHZ,
    frequency_band_max_mhz: int = DEFAULT_FREQ_MAX_MHZ,
    kp: float = DEFAULT_KP,
    ki: float = DEFAULT_KI,
) -> PowerTargetResult:
    """Write the dcentrald [autotune.power_target] block to a miner.

    `target_watts=0` disables the controller (writes `enabled=false`).
    Any positive value writes `enabled=true` with that target.
    """
    if miner.firmware != FirmwareType.DCENTOS:
        return PowerTargetResult(
            ip=miner.ip,
            success=False,
            message=(
                "power-target controller is DCENT_OS-only "
                f"(this target reports {miner.firmware.value if miner.firmware else 'unknown'})"
            ),
            target_watts=target_watts,
            home_mode=home_mode,
        )

    err = _validate(target_watts, slew_rate_mhz, tick_seconds)
    if err is not None:
        return PowerTargetResult(
            ip=miner.ip, success=False, message=err,
            target_watts=target_watts, home_mode=home_mode,
        )

    enabled = target_watts > 0
    block = _render_block(
        enabled=enabled,
        target_watts=target_watts,
        home_mode=home_mode,
        frequency_band_min_mhz=frequency_band_min_mhz,
        frequency_band_max_mhz=frequency_band_max_mhz,
        kp=kp,
        ki=ki,
        slew_rate_mhz=slew_rate_mhz,
        tick_seconds=tick_seconds,
    )
    script = _build_update_script(block)

    # DCENT_OS root SSH (no password by default).
    user = "root"
    output = await ssh_command(miner.ip, user, password or "", script, timeout=10.0)
    if output is None:
        return PowerTargetResult(
            ip=miner.ip, success=False,
            message="SSH command failed to execute on miner",
            target_watts=target_watts, home_mode=home_mode,
        )

    return PowerTargetResult(
        ip=miner.ip, success=True,
        message=(
            f"[autotune.power_target] written: target_watts={target_watts}, "
            f"enabled={str(enabled).lower()}, home_mode={str(home_mode).lower()}. "
            "Restart dcentrald to engage (use --restart)."
        ),
        target_watts=target_watts,
        home_mode=home_mode,
        needs_restart=True,
    )
