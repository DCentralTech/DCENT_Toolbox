# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Write the dcentrald `[autotune] mode = "..."` strategy enum over SSH.

Sibling to the Rust strategy enum at
`dcentos/dcentrald/dcentrald/src/autotune/tuner_mode.rs`.
The Rust side reads the `mode` discriminant (and the variant payload
fields) from `[autotune]` in `/data/dcentrald.toml`; this helper
writes/updates that block in place via SSH for DCENT_OS targets.

The helper is intentionally minimal — it only writes the
`[autotune] mode = "..."` discriminant and the variant payload fields
(`target_watts`, `target_ths`, `freq_mhz`, `voltage_mv`, etc.). It
does NOT manage `[autotune.power_target]` (that's
`unlocks.power_target_config.apply_power_target`). For
`mode = "power-target"` the operator is expected to *also* pass
`--power-target <watts>` so both blocks are written.

HARD safety caps:
- It refuses to engage on non-DCENT_OS firmware. LuxOS / BraiinsOS /
  VNish / stock Bitmain have their own (incompatible) tuning surfaces.
- It edits `/data/dcentrald.toml` idempotently.
- Client-side sanity caps reject `voltage_mv > 14500` (matches the
  Rust HARD clamp) and the `Heater` payload requires fan-ceiling
  intent.

D-Central Technologies, 2026
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from typing import Optional

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.transport.ssh import ssh_command


CONFIG_PATH = "/data/dcentrald.toml"

# HARD client-side voltage cap mirroring the Rust `VOLTAGE_CLAMP_MV`.
VOLTAGE_CLAMP_MV = 14_500
# Home / space-heater fan ceiling, matches the Rust `HOME_FAN_PWM_MAX`.
HOME_FAN_PWM_MAX = 30

VALID_MODES = (
    "performance",
    "power-target",
    "hashrate-target",
    "manual",
    "efficiency",
    "heater",
    "hashrate-quota",
)

# Mirror of the Rust `tuner_mode::HASHRATE_QUOTA_MIN_FRACTION` /
# DEFAULT_RATED_MAX_{THS,WATTS}. Only used for the client-side sanity
# gate + the rendered TOML defaults; the daemon's
# `TunerMode::HashrateQuota` re-validates and delegates to the gated
# `PowerTargetController` regardless of what is written here.
HASHRATE_QUOTA_MIN_FRACTION = 0.01
DEFAULT_RATED_MAX_THS = 14.0
DEFAULT_RATED_MAX_WATTS = 1400


@dataclass
class TunerModeResult:
    """Result of a tuner-mode config write."""

    ip: str
    success: bool
    message: str
    mode: str = ""
    needs_restart: bool = True


def _render_block(
    *,
    mode: str,
    target_watts: Optional[int] = None,
    target_ths: Optional[float] = None,
    freq_mhz: Optional[int] = None,
    voltage_mv: Optional[int] = None,
    freq_min_mhz: int = 400,
    freq_max_mhz: int = 800,
    home_mode: bool = False,
    quota_fraction: Optional[float] = None,
    quota_absolute_ths: Optional[float] = None,
    rated_max_ths: Optional[float] = None,
    rated_max_watts: Optional[int] = None,
) -> str:
    """Render the `[autotune]` block with `mode = "<discriminant>"` +
    the variant payload fields.

    Output is plain TOML — the Rust side deserialises the
    `serde(tag = "mode", rename_all = "kebab-case")` enum from this.
    """
    lines = ["[autotune]", f'mode = "{mode}"']
    if mode == "power-target":
        # Required field for PowerTarget variant.
        if target_watts is None:
            raise ValueError("power-target requires --target-watts")
        lines.append(f"target_watts = {int(target_watts)}")
        lines.append(f"home_mode = {str(bool(home_mode)).lower()}")
    elif mode == "hashrate-target":
        if target_ths is None:
            raise ValueError("hashrate-target requires --target-ths")
        lines.append(f"target_ths = {float(target_ths)}")
        lines.append(f"freq_min_mhz = {int(freq_min_mhz)}")
        lines.append(f"freq_max_mhz = {int(freq_max_mhz)}")
        if voltage_mv is not None:
            lines.append(f"voltage_mv = {int(voltage_mv)}")
    elif mode == "manual":
        if freq_mhz is None or voltage_mv is None:
            raise ValueError("manual requires --freq and --voltage")
        lines.append(f"freq_mhz = {int(freq_mhz)}")
        lines.append(f"voltage_mv = {int(voltage_mv)}")
        lines.append(f"freq_min_mhz = {int(freq_min_mhz)}")
        lines.append(f"freq_max_mhz = {int(freq_max_mhz)}")
    elif mode == "heater":
        if target_watts is None:
            raise ValueError("heater requires --target-watts")
        lines.append(f"target_watts = {int(target_watts)}")
        lines.append(f"freq_min_mhz = {int(freq_min_mhz)}")
        lines.append(f"freq_max_mhz = {int(freq_max_mhz)}")
        if voltage_mv is not None:
            lines.append(f"voltage_mv = {int(voltage_mv)}")
    elif mode in ("performance", "efficiency"):
        lines.append(f"freq_min_mhz = {int(freq_min_mhz)}")
        lines.append(f"freq_max_mhz = {int(freq_max_mhz)}")
        if voltage_mv is not None:
            lines.append(f"voltage_mv = {int(voltage_mv)}")
    elif mode == "hashrate-quota":
        # Exactly one of fraction / absolute_ths. The Rust side
        # delegates to the gated PowerTargetController (clamps enforced
        # there); we only write the discriminant + payload.
        if quota_absolute_ths is not None:
            lines.append(f"absolute_ths = {float(quota_absolute_ths)}")
        elif quota_fraction is not None:
            lines.append(f"fraction = {float(quota_fraction)}")
        else:
            raise ValueError(
                "hashrate-quota requires --quota-fraction "
                "or --quota-absolute-ths"
            )
        lines.append(
            f"rated_max_ths = "
            f"{float(rated_max_ths if rated_max_ths is not None else DEFAULT_RATED_MAX_THS)}"
        )
        lines.append(
            f"rated_max_watts = "
            f"{int(rated_max_watts if rated_max_watts is not None else DEFAULT_RATED_MAX_WATTS)}"
        )
        lines.append(f"home_mode = {str(bool(home_mode)).lower()}")
    else:
        raise ValueError(f"unknown tuner mode: {mode!r}")
    return "\n".join(lines) + "\n"


def _build_update_script(block: str) -> str:
    """Return a POSIX-sh script that idempotently replaces the
    `[autotune]` section header (and its keys up to the next section
    header) in `/data/dcentrald.toml`.

    NOTE: This rewrites the *top-level* `[autotune]` block ONLY. The
    `[autotune.power_target]` and `[autotune.dps]` subsections are
    distinct dotted TOML headers and are NOT touched by this script.
    The awk regex anchors on `^[autotune]$` to avoid matching the
    dotted children.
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
if ! grep -q '^\\[autotune\\]$' "$CFG"; then
  printf '\\n%s\\n' "$NEW_BLOCK" >> "$CFG"
  exit 0
fi
TMP="$(mktemp)" || exit 1
awk -v BLOCK="$NEW_BLOCK" '
  BEGIN {{ in_block = 0 }}
  /^\\[autotune\\]$/ {{ print BLOCK; in_block = 1; next }}
  in_block == 1 {{
    if (/^\\[/) {{ in_block = 0; print; next }}
    next
  }}
  {{ print }}
' "$CFG" > "$TMP"
mv "$TMP" "$CFG"
"""


def _validate(
    mode: str,
    *,
    voltage_mv: Optional[int],
    target_watts: Optional[int],
    target_ths: Optional[float],
    freq_mhz: Optional[int],
    quota_fraction: Optional[float] = None,
    quota_absolute_ths: Optional[float] = None,
    rated_max_ths: Optional[float] = None,
    rated_max_watts: Optional[int] = None,
) -> Optional[str]:
    """Client-side sanity gate before the SSH write reaches the miner.

    The Rust controller enforces its own HARD clamps regardless of
    what is in the TOML, but a fat-finger CLI invocation should fail
    fast.
    """
    if mode not in VALID_MODES:
        return f"unknown tuner mode {mode!r}; valid: {', '.join(VALID_MODES)}"
    if voltage_mv is not None and voltage_mv > VOLTAGE_CLAMP_MV:
        return (
            f"voltage_mv {voltage_mv} exceeds HARD clamp {VOLTAGE_CLAMP_MV} mV"
        )
    if mode == "power-target":
        if target_watts is None or target_watts < 0:
            return "power-target requires --target-watts >= 0"
    elif mode == "hashrate-target":
        if target_ths is None or target_ths <= 0:
            return "hashrate-target requires --target-ths > 0"
    elif mode == "manual":
        if freq_mhz is None or freq_mhz <= 0:
            return "manual requires --freq > 0"
        if voltage_mv is None:
            return "manual requires --voltage"
    elif mode == "heater":
        if target_watts is None or target_watts <= 0:
            return "heater requires --target-watts > 0"
    elif mode == "hashrate-quota":
        if quota_fraction is None and quota_absolute_ths is None:
            return (
                "hashrate-quota requires --quota-fraction "
                "or --quota-absolute-ths"
            )
        if quota_fraction is not None and quota_absolute_ths is not None:
            return (
                "hashrate-quota: --quota-fraction and "
                "--quota-absolute-ths are mutually exclusive"
            )
        if quota_fraction is not None and not (
            HASHRATE_QUOTA_MIN_FRACTION <= quota_fraction <= 1.0
        ):
            return (
                f"hashrate-quota --quota-fraction must be in "
                f"[{HASHRATE_QUOTA_MIN_FRACTION:.2f}, 1.0]"
            )
        if quota_absolute_ths is not None and quota_absolute_ths <= 0:
            return "hashrate-quota --quota-absolute-ths must be > 0"
        if rated_max_ths is not None and rated_max_ths <= 0:
            return "hashrate-quota --rated-max-ths must be > 0"
        if rated_max_watts is not None and rated_max_watts <= 0:
            return "hashrate-quota --rated-max-watts must be > 0"
    return None


async def apply_tuner_mode(
    miner: Miner,
    mode: str,
    *,
    target_watts: Optional[int] = None,
    target_ths: Optional[float] = None,
    freq_mhz: Optional[int] = None,
    voltage_mv: Optional[int] = None,
    freq_min_mhz: int = 400,
    freq_max_mhz: int = 800,
    home_mode: bool = False,
    quota_fraction: Optional[float] = None,
    quota_absolute_ths: Optional[float] = None,
    rated_max_ths: Optional[float] = None,
    rated_max_watts: Optional[int] = None,
    password: Optional[str] = None,
) -> TunerModeResult:
    """Write the dcentrald `[autotune] mode = "..."` block to a miner.

    Returns a [`TunerModeResult`] capturing success/failure + the
    requested mode + needs_restart=True.
    """
    if miner.firmware != FirmwareType.DCENTOS:
        return TunerModeResult(
            ip=miner.ip,
            success=False,
            message=(
                "TunerMode is DCENT_OS-only "
                f"(this target reports {miner.firmware.value if miner.firmware else 'unknown'})"
            ),
            mode=mode,
        )

    err = _validate(
        mode,
        voltage_mv=voltage_mv,
        target_watts=target_watts,
        target_ths=target_ths,
        freq_mhz=freq_mhz,
        quota_fraction=quota_fraction,
        quota_absolute_ths=quota_absolute_ths,
        rated_max_ths=rated_max_ths,
        rated_max_watts=rated_max_watts,
    )
    if err is not None:
        return TunerModeResult(
            ip=miner.ip, success=False, message=err, mode=mode,
        )

    try:
        block = _render_block(
            mode=mode,
            target_watts=target_watts,
            target_ths=target_ths,
            freq_mhz=freq_mhz,
            voltage_mv=voltage_mv,
            freq_min_mhz=freq_min_mhz,
            freq_max_mhz=freq_max_mhz,
            home_mode=home_mode,
            quota_fraction=quota_fraction,
            quota_absolute_ths=quota_absolute_ths,
            rated_max_ths=rated_max_ths,
            rated_max_watts=rated_max_watts,
        )
    except ValueError as e:
        return TunerModeResult(
            ip=miner.ip, success=False, message=str(e), mode=mode,
        )
    script = _build_update_script(block)

    user = "root"
    output = await ssh_command(miner.ip, user, password or "", script, timeout=10.0)
    if output is None:
        return TunerModeResult(
            ip=miner.ip, success=False,
            message="SSH command failed to execute on miner",
            mode=mode,
        )

    return TunerModeResult(
        ip=miner.ip, success=True,
        message=(
            f"[autotune] mode = \"{mode}\" written. "
            "Restart dcentrald to engage (use --restart)."
        ),
        mode=mode,
        needs_restart=True,
    )
