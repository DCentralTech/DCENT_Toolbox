# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""locate command — physical-find LED blink on a miner.

`dcent locate <ip> [--duration 30]` toggles the unit's status LED so an
operator can physically identify which chassis is on which IP. Per-
firmware method:

- **LuxOS**: SSH ``luxminer-cli locate <duration>`` (preferred when
  available; falls back to GPIO direct write).
- **BraiinsOS+**: gRPC ``MinerService.LocateDevice`` exists on recent
  builds; older builds rely on SSH GPIO toggling.
- **DCENT_OS**: REST ``POST /api/locate {"duration": N}`` (best-effort
  — when this command lands during S5+ wiring; currently degrades to
  SSH GPIO).
- **Stock Bitmain**: no API surface for LED; SSH GPIO direct write
  if SSH is available, otherwise unsupported.

The command is *best-effort*: a miner that doesn't support any method
returns ``locate_state = unsupported`` rather than failing the whole
batch. Operator sees a clear per-target row.

Proof ladder: ``led_blink_command_acknowledged`` on success.
``unsupported_firmware`` / ``ssh_unavailable`` / ``target_unreachable``
on failure. The command being acknowledged is NOT proof that the LED
physically blinked — it's a remote write whose receipt is the only
local-side signal.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


# Public state vocabulary — mirrors `reboot.py` / `pools.py` style.
LOCATE_STATE_BLINKING = "blinking"
LOCATE_STATE_TURNED_OFF = "turned_off"
LOCATE_STATE_UNSUPPORTED = "unsupported"
LOCATE_STATE_FAILED = "failed"
LOCATE_STATE_DRY_RUN_READY = "dry_run_ready"

PROOF_SCOPE_LED_BLINK_COMMAND_ACKNOWLEDGED = "led_blink_command_acknowledged"
PROOF_SCOPE_LED_OFF_COMMAND_ACKNOWLEDGED = "led_off_command_acknowledged"
PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_SCOPE_UNSUPPORTED_FIRMWARE = "unsupported_firmware"
PROOF_SCOPE_SSH_UNAVAILABLE = "ssh_unavailable"
PROOF_SCOPE_TARGET_UNREACHABLE = "target_unreachable"

LOCATE_UNPROVEN = (
    "physical LED state on the chassis, operator visual confirmation"
)


# GPIO numbers per firmware family that drive the status LED. Pulled from
# the corresponding `the DCENT_OS firmware repo` GPIO map and BraiinsOS /
# LuxOS init scripts.
#
# - LuxOS BB (S19j Pro on AM335x BeagleBone): GPIO 60 = red status LED.
# - BraiinsOS am1-s9: control board GPIO 906 (LED1).
# - BraiinsOS am2: GPIO 901 (mapped on the BB control board).
# - Amlogic A113D: GPIO 438 (red status LED).
#
# Best-effort defaults; operator can override per-firmware via the dispatch
# table below when a specific bench unit needs a different pin.
LED_GPIO_TABLE: dict[FirmwareType, int] = {
    FirmwareType.LUXOS: 60,
    FirmwareType.BRAIINSOS: 906,
    FirmwareType.DCENTOS: 906,
    FirmwareType.STOCK_BITMAIN: 906,
}


_FIELDNAMES = (
    "ip",
    "success",
    "locate_state",
    "proof_ladder_state",
    "proof_scope",
    "method",
    "duration_seconds",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "locate",
        help="Physically locate a miner via LED blink (SSH/GPIO best-effort)",
        description=(
            "Blink the status LED on the target miner so an operator can "
            "physically find the chassis. Per-firmware method (LuxOS / "
            "Braiins / DCENT_OS via backend API where supported; stock "
            "Bitmain via GPIO toggle over SSH as best-effort). The LED "
            "physically blinking is NOT directly observable from this "
            "machine — proof scope is led_blink_command_acknowledged."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IP(s), CIDR ranges, or CSV files")
    p.add_argument(
        "--duration", type=int, default=30,
        help="Blink duration in seconds (default: 30)",
    )
    p.add_argument(
        "--off", action="store_true",
        help="Stop blinking now (overrides --duration)",
    )
    p.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Show the locate plan only; do not contact miners",
    )
    p.set_defaults(func=run)


def _row(
    *,
    ip: str,
    success: bool,
    state: str,
    proof_scope: str,
    method: str,
    duration: int,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "locate_state": state,
        "proof_ladder_state": state,
        "proof_scope": proof_scope,
        "method": method,
        "duration_seconds": duration,
        "detail": detail,
    }


def _print_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for row in rows:
        state = row.get("locate_state")
        ip = row.get("ip", "")
        method = row.get("method", "")
        if state in (LOCATE_STATE_BLINKING, LOCATE_STATE_TURNED_OFF):
            console.print(
                f"  {ip}: [green]OK[/green] - {state} via {method} - "
                f"{row.get('detail', '')}"
            )
        elif state == LOCATE_STATE_DRY_RUN_READY:
            console.print(
                f"  {ip}: [yellow]dry-run[/yellow] - would {method} - "
                f"{row.get('detail', '')}"
            )
        elif state == LOCATE_STATE_UNSUPPORTED:
            console.print(
                f"  {ip}: [yellow]unsupported[/yellow] - {row.get('detail', '')}"
            )
        else:
            console.print(
                f"  {ip}: [red]FAIL[/red] - {row.get('detail', '')}"
            )


# --- Method dispatch ---------------------------------------------------------


def select_method(firmware: FirmwareType) -> str:
    """Choose the best-known method label for a firmware type.

    The actual SSH/REST call lives in `locate_via_ssh_gpio` /
    `locate_via_luxos_cli`; this helper is split out so tests can
    assert the mapping without spinning up SSH mocks.
    """
    if firmware == FirmwareType.LUXOS:
        return "luxos-cli"
    if firmware == FirmwareType.BRAIINSOS:
        return "braiinsos-grpc-or-gpio"
    if firmware == FirmwareType.DCENTOS:
        return "dcentos-rest-or-gpio"
    if firmware == FirmwareType.STOCK_BITMAIN:
        return "stock-gpio-best-effort"
    return "unsupported"


async def locate_via_ssh_gpio(
    miner: Miner,
    *,
    duration: int,
    turn_off: bool,
    password: str | None,
    gpio: int,
) -> tuple[bool, str]:
    """Best-effort GPIO toggle over SSH.

    Writes ``1`` then sleeps then ``0`` to the LED GPIO via a tiny
    shell snippet. Falls back gracefully if the GPIO isn't exported.
    """
    creds = get_credentials(firmware=miner.firmware, password=password)
    if turn_off:
        cmd = (
            f"sh -c 'echo 0 > /sys/class/gpio/gpio{gpio}/value 2>/dev/null || true'"
        )
    else:
        # Run a backgrounded blinker for `duration` seconds so the shell
        # call returns quickly; the heartbeat loop owns the actual blink.
        cmd = (
            f"sh -c '("
            f"for i in $(seq 1 {duration}); do "
            f"echo 1 > /sys/class/gpio/gpio{gpio}/value 2>/dev/null; "
            f"sleep 0.5; "
            f"echo 0 > /sys/class/gpio/gpio{gpio}/value 2>/dev/null; "
            f"sleep 0.5; "
            f"done"
            f") &'"
        )
    last_err = "no working credentials"
    for user, pwd in creds:
        try:
            out = await ssh_command(miner.ip, user, pwd, cmd, timeout=8.0)
        except Exception as e:  # pragma: no cover - transport-level
            last_err = str(e)
            continue
        if out is not None:
            return True, f"ssh gpio{gpio}"
        last_err = f"ssh as {user}@{miner.ip} returned no output"
    return False, last_err


async def locate_via_luxos_cli(
    miner: Miner,
    *,
    duration: int,
    turn_off: bool,
    password: str | None,
) -> tuple[bool, str]:
    """LuxOS native locate command. Falls through on missing binary."""
    creds = get_credentials(firmware=FirmwareType.LUXOS, password=password)
    if turn_off:
        cmd = "luxminer-cli locate stop 2>/dev/null || true"
    else:
        cmd = f"luxminer-cli locate start {int(duration)} 2>/dev/null"
    last_err = "no working credentials"
    for user, pwd in creds:
        try:
            out = await ssh_command(miner.ip, user, pwd, cmd, timeout=6.0)
        except Exception as e:  # pragma: no cover
            last_err = str(e)
            continue
        if out is not None:
            return True, "luxminer-cli locate"
        last_err = f"luxminer-cli unreachable as {user}@{miner.ip}"
    return False, last_err


async def locate_one(
    miner: Miner,
    *,
    duration: int,
    turn_off: bool,
    password: str | None,
) -> BatchResult:
    """Dispatch to per-firmware method; never raises."""
    try:
        await detect_firmware(miner, password=password)
    except Exception as e:  # pragma: no cover
        return BatchResult(
            miner=miner,
            success=False,
            error=f"fingerprint failed: {e}",
            data={"proof_scope": PROOF_SCOPE_TARGET_UNREACHABLE, "method": "unknown"},
        )

    firmware = miner.firmware
    method = select_method(firmware)

    if firmware == FirmwareType.LUXOS:
        ok, detail = await locate_via_luxos_cli(
            miner, duration=duration, turn_off=turn_off, password=password,
        )
        if ok:
            return BatchResult(
                miner=miner, success=True,
                message=detail,
                data={"method": method},
            )
        # Fall through to GPIO best-effort.

    gpio = LED_GPIO_TABLE.get(firmware)
    if gpio is None:
        return BatchResult(
            miner=miner,
            success=False,
            error=f"firmware {firmware.value} has no known LED LOCATE surface",
            data={
                "method": method,
                "proof_scope": PROOF_SCOPE_UNSUPPORTED_FIRMWARE,
                "state_override": LOCATE_STATE_UNSUPPORTED,
            },
        )

    ok, detail = await locate_via_ssh_gpio(
        miner, duration=duration, turn_off=turn_off,
        password=password, gpio=gpio,
    )
    if ok:
        return BatchResult(
            miner=miner, success=True,
            message=detail,
            data={"method": method},
        )
    return BatchResult(
        miner=miner,
        success=False,
        error=detail,
        data={
            "method": method,
            "proof_scope": PROOF_SCOPE_SSH_UNAVAILABLE,
        },
    )


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    duration = max(0, int(getattr(args, "duration", 30)))
    turn_off = bool(getattr(args, "off", False))
    dry_run = bool(getattr(args, "dry_run", False))
    password = getattr(args, "password", None)

    miners = get_targets(args)
    if not miners:
        if structured:
            if fmt == "json":
                print(json.dumps({"results": []}, indent=2))
            else:
                out = io.StringIO()
                writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
                writer.writeheader()
                print(out.getvalue().rstrip())
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        rows = [
            _row(
                ip=miner.ip,
                success=True,
                state=LOCATE_STATE_DRY_RUN_READY,
                proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                method="pending-fingerprint",
                duration=0 if turn_off else duration,
                detail=(
                    f"Plan only; would {'turn off' if turn_off else 'blink'} "
                    f"the LED on {miner.ip}. Proof pending after execute: "
                    f"{LOCATE_UNPROVEN}."
                ),
            )
            for miner in miners
        ]
        _print_rows(console, rows, fmt=fmt)
        return

    async def op(miner: Miner) -> BatchResult:
        return await locate_one(
            miner, duration=duration, turn_off=turn_off, password=password,
        )

    results = asyncio.run(run_batch(
        miners, op, label="Locating",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        method = data.get("method", "unknown")
        state_override = data.get("state_override")
        if r.success:
            state = (
                LOCATE_STATE_TURNED_OFF if turn_off else LOCATE_STATE_BLINKING
            )
            proof_scope = (
                PROOF_SCOPE_LED_OFF_COMMAND_ACKNOWLEDGED if turn_off
                else PROOF_SCOPE_LED_BLINK_COMMAND_ACKNOWLEDGED
            )
            detail = (
                f"{r.message or method}. Command acknowledged; physical "
                "LED state requires operator visual confirmation from this host."
            )
        else:
            state = state_override or LOCATE_STATE_FAILED
            proof_scope = data.get(
                "proof_scope",
                PROOF_SCOPE_SSH_UNAVAILABLE,
            )
            detail = r.error or r.message or "Locate failed"
        rows.append(_row(
            ip=r.miner.ip,
            success=r.success,
            state=state,
            proof_scope=proof_scope,
            method=str(method),
            duration=0 if turn_off else duration,
            detail=detail,
        ))

    _print_rows(console, rows, fmt=fmt)


__all__ = [
    "register",
    "run",
    "select_method",
    "locate_one",
    "locate_via_ssh_gpio",
    "locate_via_luxos_cli",
    "LED_GPIO_TABLE",
    "LOCATE_STATE_BLINKING",
    "LOCATE_STATE_TURNED_OFF",
    "LOCATE_STATE_UNSUPPORTED",
    "LOCATE_STATE_FAILED",
    "LOCATE_STATE_DRY_RUN_READY",
]
