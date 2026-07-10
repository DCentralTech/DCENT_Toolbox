# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""fan command - control miner fan speeds for home mining comfort.

Three subcommands:
- `fan get` — read-only fan/temp status.
- `fan set --percent N` — set a fixed fan PWM (DESTRUCTIVE; thermal-safety
  affecting).
- `fan auto` — restore automatic temperature-based control.

All three report a per-target proof scope:

`fan get`:
- target_observed_fan_status — fan/temp data was read.
- target_unreachable — read raised.
- not_target_contacted — `--dry-run`.

`fan set` / `fan auto`:
- fan_command_acknowledged — backend confirmed the change.
- fan_command_failed — backend rejected (e.g., percent out of range
  without --force).
- target_unreachable — exception during op.
- not_target_contacted — `--dry-run`.

Note: fan changes may revert on reboot or when the firmware re-engages
auto control. `verification_state` is always `not_attempted` because
this command never reads back the live RPM after the write.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
    get_targets,
)
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.home_units import (
    home_unit_ips as _home_unit_ips,
    home_unit_macs as _home_unit_macs,
    xil25_ip as _xil25_ip,
    xil25_mac as _xil25_mac,
    HOME_UNIT_FAN_MAX_PERCENT,
)
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.exploits.fan_controller import (
    get_fan_status, set_fan_speed, set_fan_auto,
)


# --- fan get ---
FAN_GET_STATE_DRY_RUN_READY = "dry_run_ready"
FAN_GET_STATE_STATUS_READ = "status_read"
FAN_GET_STATE_FAILED = "failed"

FAN_GET_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
FAN_GET_PROOF_TARGET_OBSERVED_FAN_STATUS = "target_observed_fan_status"
FAN_GET_PROOF_TARGET_UNREACHABLE = "target_unreachable"

# --- fan set / fan auto ---
FAN_WRITE_STATE_DRY_RUN_READY = "dry_run_ready"
FAN_WRITE_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
FAN_WRITE_STATE_COMMAND_ACKNOWLEDGED = "command_acknowledged"
FAN_WRITE_STATE_COMMAND_FAILED = "command_failed"
FAN_WRITE_STATE_FAILED = "failed"

FAN_WRITE_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
FAN_WRITE_PROOF_CONFIRMATION_REQUIRED = "confirmation_required"
FAN_WRITE_PROOF_FAN_COMMAND_ACKNOWLEDGED = "fan_command_acknowledged"
FAN_WRITE_PROOF_FAN_COMMAND_FAILED = "fan_command_failed"
FAN_WRITE_PROOF_TARGET_UNREACHABLE = "target_unreachable"

FAN_GET_OBSERVATION_CAVEAT = (
    "fan/temp readings reflect the moment of probe; values are stateful "
    "and may differ on next read"
)
FAN_WRITE_OBSERVATION_CAVEAT = (
    "fan command acknowledged means the backend accepted the write; "
    "live fan RPM is not read back here, and the change may revert on "
    "reboot or when auto-control re-engages"
)

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"
# Home-unit identity (IPs/MACs) and the exact XIL lab unit identity are resolved
# from the environment at call time via core.home_units (config-driven; the
# shipped default is EMPTY — no private topology is baked into the wheel).
# HOME_UNIT_FAN_MAX_PERCENT (the load-bearing ≤30% cap) is a plain constant.


# ── proof_ladder_state aliasing fix (Phase 1 safety, 2026-05-22) ────────────
#
# The per-command FSM tokens (`command_acknowledged`, `command_failed`,
# `dry_run_ready`, etc.) live in `fan_write_state` and are NOT canonical
# RALPH 9H proof-ladder rungs. Previously the row builder mirrored the
# FSM token into `proof_ladder_state` — which exposed the non-canonical
# `command_acknowledged` token to automation reading the canonical
# ladder. The fix: keep the FSM token in `fan_write_state`, map it to
# the closest canonical RALPH 9H rung for `proof_ladder_state`.
_CANONICAL_FAN_LADDER_BY_FSM = {
    FAN_WRITE_STATE_DRY_RUN_READY: "dry_run_ready",
    FAN_WRITE_STATE_CONFIRMATION_REQUIRED: "confirmation_required",
    FAN_WRITE_STATE_COMMAND_ACKNOWLEDGED: "execution_attempted_only",
    FAN_WRITE_STATE_COMMAND_FAILED: "execution_attempted_only",
    FAN_WRITE_STATE_FAILED: "local_artifact_only",
    FAN_GET_STATE_DRY_RUN_READY: "dry_run_ready",
    FAN_GET_STATE_STATUS_READ: "execution_attempted_only",
    FAN_GET_STATE_FAILED: "local_artifact_only",
}


def _canonical_ladder_from_fsm(fsm_state: str) -> str:
    """Map a fan FSM token to the canonical RALPH 9H proof-ladder rung.

    Acceptance: no consumer reading ``proof_ladder_state`` will ever
    see ``command_acknowledged`` (the non-canonical FSM token). The FSM
    token continues to live in ``fan_write_state`` / ``fan_get_state``
    for callers that need the fine-grained state.

    Canonical RALPH 9H rungs (subset relevant here):
    - ``dry_run_ready``: dry-run plan; no target contact.
    - ``execution_attempted_only``: a write/read was attempted against
      the target. The backend ACK / failure does NOT prove on-chip RPM
      changed — that needs ``verification_state != not_attempted``,
      which fan does not implement.
    - ``local_artifact_only``: nothing left the local process (failure
      before the SSH/HTTP transport could attempt).
    """
    return _CANONICAL_FAN_LADDER_BY_FSM.get(fsm_state, "local_artifact_only")

_GET_FIELDNAMES = (
    "ip",
    "success",
    "fan_get_state",
    "proof_ladder_state",
    "proof_scope",
    "mode",
    "fan_percent",
    "fan_count",
    "max_temp_c",
    "detail",
)

_WRITE_FIELDNAMES = (
    "ip",
    "success",
    "fan_write_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "operation",
    "requested_percent",
    "target_temp_c",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "fan",
        help="Control fan speed - set percentage, auto mode, or read status",
        description=(
            "Three fan subcommands. `fan get` is read-only and reports "
            "target_observed_fan_status / target_unreachable. `fan set` and "
            "`fan auto` are write commands and report fan_command_acknowledged "
            "/ fan_command_failed / target_unreachable. verification_state is "
            "always not_attempted - the live fan RPM is never read back here. "
            "DCENT_OS AM2/XIL targets refuse these generic fan writes; use "
            "the dcentrald fan-only diagnostic/sweep instead."
        ),
    )
    sub = p.add_subparsers(dest="fan_action", help="Fan action")

    get_p = sub.add_parser("get", help="Read current fan speeds and mode")
    get_p.add_argument("targets", nargs="+", help="Target IPs")
    get_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not contact miners",
    )
    get_p.set_defaults(func=run_get)

    set_p = sub.add_parser("set", help="Set fan speed to a fixed percentage")
    set_p.add_argument("targets", nargs="+", help="Target IPs")
    set_p.add_argument("--percent", "-p", type=int, required=True, help="Fan speed %% (20-100); refused on DCENT_OS AM2/XIL")
    set_p.add_argument("--force", "-f", action="store_true", help="Override safety limits")
    set_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not write fan settings",
    )
    set_p.set_defaults(func=run_set)

    auto_p = sub.add_parser("auto", help="Restore automatic (temperature-based) fan control")
    auto_p.add_argument("targets", nargs="+", help="Target IPs")
    auto_p.add_argument("--target-temp", type=int, help="Target temperature in Celsius")
    auto_p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not write fan settings",
    )
    auto_p.set_defaults(func=run_auto)

    def _no_subcommand(_args: argparse.Namespace) -> None:
        # Standardized group-command contract: no subcommand -> print the
        # group help and exit 2 (usage error), matching `dcent asic`.
        p.print_help(sys.stderr)
        sys.exit(2)

    p.set_defaults(func=_no_subcommand)


# ---------------------------------------------------------------------------
# fan get
# ---------------------------------------------------------------------------


def _fan_get_row(
    *,
    ip: str,
    success: bool,
    fan_get_state: str,
    proof_scope: str,
    mode: str,
    fan_percent,
    fan_count: int,
    max_temp_c,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "fan_get_state": fan_get_state,
        # Phase 1 safety: report canonical RALPH 9H ladder rung
        # separately from the FSM token. fan_get_state keeps the FSM
        # detail; proof_ladder_state stays canonical.
        "proof_ladder_state": _canonical_ladder_from_fsm(fan_get_state),
        "proof_scope": proof_scope,
        "mode": mode,
        "fan_percent": fan_percent if fan_percent is not None else "",
        "fan_count": fan_count,
        "max_temp_c": max_temp_c if max_temp_c is not None else "",
        "detail": detail,
    }


def _print_fan_get_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if result.data is not None:
                payload["status"] = result.data.to_dict()
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    table = Table(show_header=True, title="Fan Status")
    table.add_column("IP", width=16)
    table.add_column("Mode", width=10)
    table.add_column("Fan RPM")
    table.add_column("Target %", width=10)
    table.add_column("Temps (C)")
    table.add_column("Proof Scope")
    for r, row in zip(results, rows):
        if not r.data:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")
            continue
        s = r.data
        rpm_str = ", ".join(str(v) for v in (s.fan_speeds_rpm or []))
        temp_str = ", ".join(f"{t:.0f}" for t in (s.temps or []))
        table.add_row(
            s.ip, s.mode, rpm_str or "-",
            str(s.fan_percent) if s.fan_percent else "-",
            temp_str or "-", row["proof_scope"],
        )
    console.print(table)


def _empty_envelope_get(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def run_get(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope_get(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        rows = [
            _fan_get_row(
                ip=miner.ip,
                success=True,
                fan_get_state=FAN_GET_STATE_DRY_RUN_READY,
                proof_scope=FAN_GET_PROOF_NOT_TARGET_CONTACTED,
                mode="",
                fan_percent=None,
                fan_count=0,
                max_temp_c=None,
                detail=(
                    "Plan only; would read fan/temp status from each target. "
                    f"No miner contact. Caveat on execute: {FAN_GET_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            print(out.getvalue().rstrip())
            return
        for row in rows:
            console.print(f"  {row['ip']}: [yellow]{row['fan_get_state']}[/yellow] - {row['detail']}")
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def fan_get_op(miner):
        try:
            await detect_firmware(miner, password=password)
            status = await get_fan_status(miner, password=password)
            return BatchResult(miner=miner, success=True, data=status)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, fan_get_op, concurrency=concurrency, label="Reading fan status",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.data is None:
            rows.append(_fan_get_row(
                ip=r.miner.ip,
                success=False,
                fan_get_state=FAN_GET_STATE_FAILED,
                proof_scope=FAN_GET_PROOF_TARGET_UNREACHABLE,
                mode="",
                fan_percent=None,
                fan_count=0,
                max_temp_c=None,
                detail=r.error or "Fan status read failed",
            ))
            continue
        s = r.data
        max_temp = max(s.temps) if s.temps else None
        rows.append(_fan_get_row(
            ip=r.miner.ip,
            success=True,
            fan_get_state=FAN_GET_STATE_STATUS_READ,
            proof_scope=FAN_GET_PROOF_TARGET_OBSERVED_FAN_STATUS,
            mode=s.mode,
            fan_percent=s.fan_percent,
            fan_count=len(s.fan_speeds_rpm or []),
            max_temp_c=max_temp,
            detail=(
                f"Read fan status: mode={s.mode}, "
                f"fans={len(s.fan_speeds_rpm or [])}. "
                f"Caveat: {FAN_GET_OBSERVATION_CAVEAT}."
            ),
        ))

    _print_fan_get_rows(console, results, rows, fmt=fmt)


# ---------------------------------------------------------------------------
# fan set / fan auto (write paths)
# ---------------------------------------------------------------------------


def _fan_write_row(
    *,
    ip: str,
    success: bool,
    fan_write_state: str,
    proof_scope: str,
    operation: str,
    requested_percent,
    target_temp_c,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "fan_write_state": fan_write_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        # Phase 1 safety: report canonical RALPH 9H ladder rung
        # separately from the FSM token. fan_write_state keeps the
        # `command_acknowledged` / `command_failed` FSM detail;
        # proof_ladder_state stays canonical so no consumer reading the
        # ladder sees `command_acknowledged`.
        "proof_ladder_state": _canonical_ladder_from_fsm(fan_write_state),
        "proof_scope": proof_scope,
        "operation": operation,
        "requested_percent": requested_percent if requested_percent is not None else "",
        "target_temp_c": target_temp_c if target_temp_c is not None else "",
        "detail": detail,
    }


def _print_fan_write_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if result.data is not None and hasattr(result.data, "to_dict"):
                payload["report"] = result.data.to_dict()
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WRITE_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r, row in zip(results, rows):
        state = row["fan_write_state"]
        if state == FAN_WRITE_STATE_COMMAND_ACKNOWLEDGED:
            console.print(f"  [green]{r.miner.ip}: {row['detail']}[/green]")
        elif state == FAN_WRITE_STATE_DRY_RUN_READY:
            console.print(f"  {r.miner.ip}: [yellow]{state}[/yellow] - {row['detail']}")
        else:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")


def _empty_envelope_write(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WRITE_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _fan_write_dry_run(
    miners,
    *,
    operation: str,
    detail: str,
    requested_percent=None,
    target_temp_c=None,
) -> list[dict[str, object]]:
    return [
        _fan_write_row(
            ip=miner.ip,
            success=True,
            fan_write_state=FAN_WRITE_STATE_DRY_RUN_READY,
            proof_scope=FAN_WRITE_PROOF_NOT_TARGET_CONTACTED,
            operation=operation,
            requested_percent=requested_percent,
            target_temp_c=target_temp_c,
            detail=detail,
        )
        for miner in miners
    ]


def _emit_write_dry_run(rows, fmt, console):
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_WRITE_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for row in rows:
        console.print(f"  {row['ip']}: [yellow]{row['fan_write_state']}[/yellow] - {row['detail']}")


def _is_home_unit(miner: Miner) -> bool:
    """True if this target is a configured home/space-heater unit.

    Home units are protected by the ≤30% fan cap below (cut-hash-before-noise).
    Matched by IP or MAC so a DHCP IP change still trips the MAC match once the
    MAC is known. Identity sets are resolved from the environment at call time
    (empty by default, so a fresh public install identifies nothing). The
    empty-MAC guard prevents a miner with no MAC from matching a (never-present)
    empty entry.
    """
    mac = (getattr(miner, "mac", "") or "").lower()
    return miner.ip in _home_unit_ips() or (bool(mac) and mac in _home_unit_macs())


def _emit_home_unit_fan_cap_if_needed(
    miners: list[Miner],
    *,
    percent,
    force: bool,
    fmt: str,
    console: Console,
) -> bool:
    """Refuse a fan set above the home-unit ceiling (≤30%) before any contact.

    Fires when any target is a known home unit and ``percent`` exceeds
    ``HOME_UNIT_FAN_MAX_PERCENT`` and ``--force`` was not given. Emits a
    fail-closed envelope (table/json/csv) naming the cap, the home unit, and
    the ``--force`` override, and contacts no miner. Returns True if it
    emitted (caller should return).
    """
    if force or percent is None or percent <= HOME_UNIT_FAN_MAX_PERCENT:
        return False
    offenders = [m.ip for m in miners if _is_home_unit(m)]
    if not offenders:
        return False

    offender_set = set(offenders)
    batch_detail = (
        "Batch refused with no miner contact because it includes home "
        f"unit(s) over the ≤{HOME_UNIT_FAN_MAX_PERCENT}% cap: "
        f"{', '.join(offenders)}."
    )
    rows = []
    for miner in miners:
        if miner.ip in offender_set:
            detail = (
                f"Refused: home unit {miner.ip} is capped at "
                f"≤{HOME_UNIT_FAN_MAX_PERCENT}% fan (cut hash before noise); "
                f"requested {percent}%. Pass --force to override the "
                "home-unit cap. No miner contact, no fan write."
            )
        else:
            detail = f"{batch_detail} No miner contact, no fan write."
        rows.append(_fan_write_row(
            ip=miner.ip,
            success=False,
            fan_write_state=FAN_WRITE_STATE_COMMAND_FAILED,
            proof_scope=FAN_WRITE_PROOF_FAN_COMMAND_FAILED,
            operation="set",
            requested_percent=percent,
            target_temp_c=None,
            detail=detail,
        ))
    _emit_write_dry_run(rows, fmt, console)
    return True


def _is_xil25(miner: Miner) -> bool:
    """True if this target is the configured exact XIL S19j Pro (lab unit) unit.

    Identity is resolved from the environment at call time (``DCENT_XIL25_IP`` /
    ``DCENT_XIL25_MAC``); both default empty, so nothing matches on a fresh
    public install. Guards ensure an unconfigured (empty) constant never
    matches an empty miner IP/MAC.
    """
    mac = (getattr(miner, "mac", "") or "").lower()
    xil_ip = _xil25_ip()
    xil_mac = _xil25_mac()
    return (bool(xil_ip) and miner.ip == xil_ip) or (bool(xil_mac) and mac == xil_mac)


def _fan_write_block_reason(miner: Miner) -> str | None:
    if _is_xil25(miner):
        return (
            "Exact lab unit/XIL S19j Pro fan writes are refused before any SSH/API "
            "contact. Use the May 18 dcentrald --get-fan/--fan-sweep diagnostic."
        )
    if miner.firmware == FirmwareType.DCENTOS:
        return (
            "Generic dcent fan writes are refused for DCENT_OS before any SSH/API "
            "contact; use dcentrald RPM-backed fan diagnostics on the target."
        )
    return None


def _emit_fan_write_block_if_needed(
    miners: list[Miner],
    *,
    operation: str,
    requested_percent=None,
    target_temp_c=None,
    fmt: str,
    console: Console,
) -> bool:
    reasons = {miner.ip: _fan_write_block_reason(miner) for miner in miners}
    blocked = {ip: reason for ip, reason in reasons.items() if reason}
    if not blocked:
        return False

    batch_detail = (
        "Batch refused with no miner contact because it includes protected fan "
        f"target(s): {', '.join(blocked)}."
    )
    rows = []
    for miner in miners:
        detail = reasons[miner.ip] or batch_detail
        rows.append(_fan_write_row(
            ip=miner.ip,
            success=False,
            fan_write_state=FAN_WRITE_STATE_COMMAND_FAILED,
            proof_scope=FAN_WRITE_PROOF_FAN_COMMAND_FAILED,
            operation=operation,
            requested_percent=requested_percent,
            target_temp_c=target_temp_c,
            detail=f"{detail} No miner contact, no fan write.",
        ))
    _emit_write_dry_run(rows, fmt, console)
    return True


def _emit_fan_confirmation_required(
    miners: list[Miner],
    *,
    operation: str,
    fmt: str,
    console: Console,
    requested_percent=None,
    target_temp_c=None,
) -> None:
    """Emit a fail-closed ``confirmation_required`` envelope for JSON/CSV.

    Mirrors the flash gate: a structured caller that omits ``--yes`` gets
    a ``confirmation_required`` row and NO fan write. ``--yes`` is never
    bypassed for machine-readable output.
    """
    rows = [
        _fan_write_row(
            ip=miner.ip,
            success=False,
            fan_write_state=FAN_WRITE_STATE_CONFIRMATION_REQUIRED,
            proof_scope=FAN_WRITE_PROOF_CONFIRMATION_REQUIRED,
            operation=operation,
            requested_percent=requested_percent,
            target_temp_c=target_temp_c,
            detail=(
                "Fan write requires --yes after reviewing the dry-run plan. "
                "No miner contact, no fan write."
            ),
        )
        for miner in miners
    ]
    _emit_write_dry_run(rows, fmt, console)


def run_set(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope_write(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    percent = args.percent
    force = getattr(args, "force", False)

    # Home-unit ≤30% fan cap (CLI-layer; cut-hash-before-noise). Refuse a
    # blast on a known home unit before any contact unless --force.
    if _emit_home_unit_fan_cap_if_needed(
        miners, percent=percent, force=force, fmt=fmt, console=console,
    ):
        return

    if _emit_fan_write_block_if_needed(
        miners,
        operation="set",
        requested_percent=percent,
        fmt=fmt,
        console=console,
    ):
        return

    if dry_run:
        rows = _fan_write_dry_run(
            miners,
            operation="set",
            requested_percent=percent,
            detail=(
                f"Plan only; would set fan speed to {percent}% "
                f"({'with --force' if force else 'within safety limits'}). "
                "No miner contact, no fan write. "
                f"Caveat on execute: {FAN_WRITE_OBSERVATION_CAVEAT}."
            ),
        )
        _emit_write_dry_run(rows, fmt, console)
        return

    gate = confirmation_gate(
        args,
        action=(
            f"Setting fan speed to {percent}% on {len(miners)} miner(s)"
            f"{' with --force (overrides safety limits)' if force else ''}"
        ),
        warning=(
            "This writes a live fan PWM. For home/space-heater units, cut "
            "hash power before raising fan noise."
        ),
        console=console,
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        _emit_fan_confirmation_required(
            miners, operation="set", fmt=fmt, console=console,
            requested_percent=percent,
        )
        return
    if gate == CONFIRM_CANCELLED:
        return

    if not structured:
        console.print(f"[bold]Setting fan speed to {percent}%[/bold]\n")

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def fan_set_op(miner):
        try:
            await detect_firmware(miner, password=password)
            result = await set_fan_speed(miner, percent, password=password, force=force)
            return BatchResult(miner=miner, success=result.success, data=result)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, fan_set_op, concurrency=concurrency, label="Setting fan speed",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.data is None:
            rows.append(_fan_write_row(
                ip=r.miner.ip,
                success=False,
                fan_write_state=FAN_WRITE_STATE_FAILED,
                proof_scope=FAN_WRITE_PROOF_TARGET_UNREACHABLE,
                operation="set",
                requested_percent=percent,
                target_temp_c=None,
                detail=r.error or "Fan set failed",
            ))
            continue
        if r.data.success:
            rows.append(_fan_write_row(
                ip=r.miner.ip,
                success=True,
                fan_write_state=FAN_WRITE_STATE_COMMAND_ACKNOWLEDGED,
                proof_scope=FAN_WRITE_PROOF_FAN_COMMAND_ACKNOWLEDGED,
                operation="set",
                requested_percent=percent,
                target_temp_c=None,
                detail=(
                    f"{r.data.message}. Backend acknowledged the write; live "
                    f"fan RPM is not read back. Caveat: {FAN_WRITE_OBSERVATION_CAVEAT}."
                ),
            ))
        else:
            rows.append(_fan_write_row(
                ip=r.miner.ip,
                success=False,
                fan_write_state=FAN_WRITE_STATE_COMMAND_FAILED,
                proof_scope=FAN_WRITE_PROOF_FAN_COMMAND_FAILED,
                operation="set",
                requested_percent=percent,
                target_temp_c=None,
                detail=r.data.message or "Fan set rejected",
            ))

    _print_fan_write_rows(console, results, rows, fmt=fmt)


def run_auto(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope_write(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    target_temp = getattr(args, "target_temp", None)

    if _emit_fan_write_block_if_needed(
        miners,
        operation="auto",
        target_temp_c=target_temp,
        fmt=fmt,
        console=console,
    ):
        return

    if dry_run:
        if target_temp is not None:
            detail_suffix = f" with target_temp={target_temp}C"
        else:
            detail_suffix = ""
        rows = _fan_write_dry_run(
            miners,
            operation="auto",
            target_temp_c=target_temp,
            detail=(
                f"Plan only; would restore automatic fan control{detail_suffix}. "
                "No miner contact, no fan write. "
                f"Caveat on execute: {FAN_WRITE_OBSERVATION_CAVEAT}."
            ),
        )
        _emit_write_dry_run(rows, fmt, console)
        return

    gate = confirmation_gate(
        args,
        action=(
            f"Restoring automatic fan control on {len(miners)} miner(s)"
            f"{f' with target_temp={target_temp}C' if target_temp is not None else ''}"
        ),
        warning="This writes live fan control state to the target.",
        console=console,
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        _emit_fan_confirmation_required(
            miners, operation="auto", fmt=fmt, console=console,
            target_temp_c=target_temp,
        )
        return
    if gate == CONFIRM_CANCELLED:
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def fan_auto_op(miner):
        try:
            await detect_firmware(miner, password=password)
            result = await set_fan_auto(miner, password=password, target_temp=target_temp)
            return BatchResult(miner=miner, success=result.success, data=result)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, fan_auto_op, concurrency=concurrency, label="Setting auto fan",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.data is None:
            rows.append(_fan_write_row(
                ip=r.miner.ip,
                success=False,
                fan_write_state=FAN_WRITE_STATE_FAILED,
                proof_scope=FAN_WRITE_PROOF_TARGET_UNREACHABLE,
                operation="auto",
                requested_percent=None,
                target_temp_c=target_temp,
                detail=r.error or "Fan auto failed",
            ))
            continue
        if r.data.success:
            rows.append(_fan_write_row(
                ip=r.miner.ip,
                success=True,
                fan_write_state=FAN_WRITE_STATE_COMMAND_ACKNOWLEDGED,
                proof_scope=FAN_WRITE_PROOF_FAN_COMMAND_ACKNOWLEDGED,
                operation="auto",
                requested_percent=None,
                target_temp_c=target_temp,
                detail=(
                    f"{r.data.message}. Backend acknowledged the write; live "
                    f"fan RPM is not read back. Caveat: {FAN_WRITE_OBSERVATION_CAVEAT}."
                ),
            ))
        else:
            rows.append(_fan_write_row(
                ip=r.miner.ip,
                success=False,
                fan_write_state=FAN_WRITE_STATE_COMMAND_FAILED,
                proof_scope=FAN_WRITE_PROOF_FAN_COMMAND_FAILED,
                operation="auto",
                requested_percent=None,
                target_temp_c=target_temp,
                detail=r.data.message or "Fan auto rejected",
            ))

    _print_fan_write_rows(console, results, rows, fmt=fmt)
