# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENT_axe / BitAxe operator workflow wrappers.

Five tools live here:

* ``autotune`` — remote frequency/voltage autotuner (calls
  :mod:`dcent_toolbox.cli.commands.autotune`).
* ``ota-update`` — BitAxe HTTP REST OTA flow (calls
  :mod:`dcent_toolbox.cli.commands.ota`'s ``run_update``). Distinct from
  ``axe-ota`` in :mod:`wrappers.axe`, which is the v2.5 direct esptool /
  ``transport.ota`` flow used by the install wizard. The CLI's HTTP REST
  path also supports companion-manifest expected metadata observation and
  mirrors the CLI proof-ladder vocabulary verbatim.
* ``nvs-dump`` — local USB-serial NVS partition dump.
* ``nvs-read`` — local USB-serial single-key NVS read.
* ``stats-live`` — periodic info snapshot (the CLI's interactive
  ``stats --live`` Rich UI is intentionally bypassed; we drive
  the underlying HTTP info fetch directly so the bridge can stream
  ticks via ``on_log``).
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    autotune as cli_autotune,
    nvs as cli_nvs,
    ota as cli_ota,
)

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    make_result,
    parse_envelope_and_rows,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# autotune
# ---------------------------------------------------------------------------


_AUTOTUNE_SPEC = ToolSpec(
    name="autotune",
    title="BitAxe autotuner — sweep freq + measure",
    risk="write",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "mode",
            "choice",
            default="balanced",
            choices=("efficiency", "performance", "balanced"),
            description="Optimization objective",
        ),
        ArgSpec(
            "duration",
            "int",
            default=30,
            description="Seconds per frequency step",
        ),
        ArgSpec(
            "target_temp",
            "int",
            default=65,
            description="Maximum temperature gate (°C)",
        ),
        ArgSpec(
            "min_freq",
            "int",
            description="Lower bound of sweep (MHz)",
        ),
        ArgSpec(
            "max_freq",
            "int",
            description="Upper bound of sweep (MHz)",
        ),
        ArgSpec(
            "voltage",
            "int",
            description="Target core voltage (mV); omit to keep current",
        ),
        ArgSpec(
            "step",
            "int",
            default=25,
            description="Frequency step size (MHz)",
        ),
        ArgSpec(
            "apply",
            "bool",
            default=False,
            description="Apply best settings on completion",
        ),
    ),
    description=(
        "Sweep BitAxe frequencies, measure hashrate / power / temp at "
        "each, find optimum for the chosen mode. Reversible — restores "
        "original on Ctrl+C."
    ),
    applies_to_firmware=("bitaxe",),
    category="tuning",
)


async def _run_autotune(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="autotune requires a target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    emit_safeguard_warning(targets, "write", on_log)
    target = targets[0]
    ns = build_namespace(
        target=target,
        mode=args.get("mode", "balanced"),
        max_temp=float(args.get("target_temp", 65)),
        min_freq=args.get("min_freq"),
        max_freq=args.get("max_freq"),
        voltage=args.get("voltage"),
        duration=int(args.get("duration", 30)),
        step=int(args.get("step", 25)),
        dry_run=plan_only,
        no_watch=True,  # required: avoid Rich Live UI inside the bridge
        apply=bool(args.get("apply", False)),
        yes=bool(args.get("yes", False)),  # caller must pass yes=True; TUI ProofLadderConfirm sets it
    )
    captured = await call_cli_handler(cli_autotune.run, ns, on_log=on_log)
    state = "dry_run_ready" if plan_only else "autotune_completed"
    scope = "not_target_contacted" if plan_only else "target_observed"
    summary = (
        f"Plan: would autotune {target} (mode={args.get('mode', 'balanced')})"
        if plan_only
        else f"Autotune completed on {target}"
    )
    return make_result(
        ok=True,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=[],
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# ota-update (BitAxe HTTP REST OTA — distinct from axe-ota in wrappers.axe)
# ---------------------------------------------------------------------------


_OTA_UPDATE_SPEC = ToolSpec(
    name="ota-update",
    title="BitAxe OTA via HTTP REST",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("accept_ds4432u_risk", "str", description="DS4432U device and image scope from the plan"),
        ArgSpec(
            "firmware",
            "path",
            required=True,
            description="Firmware .bin to upload",
        ),
        ArgSpec(
            "wait",
            "bool",
            default=False,
            description="Wait for post-upload reachability + expected version",
        ),
        ArgSpec(
            "timeout",
            "int",
            default=120,
            description="Upload timeout (s)",
        ),
        ArgSpec(
            "accept_risk",
            "bool",
            default=False,
            description="Acknowledge Experimental stock AxeOS crossgrade risk",
        ),
    ),
    description=(
        "BitAxe HTTP REST OTA. Distinct from axe-ota (esptool / transport.ota "
        "flow used by the install wizard). Proof ladder states: "
        "dry_run_ready / upload_accepted / device_online_after_upload / "
        "expected_version_observed / unknown_after_upload / "
        "failed_before_upload."
    ),
    applies_to_firmware=("bitaxe",),
    category="install",
)


async def _run_ota_update(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    emit_safeguard_warning(targets, "destructive", on_log)
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary="ota-update requires at least one target",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )

    accept_risk = bool(args.get("accept_risk", False))
    explicit_origin = str(args.get("crossgrade_origin") or "").strip().lower() or None
    explicit_info = args.get("target_info") if isinstance(args.get("target_info"), dict) else None
    crossgrade_warn = None
    if explicit_origin is not None or explicit_info is not None:
        from pathlib import Path as _Path
        from dcent_toolbox.tui.tools.wrappers.axe import axeos_crossgrade_warning

        crossgrade_warn = axeos_crossgrade_warning(
            targets[0],
            _Path(str(args.get("firmware") or "update.bin")),
            info=explicit_info,
            origin=explicit_origin,
            accept_risk=accept_risk,
        )
        if not plan_only and crossgrade_warn is not None and crossgrade_warn.pending:
            blocker = crossgrade_warn.blocker_text()
            return make_result(
                ok=False,
                proof_ladder_state="confirmation_required",
                proof_scope="not_target_contacted",
                summary=f"Experimental stock AxeOS crossgrade blocked: {blocker}",
                rows=[
                    {
                        "ip": ip,
                        "ota_state": "confirmation_required",
                        "confirmation_state": "risk_acknowledgement_required",
                        "crossgrade_maturity": "Experimental",
                        "risk_warning": crossgrade_warn.to_dict(),
                        "risk_acknowledged": False,
                        "success": False,
                        "error": blocker,
                    }
                    for ip in targets
                ],
                raw_output=blocker,
                device_contact="none",
                targets=list(targets),
                error=blocker,
            )

    ns = build_namespace(
        targets=list(targets),
        firmware=args.get("firmware"),
        accept_ds4432u_risk=args.get("accept_ds4432u_risk") or (),
        accept_risk=accept_risk,
        wait=bool(args.get("wait", False)),
        dry_run=plan_only,
        timeout=int(args.get("timeout", 120)),
        yes=bool(args.get("yes", False)),
        output_format="json",
    )
    captured = await call_cli_handler(cli_ota.run_update, ns, on_log=on_log)
    _, rows = parse_envelope_and_rows(captured)
    if crossgrade_warn is not None:
        for row in rows:
            row.setdefault("crossgrade_maturity", "Experimental")
            row.setdefault("risk_warning", crossgrade_warn.to_dict())
            row.setdefault("risk_acknowledged", crossgrade_warn.acknowledged)

    states = {str(r.get("ota_state", "")) for r in rows}

    if plan_only:
        envelope_state = "dry_run_ready"
        envelope_scope = "not_target_contacted"
        contact = "none"
    elif not rows:
        envelope_state = "failed_before_upload"
        envelope_scope = "not_target_contacted"
        contact = "none"
    elif "confirmation_required" in states:
        envelope_state = "confirmation_required"
        envelope_scope = "not_target_contacted"
        contact = "none"
    elif states == {"expected_version_observed"}:
        envelope_state = "expected_version_observed"
        envelope_scope = "expected_version_board_model_only"
        contact = "destructive"
    elif states <= {"expected_version_observed", "device_online_after_upload"}:
        envelope_state = "device_online_after_upload"
        envelope_scope = "online_after_upload_only"
        contact = "destructive"
    elif "verification_pending" in states and "expected_version_observed" not in states:
        envelope_state = "upload_accepted"
        envelope_scope = "upload_accepted_only"
        contact = "destructive"
    elif "unknown_after_upload" in states:
        envelope_state = "unknown_after_upload"
        envelope_scope = "unknown_after_upload"
        contact = "destructive"
    elif "failed" in states:
        envelope_state = "failed_before_upload"
        envelope_scope = "not_target_contacted"
        contact = "destructive"
    else:
        envelope_state = "upload_accepted"
        envelope_scope = "upload_accepted_only"
        contact = "destructive"

    successes = [r.get("success", False) for r in rows]
    ok = bool(successes) and all(bool(s) for s in successes)
    if plan_only:
        ok = bool(rows) or not targets

    summary = (
        f"Plan: would OTA {args.get('firmware')} to {len(targets)} target(s)"
        if plan_only
        else (
            f"OTA: envelope={envelope_state}; "
            "rollback and mining proof pending"
        )
    )

    return make_result(
        ok=ok,
        proof_ladder_state=envelope_state,
        proof_scope=envelope_scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact=contact,  # type: ignore[arg-type]
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# nvs-dump
# ---------------------------------------------------------------------------


_NVS_DUMP_SPEC = ToolSpec(
    name="nvs-dump",
    title="Dump ESP32 NVS partition over USB-serial",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "serial_port",
            "str",
            required=True,
            description="Serial port (COM3 / /dev/ttyUSB0)",
        ),
        ArgSpec(
            "output",
            "path",
            description="Optional path to save parsed entries (JSON)",
        ),
        ArgSpec(
            "baud",
            "int",
            default=460800,
            description="Baud rate",
        ),
        ArgSpec(
            "offset",
            "int",
            default=0x9000,
            description="NVS partition offset",
        ),
        ArgSpec(
            "size",
            "int",
            default=0x6000,
            description="NVS partition size",
        ),
        ArgSpec(
            "raw",
            "bool",
            default=False,
            description="Hex dump instead of parsed table",
        ),
    ),
    description=(
        "Read ESP32 NVS partition over USB serial, parse and report all "
        "key-value pairs. Local-target only (USB serial)."
    ),
    applies_to_firmware=("bitaxe",),
    category="diagnostics",
)


async def _run_nvs_dump(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    serial_port = args.get("serial_port")
    if not serial_port:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="nvs-dump requires --serial_port",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing serial_port",
        )
    ns = build_namespace(
        port=serial_port,
        offset=int(args.get("offset", 0x9000)),
        size=int(args.get("size", 0x6000)),
        baud=int(args.get("baud", 460800)),
        raw=bool(args.get("raw", False)),
        dry_run=plan_only,
        output_format="json",
    )
    captured = await call_cli_handler(cli_nvs.run_dump, ns, on_log=on_log)
    envelope, _ = parse_envelope_and_rows(captured)
    result_row = envelope.get("result") if isinstance(envelope, dict) else None
    rows = [result_row] if isinstance(result_row, dict) else []
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "partition_unreadable",
        fallback_scope=(
            "not_target_contacted" if plan_only else "target_unreachable"
        ),
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"Plan: would dump NVS from {serial_port}" if plan_only
            else f"NVS dump from {serial_port} completed"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=[serial_port],
    )


# ---------------------------------------------------------------------------
# nvs-read
# ---------------------------------------------------------------------------


_NVS_READ_SPEC = ToolSpec(
    name="nvs-read",
    title="Read a single NVS key over USB-serial",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "serial_port",
            "str",
            required=True,
            description="Serial port (COM3 / /dev/ttyUSB0)",
        ),
        ArgSpec(
            "key",
            "str",
            required=True,
            description="NVS key to look up",
        ),
        ArgSpec(
            "baud",
            "int",
            default=460800,
            description="Baud rate",
        ),
        ArgSpec(
            "offset",
            "int",
            default=0x9000,
            description="NVS partition offset",
        ),
        ArgSpec(
            "size",
            "int",
            default=0x6000,
            description="NVS partition size",
        ),
    ),
    description=(
        "Read a single key from the ESP32 NVS partition over USB serial."
    ),
    applies_to_firmware=("bitaxe",),
    category="diagnostics",
)


async def _run_nvs_read(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    serial_port = args.get("serial_port")
    key = args.get("key")
    if not serial_port or not key:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="nvs-read requires serial_port and key",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing required args",
        )
    ns = build_namespace(
        port=serial_port,
        key=key,
        offset=int(args.get("offset", 0x9000)),
        size=int(args.get("size", 0x6000)),
        baud=int(args.get("baud", 460800)),
        dry_run=plan_only,
        output_format="json",
    )
    captured = await call_cli_handler(cli_nvs.run_read, ns, on_log=on_log)
    envelope, _ = parse_envelope_and_rows(captured)
    result_row = envelope.get("result") if isinstance(envelope, dict) else None
    rows = [result_row] if isinstance(result_row, dict) else []
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "partition_unreadable",
        fallback_scope=(
            "not_target_contacted" if plan_only else "target_unreachable"
        ),
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"Plan: would read key={key} from {serial_port}" if plan_only
            else f"NVS read of {key!r} from {serial_port} completed"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=[serial_port],
    )


# ---------------------------------------------------------------------------
# stats-live
# ---------------------------------------------------------------------------


_STATS_LIVE_SPEC = ToolSpec(
    name="stats-live",
    title="Periodic BitAxe stats snapshot",
    risk="read",
    requires_target=True,
    supports_bulk=False,
    has_plan_mode=False,
    args=(
        ArgSpec(
            "interval",
            "float",
            default=1.0,
            description="Snapshot cadence (seconds)",
        ),
        ArgSpec(
            "iterations",
            "int",
            default=5,
            description="Number of snapshots to capture (TUI deviation: "
                        "we don't run forever like the CLI's --live)",
        ),
        ArgSpec(
            "no_sats",
            "bool",
            default=False,
            description="Skip sats/day estimate (no external API)",
        ),
    ),
    description=(
        "Periodic snapshot of BitAxe info / hashrate / temps / pool. "
        "DEVIATION: the CLI's interactive ``stats --live`` Rich UI is "
        "intentionally bypassed; we yield each tick via on_log instead "
        "and run for a bounded iteration count."
    ),
    applies_to_firmware=("bitaxe",),
    category="diagnostics",
)


async def _stats_one_shot(ip: str) -> Optional[dict[str, Any]]:
    """Drive the underlying HTTP info fetch directly. Mirrors the data
    source used by ``stats --live`` (``/api/system/info`` on AxeOS).
    """
    from dcent_toolbox.transport.http import http_get_json

    return await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)


async def _run_stats_live(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="stats-live requires a target IP",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )
    target = targets[0]
    interval = float(args.get("interval", 1.0))
    iterations = max(1, int(args.get("iterations", 5)))
    rows: list[dict[str, Any]] = []
    raw_chunks: list[str] = []
    for i in range(iterations):
        data = await _stats_one_shot(target)
        if data:
            tick = {
                "ip": target,
                "iteration": i + 1,
                "hashrate_mhs": float(data.get("hashRate", 0)),
                "temp_c": float(data.get("temp", 0)),
                "power_w": float(data.get("power", 0)),
                "shares_accepted": int(data.get("sharesAccepted", 0)),
                "shares_rejected": int(data.get("sharesRejected", 0)),
                "uptime_seconds": int(data.get("uptimeSeconds", 0)),
                "ts": time.time(),
                "proof_ladder_state": "stats_observed",
                "proof_scope": "target_observed",
                "success": True,
            }
        else:
            tick = {
                "ip": target,
                "iteration": i + 1,
                "ts": time.time(),
                "proof_ladder_state": "target_unreachable",
                "proof_scope": "target_unreachable",
                "success": False,
            }
        rows.append(tick)
        line = json.dumps(tick)
        raw_chunks.append(line)
        if on_log is not None:
            on_log(line)
        if i + 1 < iterations:
            await asyncio.sleep(interval)

    state, scope, ok = derive_states(
        rows,
        fallback_state="stats_observed",
        fallback_scope="target_observed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"stats-live: {iterations} snapshot(s) from {target}",
        rows=rows,
        raw_output="\n".join(raw_chunks),
        device_contact="read",
        targets=[target],
    )


# ---------------------------------------------------------------------------
# Registry export
# ---------------------------------------------------------------------------


ENTRIES: list[ToolEntry] = [
    ToolEntry(_AUTOTUNE_SPEC, _run_autotune),
    ToolEntry(_OTA_UPDATE_SPEC, _run_ota_update),
    ToolEntry(_NVS_DUMP_SPEC, _run_nvs_dump),
    ToolEntry(_NVS_READ_SPEC, _run_nvs_read),
    ToolEntry(_STATS_LIVE_SPEC, _run_stats_live),
]


__all__ = [
    "ENTRIES",
    "_AUTOTUNE_SPEC",
    "_OTA_UPDATE_SPEC",
    "_NVS_DUMP_SPEC",
    "_NVS_READ_SPEC",
    "_STATS_LIVE_SPEC",
]
