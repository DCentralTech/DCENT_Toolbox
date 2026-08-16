# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tuning wrappers: fan-get/set/auto, tune-get/set/profile/profiles.

Firmware-filter rationale (wave 5b):
- ``fan-*`` and ``tune-*`` are wired through Bitmain Antminer fan/freq
  CLI handlers. BitAxe has its own (web-API-based) fan/freq surface,
  not wired through these handlers yet. Limit to the Bitmain family.
- ``tune-profiles`` is a local catalog (no target). Empty tuple.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import fan as cli_fan, tune as cli_tune

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    make_result,
    parse_json_results,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# fan-get / fan-set / fan-auto
# ---------------------------------------------------------------------------


_FAN_GET_SPEC = ToolSpec(
    name="fan-get",
    title="Read fan speeds and mode",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description="Read current fan percent / RPM / mode (read-only).",
    category="tuning",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_fan_get(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        fan_action="get",
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_fan.run_get, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_fan_status",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would read fan status" if plan_only
            else f"Fan status read across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


_FAN_SET_SPEC = ToolSpec(
    name="fan-set",
    title="Set fan speed to a fixed percentage",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("percent", "int", required=True, description="Fan speed % (20-100)"),
        ArgSpec("force", "bool", default=False, description="Override safety limits"),
    ),
    description=(
        "Write a fixed fan percent on stock/BraiinsOS/VNish. DCENT_OS AM2/XIL "
        "is refused by design; use dcentrald fan diagnostics/sweep."
    ),
    category="tuning",
    applies_to_firmware=("stock", "braiinsos", "vnish"),
)


async def _run_fan_set(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        fan_action="set",
        percent=int(args.get("percent", 30)),
        force=bool(args.get("force", False)),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_fan.run_set, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "fan_command_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"Plan: would set fan to {args.get('percent', '?')}%" if plan_only
            else f"Fan write attempted on {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


_FAN_AUTO_SPEC = ToolSpec(
    name="fan-auto",
    title="Restore automatic (temp-based) fan control",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("target_temp", "int", description="Target temperature (C)"),
    ),
    description=(
        "Restore temperature-based automatic fan control on stock/BraiinsOS/VNish. "
        "DCENT_OS AM2/XIL is refused by design."
    ),
    category="tuning",
    applies_to_firmware=("stock", "braiinsos", "vnish"),
)


async def _run_fan_auto(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        fan_action="auto",
        target_temp=args.get("target_temp"),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_fan.run_auto, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "fan_command_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would restore auto fan" if plan_only
            else f"Auto fan command sent to {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# tune-get / tune-profile / tune-set / tune-profiles
# ---------------------------------------------------------------------------


_TUNE_GET_SPEC = ToolSpec(
    name="tune-get",
    title="Read current frequency / voltage",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description="Read live frequency and voltage settings (read-only).",
    category="tuning",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_tune_get(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        tune_action="get",
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_tune.run_get, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_tuning",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would read frequency/voltage" if plan_only
            else "Tune status read"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


_TUNE_PROFILE_SPEC = ToolSpec(
    name="tune-profile",
    title="Apply a tuning profile (silent/eco/stock/turbo)",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("profile", "choice", required=True, choices=("silent", "eco", "stock", "turbo"),
                description="Tuning profile"),
        ArgSpec("restart", "bool", default=False, description="Restart mining daemon"),
    ),
    description="Apply a preset frequency/voltage profile.",
    category="tuning",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_tune_profile(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        tune_action="profile",
        profile=args.get("profile"),
        restart=bool(args.get("restart", False)),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_tune.run_profile, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "tune_command_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"Plan: would apply '{args.get('profile', '')}' profile" if plan_only
            else f"Profile applied across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


_TUNE_SET_SPEC = ToolSpec(
    name="tune-set",
    title="Set custom frequency / voltage",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("freq", "str", description="Frequency (MHz for most models)"),
        ArgSpec("voltage", "str", description="Voltage (format varies by model)"),
        ArgSpec("restart", "bool", default=False, description="Restart mining daemon"),
    ),
    description="Set custom frequency and/or voltage.",
    category="tuning",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_tune_set(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        tune_action="set",
        freq=args.get("freq"),
        voltage=args.get("voltage"),
        restart=bool(args.get("restart", False)),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_tune.run_set, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "tune_command_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would write custom tune" if plan_only
            else f"Custom tune applied across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


_TUNE_PROFILES_SPEC = ToolSpec(
    name="tune-profiles",
    title="List available tuning profiles for a model",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(ArgSpec("model", "str", default="s9", description="Miner model"),),
    description="Local-only profile catalog. Does not contact any miner.",
    category="tuning",
    applies_to_firmware=(),  # local catalog — no target, applies to all
)


async def _run_tune_profiles(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        tune_action="profiles",
        model=args.get("model", "s9"),
    )
    captured = await call_cli_handler(cli_tune.run_list_profiles, ns, on_log=on_log)
    rows = parse_json_results(captured)
    return make_result(
        ok=True,
        proof_ladder_state="local_artifact_only",
        proof_scope="not_target_contacted",
        summary=f"Listed profiles for {args.get('model', 's9')}",
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[],
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_FAN_GET_SPEC, _run_fan_get),
    ToolEntry(_FAN_SET_SPEC, _run_fan_set),
    ToolEntry(_FAN_AUTO_SPEC, _run_fan_auto),
    ToolEntry(_TUNE_GET_SPEC, _run_tune_get),
    ToolEntry(_TUNE_PROFILE_SPEC, _run_tune_profile),
    ToolEntry(_TUNE_SET_SPEC, _run_tune_set),
    ToolEntry(_TUNE_PROFILES_SPEC, _run_tune_profiles),
]
