# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Core management wrappers: scan, detect, info, pools-get/set, config-get/set, reboot.

Firmware-filter rationale (wave 5b):
- ``scan`` and ``detect`` apply to every firmware (and ``scan`` doesn't
  even need a target). Empty tuple = applies to all.
- ``info`` works on every firmware family with a known backend
  (stock / BraiinsOS / VNish / DCENT_OS / LuxOS / WhatsMiner / Avalon /
  BitAxe). Empty tuple = applies to all so it stays universally
  discoverable; the backend layer surfaces a clean error if a backend
  is missing.
- ``pools-get`` / ``pools-set`` / ``config-get`` / ``config-set`` /
  ``reboot`` are wired through the Bitmain Antminer backends today
  (stock / BraiinsOS / VNish / DCENT_OS / LuxOS). BitAxe / WhatsMiner
  pools/config are handled by separate vendor commands. Limit to the
  Bitmain family until those vendor wires land.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    config as cli_config,
    detect as cli_detect,
    info as cli_info,
    pools as cli_pools,
    reboot as cli_reboot,
    scan as cli_scan,
)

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
# scan
# ---------------------------------------------------------------------------


# Wave-5b: shared firmware-family tuples — single source of truth so a
# refactor doesn't drift across wrappers.
_BITMAIN_FAMILY: tuple[str, ...] = (
    "stock", "braiinsos", "vnish", "dcentos", "luxos",
)


_SCAN_SPEC = ToolSpec(
    name="scan",
    title="Scan network for miners",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("range", "cidr", required=False, default="",
                description="Optional CIDR presence fallback. Empty = neighbour-first."),
        ArgSpec("timeout", "float", default=1.0, description="Per-port timeout (s)"),
        ArgSpec("concurrency", "int", default=50, description="Concurrent scan slots"),
        ArgSpec("no_identify", "bool", default=False, description="Skip firmware fingerprint"),
    ),
    description="Discover miners on a CIDR/range by probing TCP/22, 80, 4028.",
    category="core",
    applies_to_firmware=(),  # all firmwares (and target-less)
)


async def _run_scan(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    range_spec = args.get("range", "") or (targets[0] if targets else "")
    ns = build_namespace(
        range=range_spec,
        timeout=float(args.get("timeout", 1.0)),
        concurrency=int(args.get("concurrency", 50)),
        no_identify=bool(args.get("no_identify", False)),
        dry_run=plan_only,
    )
    captured = await call_cli_handler(cli_scan.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, _ = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "scan_completed",
        fallback_scope="not_target_contacted" if plan_only else "network_observed",
    )
    # Scan envelope wraps results in {"scan_state", "proof_scope", "results"}.
    # parse_json_results gets the list; we can also pull top-level scope.
    ok = not any(r.get("success") is False for r in rows) and bool(captured.strip())
    summary = (
        f"Plan: would scan {range_spec}" if plan_only
        else f"Scanned {range_spec}; {len(rows)} miner(s) observed"
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=[range_spec],
    )


# ---------------------------------------------------------------------------
# detect
# ---------------------------------------------------------------------------


_DETECT_SPEC = ToolSpec(
    name="detect",
    title="Identify miner firmware",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description="HTTP/SSH fingerprint identifies stock / VNish / BraiinsOS / DCENT_OS / LuxOS / BitAxe.",
    category="core",
    applies_to_firmware=(),  # all firmwares — detection is the discovery step
)


async def _run_detect(*, targets, args, plan_only, on_log):
    ns = build_namespace(targets=list(targets), dry_run=plan_only)
    captured = await call_cli_handler(cli_detect.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "firmware_detected",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_firmware_detected",
    )
    summary = (
        "Plan: would fingerprint firmware" if plan_only
        else f"Detection completed across {len(targets)} target(s)"
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------


_INFO_SPEC = ToolSpec(
    name="info",
    title="Show miner info, status, and pools",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description="Read-only backend snapshot: hashrate, temps, fans, uptime, pool config.",
    category="core",
    # All backends ship an info path (stock / BraiinsOS / VNish / DCENT_OS
    # / LuxOS / WhatsMiner / Avalon stock / BitAxe). Empty tuple = all.
    applies_to_firmware=(),
)


async def _run_info(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_info.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "info_collected",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_info_collected",
    )
    summary = (
        "Plan: would read info/status/pools" if plan_only
        else f"Info read across {len(targets)} target(s)"
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# pools-get
# ---------------------------------------------------------------------------


_POOLS_GET_SPEC = ToolSpec(
    name="pools-get",
    title="Read pool configuration",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description=(
        "Read the current pool configuration for the given target(s). "
        "Plan mode does not SSH."
    ),
    category="core",
    applies_to_firmware=_BITMAIN_FAMILY,
)


async def _run_pools_get(*, targets, args, plan_only, on_log):
    if plan_only:
        targets_list = list(targets)
        if on_log:
            on_log(
                f"Plan: would read pools on {len(targets_list)} target(s)"
            )
        return make_result(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary="Plan: would read pool configuration (no SSH)",
            rows=[
                {
                    "ip": ip,
                    "success": True,
                    "detail": "would read pools",
                    "pools": [],
                }
                for ip in targets_list
            ],
            raw_output="",
            device_contact="none",
            targets=targets_list,
        )
    ns = build_namespace(
        targets=list(targets),
        pools_action="get",
        dry_run=False,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_pools.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="completed",
        fallback_scope="target_observed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"Pools read across {len(targets)} target(s)",
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# pools-set
# ---------------------------------------------------------------------------


_POOLS_SET_SPEC = ToolSpec(
    name="pools-set",
    title="Write pool configuration",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("url", "str", required=True, description="Primary pool URL (stratum+tcp://...)"),
        ArgSpec("worker", "str", required=True, description="Worker name"),
        ArgSpec("pool_pass", "secret", default="x", description="Pool password", sensitive=True),
        ArgSpec("url2", "str", description="Backup pool URL"),
        ArgSpec("worker2", "str", description="Backup worker name"),
    ),
    description="Write new pool config. Active mining proof is outside this command's scope.",
    category="core",
    applies_to_firmware=_BITMAIN_FAMILY,
)


async def _run_pools_set(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        pools_action="set",
        url=args.get("url"),
        worker=args.get("worker"),
        pool_pass=args.get("pool_pass", "x"),
        url2=args.get("url2"),
        worker2=args.get("worker2"),
        yes=bool(args.get("yes", False)),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_pools.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "config_write_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would write pool config" if plan_only
            else f"Pool config write attempted across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# config-get / config-set
# ---------------------------------------------------------------------------


_CONFIG_GET_SPEC = ToolSpec(
    name="config-get",
    title="Read a config value",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=False,
    args=(ArgSpec("key", "str", required=True, description="Config key to read"),),
    description="Read an arbitrary config key from the miner backend.",
    category="core",
    applies_to_firmware=_BITMAIN_FAMILY,
)


async def _run_config_get(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        config_action="get",
        key=args.get("key"),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_config.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="completed",
        fallback_scope="target_observed",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=f"Config key '{args.get('key', '')}' read",
        rows=rows,
        raw_output=captured,
        device_contact="read",
        targets=list(targets),
    )


_CONFIG_SET_SPEC = ToolSpec(
    name="config-set",
    title="Write a config value",
    risk="write",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("key", "str", required=True, description="Config key"),
        ArgSpec("value", "str", required=True, description="New value"),
    ),
    description="Write a single config key to the miner backend.",
    category="core",
    applies_to_firmware=_BITMAIN_FAMILY,
)


async def _run_config_set(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "write", on_log)
    ns = build_namespace(
        targets=list(targets),
        config_action="set",
        key=args.get("key"),
        value=args.get("value"),
        yes=bool(args.get("yes", False)),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_config.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "config_written",
        fallback_scope="not_target_contacted" if plan_only else "config_write_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"Plan: would write {args.get('key', '?')}" if plan_only
            else f"Config write attempted on {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "write",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# reboot
# ---------------------------------------------------------------------------


_REBOOT_SPEC = ToolSpec(
    name="reboot",
    title="Reboot miners",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    description="Send a reboot command via the firmware-appropriate backend.",
    category="core",
    applies_to_firmware=_BITMAIN_FAMILY,
)


async def _run_reboot(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_reboot.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "command_sent",
        fallback_scope="not_target_contacted" if plan_only else "reboot_command_acknowledged",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would send reboot command" if plan_only
            else f"Reboot command sent to {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=list(targets),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_SCAN_SPEC, _run_scan),
    ToolEntry(_DETECT_SPEC, _run_detect),
    ToolEntry(_INFO_SPEC, _run_info),
    ToolEntry(_POOLS_GET_SPEC, _run_pools_get),
    ToolEntry(_POOLS_SET_SPEC, _run_pools_set),
    ToolEntry(_CONFIG_GET_SPEC, _run_config_get),
    ToolEntry(_CONFIG_SET_SPEC, _run_config_set),
    ToolEntry(_REBOOT_SPEC, _run_reboot),
]
