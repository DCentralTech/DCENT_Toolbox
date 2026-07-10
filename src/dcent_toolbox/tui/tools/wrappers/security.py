# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Security wrappers: audit, clean, harden.

Firmware-filter rationale (wave 5b):
- ``audit`` enumerates VNish-specific findings (devfee, phone-home,
  blacklist, SSH backdoor) but also runs a firmware-only mode that
  inspects a tarball on disk. For live targets it's effectively
  Bitmain-family because the audit checks are about Bitmain Antminer
  firmware shape. Limit to the Bitmain family.
- clean removes VNish surveillance specifically (per the project docs
  "Exploit Capabilities Summary"). VNish ONLY — running on stock or
  BraiinsOS or DCENT_OS finds nothing to clean and confuses operators.
- ``harden`` is generic security lockdown (password change, firewall,
  telemetry off). Works across the Bitmain family. BitAxe / WhatsMiner
  have their own auth surfaces; not yet wired.
"""

from __future__ import annotations

from dcent_toolbox.cli.commands import (
    audit as cli_audit,
    clean as cli_clean,
    harden as cli_harden,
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
# audit
# ---------------------------------------------------------------------------


_AUDIT_SPEC = ToolSpec(
    name="audit",
    title="Live security audit (VNish backdoors, devfee, phone-home)",
    risk="read",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(),
    description="Read-only audit detects DCENT-2026-001..011 findings.",
    category="security",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_audit(*, targets, args, plan_only, on_log):
    ns = build_namespace(
        targets=list(targets),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_audit.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "clean",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_clean",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would run security audit" if plan_only
            else f"Audit finished across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


_AUDIT_FIRMWARE_SPEC = ToolSpec(
    name="audit-firmware",
    title="Audit local firmware artifact",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "firmware_path",
            "path",
            required=True,
            description="Firmware tarball/rootfs path to audit",
        ),
    ),
    description="Targetless firmware/rootfs audit for DCENT-2026 findings. No miner contact.",
    category="security",
    applies_to_firmware=(),
)


async def _run_audit_firmware(*, targets, args, plan_only, on_log):
    fw_path = args.get("firmware_path")
    if not fw_path:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="audit-firmware requires a firmware path",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing firmware_path",
        )
    ns = build_namespace(
        targets=["firmware", str(fw_path)],
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_audit.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "artifact_audited",
        fallback_scope="not_target_contacted" if plan_only else "local_artifact_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would audit firmware artifact" if plan_only
            else f"Firmware audit finished for {fw_path}"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none",
        targets=[str(fw_path)],
    )


# ---------------------------------------------------------------------------
# clean
# ---------------------------------------------------------------------------


_CLEAN_SPEC = ToolSpec(
    name="clean",
    title="Remove VNish backdoors and phone-home",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("no_backdoor", "bool", default=False, description="Skip SSH backdoor removal"),
        ArgSpec("no_phone_home", "bool", default=False, description="Skip monitor-ipsig removal"),
        ArgSpec("no_blacklist", "bool", default=False, description="Skip blacklist clear"),
        ArgSpec("no_devfee", "bool", default=False, description="Skip devfee block"),
        ArgSpec("set_password", "secret", description="Set a new root password", sensitive=True),
    ),
    description="Remove VNish backdoors and surveillance. Persistence across reboot is not verified.",
    category="security",
    # VNish-only per the project docs "Exploit Capabilities Summary".
    applies_to_firmware=("vnish",),
)


async def _run_clean(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        no_backdoor=bool(args.get("no_backdoor", False)),
        no_phone_home=bool(args.get("no_phone_home", False)),
        no_blacklist=bool(args.get("no_blacklist", False)),
        no_devfee=bool(args.get("no_devfee", False)),
        set_password=args.get("set_password"),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_clean.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_modified",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would clean VNish surveillance" if plan_only
            else f"Clean attempted across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# harden
# ---------------------------------------------------------------------------


_HARDEN_SPEC = ToolSpec(
    name="harden",
    title="Security lockdown (passwords, firewall, telemetry)",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("new_password", "secret", description="Set a specific root password", sensitive=True),
        ArgSpec("no_password_change", "bool", default=False, description="Skip password change"),
        ArgSpec("no_firewall", "bool", default=False, description="Skip firewall rules"),
        ArgSpec("no_telemetry", "bool", default=False, description="Skip telemetry disabling"),
    ),
    description="Apply hardening: change passwords, install firewall, disable telemetry.",
    category="security",
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_harden(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        new_password=args.get("new_password"),
        no_password_change=bool(args.get("no_password_change", False)),
        no_firewall=bool(args.get("no_firewall", False)),
        no_telemetry=bool(args.get("no_telemetry", False)),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_harden.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "completed",
        fallback_scope="not_target_contacted" if plan_only else "target_modified",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would harden miner" if plan_only
            else f"Harden attempted across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=list(targets),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_AUDIT_SPEC, _run_audit),
    ToolEntry(_AUDIT_FIRMWARE_SPEC, _run_audit_firmware),
    ToolEntry(_CLEAN_SPEC, _run_clean),
    ToolEntry(_HARDEN_SPEC, _run_harden),
]
