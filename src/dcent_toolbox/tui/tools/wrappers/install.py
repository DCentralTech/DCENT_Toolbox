# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Install wrapper.

The CLI ``install`` command is large (~2200 lines) and supports many
routes: stock S9 two-reboot, VNish-on-stock, BraiinsOS UBI replace, A/B
sysupgrade, runtime-only, stock-Amlogic rootfs-window lab. The locked
contract here keeps a single ToolSpec ``install`` entry and lets the
operator drive the route via args (``runtime_only``, ``revert_to_stock``,
``artifact_dir``, etc.). The lab-only stock-Amlogic rootfs-window route
remains gated by the same flags the CLI already enforces — we don't try
to bypass any of that.

Firmware-filter rationale (wave 5b):
- ``install`` is the DCENT_OS NAND-flash pipeline. Source firmware is
  Bitmain Antminer-family (stock / BraiinsOS / VNish / DCENT_OS /
  LuxOS); BitAxe uses the dedicated ``install-dcentaxe-wizard`` /
  ``axe-flash-usb`` / ``axe-ota`` entries.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import install as cli_install

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    build_namespace,
    call_cli_handler,
    derive_states,
    emit_safeguard_warning,
    make_result,
    parse_envelope_and_rows,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


_INSTALL_SPEC = ToolSpec(
    name="install",
    title="Install DCENT_OS via SSH NAND flash",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("firmware", "path", description="Firmware package (.dcent / dir / squashfs)"),
        ArgSpec("release_board_target", "str", description="Exact board for a published release folder"),
        ArgSpec("first_install_capsule", "path", description="Signed AM2 first-install capsule"),
        ArgSpec("recovery_image", "path", description="Recovery image for first install"),
        ArgSpec("recovery_sha256", "str", description="Published recovery image SHA256"),
        ArgSpec("install_config", "path", description="Mining configuration for first install"),
        ArgSpec("known_hosts", "path", description="Pinned SSH host keys"),
        ArgSpec("identity_file", "path", description="SSH private key"),
        ArgSpec("install_session", "path", description="Optional retained first-install session path"),
        ArgSpec("runtime_binary", "path", description="dcentrald binary for runtime-only"),
        ArgSpec("runtime_only", "bool", default=False,
                description="Force runtime-only validation mode"),
        ArgSpec("runtime_config", "path", description="Local config for runtime-only"),
        ArgSpec("artifact_dir", "path", description="Lab artifact/evidence directory"),
        ArgSpec("source", "choice",
                choices=("auto", "braiinsos", "vnish", "stock", "dcentos"),
                default="auto", description="Source firmware type"),
        ArgSpec("accept_risk", "bool", default=False, description="Acknowledge the reviewed install risk"),
        ArgSpec("assume_origin", "choice", choices=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
                description="Confirm an uncertain origin for one target"),
        ArgSpec("skip_backup", "bool", default=False, description="Skip config backup"),
        ArgSpec("revert_to_stock", "bool", default=False,
                description="Revert DCENT_OS/LuxOS target to stock"),
        ArgSpec("skip_confirm", "bool", default=False,
                description="Skip interactive confirm for revert"),
        ArgSpec("braiins_package", "path", description="BraiinsOS SSH package"),
        ArgSpec("accept_degraded_hardware", "bool", default=False,
                description="Override fw=0x86 / EEPROM preflight (lab only)"),
        ArgSpec("accept_retired_target", "bool", default=False,
                description="Override retired-unit gate (lab only)"),
        ArgSpec("accept_vendor_warnings", "bool", default=False,
                description="Override HIGH vendor IOC findings"),
        ArgSpec("audit_live", "bool", default=False,
                description="Run live SSH audit before install"),
        ArgSpec("circuit_profile", "str", description="Circuit profile (e.g. 120v-15a)"),
        ArgSpec("circuit_volts", "int", description="Circuit voltage"),
        ArgSpec("circuit_amps", "int", description="Breaker amperage"),
        ArgSpec("circuit_derate", "float", description="NEC derate factor"),
        ArgSpec("accept_breaker_risk", "bool", default=False,
                description="Override circuit-profile gate (lab only)"),
        ArgSpec("accept_sku_psu_mismatch", "bool", default=False,
                description="Override SKU x PSU compatibility gate"),
        ArgSpec("install_concurrency", "int", default=1,
                description="Max parallel installs (default 1)"),
        ArgSpec("confirm_non_fan_install", "bool", default=False,
                description="Required for exact lab unit when install is not a fan diagnostic"),
        ArgSpec("revert_timeout", "int", default=300,
                description="Seconds to wait for stock UI"),
        ArgSpec("revert_poll_interval", "float", default=5.0,
                description="Poll interval seconds"),
    ),
    description=(
        "SSH NAND flash pipeline. Routes auto-select; lab-only routes "
        "need explicit args. Plan mode must surface dry_run_ready / "
        "confirmation_required before any --yes execution; verify-mining "
        "is the terminal proof, not upload acceptance."
    ),
    category="install",
    is_dcent_os_install=True,
    applies_to_firmware=("stock", "braiinsos", "vnish", "dcentos", "luxos"),
)


async def _run_install(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        firmware=args.get("firmware"),
        release_board_target=args.get("release_board_target"),
        first_install_capsule=args.get("first_install_capsule"),
        recovery_image=args.get("recovery_image"),
        recovery_sha256=args.get("recovery_sha256"),
        install_config=args.get("install_config"),
        known_hosts=args.get("known_hosts"),
        identity_file=args.get("identity_file"),
        install_session=args.get("install_session"),
        runtime_binary=args.get("runtime_binary"),
        runtime_only=bool(args.get("runtime_only", False)),
        runtime_config=args.get("runtime_config"),
        artifact_dir=args.get("artifact_dir"),
        source=args.get("source", "auto"),
        accept_risk=args.get("accept_risk") is True,
        reviewed_risks=args.get("reviewed_risks"),
        reviewed_origin=args.get("reviewed_origin"),
        reviewed_plans=args.get("reviewed_plans"),
        assume_origin=args.get("assume_origin"),
        skip_backup=bool(args.get("skip_backup", False)),
        revert_to_stock=bool(args.get("revert_to_stock", False)),
        skip_confirm=bool(args.get("skip_confirm", False)),
        revert_timeout=int(args.get("revert_timeout", 300)),
        revert_poll_interval=float(args.get("revert_poll_interval", 5.0)),
        nano3s_grants=dict(args.get("nano3s_grants") or {}),
        dry_run=plan_only,
        yes=args.get("yes") is True,
        install_concurrency=int(args.get("install_concurrency", 1)),
        confirm_non_fan_install=bool(args.get("confirm_non_fan_install", False)),
        braiins_package=args.get("braiins_package"),
        accept_degraded_hardware=bool(args.get("accept_degraded_hardware", False)),
        accept_retired_target=bool(args.get("accept_retired_target", False)),
        accept_vendor_warnings=bool(args.get("accept_vendor_warnings", False)),
        audit_live=bool(args.get("audit_live", False)),
        circuit_profile=args.get("circuit_profile"),
        circuit_volts=args.get("circuit_volts"),
        circuit_amps=args.get("circuit_amps"),
        circuit_derate=args.get("circuit_derate"),
        accept_breaker_risk=bool(args.get("accept_breaker_risk", False)),
        accept_sku_psu_mismatch=bool(args.get("accept_sku_psu_mismatch", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_install.run, ns, on_log=on_log)
    envelope, rows = parse_envelope_and_rows(captured)
    # A2d-3: the CLI confirmation/blocked envelope carries its per-target state in
    # 'plans'/'errors', which _extract_rows doesn't scan — so a no-op
    # confirmation_required result used to fall through to the hardcoded
    # 'upload_accepted' / 'destructive' labels. Recover those rows, and pass the
    # envelope so the real proof state surfaces.
    if plan_only and isinstance(envelope.get("plans"), list) and envelope["plans"]:
        rows = [row for row in envelope["plans"] if isinstance(row, dict)]
    if not rows:
        for key in ("plans", "errors"):
            value = envelope.get(key)
            if isinstance(value, list):
                rows = [v for v in value if isinstance(v, dict)]
                if rows:
                    break
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "upload_accepted",
        fallback_scope="not_target_contacted" if plan_only else "execution_attempted_only",
        envelope=envelope,
    )
    if envelope.get("success") is False:
        ok = False
    # A2d-3: device_contact + summary must reflect the ACTUAL state. A plan, a
    # confirmation_required no-op, or an un-contacted/blocked result performed NO
    # destructive write — only a real execute past upload should read destructive.
    not_contacted_states = {
        "dry_run_ready", "confirmation_required", "not_started", "not_target_contacted",
    }
    if plan_only or state in not_contacted_states or scope == "not_target_contacted":
        device_contact = "none"
    elif scope == "management_reachable_only":
        device_contact = "read"
    else:
        device_contact = "destructive"
    if plan_only:
        summary = "Plan: would run install pipeline"
    elif device_contact == "destructive":
        summary = f"Install attempted across {len(targets)} target(s)"
    else:
        summary = f"Install not executed (state={state}); no destructive write performed"
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=rows,
        raw_output=captured,
        device_contact=device_contact,
        targets=list(targets),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_INSTALL_SPEC, _run_install),
]
