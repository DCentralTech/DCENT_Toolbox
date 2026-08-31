# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unlock/unlock wrappers: flash, unlock, execute, password.

Firmware-filter rationale (wave 5b):
- ``unlock`` is the Bitmain signature-bypass cascade — pre-July and
  post-July 2019 web upload unlocks. Only meaningful against
  ``stock`` Bitmain and (in some VNish locked builds) ``vnish``.
- ``flash`` here is the web-upload path; BitAxe USB flashing has its
  own dedicated entry (``axe-flash-usb``). Limit to ``stock`` + ``vnish``.
- ``execute`` is the arbitrary-payload upload unlock — Bitmain stock
  upgrade CGI. ``stock`` + ``vnish`` (post-unlock VNish still exposes
  the upgrade CGI).
- ``password`` (credential test/recovery) is universally applicable —
  every backend has an SSH or HTTP login layer. Empty tuple.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from dcent_toolbox.cli.commands import (
    execute as cli_execute,
    flash as cli_flash,
    password as cli_password,
    unlock as cli_unlock,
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
# flash
# ---------------------------------------------------------------------------


_FLASH_SPEC = ToolSpec(
    name="flash",
    title="Flash firmware via miner web upload",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec(
            "firmware",
            "path",
            required=True,
            description="Web upgrade package (.tar.gz/.tgz/.tar)",
        ),
    ),
    description="Flash firmware through the miner web upgrade endpoint. Upload acceptance is not boot proof.",
    category="unlock",
    applies_to_firmware=("stock", "vnish"),
)


async def _run_flash(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        firmware=args.get("firmware"),
        serial=None,
        list_ports=False,
        baud=460800,
        erase=False,
        reset=False,
        partition_table=None,
        yes=bool(args.get("yes", False)),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_flash.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "upload_accepted",
        fallback_scope="local_artifact_only" if plan_only else "execution_attempted_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would flash firmware" if plan_only
            else f"Flash attempted across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=list(targets),
    )


_FLASH_USB_SPEC = ToolSpec(
    name="flash-usb",
    title="Flash ESP32 firmware over USB serial",
    risk="destructive",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("serial", "str", required=True, description="USB serial port (e.g. COM3)"),
        ArgSpec("firmware", "path", required=True, description="ESP32 .bin or .elf image"),
        ArgSpec("baud", "int", default=460800, description="USB serial baud rate"),
        ArgSpec("erase", "bool", default=False, description="Erase entire flash before writing"),
        ArgSpec("reset", "bool", default=False, description="Hard reset device after writing"),
        ArgSpec("partition_table", "path", description="Custom partitions.csv"),
    ),
    description="Targetless USB serial flash path for ESP32 devices. Image-written is not boot proof.",
    category="unlock",
    applies_to_firmware=("bitaxe",),
)


async def _run_flash_usb(*, targets, args, plan_only, on_log):
    port = str(args.get("serial") or "").strip()
    if not port:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="flash-usb requires a USB serial port",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing serial",
        )
    emit_safeguard_warning([port], "destructive", on_log)
    ns = build_namespace(
        targets=[],
        firmware=args.get("firmware"),
        serial=port,
        list_ports=False,
        baud=int(args.get("baud", 460800)),
        erase=bool(args.get("erase", False)),
        reset=bool(args.get("reset", False)),
        partition_table=args.get("partition_table"),
        yes=bool(args.get("yes", False)),
        dry_run=plan_only,
        output_format="json",
    )
    captured = await call_cli_handler(cli_flash.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "image_written",
        fallback_scope="local_artifact_only" if plan_only else "local_usb_flash_attempted",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            f"Plan: would USB flash {args.get('firmware')} on {port}"
            if plan_only else f"USB flash attempt finished on {port}"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=[port],
    )


_FLASH_LIST_PORTS_SPEC = ToolSpec(
    name="flash-list-ports",
    title="List ESP32 USB serial ports",
    risk="read",
    requires_target=False,
    supports_bulk=False,
    has_plan_mode=False,
    args=(),
    description="List connected ESP32/USB-serial devices for flash-usb.",
    category="unlock",
    applies_to_firmware=(),
)


async def _run_flash_list_ports(*, targets, args, plan_only, on_log):
    try:
        from dcent_toolbox.transport.esptool_flash import list_esp_devices
    except ImportError as exc:
        return make_result(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="not_target_contacted",
            summary="pyserial/esptool support is not installed",
            rows=[],
            raw_output=str(exc),
            device_contact="none",
            targets=[],
            error=str(exc),
        )
    rows = list_esp_devices()
    for row in rows:
        if on_log:
            on_log(f"[flash-list-ports] {row.get('port')} {row.get('description', '')}".rstrip())
    return make_result(
        ok=True,
        proof_ladder_state="usb_ports_observed" if rows else "usb_ports_empty",
        proof_scope="local_usb_observed",
        summary=f"{len(rows)} ESP32 USB device(s) observed",
        rows=rows,
        raw_output="",
        device_contact="none",
        targets=[],
    )


# ---------------------------------------------------------------------------
# unlock
# ---------------------------------------------------------------------------


_UNLOCK_SPEC = ToolSpec(
    name="unlock",
    title="Run unlock cascade (signature bypass + SSH enable)",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("method", "choice", default="auto",
                choices=("auto", "pre-july", "july2019", "config-restore", "ping", "hostname"),
                description="Bypass method"),
    ),
    description="Run a 5-method bypass cascade against stock Bitmain miners.",
    category="unlock",
    applies_to_firmware=("stock", "vnish"),
)


async def _run_unlock(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        method=args.get("method", "auto"),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_unlock.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "ssh_enabled_via_unlock",
        fallback_scope="not_target_contacted" if plan_only else "execution_attempted_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would attempt unlock cascade" if plan_only
            else f"Unlock attempted across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# execute
# ---------------------------------------------------------------------------


_EXECUTE_SPEC = ToolSpec(
    name="execute",
    title="Upload and execute a script via web upload",
    risk="destructive",
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("script", "path", required=True, description="Local script file"),
    ),
    description="Upload a script as a tar.gz payload to the stock upgrade CGI for root exec.",
    category="unlock",
    applies_to_firmware=("stock", "vnish"),
)


async def _run_execute(*, targets, args, plan_only, on_log):
    emit_safeguard_warning(targets, "destructive", on_log)
    ns = build_namespace(
        targets=list(targets),
        script=args.get("script"),
        dry_run=plan_only,
        yes=bool(args.get("yes", False)),
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_execute.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "payload_uploaded",
        fallback_scope="not_target_contacted" if plan_only else "execution_attempted_only",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would upload+execute script" if plan_only
            else f"Script execute attempted across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "destructive",
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# password
# ---------------------------------------------------------------------------


_PASSWORD_SPEC = ToolSpec(
    name="password",
    title="Test/recover miner credentials",
    risk="write",  # not destructive but does contact targets actively
    requires_target=True,
    supports_bulk=True,
    has_plan_mode=True,
    args=(
        ArgSpec("extra", "str", description="Extra password to try (comma-separated)"),
        ArgSpec("ssh_only", "bool", default=False, description="Test SSH credentials only"),
        ArgSpec("http_only", "bool", default=False, description="Test HTTP credentials only"),
    ),
    description="Test default and operator-supplied credentials against SSH and HTTP.",
    category="unlock",
    # Credential testing is universally meaningful — every firmware has
    # either SSH or HTTP login. Empty tuple = applies to all.
    applies_to_firmware=(),
)


async def _run_password(*, targets, args, plan_only, on_log):
    raw_extra = args.get("extra")
    extras: list[str]
    if isinstance(raw_extra, list):
        extras = list(raw_extra)
    elif isinstance(raw_extra, str) and raw_extra:
        extras = [e.strip() for e in raw_extra.split(",") if e.strip()]
    else:
        extras = []
    ns = build_namespace(
        targets=list(targets),
        extra=extras,
        ssh_only=bool(args.get("ssh_only", False)),
        http_only=bool(args.get("http_only", False)),
        dry_run=plan_only,
        password=args.get("password"),
    )
    captured = await call_cli_handler(cli_password.run, ns, on_log=on_log)
    rows = parse_json_results(captured)
    state, scope, ok = derive_states(
        rows,
        fallback_state="dry_run_ready" if plan_only else "credentials_observed",
        fallback_scope="not_target_contacted" if plan_only else "target_observed_credentials_recovered",
    )
    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=(
            "Plan: would test credentials" if plan_only
            else f"Credentials tested across {len(targets)} target(s)"
        ),
        rows=rows,
        raw_output=captured,
        device_contact="none" if plan_only else "read",
        targets=list(targets),
    )


ENTRIES: list[ToolEntry] = [
    ToolEntry(_FLASH_SPEC, _run_flash),
    ToolEntry(_FLASH_USB_SPEC, _run_flash_usb),
    ToolEntry(_FLASH_LIST_PORTS_SPEC, _run_flash_list_ports),
    ToolEntry(_UNLOCK_SPEC, _run_unlock),
    ToolEntry(_EXECUTE_SPEC, _run_execute),
    ToolEntry(_PASSWORD_SPEC, _run_password),
]
