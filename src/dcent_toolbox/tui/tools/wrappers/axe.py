# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""DCENT_axe (BitAxe-class ESP32-S3) install wrappers.

Firmware-filter rationale (wave 5b):
- ``axe-flash-usb`` requires a USB serial port (not a network target),
  but in the TUI DeviceActionMenu it's reachable from a BitAxe row —
  surface it only on ``bitaxe``.
- ``axe-ota`` is OTA against AxeOS / DCENT_axe HTTP API at
  ``/api/system/OTA``. BitAxe firmwares only.

Two tools live here:

* ``axe-flash-usb`` — USB-serial first-flash for fresh ESP32-S3 hardware.
  Delegates to :mod:`dcent_toolbox.transport.esptool_flash`, which prefers
  ``espflash`` and falls back to ``esptool`` while preserving manifest-derived
  offsets. Discovers ports via ``serial.tools.list_ports`` filtered to known
  ESP32 USB VID/PIDs (Espressif native USB CDC ``303a:1001``, CP210x
  ``10c4:ea60``, CH340 ``1a86:7523``, plus the broader set surfaced by the
  shared transport).

* ``axe-ota`` — OTA over network for BitAxes already running AxeOS or
  DCENT_axe firmware. Wraps the existing
  :func:`dcent_toolbox.transport.ota.ota_update_detailed` +
  :func:`wait_for_reboot_detailed` pair and surfaces the OTA proof-ladder
  vocabulary verbatim (``accepted`` / ``rejected`` /
  ``failed_before_upload`` / ``unknown_after_upload`` /
  ``device_online_after_upload`` / ``expected_version_observed``).

Both wrappers run inside the existing TUI tool bridge, so they reuse
:class:`ToolResult` / :func:`make_result` and never invent fresh
proof-ladder vocabulary.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Optional

from dcent_toolbox.tui.tools import ArgSpec, ToolResult, ToolSpec
from dcent_toolbox.tui.tools._invoke import (
    emit_safeguard_warning,
    make_result,
)
from dcent_toolbox.tui.tools.wrappers import ToolEntry


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------


# Known ESP32 USB VID/PID pairs. Mirrors the broader set in
# ``transport/esptool_flash.py`` so callers get the same coverage from the
# TUI bridge as from the CLI's flash path. The task brief calls out the
# three primary pairs explicitly (Espressif native USB CDC + CP210x +
# CH340); we keep the broader FTDI / CH9102 / ESP32-S2 OTG pairs too
# because BitAxe builds in the wild use all of them.
_ESP_USB_IDS: tuple[tuple[int, int], ...] = (
    (0x303A, 0x1001),  # Espressif native USB JTAG/serial debug
    (0x303A, 0x0002),  # Espressif ESP32-S2/S3 USB-OTG
    (0x10C4, 0xEA60),  # Silicon Labs CP2102 / CP210x
    (0x1A86, 0x7523),  # WCH CH340
    (0x1A86, 0x55D4),  # WCH CH9102
    (0x0403, 0x6001),  # FTDI FT232R
    (0x0403, 0x6015),  # FTDI FT231X
)


def discover_esp_ports() -> list[dict[str, str]]:
    """Return a list of detected ESP32 USB serial ports.

    Each entry has ``port``, ``description``, ``vid``, ``pid``,
    ``serial``. Returns ``[]`` if pyserial isn't installed (the ``[esp]``
    extra is optional) or if no matching port is found.
    """
    try:
        import serial.tools.list_ports  # type: ignore
    except ImportError:
        return []

    import platform as _platform

    is_macos = _platform.system() == "Darwin"
    out: list[dict[str, str]] = []
    for port_info in serial.tools.list_ports.comports():
        vid = port_info.vid
        pid = port_info.pid
        if vid is None or pid is None:
            continue
        if (vid, pid) not in _ESP_USB_IDS:
            continue
        # On macOS, skip /dev/tty.* duplicates (use /dev/cu.* for flashing).
        if is_macos and str(port_info.device).startswith("/dev/tty."):
            continue
        out.append(
            {
                "port": port_info.device,
                "description": port_info.description or "",
                "vid": f"0x{vid:04X}",
                "pid": f"0x{pid:04X}",
                "serial": port_info.serial_number or "",
            }
        )
    return out


def _rail_warning(path, role, device, args, info=None, payload_digest=None):
    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash
    gate = validate_dcentaxe_esp_flash(path, required_payload_name=role)
    if role == "factory" and payload_digest and gate.manifest_verified:
        if gate.manifest.factory_payload["sha256"] != payload_digest:
            raise ValueError("Factory payload changed while validating")
    return electrical_warning(gate, role, device, image=path, payload_digest=payload_digest,
                              accepted=args.get("accept_ds4432u_risk", ()),
                              runtime_target=(info or {}).get("boardTarget"),
                              board_version=(info or {}).get("boardVersion"),
                              verified_tps_revision=(info or {}).get("tpsVerifiedRevision"))


def detect_axeos_crossgrade_origin(info: Optional[dict[str, Any]]) -> str:
    """Classify target firmware origin from ``/api/system/info``.

    Returns one of ``"dcentaxe"`` (same-firmware update), ``"stock_axeos"``
    (stock AxeOS / ESP-Miner crossgrade), or ``"unknown"`` (offline or
    ambiguous). Deliberately never infers origin solely from generic
    AxeOS-compatible fields such as ``stratumURL``.
    """
    if not isinstance(info, dict) or not info:
        return "unknown"
    fw_markers = (
        str(info.get("firmware") or ""),
        str(info.get("firmwareName") or ""),
        str(info.get("firmware_name") or ""),
        str(info.get("version") or ""),
    )
    if any("dcent" in marker.lower() for marker in fw_markers):
        return "dcentaxe"
    if info.get("dcentSchema") or info.get("dcentCapabilities") or info.get("dcent_axe"):
        return "dcentaxe"
    if info.get("axeOSVersion"):
        return "stock_axeos"
    version_text = str(info.get("version") or "").strip().lower()
    if version_text.startswith("v2.") or version_text.startswith("esp-miner"):
        return "stock_axeos"
    if info.get("idfVersion") and info.get("boardVersion") and version_text:
        return "stock_axeos"
    return "unknown"


def axeos_crossgrade_warning(
    ip: str,
    firmware_path: Path,
    *,
    info: Optional[dict[str, Any]] = None,
    origin: Optional[str] = None,
    accept_risk: bool = False,
):
    """Return a :class:`RiskWarning` for an Experimental stock AxeOS crossgrade.

    Same-firmware DCENT_axe updates return ``None`` so the board's ordinary
    update path is never demoted. Stock AxeOS and unknown-origin targets return
    a source-specific ``Experimental`` warning reusing ``install_risk``.
    """
    from dcent_toolbox.core.install_risk import ACK_METHOD_FLAG, RiskWarning

    resolved_origin = (origin or "").strip().lower() or detect_axeos_crossgrade_origin(info)
    if resolved_origin == "dcentaxe":
        return None
    unproven = [
        "stock AxeOS NVS pool migration awaits physical hardware verification (Experimental)",
        "first boot and app rollback after an AxeOS-to-DCENT_axe crossgrade are not yet hardware-proven",
    ]
    if resolved_origin == "unknown":
        unproven.insert(
            0,
            "target source firmware origin could not be confirmed; verify whether this unit runs stock AxeOS before writing",
        )
    warning = RiskWarning(
        board_target=f"axeos-crossgrade:{ip}",
        tier="lab_only",
        surface="install",
        route_id="axe-ota-crossgrade",
        unproven=tuple(unproven),
        risks=(
            "stock AxeOS-to-DCENT_axe crossgrade is Experimental: pool migration, first boot, or OTA rollback may fail on hardware",
            "factory/TLS stock pools will route to owner setup instead of auto-mining",
            "physical USB serial recovery may be required if the device does not return on the network",
        ),
        recovery=(
            "record your existing WiFi and pool settings before crossgrading",
            "recover over USB serial with `dcent flash --serial <port>` if OTA boot fails",
            "signed manifest verification and DS4432U electrical guards remain enforced and are not waived by --accept-risk",
        ),
        extra=(
            f"Maturity: Experimental (origin={resolved_origin}, image={firmware_path.name}).",
        ),
    )
    if accept_risk:
        warning = warning.acknowledge(ACK_METHOD_FLAG)
    return warning


def _validate_dcentaxe_usb_factory_payload(firmware_path: Path) -> tuple[bool, str]:
    """Apply the same DCENT_axe factory guard as the CLI USB path.

    Delegates the fail-closed signed-manifest decision to the SHARED
    :func:`firmware_validator.validate_dcentaxe_esp_flash` so the TUI, the USB
    CLI, and the OTA paths enforce ONE content-triggered gate. The TUI stays
    strictly fail-closed (no lab override surfaced here).
    """
    from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash

    lower_name = firmware_path.name.lower()
    if lower_name.endswith("-update.bin"):
        return (
            False,
            "Refusing USB serial flash of an OTA update image; use axe-ota or dcent ota update.",
        )
    gate = validate_dcentaxe_esp_flash(firmware_path, required_payload_name="factory")
    return gate.ok, gate.detail


def _validate_dcentaxe_ota_update_payload(firmware_path: Path) -> tuple[bool, str]:
    """Apply the same signed DCENT_axe update guard as the CLI OTA path.

    Delegates to the SHARED
    :func:`firmware_validator.validate_dcentaxe_esp_flash` (content-triggered,
    fail-closed). The TUI stays strictly fail-closed (no lab override here).
    """
    from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash

    lower_name = firmware_path.name.lower()
    if lower_name.endswith("-factory.bin"):
        return (
            False,
            "Refusing OTA upload of a factory image; use axe-flash-usb or dcent flash.",
        )
    gate = validate_dcentaxe_esp_flash(firmware_path, required_payload_name="update")
    return gate.ok, gate.detail


# ---------------------------------------------------------------------------
# axe-flash-usb
# ---------------------------------------------------------------------------


_AXE_FLASH_USB_SPEC = ToolSpec(
    name="axe-flash-usb",
    title="DCENT_axe — USB serial first-flash (esptool)",
    risk="destructive",
    requires_target=False,  # the port is the target, not an IP
    supports_bulk=False,
    has_plan_mode=True,
    args=(
        ArgSpec("accept_ds4432u_risk", "str", description="DS4432U device and image scope from the plan"),
        ArgSpec(
            "port",
            "str",
            required=True,
            description="Serial port (COM6 / /dev/ttyUSB0)",
        ),
        ArgSpec(
            "firmware",
            "path",
            required=True,
            description=".bin firmware artifact",
        ),
        ArgSpec(
            "baud",
            "int",
            default=921600,
            description="Flash baud rate",
        ),
        ArgSpec(
            "chip",
            "choice",
            default="esp32s3",
            choices=("esp32s3", "esp32"),
            description="ESP32 chip family",
        ),
        ArgSpec(
            "erase",
            "bool",
            default=False,
            description="Full chip erase before write",
        ),
    ),
    description=(
        "USB-serial first-flash of a fresh ESP32-S3. Image-written only — "
        "boot, rollback, mining proof remain pending."
    ),
    category="install",
    is_dcent_os_install=True,
    applies_to_firmware=("bitaxe",),
)


async def _run_axe_flash_usb(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    """Execute or plan the USB-serial flash."""
    emit_safeguard_warning(targets, "destructive", on_log)

    port = str(args.get("port") or "").strip()
    firmware = str(args.get("firmware") or "").strip()
    baud = int(args.get("baud", 921600))
    chip = str(args.get("chip", "esp32s3"))
    erase = bool(args.get("erase", False))

    if not port:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary="axe-flash-usb requires a port",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing port",
        )

    if not firmware:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary="axe-flash-usb requires a firmware path",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="missing firmware",
        )

    firmware_path = Path(firmware)
    fw_size: Optional[int] = None
    if firmware_path.exists():
        try:
            fw_size = firmware_path.stat().st_size
        except OSError:
            fw_size = None
    from dcent_toolbox.core.esp_rail_risk import image_digest
    expected_digest = image_digest(firmware_path) if firmware_path.is_file() else None
    manifest_ok = True
    manifest_detail = ""
    if firmware_path.exists():
        manifest_ok, manifest_detail = _validate_dcentaxe_usb_factory_payload(firmware_path)
        if not manifest_ok and plan_only:
            return make_result(
                ok=False,
                proof_ladder_state="failed_before_upload",
                proof_scope="not_target_contacted",
                summary=manifest_detail,
                rows=[],
                raw_output=manifest_detail,
                device_contact="none",
                targets=[],
                error=manifest_detail,
            )

    # ----- Plan mode: describe what *would* happen, never open the port.
    risk = _rail_warning(firmware_path, "factory", port, args, payload_digest=expected_digest) if firmware_path.is_file() and manifest_ok else None
    if risk and on_log:
        on_log(risk.detail())
    if risk and risk.pending and not plan_only:
        return make_result(ok=False, proof_ladder_state="confirmation_required", proof_scope="not_target_contacted",
                           summary=risk.detail(), rows=[risk.fields()], raw_output=risk.detail(),
                           error=risk.how_to_proceed(), targets=[port], device_contact="none")

    if plan_only:
        size_str = f"{fw_size} bytes" if fw_size is not None else "size unknown"
        exists = firmware_path.exists()
        plan_lines = [
            "axe-flash-usb dry-run",
            f"  port:     {port}",
            f"  chip:     {chip}",
            f"  baud:     {baud}",
            f"  firmware: {firmware} ({size_str}, exists={exists})",
            f"  erase:    {erase}",
            "  action:   would invoke shared USB flash transport (signed-manifest offset)",
            "  proof:    image_written on success; boot/rollback/mining proof remain pending",
        ]
        if manifest_detail:
            plan_lines.append(f"  package:  {manifest_detail}")
        for line in plan_lines:
            if on_log:
                on_log(line)
        return make_result(
            ok=exists,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary=(
                f"Plan: would write {firmware} ({size_str}) to {port} "
                f"using the signed-manifest USB flash transport (chip={chip}, baud={baud})"
            ),
            rows=[
                {
                    **(risk.fields() if risk else {}),
                    "port": port,
                    "chip": chip,
                    "baud": baud,
                    "firmware": firmware,
                    "firmware_size": fw_size,
                    "firmware_exists": exists,
                    "erase": erase,
                    "proof_ladder_state": "dry_run_ready",
                    "proof_scope": "not_target_contacted",
                }
            ],
            raw_output="\n".join(plan_lines),
            device_contact="none",
            targets=[],
            error=None if exists else "firmware path does not exist",
        )

    if not firmware_path.exists():
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary=f"firmware not found: {firmware}",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="firmware not found",
        )

    if not manifest_ok:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary=manifest_detail,
            rows=[],
            raw_output=manifest_detail,
            device_contact="none",
            targets=[],
            error=manifest_detail,
        )

    from dcent_toolbox.transport.esptool_flash import usb_flash

    captured: list[str] = []

    def _progress(pct: int, msg: str) -> None:
        line = f"[axe-flash-usb] {pct}% {msg}"
        captured.append(line)
        if on_log:
            on_log(line)

    ok, output = await usb_flash(
        port,
        str(firmware_path),
        baud=baud,
        erase_first=erase,
        expected_digest=expected_digest,
        accept_ds4432u_risk=args.get("accept_ds4432u_risk") or (),
        partition_table=None,
        on_progress=_progress,
    )
    captured.append(output)

    if ok:
        state = "completed"
        scope = "image_written"
        # USB proof-ladder vocabulary verbatim.
        summary = (
            f"ESP USB flash transport success means firmware image written by the "
            f"local serial tool only; boot, app-valid, rollback, thermal safety, and "
            f"mining proof remain pending. (port={port}, chip={chip}, "
            f"baud={baud}, size={fw_size})"
        )
    else:
        state = "failed_before_upload"
        scope = "not_target_contacted"
        summary = "axe-flash-usb failed before image write"

    return make_result(
        ok=ok,
        proof_ladder_state=state,
        proof_scope=scope,
        summary=summary,
        rows=[
            {
                "port": port,
                "chip": chip,
                "baud": baud,
                "firmware": firmware,
                "firmware_size": fw_size,
                "erase": erase,
                "transport_message": output,
                "proof_ladder_state": state,
                "proof_scope": scope,
                "success": ok,
            }
        ],
        raw_output="\n".join(captured),
        device_contact="destructive",
        targets=[],
        error=None if ok else output,
    )


# ---------------------------------------------------------------------------
# axe-ota
# ---------------------------------------------------------------------------


_AXE_OTA_SPEC = ToolSpec(
    name="axe-ota",
    title="DCENT_axe — OTA update over network",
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
            description=".bin firmware artifact",
        ),
        ArgSpec(
            "wait",
            "bool",
            default=True,
            description="Wait + verify after upload",
        ),
        ArgSpec(
            "expected_version",
            "str",
            description="If set, post-upload version must match for "
                        "expected_version_observed",
        ),
        ArgSpec(
            "password",
            "secret",
            description="Owner password (if AxeOS auth is enabled)",
        ),
        ArgSpec(
            "timeout",
            "int",
            default=120,
            description="Upload timeout (seconds)",
        ),
        ArgSpec(
            "reboot_timeout",
            "int",
            default=60,
            description="Reboot-wait timeout (seconds)",
        ),
        ArgSpec(
            "accept_risk",
            "bool",
            default=False,
            description="Acknowledge Experimental stock AxeOS crossgrade risk",
        ),
    ),
    description=(
        "OTA push to AxeOS / DCENT_axe. Proof ladder: "
        "upload_accepted -> device_online_after_upload -> expected_version_observed."
    ),
    category="install",
    is_dcent_os_install=True,
    applies_to_firmware=("bitaxe",),
)


async def _run_axe_ota(
    *,
    targets: list[str],
    args: dict[str, Any],
    plan_only: bool,
    on_log: Optional[Callable[[str], None]],
) -> ToolResult:
    """Execute or plan the OTA push to each target."""
    from dcent_toolbox.transport.http import http_get_json
    from dcent_toolbox.transport import ota as ota_module

    emit_safeguard_warning(targets, "destructive", on_log)

    firmware = str(args.get("firmware") or "").strip()
    if not firmware:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary="axe-ota requires a firmware path",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=list(targets),
            error="missing firmware",
        )
    firmware_path = Path(firmware)
    fw_exists = firmware_path.exists()
    fw_size: Optional[int] = None
    if fw_exists:
        try:
            fw_size = firmware_path.stat().st_size
        except OSError:
            fw_size = None
    manifest_ok = False
    manifest_detail = ""
    if fw_exists:
        manifest_ok, manifest_detail = _validate_dcentaxe_ota_update_payload(firmware_path)
    else:
        manifest_detail = "firmware not found"

    wait = bool(args.get("wait", True))
    expected_version = args.get("expected_version") or None
    if expected_version is not None:
        expected_version = str(expected_version).strip() or None
    password = args.get("password") or None
    timeout = int(args.get("timeout", 120))
    reboot_timeout = int(args.get("reboot_timeout", 60))
    accept_risk = bool(args.get("accept_risk", False))
    explicit_origin = str(args.get("crossgrade_origin") or "").strip().lower() or None
    explicit_info = args.get("target_info") if isinstance(args.get("target_info"), dict) else None
    probe_origin = bool(args.get("probe_origin", False))

    if not targets:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary="axe-ota requires at least one target",
            rows=[],
            raw_output="",
            device_contact="none",
            targets=[],
            error="no targets",
        )

    if not manifest_ok:
        return make_result(
            ok=False,
            proof_ladder_state="failed_before_upload",
            proof_scope="not_target_contacted",
            summary=manifest_detail or "DCENT_axe OTA update requires signed manifest proof",
            rows=[],
            raw_output=manifest_detail,
            device_contact="none",
            targets=list(targets),
            error=manifest_detail or "invalid manifest",
        )

    rows: list[dict[str, Any]] = []
    raw_chunks: list[str] = []

    for ip in targets:
        if plan_only:
            # Plan mode: HEAD/GET /api/system/info; never POST.
            if on_log:
                on_log(f"[axe-ota] {ip}: plan HEAD /api/system/info")
            info = None
            try:
                info = await http_get_json(
                    f"http://{ip}/api/system/info",
                    timeout=5.0,
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )
            except Exception as exc:  # noqa: BLE001
                if on_log:
                    on_log(f"[axe-ota] {ip}: reachability probe failed: {exc}")
            reachable = bool(info)
            model = str(info.get("ASICModel", "?")) if isinstance(info, dict) else "?"
            version = str(info.get("version", "?")) if isinstance(info, dict) else "?"
            summary = (
                f"plan: would POST {firmware} ({fw_size or '?'} bytes) to "
                f"http://{ip}/api/system/OTA (reachable={reachable}, "
                f"model={model}, version={version}; package={manifest_detail})"
            )
            risk = _rail_warning(firmware_path, "update", ip, args, info)
            if risk:
                summary += " " + risk.detail()
            origin = explicit_origin or detect_axeos_crossgrade_origin(info)
            crossgrade = axeos_crossgrade_warning(
                ip,
                firmware_path,
                info=info,
                origin=origin,
                accept_risk=accept_risk,
            )
            if crossgrade:
                summary += (
                    f" Experimental stock AxeOS crossgrade ({origin}): "
                    f"{crossgrade.blocker_text()}"
                )
            if on_log:
                on_log(f"[axe-ota] {ip}: {summary}")
            raw_chunks.append(summary)
            row: dict[str, Any] = {
                "ip": ip,
                "ota_state": "not_started",
                "verification_state": "not_started",
                "proof_ladder_state": "dry_run_ready",
                "proof_scope": "not_target_contacted",
                "confirmation_state": "confirmation_required",
                "reachable": reachable,
                "model": model,
                "version": version,
                "firmware": firmware,
                "firmware_size": fw_size,
                "firmware_exists": fw_exists,
                "crossgrade_origin": origin,
                **(risk.fields() if risk else {}),
                "manifest_valid": manifest_ok,
                "manifest_detail": manifest_detail,
                "expected_version": expected_version,
                "success": reachable and fw_exists,
            }
            if crossgrade is not None:
                row["crossgrade_maturity"] = "Experimental"
                row["crossgrade_warning"] = crossgrade.to_dict()
                if "risk_warning" not in row:
                    row["risk_warning"] = crossgrade.to_dict()
                row["risk_acknowledged"] = crossgrade.acknowledged
            rows.append(row)
            continue

        if not fw_exists:
            rows.append(
                {
                    "ip": ip,
                    "ota_state": "failed_before_upload",
                    "verification_state": "not_started",
                    "proof_ladder_state": "failed_before_upload",
                    "proof_scope": "not_target_contacted",
                    "firmware": firmware,
                    "error": "firmware not found",
                    "success": False,
                }
            )
            raw_chunks.append(f"[axe-ota] {ip}: firmware not found")
            continue

        exec_info = explicit_info
        exec_origin = explicit_origin
        if exec_info is None and exec_origin is None and probe_origin:
            try:
                exec_info = await http_get_json(
                    f"http://{ip}/api/system/info",
                    timeout=5.0,
                    headers={"X-Requested-With": "XMLHttpRequest"},
                )
            except Exception:  # noqa: BLE001
                exec_info = None
            exec_origin = detect_axeos_crossgrade_origin(exec_info)
        elif exec_info is not None and exec_origin is None:
            exec_origin = detect_axeos_crossgrade_origin(exec_info)

        crossgrade = (
            axeos_crossgrade_warning(
                ip,
                firmware_path,
                info=exec_info,
                origin=exec_origin,
                accept_risk=accept_risk,
            )
            if exec_origin is not None
            else None
        )
        if crossgrade is not None and crossgrade.pending:
            blocker = crossgrade.blocker_text()
            if on_log:
                on_log(f"[axe-ota] {ip}: blocked (Experimental crossgrade): {blocker}")
            raw_chunks.append(f"[axe-ota] {ip}: {blocker}")
            rows.append(
                {
                    "ip": ip,
                    "ota_state": "confirmation_required",
                    "verification_state": "not_started",
                    "proof_ladder_state": "failed_before_upload",
                    "proof_scope": "not_target_contacted",
                    "confirmation_state": "risk_acknowledgement_required",
                    "crossgrade_origin": exec_origin,
                    "crossgrade_maturity": "Experimental",
                    "risk_warning": crossgrade.to_dict(),
                    "risk_acknowledged": False,
                    "firmware": firmware,
                    "error": blocker,
                    "success": False,
                }
            )
            continue

        if on_log:
            on_log(f"[axe-ota] {ip}: uploading {firmware} ({fw_size} bytes)")
        upload = await ota_module.ota_update_detailed(
            ip,
            firmware_path,
            **({"accept_ds4432u_risk": args["accept_ds4432u_risk"]} if args.get("accept_ds4432u_risk") else {}),
            password=password,
            timeout=timeout,
            on_progress=lambda pct, msg, _ip=ip: on_log and on_log(
                f"[axe-ota] {_ip}: [{pct:3d}%] {msg}"
            ),
        )
        raw_chunks.append(f"[axe-ota] {ip}: upload={upload.state} {upload.message}")

        # Map upload.state -> proof_ladder_state using OTA proof-ladder vocabulary.
        if upload.state == ota_module.OTA_UPLOAD_ACCEPTED:
            ladder_state = "upload_accepted"
            success = True
        elif upload.state == ota_module.OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD:
            ladder_state = "unknown_after_upload"
            success = False
        elif upload.state == ota_module.OTA_UPLOAD_REJECTED:
            ladder_state = "rejected"
            success = False
        else:
            ladder_state = "failed_before_upload"
            success = False

        ota_state = upload.state
        verification_state = "not_started"
        proof_scope = (
            "execution_attempted_only" if success else "not_target_contacted"
        )
        observed_version: Optional[str] = None
        observed_model: Optional[str] = None

        # ----- Wait + verify path.
        if wait and success:
            if on_log:
                on_log(f"[axe-ota] {ip}: waiting for reboot (timeout {reboot_timeout}s)")
            reboot = await ota_module.wait_for_reboot_detailed(
                ip,
                timeout=reboot_timeout,
                on_progress=lambda pct, msg, _ip=ip: on_log and on_log(
                    f"[axe-ota] {_ip}: wait [{pct:3d}%] {msg}"
                ),
            )
            raw_chunks.append(
                f"[axe-ota] {ip}: reboot={reboot.state} {reboot.message}"
            )
            observed_version = reboot.version
            observed_model = reboot.model
            if reboot.state == ota_module.REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD:
                if expected_version and observed_version and (
                    observed_version.strip() == expected_version.strip()
                ):
                    ladder_state = "expected_version_observed"
                    verification_state = "expected_version_observed"
                    proof_scope = "expected_version_board_model_only"
                else:
                    ladder_state = "device_online_after_upload"
                    verification_state = "device_online_after_upload"
                    proof_scope = "execution_attempted_only"
            else:
                # Timeout / connection loss.
                ladder_state = "unknown_after_upload"
                verification_state = "unknown_after_upload"
                proof_scope = "execution_attempted_only"
                success = False

        exec_row: dict[str, Any] = {
            "ip": ip,
            "ota_state": ota_state,
            "verification_state": verification_state,
            "proof_ladder_state": ladder_state,
            "proof_scope": proof_scope,
            "expected_version": expected_version,
            "observed_version": observed_version,
            "observed_model": observed_model,
            "firmware": firmware,
            "firmware_size": fw_size,
            "upload_state": upload.state,
            "upload_http_status": upload.http_status,
            **(getattr(upload, "risk_fields", None) or {}),
            "message": upload.message,
            "success": success,
        }
        if crossgrade is not None:
            exec_row["crossgrade_origin"] = exec_origin
            exec_row["crossgrade_maturity"] = "Experimental"
            exec_row["crossgrade_warning"] = crossgrade.to_dict()
            if "risk_warning" not in exec_row:
                exec_row["risk_warning"] = crossgrade.to_dict()
            exec_row["risk_acknowledged"] = crossgrade.acknowledged
        rows.append(exec_row)

    # ----- Aggregate envelope state.
    all_ok = bool(rows) and all(r.get("success") for r in rows)
    if plan_only:
        envelope_state = "dry_run_ready"
        envelope_scope = "not_target_contacted"
        envelope_summary = (
            f"plan: would push OTA to {len(targets)} target(s); "
            f"confirmation_required"
        )
        contact = "none"
    else:
        # If every row landed on expected_version_observed, lift the envelope.
        states = {r.get("proof_ladder_state") for r in rows}
        if states == {"expected_version_observed"}:
            envelope_state = "expected_version_observed"
            envelope_scope = "expected_version_board_model_only"
        elif states <= {"expected_version_observed", "device_online_after_upload"}:
            envelope_state = "device_online_after_upload"
            envelope_scope = "execution_attempted_only"
        elif "unknown_after_upload" in states:
            envelope_state = "unknown_after_upload"
            envelope_scope = "execution_attempted_only"
        elif "rejected" in states:
            envelope_state = "rejected"
            envelope_scope = "not_target_contacted"
        elif "upload_accepted" in states:
            envelope_state = "upload_accepted"
            envelope_scope = "execution_attempted_only"
        else:
            envelope_state = "failed_before_upload"
            envelope_scope = "not_target_contacted"
        envelope_summary = (
            f"axe-ota: {len(rows)} target(s), envelope={envelope_state}. "
            "Upload acceptance alone does not prove boot, version, rollback, or mining state."
        )
        contact = "destructive"

    return make_result(
        ok=all_ok,
        proof_ladder_state=envelope_state,
        proof_scope=envelope_scope,
        summary=envelope_summary,
        rows=rows,
        raw_output="\n".join(raw_chunks),
        device_contact=contact,
        targets=list(targets),
    )


# ---------------------------------------------------------------------------
# Registry export
# ---------------------------------------------------------------------------


ENTRIES: list[ToolEntry] = [
    ToolEntry(_AXE_FLASH_USB_SPEC, _run_axe_flash_usb),
    ToolEntry(_AXE_OTA_SPEC, _run_axe_ota),
]


__all__ = [
    "ENTRIES",
    "discover_esp_ports",
    "_AXE_FLASH_USB_SPEC",
    "_AXE_OTA_SPEC",
]
