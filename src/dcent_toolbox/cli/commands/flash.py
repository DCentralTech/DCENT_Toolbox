# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""flash command — flash firmware to miners (web upload or USB serial)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    inspect_archive_contract,
    web_upload_rejection,
)
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.k230_flasher import (
    K230FlashError,
    K230_MODELS,
    ensure_loader_mode,
    find_loader_file,
    flash_image,
    load_and_plan,
)
from dcent_toolbox.core.kdimg import KdimgError
from dcent_toolbox.transport import k230_kburn
from dcent_toolbox.transport.web_upload import (
    WEB_UPLOAD_ACCEPTED,
    WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD,
    web_upload_detailed,
)
from dcent_toolbox.utils.network import check_port


FLASH_STATE_DRY_RUN_READY = "dry_run_ready"
FLASH_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
FLASH_STATE_COMPLETED = "completed"
FLASH_STATE_VERIFICATION_PENDING = "verification_pending"
FLASH_STATE_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"
FLASH_STATE_FAILED = "failed"

TRANSFER_STATE_NOT_STARTED = "not_started"
TRANSFER_STATE_UPLOADED = "uploaded"
TRANSFER_STATE_ACCEPTED = "accepted"
TRANSFER_STATE_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"
TRANSFER_STATE_FAILED = "failed"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"
VERIFICATION_STATE_PENDING = "verification_pending"
VERIFICATION_STATE_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"

PROOF_LADDER_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
PROOF_LADDER_UPLOAD_ACCEPTED = "upload_accepted"
PROOF_LADDER_DEVICE_ONLINE_AFTER_UPLOAD = "device_online_after_upload"
PROOF_LADDER_EXPECTED_VERSION_OBSERVED = "expected_version_observed"
PROOF_LADDER_ROLLBACK_COMMITTED = "rollback_committed"
PROOF_LADDER_MINING_PROOF_OBSERVED = "mining_proof_observed"

# Flash proof-scope axis (parallel to install.py + ota.py rows). A
# `proof_scope` tells automation HOW FAR the proof actually reached,
# independent of the ladder term. `flash` never reboots/re-probes, so the
# strongest scope it can earn is the image-write boundary.
PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_SCOPE_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
PROOF_SCOPE_IMAGE_WRITTEN_ONLY = "image_written_only"

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

ESP_IMAGE_MAGIC = 0xE9
ESP_FLASH_SIZES = {
    4 * 1024 * 1024,
    8 * 1024 * 1024,
    16 * 1024 * 1024,
    32 * 1024 * 1024,
}
WEB_UPLOAD_SUFFIXES = (".tar.gz", ".tgz", ".tar")

# Canonical ESP32 NVS window (mirrors dcent_toolbox.cli.commands.nvs +
# core.nvs_preserve). Used only for the dry-run plan text so the dry-run path
# stays import-free; the execution path imports the real values from
# core.nvs_preserve.
NVS_PRESERVE_OFFSET = 0x9000
NVS_PRESERVE_SIZE = 0x6000


@dataclass(frozen=True)
class FirmwareInspection:
    """Local-only firmware classification used before choosing a transport."""

    kind: str
    image_type: str
    detail: str

    @property
    def is_esp32_serial_image(self) -> bool:
        return self.kind in ("esp32_elf", "esp32_bin")

    @property
    def is_web_upload_archive(self) -> bool:
        return self.kind == "web_upload_archive"


def _flash_row(
    *,
    target: str,
    operation: str,
    firmware: str,
    image_type: str = "",
    success: bool,
    flash_state: str,
    transfer_state: str,
    verification_state: str,
    proof_ladder_state: str,
    proof_scope: str = PROOF_SCOPE_NOT_TARGET_CONTACTED,
    confirmation_state: str,
    detail: str,
) -> dict[str, object]:
    return {
        "target": target,
        "operation": operation,
        "firmware": firmware,
        "image_type": image_type,
        "success": success,
        "flash_state": flash_state,
        "transfer_state": transfer_state,
        "verification_state": verification_state,
        "proof_ladder_state": proof_ladder_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "detail": detail,
    }


def _proof_scope_for_flash(flash_state: str, transfer_state: str) -> str:
    """Proof-scope for a flash row, parallel to the ladder term.

    Dry-run is purely local; confirmation-required never touches the target.
    A completed USB serial write OR an accepted web upload means the image
    bytes landed on the device — but `flash` issues no reboot/re-probe, so
    boot / app-valid / mining proof stays pending and the scope tops out at
    `image_written_only` (never `device_online`/`expected_version`).
    """
    if flash_state == FLASH_STATE_DRY_RUN_READY:
        return PROOF_SCOPE_LOCAL_ARTIFACT_ONLY
    if flash_state == FLASH_STATE_CONFIRMATION_REQUIRED:
        return PROOF_SCOPE_NOT_TARGET_CONTACTED
    if transfer_state in (TRANSFER_STATE_ACCEPTED, TRANSFER_STATE_UPLOADED):
        return PROOF_SCOPE_IMAGE_WRITTEN_ONLY
    return PROOF_SCOPE_NOT_TARGET_CONTACTED


def _print_flash_rows(console: Console, rows: list[dict[str, object]], fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=[
                "target",
                "operation",
                "firmware",
                "image_type",
                "success",
                "flash_state",
                "transfer_state",
                "verification_state",
                "proof_ladder_state",
                "proof_scope",
                "confirmation_state",
                "detail",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)
        print(output.getvalue().rstrip())
        return

    for row in rows:
        status = _flash_status(row)
        console.print(
            f"  {row['target']}: {status} "
            f"image_type={row['image_type']} "
            f"flash_state={row['flash_state']} "
            f"transfer_state={row['transfer_state']} "
            f"verification_state={row['verification_state']} "
            f"proof_ladder_state={row['proof_ladder_state']} "
            f"proof_scope={row.get('proof_scope', '')} "
            f"confirmation_state={row['confirmation_state']} "
            f"detail={row['detail']}"
        )


def _flash_status(row: dict[str, object]) -> str:
    flash_state = row.get("flash_state")
    if flash_state == FLASH_STATE_COMPLETED:
        return "[green]OK[/green]"
    if flash_state in (FLASH_STATE_DRY_RUN_READY, FLASH_STATE_CONFIRMATION_REQUIRED):
        return "[yellow]PLAN[/yellow]"
    if flash_state == FLASH_STATE_VERIFICATION_PENDING:
        return "[yellow]PENDING[/yellow]"
    if flash_state == FLASH_STATE_UNKNOWN_AFTER_UPLOAD:
        return "[yellow]UNKNOWN[/yellow]"
    return "[red]BLOCKED[/red]"


def _flash_state_for_upload(upload_state: str | None, success: bool) -> str:
    if upload_state == WEB_UPLOAD_ACCEPTED:
        return FLASH_STATE_VERIFICATION_PENDING
    if upload_state == WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD:
        return FLASH_STATE_UNKNOWN_AFTER_UPLOAD
    return FLASH_STATE_COMPLETED if success else FLASH_STATE_FAILED


def _transfer_state_for_upload(upload_state: str | None, success: bool) -> str:
    if upload_state == WEB_UPLOAD_ACCEPTED:
        return TRANSFER_STATE_ACCEPTED
    if upload_state == WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD:
        return TRANSFER_STATE_UNKNOWN_AFTER_UPLOAD
    return TRANSFER_STATE_UPLOADED if success else TRANSFER_STATE_FAILED


def _verification_state_for_upload(upload_state: str | None) -> str:
    if upload_state == WEB_UPLOAD_ACCEPTED:
        return VERIFICATION_STATE_PENDING
    if upload_state == WEB_UPLOAD_UNKNOWN_AFTER_UPLOAD:
        return VERIFICATION_STATE_UNKNOWN_AFTER_UPLOAD
    return VERIFICATION_STATE_NOT_ATTEMPTED


def _proof_ladder_state_for_flash(flash_state: str, transfer_state: str) -> str:
    if flash_state in (FLASH_STATE_DRY_RUN_READY, FLASH_STATE_CONFIRMATION_REQUIRED):
        return flash_state
    # Both web upload "accepted" and USB serial "uploaded" mean the image
    # landed on the device while boot/app-valid proof is still pending. The
    # honest canonical ladder term is `upload_accepted` for both.
    if transfer_state in (TRANSFER_STATE_ACCEPTED, TRANSFER_STATE_UPLOADED):
        return PROOF_LADDER_UPLOAD_ACCEPTED
    return flash_state


def _usb_flash_completion_row(
    *,
    port: str,
    firmware_name: str,
    image_type: str,
    success: bool,
    detail: str,
) -> dict[str, object]:
    """Build a structured completion row for a USB serial flash result.

    USB serial success means esptool finished writing — boot, app-valid,
    rollback, thermal, and mining proof all require follow-up verification,
    so the proof ladder term is `upload_accepted`, not
    `device_online_after_upload`.
    """
    if success:
        flash_state = FLASH_STATE_COMPLETED
        transfer_state = TRANSFER_STATE_UPLOADED
    else:
        flash_state = FLASH_STATE_FAILED
        transfer_state = TRANSFER_STATE_FAILED
    return _flash_row(
        target=port,
        operation="usb_serial",
        firmware=firmware_name,
        image_type=image_type,
        success=success,
        flash_state=flash_state,
        transfer_state=transfer_state,
        verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
        proof_ladder_state=_proof_ladder_state_for_flash(flash_state, transfer_state),
        proof_scope=_proof_scope_for_flash(flash_state, transfer_state),
        confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail=detail,
    )


def _emit_esp_override_warning(detail: str, *, yes: bool, structured: bool) -> bool:
    """Print a loud, non-suppressible ESP lab-override warning and confirm.

    The warning goes to a dedicated stderr Console so it is emitted in EVERY
    mode (including ``--output-format json|csv``) without corrupting machine
    output on stdout. Returns True to proceed, False if an interactive operator
    declined. With ``--yes`` (or structured output, which requires ``--yes`` to
    reach this path) the override flag itself is the explicit acknowledgement,
    so we proceed after printing the warning; in interactive mode we require an
    extra confirmation.
    """
    err = Console(stderr=True)
    err.print(f"\n[bold red]WARNING:[/bold red] [yellow]{detail}[/yellow]")
    if yes or structured:
        return True
    confirm = input("Proceed with UNSIGNED/UNVERIFIED lab-only flash? [y/N] ")
    if confirm.strip().lower() not in ("y", "yes"):
        return False
    return True


def _has_suffix(path: Path, suffixes: tuple[str, ...]) -> bool:
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in suffixes)


def _classify_esp32_bin(path: Path, size: int) -> str:
    name = path.name.lower()
    if "factory" in name or size in ESP_FLASH_SIZES:
        return "factory"
    if "update" in name or "ota" in name:
        return "update"
    return "app"


def _inspect_firmware_local(path: Path) -> FirmwareInspection:
    """Classify firmware bytes without imports, device probes, or tool execution."""
    size = path.stat().st_size
    try:
        with open(path, "rb") as f:
            header = f.read(265)
    except OSError as e:
        return FirmwareInspection("unreadable", "unknown", f"Cannot read firmware: {e}")

    if header[:4] == b"\x7fELF":
        return FirmwareInspection(
            "esp32_elf",
            "elf",
            "ELF binary; use USB serial flashing, not miner web upload.",
        )

    if header[:1] == bytes([ESP_IMAGE_MAGIC]):
        image_type = _classify_esp32_bin(path, size)
        return FirmwareInspection(
            "esp32_bin",
            image_type,
            f"ESP32 {image_type} image; use USB serial flashing, not miner web upload.",
        )

    if _has_suffix(path, WEB_UPLOAD_SUFFIXES):
        archive_type = "tar" if path.name.lower().endswith(".tar") else "tar.gz"
        return FirmwareInspection(
            "web_upload_archive",
            archive_type,
            f"Web-uploadable {archive_type} archive.",
        )

    if header[:2] == b"\x1f\x8b" or header[257:262] == b"ustar":
        return FirmwareInspection(
            "web_upload_archive",
            "archive",
            "Archive-like firmware payload; accepted for web upload by local extension/magic check.",
        )

    return FirmwareInspection(
        "unknown",
        "unknown",
        "Unknown firmware payload type; use a web archive for web upload or an ESP32 ELF/bin for USB serial.",
    )


def _argument_target_labels(args: argparse.Namespace) -> list[str]:
    """Return literal target labels without parsing files, CIDRs, or devices."""

    targets = [str(target) for target in getattr(args, "targets", ()) if str(target)]
    return targets or ["<target-not-resolved>"]


def _validate_usb_serial_dcentaxe_manifest(
    firmware_path: Path,
    inspection: FirmwareInspection,
    *,
    accept_unsigned_esp_lab_only: bool = False,
) -> tuple[bool, str, bool]:
    """Validate DCENT_axe bundle metadata before USB serial flashing.

    Returns ``(ok, detail, lab_override_used)``. Delegates the fail-closed
    signed-manifest decision to the shared
    :func:`firmware_validator.validate_dcentaxe_esp_flash` so the USB CLI, the
    OTA paths, and the TUI wrappers all enforce ONE content-triggered gate. ELF
    images are gated separately by ``--accept-elf-dev`` in the caller, so this
    only manifest-gates classified ``esp32_bin`` images.
    """
    if inspection.kind != "esp32_bin":
        return True, "", False

    from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash

    if inspection.image_type == "update":
        return (
            False,
            "Refusing USB serial flash of an OTA update image. Use `dcent ota update` "
            "or `dcent install --route <dcentos-esp-...-ota-usb> ... -f <update.bin>` "
            "for update.bin; use the matching factory.bin for first flash.",
            False,
        )

    gate = validate_dcentaxe_esp_flash(
        firmware_path,
        required_payload_name="factory",
        accept_unsigned_esp_lab_only=accept_unsigned_esp_lab_only,
    )
    return gate.ok, gate.detail, gate.lab_override_used


def _validation_failure_rows(
    *,
    targets: list[str],
    operation: str,
    firmware_name: str,
    image_type: str,
    detail: str,
    fmt: str,
    dry_run: bool,
    yes: bool,
    console: Console,
) -> None:
    if dry_run:
        confirmation_state = CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN
    elif yes:
        confirmation_state = CONFIRMATION_STATE_ACKNOWLEDGED_YES
    else:
        confirmation_state = CONFIRMATION_STATE_REQUIRED

    _print_flash_rows(
        console,
        [
            _flash_row(
                target=target,
                operation=operation,
                firmware=firmware_name,
                image_type=image_type,
                success=False,
                flash_state=FLASH_STATE_FAILED,
                transfer_state=TRANSFER_STATE_NOT_STARTED,
                verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope=PROOF_SCOPE_LOCAL_ARTIFACT_ONLY,
                confirmation_state=confirmation_state,
                detail=detail,
            )
            for target in targets
        ],
        fmt,
    )


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "flash",
        help="Flash firmware to miners",
        description=(
            "Flash firmware by web upload or USB serial and report the proof ladder explicitly: "
            "local_artifact_only, dry_run_ready, confirmation_required, upload_accepted, "
            "device_online_after_upload, expected_version_observed, rollback_committed, "
            "mining_proof_observed. Web upload acceptance is not install, reboot, rollback, "
            "or mining proof. JSON/CSV output reports state only; it never bypasses --yes."
        ),
    )
    p.add_argument("targets", nargs="*", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--firmware", "-f",
        help="Firmware file (.elf from cargo build, .bin app image, or .tar.gz for web upload)",
    )
    p.add_argument(
        "-y", "--yes", action="store_true", default=argparse.SUPPRESS,
        help="Acknowledge and execute after reviewing the dry-run plan",
    )
    p.add_argument(
        "--dry-run", "--plan", action="store_true",
        help="Show flash plan/state only; do not contact devices or write flash",
    )
    # USB serial options
    p.add_argument("--serial", "-s", metavar="PORT", help="Flash via USB serial (e.g., COM3, /dev/ttyUSB0)")
    p.add_argument("--list-ports", action="store_true", help="List connected ESP32 USB devices")
    p.add_argument("--baud", type=int, default=460800, help="USB serial baud rate (default: 460800)")
    p.add_argument("--erase", action="store_true", help="Erase entire flash before writing (USB only)")
    p.add_argument("--reset", action="store_true", help="Hard-reset device after flashing (USB only)")
    p.add_argument("--partition-table", metavar="CSV", help="Custom partition table (partitions.csv) for espflash")
    # K230 / Canaan Avalon USB options (KBURN 29F1:0230 — Nano 3/3S/Mini 3 + Avalon Q)
    p.add_argument(
        "--k230", choices=sorted(K230_MODELS), metavar="MODEL",
        help="Flash a Canaan K230 board over KBURN USB: nano3 | nano3s | mini3 | avalonq",
    )
    p.add_argument("--k230-list", action="store_true", help="List K230 (29F1:0230) USB devices and mode (read-only)")
    p.add_argument(
        "--k230-probe-only", action="store_true",
        help="Probe the attached K230 (mode, chunk sizes, NAND capacity) — read-only, no erase/write",
    )
    p.add_argument(
        "--k230-loader", metavar="FILE",
        help="SPI-NAND stage loader (loader_spi_nand.bin) for a device in BROM mode (Canaan SDK prebuilt)",
    )
    p.add_argument(
        "--accept-unsigned-esp-lab-only",
        action="store_true",
        help=(
            "Lab-only: flash an ESP image that has NO verified companion signed "
            "DCENT_axe manifest (e.g. a raw/stock AxeOS bin). Fail-closed by "
            "default; this prints a loud unsigned/unverified warning and is for "
            "a bench unit you control."
        ),
    )
    p.add_argument(
        "--accept-elf-dev",
        action="store_true",
        help=(
            "Lab-only: USB-flash an unsigned developer ESP ELF (cargo build "
            "artifact). ELF images are not signature-validated; this prints a "
            "loud unverified-developer-image warning."
        ),
    )
    p.add_argument(
        "--preserve-nvs",
        dest="preserve_nvs",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Preserve the ESP32 NVS/config partition (Wi-Fi creds, pool, tuning) "
            "across a USB serial flash: dump NVS -> flash firmware -> write NVS "
            "back -> read-back verify. Default ON for factory .bin images (whose "
            "merged 0x0 layout would otherwise clobber the NVS at 0x9000), OFF "
            "for app/update/ELF images. Use --no-preserve-nvs to flash without "
            "preserving config (a full config reset)."
        ),
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)

    # Handle --list-ports
    if getattr(args, "list_ports", False):
        _list_ports(console)
        return

    # Handle --k230-list (read-only USB enumeration)
    if getattr(args, "k230_list", False):
        _k230_list(console, fmt=fmt)
        return

    # Handle --k230 (Canaan K230 / Avalon USB flash via KBURN)
    k230_model = getattr(args, "k230", None)
    if k230_model:
        _k230_flash(console, args, k230_model, fmt=fmt, dry_run=dry_run)
        return

    # Handle --serial (USB flash)
    serial_port = getattr(args, "serial", None)
    if serial_port:
        if not getattr(args, "firmware", None):
            console.print("[red]--firmware/-f is required for USB serial flashing[/red]")
            return
        _usb_flash(console, args, serial_port, fmt=fmt, dry_run=dry_run)
        return

    # Original web upload path
    if not getattr(args, "firmware", None):
        console.print("[red]--firmware/-f is required[/red]")
        return

    firmware_path = Path(args.firmware)
    if not firmware_path.exists():
        console.print(f"[red]Firmware file not found: {args.firmware}[/red]")
        return

    yes = getattr(args, "yes", False)
    firmware_name = firmware_path.name
    inspection = _inspect_firmware_local(firmware_path)

    if not inspection.is_web_upload_archive:
        _validation_failure_rows(
            targets=_argument_target_labels(args),
            operation="web_upload",
            firmware_name=firmware_name,
            image_type=inspection.image_type,
            detail=(
                f"Refusing web upload: {inspection.detail} "
                "Use --serial for ESP32 ELF/bin images or provide a .tar.gz/.tgz/.tar web upgrade package."
            ),
            fmt=fmt,
            dry_run=dry_run,
            yes=yes,
            console=console,
        )
        return

    try:
        artifact_contract = inspect_archive_contract(firmware_path)
        artifact_rejection = web_upload_rejection(artifact_contract)
    except ArtifactInspectionError as exc:
        artifact_rejection = f"Refusing web upload: local archive inspection failed: {exc}"
    if artifact_rejection:
        _validation_failure_rows(
            targets=_argument_target_labels(args),
            operation="web_upload",
            firmware_name=firmware_name,
            image_type=inspection.image_type,
            detail=artifact_rejection,
            fmt=fmt,
            dry_run=dry_run,
            yes=yes,
            console=console,
        )
        return

    miners = get_targets(args)

    if not miners:
        console.print("[red]No targets specified[/red]")
        return

    password = getattr(args, "password", None) or "root"

    if dry_run:
        _print_flash_rows(
            console,
            [
                _flash_row(
                    target=miner.ip,
                    operation="web_upload",
                    firmware=firmware_name,
                    image_type=inspection.image_type,
                    success=True,
                    flash_state=FLASH_STATE_DRY_RUN_READY,
                    transfer_state=TRANSFER_STATE_NOT_STARTED,
                    verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
                    proof_ladder_state=FLASH_STATE_DRY_RUN_READY,
                    proof_scope=PROOF_SCOPE_LOCAL_ARTIFACT_ONLY,
                    confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                    detail=f"{inspection.detail} Dry run only; no HTTP check, upload, reboot, or flash attempted.",
                )
                for miner in miners
            ],
            fmt,
        )
        return

    if not yes:
        if fmt in ("json", "csv"):
            _print_flash_rows(
                console,
                [
                    _flash_row(
                        target=miner.ip,
                        operation="web_upload",
                        firmware=firmware_name,
                        image_type=inspection.image_type,
                        success=False,
                        flash_state=FLASH_STATE_CONFIRMATION_REQUIRED,
                        transfer_state=TRANSFER_STATE_NOT_STARTED,
                        verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
                        proof_ladder_state=FLASH_STATE_CONFIRMATION_REQUIRED,
                        proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        confirmation_state=CONFIRMATION_STATE_REQUIRED,
                        detail="Flash execution requires --yes after reviewing the dry-run plan. "
                               "NOTE (A2b-06): raw `flash` does NOT verify the image matches the "
                               "target board/model — confirm the image is for these exact miners, "
                               "or use `dcent install` for a board-matched install.",
                    )
                    for miner in miners
                ],
                fmt,
            )
            return
        console.print(f"\n[bold yellow]Flashing {firmware_path.name} to {len(miners)} miner(s)[/bold yellow]")
        console.print("[yellow]This will overwrite the current firmware![/yellow]")
        # A2b-06: raw `flash` does not board/model-match the image to the target
        # (unlike `dcent install`). Make that explicit before the operator confirms.
        console.print(
            "[yellow]NOTE: raw flash does NOT verify this image matches the target "
            "board/model — confirm the image is correct, or use `dcent install`.[/yellow]\n"
        )
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    concurrency = getattr(args, "concurrency", 5)

    async def flash_op(miner):
        ip = miner.ip

        if not await check_port(ip, 80):
            return BatchResult(miner=miner, success=False, error="HTTP not reachable")

        upload = await web_upload_detailed(
            ip, str(firmware_path), password=password, timeout=120.0,
        )
        if upload.accepted:
            return BatchResult(
                miner=miner,
                success=True,
                message=upload.message,
                data={"upload_state": upload.state},
            )
        return BatchResult(
            miner=miner,
            success=False,
            error=upload.message,
            data={"upload_state": upload.state},
        )

    results = asyncio.run(run_batch(
        miners, flash_op, concurrency=concurrency, label="Flashing firmware", show_progress=(fmt == "table"),
    ))

    if fmt in ("json", "csv"):
        rows = []
        for r in results:
            upload_state = (r.data or {}).get("upload_state") if isinstance(r.data, dict) else None
            flash_state = _flash_state_for_upload(upload_state, r.success)
            transfer_state = _transfer_state_for_upload(upload_state, r.success)
            rows.append(
                _flash_row(
                    target=r.miner.ip,
                    operation="web_upload",
                    firmware=firmware_name,
                    image_type=inspection.image_type,
                    success=r.success,
                    flash_state=flash_state,
                    transfer_state=transfer_state,
                    verification_state=_verification_state_for_upload(upload_state),
                    proof_ladder_state=_proof_ladder_state_for_flash(flash_state, transfer_state),
                    proof_scope=_proof_scope_for_flash(flash_state, transfer_state),
                    confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                    detail=r.message or r.error,
                )
            )
        _print_flash_rows(console, rows, fmt)
        return

    for r in results:
        upload_state = (r.data or {}).get("upload_state") if isinstance(r.data, dict) else None
        row = {
            "flash_state": _flash_state_for_upload(upload_state, r.success),
        }
        status = _flash_status(row)
        console.print(f"  {r.miner.ip}: {status} — {r.message or r.error}")

    completed_count = 0
    pending_count = 0
    unknown_count = 0
    failed_count = 0
    for r in results:
        upload_state = (r.data or {}).get("upload_state") if isinstance(r.data, dict) else None
        flash_state = _flash_state_for_upload(upload_state, r.success)
        if flash_state == FLASH_STATE_COMPLETED:
            completed_count += 1
        elif flash_state == FLASH_STATE_VERIFICATION_PENDING:
            pending_count += 1
        elif flash_state == FLASH_STATE_UNKNOWN_AFTER_UPLOAD:
            unknown_count += 1
        else:
            failed_count += 1
    console.print(
        f"\n[bold]{completed_count}/{len(results)} completed; "
        f"{pending_count} upload accepted, verification pending; "
        f"{unknown_count} unknown after upload; {failed_count} failed[/bold]"
    )


# ---------------------------------------------------------------------------
# K230 / Canaan Avalon path (KBURN USB 29F1:0230 — Nano 3/3S/Mini 3, Avalon Q)
# ---------------------------------------------------------------------------


def _k230_target_label(dev) -> str:
    bus = getattr(dev, "bus", None) if dev is not None else None
    addr = getattr(dev, "address", None) if dev is not None else None
    if bus is None and addr is None:
        return "usb:29F1:0230"
    return f"usb:{bus}:{addr}"


def _k230_completion_row(
    *,
    target: str,
    firmware_name: str,
    success: bool,
    flash_state: str,
    transfer_state: str,
    proof_ladder_state: str,
    proof_scope: str,
    confirmation_state: str,
    detail: str,
) -> dict[str, object]:
    return _flash_row(
        target=target,
        operation="k230_usb",
        firmware=firmware_name,
        image_type="kdimg",
        success=success,
        flash_state=flash_state,
        transfer_state=transfer_state,
        verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
        proof_ladder_state=proof_ladder_state,
        proof_scope=proof_scope,
        confirmation_state=confirmation_state,
        detail=detail,
    )


def _k230_open_first():
    """Find + open the first attached K230 (29F1:0230). Tests monkeypatch this."""
    tp = k230_kburn.K230Kburn()
    tp.find()
    tp.open()
    return tp


def _k230_list(console: Console, fmt: str) -> None:
    """Read-only enumeration of K230 USB devices (no erase/write path)."""
    devices = k230_kburn.list_devices()
    if not devices:
        if not k230_kburn.HAVE_PYUSB:
            console.print("[red]pyusb not installed — run:[/red]", end=" ")
            console.print(
                "pip install 'dcent-toolbox[k230]'",
                markup=False,
                highlight=False,
            )
        else:
            console.print(
                "No K230 (29F1:0230) devices found. Put the miner in BOOT mode: "
                "power off, hold the recovery button, plug the USB-A cable, "
                "power on, release after ~2 s."
            )
        return
    for d in devices:
        console.print(
            f"  {d['vid']}:{d['pid']} bus {d.get('bus')} addr {d.get('address')}"
        )
    console.print(
        "\nMode is per-device: run `dcent flash --k230 <model> --k230-probe-only` "
        "to read it (read-only)."
    )


def _k230_print_plan(console: Console, plan: dict) -> None:
    console.print(
        f"\n[bold]K230 flash plan — {plan['model_display']}[/bold] "
        f"({plan['image_info']} / {plan['board_info'] or 'no board id'}, "
        f"kdimg v{plan['kdimg_version']}, {plan['partition_count']} partitions)"
    )
    for e in plan["erase_set"]:
        console.print(f"  erase  {e['offset']} +{e['size']:#x}")
    for w in plan["write_set"]:
        console.print(
            f"  write  {w['nand_offset']} {w['name']} "
            f"({w['content_size']:#x} content -> {w['write_size']:#x} padded)"
        )
    console.print(
        f"  capacity required: {plan['capacity_required']:#x} bytes | "
        f"stream: {plan['bytes_to_stream']:#x} bytes | medium: {plan['medium']}"
    )
    console.print(f"  anti-brick: {plan['anti_brick']}")


def _k230_flash(
    console: Console, args: argparse.Namespace, model: str, *, fmt: str, dry_run: bool
) -> None:
    firmware = getattr(args, "firmware", None)
    firmware_name = Path(firmware).name if firmware else ""
    target = "usb:29F1:0230"

    def _fail(detail: str, *, state: str = FLASH_STATE_FAILED) -> None:
        row = _k230_completion_row(
            target=target,
            firmware_name=firmware_name,
            success=False,
            flash_state=state,
            transfer_state=TRANSFER_STATE_FAILED,
            proof_ladder_state=state,
            proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            detail=detail,
        )
        _print_flash_rows(console, [row], fmt=fmt)

    if not firmware:
        _fail("--firmware/-f (a .kdimg image) is required for --k230 flashing")
        return
    firmware_path = Path(firmware)
    if not firmware_path.exists():
        _fail(f"Firmware file not found: {firmware}")
        return

    # Local parse + FULL verification (header CRC, table CRC, every payload
    # SHA-256) before any device contact.
    try:
        plan = load_and_plan(firmware_path, model, verify=True)
    except (KdimgError, K230FlashError) as exc:
        _fail(f"kdimg rejected: {exc}")
        return

    probe_only = getattr(args, "k230_probe_only", False)
    yes = bool(getattr(args, "yes", False))

    if dry_run:
        if fmt == "table":
            _k230_print_plan(console, plan)
        row = _k230_completion_row(
            target=target,
            firmware_name=firmware_name,
            success=True,
            flash_state=FLASH_STATE_DRY_RUN_READY,
            transfer_state=TRANSFER_STATE_NOT_STARTED,
            proof_ladder_state=FLASH_STATE_DRY_RUN_READY,
            proof_scope=PROOF_SCOPE_LOCAL_ARTIFACT_ONLY,
            confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
            detail=(
                f"kdimg verified locally (CRC32 x2 + per-partition SHA-256); "
                f"{len(plan['erase_set'])} erase spans, {len(plan['write_set'])} partitions "
                f"to write; no device contacted"
            ),
        )
        _print_flash_rows(console, [row], fmt=fmt)
        return

    # Read-only probe path: opens the device for DEV_PROBE/DEV_GET_INFO only
    # and returns — it can NEVER fall through to the destructive flash, even
    # when -y/--yes is also passed.
    if probe_only:
        try:
            tp = _k230_open_first()
        except k230_kburn.K230Error as exc:
            _fail(str(exc))
            return
        try:
            mode = tp.detect_mode()
            label = {
                k230_kburn.DEV_BROM: "BROM",
                k230_kburn.DEV_UBOOT: "loader",
                k230_kburn.DEV_INVALID: "invalid",
            }.get(mode, str(mode))
            detail = f"mode={label} cpu_info={tp.banner!r}"
            if mode == k230_kburn.DEV_UBOOT:
                out_chunk, _in_chunk = tp.probe()
                info = tp.get_info()
                detail += (
                    f" out_chunk={out_chunk} capacity={info.capacity:#x}"
                    f" blk={info.block_size} erase={info.erase_size:#x}"
                )
            row = _k230_completion_row(
                target=_k230_target_label(getattr(tp, "dev", None)),
                firmware_name=firmware_name,
                success=True,
                flash_state=FLASH_STATE_COMPLETED,
                transfer_state=TRANSFER_STATE_NOT_STARTED,
                proof_ladder_state=PROOF_LADDER_LOCAL_ARTIFACT_ONLY,
                proof_scope=PROOF_SCOPE_LOCAL_ARTIFACT_ONLY,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                detail=detail + " (read-only probe, no erase/write)",
            )
            _print_flash_rows(console, [row], fmt=fmt)
        except k230_kburn.K230Error as exc:
            _fail(f"probe failed: {exc}")
        finally:
            try:
                tp.close()
            except Exception:  # noqa: BLE001
                pass
        return

    if not yes:
        if fmt == "table":
            _k230_print_plan(console, plan)
            console.print(
                "\n[yellow]Confirmation required: erase + write are destructive. "
                "Re-run with -y/--yes to flash.[/yellow]"
            )
        row = _k230_completion_row(
            target=target,
            firmware_name=firmware_name,
            success=False,
            flash_state=FLASH_STATE_CONFIRMATION_REQUIRED,
            transfer_state=TRANSFER_STATE_NOT_STARTED,
            proof_ladder_state=FLASH_STATE_CONFIRMATION_REQUIRED,
            proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            detail="plan verified locally; awaiting -y/--yes (no device contacted)",
        )
        _print_flash_rows(console, [row], fmt=fmt)
        return

    # ---- destructive flash from here (-y acknowledged; BROM loader if needed)
    try:
        tp = _k230_open_first()
    except k230_kburn.K230DependencyError as exc:
        _fail(str(exc))
        return
    except k230_kburn.K230Error as exc:
        _fail(str(exc))
        return

    # Destructive flash (-y acknowledged above).
    from dcent_toolbox.core.kdimg import load_kdimg

    try:
        image = load_kdimg(firmware_path)
        mode = tp.detect_mode()
        loader_uploaded = False
        if mode == k230_kburn.DEV_BROM:  # upload the SPI-NAND stage loader first.
            loader_path = (
                Path(args.k230_loader) if getattr(args, "k230_loader", None) else None
            )
            if loader_path is None:
                loader_path = find_loader_file()
            if loader_path is None or not loader_path.is_file():
                _fail(
                    "device is in BROM mode and no SPI-NAND loader was found: pass "
                    "--k230-loader loader_spi_nand.bin (Canaan SDK prebuilt)"
                )
                return
            console.print(f"  uploading stage loader {loader_path.name} …")
            loader_bytes = loader_path.read_bytes()
            tp, loader_uploaded = ensure_loader_mode(
                tp, loader_bytes, reenum=lambda: tp.wait_for_reenum()
            )

        progress = (fmt == "table") and console or None

        def on_stage(name: str) -> None:
            if progress is not None:
                console.print(f"  [bold]{name}[/bold]")

        def on_chunk(sent: int, total: int, part_name: str) -> None:
            if progress is not None:
                pct = (sent * 100) // max(total, 1)
                console.print(f"    {part_name}: {pct}% streamed ({sent:#x}/{total:#x})")

        result = flash_image(tp, image, model, on_stage=on_stage, on_progress=on_chunk)
        if progress is not None:
            console.print(
                "  [yellow]Finalizing — on-device NAND commit + reboot "
                "(can take 30-45 s after 100%).[/yellow]"
            )
        row = _k230_completion_row(
            target=_k230_target_label(getattr(tp, "dev", None)),
            firmware_name=firmware_name,
            success=True,
            flash_state=FLASH_STATE_COMPLETED,
            transfer_state=TRANSFER_STATE_UPLOADED,
            proof_ladder_state=PROOF_LADDER_UPLOAD_ACCEPTED,
            proof_scope=PROOF_SCOPE_IMAGE_WRITTEN_ONLY,
            confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            detail=(
                f"flashed {', '.join(result.partitions_written)} to "
                f"{result.model}; {len(result.erases)} erase spans; "
                f"{result.bytes_written:#x} bytes written; device rebooted; "
                f"boot proof pending (re-probe after reboot)"
                + ("; BROM loader uploaded" if loader_uploaded else "")
            ),
        )
        _print_flash_rows(console, [row], fmt=fmt)
    except (K230FlashError, k230_kburn.K230Error, KdimgError) as exc:
        _fail(f"flash failed: {exc}")
    finally:
        try:
            tp.close()
        except Exception:  # noqa: BLE001 — best-effort close after failure
            pass


def _list_ports(console: Console) -> None:
    """List connected ESP32 USB serial devices."""
    try:
        from dcent_toolbox.transport.esptool_flash import list_esp_devices
    except ImportError:
        console.print("[red]pyserial not installed. Run: pip install pyserial[/red]")
        return

    devices = list_esp_devices()

    if not devices:
        console.print("[yellow]No ESP32 USB devices found.[/yellow]")
        console.print("  Tip: Make sure the device is in download mode (hold BOOT + press RESET)")
        return

    console.print(f"\n[bold]Found {len(devices)} ESP32 device(s):[/bold]\n")
    for dev in devices:
        console.print(f"  [cyan]{dev['port']}[/cyan] — {dev['description']}")
        console.print(f"    VID={dev['vid']} PID={dev['pid']} Serial={dev['serial'] or 'N/A'}")


def _preserve_nvs_default(inspection: FirmwareInspection) -> bool:
    """Default NVS-preserve decision when the operator gave no explicit flag.

    NVS-preserve only matters for a full/merged factory image written at 0x0
    (the NVS partition at 0x9000 sits inside the 0x0..app_end span, so writing
    the merged image clobbers it). App-only images write at 0x20000 and never
    touch NVS; ELF and OTA-update images stay OFF. So the default is ON for
    factory ``esp32_bin`` images only — matching the customer's mental model
    and the keep-config default common browser flashers expose.
    """
    return inspection.kind == "esp32_bin" and inspection.image_type == "factory"


def _resolve_preserve_nvs(preference: bool | None, inspection: FirmwareInspection) -> bool:
    """Resolve the effective NVS-preserve flag.

    NVS-preserve is an esptool ``.bin`` write path, so it never applies to ELF
    images regardless of an explicit ``--preserve-nvs``. Otherwise an explicit
    flag wins; absent a flag, fall back to :func:`_preserve_nvs_default`.
    """
    if inspection.kind != "esp32_bin":
        return False
    if preference is None:
        return _preserve_nvs_default(inspection)
    return bool(preference)


def _run_preserving_flash(
    port: str,
    firmware_path: Path,
    *,
    baud: int,
    erase: bool,
    partition_table: str | None,
    on_progress,
    console: Console,
) -> tuple[bool, str, str]:
    """Run the read->flash->restore->verify NVS-preserving flash.

    Returns ``(success, message, nvs_note)`` where ``nvs_note`` is a short
    ``nvs_preserved=<bool> verify=<state>`` string appended to the completion
    row detail. A verify mismatch (``NvsPreserveError``) is caught and reported
    as a fail-closed row, never swallowed.
    """
    from dcent_toolbox.core.nvs_preserve import (
        NVS_DEFAULT_OFFSET,
        NVS_DEFAULT_SIZE,
        NvsPreserveError,
        flash_preserving_nvs,
    )

    try:
        success, msg, proof = asyncio.run(
            flash_preserving_nvs(
                port,
                str(firmware_path),
                offset=NVS_DEFAULT_OFFSET,
                size=NVS_DEFAULT_SIZE,
                baud=baud,
                erase_first=erase,
                partition_table=partition_table,
                on_progress=on_progress,
                console=console,
            )
        )
    except NvsPreserveError as e:
        return False, str(e), "nvs_preserved=false verify=hash_mismatch"

    note = (
        f"nvs_preserved={str(bool(proof.get('nvs_preserved', False))).lower()} "
        f"verify={proof.get('nvs_verify', 'not_attempted')}"
    )
    return success, msg, note


def _usb_flash(console: Console, args: argparse.Namespace, port: str, *, fmt: str, dry_run: bool) -> None:
    """Flash firmware via USB serial using esptool."""
    firmware_path = Path(args.firmware)
    if not firmware_path.exists():
        console.print(f"[red]Firmware file not found: {args.firmware}[/red]")
        return

    firmware_name = firmware_path.name
    yes = getattr(args, "yes", False)
    inspection = _inspect_firmware_local(firmware_path)
    erase = getattr(args, "erase", False)
    baud = getattr(args, "baud", 460800)
    partition_table = getattr(args, "partition_table", None)
    accept_unsigned = getattr(args, "accept_unsigned_esp_lab_only", False)
    accept_elf_dev = getattr(args, "accept_elf_dev", False)
    structured = fmt in ("json", "csv")
    preserve_nvs = _resolve_preserve_nvs(getattr(args, "preserve_nvs", None), inspection)

    if not inspection.is_esp32_serial_image:
        _validation_failure_rows(
            targets=[port],
            operation="usb_serial",
            firmware_name=firmware_name,
            image_type=inspection.image_type,
            detail=(
                f"Refusing USB serial flash: {inspection.detail} "
                "Use an ESP32 ELF or ESP32 .bin image for USB serial flashing."
            ),
            fmt=fmt,
            dry_run=dry_run,
            yes=yes,
            console=console,
        )
        return

    # FIX 3 — ELF images skip ALL signature validation (they are raw cargo
    # build artifacts with no companion manifest). Gate the customer surface
    # behind an explicit dev flag so an unvalidated ELF is never silently
    # flashed.
    elf_override_used = False
    if inspection.kind == "esp32_elf":
        if not accept_elf_dev:
            _validation_failure_rows(
                targets=[port],
                operation="usb_serial",
                firmware_name=firmware_name,
                image_type=inspection.image_type,
                detail=(
                    "Refusing USB serial flash of an unverified developer ESP ELF "
                    "image: ESP ELF artifacts are NOT signature-validated. Re-run "
                    "with --accept-elf-dev to flash a developer ELF on a bench unit "
                    "you control, or use a signed factory .bin + companion manifest."
                ),
                fmt=fmt,
                dry_run=dry_run,
                yes=yes,
                console=console,
            )
            return
        elf_override_used = True

    manifest_ok, manifest_detail, lab_override_used = _validate_usb_serial_dcentaxe_manifest(
        firmware_path,
        inspection,
        accept_unsigned_esp_lab_only=accept_unsigned,
    )
    if not manifest_ok:
        _validation_failure_rows(
            targets=[port],
            operation="usb_serial",
            firmware_name=firmware_name,
            image_type=inspection.image_type,
            detail=manifest_detail,
            fmt=fmt,
            dry_run=dry_run,
            yes=yes,
            console=console,
        )
        return

    # Loud, non-suppressible warning + confirmation whenever a lab override
    # (unsigned bin OR developer ELF) is engaged. Skipped for dry-run (no
    # device contact). On an interactive decline we cancel before any write.
    if (lab_override_used or elf_override_used) and not dry_run:
        warn_detail = (
            manifest_detail
            if lab_override_used
            else (
                "UNVERIFIED DEVELOPER ELF — LAB ONLY: flashing an unsigned ESP ELF "
                "artifact. Boot/app-valid/mining proof and signature provenance are "
                "NOT proven. Bench unit only."
            )
        )
        if not _emit_esp_override_warning(warn_detail, yes=yes, structured=structured):
            console.print("[yellow]Cancelled[/yellow]")
            return

    if dry_run:
        detail = (
            f"{inspection.detail} Dry run only; no USB probe, erase, write, reset, "
            f"or flash attempted at {baud} baud."
        )
        if manifest_detail:
            detail += f" {manifest_detail}."
        if erase:
            detail += " Erase was requested but not executed."
        if partition_table:
            detail += f" Partition table planned: {partition_table}."
        if preserve_nvs:
            detail += (
                " NVS-preserve is ON: on execute it would dump the NVS partition "
                f"(offset=0x{NVS_PRESERVE_OFFSET:X}, size=0x{NVS_PRESERVE_SIZE:X}), "
                "flash the firmware, write the NVS back, then read-back verify it. "
                "Use --no-preserve-nvs to flash without preserving config."
            )
        else:
            detail += " NVS-preserve is OFF (config partition is not preserved)."
        _print_flash_rows(
            console,
            [
                _flash_row(
                    target=port,
                    operation="usb_serial",
                    firmware=firmware_name,
                    image_type=inspection.image_type,
                    success=True,
                    flash_state=FLASH_STATE_DRY_RUN_READY,
                    transfer_state=TRANSFER_STATE_NOT_STARTED,
                    verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
                    proof_ladder_state=FLASH_STATE_DRY_RUN_READY,
                    proof_scope=PROOF_SCOPE_LOCAL_ARTIFACT_ONLY,
                    confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                    detail=detail,
                )
            ],
            fmt,
        )
        return

    # Detect firmware type
    fw_type = "elf" if inspection.kind == "esp32_elf" else "bin"
    type_label = {
        "elf": "ELF binary (cargo build)",
        "bin": f"ESP32 {inspection.image_type} image (.bin)",
    }[fw_type]

    if not yes:
        if structured:
            _print_flash_rows(
                console,
                [
                    _flash_row(
                        target=port,
                        operation="usb_serial",
                        firmware=firmware_name,
                        image_type=inspection.image_type,
                        success=False,
                        flash_state=FLASH_STATE_CONFIRMATION_REQUIRED,
                        transfer_state=TRANSFER_STATE_NOT_STARTED,
                        verification_state=VERIFICATION_STATE_NOT_ATTEMPTED,
                        proof_ladder_state=FLASH_STATE_CONFIRMATION_REQUIRED,
                        proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                        confirmation_state=CONFIRMATION_STATE_REQUIRED,
                        detail="USB flash execution requires --yes after reviewing the dry-run plan.",
                    )
                ],
                fmt,
            )
            return
        console.print(f"[cyan]Firmware type: {type_label}[/cyan]")
        action = "Erase + flash" if erase else "Flash"
        console.print(f"\n[bold yellow]{action} {firmware_path.name} via USB ({port})[/bold yellow]")
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return
    elif not structured:
        console.print(f"[cyan]Firmware type: {type_label}[/cyan]")

    # Validate .bin files after the confirmation gate; dry-run only uses local classification.
    validation_msg = ""
    if fw_type == "bin":
        try:
            from dcent_toolbox.core.firmware_validator import validate_esp32_binary
            valid, msg = validate_esp32_binary(firmware_path)
            if not valid:
                detail = f"Invalid firmware: {msg}"
                if structured:
                    _print_flash_rows(
                        console,
                        [_usb_flash_completion_row(
                            port=port,
                            firmware_name=firmware_name,
                            image_type=inspection.image_type,
                            success=False,
                            detail=detail,
                        )],
                        fmt,
                    )
                else:
                    console.print(f"[red]{detail}[/red]")
                return
            validation_msg = msg
            if not structured:
                console.print(f"[green]Firmware validated: {msg}[/green]")
        except Exception:
            pass

    try:
        from dcent_toolbox.transport.esptool_flash import usb_flash
    except ImportError:
        detail = "Flash tools not found. Run: pip install 'dcent-toolbox[esp]'"
        if structured:
            _print_flash_rows(
                console,
                [_usb_flash_completion_row(
                    port=port,
                    firmware_name=firmware_name,
                    image_type=inspection.image_type,
                    success=False,
                    detail=detail,
                )],
                fmt,
            )
        else:
            console.print(f"[red]{detail}[/red]")
            console.print("[dim]For ELF support, also install: cargo install espflash[/dim]")
        return

    nvs_note = ""
    if structured:
        if preserve_nvs:
            success, result_msg, nvs_note = _run_preserving_flash(
                port, firmware_path, baud=baud, erase=erase,
                partition_table=partition_table, on_progress=None, console=console,
            )
        else:
            success, result_msg = asyncio.run(usb_flash(
                port, str(firmware_path), baud=baud, erase_first=erase,
                partition_table=partition_table,
            ))
    else:
        from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.percentage:>3.0f}%"),
            console=console,
        ) as progress:
            task = progress.add_task("Flashing...", total=100)

            def on_progress(pct: int, msg: str):
                progress.update(task, completed=pct, description=msg)

            if preserve_nvs:
                success, result_msg, nvs_note = _run_preserving_flash(
                    port, firmware_path, baud=baud, erase=erase,
                    partition_table=partition_table, on_progress=on_progress,
                    console=console,
                )
            else:
                success, result_msg = asyncio.run(usb_flash(
                    port, str(firmware_path), baud=baud, erase_first=erase,
                    partition_table=partition_table, on_progress=on_progress,
                ))

    detail_parts: list[str] = []
    if validation_msg:
        detail_parts.append(validation_msg)
    if result_msg:
        detail_parts.append(result_msg)
    if nvs_note:
        detail_parts.append(nvs_note)
    detail = "; ".join(detail_parts) if detail_parts else ""

    if structured:
        _print_flash_rows(
            console,
            [_usb_flash_completion_row(
                port=port,
                firmware_name=firmware_name,
                image_type=inspection.image_type,
                success=success,
                detail=detail,
            )],
            fmt,
        )
        return

    if success:
        console.print(f"\n[green bold]Success:[/green bold] {result_msg}")
        # HONESTY: USB serial "success" is only the image-write boundary —
        # the device is not re-probed, so boot / app-valid / mining proof stays
        # pending (proof ladder = upload_accepted, scope = image_written_only).
        console.print(
            "[dim]Image written + verified by the serial tool; "
            "boot / app-valid / mining require follow-up verification "
            "(upload_accepted).[/dim]"
        )
        if nvs_note:
            console.print(f"[dim]NVS-preserve: {nvs_note}[/dim]")
        # Hard-reset device if requested
        reset = getattr(args, "reset", False)
        if reset:
            _hard_reset(console, port, baud)
    else:
        console.print(f"\n[red bold]Failed:[/red bold] {result_msg}")


def _hard_reset(console: Console, port: str, baud: int = 460800) -> None:
    """Send a hard reset to an ESP32 via esptool (RTS/DTR toggle)."""
    console.print("[cyan]Resetting device...[/cyan]")
    try:
        import serial  # type: ignore
        with serial.Serial(port, baud) as ser:
            ser.dtr = False
            ser.rts = True
            import time
            time.sleep(0.1)
            ser.rts = False
            ser.dtr = False
            time.sleep(0.1)
        console.print("[green]Device reset complete[/green]")
    except ImportError:
        # Fall back to esptool run command
        import subprocess
        result = subprocess.run(
            [sys.executable, "-m", "esptool", "--port", port, "run"],
            capture_output=True, text=True,
        )
        if result.returncode == 0:
            console.print("[green]Device reset complete (esptool run)[/green]")
        else:
            console.print(f"[yellow]Reset may have failed: {result.stderr[-200:]}[/yellow]")
    except Exception as e:
        console.print(f"[yellow]Reset failed: {e}[/yellow]")
