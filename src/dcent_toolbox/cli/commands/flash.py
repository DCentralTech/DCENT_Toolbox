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
    and TNA's default ``keepConfig=true``.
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
