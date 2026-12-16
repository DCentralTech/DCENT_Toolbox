# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""flash command — flash firmware to miners (web upload or USB serial)."""

from __future__ import annotations

import argparse
import asyncio
import csv
import hashlib
import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from rich.console import Console

from dcent_toolbox import __version__ as DCENT_TOOLBOX_VERSION
from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core import k230_execution_contract as k230_execution_contract_module
from dcent_toolbox.core import k230_factory_recovery as k230_factory_recovery_module
from dcent_toolbox.core import (
    k230_factory_recovery_consumption as k230_factory_recovery_consumption_module,
)
from dcent_toolbox.core import k230_fingerprint as k230_fingerprint_module
from dcent_toolbox.core import k230_flasher as k230_flasher_module
from dcent_toolbox.core import kdimg as kdimg_module
from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    inspect_archive_contract,
    web_upload_rejection,
)
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.k230_fingerprint import (
    K230FingerprintError,
    K230FingerprintResult,
    load_trusted_read_lba_loader,
)
from dcent_toolbox.core.k230_factory_recovery import (
    K230_FACTORY_RECOVERY_MIN_REMAINING_BEFORE_USB_SECONDS,
    K230FactoryRecoveryError,
    NANO3_FACTORY_RECOVERY_DONOR_REVISION,
    NANO3_FACTORY_RECOVERY_EXECUTION_PROFILE,
    NANO3_FACTORY_RECOVERY_FINGERPRINT_PROFILE,
    k230_factory_recovery_component_identity,
    reverify_k230_factory_recovery_authorization,
    verify_k230_factory_recovery_bundle,
)
from dcent_toolbox.core.k230_factory_recovery_consumption import (
    K230FactoryRecoveryConsumptionError,
    consume_k230_factory_recovery_once,
)
from dcent_toolbox.core.k230_flasher import (
    K230FlashError,
    K230_MODELS,
    ensure_loader_mode,
    find_loader_file,
    flash_image,
    load_and_plan,
    plan_flash,
)
from dcent_toolbox.core.k230_release_manifest import (
    K230ReleaseManifestError,
    verify_k230_release_bundle,
)
from dcent_toolbox.core.kdimg import (
    KDIMG_MAX_BYTES,
    KdImage,
    KdimgError,
    decompress_kdimg_bytes,
)
from dcent_toolbox.core import nano3s_install_warning as nano3s_warning
from dcent_toolbox.core.nano3_deployment_permit import (
    NANO3_DEPLOYMENT_PERMIT_MAX_BYTES,
    NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES,
    Nano3DeploymentPermitError,
    verify_nano3_deployment_permit,
)
from dcent_toolbox.core.nano3_permit_consumption import (
    Nano3PermitConsumptionError,
    consume_nano3_deployment_permit_once,
)
from dcent_toolbox.core.nano3_fixture_erase_boundary import (
    NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA,
)
from dcent_toolbox.core.nano3_runtime_schema_policy import (
    Nano3RuntimeSchemaPolicyError,
    build_nano3_runtime_schema_selector,
    require_nano3_runtime_schema,
)
from dcent_toolbox.core.nano3_production_qualification import (
    NANO3_PROTECTED_COEXISTENCE_SCOPE,
)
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
PROOF_SCOPE_TARGET_CONTACTED_NO_NAND_MUTATION = (
    "target_contacted_no_nand_mutation"
)
PROOF_SCOPE_TARGET_CONTACTED_NAND_OUTCOME_UNKNOWN = (
    "target_contacted_nand_outcome_unknown"
)

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

# K230 is the only flash route in this module with a synchronous, single-target
# result contract.  Keep its validation/admission/runtime failures on one stable
# CLI status so scripts cannot mistake a rendered BLOCKED row for success.
K230_EXIT_FAILURE = 2
NANO3_DEPLOYMENT_PERMIT_MIN_REMAINING_BEFORE_ERASE_S = 300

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
                *(["risk_warning", "risk_acknowledged", "risk_scope", "risk_flag"] if any("risk_warning" in row for row in rows) else []),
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
    device: str = "", accept_ds4432u_risk=(), payload_digest=None, risk_fields=None, plan_only=False,
) -> tuple[bool, str, bool]:
    """Validate DCENT_axe bundle metadata before USB serial flashing.

    Returns ``(ok, detail, lab_override_used)``. Delegates the fail-closed
    signed-manifest decision to the shared
    :func:`firmware_validator.validate_dcentaxe_esp_flash` so the USB CLI, the
    OTA paths, and the TUI wrappers all enforce ONE content-triggered gate. ELF
    images are gated separately by ``--accept-elf-dev`` in the caller, so this
    only manifest-gates classified ``esp32_bin`` images.
    """
    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    if inspection.kind == "esp32_elf":
        risk = electrical_warning(None, "factory", device, accepted=accept_ds4432u_risk, image=firmware_path,
                                  payload_digest=payload_digest)
        if risk_fields is not None:
            risk_fields.update(risk.fields())
        Console(stderr=True).print(risk.detail(), markup=False)
        return plan_only or not risk.pending, risk.detail(), False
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
    if gate.manifest_verified and payload_digest is not None and gate.manifest.factory_payload["sha256"] != payload_digest:
        return False, "Factory payload changed while validating", False
    if gate.ok:
        risk = electrical_warning(gate, "factory", device, accepted=accept_ds4432u_risk, image=firmware_path,
                                  payload_digest=payload_digest)
        if risk:
            if risk_fields is not None:
                risk_fields.update(risk.fields())
            Console(stderr=True).print(risk.detail(), markup=False)
            return plan_only or not risk.pending, gate.detail + " " + risk.detail(), gate.lab_override_used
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
    risk_fields=None,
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
            ) | (risk_fields or {})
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
        "--k230-release-manifest",
        metavar="FILE",
        help=(
            "Signed release sidecar (default: <firmware>.release.json). "
            "Required before a destructive K230 flash."
        ),
    )
    p.add_argument(
        "--k230-release-signature",
        metavar="FILE",
        help=(
            "Raw detached Ed25519 signature (default: <manifest>.sig). "
            "Verified against the pinned D-Central release key."
        ),
    )
    p.add_argument(
        "--k230-rollback-artifact",
        metavar="FILE",
        help=(
            "Factory rollback KDIMG (default: manifest-declared sibling). "
            "Its identity and donor-exact changed-slot coverage are verified locally."
        ),
    )
    p.add_argument(
        "--k230-factory-recovery-bundle",
        metavar="DIR",
        help=(
            "Exact four-file bundle: purpose-separated engineering recovery "
            "manifest/signature plus independent operator acknowledgement/"
            "signature. This selects recovery instead of mutation-release."
        ),
    )
    p.add_argument(
        "--k230-factory-recovery-unit-asset-id",
        metavar="ID",
        help="Exact operator-custodied unit identity bound by recovery authorization.",
    )
    p.add_argument(
        "--k230-factory-recovery-operator-id",
        metavar="ID",
        help=(
            "Exact operator identity bound by the independent, domain-separated "
            "operator acknowledgement signature."
        ),
    )
    p.add_argument(
        "--k230-factory-recovery-fingerprint-sha256",
        metavar="SHA256",
        help=(
            "Expected exact-unit stock-chain fingerprint bound by recovery "
            "authorization and checked read-only again before NAND mutation."
        ),
    )
    p.add_argument(
        "--k230-safety-qualification",
        metavar="FILE",
        help="Canonical, separately signed Nano 3 physical-safety qualification record.",
    )
    p.add_argument(
        "--k230-safety-signature",
        metavar="FILE",
        help="Raw detached Ed25519 signature over the exact safety qualification bytes.",
    )
    p.add_argument(
        "--k230-safety-public-key",
        metavar="FILE",
        help="Independent safety-authority Ed25519 public key (raw hex or PEM).",
    )
    p.add_argument(
        "--k230-safety-evidence-root",
        metavar="DIR",
        help="Directory containing every typed evidence file named by the qualification.",
    )
    p.add_argument(
        "--k230-live-proof",
        metavar="FILE",
        help=(
            "Production-promotion live-proof record; it must be the exact signed "
            "manifest sibling. First-deployment manifests do not accept one."
        ),
    )
    p.add_argument(
        "--k230-live-proof-evidence-root",
        metavar="DIR",
        help=(
            "Directory containing every typed evidence file named by the protected "
            "coexistence live proof."
        ),
    )
    p.add_argument(
        "--k230-live-proof-signature",
        metavar="FILE",
        help=(
            "Raw detached safety-authority Ed25519 signature over the exact "
            "production live-proof record."
        ),
    )
    p.add_argument(
        "--k230-authorization-class",
        choices=(NANO3_PROTECTED_COEXISTENCE_SCOPE,),
        help=(
            "Exact signed safety scope expected by this operation. Native production "
            "remains unavailable until final-runtime attestation is implemented."
        ),
    )
    p.add_argument(
        "--k230-deployment-permit",
        metavar="FILE",
        help=(
            "Canonical safety-signed, short-lived attended deployment permit. "
            "Required for a destructive Nano 3 protected-coexistence flash."
        ),
    )
    p.add_argument(
        "--k230-deployment-permit-signature",
        metavar="FILE",
        help="Raw detached Ed25519 signature over the exact deployment permit bytes.",
    )
    p.add_argument(
        "--k230-unit-asset-id",
        metavar="ID",
        help=(
            "Exact physical Nano 3 asset ID confirmed by the attended preflight; "
            "this is permit-attested, not USB-observed."
        ),
    )
    p.add_argument(
        "--backup-manifest",
        metavar="FILE",
        help=(
            "Nano 3S backup-first manifest JSON mapping backed-up config paths "
            "to their SHA-256 digests (enforced by nano3s_install_warning)."
        ),
    )
    p.add_argument(
        "--full-backup-receipt",
        metavar="FILE",
        help=(
            "Restore-verified full NAND backup receipt JSON "
            "({backup_sha256, restored_sha256, restore_verified: true}) for "
            "non-A/B Nano 3S writes."
        ),
    )
    p.add_argument(
        "--skip-backup",
        action="store_true",
        help=(
            "Skip Nano 3S pre-flash backup ONLY when paired with the distinct "
            "severe-warning --skip-backup-ack identity."
        ),
    )
    p.add_argument(
        "--skip-backup-ack",
        metavar="SHA256",
        help=(
            "Distinct severe-warning identity from nano3s_install_warning."
            "skip_backup_warning_identity() required with --skip-backup."
        ),
    )
    data_policy = p.add_mutually_exclusive_group()
    data_policy.add_argument(
        "--erase-data",
        action="store_true",
        help=(
            "Explicit destructive opt-in: erase/reset the model's persistent-data "
            "region and write data partitions from the image. This removes saved "
            "Wi-Fi and device configuration and requires evidenced model geometry."
        ),
    )
    data_policy.add_argument(
        "--no-data-erase",
        action="store_true",
        help=(
            "Explicitly attest that persistent data is preserved by default. "
            "Optional on the mutation-release rail, but "
            "mandatory on the factory-recovery rail. Cannot be combined with "
            "--erase-data."
        ),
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
    from dcent_toolbox.core.esp_rail_risk import add_ds4432u_argument
    add_ds4432u_argument(p)
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int | None:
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
        return _k230_flash(console, args, k230_model, fmt=fmt, dry_run=dry_run)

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


def _read_bounded_local_file(path_value: str, *, maximum: int, label: str) -> bytes:
    """Read one authorization file into bounded, retained memory."""

    try:
        with Path(path_value).open("rb") as stream:
            data = stream.read(maximum + 1)
    except OSError as exc:
        raise Nano3DeploymentPermitError(f"cannot read {label}: {exc}") from exc
    if not data or len(data) > maximum:
        raise Nano3DeploymentPermitError(
            f"{label} size is outside the admitted 1..{maximum} byte bound"
        )
    return data


def _sha256_exact_local_file(
    path_value: str | Path, *, expected_size: int, label: str
) -> str:
    """Re-hash one previously admitted file with an exact signed size bound."""

    if (
        not isinstance(expected_size, int)
        or isinstance(expected_size, bool)
        or expected_size <= 0
    ):
        raise K230FlashError(f"{label} has an invalid verified size bound")
    digest = hashlib.sha256()
    remaining = expected_size
    try:
        with Path(path_value).open("rb") as stream:
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise K230FlashError(
                        f"{label} changed after admission (truncated before "
                        f"{expected_size} bytes)"
                    )
                digest.update(chunk)
                remaining -= len(chunk)
            if stream.read(1):
                raise K230FlashError(
                    f"{label} changed after admission (grew beyond "
                    f"{expected_size} bytes)"
                )
    except OSError as exc:
        raise K230FlashError(
            f"cannot re-hash {label} at destructive boundary: {exc}"
        ) from exc
    return digest.hexdigest()


def _read_exact_local_file(
    path_value: str | Path, *, expected_size: int, label: str
) -> bytes:
    """Retain one exact-size recovery artifact as immutable session bytes."""

    if (
        not isinstance(expected_size, int)
        or isinstance(expected_size, bool)
        or expected_size <= 0
    ):
        raise K230FlashError(f"{label} has an invalid verified size bound")
    try:
        with Path(path_value).open("rb") as stream:
            data = stream.read(expected_size + 1)
    except OSError as exc:
        raise K230FlashError(f"cannot retain {label}: {exc}") from exc
    if len(data) != expected_size:
        raise K230FlashError(
            f"{label} changed after admission (expected exactly "
            f"{expected_size} bytes, retained {len(data)})"
        )
    return data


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


def _k230_open_destructive() -> tuple[
    k230_kburn.K230Kburn, k230_kburn.K230UsbTopology
]:
    """Open one unambiguous K230 and retain its stable physical USB path.

    This enforces fail-closed topology continuity inside the trusted toolbox
    process. It is not a cryptographic capability against hostile in-process
    code or a substitute for independently custodied fixture enforcement.
    """

    tp = k230_kburn.K230Kburn()
    tp.find(require_unique=True, require_topology=True)
    topology = tp.require_usb_topology()
    tp.open()
    return tp, topology


def _k230_list(console: Console, fmt: str) -> None:
    """Read-only enumeration of K230 USB devices (no erase/write path)."""
    devices = k230_kburn.list_devices()
    if fmt == "json":
        print(
            json.dumps(
                {
                    "devices": devices,
                    "pyusb_available": bool(k230_kburn.HAVE_PYUSB),
                },
                indent=2,
            )
        )
        return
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
    execution = plan["execution"]
    if execution["readback"]["required"]:
        writes = {write["name"]: write for write in plan["write_set"]}
        erases = {erase["offset"]: erase for erase in plan["erase_set"]}
        for name in execution["write_order"]:
            write = writes[name]
            erase = erases[write["nand_offset"]]
            console.print(f"  erase  {erase['offset']} +{erase['size']:#x} ({name})")
            console.print(
                f"  write  {write['nand_offset']} {name} "
                f"({write['content_size']:#x} content -> "
                f"{write['write_size']:#x} padded)"
            )
            console.print(
                f"  verify {write['nand_offset']} {name} byte-exact read-back "
                f"(requests <= {execution['readback']['maximum_request_bytes']:#x})"
            )
    else:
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
    fingerprint = plan["fingerprint"]
    console.print(
        f"  admission: pinned loader + {fingerprint['profile_revision']} "
        f"({fingerprint['bytes_to_read']:#x} read-only bytes before erase)"
    )
    console.print(
        f"  executor: {execution['profile']} ({execution['destructive_order']})"
    )
    release = plan.get("release_manifest")
    if release:
        mutations = ", ".join(release["mutation_slots"])
        console.print(
            f"  release: Ed25519 verified; {release['model_profile_revision']}; "
            f"donor {release['donor_revision']}; mutations {mutations}; "
            f"rollback {release['rollback_sha256']}; executor "
            f"{release['execution_profile']}"
        )
    data_policy = plan["persistent_data"]
    if data_policy == "erase_requested":
        console.print(
            "  [bold red]persistent data: ERASE REQUESTED "
            "(--erase-data; Wi-Fi/config will be reset)[/bold red]"
        )
    else:
        preserved = ", ".join(plan["preserved_partitions"]) or "model data region"
        console.print(f"  persistent data: preserved ({preserved})")
    console.print(f"  anti-brick: {plan['anti_brick']}")


def _nano3_destructive_runtime_refusal() -> str:
    """Return the fail-closed reason for the unimplemented mutation runtime.

    A runtime schema selector proves only which contract was presented.  It is
    deliberately never treated as a capability to contact or mutate a unit.
    """
    try:
        require_nano3_runtime_schema(
            record_bytes=build_nano3_runtime_schema_selector(
                schema=NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA
            ),
            intended_role="fixture-erase-boundary",
        )
    except Nano3RuntimeSchemaPolicyError as exc:
        return (
            "Nano 3 destructive runtime is disabled before USB contact: "
            "fixture-erase boundary v2 is structurally verified but no "
            f"non-bypassable runtime implementation exists ({exc})"
        )
    return (
        "Nano 3 destructive runtime policy returned only a schema "
        "classification, never a verified mutation capability; refusing "
        "before USB contact"
    )


_K230_FACTORY_RECOVERY_IMPORT_COMPONENTS: tuple[dict, ...] = ()


def _collect_factory_recovery_components() -> tuple[dict, ...]:
    modules = (
        sys.modules[__name__],
        k230_factory_recovery_module,
        k230_factory_recovery_consumption_module,
        k230_execution_contract_module,
        k230_fingerprint_module,
        k230_flasher_module,
        kdimg_module,
        k230_kburn,
    )
    return tuple(
        sorted(
            (
                k230_factory_recovery_component_identity(module)
                for module in modules
            ),
            key=lambda item: item["module"],
        )
    )


def _current_flasher_identity() -> tuple[str, int, tuple[dict, ...]]:
    """Return the retained import-time source/runtime identity receipt."""

    if not _K230_FACTORY_RECOVERY_IMPORT_COMPONENTS:
        raise K230FactoryRecoveryError(
            "factory-recovery import identity receipt was not initialized"
        )
    flash_identity = next(
        component
        for component in _K230_FACTORY_RECOVERY_IMPORT_COMPONENTS
        if component["module"] == __name__
    )
    return (
        str(flash_identity["source_sha256"]),
        int(flash_identity["source_size_bytes"]),
        _K230_FACTORY_RECOVERY_IMPORT_COMPONENTS,
    )


def _revalidate_factory_recovery_components_before_usb() -> None:
    """Refuse source replacement or executing-code drift after import."""

    current = _collect_factory_recovery_components()
    if current != _K230_FACTORY_RECOVERY_IMPORT_COMPONENTS:
        raise K230FactoryRecoveryError(
            "factory-recovery safety-critical component identity changed after import"
        )


def _k230_factory_recovery(
    console: Console,
    args: argparse.Namespace,
    model: str,
    *,
    fmt: str,
    dry_run: bool,
) -> int:
    """Run the purpose-separated Nano 3 factory-recovery authorization rail."""

    firmware_value = getattr(args, "firmware", None)
    firmware_name = Path(firmware_value).name if firmware_value else ""
    target = "usb:29F1:0230"
    target_contacted = False
    mutation_boundary_admitted = False
    authorization_consumed = False

    def fail(detail: str, *, state: str = FLASH_STATE_FAILED) -> int:
        if mutation_boundary_admitted:
            proof_scope = PROOF_SCOPE_TARGET_CONTACTED_NAND_OUTCOME_UNKNOWN
        elif target_contacted:
            proof_scope = PROOF_SCOPE_TARGET_CONTACTED_NO_NAND_MUTATION
        else:
            proof_scope = PROOF_SCOPE_NOT_TARGET_CONTACTED
        if authorization_consumed:
            detail += (
                "; recovery authorization is consumed in the operator-local "
                "ledger; a newly signed authorization is required before retry"
            )
        row = _k230_completion_row(
            target=target,
            firmware_name=firmware_name,
            success=False,
            flash_state=state,
            transfer_state=TRANSFER_STATE_FAILED,
            proof_ladder_state=state,
            proof_scope=proof_scope,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            detail=detail,
        )
        row["operation"] = "k230_factory_recovery"
        _print_flash_rows(console, [row], fmt=fmt)
        return K230_EXIT_FAILURE

    if model != "nano3":
        return fail("factory-recovery authorization is restricted to model nano3")
    mutation_authority_options = (
        "k230_release_manifest",
        "k230_release_signature",
        "k230_rollback_artifact",
        "k230_safety_qualification",
        "k230_safety_signature",
        "k230_safety_public_key",
        "k230_safety_evidence_root",
        "k230_live_proof",
        "k230_live_proof_signature",
        "k230_live_proof_evidence_root",
        "k230_authorization_class",
        "k230_deployment_permit",
        "k230_deployment_permit_signature",
        "k230_unit_asset_id",
    )
    mixed = [
        "--" + name.replace("_", "-")
        for name in mutation_authority_options
        if getattr(args, name, None)
    ]
    if mixed:
        return fail(
            "factory-recovery and mutation-release authority inputs are mutually "
            "exclusive; remove " + ", ".join(mixed)
        )
    if getattr(args, "k230_probe_only", False):
        return fail(
            "factory-recovery authorization cannot be combined with probe-only mode"
        )
    erase_data = bool(getattr(args, "erase_data", False))
    no_data_erase = bool(getattr(args, "no_data_erase", False))
    if erase_data or not no_data_erase:
        return fail(
            "factory recovery requires explicit --no-data-erase and forbids --erase-data"
        )
    if not firmware_value:
        return fail("--firmware/-f is required for factory recovery")
    firmware_path = Path(firmware_value)
    if not firmware_path.is_file():
        return fail("factory-recovery artifact is not a regular local file")

    bundle_root = getattr(args, "k230_factory_recovery_bundle", None)
    unit_asset_id = getattr(
        args, "k230_factory_recovery_unit_asset_id", None
    )
    operator_id = getattr(args, "k230_factory_recovery_operator_id", None)
    expected_fingerprint_sha256 = getattr(
        args, "k230_factory_recovery_fingerprint_sha256", None
    )
    missing = [
        option
        for option, value in (
            ("--k230-factory-recovery-bundle", bundle_root),
            ("--k230-factory-recovery-unit-asset-id", unit_asset_id),
            ("--k230-factory-recovery-operator-id", operator_id),
            (
                "--k230-factory-recovery-fingerprint-sha256",
                expected_fingerprint_sha256,
            ),
        )
        if not value
    ]
    if missing:
        return fail("factory-recovery admission requires " + ", ".join(missing))

    try:
        # Retain the exact payload used for parsing and execution. Path changes
        # after this point cannot alter the bytes written by this process.
        artifact_bytes = firmware_path.read_bytes()
        image = KdImage(artifact_bytes)
        image.verify_all()
        plan = plan_flash(image, model, erase_data=False)
        (
            flasher_sha256,
            flasher_size_bytes,
            flasher_components,
        ) = _current_flasher_identity()
        verification = verify_k230_factory_recovery_bundle(
            artifact_bytes=artifact_bytes,
            bundle_root=bundle_root,
            model=model,
            no_data_erase=no_data_erase,
            erase_data=erase_data,
            unit_asset_id=unit_asset_id,
            operator_id=operator_id,
            expected_fingerprint_sha256=expected_fingerprint_sha256,
            flasher_version=DCENT_TOOLBOX_VERSION,
            flasher_sha256=flasher_sha256,
            flasher_size_bytes=flasher_size_bytes,
            flasher_components=flasher_components,
            loader_sha256=plan["loader_sha256"],
        )
    except (OSError, KdimgError, K230FlashError, K230FactoryRecoveryError) as exc:
        return fail(f"signed factory-recovery bundle rejected: {exc}")

    plan["execution"] = {
        "profile": NANO3_FACTORY_RECOVERY_EXECUTION_PROFILE,
        "model": "nano3",
        "destructive_order": "canonical-system-erases-then-12-stock-slot-writes",
        "write_order": [write["name"] for write in plan["write_set"]],
        "readback": {
            "required": False,
            "comparison": "post-rollback-stock-proof-required-after-reboot",
            "maximum_request_bytes": None,
        },
        "active_slot_disturbance_gate": None,
        "selector_commit": "none",
        "automatic_fallback_proven": False,
        "live_power_loss_atomicity_proven": False,
    }
    plan["factory_recovery"] = {
        "signature_verified": True,
        "manifest_sha256": verification.manifest_sha256,
        "signature_sha256": verification.signature_sha256,
        "authorization_id": verification.authorization_id,
        "expires_at_utc": verification.expires_at_utc,
        "key_id": verification.key_id,
        "unit_asset_id": verification.unit_asset_id,
        "expected_fingerprint_sha256": verification.fingerprint_sha256,
        "artifact_sha256": verification.artifact_sha256,
        "persistent_data_interval": "[0x06400000,0x08000000)",
        "operator_authorization": True,
        "operator_id": verification.operator_id,
        "operator_key_id": verification.operator_key_id,
        "operator_ack_sha256": verification.operator_ack_sha256,
        "authorization_a_granted": False,
        "mutation_release_authorized": False,
    }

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
                "signed factory-recovery authorization verified locally "
                "(purpose-separated Ed25519); exact historical stock artifact; "
                "12 canonical slots in [0x00000000,0x06400000); persistent data "
                "preserved at [0x06400000,0x08000000); explicit --no-data-erase; "
                f"unit {verification.unit_asset_id}; fingerprint "
                f"{verification.fingerprint_sha256}; flasher "
                f"{verification.flasher_version}/{verification.flasher_sha256}; "
                f"independent operator acknowledgement {verification.operator_id}/"
                f"{verification.operator_ack_sha256}; Authorization A not granted; "
                "authorization not consumed; no device contacted"
            ),
        )
        row["operation"] = "k230_factory_recovery"
        _print_flash_rows(console, [row], fmt=fmt)
        return 0

    if not bool(getattr(args, "yes", False)):
        row = _k230_completion_row(
            target=target,
            firmware_name=firmware_name,
            success=False,
            flash_state=FLASH_STATE_CONFIRMATION_REQUIRED,
            transfer_state=TRANSFER_STATE_NOT_STARTED,
            proof_ladder_state=FLASH_STATE_CONFIRMATION_REQUIRED,
            proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            detail=(
                "factory-recovery plan verified locally; awaiting -y/--yes; "
                "authorization not consumed; no device contacted"
            ),
        )
        row["operation"] = "k230_factory_recovery"
        _print_flash_rows(console, [row], fmt=fmt)
        return K230_EXIT_FAILURE

    loader_path = (
        Path(args.k230_loader)
        if getattr(args, "k230_loader", None)
        else find_loader_file()
    )
    if loader_path is None or not loader_path.is_file():
        return fail(
            "no trusted SPI-NAND loader was found; supply the pinned loader locally"
        )
    try:
        loader_bytes = load_trusted_read_lba_loader(loader_path)
        _revalidate_factory_recovery_components_before_usb()
        final_verification = reverify_k230_factory_recovery_authorization(
            verification,
            artifact_bytes=artifact_bytes,
            model=model,
            no_data_erase=no_data_erase,
            erase_data=erase_data,
            unit_asset_id=unit_asset_id,
            operator_id=operator_id,
            expected_fingerprint_sha256=expected_fingerprint_sha256,
        )
    except (K230FingerprintError, K230FactoryRecoveryError) as exc:
        return fail(f"factory-recovery final local admission rejected: {exc}")
    if final_verification.manifest_sha256 != verification.manifest_sha256:
        return fail("factory-recovery authorization identity changed before USB")
    remaining = (
        final_verification.expires_at_utc
        - final_verification.verification_time_utc
    )
    if remaining < K230_FACTORY_RECOVERY_MIN_REMAINING_BEFORE_USB_SECONDS:
        return fail(
            "factory-recovery authorization has insufficient validity remaining "
            "before USB contact"
        )
    try:
        consume_k230_factory_recovery_once(
            operation_nonce=verification.operation_nonce,
            authorization_manifest_sha256=verification.manifest_sha256,
            artifact_sha256=verification.artifact_sha256,
            unit_asset_id=verification.unit_asset_id,
            fingerprint_sha256=verification.fingerprint_sha256,
        )
        authorization_consumed = True
    except K230FactoryRecoveryConsumptionError as exc:
        return fail(f"factory-recovery replay gate rejected before USB: {exc}")

    try:
        tp, initial_usb_topology = _k230_open_destructive()
        target_contacted = True
    except (k230_kburn.K230DependencyError, k230_kburn.K230Error) as exc:
        return fail(str(exc))

    try:
        mode = tp.detect_mode()
        if mode == k230_kburn.DEV_UBOOT:
            return fail(
                "factory recovery refuses an already-running loader because its "
                "code identity cannot be attested"
            )
        if mode != k230_kburn.DEV_BROM:
            return fail("device is not in the required K230 BootROM mode")
        tp, loader_uploaded = ensure_loader_mode(
            tp,
            loader_bytes,
            reenum=lambda: tp.wait_for_reenum(
                expected_topology=initial_usb_topology,
                require_unique=True,
            ),
        )
        if not loader_uploaded:
            raise K230FlashError(
                "attested loader upload did not occur; refusing factory recovery"
            )

        def before_first_erase(fingerprint: K230FingerprintResult) -> None:
            nonlocal mutation_boundary_admitted

            expected = verification
            if (
                not fingerprint.accepted
                or fingerprint.model != "nano3"
                or fingerprint.profile_revision
                != NANO3_FACTORY_RECOVERY_FINGERPRINT_PROFILE
                or fingerprint.accepted_revision
                != NANO3_FACTORY_RECOVERY_DONOR_REVISION
                or fingerprint.fingerprint_sha256 != expected.fingerprint_sha256
                or fingerprint.capacity != 0x08000000
                or fingerprint.block_size != 0x800
                or fingerprint.erase_size != 0x20000
            ):
                raise K230FlashError(
                    "read-only device fingerprint does not match the exact signed "
                    "Nano 3 recovery target; refusing before NAND mutation"
                )
            try:
                _revalidate_factory_recovery_components_before_usb()
                boundary = reverify_k230_factory_recovery_authorization(
                    expected,
                    artifact_bytes=artifact_bytes,
                    model=model,
                    no_data_erase=no_data_erase,
                    erase_data=erase_data,
                    unit_asset_id=unit_asset_id,
                    operator_id=operator_id,
                    expected_fingerprint_sha256=expected_fingerprint_sha256,
                )
            except K230FactoryRecoveryError as exc:
                raise K230FlashError(
                    f"factory-recovery authorization expired or changed before "
                    f"NAND mutation: {exc}"
                ) from exc
            if boundary.manifest_sha256 != expected.manifest_sha256:
                raise K230FlashError(
                    "factory-recovery authorization identity changed before NAND mutation"
                )
            mutation_boundary_admitted = True

        result = flash_image(
            tp,
            image,
            model,
            before_erase=before_first_erase,
            erase_data=False,
            loader_attested=True,
        )
        row = _k230_completion_row(
            target=_k230_target_label(getattr(tp, "dev", None)),
            firmware_name=firmware_name,
            success=True,
            flash_state=FLASH_STATE_COMPLETED,
            transfer_state=TRANSFER_STATE_ACCEPTED,
            proof_ladder_state=PROOF_LADDER_UPLOAD_ACCEPTED,
            proof_scope=PROOF_SCOPE_IMAGE_WRITTEN_ONLY,
            confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            detail=(
                f"factory recovery wrote {len(result.partitions_written)} exact "
                "stock slots; persistent data preserved; authorization consumed; "
                "post-reboot stock identity, boot, persistence, and intended-pool "
                "proof remain required"
            ),
        )
        row["operation"] = "k230_factory_recovery"
        _print_flash_rows(console, [row], fmt=fmt)
        return 0
    except (K230FlashError, K230FingerprintError, k230_kburn.K230Error) as exc:
        return fail(f"factory recovery failed: {exc}")
    finally:
        try:
            tp.close()
        except Exception:  # noqa: BLE001
            pass


def _k230_flash(
    console: Console, args: argparse.Namespace, model: str, *, fmt: str, dry_run: bool
) -> int:
    if any(
        getattr(args, name, None)
        for name in (
            "k230_factory_recovery_bundle",
            "k230_factory_recovery_unit_asset_id",
            "k230_factory_recovery_operator_id",
            "k230_factory_recovery_fingerprint_sha256",
        )
    ):
        return _k230_factory_recovery(
            console, args, model, fmt=fmt, dry_run=dry_run
        )

    firmware = getattr(args, "firmware", None)
    firmware_name = Path(firmware).name if firmware else ""
    target = "usb:29F1:0230"
    target_contacted = False
    mutation_boundary_admitted = False
    permit_consumed = False
    permit_consumption_receipt = None

    def _fail(detail: str, *, state: str = FLASH_STATE_FAILED) -> int:
        if mutation_boundary_admitted:
            proof_scope = PROOF_SCOPE_TARGET_CONTACTED_NAND_OUTCOME_UNKNOWN
        elif target_contacted:
            proof_scope = PROOF_SCOPE_TARGET_CONTACTED_NO_NAND_MUTATION
        else:
            proof_scope = PROOF_SCOPE_NOT_TARGET_CONTACTED
        if permit_consumed:
            receipt = (
                f"; receipt {permit_consumption_receipt}"
                if permit_consumption_receipt is not None
                else ""
            )
            detail += (
                "; deployment permit is consumed"
                f"{receipt}; a new safety permit is required before retry"
            )
        row = _k230_completion_row(
            target=target,
            firmware_name=firmware_name,
            success=False,
            flash_state=state,
            transfer_state=TRANSFER_STATE_FAILED,
            proof_ladder_state=state,
            proof_scope=proof_scope,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            detail=detail,
        )
        _print_flash_rows(console, [row], fmt=fmt)
        return K230_EXIT_FAILURE

    erase_data = bool(getattr(args, "erase_data", False))
    if erase_data and bool(getattr(args, "no_data_erase", False)):
        return _fail("--erase-data and --no-data-erase are mutually exclusive")

    probe_only = bool(getattr(args, "k230_probe_only", False))

    # Read-only probe path: opens the device for DEV_PROBE/DEV_GET_INFO only
    # and returns — does NOT require --firmware/-f or a signed release bundle,
    # and can NEVER fall through to the destructive flash, even when -y/--yes
    # is also passed.
    if probe_only:
        if model not in K230_MODELS:
            return _fail(
                f"unknown K230 model {model!r} (choose from {sorted(K230_MODELS)})"
            )
        if dry_run:
            row = _k230_completion_row(
                target=target,
                firmware_name=firmware_name,
                success=True,
                flash_state=FLASH_STATE_DRY_RUN_READY,
                transfer_state=TRANSFER_STATE_NOT_STARTED,
                proof_ladder_state=FLASH_STATE_DRY_RUN_READY,
                proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                detail=(
                    f"read-only K230 USB probe plan for {model}; "
                    "no device contacted (read-only probe, no erase/write)"
                ),
            )
            _print_flash_rows(console, [row], fmt=fmt)
            return 0
        try:
            tp = _k230_open_first()
            target_contacted = True
        except k230_kburn.K230Error as exc:
            return _fail(str(exc))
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
            return _fail(f"probe failed: {exc}")
        finally:
            try:
                tp.close()
            except Exception:  # noqa: BLE001
                pass
        return 0

    if not firmware:
        return _fail("--firmware/-f (a .kdimg image) is required for --k230 flashing")
    firmware_path = Path(firmware)
    if not firmware_path.exists():
        return _fail(f"Firmware file not found: {firmware}")

    # Read the candidate exactly once and retain that immutable in-memory
    # object through the flash. Transparently detect gzip magic (1f 8b) and
    # bounded-decompress .kdimg.gz up to KDIMG_MAX_BYTES while retaining the
    # exact on-disk raw bytes for TOCTOU-free SHA-256 comparison against the
    # signed release bundle.
    try:
        firmware_raw_bytes = firmware_path.read_bytes()
        firmware_bytes = decompress_kdimg_bytes(
            firmware_raw_bytes, max_bytes=KDIMG_MAX_BYTES
        )
        image = KdImage(firmware_bytes)
        image.verify_all()
        plan = plan_flash(
            image,
            model,
            erase_data=erase_data,
        )
    except (OSError, KdimgError, K230FlashError) as exc:
        return _fail(f"kdimg rejected: {exc}")

    raw_image_sha256 = hashlib.sha256(firmware_raw_bytes).hexdigest()
    decompressed_image_sha256 = hashlib.sha256(firmware_bytes).hexdigest()
    if firmware_raw_bytes[:2] == b"\x1f\x8b":
        plan["compressed_source"] = {
            "encoding": "gzip",
            "compressed_bytes": len(firmware_raw_bytes),
            "decompressed_bytes": len(firmware_bytes),
            "compressed_sha256": raw_image_sha256,
            "decompressed_sha256": decompressed_image_sha256,
        }

    yes = bool(getattr(args, "yes", False))

    # Nano 3S backup-first acknowledgment (nano3s_install_warning.py):
    # enforce a verified config backup (plus restore-verified full NAND backup
    # receipt for non-A/B writes) OR an explicit --skip-backup paired with the
    # distinct severe-warning --skip-backup-ack identity before destructive
    # --k230 nano3s flashing.
    nano3s_backup_row = None
    nano3s_non_ab_write = False
    if model == "nano3s":
        is_sdk_ab_layout = getattr(image, "board_info", "") == "K230_nano3s"
        nano3s_non_ab_write = (not is_sdk_ab_layout) or erase_data
        nano3s_backup_row = {
            "ip": target,
            "package": {"archive_sha256": raw_image_sha256},
            "risk_warning": {
                "board_target": "avalon-nano3s",
                "route_id": "k230-usb-nano3s-sdk" if is_sdk_ab_layout else "k230-usb-nano3s",
                "tier": "lab",
                "surface": "k230-usb",
                "summary": "Avalon Nano 3S USB SPI-NAND flash requires a verified backup first.",
                "unproven": ["Full cross-layout stock recovery after bootloader replacement."],
                "risks": ["Persistent NAND write over USB KBURN can erase stock firmware."],
                "recovery": ["Capture a full NAND/config backup before writing."],
                "acknowledgement_required": True,
            },
        }
        plan["nano3s_backup_policy"] = {
            "non_ab_write": nano3s_non_ab_write,
            "skip_backup_warning_identity": nano3s_warning.skip_backup_warning_identity(
                nano3s_backup_row
            ),
            "backup_required": True,
        }

    # A release KDIMG is not self-authenticating: its internal SHA/CRC fields
    # detect corruption but do not prove publisher, model, donor provenance,
    # intended mutation set, preserved-data policy, or rollback coverage.
    # Require the signed sidecar bundle for every non-probe path, including a
    # dry run.  This gate is entirely local and runs before _k230_open_first.
    # The read-only probe remains usable for recovery diagnostics without an
    # image release bundle and can never fall through to erase/write.
    release_verification = None
    if not probe_only:
        try:
            release_verification = verify_k230_release_bundle(
                image_path=firmware_path,
                model=model,
                erase_data=erase_data,
                manifest_path=getattr(args, "k230_release_manifest", None),
                signature_path=getattr(args, "k230_release_signature", None),
                rollback_path=getattr(args, "k230_rollback_artifact", None),
                safety_qualification_path=getattr(
                    args, "k230_safety_qualification", None
                ),
                safety_qualification_signature_path=getattr(
                    args, "k230_safety_signature", None
                ),
                safety_public_key_path=getattr(
                    args, "k230_safety_public_key", None
                ),
                safety_evidence_root=getattr(
                    args, "k230_safety_evidence_root", None
                ),
                expected_authorization_class=getattr(
                    args, "k230_authorization_class", None
                ),
                protected_live_proof_path=getattr(
                    args, "k230_live_proof", None
                ),
                protected_live_proof_signature_path=getattr(
                    args, "k230_live_proof_signature", None
                ),
                protected_live_proof_evidence_root=getattr(
                    args, "k230_live_proof_evidence_root", None
                ),
            )
        except K230ReleaseManifestError as exc:
            return _fail(f"signed K230 release bundle rejected: {exc}")
        if raw_image_sha256 != release_verification.image_sha256:
            return _fail(
                "signed K230 release image changed during local admission; "
                "refusing before USB contact"
            )
        if not release_verification.authorizes_device_contact:
            return _fail(
                "signed K230 release was verified in historical/rehearsal mode "
                "and cannot authorize device contact"
            )
        plan["release_manifest"] = {
            "signature_verified": True,
            "manifest_sha256": release_verification.manifest_sha256,
            "image_sha256": release_verification.image_sha256,
            "donor_revision": release_verification.donor_revision,
            "model_profile_revision": release_verification.model_profile_revision,
            "fingerprint_profile_revision": (
                release_verification.fingerprint_profile_revision
            ),
            "mutation_slots": list(release_verification.mutation_slots),
            "rollback_sha256": release_verification.rollback_sha256,
            "proof_level": release_verification.proof_level,
            "release_phase": release_verification.release_phase,
            "live_proof_id": release_verification.live_proof_id,
            "live_proof_sha256": release_verification.live_proof_sha256,
            "live_proof_signature_sha256": (
                release_verification.live_proof_signature_sha256
            ),
            "live_proof_unit_asset_id": (
                release_verification.live_proof_unit_asset_id
            ),
            "promotion_scope": release_verification.promotion_scope,
            "predecessor_manifest_sha256": (
                release_verification.predecessor_manifest_sha256
            ),
            "predecessor_deployment_permit_sha256": (
                release_verification.predecessor_deployment_permit_sha256
            ),
            "execution_profile": release_verification.execution_profile,
            "authorization_class": release_verification.authorization_class,
            "qualification_record_id": (
                release_verification.qualification_record_id
            ),
            "qualification_record_sha256": (
                release_verification.qualification_record_sha256
            ),
            "safety_trust_anchor_id": (
                release_verification.safety_trust_anchor_id
            ),
            "safety_public_key_sha256": (
                release_verification.safety_public_key_sha256
            ),
            "authorizes_device_contact": (
                release_verification.authorizes_device_contact
            ),
        }
        if release_verification.execution_profile != plan["execution"]["profile"]:
            return _fail(
                "signed K230 release execution profile does not match the local executor"
            )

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
                f"signed release + kdimg verified locally (Ed25519 + CRC32 x2 + "
                f"per-partition SHA-256); "
                f"release phase {release_verification.release_phase}; "
                f"safety scope {release_verification.authorization_class}; "
                f"qualification {release_verification.qualification_record_id} "
                f"({release_verification.qualification_record_sha256}); "
                f"safety key {release_verification.safety_public_key_sha256}; "
                f"{len(plan['erase_set'])} erase spans, {len(plan['write_set'])} partitions "
                f"to write; executor {plan['execution']['profile']}; persistent data "
                f"{plan['persistent_data']}; no device contacted"
            ),
        )
        if fmt == "json":
            row["image_sha256"] = release_verification.image_sha256
            row["decompressed_image_sha256"] = decompressed_image_sha256
            row["manifest_sha256"] = release_verification.manifest_sha256
        _print_flash_rows(console, [row], fmt=fmt)
        return 0

    if not yes:
        if fmt == "table":
            _k230_print_plan(console, plan)
            if erase_data:
                console.print(
                    "\n[bold red]Confirmation required: --erase-data will remove "
                    "saved Wi-Fi and device configuration. Re-run with -y/--yes "
                    "to flash.[/bold red]"
                )
            else:
                console.print(
                    "\n[yellow]Confirmation required: system erase + write are "
                    "destructive; persistent data will be preserved. Re-run with "
                    "-y/--yes to flash.[/yellow]"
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
        return K230_EXIT_FAILURE

    if nano3s_backup_row is not None:
        def _load_json_dict(raw_path: str | None, label: str) -> dict | None:
            if not raw_path:
                return None
            try:
                loaded = json.loads(Path(raw_path).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ValueError(f"invalid {label} JSON ({raw_path}): {exc}") from exc
            if not isinstance(loaded, dict):
                raise ValueError(f"{label} must be a JSON object")
            return loaded

        try:
            cfg_backup = _load_json_dict(
                getattr(args, "backup_manifest", None), "--backup-manifest"
            )
            full_receipt = _load_json_dict(
                getattr(args, "full_backup_receipt", None), "--full-backup-receipt"
            )
            backup_verdict = nano3s_warning.require_backup_or_explicit_skip(
                nano3s_backup_row,
                config_backup=cfg_backup,
                full_backup=full_receipt,
                skip_backup=bool(getattr(args, "skip_backup", False)),
                skip_backup_ack=getattr(args, "skip_backup_ack", None),
                non_ab_write=nano3s_non_ab_write,
            )
            plan["nano3s_backup_verification"] = backup_verdict
        except ValueError as exc:
            expected_skip = nano3s_warning.skip_backup_warning_identity(
                nano3s_backup_row
            )
            return _fail(
                f"Nano 3S backup-first gate blocked flash: {exc} "
                f"(pass --backup-manifest <json>"
                f"{' and --full-backup-receipt <json>' if nano3s_non_ab_write else ''}, "
                f"or --skip-backup --skip-backup-ack {expected_skip})"
            )

    # Retain the exact verified rollback bytes for the whole destructive
    # session. A later pathname replacement cannot remove the in-process
    # recovery payload; the independently durable recovery-medium gate remains
    # mandatory for host crash or power-loss recovery.
    try:
        retained_rollback_bytes = _read_exact_local_file(
            release_verification.rollback_path,
            expected_size=release_verification.rollback_size_bytes,
            label="signed K230 rollback artifact",
        )
    except K230FlashError as exc:
        return _fail(str(exc))
    if (
        hashlib.sha256(retained_rollback_bytes).hexdigest()
        != release_verification.rollback_sha256
    ):
        return _fail(
            "signed K230 rollback artifact changed while being retained; "
            "refusing before USB contact"
        )

    # ---- destructive flash from here (-y acknowledged). A protected Nano 3
    # operation additionally requires one safety-signed, exact-device permit
    # issued after the attended physical preflight. Retain its exact bytes so
    # path replacement cannot alter the authorization later in this process.
    deployment_permit_bytes = None
    deployment_permit_signature = None
    deployment_permit_inputs = None
    deployment_permit_verification = None
    if (
        model == "nano3"
        and release_verification.authorization_class
        == NANO3_PROTECTED_COEXISTENCE_SCOPE
    ):
        permit_path_value = getattr(args, "k230_deployment_permit", None)
        permit_signature_path_value = getattr(
            args, "k230_deployment_permit_signature", None
        )
        unit_asset_id = getattr(args, "k230_unit_asset_id", None)
        missing = [
            option
            for option, value in (
                ("--k230-deployment-permit", permit_path_value),
                (
                    "--k230-deployment-permit-signature",
                    permit_signature_path_value,
                ),
                ("--k230-unit-asset-id", unit_asset_id),
            )
            if not value
        ]
        if missing:
            return _fail(
                "destructive Nano 3 admission requires " + ", ".join(missing)
            )
        try:
            deployment_permit_bytes = _read_bounded_local_file(
                permit_path_value,
                maximum=NANO3_DEPLOYMENT_PERMIT_MAX_BYTES,
                label="Nano 3 deployment permit",
            )
            deployment_permit_signature = _read_bounded_local_file(
                permit_signature_path_value,
                maximum=NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES,
                label="Nano 3 deployment permit signature",
            )
        except Nano3DeploymentPermitError as exc:
            return _fail(str(exc))
        deployment_permit_inputs = {
            "record_bytes": deployment_permit_bytes,
            "signature": deployment_permit_signature,
            "safety_public_key": release_verification.safety_public_key,
            "expected_safety_key_id": release_verification.safety_trust_anchor_id,
            "expected_manifest_sha256": release_verification.manifest_sha256,
            "expected_image_sha256": release_verification.image_sha256,
            "expected_qualification_record_sha256": (
                release_verification.qualification_record_sha256
            ),
            "expected_model": release_verification.model,
            "expected_model_profile_revision": (
                release_verification.model_profile_revision
            ),
            "expected_hardware_revision": release_verification.hardware_revision,
            "expected_unit_asset_id": unit_asset_id,
            "expected_fixture_asset_id": release_verification.fixture_asset_id,
            "expected_charger_asset_id": release_verification.charger_asset_id,
            "expected_cable_asset_id": release_verification.cable_asset_id,
        }
        try:
            deployment_permit_verification = verify_nano3_deployment_permit(
                **deployment_permit_inputs
            )
        except Nano3DeploymentPermitError as exc:
            return _fail(f"Nano 3 deployment permit rejected: {exc}")
        if (
            release_verification.live_proof_unit_asset_id is not None
            and deployment_permit_verification.permit.target.unit_asset_id
            != release_verification.live_proof_unit_asset_id
        ):
            return _fail(
                "production promotion is exact-unit and the deployment permit "
                "targets a different Nano 3 asset"
            )
        if (
            release_verification.promotion_operation_nonce is not None
            and deployment_permit_verification.permit.operation_nonce
            == release_verification.promotion_operation_nonce
        ):
            return _fail(
                "production deployment permit reuses the predecessor operation "
                "nonce; refusing before USB contact"
            )
        plan["deployment_permit"] = {
            "signature_verified": True,
            "permit_id": deployment_permit_verification.permit.permit_id,
            "permit_sha256": deployment_permit_verification.permit_sha256,
            "expires_at_utc": (
                deployment_permit_verification.permit.validity.expires_at_utc
            ),
            "unit_asset_id": deployment_permit_verification.permit.target.unit_asset_id,
            "hardware_revision": (
                deployment_permit_verification.permit.target.hardware_revision
            ),
            "operation_nonce": (
                deployment_permit_verification.permit.operation_nonce
            ),
            "identity_source": "attended-safety-permit-not-usb-observed",
            "replay_scope": "same-host-ledger-only",
        }

    # Resolve and attest the loader locally before opening USB; destructive
    # writes must start in BootROM so the exact code serving READ_LBA is known.
    loader_path = Path(args.k230_loader) if getattr(args, "k230_loader", None) else None
    if loader_path is None:
        loader_path = find_loader_file()
    if loader_path is None or not loader_path.is_file():
        return _fail(
            "no trusted SPI-NAND loader was found: pass --k230-loader "
            "loader_spi_nand.bin (Canaan SDK prebuilt)"
        )
    try:
        loader_bytes = load_trusted_read_lba_loader(loader_path)
    except K230FingerprintError as exc:
        return _fail(str(exc))

    # Reverify the retained permit immediately before the first USB open. This
    # catches expiry during local preparation and refuses a backwards wall-clock
    # jump between the two admission points.
    if deployment_permit_inputs is not None:
        try:
            final_permit_verification = verify_nano3_deployment_permit(
                **deployment_permit_inputs
            )
        except Nano3DeploymentPermitError as exc:
            return _fail(f"Nano 3 deployment permit final check rejected: {exc}")
        if (
            final_permit_verification.permit_sha256
            != deployment_permit_verification.permit_sha256
            or final_permit_verification.verification_time_utc
            < deployment_permit_verification.verification_time_utc
        ):
            return _fail(
                "Nano 3 deployment permit identity/time regressed before USB contact"
            )
        deployment_permit_verification = final_permit_verification

    def before_first_erase(fingerprint: K230FingerprintResult) -> None:
        """Re-admit the exact core observation and authorization before mutation."""

        nonlocal mutation_boundary_admitted
        nonlocal permit_consumed
        nonlocal permit_consumption_receipt

        if (
            not fingerprint.accepted
            or fingerprint.model != model
            or fingerprint.profile_revision
            != release_verification.fingerprint_profile_revision
            or fingerprint.accepted_revision
            != release_verification.donor_revision
        ):
            raise K230FlashError(
                "K230 core fingerprint does not match the signed release "
                "profile/donor revision; "
                "refusing before first erase"
            )

        retained_rollback_sha256 = hashlib.sha256(
            retained_rollback_bytes
        ).hexdigest()
        rollback_sha256 = _sha256_exact_local_file(
            release_verification.rollback_path,
            expected_size=release_verification.rollback_size_bytes,
            label="signed K230 rollback artifact",
        )
        if (
            retained_rollback_sha256 != release_verification.rollback_sha256
            or rollback_sha256 != release_verification.rollback_sha256
        ):
            raise K230FlashError(
                "signed K230 rollback artifact changed after local admission; "
                "refusing before first erase"
            )
        if deployment_permit_inputs is None:
            mutation_boundary_admitted = True
            return
        try:
            boundary_permit_verification = verify_nano3_deployment_permit(
                **deployment_permit_inputs
            )
        except Nano3DeploymentPermitError as exc:
            raise K230FlashError(
                f"Nano 3 deployment permit destructive-boundary check rejected: {exc}"
            ) from exc
        if (
            boundary_permit_verification.permit_sha256
            != deployment_permit_verification.permit_sha256
            or boundary_permit_verification.verification_time_utc
            < deployment_permit_verification.verification_time_utc
        ):
            raise K230FlashError(
                "Nano 3 deployment permit identity/time regressed before first erase"
            )
        seconds_remaining = (
            boundary_permit_verification.permit.validity.expires_at_utc
            - boundary_permit_verification.verification_time_utc
        )
        if (
            seconds_remaining
            < NANO3_DEPLOYMENT_PERMIT_MIN_REMAINING_BEFORE_ERASE_S
        ):
            raise K230FlashError(
                "Nano 3 deployment permit must retain at least "
                f"{NANO3_DEPLOYMENT_PERMIT_MIN_REMAINING_BEFORE_ERASE_S} seconds "
                "at the destructive boundary; refusing before first erase"
            )
        try:
            # From this point onward any uncertain claim failure burns the
            # permit conservatively; a retry requires a newly signed permit.
            permit_consumed = True
            consumption = consume_nano3_deployment_permit_once(
                operation_nonce=(
                    boundary_permit_verification.permit.operation_nonce
                ),
                permit_sha256=boundary_permit_verification.permit_sha256,
                manifest_sha256=release_verification.manifest_sha256,
                unit_asset_id=(
                    boundary_permit_verification.permit.target.unit_asset_id
                ),
            )
            permit_consumption_receipt = getattr(
                consumption, "receipt_path", None
            )
        except Nano3PermitConsumptionError as exc:
            raise K230FlashError(
                f"Nano 3 deployment permit replay gate rejected: {exc}"
            ) from exc
        mutation_boundary_admitted = True

    if model == "nano3":
        return _fail(_nano3_destructive_runtime_refusal())

    try:
        tp, initial_usb_topology = _k230_open_destructive()
        target_contacted = True
    except k230_kburn.K230DependencyError as exc:
        return _fail(str(exc))
    except k230_kburn.K230Error as exc:
        return _fail(str(exc))

    try:
        mode = tp.detect_mode()
        if mode == k230_kburn.DEV_UBOOT:
            return _fail(
                "refusing destructive flash through an already-running K230 loader: "
                "its code identity cannot be attested; power-cycle into BootROM so "
                "the toolbox can upload the SHA-pinned loader"
            )
        if mode != k230_kburn.DEV_BROM:
            return _fail(
                f"device is neither K230 BootROM nor loader mode "
                f"(banner={tp.banner!r})"
            )
        if fmt == "table":
            console.print(f"  uploading SHA-pinned stage loader {loader_path.name} …")
        tp, loader_uploaded = ensure_loader_mode(
            tp,
            loader_bytes,
            reenum=lambda: tp.wait_for_reenum(
                expected_topology=initial_usb_topology,
                require_unique=True,
            ),
        )
        if not loader_uploaded:
            raise K230FlashError("attested loader upload did not occur; refusing flash")

        progress = (fmt == "table") and console or None

        def on_stage(name: str) -> None:
            if progress is not None:
                console.print(f"  [bold]{name}[/bold]")

        def on_chunk(sent: int, total: int, part_name: str) -> None:
            if progress is not None:
                pct = (sent * 100) // max(total, 1)
                console.print(f"    {part_name}: {pct}% streamed ({sent:#x}/{total:#x})")

        result = flash_image(
            tp,
            image,
            model,
            on_stage=on_stage,
            on_progress=on_chunk,
            before_erase=before_first_erase,
            erase_data=erase_data,
            loader_attested=True,
        )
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
                f"{result.bytes_read_back:#x} bytes read back; verified "
                f"{', '.join(result.partitions_verified) or 'none'}; "
                f"persistent data {'erased by explicit request' if erase_data else 'preserved'}; "
                f"fingerprint {result.fingerprint_revision} "
                f"({result.fingerprint_sha256}); "
                f"release manifest {release_verification.manifest_sha256}; "
                f"donor {release_verification.donor_revision}; "
                f"safety scope {release_verification.authorization_class}; "
                f"qualification {release_verification.qualification_record_id} "
                f"({release_verification.qualification_record_sha256}); "
                f"safety key {release_verification.safety_public_key_sha256}; "
                "rollback artifact retained as exact session bytes; "
                + (
                    "deployment permit consumed; "
                    if permit_consumed
                    else ""
                )
                + "boot proof pending (re-probe after reboot)"
                + ("; BROM loader uploaded" if loader_uploaded else "")
            ),
        )
        _print_flash_rows(console, [row], fmt=fmt)
        return 0
    except (K230FlashError, K230FingerprintError, k230_kburn.K230Error, KdimgError) as exc:
        return _fail(f"flash failed: {exc}")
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
    expected_digest: str,
    writer_options: dict,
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
                expected_digest=expected_digest,
                **writer_options,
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

    from dcent_toolbox.core.esp_rail_risk import image_digest
    expected_digest = image_digest(firmware_path)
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

    risk_fields = {}
    manifest_ok, manifest_detail, lab_override_used = _validate_usb_serial_dcentaxe_manifest(
        firmware_path,
        inspection,
        accept_unsigned_esp_lab_only=accept_unsigned, device=port, payload_digest=expected_digest,
        accept_ds4432u_risk=getattr(args, "accept_ds4432u_risk", ()), risk_fields=risk_fields, plan_only=dry_run,
    )
    if not manifest_ok:
        _validation_failure_rows(
            targets=[port],
            operation="usb_serial",
            firmware_name=firmware_name,
            image_type=inspection.image_type,
            detail=manifest_detail,
            risk_fields=risk_fields,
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
                ) | risk_fields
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

    writer_options = {
        "accept_ds4432u_risk": tuple(getattr(args, "accept_ds4432u_risk", ())),
        "accept_unsigned_esp_lab_only": accept_unsigned,
        "accept_elf_dev": elf_override_used,
    }
    nvs_note = ""
    if structured:
        if preserve_nvs:
            success, result_msg, nvs_note = _run_preserving_flash(
                port, firmware_path, baud=baud, erase=erase, expected_digest=expected_digest, writer_options=writer_options,
                partition_table=partition_table, on_progress=None, console=console,
            )
        else:
            success, result_msg = asyncio.run(usb_flash(
                port, str(firmware_path), baud=baud, erase_first=erase, expected_digest=expected_digest, **writer_options,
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
                    port, firmware_path, baud=baud, erase=erase, expected_digest=expected_digest, writer_options=writer_options,
                    partition_table=partition_table, on_progress=on_progress,
                    console=console,
                )
            else:
                success, result_msg = asyncio.run(usb_flash(
                    port, str(firmware_path), baud=baud, erase_first=erase, expected_digest=expected_digest, **writer_options,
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
            ) | risk_fields],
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


# Capture both source bytes and executing code only after this module is fully
# defined. Recovery admission binds this retained receipt, then re-hashes every
# safety-critical source and code object again before any USB open.
_K230_FACTORY_RECOVERY_IMPORT_COMPONENTS = _collect_factory_recovery_components()
