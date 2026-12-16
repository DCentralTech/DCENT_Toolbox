# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ota command - OTA firmware update for ESP32 (BitAxe) AND DCENT_OS fleets.

Two rails live under ``dcent ota``:

* ``dcent ota update`` (BitAxe / ESP32) — HTTP OTA push to AxeOS. Stops at
  ``expected_version_observed``; rollback / mining proof are never inferred.
* ``dcent ota update-fleet`` (DCENT_OS — Antminer / WhatsMiner) — the PROVEN
  on-device A/B sysupgrade + ``fw_setenv`` slot-swap, promoted from the
  lab-gated single-unit ``dcent install`` route to a batch fleet rail, and
  extended (2026-08-15) to the S21-class Amlogic guarded rootfs-window writer.
  It REUSES ``core.installer.create_install_plan`` + ``execute_install``
  (which in turn call the AM2-proven ``firmware_backup.write_target_sysupgrade``
  writer on A/B targets, or ``write_amlogic_rootfs_window`` on admitted
  am3-s21/s21pro targets) — this module NEVER reimplements a
  flash path and NEVER bypasses the installer's safety gates (root SSH +
  restore-verified ``--artifact-dir`` + signed package). The A/B proof ladder
  can climb to ``expected_version_observed``; the Amlogic rail honestly
  terminates at ``write_verified_readback`` because its writer never reboots.
  Both rails report rollback/slot facts honestly (fail-closed writers: no env
  flip / no reboot happens unless every gate passed).
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import ExitStack
import csv
import io
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Awaitable, Callable, Optional

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.batch import BatchResult, run_batch
from dcent_toolbox.core.uboot_env import stock_ladder_probe_command
from dcent_toolbox.transport.ota import (
    OTA_UPLOAD_ACCEPTED,
    OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
    REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD,
    ota_update_detailed,
    wait_for_reboot_detailed,
)
from dcent_toolbox.utils.network import check_port


OTA_STATE_VERIFICATION_PENDING = "verification_pending"
OTA_STATE_DRY_RUN_READY = "dry_run_ready"
OTA_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD = "device_online_after_upload"
OTA_STATE_EXPECTED_VERSION_OBSERVED = "expected_version_observed"
OTA_STATE_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"
OTA_STATE_FAILED = "failed"
PROOF_LADDER_ROLLBACK_COMMITTED = "rollback_committed"
PROOF_LADDER_MINING_PROOF_OBSERVED = "mining_proof_observed"

OTA_UPLOAD_NOT_STARTED = "not_started"
OTA_VERIFICATION_NOT_ATTEMPTED = "not_attempted"

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_NOT_APPLICABLE_POLICY_DENIED = "not_applicable_policy_denied"
CONFIRMATION_STATE_NOT_APPLICABLE_PACKAGE_REFUSED = "not_applicable_package_refused"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

# W5 follow-up — AxeOS web-UI OTA (`/api/system/OTAWWW`) proof-ladder
# states, mirrored from backends/bitaxe.py so the CLI surface speaks the
# SAME honest vocabulary. An HTTP-200 upload is `upload_accepted`, NOT a
# served-version / boot proof; ambiguous outcomes fail closed.
OTAWWW_STATE_DRY_RUN_READY = "dry_run_ready"
OTAWWW_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
OTAWWW_STATE_UPLOAD_ACCEPTED = "upload_accepted"
OTAWWW_STATE_REJECTED = "rejected"
OTAWWW_STATE_UNKNOWN_AFTER_UPLOAD = "unknown_after_upload"
OTAWWW_STATE_FAILED_BEFORE_UPLOAD = "failed_before_upload"


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("ota", help="OTA firmware update for ESP32 miners (BitAxe)")
    sub = p.add_subparsers(dest="ota_action", help="OTA action")

    # ota update
    up = sub.add_parser(
        "update",
        help="Flash firmware via WiFi OTA",
        description=(
            "Flash firmware via WiFi OTA and report the proof ladder explicitly: "
            "local_artifact_only, dry_run_ready, confirmation_required, upload_accepted, "
            "device_online_after_upload, expected_version_observed, rollback_committed, "
            "mining_proof_observed. Current OTA observation stops at expected version; "
            "rollback and mining proof are not inferred."
        ),
    )
    up.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    up.add_argument(
        "--firmware",
        "-f",
        required=True,
        help="Firmware .bin file (ESP32) or .aup package (resident Nano 3S SDK HTTPS OTA)",
    )
    up.add_argument(
        "--avalon-sdk",
        action="store_true",
        help="Force resident Canaan Avalon Nano 3S SDK HTTPS :8443 .aup OTA mode",
    )
    up.add_argument(
        "--avalon-sdk-cert",
        default=None,
        help="Pinned PEM certificate path for Avalon Nano 3S SDK HTTPS :8443 OTA (defaults to DCENT_AVALON_SDK_CERT)",
    )
    up.add_argument(
        "--username",
        default=None,
        help="Username for Avalon Nano 3S SDK HTTPS OTA token authentication",
    )
    up.add_argument(
        "--password",
        default=None,
        help="Password for protected AxeOS or Avalon Nano 3S SDK HTTPS OTA",
    )
    up.add_argument(
        "--wait",
        action="store_true",
        help="Wait for post-upload reachability; expected version is observed only when companion manifest metadata matches",
    )
    up.add_argument(
        "--dry-run",
        "--plan",
        "--print-plan",
        action="store_true",
        help="Print the OTA verification plan only; validate local firmware but do not contact devices",
    )
    up.add_argument(
        "--post-install-posture",
        choices=("mining", "idle"),
        default="mining",
        help="Post-install operating posture (default: mining per A7; pass idle for staged commissioning)",
    )
    up.add_argument("--timeout", type=int, default=120, help="OTA timeout in seconds (default: 120)")
    up.add_argument(
        "--accept-unsigned-esp-lab-only",
        action="store_true",
        help=(
            "Lab-only: OTA an ESP image that has NO verified companion signed "
            "DCENT_axe manifest (e.g. a raw/stock AxeOS bin). Fail-closed by "
            "default; this prints a loud unsigned/unverified warning and is for "
            "a bench unit you control."
        ),
    )
    up.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Skip confirmation prompts",
    )
    from dcent_toolbox.core.esp_rail_risk import add_ds4432u_argument
    add_ds4432u_argument(up)
    up.set_defaults(func=run_update)

    # ota update-fleet — DCENT_OS A/B sysupgrade + Amlogic rootfs-window rail
    uf = sub.add_parser(
        "update-fleet",
        help="OTA install/update DCENT_OS fleets (A/B sysupgrade + Amlogic rootfs-window)",
        description=(
            "Promote the PROVEN on-device A/B sysupgrade + fw_setenv slot-swap "
            "(live on lab units) from a single-unit lab route to a batch fleet "
            "OTA rail, and extend the same fan-out to the S21-class Amlogic "
            "rootfs-window writer (am3-s21 / am3-s21pro packages). "
            "S19k packages remain policy-denied while CLEAR_FOR_FLASH=false. "
            "Routes every target through "
            "core.installer.create_install_plan + execute_install — no flash "
            "path is duplicated and NO installer gate is relaxed (A/B rail: "
            "write_target_sysupgrade; Amlogic rail: write_amlogic_rootfs_window "
            "behind root SSH + restore-verified --artifact-dir, write + "
            "readback, NO auto-reboot). Reports the proof ladder explicitly: "
            "dry_run_ready, confirmation_required, upload_accepted, "
            "device_online_after_upload, write_verified_readback (Amlogic), "
            "expected_version_observed, rollback_committed, "
            "mining_proof_observed. The A/B rail climbs to "
            "expected_version_observed (manifest version/board/model matching "
            "observed post-flash telemetry); the Amlogic rail honestly stops "
            "at write_verified_readback because the writer never reboots; "
            "rollback and mining proof are never inferred from a generic "
            "online-after-upload."
        ),
    )
    uf.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    uf.add_argument(
        "--package",
        "-f",
        "--firmware",
        dest="package",
        required=True,
        help="DCENT_OS sysupgrade package, release folder, or published TAR and signature ZIP",
    )
    uf.add_argument("--release-board-target", metavar="BOARD",
                    help="Select the exact signed board for a published release folder or ZIP")
    uf.add_argument(
        "--artifact-dir",
        default="",
        help=(
            "Restore-verified artifact dir for the target (required by the "
            "installer's TARGET_SYSUPGRADE am2 branch AND the Amlogic "
            "rootfs-window branch — for stock/VNish S21-class units this is "
            "the full-window NAND backup + restore proof of THIS exact unit)"
        ),
    )
    uf.add_argument(
        "--accept-am2-persistent-lab",
        action="store_true",
        dest="accept_am2_persistent_beta",
        help="Acknowledge the guarded AM2 Zynq persistent-lab A/B sysupgrade route",
    )
    uf.add_argument(
        "--accept-am2-persistent-beta",
        action="store_true",
        dest="accept_am2_persistent_beta",
        help=argparse.SUPPRESS,
    )
    uf.add_argument(
        "--i-have-recovery",
        dest="am2_recovery_staged",
        action="store_true",
        help="Required AM2 lab acknowledgement: serial/SD recovery is staged",
    )
    uf.add_argument(
        "--accept-vnish-aml-rootfs-window",
        action="store_true",
        dest="accept_vnish_aml_rootfs_window",
        help=(
            "Acknowledge the guarded VNish-on-Amlogic rootfs-window lab route "
            "(VNishCgminer-detected S19j/S21-class units; same root SSH + "
            "restore-verified gates as the stock route)"
        ),
    )
    uf.add_argument(
        "--ack-no-ladder",
        action="store_true",
        dest="ack_no_ladder",
        help=(
            "OTA-2 interim (2026-11-05): acknowledge that the A/B rail may write "
            "targets whose U-Boot has NO proven auto-revert ladder (a ladderless "
            "stock vintage, or a posture the pre-write probe could not classify). "
            "On such targets a fully-VERIFIED image that still fails to boot has "
            "no unattended fallback — recovery is serial/SD only — and one bad "
            "image can strand N docked units. The rail refuses to schedule an A/B "
            "write to a target unless its reported posture is ladder-present or "
            "this flag names that risk. Never waives signature, identity, "
            "recovery-staging or hardware-safety gates."
        ),
    )
    uf.add_argument(
        "--accept-unsigned-package-lab-only",
        action="store_true",
        help="Lab-only: accept an unsigned sysupgrade package (signed is the default gate)",
    )
    uf.add_argument("--accept-compromised-source", action="append", default=[], metavar="SHA256",
                       help="Acknowledge a critical heuristic on this exact owner-built image")
    uf.add_argument(
        "--accept-vendor-warnings", action="store_true",
        help="Acknowledge HIGH vendor IOC findings in the selected artifact",
    )
    uf.add_argument(
        "--assume-origin", choices=["stock", "vnish", "braiinsos", "dcentos", "luxos"],
        help="Confirm one target's observed route origin with --accept-risk",
    )
    uf.add_argument(
        "--accept-risk",
        action="store_true",
        dest="accept_risk",
        help=(
            "Acknowledge the maturity-tier warning for Lab preview / Developer "
            "preview targets (also implies --accept-am2-persistent-lab and "
            "--accept-vnish-aml-rootfs-window). Never waives signature, "
            "identity, recovery-staging or hardware-safety gates."
        ),
    )
    uf.add_argument(
        "--dry-run",
        "--plan",
        "--print-plan",
        action="store_true",
        help="Print the fleet OTA plan only; validate local package but do not contact devices",
    )
    uf.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Per-target OTA timeout in seconds (default: 600)",
    )
    uf.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Skip confirmation prompts",
    )
    uf.set_defaults(func=run_update_fleet)

    # ota schedule-fleet — register a fleet OTA into the AutoUpgrade scheduler
    sf = sub.add_parser(
        "schedule-fleet",
        help="Schedule a DCENT_OS fleet OTA into a maintenance window (AutoUpgrade reuse)",
        description=(
            "Register a fleet OTA campaign with the existing AutoUpgrade scheduler "
            "(~/.dcent/upgrade-schedule.json). The job is fired by `dcent upgrade "
            "run-due`, which drives the SAME create_install_plan + execute_install "
            "A/B sysupgrade path per target — no flash path is duplicated. This "
            "command only persists the schedule; it never contacts a device."
        ),
    )
    sf.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    sf.add_argument(
        "--package",
        "-f",
        "--firmware",
        dest="package",
        required=True,
        help="DCENT_OS sysupgrade package path (loaded at run-due time)",
    )
    sf.add_argument("--window-start", required=True, help='Maintenance window start "HH:MM" (local)')
    sf.add_argument("--window-end", required=True, help='Maintenance window end "HH:MM" (local)')
    sf.add_argument("--jitter-minutes", type=int, default=0, help="Per-target jitter inside the window")
    sf.add_argument("--max-concurrent", type=int, default=1, help="Max concurrent flashes (default: 1)")
    sf.set_defaults(func=run_schedule_fleet)

    # ota www — AxeOS web-UI (www.bin) OTA push
    ww = sub.add_parser(
        "www",
        help="Flash the AxeOS web UI (www.bin) via OTAWWW",
        description=(
            "Upload the packed AxeOS web UI (www.bin) to /api/system/OTAWWW — "
            "the web-asset sibling of `dcent ota update` (firmware /OTA). "
            "Reports the proof ladder honestly: dry_run_ready, "
            "confirmation_required, upload_accepted, rejected, "
            "unknown_after_upload, failed_before_upload. An HTTP-200 is "
            "upload_accepted (the upload handler took the bytes) — it is NOT a "
            "served-version or boot proof. Ambiguous outcomes (timeout / "
            "connection loss after the bytes left the wire) fail closed to "
            "unknown_after_upload, never success."
        ),
    )
    ww.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    ww.add_argument(
        "--web-ui",
        "-w",
        "--www",
        dest="web_ui",
        required=True,
        help="Packed AxeOS web UI www.bin file to flash",
    )
    ww.add_argument(
        "--password",
        default=None,
        help="Owner password for protected AxeOS actions (when AxeOS auth is enabled)",
    )
    ww.add_argument(
        "--dry-run",
        "--plan",
        action="store_true",
        help="Print the web-UI OTA plan only; validate local www.bin but do not contact devices",
    )
    ww.add_argument("--timeout", type=int, default=120, help="OTAWWW timeout in seconds (default: 120)")
    ww.add_argument(
        "-y",
        "--yes",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Skip confirmation prompts",
    )
    ww.set_defaults(func=run_www)

    # ota check
    ck = sub.add_parser("check", help="Check current firmware version")
    ck.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    ck.set_defaults(func=run_check)


def _run_avalon_sdk_aup_ota(
    args: argparse.Namespace,
    console: Console,
    miners: list,
    firmware_path: Path,
    fmt: str,
) -> None:
    """Route ``dcent ota update`` for resident Avalon Nano 3S SDK ``.aup`` packages."""
    from dcent_toolbox.backends.avalon_web import (
        AVALON_SDK_HTTPS_PORT,
        sdk_upload_aup,
    )
    from dcent_toolbox.core.k230_aup import K230AupError, parse_k230_aup

    try:
        raw = firmware_path.read_bytes()
        pkg = parse_k230_aup(raw)
        pkg.payloads(raw)
    except (OSError, K230AupError, ValueError) as exc:
        console.print(f"[red]Invalid Avalon K230 .aup firmware: {exc}[/red]")
        return

    expected_metadata = {
        "board_target": "avalon-nano3s",
        "device_model": pkg.product or "Nano3s",
        "firmware_version": pkg.firmware_name or pkg.software_tag or firmware_path.name,
    }
    if fmt == "table":
        console.print(
            f"[green]Avalon .aup validated: product={pkg.product} hw={pkg.hardware_tag} "
            f"sw={pkg.software_tag} items={len(pkg.items)} ({len(raw)} bytes)[/green]"
        )

    dry_run = getattr(args, "dry_run", False)
    do_wait = getattr(args, "wait", False)
    if dry_run:
        rows = [
            _ota_plan_row(
                miner.ip,
                firmware_path=firmware_path,
                expected_metadata=expected_metadata,
                do_wait=do_wait,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                ota_state=OTA_STATE_DRY_RUN_READY,
                success=True,
                detail_suffix=(
                    f"Avalon Nano 3S SDK HTTPS :{AVALON_SDK_HTTPS_PORT} streaming .aup OTA plan "
                    "(local AUP parse + item SHA-256 verified; no device contacted)."
                ),
            )
            for miner in miners
        ]
        _print_ota_update_rows(console, rows, fmt=fmt, title="Avalon SDK .aup OTA Dry-Run Plan")
        return

    yes = getattr(args, "yes", False)
    if not yes:
        rows = [
            _ota_plan_row(
                miner.ip,
                firmware_path=firmware_path,
                expected_metadata=expected_metadata,
                do_wait=do_wait,
                confirmation_state=CONFIRMATION_STATE_REQUIRED,
                ota_state=OTA_STATE_CONFIRMATION_REQUIRED,
                success=False,
                detail_suffix="Avalon SDK .aup OTA execution requires --yes after reviewing this plan.",
            )
            for miner in miners
        ]
        if fmt in ("json", "csv"):
            _print_ota_update_rows(console, rows, fmt=fmt, title="Avalon SDK .aup OTA Confirmation Required")
            return
        _print_ota_update_rows(console, rows, fmt=fmt, title="Avalon SDK .aup OTA Confirmation Required")
        confirm = input("Continue with Avalon Nano 3S SDK HTTPS .aup OTA? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    concurrency = getattr(args, "concurrency", 5)
    timeout = float(getattr(args, "timeout", 180))
    username = getattr(args, "username", None)
    password = getattr(args, "password", None)
    cert_path = getattr(args, "avalon_sdk_cert", None)

    async def sdk_ota_op(miner):
        creds = (username, password) if (username and password) else getattr(miner, "credentials", None)
        res = await sdk_upload_aup(
            miner.ip,
            firmware_path,
            creds,
            pem_path=cert_path,
            timeout=timeout,
        )
        if res.ok:
            return _ota_result(
                miner,
                success=True,
                ota_state=OTA_STATE_VERIFICATION_PENDING,
                upload_state=OTA_UPLOAD_ACCEPTED,
                verification_state=OTA_STATE_VERIFICATION_PENDING,
                detail=res.message,
                message=res.message,
                expected_metadata=expected_metadata,
                proof_scope="upload_accepted_only",
            )
        if "unknown_after_upload" in res.warnings:
            return _ota_result(
                miner,
                success=False,
                ota_state=OTA_STATE_UNKNOWN_AFTER_UPLOAD,
                upload_state=OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
                verification_state=OTA_STATE_UNKNOWN_AFTER_UPLOAD,
                detail=res.message,
                error=res.message,
                expected_metadata=expected_metadata,
                proof_scope="unknown_after_upload",
            )
        return _ota_result(
            miner,
            success=False,
            ota_state=OTA_STATE_FAILED,
            upload_state="failed" if res.contacted else "not_attempted",
            verification_state="not_attempted",
            detail=res.message,
            error=res.message,
            expected_metadata=expected_metadata,
            proof_scope="failed_before_observation",
        )

    results = asyncio.run(
        run_batch(
            miners,
            sdk_ota_op,
            concurrency=concurrency,
            show_progress=(fmt == "table"),
            label="Avalon SDK .aup OTA",
        )
    )
    rows = [
        _ota_row_from_batch_result(result, firmware_path=firmware_path, expected_metadata=expected_metadata)
        for result in results
    ]
    _print_ota_update_rows(console, rows, fmt=fmt, title="Avalon SDK .aup OTA Results")


def run_update(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")

    if not miners:
        console.print("[red]No targets specified[/red]")
        return

    firmware_path = Path(args.firmware)
    if not firmware_path.exists():
        console.print(f"[red]Firmware file not found: {args.firmware}[/red]")
        return

    # Resident Canaan Avalon Nano 3S SDK HTTPS :8443 .aup OTA route.
    if getattr(args, "avalon_sdk", False) or firmware_path.suffix.lower() == ".aup":
        _run_avalon_sdk_aup_ota(args, console, miners, firmware_path, fmt)
        return

    # Validate firmware (local-only) BEFORE any device contact. The single
    # fail-closed ESP gate is SHARED with the USB CLI and the TUI wrappers: any
    # ESP application image requires a discoverable, Ed25519-verified companion
    # signed manifest unless the explicit lab override is set. Discovery is
    # content-triggered, so renaming the official image cannot bypass the gate.
    from dcent_toolbox.core.firmware_validator import (
        validate_dcentaxe_esp_flash,
        validate_esp32_binary,
    )

    valid, msg = validate_esp32_binary(firmware_path)
    if not valid:
        console.print(f"[red]Invalid firmware: {msg}[/red]")
        return
    expected_board_target = getattr(args, "expected_board_target", "") or None
    expected_device_model = getattr(args, "expected_device_model", "") or None
    accept_unsigned = getattr(args, "accept_unsigned_esp_lab_only", False)

    gate = validate_dcentaxe_esp_flash(
        firmware_path,
        required_payload_name="update",
        accept_unsigned_esp_lab_only=accept_unsigned,
        expected_board_target=expected_board_target,
        expected_device_model=expected_device_model,
    )
    expected_metadata: dict[str, str] = {}
    if not gate.ok:
        console.print(f"[red]Invalid firmware manifest: {gate.detail}[/red]")
        return
    if gate.lab_override_used:
        # Loud, non-suppressible warning on the unsigned lab-override path
        # (stderr Console so JSON/CSV stdout stays clean). The existing
        # `Continue? [y/N]` prompt below is the confirmation for the execute
        # path; the override flag itself is the explicit opt-in.
        Console(stderr=True).print(
            f"\n[bold red]WARNING:[/bold red] [yellow]{gate.detail}[/yellow]"
        )
    elif gate.manifest is not None:
        msg = f"{msg}; {gate.detail}"
        expected_metadata = _expected_metadata_from_manifest(gate.manifest)
    if fmt == "table":
        console.print(f"[green]Firmware validated: {msg}[/green]")

    dry_run = getattr(args, "dry_run", False)
    do_wait = getattr(args, "wait", False)
    post_install_posture = (getattr(args, "post_install_posture", "mining") or "mining").strip().lower()
    if post_install_posture not in ("mining", "idle"):
        console.print(f"[red]Invalid --post-install-posture: {post_install_posture}[/red]")
        return
    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    tokens = getattr(args, "accept_ds4432u_risk", ())
    if dry_run:
        rows = [
            _ota_plan_row(
                miner.ip,
                firmware_path=firmware_path,
                expected_metadata=expected_metadata,
                do_wait=do_wait,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                ota_state=OTA_STATE_DRY_RUN_READY,
                success=True,
                detail_suffix="No HTTP check, upload, reboot wait, or verification was attempted.",
                post_install_posture=post_install_posture,
            )
            for miner in miners
        ]
        for row in rows:
            risk = electrical_warning(gate, "update", row["ip"], accepted=tokens, image=firmware_path)
            if risk:
                row.update(risk.fields())
                row["detail"] += " " + risk.detail()
        _print_ota_update_rows(console, rows, fmt=fmt, title="OTA Dry-Run Verification Plan")
        return

    yes = getattr(args, "yes", False)
    if not yes:
        rows = [
            _ota_plan_row(
                miner.ip,
                firmware_path=firmware_path,
                expected_metadata=expected_metadata,
                do_wait=do_wait,
                confirmation_state=CONFIRMATION_STATE_REQUIRED,
                ota_state=OTA_STATE_CONFIRMATION_REQUIRED,
                success=False,
                detail_suffix="OTA execution requires --yes after reviewing this plan.",
                post_install_posture=post_install_posture,
            )
            for miner in miners
        ]
        if fmt in ("json", "csv"):
            _print_ota_update_rows(console, rows, fmt=fmt, title="OTA Confirmation Required")
            return
        _print_ota_update_rows(console, rows, fmt=fmt, title="OTA Confirmation Required")
        console.print(f"\n[bold yellow]OTA update {firmware_path.name} to {len(miners)} device(s)[/bold yellow]")
        console.print("[yellow]The device will reboot after flashing![/yellow]\n")
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    concurrency = getattr(args, "concurrency", 5)
    timeout = getattr(args, "timeout", 120)
    password = getattr(args, "password", None)
    pending_suffix = "verification pending; use --wait to observe post-upload reachability"

    async def ota_op(miner):
        ip = miner.ip

        if not await check_port(ip, 80):
            return _ota_result(
                miner,
                success=False,
                ota_state=OTA_STATE_FAILED,
                upload_state="not_attempted",
                verification_state="not_attempted",
                detail="HTTP not reachable",
                error="HTTP not reachable",
            )

        upload = await ota_update_detailed(
            ip,
            str(firmware_path),
            password=password,
            timeout=timeout,
            expected_board_target=expected_board_target,
            expected_device_model=expected_device_model,
            accept_unsigned_esp_lab_only=accept_unsigned,
            **({"accept_ds4432u_risk": tokens} if tokens else {}),
        )

        if upload.accepted and do_wait:
            wait_result = await wait_for_reboot_detailed(ip, timeout=60)
            if wait_result.state == REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD:
                observed_metadata = _observed_metadata_from_wait(wait_result)
                expected_observed, observation_detail = _expected_version_observation(
                    expected_metadata,
                    observed_metadata,
                )
                if expected_observed:
                    detail = (
                        f"{upload.message} - {observation_detail}; "
                        "rollback and mining proof not observed"
                    )
                    return _ota_result(
                        miner,
                        success=True,
                        ota_state=OTA_STATE_EXPECTED_VERSION_OBSERVED,
                        upload_state=OTA_UPLOAD_ACCEPTED,
                        verification_state=OTA_STATE_EXPECTED_VERSION_OBSERVED,
                        detail=detail,
                        message=detail,
                        expected_metadata=expected_metadata,
                        risk_fields=getattr(upload, "risk_fields", None),
                        observed_metadata=observed_metadata,
                        proof_scope="expected_version_board_model_only",
                    )

                detail = f"{upload.message} - {wait_result.message}"
                if expected_metadata:
                    detail += f"; expected version/board/model not observed: {observation_detail}"
                return _ota_result(
                    miner,
                    success=True,
                    ota_state=OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD,
                    upload_state=OTA_UPLOAD_ACCEPTED,
                    verification_state=REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD,
                    detail=detail,
                    message=detail,
                    expected_metadata=expected_metadata,
                    risk_fields=getattr(upload, "risk_fields", None),
                    observed_metadata=observed_metadata,
                    proof_scope="online_after_upload_only",
                )
            return _ota_result(
                miner,
                success=False,
                ota_state=OTA_STATE_VERIFICATION_PENDING,
                upload_state=OTA_UPLOAD_ACCEPTED,
                verification_state=OTA_STATE_VERIFICATION_PENDING,
                detail=f"{upload.message} - post-upload reachability not observed: {wait_result.message}",
                error=f"{upload.message} - post-upload reachability not observed: {wait_result.message}",
                expected_metadata=expected_metadata,
                risk_fields=getattr(upload, "risk_fields", None),
                proof_scope="upload_accepted_only",
            )

        if upload.accepted:
            return _ota_result(
                miner,
                success=True,
                ota_state=OTA_STATE_VERIFICATION_PENDING,
                upload_state=OTA_UPLOAD_ACCEPTED,
                verification_state=OTA_STATE_VERIFICATION_PENDING,
                detail=f"{upload.message} - {pending_suffix}",
                message=f"{upload.message} - {pending_suffix}",
                expected_metadata=expected_metadata,
                risk_fields=getattr(upload, "risk_fields", None),
                proof_scope="upload_accepted_only",
            )

        if upload.state == OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD:
            return _ota_result(
                miner,
                success=False,
                ota_state=OTA_STATE_UNKNOWN_AFTER_UPLOAD,
                upload_state=OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
                verification_state=OTA_STATE_UNKNOWN_AFTER_UPLOAD,
                detail=upload.message,
                error=upload.message,
                expected_metadata=expected_metadata,
                risk_fields=getattr(upload, "risk_fields", None),
                proof_scope="unknown_after_upload",
            )

        return _ota_result(
            miner,
            success=False,
            ota_state=OTA_STATE_FAILED,
            upload_state="failed",
            verification_state="not_attempted",
            detail=upload.message,
            error=upload.message,
            expected_metadata=expected_metadata,
            risk_fields=getattr(upload, "risk_fields", None),
            proof_scope="failed_before_observation",
        )

    results = asyncio.run(
        run_batch(
            miners,
            ota_op,
            concurrency=concurrency,
            show_progress=(fmt == "table"),
            label="OTA flashing",
        )
    )

    _print_ota_update_results(console, results, do_wait=do_wait, fmt=fmt)


# ----------------------------------------------------------------------
# AxeOS web-UI OTA rail (www.bin → /api/system/OTAWWW)
# ----------------------------------------------------------------------
#
# Surfaces the already-built+tested BitAxeBackend.update_web_ui_ota as a
# first-class CLI path. This NEVER reimplements the upload — it calls the
# backend method, which returns the (state, message) proof-ladder tuple.
# The same default-dry-run / --yes discipline as `dcent ota update`.

_OTAWWW_FIELDNAMES = [
    "ip",
    "success",
    "ota_state",
    "proof_ladder_state",
    "confirmation_state",
    "detail",
]


def run_www(args: argparse.Namespace) -> None:
    """`dcent ota www` — flash the AxeOS web UI (www.bin) via OTAWWW.

    Wraps :meth:`BitAxeBackend.update_web_ui_ota`. Honours the same
    default-dry-run / ``--yes`` discipline as ``dcent ota update``;
    JSON/CSV without ``--yes`` returns ``confirmation_required`` and never
    contacts the device.
    """
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")

    if not miners:
        if fmt == "json":
            print(json.dumps({"results": []}, indent=2))
            return
        if fmt == "csv":
            _print_otawww_rows(console, [], fmt="csv", title="AxeOS Web-UI OTA")
            return
        console.print("[red]No targets specified[/red]")
        return

    www_path = Path(args.web_ui)
    if not www_path.exists() or not www_path.is_file():
        console.print(f"[red]Web UI asset not found: {args.web_ui}[/red]")
        return
    try:
        size = www_path.stat().st_size
    except OSError as exc:
        console.print(f"[red]Cannot stat web UI asset: {exc}[/red]")
        return
    if size == 0:
        console.print("[red]Web UI asset is empty; refusing to upload zero bytes[/red]")
        return

    if fmt == "table":
        console.print(f"[green]Web UI asset validated: {www_path.name} ({size} bytes)[/green]")

    dry_run = getattr(args, "dry_run", False)
    if dry_run:
        rows = [
            _otawww_plan_row(
                miner.ip,
                www_path=www_path,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                ota_state=OTAWWW_STATE_DRY_RUN_READY,
                success=True,
                detail_suffix="No HTTP auth, upload, or verification was attempted.",
            )
            for miner in miners
        ]
        _print_otawww_rows(console, rows, fmt=fmt, title="AxeOS Web-UI OTA Dry-Run Plan")
        return

    yes = getattr(args, "yes", False)
    if not yes:
        rows = [
            _otawww_plan_row(
                miner.ip,
                www_path=www_path,
                confirmation_state=CONFIRMATION_STATE_REQUIRED,
                ota_state=OTAWWW_STATE_CONFIRMATION_REQUIRED,
                success=False,
                detail_suffix="Web-UI OTA execution requires --yes after reviewing this plan.",
            )
            for miner in miners
        ]
        if fmt in ("json", "csv"):
            _print_otawww_rows(console, rows, fmt=fmt, title="AxeOS Web-UI OTA Confirmation Required")
            return
        _print_otawww_rows(console, rows, fmt=fmt, title="AxeOS Web-UI OTA Confirmation Required")
        console.print(
            f"\n[bold yellow]Web-UI OTA {www_path.name} to {len(miners)} AxeOS device(s)[/bold yellow]"
        )
        console.print(
            "[yellow]Uploads the packed web UI; a 200 is upload_accepted, NOT a served-version proof.[/yellow]\n"
        )
        try:
            confirm = input("Continue? [y/N] ")
        except EOFError:
            confirm = ""
        if confirm.strip().lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    concurrency = getattr(args, "concurrency", 5)
    timeout = float(getattr(args, "timeout", 120))
    password = getattr(args, "password", None)
    backend = getattr(args, "_backend", None)

    results = asyncio.run(
        _run_www_ota(
            miners,
            www_path=str(www_path),
            password=password,
            timeout=timeout,
            concurrency=concurrency,
            show_progress=(fmt == "table"),
            backend=backend,
        )
    )

    rows = [_otawww_result_row(r) for r in results]
    _print_otawww_rows(console, rows, fmt=fmt, title="AxeOS Web-UI OTA Results")


async def _run_www_ota(
    miners,
    *,
    www_path: str,
    password: Optional[str],
    timeout: float,
    concurrency: int,
    show_progress: bool,
    backend: Any = None,
) -> list[BatchResult]:
    """Per-target fan-out over ``BitAxeBackend.update_web_ui_ota``.

    ``backend`` is an injectable seam so tests never open a socket; the
    default lazily binds the real :class:`BitAxeBackend`.
    """
    if backend is None:
        from dcent_toolbox.backends.bitaxe import BitAxeBackend

        backend = BitAxeBackend()

    async def www_op(miner):
        # Carry the owner password onto the Miner so the backend's
        # _auth_headers bearer-session path can use it when AxeOS auth is on.
        if password:
            try:
                miner.owner_password = password
            except Exception:  # pragma: no cover - defensive
                pass
        try:
            state, message = await backend.update_web_ui_ota(
                miner, www_path, timeout=timeout
            )
        except Exception as exc:  # noqa: BLE001 — surface as fail-closed
            return _otawww_result(
                miner,
                success=False,
                ota_state=OTAWWW_STATE_FAILED_BEFORE_UPLOAD,
                detail=f"web-UI OTA raised: {exc}",
                error=str(exc),
            )
        return _otawww_result(
            miner,
            success=(state == OTAWWW_STATE_UPLOAD_ACCEPTED),
            ota_state=state,
            detail=message,
            message=message,
            error="" if state == OTAWWW_STATE_UPLOAD_ACCEPTED else message,
        )

    return await run_batch(
        miners,
        www_op,
        concurrency=concurrency,
        show_progress=show_progress,
        label="Web-UI OTA flashing",
    )


def _otawww_proof_ladder_state(ota_state: str) -> str:
    """Map a web-UI OTA state onto the canonical proof-ladder vocabulary.

    ``upload_accepted`` is the strongest fact a web-asset upload earns;
    everything below it (rejected / unknown / failed) maps to ``failed``
    so automation never treats it as forward progress. Plan states stay
    as-is (they ARE canonical ladder terms).
    """
    if ota_state in (
        OTAWWW_STATE_DRY_RUN_READY,
        OTAWWW_STATE_CONFIRMATION_REQUIRED,
        OTAWWW_STATE_UPLOAD_ACCEPTED,
    ):
        return ota_state
    return "failed"


def _otawww_result(
    miner,
    *,
    success: bool,
    ota_state: str,
    detail: str,
    message: str = "",
    error: str = "",
) -> BatchResult:
    return BatchResult(
        miner=miner,
        success=success,
        message=message,
        error=error,
        data={
            "rail": "axeos_web_ui_otawww",
            "ota_state": ota_state,
            "proof_ladder_state": _otawww_proof_ladder_state(ota_state),
            "detail": detail,
            "confirmation_state": CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        },
    )


def _otawww_plan_row(
    ip: str,
    *,
    www_path: Path,
    confirmation_state: str,
    ota_state: str,
    success: bool,
    detail_suffix: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "ota_state": ota_state,
        "proof_ladder_state": _otawww_proof_ladder_state(ota_state),
        "confirmation_state": confirmation_state,
        "detail": (
            f"Local web UI {www_path.name} passed artifact checks. "
            f"Future: POST www.bin -> /api/system/OTAWWW (upload_accepted is "
            f"NOT a served-version proof). {detail_suffix}"
        ),
    }


def _otawww_result_row(result: BatchResult) -> dict[str, object]:
    data = result.data if isinstance(result.data, dict) else {}
    ota_state = data.get("ota_state", OTAWWW_STATE_FAILED_BEFORE_UPLOAD)
    return {
        "ip": result.miner.ip,
        "success": result.success,
        "ota_state": ota_state,
        "proof_ladder_state": data.get(
            "proof_ladder_state", _otawww_proof_ladder_state(str(ota_state))
        ),
        "confirmation_state": data.get(
            "confirmation_state", CONFIRMATION_STATE_ACKNOWLEDGED_YES
        ),
        "detail": data.get("detail") or result.message or result.error,
    }


def _otawww_status_plain(state: str) -> str:
    if state in (OTAWWW_STATE_DRY_RUN_READY, OTAWWW_STATE_CONFIRMATION_REQUIRED):
        return "PLAN"
    if state == OTAWWW_STATE_UPLOAD_ACCEPTED:
        return "ACCEPTED"
    if state == OTAWWW_STATE_UNKNOWN_AFTER_UPLOAD:
        return "UNKNOWN"
    return "FAIL"


def _otawww_status_label(state: str) -> str:
    plain = _otawww_status_plain(state)
    if plain == "ACCEPTED":
        return "[green]ACCEPTED[/green]"
    if plain in ("PLAN", "UNKNOWN"):
        return f"[yellow]{plain}[/yellow]"
    return "[red]FAIL[/red]"


def _print_otawww_rows(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
    title: str,
) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=_OTAWWW_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(output.getvalue().rstrip())
        return

    table = Table(title=title)
    table.add_column("IP")
    table.add_column("Result")
    table.add_column("OTA State")
    table.add_column("Proof Ladder")
    table.add_column("Detail")
    for row in rows:
        table.add_row(
            str(row.get("ip", "")),
            _otawww_status_label(str(row.get("ota_state", ""))),
            str(row.get("ota_state", "")),
            str(row.get("proof_ladder_state", "")),
            str(row.get("detail", "")),
        )
    console.print(table)
    for row in rows:
        print(
            f"  {row.get('ip', '')}: result={_otawww_status_plain(str(row.get('ota_state', '')))} "
            f"ota_state={row.get('ota_state', '')} "
            f"proof_ladder_state={row.get('proof_ladder_state', '')} "
            f"confirmation_state={row.get('confirmation_state', '')} "
            f"detail={row.get('detail', '')}"
        )


# ----------------------------------------------------------------------
# DCENT_OS fleet OTA rail (Antminer / WhatsMiner A/B sysupgrade + fw_setenv)
# ----------------------------------------------------------------------
#
# Distinct ota_state values for the DCENT_OS rail. The BitAxe rail's states
# above are reused where the meaning is identical (dry_run_ready /
# confirmation_required / device_online_after_upload / expected_version_observed
# / failed). The fleet rail adds two facts the on-device writer earns:
#   - flash_verified : write_target_sysupgrade returned result['match']
#     truthy — the inactive slot was written, readback-verified, and the
#     U-Boot firmware= env flipped (V1-V14 cold-boot proof). This is the
#     installer's own success boundary; it is NOT yet expected_version_observed
#     (which additionally requires post-flash telemetry to match the manifest).
#   - blocked : the installer planner refused (gate/blocker) before any write.
OTA_STATE_FLASH_VERIFIED = "flash_verified"
OTA_STATE_BLOCKED = "blocked"
# Admitted S21-class Amlogic rootfs-window rail: the host-driven writer wrote the
# mtd5 rootfs window and the READBACK matched (execute_install's own success
# boundary for InstallMethod.AMLOGIC_ROOTFS_WINDOW). The writer deliberately
# does NOT reboot, so expected_version_observed is impossible by construction
# at this point — the operator reboots, then verifies. Distinct honest state;
# never merged with flash_verified (which implies an A/B env flip happened).
OTA_STATE_WRITE_VERIFIED = "write_verified_readback"
# Planner-executable persistent writers the fleet rail fans out over.
# target_sysupgrade: on-device A/B slot swap (am1/am2 Zynq).
# amlogic_rootfs_window: host-driven mtd5 rootfs window write + readback, no
# auto-reboot (currently admitted am3-aml S21/S21 Pro, root SSH +
# restore-verified artifact gates live in create_install_plan/execute_install
# and are NEVER relaxed here).
# s9_stock95_sysupgrade: authenticated staged S9 owner, whose source health
# attestation precedes SafeOff and whose success is an exact healthy new boot.
FLEET_OTA_INSTALL_METHODS = frozenset({"target_sysupgrade", "amlogic_rootfs_window", "s9_stock95_sysupgrade"})
_STOCK95_METHOD = "s9_stock95_sysupgrade"
_STOCK95_RAIL = "dcentos_fleet_s9_stock95_capsule"
# Manifest board_target prefixes that identify an Amlogic A113D rootfs-window
# package (used ONLY for human-facing copy — the per-plan install_method check
# below remains the authority on what actually executes).
_AMLOGIC_ROOTFS_WINDOW_TARGET_PREFIXES = ("am3-s",)
_OTA_POLICY_DENIED_TARGETS = frozenset({"am3-t21", "am3-s19k"})

# ----------------------------------------------------------------------
# OTA-2 INTERIM (2026-11-05) — the S9-UBOOT-LADDER posture gate.
#
# LAW (fail-closed): the fleet A/B rail refuses to schedule a sysupgrade write
# to a target whose U-Boot auto-revert ladder posture is not PROVEN present,
# unless the operator passed --ack-no-ladder naming the serial/SD risk. The
# on-device sysupgrade classifies the same posture and — since
# RESCUE-PHASE-1 (2026-11-05) — also GATES at the flip decision (it first
# attempts the rescue-env migration that installs the stock ladder into
# known pre-law DCENT envs; DCENT_ALLOW_LADDERLESS_OTA=1 is the device-side
# acknowledgment — the same discipline as --ack-no-ladder). The rail remains
# the fleet-multiplication gate; the device gate is the backstop for direct
# SSH runs. The classification law below is byte-for-byte the device's law
# (exact reachable stock NAND script, exact recovery and selector helpers;
# native AM2 has a separate exact generated-tuple validator)
# — evaluated ON-DEVICE from one fw_printenv snapshot so host and device can
# never drift on what "ladder" means. An unreadable env, a missing
# fw_printenv, an SSH failure, or an unparseable probe all classify UNKNOWN
# and refuse.
# ----------------------------------------------------------------------
LADDER_POSTURE_PRESENT = "ladder_present"
LADDER_POSTURE_LADDERLESS = "ladderless"
LADDER_POSTURE_UNKNOWN = "unknown"
_LADDER_POSTURE_TOKENS = frozenset(
    {LADDER_POSTURE_PRESENT, LADDER_POSTURE_LADDERLESS, LADDER_POSTURE_UNKNOWN}
)
# Read-only, POSIX-sh, BusyBox-safe. Runs the device's own classification law
# over one CRC-checked fw_printenv snapshot and emits ONE machine-readable
# token. Shell text is rendered from the host's receipt-pinned constants;
# its installed device copy is checked byte-for-byte by executing tests.
# RESCUE-PHASE-1 (2026-11-05): the operative boot script is the stock
# `nandboot` key OR our authored `nand_boot` key (the S9 two-reboot flow's
# final env — dcent_toolbox/core/uboot_env.py) — the same extended law the
# device's sysupgrade classification uses; host and device cannot drift.
_UBOOT_LADDER_PROBE_CMD = stock_ladder_probe_command()


def _parse_ladder_posture(output: Any) -> str:
    """Classify a ladder-probe stdout blob. Only an explicit, well-formed
    device-emitted token counts; everything else is UNKNOWN (fail-closed)."""
    if not isinstance(output, str):
        return LADDER_POSTURE_UNKNOWN
    records = [
        line.strip().split("=", 1)[1].strip()
        for line in output.splitlines()
        if line.strip().startswith("DCENT_LADDER_POSTURE=")
    ]
    if len(records) == 1 and records[0] in _LADDER_POSTURE_TOKENS:
        return records[0]
    return LADDER_POSTURE_UNKNOWN


async def _probe_uboot_ladder_posture(miner, password: str = "") -> str:
    """One read-only SSH probe of the target's ladder posture.

    Uses the credentials ``create_install_plan`` pinned on the miner (it ran
    first and proved SSH auth); falls back to root + the rail password.
    Never raises — any failure is the UNKNOWN posture (the gate refuses).
    """
    from dcent_toolbox.transport.ssh import ssh_command

    creds = getattr(miner, "credentials", None)
    user, pwd = "root", password or ""
    if isinstance(creds, (tuple, list)) and len(creds) == 2 and creds[0]:
        user, pwd = creds[0], creds[1] or pwd
    try:
        output = await ssh_command(miner.ip, user, pwd, _UBOOT_LADDER_PROBE_CMD, timeout=15.0)
    except Exception:  # noqa: BLE001 — a failed probe is the unknown posture
        return LADDER_POSTURE_UNKNOWN
    return _parse_ladder_posture(output)


def _package_ota_rail(package: Any) -> str:
    """Human-facing rail label for a package's manifest board_target.

    Returns ``"rootfs_window"`` for admitted Amlogic A113D package families,
    ``"blocked"`` for an exact policy-denied package target, and
    ``"ab_sysupgrade"`` otherwise (am1/am2 Zynq A/B). Copy-only: the planner's
    per-target ``install_method`` remains the execution authority.
    """

    board_target = str(getattr(getattr(package, "manifest", None), "board_target", "") or "")
    if board_target in _OTA_POLICY_DENIED_TARGETS:
        return "blocked"
    from dcent_toolbox.unlocks.s9_stock95_host import stock95_requested
    if stock95_requested(package):
        return "stock95_capsule"
    if board_target.startswith(_AMLOGIC_ROOTFS_WINDOW_TARGET_PREFIXES):
        return "rootfs_window"
    return "ab_sysupgrade"

# Injection seams (mirror core.upgrade.executor) so tests never contact a
# live miner. Defaults bind the real installer lazily.
CreatePlanFn = Callable[..., Awaitable[Any]]
ExecuteInstallFn = Callable[..., Awaitable[Any]]


def _plan_install_method(plan: Any) -> str:
    """Return the planner's concrete install method as a stable string."""
    method = getattr(plan, "method", None)
    if method is None:
        method = getattr(plan, "install_method", "")
    return str(getattr(method, "value", method) or "")


def _fleet_local_refusal(
    console: Console,
    miners: list[Any],
    *,
    fmt: str,
    package_path: Path,
    detail: str,
    expected_metadata: dict[str, str] | None = None,
    signature_status: str = "not_checked",
    confirmation_state: str = CONFIRMATION_STATE_NOT_APPLICABLE_PACKAGE_REFUSED,
) -> int:
    rows = [
        _fleet_plan_row(
            miner.ip,
            package_path=package_path,
            expected_metadata=expected_metadata or {},
            signature_status=signature_status,
            confirmation_state=confirmation_state,
            ota_state=OTA_STATE_BLOCKED,
            success=False,
            detail_suffix=detail,
        )
        for miner in miners
    ]
    _print_ota_update_rows_fleet(console, rows, fmt=fmt, title="DCENT_OS Fleet OTA Blocked")
    return 2


def run_update_fleet(args: argparse.Namespace) -> int | None:
    """`dcent ota update-fleet` — DCENT_OS A/B sysupgrade fleet OTA rail.

    Routes DCENT_OS-source targets through ``core.installer`` (plan +
    execute) instead of the BitAxe HTTP transport. Honours the same
    default-``--dry-run`` / ``--yes`` discipline and proof-ladder
    vocabulary; JSON/CSV without ``--yes`` returns ``confirmation_required``
    and never contacts the device.
    """
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")

    if not miners:
        if fmt == "json":
            print(json.dumps({"results": []}, indent=2))
            return
        if fmt == "csv":
            _print_ota_update_rows_fleet(console, [], fmt="csv", title="DCENT_OS Fleet OTA")
            return
        console.print("[red]No targets specified[/red]")
        return

    package_path = Path(args.package).expanduser()
    if not package_path.exists():
        return _fleet_local_refusal(
            console, miners, fmt=fmt, package_path=package_path,
            detail=f"Package not found: {package_path}",
        )

    # Local-only artifact validation BEFORE any device contact. Reuses the
    # InstallPackage loader + signature_status that the installer's Gate 8a
    # reads, so the plan rows surface the real signature posture up front.
    from dcent_toolbox.core.install_package import InstallPackage
    from dcent_toolbox.core.published_sysupgrade import published_sysupgrade_board_choices

    release_board = getattr(args, "release_board_target", None)
    zip_path = package_path.suffix.lower() == ".zip" and not package_path.is_dir()
    with ExitStack() as sources:
        try:
            if zip_path and release_board is not None:
                from dcent_toolbox.core.published_sysupgrade_stage import stage_published_sysupgrade

                temporary = sources.enter_context(TemporaryDirectory(prefix="dcent-fleet-ota-"))
                staged = stage_published_sysupgrade(
                    package_path, Path(temporary).resolve() / "release", board_target=release_board,
                    defer_self_update_policy=True,
                )
                archive = Path(staged["archive"])
                package = InstallPackage.load(archive, release_board_target=release_board)
                if package.source_archive_sha256 != staged["files"][archive.name]["sha256"]:
                    raise ValueError("Staged OTA archive changed before fleet intake.")
            elif release_board is not None:
                package = InstallPackage.load(package_path, release_board_target=release_board)
                package_path = Path(package.source_path)
            else:
                package = InstallPackage.load(package_path)
                if zip_path and package.rootfs[:4] in {b"PK\x03\x04", b"PK\x05\x06"}:
                    return _fleet_local_refusal(
                        console, miners, fmt=fmt, package_path=package_path,
                        detail="A published OTA ZIP requires --release-board-target BOARD.",
                    )
        except Exception as exc:  # noqa: BLE001 — surface any load failure as a clean blocker
            detail = f"Invalid package: {exc}"
            if release_board is None:
                if zip_path:
                    detail = f"Invalid package: A published OTA ZIP requires --release-board-target BOARD. {exc}"
                elif choices := published_sysupgrade_board_choices(package_path):
                    detail += (
                        " Select the exact board with --release-board-target BOARD or supply the exact .tar path. "
                        f"The archive filenames suggest {', '.join(choices)}. "
                        "Keep the .tar.sig beside the archive."
                    )
            return _fleet_local_refusal(
                console, miners, fmt=fmt, package_path=package_path,
                detail=detail,
            )
        return _run_loaded_fleet_ota(args, console, miners, fmt, package_path, package)


def _run_loaded_fleet_ota(args, console, miners, fmt, package_path, package):
    """Apply fleet policy and await execution while the package source is held."""
    from dcent_toolbox.cli.commands.install import _artifact_ioc_preflight

    assumed_origin = getattr(args, "assume_origin", None)
    if assumed_origin and len(miners) != 1:
        return _fleet_local_refusal(console, miners, fmt=fmt, package_path=package_path,
                                    detail="Select one target to use --assume-origin.")
    blockers, warnings = _artifact_ioc_preflight(
        getattr(package, "source_path", "") or package_path, package, getattr(args, "accept_vendor_warnings", False),
        getattr(args, "accept_compromised_source", ()),
    )
    if blockers:
        return _fleet_local_refusal(
            console, miners, fmt=fmt, package_path=package_path, detail="; ".join(blockers),
        )
    for warning in warnings:
        Console(stderr=True).print(warning, markup=False)
    pkg_errors = package.validate()
    signature_status = package.signature_status
    expected_metadata = _expected_metadata_from_package(package)

    # Profile flags need full detached-manifest authority, including in a
    # local-only plan. Legacy inline checksum signatures cannot authorize it.
    from dcent_toolbox.unlocks.s9_stock95_host import stock95_requested, verify_stock95_package
    try:
        if stock95_requested(package):
            verify_stock95_package(package)
    except Exception as exc:  # noqa: BLE001 — no contact for malformed authority
        return _fleet_local_refusal(
            console, miners, fmt=fmt, package_path=package_path,
            detail=f"Stock95 capsule authority refused: {exc}",
            expected_metadata=expected_metadata, signature_status=signature_status,
        )

    accept_unsigned = getattr(args, "accept_unsigned_package_lab_only", False)
    if pkg_errors:
        # A bad rootfs magic / SHA mismatch / invalid signature is fatal
        # before any device contact. An *unsigned* package is allowed only
        # under the explicit lab override (mirrors installer Gate 8a).
        fatal = [e for e in pkg_errors if not e.startswith("Package signature")]
        sig_err = [e for e in pkg_errors if e.startswith("Package signature")]
        if fatal or (sig_err and signature_status != "unsigned"):
            return _fleet_local_refusal(
                console, miners, fmt=fmt, package_path=package_path,
                detail=f"Package validation failed: {'; '.join(pkg_errors)}",
                expected_metadata=expected_metadata, signature_status=signature_status,
            )
    lab_eligible = (accept_unsigned and signature_status == "unsigned"
                    and getattr(package, "is_unsigned_lab_planning_package", False))
    if signature_status != "signed" and not lab_eligible:
        # Fail-closed: don't even plan an unsigned fleet OTA unless the
        # operator opted into the lab override. The installer enforces this
        # too (Gate 8a), but blocking here keeps the rail honest in dry-run.
        return _fleet_local_refusal(
            console, miners, fmt=fmt, package_path=package_path,
            detail=f"Package is {signature_status}. Fleet OTA requires a signed package.",
            expected_metadata=expected_metadata, signature_status=signature_status,
        )

    if fmt == "table":
        sig_note = "signed" if signature_status == "signed" else f"{signature_status} (lab override)"
        console.print(f"[green]Package validated: {package_path.name} ({sig_note})[/green]")

    dry_run = getattr(args, "dry_run", False)
    rail = _package_ota_rail(package)
    if rail == "blocked":
        return _fleet_local_refusal(
            console, miners, fmt=fmt, package_path=package_path,
            detail=(
                "Package target is policy-denied for fleet OTA; no SSH, plan, "
                "write, reboot, or verification was attempted."
            ),
            expected_metadata=expected_metadata, signature_status=signature_status,
            confirmation_state=CONFIRMATION_STATE_NOT_APPLICABLE_POLICY_DENIED,
        )
    if rail != "stock95_capsule" and getattr(package, "self_update_denied", False):
        return _fleet_local_refusal(
            console, miners, fmt=fmt, package_path=package_path,
            detail="The package declares first_install_only. Use its documented first-install route.",
            expected_metadata=expected_metadata, signature_status=signature_status,
            confirmation_state=CONFIRMATION_STATE_NOT_APPLICABLE_POLICY_DENIED,
        )
    if dry_run:
        if rail == "stock95_capsule":
            no_contact_detail = "No SSH, owner launch, attestation, stop, write or reboot was attempted."
        elif rail == "rootfs_window":
            no_contact_detail = (
                "No SSH, plan, rootfs-window write, reboot, or verification "
                "was attempted."
            )
        else:
            no_contact_detail = (
                "No SSH, plan, sysupgrade write, env flip, or verification was attempted."
            )
        rows = [
            _fleet_plan_row(
                miner.ip,
                package_path=package_path,
                expected_metadata=expected_metadata,
                signature_status=signature_status,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                ota_state=OTA_STATE_DRY_RUN_READY,
                success=True,
                detail_suffix=no_contact_detail,
                rail=rail,
            )
            for miner in miners
        ]
        _print_ota_update_rows_fleet(console, rows, fmt=fmt, title="DCENT_OS Fleet OTA Dry-Run Plan")
        return

    yes = getattr(args, "yes", False)
    if not yes:
        if rail == "stock95_capsule":
            confirm_detail = (
                "Signed S9 capsule requires --yes. Source protection remains attestation_required: "
                "the staged owner must prove stable positive health before its SafeOff request; "
                "success requires an exact healthy committed opposite-slot new boot."
            )
        elif rail == "rootfs_window":
            confirm_detail = (
                "Fleet OTA executes the guarded Amlogic rootfs-window write "
                "(mtd5, 40 MiB window); requires root SSH + a restore-verified "
                "backup of each unit (--artifact-dir). Readback-verified, NO "
                "auto-reboot; requires --yes after reviewing this plan."
            )
        else:
            confirm_detail = (
                "Fleet OTA executes a destructive A/B slot flash; requires --yes "
                "after reviewing this plan. Each A/B target must also pass the "
                "U-Boot ladder posture gate (ladder-present reported, or "
                "--ack-no-ladder) before any write is scheduled."
            )
        rows = [
            _fleet_plan_row(
                miner.ip,
                package_path=package_path,
                expected_metadata=expected_metadata,
                signature_status=signature_status,
                confirmation_state=CONFIRMATION_STATE_REQUIRED,
                ota_state=OTA_STATE_CONFIRMATION_REQUIRED,
                success=False,
                detail_suffix=confirm_detail,
                rail=rail,
            )
            for miner in miners
        ]
        if fmt in ("json", "csv"):
            _print_ota_update_rows_fleet(console, rows, fmt=fmt, title="DCENT_OS Fleet OTA Confirmation Required")
            return
        _print_ota_update_rows_fleet(console, rows, fmt=fmt, title="DCENT_OS Fleet OTA Confirmation Required")
        console.print(
            f"\n[bold yellow]Fleet OTA {package_path.name} to {len(miners)} DCENT_OS device(s)[/bold yellow]"
        )
        if rail == "stock95_capsule":
            console.print(
                "[yellow]The signed S9 owner must attest positive health before SafeOff, verify both FPGA "
                "copies and inactive storage, then prove an exact healthy opposite-slot new boot. "
                "An interrupted launch is not retried.[/yellow]\n"
            )
        elif rail == "rootfs_window":
            console.print(
                "[yellow]Each unit's mtd5 rootfs window is written + readback-verified "
                "via the guarded Amlogic lab writer (fail-closed: root SSH + "
                "restore-verified backup required; the ORIGINAL stock rootfs stays "
                "backed up in --artifact-dir). Reboot is NOT sent automatically.[/yellow]\n"
            )
        else:
            console.print(
                "[yellow]Each device flashes its INACTIVE A/B slot and flips the U-Boot "
                "firmware= env (fail-closed: env flip only after readback + V1-V14 proof).[/yellow]\n"
            )
        try:
            confirm = input("Continue? [y/N] ")
        except EOFError:
            confirm = ""
        if confirm.strip().lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    concurrency = getattr(args, "concurrency", 5)
    password = getattr(args, "password", None) or ""
    artifact_dir = getattr(args, "artifact_dir", "") or ""

    create_plan_fn = getattr(args, "_create_plan_fn", None)
    execute_install_fn = getattr(args, "_execute_install_fn", None)
    observe_fn = getattr(args, "_observe_fn", None)
    ladder_probe_fn = getattr(args, "_ladder_probe_fn", None)
    accept_risk = bool(getattr(args, "accept_risk", False))

    results = asyncio.run(
        _run_fleet_ota(
            miners,
            package=package,
            password=password,
            artifact_dir=artifact_dir,
            accept_am2_persistent_beta=(
                accept_risk or getattr(args, "accept_am2_persistent_beta", False)
            ),
            am2_recovery_staged=getattr(args, "am2_recovery_staged", False),
            accept_vnish_aml_rootfs_window=(
                accept_risk or getattr(args, "accept_vnish_aml_rootfs_window", False)
            ),
            accept_risk=accept_risk,
            assumed_origin=assumed_origin,
            accept_unsigned_package_lab_only=accept_unsigned,
            expected_metadata=expected_metadata,
            signature_status=signature_status,
            concurrency=concurrency,
            show_progress=(fmt == "table"),
            create_plan_fn=create_plan_fn,
            execute_install_fn=execute_install_fn,
            observe_fn=observe_fn,
            ack_no_ladder=bool(getattr(args, "ack_no_ladder", False)),
            ladder_probe_fn=ladder_probe_fn,
        )
    )

    _print_fleet_ota_results(console, results, fmt=fmt)


async def _run_fleet_ota(
    miners,
    *,
    package,
    password: str,
    artifact_dir: str,
    accept_am2_persistent_beta: bool,
    am2_recovery_staged: bool,
    accept_vnish_aml_rootfs_window: bool = False,
    accept_risk: bool = False,
    assumed_origin: str | None = None,
    accept_unsigned_package_lab_only: bool,
    expected_metadata: dict[str, str],
    signature_status: str,
    concurrency: int,
    show_progress: bool,
    create_plan_fn: Optional[CreatePlanFn] = None,
    detect_fn: Optional[Callable[..., Awaitable[Any]]] = None,
    execute_install_fn: Optional[ExecuteInstallFn] = None,
    observe_fn: Optional[Callable[[Any], Awaitable[dict[str, str]]]] = None,
    ack_no_ladder: bool = False,
    ladder_probe_fn: Optional[Callable[[Any], Awaitable[str]]] = None,
) -> list[BatchResult]:
    """Per-target fan-out over the proven installer path.

    For each target: ``create_install_plan`` (SSH recon, route selection,
    safety gates) → the OTA-2 ladder-posture gate (A/B rail only, pre-write,
    fail-closed unless ``ack_no_ladder``) → if executable, ``execute_install``
    (drives the ``write_target_sysupgrade`` dual-slot writer on A/B targets,
    or the ``write_amlogic_rootfs_window`` guarded lab writer on admitted
    S21-class Amlogic targets) → optional post-flash telemetry observation to
    climb to ``expected_version_observed`` (A/B rail only — the rootfs-window
    writer never reboots, so version observation is impossible at command
    time and is honestly reported as ``write_verified_readback``).

    ``create_plan_fn`` / ``execute_install_fn`` / ``observe_fn`` /
    ``ladder_probe_fn`` are injectable so tests never contact a live miner.
    The signed stock95 profile has a dedicated owner instead of the legacy
    ladder gate. It must attest source health before its own stop request;
    only its exact opposite-slot healthy transaction can report success.
    """
    # Lazy bind the real installer so import-time stays cheap and tests can
    # fully override the seam.
    if create_plan_fn is None and detect_fn is None:
        from dcent_toolbox.core.detector import detect_firmware

        detect_fn = detect_firmware
    if create_plan_fn is None or execute_install_fn is None:
        from dcent_toolbox.core.installer import (
            create_install_plan as _real_create_plan,
            execute_install as _real_execute,
        )

        create_plan_fn = create_plan_fn or _real_create_plan
        execute_install_fn = execute_install_fn or _real_execute
    observe_fn = observe_fn or _observe_dcentos_telemetry
    ladder_probe_fn = ladder_probe_fn or _probe_uboot_ladder_posture

    # Verify once before per-target planning/contact. A stock95 package may
    # never fall into an old writer even if a stale planner selects it.
    from dcent_toolbox.unlocks.s9_stock95_host import stock95_requested, verify_stock95_package
    stock95 = None
    try:
        if stock95_requested(package):
            stock95 = verify_stock95_package(package)
    except Exception as exc:  # noqa: BLE001
        return [_fleet_result(
            miner, success=False, ota_state=OTA_STATE_BLOCKED, upload_state="not_attempted",
            verification_state="not_attempted", detail=f"Stock95 capsule authority refused: {exc}",
            error=str(exc), expected_metadata=expected_metadata, signature_status=signature_status,
            proof_scope="stock95_authority_refused_no_contact", rail=_STOCK95_RAIL,
            protection_state="attestation_required",
        ) for miner in miners]

    decisions = {}

    async def fleet_op(miner):
        try:
            if detect_fn is not None:
                miner = await detect_fn(miner, password=password)
            plan = await create_plan_fn(
                miner,
                package,
                password=password,
                artifact_dir=artifact_dir,
                accept_am2_persistent_beta=accept_am2_persistent_beta,
                am2_recovery_staged=am2_recovery_staged,
                accept_vnish_aml_rootfs_window=accept_vnish_aml_rootfs_window,
                accept_unsigned_package_lab_only=accept_unsigned_package_lab_only,
                # Only forwarded when set so injected test planners that
                # predate the warn+acknowledge policy keep their signature.
                **({"accept_risk": True} if accept_risk else {}),
                **({"assume_origin": assumed_origin} if assumed_origin and len(miners) == 1 else {}),
            )
            warning = getattr(plan, "risk_warning", None)
            decisions[miner.ip] = {
                "origin_observations": dict(getattr(plan, "origin_observations", {})),
                "assumed_origin": getattr(plan, "assumed_origin", None),
                "origin_acknowledged": bool(getattr(plan, "_origin_binding", None)),
                "risk_warning": warning.to_dict() if warning else None,
                "risk_acknowledged": bool(warning and warning.acknowledged),
            }
        except Exception as exc:  # noqa: BLE001
            return _fleet_result(
                miner,
                success=False,
                ota_state=OTA_STATE_FAILED,
                upload_state="not_attempted",
                verification_state="not_attempted",
                detail=f"create_install_plan raised: {exc}",
                error=str(exc),
                expected_metadata=expected_metadata,
                signature_status=signature_status,
                proof_scope="failed_before_plan",
            )

        # Planner refusal — a gate/blocker fired BEFORE any write. This is
        # the honest fail-closed boundary: no slot was touched.
        planner_outcome = getattr(plan, "planner_outcome", "")
        install_method = _plan_install_method(plan)
        if stock95 is not None or install_method == _STOCK95_METHOD:
            from dcent_toolbox.core.installer import InstallPlan, _s9_stock95_source_error
            from dcent_toolbox.core.stage1_builder import InstallMethod
            if (stock95 is None or not isinstance(plan, InstallPlan)
                    or plan.method != InstallMethod.S9_STOCK95_SYSUPGRADE
                    or "stock95-signed-capsule" not in plan.available_capabilities
                    or _s9_stock95_source_error(plan)):
                return _fleet_result(
                    miner, success=False, ota_state=OTA_STATE_BLOCKED, upload_state="not_attempted",
                    verification_state="not_attempted",
                    detail="Stock95 requires its exact signed profile and typed S9 capsule owner; no owner launched.",
                    error="stock95 package/owner/source mismatch", expected_metadata=expected_metadata,
                    signature_status=signature_status, proof_scope="stock95_owner_refused_no_write",
                    rail=_STOCK95_RAIL, protection_state="attestation_required",
                )
        if (
            getattr(plan, "is_blocked", False)
            or planner_outcome != "supported"
            or install_method not in FLEET_OTA_INSTALL_METHODS
        ):
            blockers = "; ".join(getattr(plan, "blockers", []) or []) or "none"
            return _fleet_result(
                miner,
                success=False,
                ota_state=OTA_STATE_BLOCKED,
                upload_state="not_attempted",
                verification_state="not_attempted",
                detail=(
                    "installer planner refused fleet OTA: "
                    f"outcome={planner_outcome or 'unknown'}, "
                    f"install_method={install_method or 'unknown'}, blockers={blockers}"
                ),
                error=f"planner refused: {blockers}",
                expected_metadata=expected_metadata,
                signature_status=signature_status,
                proof_scope="planner_refused_no_write",
                rollback_state="not_flashed_original_slot_active",
            )

        # OTA-2 INTERIM — the ladder posture gate, AFTER the planner admits
        # the write and BEFORE any byte is scheduled. A/B rail only: the
        # Amlogic rootfs-window writer never flips an env and never reboots,
        # so the ladder concept does not apply there. Fail-closed: only a
        # device-reported ladder-present posture passes without the operator's
        # explicit --ack-no-ladder; the posture is still probed (and reported)
        # under the ack so fleet rows carry the forensic fact.
        if install_method == "target_sysupgrade":
            posture = LADDER_POSTURE_UNKNOWN
            try:
                posture = await ladder_probe_fn(miner)
            except Exception as exc:  # noqa: BLE001 — probe failure is the unknown posture
                posture = LADDER_POSTURE_UNKNOWN
                _ladder_probe_error = str(exc)
            else:
                _ladder_probe_error = ""
            if posture not in _LADDER_POSTURE_TOKENS:
                posture = LADDER_POSTURE_UNKNOWN
            if posture != LADDER_POSTURE_PRESENT and not ack_no_ladder:
                return _fleet_result(
                    miner,
                    success=False,
                    ota_state=OTA_STATE_BLOCKED,
                    upload_state="not_attempted",
                    verification_state="not_attempted",
                    detail=(
                        "fleet OTA refused by the U-Boot ladder posture gate: "
                        f"reported posture={posture}. On a ladderless-or-unknown "
                        "target a fully-VERIFIED image that fails to boot has NO "
                        "unattended fallback — recovery is serial/SD only, and the "
                        "fleet rail multiplies one bad image into N docked units. "
                        "Re-run with --ack-no-ladder to name that risk explicitly."
                        + (f" (probe error: {_ladder_probe_error})" if _ladder_probe_error else "")
                    ),
                    error=f"ladder posture gate: {posture}",
                    expected_metadata=expected_metadata,
                    signature_status=signature_status,
                    proof_scope="ladder_posture_gate_no_write",
                    rollback_state="not_flashed_original_slot_active",
                )

        try:
            result = await execute_install_fn(miner, plan, package, password=password)
        except Exception as exc:  # noqa: BLE001
            if install_method == _STOCK95_METHOD:
                return _stock95_fleet_result(
                    miner, plan=plan, result=None, package=stock95,
                    expected_metadata=expected_metadata, signature_status=signature_status,
                    error=f"execute_install raised: {exc}",
                )
            return _fleet_result(
                miner,
                success=False,
                ota_state=OTA_STATE_FAILED,
                upload_state="attempted",
                verification_state="not_attempted",
                detail=f"execute_install raised: {exc}",
                error=str(exc),
                expected_metadata=expected_metadata,
                signature_status=signature_status,
                proof_scope="execute_raised",
            )

        if install_method == _STOCK95_METHOD:
            return _stock95_fleet_result(
                miner, plan=plan, result=result, package=stock95,
                expected_metadata=expected_metadata, signature_status=signature_status,
            )
        return await _classify_fleet_result(
            miner,
            result=result,
            expected_metadata=expected_metadata,
            signature_status=signature_status,
            observe_fn=observe_fn,
            install_method=install_method,
            uboot_ladder_posture=posture if install_method == "target_sysupgrade" else "",
        )

    results = await run_batch(
        miners,
        fleet_op,
        concurrency=concurrency,
        show_progress=show_progress,
        label="Fleet OTA (A/B sysupgrade)",
    )
    for result in results:
        if isinstance(result.data, dict):
            result.data.update(decisions.get(result.miner.ip, {}))
    return results


def _stock95_fleet_result(miner, *, plan, result, package, expected_metadata, signature_status, error=""):
    """Accept only the dedicated owner's package-bound healthy new-boot result.

    The host owner already verified fresh API/process identity and the complete
    live committed environment. A plain executor success or env-flip sentinel
    cannot stand in for its structured receipt. No extra launch or stop occurs.
    """
    from dcent_toolbox.core.artifact_contract import parse_manifest_json
    from dcent_toolbox.unlocks.s9_stock95_host import PROFILE, UUID
    outcome = None
    try:
        raw = getattr(result, "stage1_log", "")
        if not isinstance(raw, str) or len(raw.encode()) > 256 * 1024:
            raise ValueError("Missing/oversized stock95 owner result")
        outcome = parse_manifest_json(raw.encode(), manifest_name="stock95 owner result")
        if not isinstance(outcome, dict):
            raise ValueError("Stock95 owner result is not an object")
        target = 3 - int(plan.active_slot)
        source = outcome.get("source", {})
        receipt = outcome.get("healthy_receipt", {})
        nonce = outcome.get("request_nonce")
        boot = outcome.get("verified_boot_id")
        transaction = {"manifest_sha256": package.manifest_sha256, "attestation_nonce": nonce,
                       "target_slot": target, "payloads": package.payloads}
        if (getattr(result, "success", False) is not True or outcome.get("match") is not True
                or outcome.get("profile") != PROFILE or outcome.get("stage") != "new_boot_verified"
                or outcome.get("launch_attempted") is not True
                or outcome.get("expected_sha256") != package.archive_sha256
                or outcome.get("manifest_sha256") != package.manifest_sha256
                or not isinstance(nonce, str) or not re.fullmatch("[0-9a-f]{64}", nonce)
                or type(outcome.get("verified_slot")) is not int or outcome["verified_slot"] != target
                or not isinstance(source, dict) or source.get("slot") != int(plan.active_slot)
                or not isinstance(source.get("boot_id"), str) or not UUID.fullmatch(source["boot_id"])
                or not isinstance(boot, str) or not UUID.fullmatch(boot) or boot == source["boot_id"]
                or not isinstance(receipt, dict) or receipt.get("schema") != "dcentos-s9-health-v1"
                or receipt.get("profile") != PROFILE or receipt.get("phase") != "healthy-committed"
                or receipt.get("source", {}).get("boot_id") != boot
                or receipt.get("source", {}).get("slot") != target
                or receipt.get("transaction") != transaction
                or receipt.get("health", {}).get("qualified") is not True
                or receipt.get("health", {}).get("verdict") != "healthy"):
            raise ValueError("Stock95 exact healthy new-boot result was not verified")
    except (ValueError, TypeError, KeyError, AttributeError, RuntimeError) as exc:
        # A failed/transport-lost owner may already have mutated the inactive
        # bank or flipped env. Never fabricate original-slot/rollback proof.
        not_launched = isinstance(outcome, dict) and outcome.get("launch_attempted") is False
        detail = error or getattr(result, "error", "") or str(exc)
        return _fleet_result(
            miner, success=False,
            ota_state=OTA_STATE_FAILED if not_launched else OTA_STATE_UNKNOWN_AFTER_UPLOAD,
            upload_state="not_attempted" if not_launched else OTA_UPLOAD_UNKNOWN_AFTER_UPLOAD,
            verification_state="owner_not_launched" if not_launched else "new_boot_not_verified",
            detail=f"Stock95: {detail}; source protection requires owner attestation. Launch was not repeated.",
            error=detail, expected_metadata=expected_metadata, signature_status=signature_status,
            proof_scope="stock95_new_boot_not_verified",
            rollback_state="owner_not_launched" if not_launched else "indeterminate_do_not_relaunch",
            rail=_STOCK95_RAIL, protection_state="attestation_required",
        )
    detail = (
        f"Stock95 firmware={target}: exact signed transaction, opposite-slot new boot, positive health "
        "and committed live ladder/environment verified by the dedicated owner; rollback and mining proof not observed."
    )
    return _fleet_result(
        miner, success=True, ota_state=OTA_STATE_FLASH_VERIFIED, upload_state=OTA_UPLOAD_ACCEPTED,
        verification_state="new_boot_healthy_committed", detail=detail, message=detail,
        expected_metadata=expected_metadata, signature_status=signature_status,
        proof_scope="stock95_new_boot_exact_transaction_health_env", flipped_slot=str(target),
        rollback_state="slot_committed_healthy_new_boot", rail=_STOCK95_RAIL,
        protection_state="healthy_committed_ladder_verified",
    )


async def _classify_fleet_result(
    miner,
    *,
    result: Any,
    expected_metadata: dict[str, str],
    signature_status: str,
    observe_fn: Callable[[Any], Awaitable[dict[str, str]]],
    install_method: str = "",
    uboot_ladder_posture: str = "",
) -> BatchResult:
    """Map an :class:`InstallResult` onto the OTA proof ladder.

    HONESTY CONTRACT:
    * ``execute_install`` returning ``success=False`` is a FAILED flash — the
      writer is fail-closed, so the original slot stays active (no env flip).
      We report ``rollback_committed`` only as the *implicit* fail-closed fact
      (original slot active), never as a positive A/B rollback of a written
      slot we can't prove happened.
    * ``success=True`` means the installer earned its own boundary:
      write_target_sysupgrade returned ``result['match']`` (inactive slot
      written + readback + V1-V14 cold-boot proof + fw_setenv env flip). That
      is ``flash_verified`` — strong, but NOT expected_version_observed.
    * We only climb to ``expected_version_observed`` when post-flash telemetry
      matches the package manifest version/board/model. A failed/empty
      telemetry read stays at ``flash_verified`` (we do not fabricate a
      version match from a successful flash alone).
    * ``install_method == "amlogic_rootfs_window"`` (admitted S21-class Amlogic):
      a successful execute boundary is the writer's OWN readback proof — the
      mtd5 rootfs window was written and read back byte-verified, and the
      writer deliberately NEVER reboots. So the honest terminal
      proof_ladder_state/proof_scope pair at command time is
      ``write_verified_readback`` /
      ``rootfs_window_write_verified_readback_no_reboot``:
      expected_version_observed is impossible by construction (the unit
      still runs its previous OS until the operator reboots), and telemetry
      is intentionally NOT probed — a stock/VNish API answering
      /api/system/info could never legitimately match the DCENT manifest
      before the reboot, and we refuse to even suggest otherwise.
    """
    success = bool(getattr(result, "success", False))
    post_verify = getattr(result, "post_verify", "") or ""
    error = getattr(result, "error", "") or ""
    flipped_slot = _parse_flipped_slot(post_verify, getattr(result, "stage1_log", "") or "")

    if install_method == "amlogic_rootfs_window":
        if not success:
            readback_mismatch = "readback mismatched" in (error or "")
            verification = "readback_mismatch_do_not_reboot" if readback_mismatch else "flash_failed"
            recovery = ("Fail-closed: reboot NOT sent; the unit keeps running its current OS "
                        "and the pre-install stock rootfs backup stays in --artifact-dir for restore.")
            if getattr(result, "write_outcome", "") == "indeterminate":
                verification = "indeterminate_do_not_retry_or_reboot"
                recovery = ("Reboot NOT sent. Keep power on. Confirm the writer has stopped and "
                            "verify the window before retrying or rebooting.")
            return _fleet_result(
                miner,
                success=False,
                ota_state=OTA_STATE_FAILED,
                upload_state="attempted",
                verification_state=verification,
                detail=(
                    f"Amlogic rootfs-window write failed: {error or 'execute_install returned success=False'}. "
                    f"{recovery}"
                ),
                error=error or "execute_install returned success=False",
                expected_metadata=expected_metadata,
                signature_status=signature_status,
                proof_scope="rootfs_window_failed_no_reboot",
                rollback_state="not_rebooted_stock_backup_retained",
                rail="dcentos_fleet_rootfs_window",
            )
        detail = (
            f"{post_verify or 'Amlogic rootfs window written + readback-verified'}; "
            "reboot NOT sent — expected_version_observed requires an "
            "operator-gated reboot into DCENT_OS, then `dcent verify <ip>` / "
            "`dcent info <ip>`; rollback = restore the artifact-dir backup "
            "(revert_to_stock_am3_aml_s21.sh) before reboot if needed"
        )
        return _fleet_result(
            miner,
            success=True,
            ota_state=OTA_STATE_WRITE_VERIFIED,
            upload_state=OTA_UPLOAD_ACCEPTED,
            verification_state=OTA_STATE_WRITE_VERIFIED,
            detail=detail,
            message=detail,
            expected_metadata=expected_metadata,
            signature_status=signature_status,
            proof_scope="rootfs_window_write_verified_readback_no_reboot",
            rollback_state="not_rebooted_stock_backup_retained",
            rail="dcentos_fleet_rootfs_window",
        )

    if not success:
        return _fleet_result(
            miner,
            success=False,
            ota_state=OTA_STATE_FAILED,
            upload_state="attempted",
            verification_state="flash_failed",
            detail=(
                f"sysupgrade flash failed: {error or 'execute_install returned success=False'}. "
                "Fail-closed: U-Boot firmware= env NOT flipped; original slot still active."
            ),
            error=error or "execute_install returned success=False",
            expected_metadata=expected_metadata,
            signature_status=signature_status,
            proof_scope="flash_failed_original_slot_active",
            # Implicit fail-closed rollback fact — the original slot is still
            # the booting slot because the writer never flipped the env.
            rollback_state="not_flashed_original_slot_active",
        )

    # Flash verified by the installer (result['match'] → post_verify). Attempt
    # telemetry observation to climb the ladder.
    # The posture fact rides along on the A/B success rows so a fleet report
    # shows WHICH risk class each write belonged to (forensic: an acked
    # ladderless write must stay visibly ladderless after the fact).
    ladder_note = (
        f"; U-Boot ladder posture={uboot_ladder_posture}"
        if uboot_ladder_posture
        else ""
    )
    observed_metadata: dict[str, str] = {}
    observation_detail = "post-flash telemetry not observed"
    try:
        observed_metadata = await observe_fn(miner)
    except Exception as exc:  # noqa: BLE001 — observation failure must NOT downgrade a real flash
        observation_detail = f"post-flash telemetry read failed: {exc}"

    if observed_metadata:
        expected_observed, observation_detail = _expected_version_observation(
            expected_metadata,
            observed_metadata,
        )
        if expected_observed:
            detail = (
                f"{post_verify or 'A/B sysupgrade verified'}; {observation_detail}; "
                f"slot flipped to firmware={flipped_slot or 'unknown'}; "
                "rollback and mining proof not observed"
                f"{ladder_note}"
            )
            return _fleet_result(
                miner,
                success=True,
                ota_state=OTA_STATE_EXPECTED_VERSION_OBSERVED,
                upload_state=OTA_UPLOAD_ACCEPTED,
                verification_state=OTA_STATE_EXPECTED_VERSION_OBSERVED,
                detail=detail,
                message=detail,
                expected_metadata=expected_metadata,
                observed_metadata=observed_metadata,
                signature_status=signature_status,
                proof_scope="expected_version_board_model_after_ab_flash",
                flipped_slot=flipped_slot,
                rollback_state="slot_committed_after_readback",
            )

    # Flash verified but telemetry didn't (yet) match the manifest. Honest
    # intermediate: we proved the dual-slot write + env flip, NOT the version.
    detail = (
        f"{post_verify or 'A/B sysupgrade verified'}; slot flipped to "
        f"firmware={flipped_slot or 'unknown'}; expected version/board/model NOT "
        f"observed: {observation_detail}"
        f"{ladder_note}"
    )
    return _fleet_result(
        miner,
        success=True,
        ota_state=OTA_STATE_FLASH_VERIFIED,
        upload_state=OTA_UPLOAD_ACCEPTED,
        verification_state=OTA_STATE_FLASH_VERIFIED,
        detail=detail,
        message=detail,
        expected_metadata=expected_metadata,
        observed_metadata=observed_metadata,
        signature_status=signature_status,
        proof_scope="ab_slot_flash_verified_only",
        flipped_slot=flipped_slot,
        rollback_state="slot_committed_after_readback",
    )


async def _observe_dcentos_telemetry(miner) -> dict[str, str]:
    """Read post-flash version/model/board from a DCENT_OS target.

    Best-effort HTTP probe of ``/api/system/info`` (dcentrald). Never raises
    on a network error — returns ``{}`` so the caller stays at
    ``flash_verified`` rather than fabricating a version match.
    """
    from dcent_toolbox.transport.http import http_get_json

    data = await http_get_json(
        f"http://{miner.ip}/api/system/info",
        timeout=5.0,
        headers={"X-Requested-With": "XMLHttpRequest"},
    )
    if not isinstance(data, dict):
        return {}
    values = {
        "version": data.get("version", ""),
        "device_model": data.get("model") or data.get("deviceModel", ""),
        "board_target": data.get("boardTarget") or data.get("board_target", ""),
    }
    return {k: str(v).strip() for k, v in values.items() if str(v).strip()}


def _expected_metadata_from_package(package: Any) -> dict[str, str]:
    """Extract expected version/board/model from a package manifest."""
    manifest = getattr(package, "manifest", None)
    if manifest is None:
        return {}
    values = {
        "version": getattr(manifest, "version", ""),
        "board_target": getattr(manifest, "board_target", ""),
        "device_model": getattr(manifest, "model", "") or getattr(manifest, "device_model", ""),
    }
    return {k: str(v).strip() for k, v in values.items() if str(v).strip()}


def _parse_flipped_slot(post_verify: str, stage1_log: str) -> str:
    """Best-effort extraction of the flipped ``firmware=N`` slot.

    The on-device writer logs ``[4/5] U-Boot env updated: firmware=N``; the
    installer threads its JSON result through ``stage1_log``. We surface the
    slot fact when present, otherwise empty (never fabricated).
    """
    for text in (stage1_log, post_verify):
        if not text:
            continue
        m = re.search(r"firmware=(\d+)", text)
        if m:
            return m.group(1)
    return ""


def _fleet_result(
    miner,
    *,
    success: bool,
    ota_state: str,
    upload_state: str,
    verification_state: str,
    detail: str,
    message: str = "",
    error: str = "",
    expected_metadata: dict[str, str] | None = None,
    observed_metadata: dict[str, str] | None = None,
    signature_status: str = "",
    proof_scope: str = "",
    flipped_slot: str = "",
    rollback_state: str = "",
    rail: str = "dcentos_fleet_ab_sysupgrade",
    protection_state: str = "",
) -> BatchResult:
    return BatchResult(
        miner=miner,
        success=success,
        message=message,
        error=error,
        data={
            "rail": rail,
            "ota_state": ota_state,
            "upload_state": upload_state,
            "verification_state": verification_state,
            "proof_ladder_state": _fleet_proof_ladder_state(ota_state, upload_state),
            "detail": detail,
            "expected": expected_metadata or {},
            "observed": observed_metadata or {},
            "proof_scope": proof_scope,
            "signature_status": signature_status,
            "flipped_slot": flipped_slot,
            "rollback_state": rollback_state,
            "confirmation_state": CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            "protection_state": protection_state,
        },
    )


def _fleet_proof_ladder_state(ota_state: str, upload_state: str = "") -> str:
    """Map fleet ota_state onto the canonical proof-ladder vocabulary.

    ``flash_verified`` is reported as ``upload_accepted`` on the canonical
    ladder (the proven write boundary that has NOT yet reached
    expected_version_observed). ``blocked`` maps to ``confirmation_required``
    is WRONG — a blocked plan is a hard refusal, surfaced as ``failed`` on the
    canonical ladder so automation never treats it as progress.
    """
    if ota_state in (
        OTA_STATE_DRY_RUN_READY,
        OTA_STATE_CONFIRMATION_REQUIRED,
        OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD,
        OTA_STATE_EXPECTED_VERSION_OBSERVED,
    ):
        return ota_state
    if ota_state in (OTA_STATE_FLASH_VERIFIED, OTA_STATE_WRITE_VERIFIED):
        # Both are the writer's own proven write boundary that has NOT yet
        # reached expected_version_observed.
        return "upload_accepted"
    if ota_state == OTA_STATE_BLOCKED:
        return "failed"
    if upload_state == OTA_UPLOAD_ACCEPTED:
        return "upload_accepted"
    return "failed"


def _fleet_plan_row(
    ip: str,
    *,
    package_path: Path,
    expected_metadata: dict[str, str],
    signature_status: str,
    confirmation_state: str,
    ota_state: str,
    success: bool,
    detail_suffix: str,
    rail: str = "",
) -> dict[str, object]:
    row = {
        "ip": ip,
        "success": success,
        "ota_state": ota_state,
        "upload_state": OTA_UPLOAD_NOT_STARTED,
        "verification_state": OTA_VERIFICATION_NOT_ATTEMPTED,
        "proof_ladder_state": _fleet_proof_ladder_state(ota_state),
        "confirmation_state": confirmation_state,
        "expected_version": expected_metadata.get("version", ""),
        "expected_board_target": expected_metadata.get("board_target", ""),
        "expected_device_model": expected_metadata.get("device_model", ""),
        "observed_version": "",
        "observed_board_target": "",
        "observed_device_model": "",
        "signature_status": signature_status,
        "flipped_slot": "",
        "rollback_state": "not_flashed_original_slot_active",
        "proof_scope": "future_ab_slot_flash_then_expected_version",
        "verification_plan": (
            "local_package_validation -> ssh_plan -> ab_sysupgrade_write "
            "-> readback_v1_v14_proof -> uboot_env_flip -> expected_version_observation"
        ),
        "detail": (
            f"Local package {package_path.name} ({signature_status}) passed artifact checks. "
            f"Future: per-target plan + INACTIVE-slot sysupgrade write + fw_setenv env flip "
            f"+ expected-version observation. {detail_suffix}"
        ),
        "protection_state": "",
    }
    if ota_state == OTA_STATE_BLOCKED:
        row.update(
            rollback_state="not_attempted",
            proof_scope="local_package_preflight",
            verification_plan="local_package_validation",
            detail=detail_suffix,
        )
    elif rail == "stock95_capsule":
        row.update(
            rail=_STOCK95_RAIL, protection_state="attestation_required",
            proof_scope="future_stock95_attestation_and_exact_new_boot",
            verification_plan="signed_capsule -> source_attestation -> same_instance_safeoff -> bounded_provisioning -> exact_healthy_new_boot",
            detail=f"Signed S9 capsule passed local checks; source protection remains attestation_required. {detail_suffix}",
        )
    elif rail == "rootfs_window":
        row.update(
            rail="dcentos_fleet_rootfs_window",
            rollback_state="not_attempted",
            proof_scope="future_rootfs_window_write_then_readback",
            verification_plan=(
                "local_package_validation -> ssh_plan -> restore_verified_unit_backup "
                "-> rootfs_window_write -> readback_verify"
            ),
            detail=(
                f"Local package {package_path.name} ({signature_status}) passed artifact checks. "
                "A per-target plan requires root SSH and a restore-verified backup of that unit. "
                "The rootfs-window writer ends at readback verification. The operator handles reboot. "
                f"{detail_suffix}"
            ),
        )
    return row


def _fleet_update_rows(results: list[BatchResult]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        expected = data.get("expected", {}) if isinstance(data.get("expected"), dict) else {}
        observed = data.get("observed", {}) if isinstance(data.get("observed"), dict) else {}
        rail = str(data.get("rail", "dcentos_fleet_ab_sysupgrade"))
        if rail == _STOCK95_RAIL:
            verification_plan = (
                "signed_capsule -> source_attestation -> same_instance_safeoff -> bounded_provisioning -> exact_healthy_new_boot"
            )
        elif rail == "dcentos_fleet_rootfs_window":
            verification_plan = (
                "local_package_validation -> ssh_plan -> amlogic_rootfs_window_write "
                "-> readback_verify -> (operator reboot) -> expected_version_observation"
            )
        else:
            verification_plan = (
                "local_package_validation -> ssh_plan -> ab_sysupgrade_write "
                "-> readback_v1_v14_proof -> uboot_env_flip -> expected_version_observation"
            )
        rows.append(
            {
                "ip": r.miner.ip,
                "success": r.success,
                "ota_state": data.get("ota_state", OTA_STATE_FAILED),
                "upload_state": data.get("upload_state", "unknown"),
                "verification_state": data.get("verification_state", "unknown"),
                "proof_ladder_state": data.get("proof_ladder_state", "failed"),
                "confirmation_state": data.get("confirmation_state", CONFIRMATION_STATE_ACKNOWLEDGED_YES),
                "expected_version": expected.get("version", ""),
                "expected_board_target": expected.get("board_target", ""),
                "expected_device_model": expected.get("device_model", ""),
                "observed_version": observed.get("version", ""),
                "observed_board_target": observed.get("board_target", ""),
                "observed_device_model": observed.get("device_model", ""),
                "signature_status": data.get("signature_status", ""),
                "flipped_slot": data.get("flipped_slot", ""),
                "rollback_state": data.get("rollback_state", ""),
                "proof_scope": data.get("proof_scope", ""),
                "verification_plan": verification_plan,
                "rail": rail,
                "protection_state": data.get("protection_state", ""),
                **{key: data.get(key) for key in ("origin_observations", "assumed_origin",
                                                  "origin_acknowledged", "risk_warning", "risk_acknowledged")},
                "detail": data.get("detail") or r.message or r.error,
            }
        )
    return rows


_FLEET_FIELDNAMES = [
    "ip",
    "success",
    "ota_state",
    "upload_state",
    "verification_state",
    "proof_ladder_state",
    "confirmation_state",
    "expected_version",
    "expected_board_target",
    "expected_device_model",
    "observed_version",
    "observed_board_target",
    "observed_device_model",
    "signature_status",
    "flipped_slot",
    "rollback_state",
    "proof_scope",
    "verification_plan",
    "rail",
    "protection_state",
    "origin_observations",
    "assumed_origin",
    "origin_acknowledged",
    "risk_warning",
    "risk_acknowledged",
    "detail",
]


def _fleet_status_plain(state: str) -> str:
    if state in (OTA_STATE_DRY_RUN_READY, OTA_STATE_CONFIRMATION_REQUIRED):
        return "PLAN"
    if state == OTA_STATE_EXPECTED_VERSION_OBSERVED:
        return "OBSERVED"
    if state == OTA_STATE_FLASH_VERIFIED:
        return "FLASHED"
    if state == OTA_STATE_WRITE_VERIFIED:
        return "WRITTEN"
    if state == OTA_STATE_BLOCKED:
        return "BLOCKED"
    return "FAIL"


def _fleet_status_label(state: str) -> str:
    plain = _fleet_status_plain(state)
    if plain == "OBSERVED":
        return "[green]OBSERVED[/green]"
    if plain == "FLASHED":
        return "[green]FLASHED[/green]"
    if plain == "WRITTEN":
        return "[green]WRITTEN[/green]"
    if plain in ("PLAN",):
        return f"[yellow]{plain}[/yellow]"
    if plain == "BLOCKED":
        return "[yellow]BLOCKED[/yellow]"
    return "[red]FAIL[/red]"


def _print_ota_update_rows_fleet(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
    title: str,
) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=_FLEET_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(output.getvalue().rstrip())
        return

    table = Table(title=title)
    table.add_column("IP")
    table.add_column("Result")
    table.add_column("OTA State")
    table.add_column("Proof Ladder")
    table.add_column("Slot")
    table.add_column("Rollback")
    table.add_column("Proof Scope")
    table.add_column("Detail")
    for row in rows:
        table.add_row(
            str(row.get("ip", "")),
            _fleet_status_label(str(row.get("ota_state", ""))),
            str(row.get("ota_state", "")),
            str(row.get("proof_ladder_state", "")),
            str(row.get("flipped_slot", "")),
            str(row.get("rollback_state", "")),
            str(row.get("proof_scope", "")),
            str(row.get("detail", "")),
        )
    console.print(table)
    for row in rows:
        print(
            f"  {row.get('ip', '')}: result={_fleet_status_plain(str(row.get('ota_state', '')))} "
            f"ota_state={row.get('ota_state', '')} "
            f"proof_ladder_state={row.get('proof_ladder_state', '')} "
            f"flipped_slot={row.get('flipped_slot', '')} "
            f"rollback_state={row.get('rollback_state', '')} "
            f"signature_status={row.get('signature_status', '')} "
            f"proof_scope={row.get('proof_scope', '')} "
            f"detail={row.get('detail', '')}"
        )


def _print_fleet_ota_results(console: Console, results: list[BatchResult], *, fmt: str) -> None:
    rows = _fleet_update_rows(results)
    _print_ota_update_rows_fleet(console, rows, fmt=fmt, title="DCENT_OS Fleet OTA Results")
    if fmt in ("json", "csv"):
        return
    observed = sum(1 for r in rows if r["ota_state"] == OTA_STATE_EXPECTED_VERSION_OBSERVED)
    flashed = sum(1 for r in rows if r["ota_state"] == OTA_STATE_FLASH_VERIFIED)
    written = sum(1 for r in rows if r["ota_state"] == OTA_STATE_WRITE_VERIFIED)
    blocked = sum(1 for r in rows if r["ota_state"] == OTA_STATE_BLOCKED)
    failed = len(rows) - observed - flashed - written - blocked
    console.print(
        f"\n[bold]{observed}/{len(rows)} expected version observed; "
        f"{flashed} A/B flash verified (version not yet observed); "
        f"{written} rootfs-window written+readback-verified (reboot not sent); "
        f"{blocked} blocked by installer gate; {failed} failed[/bold]"
    )


def run_schedule_fleet(args: argparse.Namespace) -> None:
    """`dcent ota schedule-fleet` — persist a fleet OTA into the AutoUpgrade
    scheduler. Local-only: no device is contacted; the job fires later via
    `dcent upgrade run-due`, which reuses the proven installer path.
    """
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")

    if not miners:
        console.print("[red]No targets specified[/red]")
        return

    package_path = Path(args.package)
    if not package_path.exists():
        console.print(f"[red]Package not found: {args.package}[/red]")
        return

    from dcent_toolbox.core.upgrade.scheduler import ScheduleStore

    store = getattr(args, "_schedule_store", None) or ScheduleStore()
    try:
        job = store.add_job(
            str(package_path),
            [m.ip for m in miners],
            args.window_start,
            args.window_end,
            jitter_minutes=getattr(args, "jitter_minutes", 0),
            max_concurrent=getattr(args, "max_concurrent", 1),
        )
    except ValueError as exc:
        console.print(f"[red]Cannot schedule fleet OTA: {exc}[/red]")
        return

    payload = {
        "job_id": job.job_id,
        "pkg_path": job.pkg_path,
        "window": f"{job.window_start}-{job.window_end}",
        "targets": [t.ip for t in job.targets],
        "max_concurrent": job.max_concurrent,
        "device_contact": "none",
        "fires_via": "dcent upgrade run-due",
        "proof_ladder_state": OTA_STATE_DRY_RUN_READY,
    }
    if fmt == "json":
        print(json.dumps(payload, indent=2))
        return
    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["job_id", "pkg_path", "window", "ip", "max_concurrent"])
        writer.writeheader()
        for ip in payload["targets"]:
            writer.writerow(
                {
                    "job_id": job.job_id,
                    "pkg_path": job.pkg_path,
                    "window": payload["window"],
                    "ip": ip,
                    "max_concurrent": job.max_concurrent,
                }
            )
        print(output.getvalue().rstrip())
        return
    console.print(
        f"[green]Scheduled fleet OTA job {job.job_id}[/green] — "
        f"{len(job.targets)} target(s), window {job.window_start}-{job.window_end}, "
        f"max_concurrent={job.max_concurrent}."
    )
    console.print("[dim]Fires via:[/dim] dcent upgrade run-due   [dim]· reuses the proven A/B sysupgrade path[/dim]")


def _ota_result(
    miner,
    *,
    success: bool,
    ota_state: str,
    upload_state: str,
    verification_state: str,
    detail: str,
    message: str = "",
    error: str = "",
    expected_metadata: dict[str, str] | None = None,
    observed_metadata: dict[str, str] | None = None,
    proof_scope: str = "",
    risk_fields: dict | None = None,
) -> BatchResult:
    return BatchResult(
        miner=miner,
        success=success,
        message=message,
        error=error,
        data={
            "risk_fields": risk_fields or {},
            "ota_state": ota_state,
            "upload_state": upload_state,
            "verification_state": verification_state,
            "proof_ladder_state": _proof_ladder_state_for_ota(ota_state, upload_state),
            "detail": detail,
            "expected": expected_metadata or {},
            "observed": observed_metadata or {},
            "proof_scope": proof_scope,
            "confirmation_state": CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            "verification_plan": _verification_plan_stages(
                bool(expected_metadata),
                verification_state in (
                    OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD,
                    OTA_STATE_EXPECTED_VERSION_OBSERVED,
                    REBOOT_WAIT_DEVICE_ONLINE_AFTER_UPLOAD,
                ),
            ),
        },
    )


def _verification_plan_stages(has_expected_metadata: bool, do_wait: bool) -> str:
    stages = [
        "local_artifact_validation",
        "target_http_preflight",
        "ota_upload",
    ]
    if do_wait:
        stages.append("post_upload_reachability_wait")
        if has_expected_metadata:
            stages.append("expected_version_board_model_observation")
    return " -> ".join(stages)


def _proof_ladder_state_for_ota(ota_state: str, upload_state: str = "") -> str:
    if ota_state in (
        OTA_STATE_DRY_RUN_READY,
        OTA_STATE_CONFIRMATION_REQUIRED,
        OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD,
        OTA_STATE_EXPECTED_VERSION_OBSERVED,
    ):
        return ota_state
    if upload_state == OTA_UPLOAD_ACCEPTED:
        return "upload_accepted"
    return ota_state


def _planned_proof_scope(expected_metadata: dict[str, str], do_wait: bool) -> str:
    if do_wait and expected_metadata:
        return "future_expected_version_board_model_only"
    if do_wait:
        return "future_online_after_upload_only"
    return "future_upload_accepted_only"


def _ota_plan_row(
    ip: str,
    *,
    firmware_path: Path,
    expected_metadata: dict[str, str],
    do_wait: bool,
    confirmation_state: str,
    ota_state: str,
    success: bool,
    detail_suffix: str,
    post_install_posture: str = "mining",
) -> dict[str, object]:
    posture_note = (
        " Post-install posture: idle (staged commissioning requested)."
        if post_install_posture == "idle"
        else ""
    )
    return {
        "ip": ip,
        "success": success,
        "ota_state": ota_state,
        "upload_state": OTA_UPLOAD_NOT_STARTED,
        "verification_state": OTA_VERIFICATION_NOT_ATTEMPTED,
        "proof_ladder_state": _proof_ladder_state_for_ota(ota_state),
        "confirmation_state": confirmation_state,
        "post_install_posture": post_install_posture,
        "expected_version": expected_metadata.get("version", ""),
        "expected_board_target": expected_metadata.get("board_target", ""),
        "expected_device_model": expected_metadata.get("device_model", ""),
        "observed_version": "",
        "observed_board_target": "",
        "observed_device_model": "",
        "proof_scope": _planned_proof_scope(expected_metadata, do_wait),
        "verification_plan": _verification_plan_stages(bool(expected_metadata), do_wait),
        "detail": (
            f"Local firmware {firmware_path.name} passed artifact checks. "
            f"Future stages: {_verification_plan_stages(bool(expected_metadata), do_wait)}. "
            f"{detail_suffix}{posture_note}"
        ),
    }


def _expected_metadata_from_manifest(manifest: Any) -> dict[str, str]:
    values = {
        "version": getattr(manifest, "version", ""),
        "board_target": getattr(manifest, "board_target", ""),
        "device_model": getattr(manifest, "device_model", ""),
    }
    return {key: str(value).strip() for key, value in values.items() if str(value).strip()}


def _observed_metadata_from_wait(wait_result: Any) -> dict[str, str]:
    values = {
        "version": getattr(wait_result, "version", ""),
        "board_target": getattr(wait_result, "board_target", ""),
        "device_model": getattr(wait_result, "device_model", ""),
    }
    return {key: str(value).strip() for key, value in values.items() if str(value).strip()}


def _normalize_version(value: str) -> str:
    return value.strip().lower().removeprefix("v")


def _normalize_identity(value: str) -> str:
    return value.strip().lower()


def _field_matches(field: str, expected: str, observed: str) -> bool:
    if field == "version":
        return _normalize_version(expected) == _normalize_version(observed)
    return _normalize_identity(expected) == _normalize_identity(observed)


def _expected_version_observation(
    expected_metadata: dict[str, str],
    observed_metadata: dict[str, str],
) -> tuple[bool, str]:
    if not expected_metadata:
        return False, "no companion manifest metadata available"

    labels = {
        "version": "version",
        "board_target": "board",
        "device_model": "model",
    }
    missing_expected = [
        label
        for field, label in labels.items()
        if not expected_metadata.get(field, "").strip()
    ]
    if missing_expected:
        return False, f"companion manifest missing expected {', '.join(missing_expected)}"

    matched = []
    missing = []
    mismatched = []

    for field, label in labels.items():
        expected = expected_metadata.get(field, "").strip()
        if not expected:
            continue
        observed = observed_metadata.get(field, "").strip()
        if not observed or observed.lower() == "unknown":
            missing.append(label)
        elif _field_matches(field, expected, observed):
            matched.append(f"{label}={observed}")
        else:
            mismatched.append(f"{label} expected {expected} observed {observed}")

    if missing or mismatched:
        parts = []
        if missing:
            parts.append(f"missing observed {', '.join(missing)}")
        parts.extend(mismatched)
        return False, "; ".join(parts)
    if not matched:
        return False, "no comparable expected metadata"

    return True, f"expected_version_observed: {', '.join(matched)}"


def _ota_state(result: BatchResult) -> str:
    return (result.data or {}).get("ota_state", OTA_STATE_FAILED)


def _verification_state(result: BatchResult) -> str:
    return (result.data or {}).get("verification_state", "unknown")


def _upload_state(result: BatchResult) -> str:
    return (result.data or {}).get("upload_state", "unknown")


def _detail(result: BatchResult) -> str:
    return (result.data or {}).get("detail") or result.message or result.error


def _expected(result: BatchResult) -> dict[str, str]:
    expected = (result.data or {}).get("expected", {})
    return expected if isinstance(expected, dict) else {}


def _observed(result: BatchResult) -> dict[str, str]:
    observed = (result.data or {}).get("observed", {})
    return observed if isinstance(observed, dict) else {}


def _proof_scope(result: BatchResult) -> str:
    return (result.data or {}).get("proof_scope", "")


def _proof_ladder_state(result: BatchResult) -> str:
    data = result.data or {}
    return data.get("proof_ladder_state") or _proof_ladder_state_for_ota(
        data.get("ota_state", OTA_STATE_FAILED),
        data.get("upload_state", ""),
    )


def _confirmation_state(result: BatchResult) -> str:
    return (result.data or {}).get("confirmation_state", CONFIRMATION_STATE_ACKNOWLEDGED_YES)


def _verification_plan(result: BatchResult) -> str:
    return (result.data or {}).get("verification_plan", "")


def _ota_update_rows(results: list[BatchResult]) -> list[dict[str, object]]:
    return [
        {
            "ip": r.miner.ip,
            "success": r.success,
            "ota_state": _ota_state(r),
            "upload_state": _upload_state(r),
            "verification_state": _verification_state(r),
            "proof_ladder_state": _proof_ladder_state(r),
            "confirmation_state": _confirmation_state(r),
            "expected_version": _expected(r).get("version", ""),
            "expected_board_target": _expected(r).get("board_target", ""),
            "expected_device_model": _expected(r).get("device_model", ""),
            "observed_version": _observed(r).get("version", ""),
            "observed_board_target": _observed(r).get("board_target", ""),
            "observed_device_model": _observed(r).get("device_model", ""),
            "proof_scope": _proof_scope(r),
            "verification_plan": _verification_plan(r),
            "detail": _detail(r),
            **((r.data or {}).get("risk_fields") or {}),
        }
        for r in results
    ]


def _ota_status_label(result: BatchResult) -> str:
    plain = _ota_status_plain(result)
    if plain == "OBSERVED":
        return "[green]OBSERVED[/green]"
    if plain in ("ONLINE", "PENDING", "UNKNOWN"):
        return f"[yellow]{plain}[/yellow]"
    return "[red]FAIL[/red]"


def _ota_status_plain(result: BatchResult) -> str:
    state = _ota_state(result)
    if state in (OTA_STATE_DRY_RUN_READY, OTA_STATE_CONFIRMATION_REQUIRED):
        return "PLAN"
    if state == OTA_STATE_EXPECTED_VERSION_OBSERVED:
        return "OBSERVED"
    if state == OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD:
        return "ONLINE"
    if state == OTA_STATE_VERIFICATION_PENDING:
        return "PENDING"
    if state == OTA_STATE_UNKNOWN_AFTER_UPLOAD:
        return "UNKNOWN"
    return "FAIL"


def _print_ota_update_results(
    console: Console,
    results: list[BatchResult],
    *,
    do_wait: bool,
    fmt: str,
) -> None:
    rows = _ota_update_rows(results)
    _print_ota_update_rows(console, rows, fmt=fmt, title="OTA Update Results")

    if fmt in ("json", "csv"):
        return

    observed_count = sum(1 for r in results if _ota_state(r) == OTA_STATE_EXPECTED_VERSION_OBSERVED)
    online_count = sum(1 for r in results if _ota_state(r) == OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD)
    pending_count = sum(1 for r in results if _ota_state(r) == OTA_STATE_VERIFICATION_PENDING)
    unknown_count = sum(1 for r in results if _ota_state(r) == OTA_STATE_UNKNOWN_AFTER_UPLOAD)
    failed_count = len(results) - observed_count - online_count - pending_count - unknown_count
    if do_wait:
        console.print(
            f"\n[bold]{observed_count}/{len(results)} expected version observed; "
            f"{online_count} device online after upload; "
            f"{pending_count} verification pending; {unknown_count} unknown after upload; "
            f"{failed_count} failed[/bold]"
        )
    else:
        console.print(
            f"\n[bold]{pending_count}/{len(results)} upload accepted, verification pending; "
            f"{unknown_count} unknown after upload; {failed_count} failed[/bold]"
        )


def _print_ota_update_rows(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
    title: str,
) -> None:

    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=[
                "risk_warning", "risk_acknowledged", "risk_scope", "risk_flag",
                "ip",
                "success",
                "ota_state",
                "upload_state",
                "verification_state",
                "proof_ladder_state",
                "confirmation_state",
                "expected_version",
                "expected_board_target",
                "expected_device_model",
                "observed_version",
                "observed_board_target",
                "observed_device_model",
                "proof_scope",
                "verification_plan",
                "detail",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)
        print(output.getvalue().rstrip())
        return

    table = Table(title=title)
    table.add_column("IP")
    table.add_column("Result")
    table.add_column("OTA State")
    table.add_column("Upload")
    table.add_column("Verification")
    table.add_column("Proof Ladder")
    table.add_column("Proof Scope")
    table.add_column("Detail")

    for row in rows:
        status = _ota_status_label_from_state(str(row.get("ota_state", "")))
        table.add_row(
            str(row.get("ip", "")),
            status,
            str(row.get("ota_state", "")),
            str(row.get("upload_state", "")),
            str(row.get("verification_state", "")),
            str(row.get("proof_ladder_state", "")),
            str(row.get("proof_scope", "")),
            str(row.get("detail", "")),
        )
    console.print(table)
    for row in rows:
        result = _ota_status_plain_from_state(str(row.get("ota_state", "")))
        print(
            f"  {row.get('ip', '')}: result={result} "
            f"ota_state={row.get('ota_state', '')} "
            f"upload_state={row.get('upload_state', '')} "
            f"verification_state={row.get('verification_state', '')} "
            f"proof_ladder_state={row.get('proof_ladder_state', '')} "
            f"confirmation_state={row.get('confirmation_state', '')} "
            f"proof_scope={row.get('proof_scope', '')} "
            f"verification_plan={row.get('verification_plan', '')} "
            f"detail={row.get('detail', '')}"
        )


def _ota_status_label_from_state(state: str) -> str:
    plain = _ota_status_plain_from_state(state)
    if plain == "OBSERVED":
        return "[green]OBSERVED[/green]"
    if plain in ("PLAN", "ONLINE", "PENDING", "UNKNOWN"):
        return f"[yellow]{plain}[/yellow]"
    return "[red]FAIL[/red]"


def _ota_status_plain_from_state(state: str) -> str:
    if state in (OTA_STATE_DRY_RUN_READY, OTA_STATE_CONFIRMATION_REQUIRED):
        return "PLAN"
    if state == OTA_STATE_EXPECTED_VERSION_OBSERVED:
        return "OBSERVED"
    if state == OTA_STATE_DEVICE_ONLINE_AFTER_UPLOAD:
        return "ONLINE"
    if state == OTA_STATE_VERIFICATION_PENDING:
        return "PENDING"
    if state == OTA_STATE_UNKNOWN_AFTER_UPLOAD:
        return "UNKNOWN"
    return "FAIL"


def _ota_check_row(result: BatchResult) -> dict[str, object]:
    """Structured row for `dcent ota check` results.

    `proof_scope` is `target_observed` only when the live HTTP probe returned
    structured metadata; failures and unreachable targets fall back to
    `target_unreachable` so automation does not promote a failed read to a
    verified-target state.
    """
    data = result.data if isinstance(result.data, dict) else {}
    proof_scope = data.get("proof_scope", "")
    if not proof_scope:
        proof_scope = "target_observed" if result.success else "target_unreachable"
    return {
        "ip": result.miner.ip,
        "success": result.success,
        "version": data.get("version", ""),
        "device_model": data.get("device_model", ""),
        "board_target": data.get("board_target", ""),
        "hostname": data.get("hostname", ""),
        "source": data.get("source", ""),
        "proof_scope": proof_scope,
        "detail": result.message or result.error,
    }


def _print_ota_check_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(
            output,
            fieldnames=[
                "ip",
                "success",
                "version",
                "device_model",
                "board_target",
                "hostname",
                "source",
                "proof_scope",
                "detail",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)
        print(output.getvalue().rstrip())
        return
    for row in rows:
        status = "[green]OK[/green]" if row.get("success") else "[red]FAIL[/red]"
        console.print(f"  {row.get('ip', '')}: {status} - {row.get('detail', '')}")


def run_check(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")

    if not miners:
        if fmt == "json":
            print(json.dumps({"results": []}, indent=2))
            return
        if fmt == "csv":
            _print_ota_check_rows(console, [], fmt="csv")
            return
        console.print("[red]No targets specified[/red]")
        return

    concurrency = getattr(args, "concurrency", 10)

    async def check_op(miner):
        ip = miner.ip

        if not await check_port(ip, 80):
            return BatchResult(
                miner=miner,
                success=False,
                error="HTTP not reachable",
                data={"proof_scope": "target_unreachable", "source": ""},
            )

        try:
            from dcent_toolbox.transport.http import http_get_json

            metadata = await http_get_json(
                f"http://{ip}/api/system/update/metadata",
                timeout=5.0,
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            if metadata:
                version = metadata.get("currentVersion", "unknown")
                model = metadata.get("deviceModel", "unknown")
                target = metadata.get("boardTarget", "")
                detail = f"v{version} - {model}"
                if target:
                    detail += f" [{target}]"
                return BatchResult(
                    miner=miner,
                    success=True,
                    message=detail,
                    data={
                        "version": version,
                        "device_model": model,
                        "board_target": target,
                        "hostname": "",
                        "source": "update_metadata",
                        "proof_scope": "target_observed",
                    },
                )

            data = await http_get_json(
                f"http://{ip}/api/system/info",
                timeout=5.0,
                headers={"X-Requested-With": "XMLHttpRequest"},
            )
            if data:
                version = data.get("version", "unknown")
                model = data.get("ASICModel", "unknown")
                hostname = data.get("hostname", "")
                return BatchResult(
                    miner=miner,
                    success=True,
                    message=f"v{version} - {model} ({hostname})" if hostname else f"v{version} - {model}",
                    data={
                        "version": version,
                        "device_model": model,
                        "board_target": "",
                        "hostname": hostname,
                        "source": "system_info",
                        "proof_scope": "target_observed",
                    },
                )
            return BatchResult(
                miner=miner,
                success=False,
                error="No update metadata or system info response",
                data={"proof_scope": "target_reachable_metadata_missing", "source": ""},
            )
        except Exception as e:
            return BatchResult(
                miner=miner,
                success=False,
                error=str(e),
                data={"proof_scope": "target_unreachable", "source": ""},
            )

    results = asyncio.run(
        run_batch(
            miners,
            check_op,
            concurrency=concurrency,
            label="Checking firmware",
            show_progress=(fmt == "table"),
        )
    )

    rows = [_ota_check_row(r) for r in results]
    _print_ota_check_rows(console, rows, fmt=fmt)
