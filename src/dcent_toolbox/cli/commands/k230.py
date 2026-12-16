# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent k230`` — read-only K230 package and device admission tools."""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.k230_aup import K230AupError, parse_k230_aup
from dcent_toolbox.core.k230_aup_layout import MAX_LAYOUT_PACKAGE_BYTES, verify_aup_linux_layout
from dcent_toolbox.core.k230_fingerprint import (
    FINGERPRINT_SCHEMA,
    K230_FINGERPRINT_PROFILES,
    K230FingerprintError,
    TRUSTED_READ_LBA_LOADER_SHA256,
    fingerprint_device,
    load_trusted_read_lba_loader,
    plan_fingerprint,
)
from dcent_toolbox.core.k230_flasher import ensure_loader_mode, find_loader_file
from dcent_toolbox.transport.k230_kburn import (
    DEV_BROM,
    DEV_UBOOT,
    K230Error,
    K230Kburn,
)

_AUP_INSPECTION_SCHEMA = "dcent.k230.aup-inspection.v1"


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "k230",
        help="Inspect local K230 AUPs and read bounded USB NAND fingerprints",
        description=(
            "Read-only tooling for Canaan K230 firmware and USB devices. "
            "The inspect-aup command verifies payload hashes offline. The "
            "fingerprint command reads only small, immutable NAND windows, "
            "hashes them locally, and compares them with model-bound held "
            "stock donors. It never erases, writes, or reboots. A device in "
            "BootROM mode receives the pinned SPI-NAND loader in SRAM first; "
            "an already-running, unattested loader is refused."
        ),
        epilog=(
            "Examples:\n"
            "  dcent k230 inspect-aup stock.aup --hardware-tag KM1v2_X3_AC_LT --json\n"
            "  dcent k230 fingerprint --model nano3 --plan\n"
            "  dcent k230 fingerprint --model nano3 --json\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    modes = parser.add_subparsers(dest="k230_mode", required=True)
    fingerprint = modes.add_parser(
        "fingerprint",
        help="Read and hash bounded model-admission NAND windows",
    )
    fingerprint.add_argument(
        "--model",
        required=True,
        choices=sorted(K230_FINGERPRINT_PROFILES),
        help="Exact K230 board profile to test",
    )
    fingerprint.add_argument(
        "--plan",
        "--dry-run",
        action="store_true",
        help="Print the exact geometry/windows with no USB device contact",
    )
    fingerprint.add_argument(
        "--loader",
        metavar="FILE",
        help=(
            "Alternate path to the exact SHA-pinned SPI-NAND stage loader; "
            "defaults to the copy bundled with DCENT_Toolbox"
        ),
    )
    fingerprint.set_defaults(func=run)

    inspect_aup = modes.add_parser(
        "inspect-aup", help="Verify and identify a local raw K230 AUP package",
    )
    inspect_aup.add_argument("package", type=Path, help="Local raw .aup file")
    inspect_aup.add_argument("--hardware-tag", help="Require this exact package hardware tag")
    inspect_aup.add_argument("--software-tag", help="Require this exact package software tag")
    inspect_aup.add_argument(
        "--verify-linux-layout", action="store_true",
        help="Cross-check OTA write targets against Linux for the two SHA-pinned stock 15x packages",
    )
    inspect_aup.set_defaults(func=_run_inspect_aup)


def _run_inspect_aup(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")
    verify_layout = getattr(args, "verify_linux_layout", False)
    try:
        if verify_layout:
            if not args.package.is_file():
                raise K230AupError("Linux layout verification requires a regular AUP file")
            with args.package.open("rb") as stream:
                raw = stream.read(MAX_LAYOUT_PACKAGE_BYTES + 1)
            if len(raw) > MAX_LAYOUT_PACKAGE_BYTES:
                raise K230AupError("package exceeds the held 15x OTA size limit")
        else:
            raw = args.package.read_bytes()
        package = parse_k230_aup(raw)
        if (package.vendor, package.soc) != ("canaan", "k230"):
            raise K230AupError("expected a Canaan K230 package")
        for field in ("hardware_tag", "software_tag"):
            expected = getattr(args, field, None)
            observed = getattr(package, field)
            if expected is not None and observed != expected:
                raise K230AupError(f"{field} mismatch: expected {expected!r}, found {observed!r}")

        geometry = {row["name"]: row for row in package.nand_map()}
        payloads = []
        for item in package.items:
            item.payload(raw)
            payloads.append({
                **geometry[item.name],
                "package_offset": item.data_offset,
                "payload_bytes": item.data_size,
                "sha256": item.sha256.hex(),
            })
        linux_layout = verify_aup_linux_layout(raw, package) if verify_layout else None
    except (K230AupError, OSError) as exc:
        if output_format == "json":
            print(json.dumps({"schema": _AUP_INSPECTION_SCHEMA, "success": False, "error": str(exc)}))
        else:
            print(f"K230 AUP inspection failed: {exc}", file=sys.stderr)
        return 2

    report = {
        "schema": _AUP_INSPECTION_SCHEMA,
        "success": True,
        "proof_ladder_state": "local_artifact_inspected",
        "proof_scope": "local_artifact_only",
        "verification_scope": "payload_integrity",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "package_bytes": len(raw),
        "product": package.product,
        "hardware_tag": package.hardware_tag,
        "software_tag": package.software_tag,
        "firmware_name": package.firmware_name,
        "payloads": payloads,
    }
    if linux_layout is not None:
        report["verification_scope"] = "payload_integrity_and_linux_layout"
        report["linux_layout"] = linux_layout
        report["evidence_class"] = "I"
        report["physical_install_verified"] = False
    if output_format == "json":
        print(json.dumps(report, indent=2))
    elif output_format == "csv":
        identity = ("product", "hardware_tag", "software_tag", "firmware_name")
        fields = ("name", "nand_offset_a", "nand_size_a", "nand_offset_b", "nand_size_b",
                  "package_offset", "payload_bytes")
        layout_fields = ()
        layout_values = ()
        if linux_layout is not None:
            layout_fields = ("linux_dtb_sha256", "linux_nand_bytes", "linux_matched_aup_windows")
            layout_values = tuple(linux_layout[key] for key in ("dtb_sha256", "nand_bytes", "matched_aup_windows"))
        rows = csv.writer(sys.stdout)
        rows.writerow(("package_sha256", *identity, *fields, "payload_sha256", *layout_fields))
        package_fields = (report["sha256"], *(report[field] for field in identity))
        for item in payloads:
            rows.writerow((*package_fields, *(item[field] for field in fields), item["sha256"], *layout_values))
    else:
        console = Console(markup=False)
        console.print(f"{package.product} · {package.hardware_tag} / {package.software_tag}")
        console.print(f"{package.firmware_name} · SHA-256 {report['sha256']}")
        table = Table(title="Payload integrity verified · package-declared NAND ranges")
        for column in ("Payload", "Payload bytes", "NAND A (offset + bytes)", "NAND B (offset + bytes)"):
            table.add_column(column)
        for item in payloads:
            table.add_row(item["name"], str(item["payload_bytes"]),
                          f"{item['nand_offset_a']} + {item['nand_size_a']}",
                          f"{item['nand_offset_b']} + {item['nand_size_b']}")
        console.print(table)
        if linux_layout is not None:
            console.print(f"{linux_layout['matched_aup_windows']} OTA ranges agree with the packaged Linux DTB")
            console.print(f"Linux DTB SHA-256 {linux_layout['dtb_sha256']}")
            layout_table = Table(title="Packaged Linux NAND layout")
            for column in ("Label", "Offset", "Bytes"):
                layout_table.add_column(column)
            for part in linux_layout["partitions"]:
                layout_table.add_row(part["label"], part["nand_offset"], str(part["nand_size"]))
            console.print(layout_table)
    return 0


def _print_plan(payload: dict, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(payload, indent=2))
        return
    if output_format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(
            [
                "model",
                "profile_revision",
                "capacity",
                "window",
                "offset",
                "size",
                "device_contact",
                "read_only",
            ]
        )
        for window in payload["windows"]:
            writer.writerow(
                [
                    payload["model"],
                    payload["profile_revision"],
                    payload["geometry"]["capacity"],
                    window["name"],
                    window["offset"],
                    window["size"],
                    payload["device_contact"],
                    payload["read_only"],
                ]
            )
        print(buffer.getvalue(), end="")
        return

    console = Console()
    console.print(f"[bold]K230 fingerprint plan — {payload['display_name']}[/bold]")
    console.print(
        f"  profile={payload['profile_revision']} "
        f"capacity={payload['geometry']['capacity']:#x} "
        f"bytes_to_read={payload['bytes_to_read']:#x}"
    )
    for window in payload["windows"]:
        console.print(f"  read {window['name']:<10} {window['offset']:#010x}+{window['size']:#x}")
    console.print("  [green]read-only; plan made no device contact[/green]")


def _print_result(payload: dict, output_format: str) -> None:
    if output_format == "json":
        print(json.dumps(payload, indent=2))
        return
    if output_format == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(
            [
                "model",
                "verdict",
                "accepted_revision",
                "fingerprint_sha256",
                "capacity",
                "block_size",
                "erase_size",
                "window",
                "offset",
                "size",
                "sha256",
                "loader_uploaded",
            ]
        )
        for window in payload["windows"]:
            writer.writerow(
                [
                    payload["model"],
                    payload["verdict"],
                    payload["accepted_revision"] or "",
                    payload["fingerprint_sha256"],
                    payload["geometry"]["capacity"],
                    payload["geometry"]["block_size"],
                    payload["geometry"]["erase_size"],
                    window["name"],
                    window["offset"],
                    window["size"],
                    window["sha256"],
                    payload["loader_uploaded"],
                ]
            )
        print(buffer.getvalue(), end="")
        return

    console = Console()
    color = "green" if payload["accepted"] else "red"
    console.print(f"[bold]K230 NAND fingerprint — {payload['display_name']}[/bold]")
    console.print(
        f"  verdict=[{color}]{payload['verdict']}[/{color}] "
        f"revision={payload['accepted_revision'] or 'none'}"
    )
    console.print(f"  fingerprint_sha256={payload['fingerprint_sha256']}")
    console.print(
        f"  geometry capacity={payload['geometry']['capacity']:#x} "
        f"block={payload['geometry']['block_size']} "
        f"erase={payload['geometry']['erase_size']:#x}"
    )
    for window in payload["windows"]:
        console.print(
            f"  {window['name']:<10} {window['offset']:#010x}+{window['size']:#x} "
            f"sha256={window['sha256']}"
        )
    loader_note = " (volatile loader uploaded to SRAM)" if payload["loader_uploaded"] else ""
    console.print(
        f"  [green]read-only: {payload['bytes_read']:#x} bytes; no persistent "
        f"media mutation{loader_note}[/green]"
    )


def _print_error(message: str, output_format: str) -> None:
    if output_format == "json":
        print(
            json.dumps(
                {
                    "schema": FINGERPRINT_SCHEMA,
                    "success": False,
                    "error": message,
                    "read_only": True,
                    "persistent_media_mutated": False,
                },
                indent=2,
            )
        )
    else:
        print(f"K230 fingerprint failed: {message}", file=sys.stderr)


def _open_transport() -> K230Kburn:
    transport = K230Kburn()
    transport.find()
    transport.open()
    return transport


def _enter_loader(transport: K230Kburn, loader_argument: Optional[str]) -> tuple[K230Kburn, bool]:
    mode = transport.detect_mode()
    if mode == DEV_UBOOT:
        raise K230FingerprintError(
            "refusing an already-running K230 loader because its code identity "
            "cannot be attested; power-cycle into BootROM so the toolbox can "
            "upload the SHA-pinned loader"
        )
    if mode != DEV_BROM:
        raise K230FingerprintError(
            f"device is neither K230 BootROM nor loader mode (banner={transport.banner!r})"
        )
    loader_path = Path(loader_argument) if loader_argument else find_loader_file()
    if loader_path is None or not loader_path.is_file():
        raise K230FingerprintError(
            "device is in BootROM mode and no SPI-NAND loader was found; "
            "pass --loader loader_spi_nand.bin"
        )
    loader = load_trusted_read_lba_loader(loader_path)
    return ensure_loader_mode(
        transport,
        loader,
        reenum=lambda: transport.wait_for_reenum(),
    )


def run(args: argparse.Namespace) -> int:
    output_format = getattr(args, "output_format", "table")
    model = args.model
    try:
        plan = plan_fingerprint(model)
    except K230FingerprintError as exc:
        _print_error(str(exc), output_format)
        return 2

    if getattr(args, "plan", False):
        _print_plan(plan, output_format)
        return 0

    transport = None
    try:
        transport = _open_transport()
        transport, loader_uploaded = _enter_loader(transport, getattr(args, "loader", None))
        result = fingerprint_device(transport, model)
        payload = result.to_dict()
        payload["success"] = result.accepted
        payload["device_contact"] = "usb_read_only"
        payload["loader_uploaded"] = loader_uploaded
        _print_result(payload, output_format)
        return 0 if result.accepted else 2
    except (K230Error, K230FingerprintError, OSError) as exc:
        _print_error(str(exc), output_format)
        return 2
    finally:
        # PyUSB owns the handle lifetime.  Do not reset/reboot the target just
        # to close a read-only command; dropping the transport is sufficient.
        transport = None


__all__ = ["TRUSTED_READ_LBA_LOADER_SHA256", "register", "run"]
