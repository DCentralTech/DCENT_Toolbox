# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""sdcard command - build bootable SD card images for Zynq miners.

Local-only (no network contact except for am2-build/am2-drill which
shell out to the AM2 builder script). Subcommands:
- `sdcard build` — write a bootable .img from local BOOT.bin + image.ub.
- `sdcard validate` — check that a directory has the required boot files.
- `sdcard guide` — display the model-specific jumper guide (reference).
- `sdcard am2-build` — wrapper for the AM2 lab SD builder script.
- `sdcard am2-drill` — guarded AM2 SD/recovery drill.

`sdcard build` / `sdcard validate` / `sdcard guide`:
- proof scope `local_artifact_only` for clean local processing,
  `local_artifact_unreadable` for missing files / build exceptions,
  `local_reference_only` for the static jumper guide.
- States distinguish the meaningful observable outcomes (e.g. validate
  reports `all_files_present` vs `missing_files` distinct from
  `boot_dir_not_found`).
- Human banners are now strictly table-mode only — JSON / CSV output
  is never corrupted by leading `console.print` text.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import subprocess
import tarfile
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, TextColumn, TimeRemainingColumn, TransferSpeedColumn,
)
from rich.table import Table

from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.core.flash_readiness import build_flash_readiness
from dcent_toolbox.core.sdcard_writer import (
    DEFAULT_CHUNK_SIZE_BYTES, WriteResult, emit_manifest, write_sdcard,
)
from dcent_toolbox.core.vnish_sd_builder import (
    BuildOutcome,
    FromVnishPlan,
    VNISH_SOURCE_INVENTORY,
    VnishFamily,
    build_from_vnish,
    list_skus,
    normalize_sku,
    resolve_source,
)
from dcent_toolbox.exploits.sd_card_builder import (
    build_sd_image, validate_boot_files, get_jumper_guide,
)


# --- sdcard build ---
SDCARD_BUILD_STATE_IMAGE_BUILT = "image_built"
SDCARD_BUILD_STATE_BOOT_DIR_NOT_FOUND = "boot_dir_not_found"
SDCARD_BUILD_STATE_FAILED = "failed"

SDCARD_BUILD_PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
SDCARD_BUILD_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"

# --- sdcard validate ---
SDCARD_VALIDATE_STATE_ALL_FILES_PRESENT = "all_files_present"
SDCARD_VALIDATE_STATE_MISSING_FILES = "missing_files"
SDCARD_VALIDATE_STATE_BOOT_DIR_NOT_FOUND = "boot_dir_not_found"
SDCARD_VALIDATE_STATE_FAILED = "failed"

SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_ONLY = "local_artifact_only"
SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"

# --- sdcard guide ---
SDCARD_GUIDE_STATE_GUIDE_DISPLAYED = "guide_displayed"
SDCARD_GUIDE_STATE_UNKNOWN_MODEL = "unknown_model"
SDCARD_GUIDE_STATE_UNSUPPORTED_MODEL = "unsupported_model"

SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_ONLY = "local_reference_only"
SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_MISSING = "local_reference_missing"

SDCARD_OBSERVATION_CAVEAT = (
    "image / validation reflects the local files at the moment of build; "
    "writing the .img to physical SD media still requires `dd` or a similar "
    "tool, which is outside the scope of this command"
)
SDCARD_GUIDE_CAVEAT = (
    "guide content is static reference data baked into the toolbox; the "
    "actual jumper position on a specific board may differ if the PCB "
    "revision is unusual"
)


_BUILD_FIELDNAMES = (
    "boot_dir",
    "success",
    "build_state",
    "proof_scope",
    "model",
    "output_path",
    "size_mb",
    "boot_files_count",
    "detail",
)

_VALIDATE_FIELDNAMES = (
    "boot_dir",
    "success",
    "validate_state",
    "proof_scope",
    "found_count",
    "missing_count",
    "found",
    "missing",
    "detail",
)

_GUIDE_FIELDNAMES = (
    "model",
    "success",
    "guide_state",
    "proof_scope",
    "jumper",
    "location",
    "nand_boot",
    "sd_boot",
    "notes",
    "detail",
)

_MATRIX_FIELDNAMES = (
    "model",
    "control_board",
    "board_family",
    "board_target",
    "sdcard_state",
    "sdcard_commands",
    "artifacts",
    "blockers",
    "next_steps",
    "verdict",
    "proof_scope",
)

_AM3_BB_FIELDNAMES = (
    "payload_path",
    "success",
    "state",
    "proof_scope",
    "board_family",
    "board_target",
    "device_contact",
    "found_count",
    "missing_count",
    "found",
    "missing",
    "staged_dir",
    "detail",
)

AM3_BB_BOARD_FAMILY = "am3-bb"
AM3_BB_BOARD_TARGET = "am3-bb-s19jpro"
AM3_BB_PAYLOAD_PREFIXES = (
    "dcentos-am3-bb-s19jpro-sdcard",
    # Legacy generic payload name kept for older artifacts/tests.
    "dcentos-am3-bb-sdcard",
)
AM3_BB_PAYLOAD_REQUIRED = ("uramdisk.image.gz", "README.txt")
AM3_BB_PAYLOAD_OPTIONAL = ("rootfs.ext2",)
AM3_BB_BOOT_ARTIFACTS_PENDING = (
    "MLO",
    "u-boot.img",
    "uImage",
    "devicetree.dtb or am335x-s19jpro.dtb",
)


def _join(values: tuple[str, ...] | list[str]) -> str:
    return ";".join(values)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "sdcard",
        help="Build bootable SD card images and AM2 lab SD workflows",
        description=(
            "Local-only SD card builder (plus AM2 wrappers). `sdcard build` "
            "reports image_built / boot_dir_not_found / failed (proof_scope "
            "local_artifact_only / local_artifact_unreadable). `sdcard "
            "validate` reports all_files_present / missing_files / "
            "boot_dir_not_found / failed. `sdcard guide` reports "
            "guide_displayed / unknown_model (proof_scope local_reference_only "
            "/ local_reference_missing). Human banners stay table-mode only."
        ),
    )
    sub = p.add_subparsers(dest="sdcard_action", help="SD card action")

    build_p = sub.add_parser("build", help="Build bootable SD card image")
    build_p.add_argument("boot_dir", help="Directory containing BOOT.bin + image.ub")
    build_p.add_argument("--output", "-o", default="dcentos-sd.img", help="Output .img file")
    build_p.add_argument(
        "--model",
        "-m",
        default="S9",
        help="Target model (S9; S19-family routes are exact-variant/lab-specific)",
    )
    build_p.add_argument("--size", "-s", type=int, default=64, help="Image size in MB (default: 64)")
    build_p.set_defaults(func=run_build)

    validate_p = sub.add_parser("validate", help="Validate boot files for SD card")
    validate_p.add_argument("boot_dir", help="Directory containing boot files")
    validate_p.set_defaults(func=run_validate)

    guide_p = sub.add_parser("guide", help="Show SD card boot jumper instructions")
    guide_p.add_argument("--model", "-m", default="S9", help="Miner model")
    guide_p.set_defaults(func=run_guide)

    matrix_p = sub.add_parser("matrix", help="Show SD-card readiness by miner/control-board variant")
    matrix_p.set_defaults(func=run_matrix)

    am2_build_p = sub.add_parser("am2-build", help="Build AM2 lab SD image via the DCENT_OS SD builder script")
    am2_build_p.add_argument("build_args", nargs=argparse.REMAINDER, help="Extra args forwarded to the AM2 builder script")
    am2_build_p.set_defaults(func=run_am2_build)

    am2_drill_p = sub.add_parser("am2-drill", help="Guarded AM2 SD/recovery drill: build SD image and print the exact next validation/rollback steps")
    am2_drill_p.add_argument("target", help="AM2 miner IP")
    am2_drill_p.add_argument("--artifact-dir", required=True, help="Artifact directory used for baseline/rollback evidence")
    am2_drill_p.add_argument("--runtime-config", help="Optional config path to reference in the printed runtime validation command")
    am2_drill_p.add_argument("build_args", nargs=argparse.REMAINDER, help="Extra args forwarded to the AM2 builder script")
    am2_drill_p.set_defaults(func=run_am2_drill)

    am3bb_validate_p = sub.add_parser("am3-bb-validate", help="Validate a local AM3-BB SD-card payload tar; no block-device writes")
    am3bb_validate_p.add_argument("payload_tar", help="Path to dcentos-am3-bb-sdcard.tar")
    am3bb_validate_p.set_defaults(func=run_am3_bb_validate)

    am3bb_stage_p = sub.add_parser("am3-bb-stage", help="Extract a local AM3-BB SD-card payload tar to a staging directory; no block-device writes")
    am3bb_stage_p.add_argument("payload_tar", help="Path to dcentos-am3-bb-sdcard.tar")
    am3bb_stage_p.add_argument("--output-dir", required=True, help="Local directory for extracted payload files")
    am3bb_stage_p.set_defaults(func=run_am3_bb_stage)

    write_p = sub.add_parser(
        "write",
        help="Raw-write a built SD image to a physical disk (Windows/Linux/macOS)",
        description=(
            "Cross-platform raw SD-card writer. Windows: diskpart-offline + "
            "PhysicalDriveN binary write. Linux: dd bs=4M conv=fsync. macOS: "
            "diskutil unmountDisk + dd to /dev/rdiskN. Refuses oversized "
            "devices (>256 GB) without --yes; refuses OS-disk writes entirely. "
            "JSON/CSV output reports state only; it never bypasses these gates."
        ),
    )
    write_p.add_argument("img_path", help="Path to the .img file to write")
    write_p.add_argument(
        "--device", required=True,
        help=(
            "Target raw device: \\\\.\\PhysicalDriveN on Windows, "
            "/dev/sdX on Linux, /dev/rdiskN on macOS."
        ),
    )
    write_p.add_argument(
        "--no-verify", dest="verify", action="store_false", default=True,
        help="Skip post-write SHA256 sample verify (default: verify)",
    )
    write_p.add_argument(
        "--yes", dest="write_yes", action="store_true",
        help=(
            "Acknowledge the oversized-device gate (>256 GB). This does not "
            "override OS-disk refusal."
        ),
    )
    write_p.add_argument(
        "--platform", choices=("auto", "windows", "linux", "macos"), default="auto",
        help="Override platform autodetection (default: auto)",
    )
    write_p.add_argument(
        "--chunk-size", type=int, default=4,
        help="IO chunk size in MiB (default: 4)",
    )
    write_p.add_argument(
        "--expected-sha256", dest="expected_sha256", default=None,
        help=(
            "Trusted SHA256 the raw image must match before writing "
            "(fail-closed). A <img>.sha256 sidecar is auto-detected if "
            "this is omitted."
        ),
    )
    write_p.add_argument(
        "--dry-run", action="store_true",
        help="Validate inputs, emit the plan, do not write",
    )
    write_p.add_argument(
        "--manifest", default=None,
        help="Optional path to write the JSON manifest (default: alongside the image)",
    )
    write_p.set_defaults(func=run_write)

    install_p = sub.add_parser(
        "install",
        help="Construct a DCENT_OS-payload-bearing SD image (currently: --from-vnish)",
        description=(
            "Build a DCENT_OS SD image by reusing the boot infrastructure of "
            "a VNish v1.2.6 batch installer. Family handling: xil-class builds "
            "locally (Zynq boot.bin chain + DCENT_OS payload swap); bb-class "
            "delegates to the Phase 2G builder script "
            "build_am3_bb_sd_vnish_bootbin_image.sh; aml-class refuses with a "
            "structural impossibility message (R3-4 closure); cv1835-class "
            "refuses (eMMC-first, no SD boot path). All VNish source images "
            "are SHA256-pinned; fail-closed on mismatch."
        ),
    )
    install_p.add_argument(
        "--from-vnish",
        dest="from_vnish_sku",
        default=None,
        help=(
            "VNish batch SKU to reuse as the donor boot chain. Examples: "
            "s19jpro-bb, s19j-xil, s21-hydro-xil. See --list for the full "
            "inventory."
        ),
    )
    install_p.add_argument(
        "--list",
        dest="from_vnish_list",
        action="store_true",
        help="List supported VNish SKUs (family / chip / SHA256 pins) and exit.",
    )
    install_p.add_argument(
        "--payload",
        default=None,
        help=(
            "DCENT_OS payload to splice in place of VNish's update.image.gz "
            "(xil-class only). Must start with a U-Boot legacy / VNish "
            "payload magic unless --skip-payload-magic-check is set."
        ),
    )
    install_p.add_argument(
        "--output", "-o",
        default=None,
        help="Output .img path (xil-class only).",
    )
    install_p.add_argument(
        "--skip-payload-magic-check",
        action="store_true",
        help=(
            "Bypass the U-Boot / VNish payload-container magic sanity "
            "check (lab override; default is to enforce)."
        ),
    )
    install_p.set_defaults(func=run_install)

    p.set_defaults(func=lambda args: p.print_help())


# ---------------------------------------------------------------------------
# sdcard build
# ---------------------------------------------------------------------------


def _build_row(
    *,
    boot_dir: str,
    success: bool,
    build_state: str,
    proof_scope: str,
    model: str,
    output_path: str,
    size_mb: int,
    boot_files_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "boot_dir": boot_dir,
        "success": success,
        "build_state": build_state,
        "proof_scope": proof_scope,
        "model": model,
        "output_path": output_path,
        "size_mb": size_mb,
        "boot_files_count": boot_files_count,
        "detail": detail,
    }


def _print_build_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    image=None,
    model: str = "",
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if image is not None:
            envelope["result"]["image"] = image.to_dict()
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_BUILD_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    if row["build_state"] != SDCARD_BUILD_STATE_IMAGE_BUILT or image is None:
        if row["build_state"] == SDCARD_BUILD_STATE_BOOT_DIR_NOT_FOUND:
            console.print(f"[red]Directory not found: {row['boot_dir']}[/red]")
        else:
            console.print(f"[red]{row['detail']}[/red]")
        return
    console.print(f"[bold]Building SD card image for {model}[/bold]")
    console.print(f"  Boot files: {row['boot_dir']}")
    console.print(f"  Output: {row['output_path']}")
    console.print(f"  Size: {row['size_mb']}MB\n")
    console.print(Panel(
        f"[green]Image created:[/green] [bold]{image.filename}[/bold] "
        f"({image.size_bytes // (1024 * 1024)}MB)\n\n"
        "Boot files:\n" +
        "\n".join(f"  {f}" for f in image.boot_files) +
        "\n\n[bold]Flashing instructions:[/bold]\n" +
        "\n".join(f"  {n}" for n in image.notes),
        title="[bold]SD Card Image[/bold]",
    ))
    guide = get_jumper_guide(model)
    if guide:
        console.print(Panel(
            f"Jumper: [bold]{guide['jumper']}[/bold]\n"
            f"Location: {guide['location']}\n"
            f"NAND boot (default): {guide['nand_boot']}\n"
            f"SD boot: [bold green]{guide['sd_boot']}[/bold green]\n"
            f"Notes: {guide['notes']}",
            title=f"[bold]Jumper Guide - {model}[/bold]",
        ))


def run_build(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    boot_dir = Path(args.boot_dir)
    output = Path(args.output)
    model = args.model
    size_mb = args.size

    if not boot_dir.exists():
        row = _build_row(
            boot_dir=str(boot_dir),
            success=False,
            build_state=SDCARD_BUILD_STATE_BOOT_DIR_NOT_FOUND,
            proof_scope=SDCARD_BUILD_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            model=model,
            output_path=str(output),
            size_mb=0,
            boot_files_count=0,
            detail=f"Directory not found: {boot_dir}",
        )
        _print_build_envelope(console, fmt=fmt, row=row, model=model)
        return

    try:
        result = build_sd_image(boot_dir, output, target_model=model, image_size_mb=size_mb)
    except FileNotFoundError as e:
        row = _build_row(
            boot_dir=str(boot_dir),
            success=False,
            build_state=SDCARD_BUILD_STATE_FAILED,
            proof_scope=SDCARD_BUILD_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            model=model,
            output_path=str(output),
            size_mb=0,
            boot_files_count=0,
            detail=str(e),
        )
        _print_build_envelope(console, fmt=fmt, row=row, model=model)
        return
    except Exception as e:
        row = _build_row(
            boot_dir=str(boot_dir),
            success=False,
            build_state=SDCARD_BUILD_STATE_FAILED,
            proof_scope=SDCARD_BUILD_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            model=model,
            output_path=str(output),
            size_mb=0,
            boot_files_count=0,
            detail=f"Build failed: {e}",
        )
        _print_build_envelope(console, fmt=fmt, row=row, model=model)
        return

    row = _build_row(
        boot_dir=str(boot_dir),
        success=True,
        build_state=SDCARD_BUILD_STATE_IMAGE_BUILT,
        proof_scope=SDCARD_BUILD_PROOF_LOCAL_ARTIFACT_ONLY,
        model=model,
        output_path=str(output),
        size_mb=result.size_bytes // (1024 * 1024),
        boot_files_count=len(result.boot_files or []),
        detail=(
            f"Built {result.filename} ({result.size_bytes // (1024 * 1024)}MB) "
            f"with {len(result.boot_files or [])} boot file(s). "
            f"Caveat: {SDCARD_OBSERVATION_CAVEAT}."
        ),
    )
    _print_build_envelope(console, fmt=fmt, row=row, image=result, model=model)


# ---------------------------------------------------------------------------
# sdcard validate
# ---------------------------------------------------------------------------


def _validate_row(
    *,
    boot_dir: str,
    success: bool,
    validate_state: str,
    proof_scope: str,
    found_count: int,
    missing_count: int,
    found: list[str],
    missing: list[str],
    detail: str,
) -> dict[str, object]:
    return {
        "boot_dir": boot_dir,
        "success": success,
        "validate_state": validate_state,
        "proof_scope": proof_scope,
        "found_count": found_count,
        "missing_count": missing_count,
        "found": ";".join(found) if found else "",
        "missing": ";".join(missing) if missing else "",
        "detail": detail,
    }


def _print_validate_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    boot_dir: Path,
    found: list[str] | None = None,
    missing: list[str] | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if found is not None:
            envelope["result"]["found"] = found
        if missing is not None:
            envelope["result"]["missing"] = missing
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_VALIDATE_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    if row["validate_state"] == SDCARD_VALIDATE_STATE_BOOT_DIR_NOT_FOUND:
        console.print(f"[red]Directory not found: {boot_dir}[/red]")
        return
    if row["validate_state"] == SDCARD_VALIDATE_STATE_FAILED:
        console.print(f"[red]{row['detail']}[/red]")
        return
    if row["validate_state"] == SDCARD_VALIDATE_STATE_ALL_FILES_PRESENT:
        console.print("[green]All required boot files present:[/green]")
    else:
        console.print("[red]Missing required boot files:[/red]")
    for f in (found or []):
        path = boot_dir / f
        size = path.stat().st_size if path.exists() else 0
        console.print(f"  [green]Found:[/green] {f} ({size:,} bytes)")
    for f in (missing or []):
        console.print(f"  [red]Missing:[/red] {f}")
    if missing:
        console.print(
            "\n[dim]BOOT.bin comes from Xilinx bootgen "
            "(FSBL + bitstream + U-Boot)."
        )
        console.print("image.ub is a FIT image (kernel + DTB + ramdisk).")
        console.print("Get these from BraiinsOS SDK or DCENTos build system.[/dim]")


def run_validate(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    boot_dir = Path(args.boot_dir)

    if not boot_dir.exists():
        row = _validate_row(
            boot_dir=str(boot_dir),
            success=False,
            validate_state=SDCARD_VALIDATE_STATE_BOOT_DIR_NOT_FOUND,
            proof_scope=SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            found_count=0,
            missing_count=0,
            found=[],
            missing=[],
            detail=f"Directory not found: {boot_dir}",
        )
        _print_validate_envelope(console, fmt=fmt, row=row, boot_dir=boot_dir)
        return

    try:
        valid, found, missing = validate_boot_files(boot_dir)
    except Exception as e:
        row = _validate_row(
            boot_dir=str(boot_dir),
            success=False,
            validate_state=SDCARD_VALIDATE_STATE_FAILED,
            proof_scope=SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_UNREADABLE,
            found_count=0,
            missing_count=0,
            found=[],
            missing=[],
            detail=f"Validate failed: {e}",
        )
        _print_validate_envelope(console, fmt=fmt, row=row, boot_dir=boot_dir)
        return

    state = (
        SDCARD_VALIDATE_STATE_ALL_FILES_PRESENT if valid
        else SDCARD_VALIDATE_STATE_MISSING_FILES
    )
    detail = (
        f"All {len(found)} required boot file(s) present."
        if valid
        else f"{len(missing)} required boot file(s) missing: {', '.join(missing)}"
    )
    row = _validate_row(
        boot_dir=str(boot_dir),
        success=valid,
        validate_state=state,
        proof_scope=SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_ONLY,
        found_count=len(found or []),
        missing_count=len(missing or []),
        found=list(found or []),
        missing=list(missing or []),
        detail=detail,
    )
    _print_validate_envelope(
        console, fmt=fmt, row=row, boot_dir=boot_dir,
        found=list(found or []), missing=list(missing or []),
    )


# ---------------------------------------------------------------------------
# sdcard guide
# ---------------------------------------------------------------------------


def _guide_row(
    *,
    model: str,
    success: bool,
    guide_state: str,
    proof_scope: str,
    jumper: str = "",
    location: str = "",
    nand_boot: str = "",
    sd_boot: str = "",
    notes: str = "",
    detail: str = "",
) -> dict[str, object]:
    return {
        "model": model,
        "success": success,
        "guide_state": guide_state,
        "proof_scope": proof_scope,
        "jumper": jumper,
        "location": location,
        "nand_boot": nand_boot,
        "sd_boot": sd_boot,
        "notes": notes,
        "detail": detail,
    }


def _print_guide_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    guide: dict | None = None,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if guide:
            envelope["result"]["guide"] = guide
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GUIDE_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    g = guide or {}
    if row["guide_state"] == SDCARD_GUIDE_STATE_UNSUPPORTED_MODEL:
        console.print(Panel(
            f"[bold]Model:[/bold] {g.get('model', row['model'])}\n\n"
            f"[bold]Location:[/bold] {g.get('location', '')}\n"
            f"[bold]NAND Boot:[/bold]\n"
            f"  {g.get('nand_boot', '')}\n\n"
            f"[bold]SD Card:[/bold]\n"
            f"  [yellow]{g.get('sd_boot', '')}[/yellow]\n\n"
            f"[bold]Notes:[/bold]\n"
            f"  {g.get('notes', '')}",
            title=f"[bold]SD Card Boot Guide - {row['model']}[/bold]",
        ))
        return
    if row["guide_state"] == SDCARD_GUIDE_STATE_UNKNOWN_MODEL:
        console.print(
            f"[yellow]No explicit SD boot guide for '{row['model']}'. Showing the "
            "default fallback (verify against your board's silkscreen).[/yellow]\n"
        )
    model = row["model"]
    console.print(Panel(
        f"[bold]Model:[/bold] {g.get('model', model)}\n\n"
        f"[bold]Jumper:[/bold] {g.get('jumper', '')}\n"
        f"[bold]Location:[/bold] {g.get('location', '')}\n\n"
        f"[bold]NAND Boot (factory default):[/bold]\n"
        f"  {g.get('nand_boot', '')}\n\n"
        f"[bold]SD Card Boot (custom firmware):[/bold]\n"
        f"  [green]{g.get('sd_boot', '')}[/green]\n\n"
        f"[bold]Notes:[/bold]\n"
        f"  {g.get('notes', '')}\n\n"
        f"[bold]Steps:[/bold]\n"
        f"  1. Power off the miner\n"
        f"  2. Move the {g.get('jumper', '<jumper>')} jumper to SD boot position\n"
        f"  3. Insert the SD card into the control board slot\n"
        f"  4. Power on - the miner boots from SD instead of NAND\n"
        f"  5. To revert: power off, remove SD, move jumper back\n\n"
        f"[dim]The Zynq RSA_EN eFuse is not expected to be programmed on "
        f"supported Antminer Zynq lanes.\n"
        f"Still verify the exact control board and boot artifacts before "
        f"treating SD boot as a recovery path.[/dim]",
        title=f"[bold]SD Card Boot Guide - {model}[/bold]",
    ))


def run_guide(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    model = args.model

    # `get_jumper_guide` returns a default-fallback dict for unknown models
    # — distinguish "explicit JUMPER_GUIDE entry" from "default fallback"
    # by checking whether the returned model name maps to a known table key.
    from dcent_toolbox.exploits.sd_card_builder import JUMPER_GUIDE
    guide = get_jumper_guide(model)
    if guide.get("supported") is False:
        row = _guide_row(
            model=model,
            success=False,
            guide_state=SDCARD_GUIDE_STATE_UNSUPPORTED_MODEL,
            proof_scope=SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_ONLY,
            jumper=guide.get("jumper", ""),
            location=guide.get("location", ""),
            nand_boot=guide.get("nand_boot", ""),
            sd_boot=guide.get("sd_boot", ""),
            notes=guide.get("notes", ""),
            detail=(
                f"No supported DCENT_OS SD-card guide for model '{model}'. "
                f"{guide.get('notes', '')}"
            ),
        )
        _print_guide_envelope(console, fmt=fmt, row=row, guide=dict(guide))
        return
    has_explicit_entry = guide.get("model") in JUMPER_GUIDE

    if not has_explicit_entry:
        row = _guide_row(
            model=model,
            success=False,
            guide_state=SDCARD_GUIDE_STATE_UNKNOWN_MODEL,
            proof_scope=SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_MISSING,
            jumper=guide.get("jumper", ""),
            location=guide.get("location", ""),
            nand_boot=guide.get("nand_boot", ""),
            sd_boot=guide.get("sd_boot", ""),
            notes=guide.get("notes", ""),
            detail=(
                f"No explicit guide for model '{model}'. Default fallback "
                f"returned ({guide.get('jumper', 'unknown jumper')}). "
                f"Caveat: {SDCARD_GUIDE_CAVEAT}."
            ),
        )
        _print_guide_envelope(console, fmt=fmt, row=row, guide=dict(guide))
        return

    row = _guide_row(
        model=model,
        success=True,
        guide_state=SDCARD_GUIDE_STATE_GUIDE_DISPLAYED,
        proof_scope=SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_ONLY,
        jumper=guide.get("jumper", ""),
        location=guide.get("location", ""),
        nand_boot=guide.get("nand_boot", ""),
        sd_boot=guide.get("sd_boot", ""),
        notes=guide.get("notes", ""),
        detail=(
            f"SD boot guide for {model}: jumper={guide.get('jumper', '')}. "
            f"Caveat: {SDCARD_GUIDE_CAVEAT}."
        ),
    )
    _print_guide_envelope(console, fmt=fmt, row=row, guide=dict(guide))


# ---------------------------------------------------------------------------
# sdcard matrix
# ---------------------------------------------------------------------------


def _matrix_row(readiness_row) -> dict[str, object]:
    return {
        "model": readiness_row.model,
        "control_board": readiness_row.control_board,
        "board_family": readiness_row.board_family,
        "board_target": readiness_row.board_target,
        "sdcard_state": readiness_row.sdcard_state,
        "sdcard_commands": _join(readiness_row.sdcard_commands),
        "artifacts": _join(readiness_row.artifacts),
        "blockers": _join(readiness_row.blockers),
        "next_steps": _join(readiness_row.next_steps),
        "verdict": readiness_row.verdict,
        "proof_scope": SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_ONLY,
    }


def _build_matrix_document() -> dict[str, object]:
    return {
        "schema_version": 1,
        "kind": "sdcard_matrix",
        "proof_scope": SDCARD_GUIDE_PROOF_LOCAL_REFERENCE_ONLY,
        "rows": [_matrix_row(row) for row in build_flash_readiness()],
    }


def _print_matrix(console: Console, *, fmt: str, document: dict[str, object]) -> None:
    rows = list(document["rows"])
    if fmt == "json":
        print(json.dumps(document, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_MATRIX_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return

    table = Table(title=f"SD Card Readiness ({len(rows)})")
    table.add_column("Miner", style="cyan", no_wrap=True)
    table.add_column("Control Board")
    table.add_column("Target")
    table.add_column("SD Card")
    table.add_column("Verdict")
    table.add_column("Blockers")
    for row in rows:
        target = row["board_target"] if row["board_target"] != "unknown" else row["board_family"]
        blockers = str(row["blockers"]).replace(";", "\n") or "none"
        table.add_row(
            str(row["model"]),
            str(row["control_board"]),
            str(target),
            str(row["sdcard_state"]),
            str(row["verdict"]),
            blockers,
        )
    console.print(table)


def run_matrix(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    _print_matrix(console, fmt=fmt, document=_build_matrix_document())


# ---------------------------------------------------------------------------
# am3-bb-validate / am3-bb-stage
# ---------------------------------------------------------------------------


def _am3_bb_row(
    *,
    payload_path: str,
    success: bool,
    state: str,
    proof_scope: str,
    found: list[str],
    missing: list[str],
    staged_dir: str = "",
    detail: str,
) -> dict[str, object]:
    return {
        "payload_path": payload_path,
        "success": success,
        "state": state,
        "proof_scope": proof_scope,
        "board_family": AM3_BB_BOARD_FAMILY,
        "board_target": AM3_BB_BOARD_TARGET,
        "device_contact": "none",
        "found_count": len(found),
        "missing_count": len(missing),
        "found": list(found),
        "missing": list(missing),
        "staged_dir": staged_dir,
        "detail": detail,
    }


def _inspect_am3_bb_payload_tar(payload_tar: Path) -> tuple[bool, list[str], list[str], str]:
    required = list(AM3_BB_PAYLOAD_REQUIRED)
    if not payload_tar.is_file():
        return False, [], required, f"Payload tar not found: {payload_tar}"
    try:
        with tarfile.open(payload_tar, "r:*") as tar:
            members = [member.name.rstrip("/") for member in tar.getmembers() if member.isfile()]
    except tarfile.TarError as exc:
        return False, [], required, f"Invalid AM3-BB SD-card payload tar: {exc}"

    prefixes = sorted({
        name.split("/", 1)[0]
        for name in members
        if any(name.startswith(prefix) for prefix in AM3_BB_PAYLOAD_PREFIXES) and "/" in name
    })
    if len(prefixes) != 1:
        expected = " or ".join(AM3_BB_PAYLOAD_PREFIXES)
        return False, [], required, f"Expected exactly one AM3-BB payload directory named {expected}."

    prefix = prefixes[0]
    found = []
    missing = []
    member_set = set(members)
    for filename in AM3_BB_PAYLOAD_REQUIRED:
        if f"{prefix}/{filename}" in member_set:
            found.append(filename)
        else:
            missing.append(filename)
    for filename in AM3_BB_PAYLOAD_OPTIONAL:
        if f"{prefix}/{filename}" in member_set:
            found.append(filename)

    if missing:
        return False, found, missing, f"Missing required AM3-BB SD payload file(s): {', '.join(missing)}"
    return (
        True,
        found,
        [],
        "AM3-BB S19j Pro SD payload tar is locally valid, but it is not a "
        "standalone bootable SD image. Verified AM335x/S19j Pro BB boot "
        f"artifacts still need to be added separately: {', '.join(AM3_BB_BOOT_ARTIFACTS_PENDING)}. "
        "No miner or block device was contacted.",
    )


def _print_am3_bb_envelope(console: Console, *, fmt: str, row: dict[str, object]) -> None:
    if fmt == "json":
        print(json.dumps({"result": dict(row)}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_AM3_BB_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    console.print(Panel(
        f"[bold]State:[/bold] {row['state']}\n"
        f"[bold]Proof scope:[/bold] {row['proof_scope']}\n"
        f"[bold]Device contact:[/bold] {row['device_contact']}\n"
        f"[bold]Found:[/bold] {', '.join(row['found']) if row['found'] else 'none'}\n"
        f"[bold]Missing:[/bold] {', '.join(row['missing']) if row['missing'] else 'none'}\n"
        f"[bold]Staged dir:[/bold] {row['staged_dir'] or 'not staged'}\n\n"
        f"{row['detail']}",
        title="[bold]AM3-BB SD Payload[/bold]",
    ))


def run_am3_bb_validate(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    payload_tar = Path(args.payload_tar)
    ok, found, missing, detail = _inspect_am3_bb_payload_tar(payload_tar)
    row = _am3_bb_row(
        payload_path=str(payload_tar),
        success=ok,
        state="payload_valid_boot_artifacts_pending" if ok else "payload_invalid",
        proof_scope=SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_ONLY if ok else SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_UNREADABLE,
        found=found,
        missing=missing,
        detail=detail,
    )
    _print_am3_bb_envelope(console, fmt=fmt, row=row)


def _safe_extract_am3_bb_payload(payload_tar: Path, output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    output_root = output_dir.resolve()
    with tarfile.open(payload_tar, "r:*") as tar:
        for member in tar.getmembers():
            member_path = Path(member.name)
            # member_path.drive rejects Windows drive-letter absolutes (e.g.
            # 'C:\\...') which is_absolute() can miss for a bare 'C:foo' form.
            # The resolve()+parent check below is the authoritative gate; this
            # is a cheap pre-filter so an obviously hostile member never reaches it.
            if member_path.is_absolute() or member_path.drive or ".." in member_path.parts:
                raise ValueError(f"Unsafe tar path: {member.name}")
            target = (output_root / member_path).resolve()
            if output_root not in target.parents and target != output_root:
                raise ValueError(f"Unsafe tar destination: {member.name}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not member.isfile():
                raise ValueError(f"Unsupported tar entry type: {member.name}")
            source = tar.extractfile(member)
            if source is None:
                raise ValueError(f"Cannot read tar entry: {member.name}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read())


def run_am3_bb_stage(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    payload_tar = Path(args.payload_tar)
    output_dir = Path(args.output_dir)
    ok, found, missing, detail = _inspect_am3_bb_payload_tar(payload_tar)
    state = "payload_invalid"
    proof_scope = SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    staged_dir = ""
    if ok:
        try:
            _safe_extract_am3_bb_payload(payload_tar, output_dir)
            state = "payload_staged"
            proof_scope = SDCARD_VALIDATE_PROOF_LOCAL_ARTIFACT_ONLY
            staged_dir = str(output_dir)
            detail = (
                "AM3-BB S19j Pro SD payload staged locally; no miner or block "
                "device was contacted. This is still a payload staging step, "
                "not a complete bootable-card build; add verified AM335x/S19j "
                "Pro BB boot artifacts before writing physical SD media."
            )
        except Exception as exc:
            ok = False
            state = "stage_failed"
            detail = f"Failed to stage AM3-BB SD payload: {exc}"
    row = _am3_bb_row(
        payload_path=str(payload_tar),
        success=ok,
        state=state,
        proof_scope=proof_scope,
        found=found,
        missing=missing,
        staged_dir=staged_dir,
        detail=detail,
    )
    _print_am3_bb_envelope(console, fmt=fmt, row=row)


# ---------------------------------------------------------------------------
# am2-build / am2-drill (preserve existing behavior)
# ---------------------------------------------------------------------------


def _reject_unsafe_build_arg(build_args: list[str]) -> str | None:
    """Return an error string if any forwarded build arg looks like a path
    traversal, else None.

    REMAINDER args are passed verbatim (list form, never shell=True) to the
    AM2 builder script, so there's no shell-injection. This blocks the obvious
    traversal cases (a bare '..' segment or an absolute path) before handing
    them off, since the operator-typed value could still point the builder at
    an unintended NAND/output path.
    """
    for arg in build_args:
        if arg.startswith(("/", "\\")) or ".." in Path(arg).parts:
            return f"Refusing build arg that looks like a path traversal: {arg!r}"
    return None


def run_am2_build(args: argparse.Namespace) -> None:
    """Run the AM2 lab SD builder script.

    Trust boundary: ``build_args`` (argparse REMAINDER) are forwarded verbatim
    to ``build_sd_s19pro.sh``. This is operator-authorized — the operator is
    explicitly invoking ``dcent sdcard am2-build`` — but we still reject the
    obvious path-traversal shapes (see ``_reject_unsafe_build_arg``).
    """
    console = Console()
    script = Path(__file__).resolve().parents[4] / "dcentos" / "scripts" / "build_sd_s19pro.sh"
    if not script.exists():
        console.print(f"[red]AM2 SD builder not found: {script}[/red]")
        return

    build_args = list(getattr(args, "build_args", []))
    unsafe = _reject_unsafe_build_arg(build_args)
    if unsafe:
        console.print(f"[red]{unsafe}[/red]")
        return

    cmd = ["bash", str(script)] + build_args
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    except OSError as e:
        console.print(f"[red]Failed to launch AM2 SD builder: {e}[/red]")
        return

    if proc.stdout:
        console.print(proc.stdout.rstrip())
    if proc.returncode != 0:
        console.print((proc.stderr or "AM2 SD builder failed").rstrip(), style="red")


def run_am2_drill(args: argparse.Namespace) -> None:
    """Run the guarded AM2 SD/recovery drill via the builder script.

    Same trust boundary as ``run_am2_build``: ``build_args`` are forwarded
    verbatim to the script; obvious path-traversal shapes are rejected.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    script = Path(__file__).resolve().parents[4] / "dcentos" / "scripts" / "build_sd_s19pro.sh"
    if not script.exists():
        if fmt == "json":
            console.print(json.dumps({"success": False, "error": f"AM2 SD builder not found: {script}"}, indent=2))
        else:
            console.print(f"[red]AM2 SD builder not found: {script}[/red]")
        return

    build_args = list(getattr(args, "build_args", []))
    unsafe = _reject_unsafe_build_arg(build_args)
    if unsafe:
        if fmt == "json":
            console.print(json.dumps({"success": False, "error": unsafe}, indent=2))
        else:
            console.print(f"[red]{unsafe}[/red]")
        return

    cmd = ["bash", str(script)] + build_args
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    except OSError as e:
        if fmt == "json":
            console.print(json.dumps({"success": False, "error": f"Failed to launch AM2 SD builder: {e}"}, indent=2))
        else:
            console.print(f"[red]Failed to launch AM2 SD builder: {e}[/red]")
        return

    if proc.stdout and fmt != "json":
        console.print(proc.stdout.rstrip())
    if proc.returncode != 0:
        if fmt == "json":
            console.print(json.dumps({
                "success": False,
                "error": (proc.stderr or "AM2 SD builder failed").rstrip(),
                "target": args.target,
                "artifact_dir": args.artifact_dir,
            }, indent=2))
        else:
            console.print((proc.stderr or "AM2 SD builder failed").rstrip(), style="red")
        return

    runtime_cfg = f" --runtime-config {args.runtime_config}" if args.runtime_config else ""
    if fmt == "json":
        console.print(json.dumps({
            "success": True,
            "target": args.target,
            "artifact_dir": args.artifact_dir,
            "actions": {
                "runtime": {
                    "kind": "runtime",
                    "state": "available",
                    "guidance": "Boot from SD and validate runtime behavior without touching NAND.",
                    "command_display": f"dcent install {args.target} --runtime-only --runtime-binary <path/to/dcentrald>{runtime_cfg} --artifact-dir {args.artifact_dir}",
                    "argv": ["dcent", "install", args.target, "--runtime-only", "--runtime-binary", "<path/to/dcentrald>", "--artifact-dir", args.artifact_dir],
                    "guarded": False,
                    "destructive": False,
                    "automation_ready": True,
                },
                "lab": {
                    "kind": "lab",
                    "state": "available",
                    "guidance": "AM2 guarded SD/recovery drill is available.",
                    "command_display": f"dcent backup rollback {args.target} --artifact-dir {args.artifact_dir}",
                    "argv": ["dcent", "backup", "rollback", args.target, "--artifact-dir", args.artifact_dir],
                    "guarded": True,
                    "destructive": False,
                    "automation_ready": True,
                },
                "persistent": {
                    "kind": "persistent",
                    "state": "unavailable",
                    "guidance": "No guarded persistent NAND action is available for AM2. SD/recovery drill only.",
                    "command_display": "",
                    "argv": [],
                    "guarded": True,
                    "destructive": True,
                    "automation_ready": False,
                },
            },
        }, indent=2))
        return

    console.print()
    console.print("[green]AM2 guarded lab action ready[/green]")
    console.print(f"  Target: {args.target}")
    console.print(f"  Artifact dir: {args.artifact_dir}")
    console.print("  Meaning: Build removable SD media, boot from SD only, validate runtime behavior, then remove SD and capture rollback evidence. NAND remains untouched.")
    console.print()
    console.print("  Next runtime action:")
    console.print(f"    dcent install {args.target} --runtime-only --runtime-binary <path/to/dcentrald>{runtime_cfg} --artifact-dir {args.artifact_dir}")
    console.print("  Rollback capture:")
    console.print(f"    dcent backup rollback {args.target} --artifact-dir {args.artifact_dir}")


# ---------------------------------------------------------------------------
# sdcard write — cross-platform raw SD-image writer
# ---------------------------------------------------------------------------


SDCARD_WRITE_STATE_WRITE_OK = "write_ok"
SDCARD_WRITE_STATE_WRITE_FAILED = "write_failed"
SDCARD_WRITE_STATE_IMAGE_NOT_FOUND = "image_not_found"
SDCARD_WRITE_STATE_DEVICE_INVALID = "device_invalid"
SDCARD_WRITE_STATE_OVERSIZED_REFUSED = "oversized_device_refused"
SDCARD_WRITE_STATE_OS_DISK_REFUSED = "os_disk_refused"
SDCARD_WRITE_STATE_VERIFY_MISMATCH = "verify_mismatch"
SDCARD_WRITE_STATE_SIGNATURE_MISMATCH = "signature_mismatch"
SDCARD_WRITE_STATE_DRY_RUN_OK = "dry_run_ok"

SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_READBACK = "block_device_write_and_readback_sample"
SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_NO_VERIFY = "block_device_write_no_verify"
SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"
SDCARD_WRITE_PROOF_LOCAL_PLAN_ONLY = "local_plan_only"


def _write_next_action(state: str, result: WriteResult) -> str:
    if state == SDCARD_WRITE_STATE_DRY_RUN_OK:
        return (
            "Confirm the raw removable SD device in the OS disk manager, then "
            "rerun without --dry-run only when the device is correct."
        )
    if state == SDCARD_WRITE_STATE_WRITE_OK:
        if result.sha256_match is None:
            return (
                "Write completed without readback verification; boot only in "
                "a controlled lab and preserve the write manifest."
            )
        return (
            "Readback sample matched. Preserve the manifest and boot the SD "
            "card according to the board-specific jumper/boot guide."
        )
    if state == SDCARD_WRITE_STATE_IMAGE_NOT_FOUND:
        return "Build or locate the .img first; run `dcent sdcard build` or pass the full image path."
    if state == SDCARD_WRITE_STATE_DEVICE_INVALID:
        return (
            "Pass a raw block device such as \\\\.\\PhysicalDriveN, /dev/sdX, "
            "or /dev/rdiskN. Do not pass a mounted partition."
        )
    if state == SDCARD_WRITE_STATE_OVERSIZED_REFUSED:
        return (
            "Use --yes only for a known removable SD device larger than 256 GB; "
            "OS disks are still refused with no override."
        )
    if state == SDCARD_WRITE_STATE_OS_DISK_REFUSED:
        return "Pick the removable SD device. There is no override for an OS disk."
    if state == SDCARD_WRITE_STATE_VERIFY_MISMATCH:
        return (
            "Do not boot this SD card. Re-seat/replace media or reader and "
            "rewrite with verification enabled."
        )
    if state == SDCARD_WRITE_STATE_SIGNATURE_MISMATCH:
        return (
            "The source image did not match its trusted SHA256 (a "
            "<img>.sha256 sidecar or --expected-sha256). Re-download or "
            "rebuild the image, or correct the hash reference; no device "
            "was touched."
        )
    return "Review errors, confirm image path and raw device, then rerun with --dry-run first."


def _classify_write_result(result: WriteResult) -> tuple[str, str]:
    """Map a WriteResult into (state, proof_scope) for the envelope."""
    if result.dry_run and result.success:
        return SDCARD_WRITE_STATE_DRY_RUN_OK, SDCARD_WRITE_PROOF_LOCAL_PLAN_ONLY
    err_blob = " ".join(result.errors).lower()
    if any("image file not found" in e.lower() for e in result.errors):
        return SDCARD_WRITE_STATE_IMAGE_NOT_FOUND, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    if "device argument is empty" in err_blob or "could not parse" in err_blob:
        return SDCARD_WRITE_STATE_DEVICE_INVALID, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    if any("os disk" in e.lower() for e in result.errors):
        return SDCARD_WRITE_STATE_OS_DISK_REFUSED, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    if any("refusing without --yes" in e.lower() for e in result.errors):
        return SDCARD_WRITE_STATE_OVERSIZED_REFUSED, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    if any("signature/hash verification failed" in e.lower() for e in result.errors):
        return SDCARD_WRITE_STATE_SIGNATURE_MISMATCH, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    if result.success:
        if result.sha256_match is None:
            return SDCARD_WRITE_STATE_WRITE_OK, SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_NO_VERIFY
        return SDCARD_WRITE_STATE_WRITE_OK, SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_READBACK
    if result.sha256_match is False:
        return SDCARD_WRITE_STATE_VERIFY_MISMATCH, SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_READBACK
    return SDCARD_WRITE_STATE_WRITE_FAILED, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE


def _print_write_envelope(
    console: Console,
    *,
    fmt: str,
    result: WriteResult,
    state: str,
    proof_scope: str,
) -> None:
    row = {
        "image_path": result.image_path,
        "device": result.device,
        "platform": result.platform,
        "success": result.success,
        "write_state": state,
        "proof_scope": proof_scope,
        "bytes_written": result.bytes_written,
        "duration_s": round(result.duration_s, 3),
        "sha256_source": result.sha256_source or "",
        "sha256_readback_sample": result.sha256_readback_sample or "",
        "sha256_match": result.sha256_match,
        "dry_run": result.dry_run,
        "errors": list(result.errors),
        "next_action": _write_next_action(state, result),
    }
    if fmt == "json":
        envelope = {"result": row, "manifest": result.manifest}
        if result.plan:
            envelope["plan"] = result.plan
        print(json.dumps(envelope, indent=2, default=str))
        return
    if fmt == "csv":
        flat = dict(row)
        flat["errors"] = ";".join(row["errors"])
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat.keys()))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
        return

    title = "[bold]SD Card Write[/bold]" + (" (dry-run)" if result.dry_run else "")
    color = "green" if result.success else "red"
    summary = (
        f"[bold]State:[/bold] {state}\n"
        f"[bold]Proof scope:[/bold] {proof_scope}\n"
        f"[bold]Platform:[/bold] {result.platform}\n"
        f"[bold]Device:[/bold] {result.device}\n"
        f"[bold]Image:[/bold] {result.image_path}\n"
        f"[bold]Bytes written:[/bold] {result.bytes_written:,}\n"
        f"[bold]Duration:[/bold] {result.duration_s:.2f}s\n"
        f"[bold]SHA256 (source):[/bold] {result.sha256_source or '-'}\n"
        f"[bold]SHA256 (readback sample):[/bold] {result.sha256_readback_sample or '-'}\n"
        f"[bold]SHA256 match:[/bold] {result.sha256_match}\n"
        f"[bold]Next action:[/bold] {row['next_action']}\n"
    )
    if result.errors:
        summary += "\n[bold red]Errors:[/bold red]\n" + "\n".join(f"  - {e}" for e in result.errors)
    console.print(Panel(summary, title=title, border_style=color))


def run_write(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    img_path = Path(args.img_path)
    device = args.device
    verify = bool(getattr(args, "verify", True))
    yes = bool(getattr(args, "write_yes", False))
    plat = getattr(args, "platform", "auto")
    chunk_mib = max(1, int(getattr(args, "chunk_size", 4)))
    chunk_bytes = chunk_mib * 1024 * 1024
    dry_run = bool(getattr(args, "dry_run", False))
    expected_sha256 = getattr(args, "expected_sha256", None)

    progress_bar = None
    progress_task = None
    progress_cb = None
    if fmt == "table" and not dry_run:
        progress_bar = Progress(
            TextColumn("[bold blue]writing[/bold blue]"),
            BarColumn(bar_width=None),
            "[progress.percentage]{task.percentage:>3.1f}%",
            "•",
            TransferSpeedColumn(),
            "•",
            TimeRemainingColumn(),
            console=console,
            transient=True,
        )

        def _update_progress(done: int, total: int) -> None:
            nonlocal progress_task
            if progress_bar is None:
                return
            if progress_task is None:
                progress_task = progress_bar.add_task("write", total=max(total, 1))
            progress_bar.update(progress_task, completed=done, total=max(total, 1))

        progress_cb = _update_progress

    async def _run() -> WriteResult:
        return await write_sdcard(
            img_path=img_path,
            device=device,
            verify=verify,
            yes=yes,
            platform=plat,
            chunk_size_bytes=chunk_bytes,
            dry_run=dry_run,
            progress=progress_cb,
            expected_sha256=expected_sha256,
        )

    if progress_bar is not None:
        with progress_bar:
            result = asyncio.run(_run())
    else:
        result = asyncio.run(_run())

    state, proof_scope = _classify_write_result(result)
    _print_write_envelope(console, fmt=fmt, result=result, state=state, proof_scope=proof_scope)
    # Table-mode operator hint when the write never started — almost
    # always a device-availability issue (empty/missing/unprobeable
    # device). JSON/CSV envelopes stay machine-clean.
    if (
        fmt == "table"
        and not result.success
        and not result.dry_run
        and result.bytes_written == 0
    ):
        hint = next_step_hint("sdcard", error_kind="device_not_found")
        if hint:
            console.print(f"[dim]hint:[/dim] {hint}")

    # Manifest emit (best-effort) — only when we actually attempted a
    # write. Skip on dry-runs and on pre-write validation failures so we
    # don't litter the operator's cwd with `nope.img.write.json`.
    if not result.dry_run and result.bytes_written > 0:
        manifest_arg = getattr(args, "manifest", None)
        if manifest_arg:
            manifest_path = Path(manifest_arg)
        else:
            manifest_path = img_path.with_suffix(img_path.suffix + ".write.json")
        emit_manifest(result, manifest_path)


# ---------------------------------------------------------------------------
# sdcard install --from-vnish — construct DCENT_OS SD image from VNish donor
# ---------------------------------------------------------------------------


def _print_from_vnish_list(console: Console, fmt: str) -> None:
    rows = list_skus()
    if fmt == "json":
        print(json.dumps({
            "result": {
                "kind": "vnish_inventory",
                "rows": [
                    {
                        "sku": r.sku,
                        "family": r.family.value,
                        "chip": r.chip,
                        "rel_path": r.rel_path,
                        "sha256": r.sha256,
                        "bootbin_sha256": r.bootbin_sha256 or "",
                        "note": r.note,
                        "supported": r.family in (VnishFamily.XIL, VnishFamily.BB),
                    }
                    for r in rows
                ],
            }
        }, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=[
            "sku", "family", "chip", "supported", "sha256",
            "bootbin_sha256", "note",
        ])
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "sku": r.sku,
                "family": r.family.value,
                "chip": r.chip,
                "supported": (
                    "yes"
                    if r.family in (VnishFamily.XIL, VnishFamily.BB)
                    else "no"
                ),
                "sha256": r.sha256,
                "bootbin_sha256": r.bootbin_sha256 or "",
                "note": r.note,
            })
        print(out.getvalue().rstrip())
        return

    table = Table(title=f"VNish SD donor inventory ({len(rows)})")
    table.add_column("SKU", style="cyan", no_wrap=True)
    table.add_column("Family")
    table.add_column("Chip")
    table.add_column("Supported")
    table.add_column("SHA256 (16)", no_wrap=True)
    table.add_column("Note")
    for r in rows:
        supported = r.family in (VnishFamily.XIL, VnishFamily.BB)
        table.add_row(
            r.sku,
            r.family.value,
            r.chip,
            "[green]yes[/green]" if supported else "[red]no[/red]",
            r.sha256[:16] + "...",
            r.note,
        )
    console.print(table)
    console.print(
        "\n[dim]Refusals: aml = AES-signed per-SoC OTP (R3-4 closure); "
        "cv1835 = eMMC-first, no SD boot path; legacy = different "
        "boot model. See "
        "internal development notes"
        "sd-image-batch.md for the byte-exact pin manifest.[/dim]"
    )


def _print_from_vnish_envelope(
    console: Console, *, fmt: str, plan: FromVnishPlan,
) -> None:
    row = plan.to_dict()
    if fmt == "json":
        print(json.dumps({"result": row}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        flat = {k: ("|".join(v) if isinstance(v, list) else v) for k, v in row.items()}
        writer = csv.DictWriter(out, fieldnames=list(flat.keys()))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
        return

    border = "green" if plan.supported and plan.outcome in (
        BuildOutcome.BUILT.value, BuildOutcome.DELEGATED.value,
    ) else (
        "yellow" if plan.outcome == BuildOutcome.SOURCE_MISSING.value
        else "red"
    )
    title = (
        "[bold]SD Card Install — From VNish[/bold] "
        f"({plan.resolved_sku or plan.sku})"
    )
    body = (
        f"[bold]Outcome:[/bold] {plan.outcome}\n"
        f"[bold]Family:[/bold] {plan.family}\n"
        f"[bold]Supported:[/bold] {plan.supported}\n"
        f"[bold]Device contact:[/bold] {plan.device_contact}\n"
        f"[bold]Block-device write:[/bold] {plan.block_device_write}\n"
    )
    if plan.source_rel_path:
        body += f"[bold]Donor:[/bold] {plan.source_rel_path}\n"
    if plan.source_sha256_expected:
        body += f"[bold]SHA256 (expected):[/bold] {plan.source_sha256_expected}\n"
    if plan.source_sha256_actual:
        body += f"[bold]SHA256 (actual):[/bold] {plan.source_sha256_actual}\n"
    if plan.output_image_path:
        body += f"[bold]Output:[/bold] {plan.output_image_path}\n"
    if plan.delegate_command:
        body += (
            "[bold]Delegate command:[/bold]\n  "
            + " ".join(plan.delegate_command) + "\n"
        )
    if plan.alternate_route:
        body += f"\n[bold yellow]Alternate route:[/bold yellow]\n  {plan.alternate_route}\n"
    body += f"\n{plan.message}\n"
    if plan.detail:
        body += f"\n[dim]{plan.detail}[/dim]"
    # Security-F2: any image this subcommand builds or delegates embeds /
    # boots a closed-source VNish vendor blob (the boot.bin first-stage).
    # Surface that trust posture unmissably whenever a VNish donor is
    # actually in play (BB delegation or XIL build/plan) — NOT on
    # structural refusals, which never touch a donor.
    if plan.family in (VnishFamily.BB.value, VnishFamily.XIL.value):
        body += (
            "\n[bold red]⚠ VENDOR-BLOB WARNING:[/bold red] this image "
            "embeds/uses an unaudited closed-source VNish vendor "
            "boot.bin. Its 2nd-stage past offset 0x60 is "
            "encrypted/unanalyzed (R11-1 OPEN). DCENT_OS pins its "
            "SHA256 fail-closed but does NOT vouch for its contents — "
            "only use on a miner where you accept that the boot chain "
            "trusts a third-party vendor blob.\n"
        )
    console.print(Panel(body, title=title, border_style=border))


def run_install(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")

    if getattr(args, "from_vnish_list", False):
        _print_from_vnish_list(console, fmt)
        return

    sku = getattr(args, "from_vnish_sku", None)
    if not sku:
        # No SKU + no --list = help-like banner. Match the empty-args
        # behaviour of the parent sdcard parser (table mode prints help,
        # JSON/CSV emits a structured "no sku" envelope).
        if fmt == "json":
            print(json.dumps({"result": {
                "outcome": "no_sku_specified",
                "message": (
                    "Specify --from-vnish <sku> (or --list to see the "
                    "supported inventory)."
                ),
            }}, indent=2))
            return
        console.print(
            "[yellow]Specify --from-vnish <sku>[/yellow] (or "
            "[cyan]--list[/cyan] to see the supported inventory)."
        )
        return

    payload = getattr(args, "payload", None)
    output = getattr(args, "output", None)
    skip_magic = bool(getattr(args, "skip_payload_magic_check", False))

    plan = build_from_vnish(
        sku=sku,
        payload_path=Path(payload) if payload else None,
        output_path=Path(output) if output else None,
        skip_payload_magic_check=skip_magic,
    )
    _print_from_vnish_envelope(console, fmt=fmt, plan=plan)
