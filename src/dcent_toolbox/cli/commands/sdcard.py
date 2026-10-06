# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""sdcard command - build bootable SD card images for Zynq miners.

Local-only (no network contact except for am2-build/am2-drill which
shell out to the AM2 builder script). Subcommands:
- `sdcard build` — write a bootable .img from local BOOT.bin + image.ub.
- `sdcard validate` — check that a directory has the required boot files.
- `sdcard guide` — display the model-specific jumper guide (reference).
- `sdcard am2-build` — wrapper for the AM2 lab SD builder script.
- `sdcard xilinx-dcent` — exact Xilinx boot-codec + DCENT ramdisk media.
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
import sys
import tempfile
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, TextColumn, TimeRemainingColumn, TransferSpeedColumn,
)
from rich.table import Table

from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.core.flash_readiness import build_flash_readiness
from dcent_toolbox.core.am1_legacy_external_media import (
    AM1_LEGACY_TARGETS,
    Am1LegacyExternalMediaError,
    analyze_am1_legacy_bundle,
    build_am1_legacy_external_media,
)
from dcent_toolbox.core.am1_sibling_external_media import (
    Am1SiblingExternalMediaError,
    build_am1_sibling_external_media,
)
from dcent_toolbox.core.am1_sibling_sd_evidence import (
    AM1_SIBLING_TARGETS,
    Am1SiblingEvidenceError,
    analyze_am1_sibling_sd_bundle,
)
from dcent_toolbox.core.am2_xilinx_dcent_media import (
    Am2XilinxDcentMediaError,
    prepare_am2_xilinx_dcent_media,
)
from dcent_toolbox.core.am2_xilinx_recovery import (
    AM2_XILINX_RECOVERY_PROFILES,
    analyze_am2_xilinx_recovery,
)
from dcent_toolbox.core.bm1391_sd_media import prepare_bm1391_media
from dcent_toolbox.core.c43_native_image import prepare_c43_media
from dcent_toolbox.core.sdcard_writer import (
    WriteResult, emit_manifest, write_sdcard,
)
from dcent_toolbox.core.vnish_sd_builder import (
    BuildOutcome,
    FromVnishPlan,
    VnishFamily,
    build_from_vnish,
    list_skus,
)
from dcent_toolbox.unlocks.sd_card_builder import (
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
AM3_BB_PAYLOAD_PREFIX = "dcentos-am3-bb-s19jpro-sdcard"
AM3_BB_PAYLOAD_REQUIRED = (
    "uramdisk.image.gz",
    "ramdisk.gz",
    "README.txt",
    "SHA256SUMS",
    "MANIFEST.json",
)
AM3_BB_PAYLOAD_OPTIONAL = ("MANIFEST.sig", "release_ed25519.pub")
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

    am1_artifact_p = sub.add_parser(
        "am1-artifact",
        help="Analyze/build an exact S9i/S9j/S9D/T9+ host SD artifact",
        description=(
            "Verify one exact AM1 sibling boot bundle and optionally build a new "
            "regular-file FAT image. This never writes removable media, authorizes "
            "operator boot, or mutates miner NAND."
        ),
    )
    am1_artifact_p.add_argument(
        "--board-target",
        required=True,
        choices=tuple(sorted(AM1_LEGACY_TARGETS)),
        help="Exact independently observed AM1 sibling target",
    )
    am1_artifact_p.add_argument(
        "--bundle",
        required=True,
        help="Directory containing the exact pinned BOOT/uEnv/bitstream/kernel/DTB/ramdisk",
    )
    am1_artifact_p.add_argument(
        "--output",
        help="New regular .img path; omit for hash/magic analysis only",
    )
    am1_artifact_p.add_argument(
        "--size",
        type=int,
        default=64,
        help="Host image size in MiB (default: 64)",
    )
    am1_artifact_p.set_defaults(func=run_am1_artifact)

    am1_sibling_p = sub.add_parser(
        "am1-sibling-artifact",
        help="Analyze/build an Experimental S11/S15/T15 host SD artifact",
        description=(
            "Verify one typed, hash-bound AM1 sibling bundle and optionally "
            "build a new regular-file FAT image. Source trust, removable-media "
            "writing, operator boot, and miner storage mutation remain denied."
        ),
    )
    am1_sibling_p.add_argument(
        "--board-target",
        required=True,
        choices=tuple(sorted(AM1_SIBLING_TARGETS)),
        help="Exact independently observed AM1 sibling target",
    )
    am1_sibling_p.add_argument(
        "--control-board",
        default="",
        help="Exact observed control-board ID; must match the typed bundle",
    )
    am1_sibling_p.add_argument(
        "--bundle",
        required=True,
        help="Directory containing am1-sd-evidence.json and all declared artifacts",
    )
    am1_sibling_p.add_argument(
        "--output",
        help="New regular .img path; omit for bounded analysis only",
    )
    am1_sibling_p.add_argument(
        "--size",
        type=int,
        default=64,
        help="Host image size in MiB (default: 64)",
    )
    am1_sibling_p.set_defaults(func=run_am1_sibling_artifact)

    bm1396_p = sub.add_parser(
        "bm1396", help="Independently verify signed S17e or T17e SD image bytes",
        description="Inspect exact S17e/T17e boot, ext2 runtime and pristine ext4 data with an explicitly trusted release key.",
        epilog="SD remains inserted; this command performs no card, NAND or network writes.",
    )
    bm1396_p.add_argument("operation", choices=("inspect",))
    bm1396_p.add_argument("--board-target", required=True, choices=("am2-t17e", "am2-s17e"))
    bm1396_p.add_argument("--image", required=True, type=Path)
    bm1396_p.add_argument("--pubkey", required=True, type=Path, help="Explicitly trusted release Ed25519 public key")
    bm1396_p.add_argument("--version", required=True)
    bm1396_p.add_argument("--channel", choices=("beta",), default="beta")
    bm1396_p.set_defaults(func=run_bm1396)

    bm1391_p = sub.add_parser(
        "bm1391",
        help="Validate or prepare an exact native S15/T15 SD image",
        description="Check complete native SD image bytes and optionally prepare a new regular-file copy for installation, update or recovery.",
        epilog="SD must remain inserted. Power off and remove it to return to original NAND firmware. Support development: https://d-central.tech/fund/",
    )
    bm1391_p.add_argument("operation", choices=("prepare", "update", "recovery"))
    bm1391_p.add_argument("--board-target", required=True, choices=("am1-s15", "am1-t15"))
    bm1391_p.add_argument("--image", required=True, help="Complete regular image with its producer manifest")
    bm1391_p.add_argument("--current-image", help="Required exact current image and manifest for SD update")
    bm1391_p.add_argument("--output", help="New output directory; omit for independent analysis only")
    bm1391_p.set_defaults(func=run_bm1391)

    c43_p = sub.add_parser(
        "c43", help="Prepare, update or recover exact qualified S9 SE/S9k C43 SD image files",
        epilog="SD stays inserted; removal returns to original NAND. Physical qualification remains pending. Support development: https://d-central.tech/fund/",
    )
    c43_p.add_argument("operation", choices=("prepare", "update", "recovery"))
    c43_p.add_argument("--board-target", required=True, choices=("am1-s9se", "am1-s9k"))
    c43_p.add_argument("--image", required=True, help="Complete current C43 regular image and adjacent manifest")
    c43_p.add_argument("--current-image", help="Clean offline full-card snapshot with its unchanged original manifest; update only")
    c43_p.add_argument("--output", help="New regular-file output directory; omit for inspection only")
    c43_p.set_defaults(func=run_c43)

    native_p = sub.add_parser(
        "native", help="Prepare, update or recover native S9i/S9j, S17-family and S19 Pro image files",
        description="Review complete native SD image files and optionally create a new host copy. Updates preserve the complete data partition from a clean offline snapshot.",
        epilog="No physical card is written. Boot qualification and release authentication remain separate. Support development: https://d-central.tech/fund/",
    )
    native_p.add_argument("operation", choices=("prepare", "update", "recovery"))
    native_p.add_argument("--board-target", required=True,
                         choices=("am1-s9i", "am1-s9j", "am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19pro"))
    native_p.add_argument("--image", required=True, help="Complete native30 image and adjacent manifest, or their folder")
    native_p.add_argument("--current-image", help="Clean offline full-card snapshot with its original manifest; update only")
    native_p.add_argument("--output", help="New host output directory; omit to review without creating files")
    native_p.set_defaults(func=run_native_zynq)

    am2_build_p = sub.add_parser(
        "am2-build",
        help="Build a matrix-authorized AM2 S17 Pro/S19 Pro/S19j Pro SD image",
    )
    am2_build_p.add_argument(
        "--board-target",
        choices=("am2-s17p", "am2-s17plus", "am2-t17", "am2-t17plus", "am2-s19pro", "am2-s19j"),
        default=None,
        help="Exact AM2 board target (default: am2-s19pro for compatibility)",
    )
    am2_build_p.add_argument("--rootfs", help="S17-family/S19 Pro current squashfs input")
    am2_build_p.add_argument("--runtime", help="S17-family/S19 Pro current ARMv7 dcentrald")
    am2_build_p.add_argument("--output", help="S17-family/S19 Pro output image file")
    am2_build_p.add_argument("--artifacts", help="S19j Pro BOOT.bin/uImage/DTB directory")
    am2_build_p.add_argument("--payload-tar", help="S19j Pro DCENT_OS payload tar")
    am2_build_p.add_argument("--payload-dir", help="S19j Pro extracted rootfs directory")
    am2_build_p.add_argument("--bitstream", help="S19j Pro explicit bitstream input")
    am2_build_p.add_argument("--xil-config", help="S19j Pro explicit idle-first config")
    am2_build_p.add_argument("--size-mb", type=int, help="S19j Pro image size")
    am2_build_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate matrix/inputs (and the pinned S17 donor where applicable) without building",
    )
    am2_build_p.add_argument(
        "--device",
        help="Optional removable SD device to write after a verified build",
    )
    am2_build_p.add_argument(
        "--accept-lab-media",
        action="store_true",
        help="Required for AM2 raw-card writes while cold boot remains Experimental",
    )
    am2_build_p.add_argument(
        "--yes",
        dest="am2_write_yes",
        action="store_true",
        help="Acknowledge unknown/oversized removable-device size; never overrides OS-disk refusal",
    )
    am2_build_p.add_argument(
        "build_args",
        nargs=argparse.REMAINDER,
        help="Legacy compatibility: only --variant s17p|s19pro and --verify-donor-only are accepted",
    )
    am2_build_p.set_defaults(func=run_am2_build)

    xilinx_dcent_p = sub.add_parser(
        "xilinx-dcent",
        help="Build/write an exact host-verified DCENT_OS Xilinx SD candidate",
        description=(
            "Decode the exact target-bound VNish Xilinx payload contract, verify "
            "the BOOT.BIN runtime RSA bypass, encode a target-bound DCENT_OS "
            "initramfs into the same window, and optionally write the resulting "
            "image to removable media. This does not authorize boot or onboard NAND."
        ),
    )
    xilinx_dcent_p.add_argument(
        "--board-target",
        required=True,
        choices=tuple(
            sorted(
                target
                for target, profile in AM2_XILINX_RECOVERY_PROFILES.items()
                if profile.source_form in {"raw-disk", "tar-gzip-raw-disk"}
                and profile.dcent_build_target
            )
        ),
        help="Exact model-bound Xilinx recovery target",
    )
    xilinx_dcent_p.add_argument(
        "--source",
        help="Exact pinned donor archive/image (default: held source for the target)",
    )
    xilinx_dcent_p.add_argument(
        "--ramdisk",
        required=True,
        help=(
            "Target-bound DCENT_OS U-Boot legacy ARM/gzip/newc ramdisk produced "
            "by build_am2_xilinx_legacy_ramdisk.py"
        ),
    )
    xilinx_dcent_p.add_argument(
        "--ramdisk-manifest",
        help=(
            "Mandatory producer manifest (default: <ramdisk>.manifest.json); it "
            "must bind the exact target, bytes, idle-first config, and filtered init surface"
        ),
    )
    xilinx_dcent_p.add_argument(
        "--payload-board-target",
        default="",
        help=(
            "Exact board_target embedded in the DCENT initramfs (default: the "
            "profile's registered DCENT target)"
        ),
    )
    xilinx_dcent_p.add_argument(
        "--output",
        "-o",
        required=True,
        help="New regular .img path",
    )
    xilinx_dcent_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate source/boot/codec/payload/FAT/output without creating files",
    )
    xilinx_dcent_p.add_argument(
        "--accept-experimental-xilinx-media",
        action="store_true",
        help=(
            "Accept the stale detached signature via the exact statically verified "
            "RSA-bypass path for host artifact generation; boot remains unauthorized"
        ),
    )
    xilinx_dcent_p.add_argument(
        "--observed-hardware-target",
        default="",
        choices=tuple(
            sorted(
                target
                for target, profile in AM2_XILINX_RECOVERY_PROFILES.items()
                if profile.source_form in {"raw-disk", "tar-gzip-raw-disk"}
                and profile.dcent_build_target
            )
        ),
        help=(
            "Operator-asserted target label for the intended miner; must equal "
            "--board-target but is not independent PCB/SoC evidence"
        ),
    )
    xilinx_dcent_p.add_argument(
        "--device",
        help="Optional removable SD device to write after artifact readback",
    )
    xilinx_dcent_p.add_argument(
        "--yes",
        dest="xilinx_write_yes",
        action="store_true",
        help="Acknowledge the oversized-device gate; never overrides OS-disk refusal",
    )
    xilinx_dcent_p.set_defaults(func=run_xilinx_dcent)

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
        help="Write exact native beta SD media or inspect vendor-derived candidates",
        description=(
            "Native am1-s9 builds/writes DCENT_OS SD media. S9i/S9j and C43 S9 SE/S9k consume the "
            "complete current variant .img and its matching manifest through --payload. "
            "The legacy --from-vnish xil-class byte-splice remains quarantined; "
            "use `dcent sdcard xilinx-dcent` for the exact decoded/re-encoded "
            "BOOT.BIN RSA-bypass path. Exact am3-bb-s19jpro uses the hash-pinned Phase 2G "
            "Experimental builder and remains cold-boot-unwitnessed; aml-class refuses with a "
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
        help="List VNish evidence SKUs, analysis modes, and SHA256 pins.",
    )
    install_p.add_argument(
        "--payload", "--firmware",
        dest="payload",
        default=None,
        help=(
            "For am1-s9i/am1-s9j/am1-s9se/am1-s9k and native AM2 targets: current .img or its build directory, with sidecar manifest. "
            "Otherwise DCENT_OS payload to splice in place of VNish's update.image.gz "
            "(legacy xil-class analysis only), or the signed am3-bb-s19jpro SD payload "
            "tar for the exact Experimental BB builder. XIL payloads must "
            "start with a U-Boot legacy / VNish "
            "payload magic unless --skip-payload-magic-check is set. "
            "(--firmware is an accepted alias for the SD-first executor.)"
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
    # ── SD-first executor (board-target driven build -> write chain) ────────
    install_p.add_argument(
        "--board-target",
        dest="board_target",
        default=None,
        help=(
            "Board target for native S9 media or offline vendor-artifact "
            "analysis. Exact native AM1/AM2 targets may use --device once their generated media policy admits it; this legacy XIL surface remains "
            "analysis-only (use `sdcard xilinx-dcent` for Experimental media); "
            "exact am3-bb-s19jpro is lab-gated; aml/cv1835 are structurally refused."
        ),
    )
    install_p.add_argument(
        "--device", "--sd-device",
        dest="sd_device",
        default=None,
        help=(
            "Physical raw SD device for native am1-s9 or explicitly lab-gated "
            "exact am3-bb-s19jpro media "
            "(\\\\.\\PhysicalDriveN / /dev/sdX / /dev/rdiskN). Omit to only "
            "build the .img. Legacy VNish XIL splice lanes refuse this option; "
            "`sdcard xilinx-dcent` owns the exact codec-backed Xilinx writer."
        ),
    )
    install_p.add_argument(
        "--dry-run",
        dest="sd_first_dry_run",
        action="store_true",
        help="Validate inputs without building or touching any device.",
    )
    install_p.add_argument(
        "--yes",
        dest="sd_first_yes",
        action="store_true",
        help=(
            "Acknowledge the sdcard-writer oversized-device gate (>256 GB). "
            "Does NOT override OS-disk refusal."
        ),
    )
    install_p.add_argument(
        "--accept-lab-only-external-media",
        action="store_true",
        help=(
            "Acknowledge the exact am3-bb-s19jpro Experimental media gate: "
            "closed vendor boot blob and cold boot still unwitnessed."
        ),
    )
    install_p.add_argument("--release-version", help="Expected signed current native image version (checked against the actual daemon)")
    install_p.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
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
    from dcent_toolbox.unlocks.sd_card_builder import JUMPER_GUIDE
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
# sdcard am1-artifact (Experimental S9i/S9j output may use guarded raw writer)
# ---------------------------------------------------------------------------


def run_am1_artifact(args: argparse.Namespace) -> int:
    fmt = getattr(args, "output_format", "table")
    try:
        if args.output:
            payload = build_am1_legacy_external_media(
                args.board_target,
                Path(args.bundle),
                Path(args.output),
                image_size_mb=args.size,
            )
            success = True
        else:
            analysis = analyze_am1_legacy_bundle(
                args.board_target,
                Path(args.bundle),
            )
            payload = analysis.to_dict()
            success = analysis.artifact_build_authorized
    except (Am1LegacyExternalMediaError, OSError, ValueError) as exc:
        payload = {
            "state": "refused",
            "success": False,
            "board_target": args.board_target,
            "artifact_build_authorized": False,
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
            "message": str(exc),
        }
        success = False

    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = dict(payload)
        for key, value in tuple(flat.items()):
            if isinstance(value, (dict, list, tuple)):
                flat[key] = json.dumps(value, sort_keys=True)
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        color = "yellow" if success else "red"
        console.print(f"[{color}]{payload.get('state', 'refused')}[/{color}]")
        console.print(f"  target: {payload.get('board_target', args.board_target)}")
        console.print("  device contact: none")
        console.print(
            f"  removable-media write authorized: {str(bool(payload.get('external_media_write_authorized'))).lower()}"
        )
        console.print(
            f"  operator boot authorized: {str(bool(payload.get('operator_boot_authorized'))).lower()}"
        )
        console.print("  persistent install authorized: false")
        if payload.get("image_path"):
            console.print(f"  image: {payload.get('image_path')}")
            console.print(f"  manifest: {payload.get('manifest_path')}")
        for problem in payload.get("missing_or_invalid", []):
            console.print(f"  [red]refused:[/red] {problem}")
        if payload.get("message"):
            console.print(f"  {payload.get('message')}")
    return 0 if success else 2


def run_bm1396(args: argparse.Namespace) -> int:
    """Run the exact BM1396 reader; signatures never imply a NAND route."""
    from dcent_toolbox.core.bm1396_sd_media import validate_bm1396_image

    try:
        payload = validate_bm1396_image(args.image, args.board_target,
            version=args.version, channel=args.channel, pubkey=args.pubkey)
        status = 0
    except (ValueError, OSError) as error:
        payload = {"state": "refused", "message": str(error), "board_target": args.board_target,
                   "qualified_full_candidate": False, "device_contact": "none", "network_contact": "none"}
        status = 2
    if getattr(args, "output_format", "table") == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif getattr(args, "output_format", "table") == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(payload))
        writer.writeheader()
        writer.writerow({key: json.dumps(value) if isinstance(value, (list, dict)) else value for key, value in payload.items()})
        print(out.getvalue().rstrip())
    else:
        Console().print(f"{args.board_target} signed SD image verified" if status == 0
                        else f"{args.board_target} SD image refused: " + payload["message"])
    return status


def run_bm1391(args: argparse.Namespace) -> int:
    """Prepare bounded external SD artifacts without device access."""
    return _run_native_sd_media(args, prepare_bm1391_media)


def run_c43(args: argparse.Namespace) -> int:
    """Prepare exact C43 external media without block-device access."""
    return _run_native_sd_media(args, prepare_c43_media)


def run_native_zynq(args: argparse.Namespace) -> int:
    """Prepare the seven complete native30 variants as ordinary host files."""
    from dcent_toolbox.core.zynq_native_sd_prepare import prepare_zynq_native_media

    def prepare(*values, **options):
        return {"state": "native_sd_image_reviewed", **prepare_zynq_native_media(*values, **options)}

    return _run_native_sd_media(args, prepare)


def _run_native_sd_media(args: argparse.Namespace, preparer) -> int:
    try:
        payload = preparer(Path(args.image), args.board_target,
            output=Path(args.output) if args.output else None, operation=args.operation,
            current_image=Path(args.current_image) if args.current_image else None)
        success = True
    except (OSError, ValueError) as exc:
        payload = {"state": "refused", "board_target": args.board_target, "operation": args.operation,
                   "message": str(exc), "nand_writes": False, "device_contact": "none", "network_contact": "none"}
        success = False
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = {key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list, tuple)) else value
                for key, value in payload.items()}
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader(); writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        console.print(payload["state"])
        console.print("  target: "+args.board_target)
        if payload.get("output_image"): console.print("  image: "+payload["output_image"])
        if payload.get("lifecycle"): console.print("  "+payload["lifecycle"])
        if payload.get("message"): console.print("  "+payload["message"], markup=False)
        console.print("  physical qualification: pending; release authentication: unverified")
    return 0 if success else 2


def run_am1_sibling_artifact(args: argparse.Namespace) -> int:
    """Analyze or build one host-only AM1 S11/S15/T15 image."""

    fmt = getattr(args, "output_format", "table")
    control_board = getattr(args, "control_board", "")
    try:
        if args.output:
            payload = build_am1_sibling_external_media(
                args.board_target,
                Path(args.bundle),
                Path(args.output),
                control_board_id=control_board,
                image_size_mb=args.size,
            )
        else:
            payload = analyze_am1_sibling_sd_bundle(
                args.board_target,
                Path(args.bundle),
                control_board_id=control_board,
            ).to_dict()
        success = payload.get("artifact_build_authorized") is True
    except (
        Am1SiblingEvidenceError,
        Am1SiblingExternalMediaError,
        OSError,
        ValueError,
    ) as exc:
        payload = {
            "state": "refused",
            "success": False,
            "board_target": args.board_target,
            "control_board_id": control_board,
            "artifact_build_authorized": False,
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
            "message": str(exc),
        }
        success = False

    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = dict(payload)
        for key, value in tuple(flat.items()):
            if isinstance(value, (dict, list, tuple)):
                flat[key] = json.dumps(value, sort_keys=True)
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        color = "yellow" if success else "red"
        console.print(f"[{color}]{payload.get('state', 'refused')}[/{color}]")
        console.print(f"  target: {payload.get('board_target', args.board_target)}")
        console.print(
            f"  control board: {payload.get('control_board_id', control_board) or 'not supplied'}"
        )
        console.print("  source trust: self-declared / Experimental")
        console.print("  device contact: none")
        console.print("  removable-media write authorized: false")
        console.print("  operator boot authorized: false")
        console.print("  persistent install authorized: false")
        if payload.get("image_path"):
            console.print(f"  image: {payload.get('image_path')}")
            console.print(f"  manifest: {payload.get('manifest_path')}")
        for problem in payload.get("missing_evidence", []):
            console.print(f"  [yellow]unproven:[/yellow] {problem}")
        if payload.get("message"):
            console.print(f"  {payload.get('message')}")
    return 0 if success else 2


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
    try:
        with tempfile.TemporaryDirectory(prefix="dcent-am3-bb-validate-") as temp:
            output = Path(temp) / "admitted"
            output.mkdir()
            _safe_extract_am3_bb_payload(payload_tar, output)
            package_root = output / AM3_BB_PAYLOAD_PREFIX
            found = [
                leaf
                for leaf in AM3_BB_PAYLOAD_REQUIRED + AM3_BB_PAYLOAD_OPTIONAL
                if (package_root / leaf).is_file()
            ]
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return False, [], required, f"Exact AM3-BB package admission failed: {exc}"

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
    """Delegate to the source-owned exact AM3-BB admission contract.

    The Toolbox must not grow a second, weaker interpretation of the package
    schema. A clean-wheel install without the DCENT_OS source checkout fails
    closed instead of reviving the former broad ``tarfile`` extractor.
    """

    toolbox_project = Path(__file__).resolve().parents[4]
    if toolbox_project.name != "dcent-toolbox":
        raise ValueError("cannot anchor the DCENT_Toolbox source checkout")
    extractor = (
        toolbox_project.parent
        / "dcentos"
        / "scripts"
        / "safe_extract_am3_bb_payload.py"
    )
    if extractor.is_symlink() or not extractor.is_file():
        raise ValueError(
            "exact DCENT_OS AM3-BB package validator is unavailable; "
            "source-tree staging is required"
        )
    output_dir.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        [
            sys.executable,
            str(extractor),
            "--expected-target",
            AM3_BB_BOARD_TARGET,
            str(payload_tar),
            str(output_dir),
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise ValueError(detail[-2000:] or "exact AM3-BB package admission failed")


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


def run_xilinx_dcent(args: argparse.Namespace) -> None:
    """Build and optionally write exact target-bound DCENT Xilinx media."""

    console = Console()
    fmt = getattr(args, "output_format", "table")
    target = str(args.board_target)
    accept = bool(getattr(args, "accept_experimental_xilinx_media", False))
    dry_run = bool(getattr(args, "dry_run", False))
    try:
        if args.source:
            source = Path(args.source)
        else:
            analysis = analyze_am2_xilinx_recovery(target)
            if not analysis.source_path:
                raise Am2XilinxDcentMediaError(
                    "exact held source is unavailable; supply --source"
                )
            source = Path(analysis.source_path)
        result = prepare_am2_xilinx_dcent_media(
            target,
            source,
            Path(args.ramdisk),
            Path(args.output),
            payload_board_target=str(args.payload_board_target or ""),
            observed_hardware_target=str(
                getattr(args, "observed_hardware_target", "") or ""
            ),
            dcent_ramdisk_manifest_path=(
                Path(args.ramdisk_manifest)
                if getattr(args, "ramdisk_manifest", None)
                else None
            ),
            execute=not dry_run,
            acknowledge_experimental_boot=accept,
        ).to_dict()
    except (Am2XilinxDcentMediaError, OSError, ValueError) as exc:
        result = {
            "state": "refused",
            "success": False,
            "target": target,
            "maturity": "Experimental",
            "device_contact": "none",
            "network_contact": "none",
            "block_device_write": "none",
            "host_artifact_materialization_authorized": False,
            "experimental_external_media_write_authorized": False,
            "experimental_operator_boot_authorized": False,
            "vendor_nand_execution_authorized": False,
            "persistent_storage_write_authorized": False,
            "cold_boot_witnessed": False,
            "message": str(exc),
        }

    device = getattr(args, "device", None)
    if device:
        result["requested_device"] = device
        if not accept:
            result.update(
                success=False,
                state="experimental-media-acknowledgement-required",
                message=(
                    "No block device was opened. Re-run with "
                    "--accept-experimental-xilinx-media after confirming the exact card."
                ),
            )
        elif dry_run and result.get("success"):
            result.update(
                state="experimental-media-write-plan-ready",
                message=(
                    "Source, boot bypass, codec, target-bound payload, and FAT image "
                    "validated; dry-run did not contact or validate the destination."
                ),
            )
        elif result.get("success"):
            write = asyncio.run(
                write_sdcard(
                    Path(str(result["output_path"])),
                    device,
                    verify=True,
                    yes=bool(getattr(args, "xilinx_write_yes", False)),
                    dry_run=False,
                    expected_sha256=str(result["output_image_sha256"]),
                )
            )
            result["write_result"] = write.manifest
            bytes_written = int(getattr(write, "bytes_written", 0) or 0)
            result["bytes_written"] = bytes_written
            if write.success:
                result.update(
                    state="experimental-media-written-sampled-readback-verified",
                    success=True,
                    block_device_write="complete-sampled-readback-verified",
                    device_contact="removable-media-only",
                    message=(
                        "Experimental DCENT Xilinx image written with sampled "
                        "readback. This is not a cold-boot witness and NAND remains barred."
                    ),
                )
            else:
                plan = getattr(write, "plan", None)
                image_size = 0
                if isinstance(plan, dict):
                    image_size = int(plan.get("image_size_bytes", 0) or 0)
                if bytes_written > 0:
                    complete = bool(image_size and bytes_written == image_size)
                    contact_state = "removable-media-write-attempted"
                    write_state = (
                        "write-complete-verification-failed"
                        if complete
                        else "partial-write-failed"
                    )
                    operator_warning = (
                        " The card contains an unaccepted write; discard or fully "
                        "reimage it before use."
                    )
                elif isinstance(plan, dict):
                    contact_state = "removable-media-probed-no-write"
                    write_state = "device-probed-no-write"
                    operator_warning = " No image bytes were written."
                else:
                    # The shared writer may reject either before or immediately
                    # after its destination safety probe.  Without a typed plan
                    # it would be dishonest to retain the host builder's
                    # device_contact=none claim.
                    contact_state = "device-probe-state-unknown-no-write"
                    write_state = "refused-before-write-bytes"
                    operator_warning = " No image bytes were written."
                result.update(
                    state="write-refused-or-failed",
                    success=False,
                    device_contact=contact_state,
                    block_device_write=write_state,
                    message=(
                        ("; ".join(write.errors) or "SD-card writer refused the request")
                        + operator_warning
                    ),
                )

    if fmt == "json":
        print(json.dumps({"result": result}, indent=2))
        return
    if fmt == "csv":
        flat = {
            key: json.dumps(value, sort_keys=True)
            if isinstance(value, (dict, list))
            else value
            for key, value in result.items()
        }
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(output.getvalue().rstrip())
        return
    color = "green" if result.get("success") else "red"
    body = (
        f"[bold]Target:[/bold] {result.get('target', target)}\n"
        f"[bold]Payload target:[/bold] {result.get('payload_board_target', '')}\n"
        f"[bold]State:[/bold] {result.get('state', '')}\n"
        f"[bold]Maturity:[/bold] {result.get('maturity', 'Experimental')}\n"
        f"[bold]Output:[/bold] {result.get('output_path', '')}\n"
        f"[bold]Manifest binding:[/bold] {result.get('ramdisk_manifest_binding_verified', False)}\n"
        f"[bold]Init allowlist:[/bold] {result.get('init_surface_allowlist_verified', False)}\n"
        f"[bold]PID1 byte binding:[/bold] {result.get('pid1_binary_self_hash_binding_verified', False)}\n"
        f"[bold]PID1 release attested:[/bold] {result.get('pid1_external_media_gate_release_attested', False)}\n"
        f"[bold]Ramdisk provenance:[/bold] {result.get('ramdisk_provenance_verified', False)}\n"
        f"[bold]Ephemeral policy:[/bold] {result.get('external_media_policy_contract_verified', False)}\n"
        f"[bold]Hardware binding:[/bold] {result.get('hardware_identity_binding', 'not-supplied')}\n"
        f"[bold]Signature trust:[/bold] {result.get('signature_trust_verified', False)} "
        f"({result.get('detached_signature_state', 'not-evaluated')})\n"
        f"[bold]Device contact:[/bold] {result.get('device_contact', 'none')}\n"
        f"[bold]Block-device write:[/bold] {result.get('block_device_write', 'none')}\n"
        f"[bold]Operator boot authorized:[/bold] {result.get('experimental_operator_boot_authorized', False)}\n"
        f"[bold]NAND authorized:[/bold] {result.get('persistent_storage_write_authorized', False)}\n\n"
        f"{result.get('message', '')}"
    )
    console.print(Panel(body, title="DCENT_OS Xilinx External Media", border_style=color))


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
    """Build and optionally write exact, matrix-authorized AM2 boot media.

    The independent external-media facet is authoritative here; a sysupgrade
    row cannot grant SD-card authority. Builders only produce regular image
    files. A raw removable-device write is a separate, explicit lab action and
    still passes through the OS-disk, size, hash, and readback gates.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    build_args = list(getattr(args, "build_args", []))
    unsafe = _reject_unsafe_build_arg(build_args)
    if unsafe:
        if fmt == "json":
            print(json.dumps({"success": False, "state": "failed", "error_state": "legacy_arg_refused", "error": unsafe}, indent=2))
        else:
            console.print(f"[red]{unsafe}[/red]")
        return

    board_target = getattr(args, "board_target", None)
    dry_run = bool(getattr(args, "dry_run", False))
    # Preserve the old REMAINDER surface, but interpret a deliberately tiny
    # allowlist instead of forwarding arbitrary strings into a shell script.
    index = 0
    while index < len(build_args):
        item = build_args[index]
        if item == "--verify-donor-only":
            dry_run = True
            index += 1
            continue
        if item == "--variant" and index + 1 < len(build_args):
            value = build_args[index + 1].lower()
            legacy_target = {
                "s17": "am2-s17p",
                "s17p": "am2-s17p",
                "s17pro": "am2-s17p",
                "s19pro": "am2-s19pro",
                "s17plus": "am2-s17plus",
                "t17": "am2-t17",
                "t17plus": "am2-t17plus",
            }.get(value)
            if legacy_target is None or (board_target and board_target != legacy_target):
                error = f"Refusing build arg: unsupported/conflicting AM2 variant {value!r}"
                if fmt == "json":
                    print(json.dumps({"success": False, "state": "failed", "error_state": "legacy_arg_refused", "error": error}, indent=2))
                else:
                    console.print(f"[red]{error}[/red]")
                return
            board_target = legacy_target
            index += 2
            continue
        error = f"Refusing build arg outside the typed AM2 allowlist: {item!r}"
        if fmt == "json":
            print(json.dumps({"success": False, "state": "failed", "error_state": "legacy_arg_refused", "error": error}, indent=2))
        else:
            console.print(f"[red]{error}[/red]")
        return

    board_target = board_target or "am2-s19pro"
    from dcent_toolbox.core.am2_external_media import prepare_am2_external_media

    builder_inputs = {
        "rootfs": getattr(args, "rootfs", None),
        "runtime": getattr(args, "runtime", None),
        "output": getattr(args, "output", None),
        "artifacts": getattr(args, "artifacts", None),
        "payload_tar": getattr(args, "payload_tar", None),
        "payload_dir": getattr(args, "payload_dir", None),
        "bitstream": getattr(args, "bitstream", None),
        "xil_config": getattr(args, "xil_config", None),
        "size_mb": getattr(args, "size_mb", None),
    }
    result = prepare_am2_external_media(
        board_target,
        execute=not dry_run,
        builder_inputs=builder_inputs,
    )

    device = getattr(args, "device", None)
    accept_lab = bool(getattr(args, "accept_lab_media", False))
    if device:
        result["requested_device"] = device
        if not accept_lab:
            result.update(
                success=False,
                state="lab_ack_required",
                message=(
                    "AM2 cold boot is Experimental. The image may be built, "
                    "but no block device was opened because --accept-lab-media "
                    "was not supplied."
                ),
                next_step=(
                    "Confirm the exact removable SD device and re-run with "
                    "--accept-lab-media. This never authorizes NAND/eMMC."
                ),
            )
        elif dry_run and result.get("success"):
            result.update(
                state="media_write_plan_ready",
                proof_scope="physical_media_required",
                message=(
                    "Matrix, donor/inputs, and lab acknowledgement passed; "
                    "dry-run opened no block device."
                ),
            )
        elif result.get("success"):
            image = Path(str(result["image_path"]))
            write = asyncio.run(
                write_sdcard(
                    image,
                    device,
                    verify=True,
                    yes=bool(getattr(args, "am2_write_yes", False)),
                    dry_run=False,
                    expected_sha256=str(result["image_sha256"]),
                )
            )
            result["write_result"] = write.manifest
            result["proof_scope"] = "physical_media_required"
            if write.success:
                result.update(
                    state="media_written",
                    success=True,
                    block_device_write="verified_complete",
                    message=(
                        "Experimental AM2 boot image was written to removable "
                        "media and sampled readback matched. This is not a "
                        "boot witness and onboard storage was not authorized."
                    ),
                )
            else:
                result.update(
                    state="write_refused",
                    success=False,
                    block_device_write="refused_or_failed",
                    message="; ".join(write.errors) or "SD-card writer refused the request",
                )

    if fmt == "json":
        print(json.dumps(result, indent=2))
        return
    if fmt == "csv":
        flat = {
            key: json.dumps(value) if isinstance(value, (dict, list)) else value
            for key, value in result.items()
        }
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
        return
    color = "green" if result.get("success") else "red"
    body = (
        f"[bold]Board target:[/bold] {result.get('board_target', '')}\n"
        f"[bold]State:[/bold] {result.get('state', '')}\n"
        f"[bold]Media maturity:[/bold] {result.get('external_media_maturity', '')}\n"
        f"[bold]Authorization:[/bold] {result.get('external_media_authorization', '')}\n"
        f"[bold]Device contact:[/bold] {result.get('device_contact', '')}\n"
        f"[bold]Block-device write:[/bold] {result.get('block_device_write', '')}\n\n"
        f"{result.get('message', '')}\n\n"
        f"[bold]Next step:[/bold] {result.get('next_step', '')}"
    )
    console.print(Panel(body, title="AM2 External Boot Media", border_style=color))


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
# sdcard install --from-vnish — offline VNish donor analysis/delegation
# ---------------------------------------------------------------------------


def _print_from_vnish_list(console: Console, fmt: str) -> None:
    rows = list_skus()
    def artifact_mode(row) -> str:
        if row.family is VnishFamily.XIL:
            return "local_analysis_only"
        if row.family is VnishFamily.BB:
            return "delegated_evidence_gap"
        return "structural_refusal"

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
                        "supported": False,
                        "artifact_mode": artifact_mode(r),
                    }
                    for r in rows
                ],
            }
        }, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=[
            "sku", "family", "chip", "supported", "artifact_mode", "sha256",
            "bootbin_sha256", "note",
        ])
        writer.writeheader()
        for r in rows:
            writer.writerow({
                "sku": r.sku,
                "family": r.family.value,
                "chip": r.chip,
                "supported": "no",
                "artifact_mode": artifact_mode(r),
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
    table.add_column("Mode")
    table.add_column("SHA256 (16)", no_wrap=True)
    table.add_column("Note")
    for r in rows:
        table.add_row(
            r.sku,
            r.family.value,
            r.chip,
            artifact_mode(r),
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
    if plan.family in (VnishFamily.BB.value, VnishFamily.XIL.value):
        row["supported"] = False
        row["proof_scope"] = (
            "local_artifact_only"
            if plan.family == VnishFamily.XIL.value
            else "delegated_evidence_gap"
        )
        row["block_device_write"] = False
        row["message"] = (
            "Local analysis artifact only: XOR/container/signature semantics "
            "are unresolved; no install, boot, or block-device authority."
            if plan.family == VnishFamily.XIL.value
            else "Delegated evidence gap: verified AM335x boot artifacts are "
                 "still required before bootable media exists."
        )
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

    border = "green" if row.get("supported") and plan.outcome in (
        BuildOutcome.BUILT.value, BuildOutcome.DELEGATED.value,
    ) else (
        "yellow" if plan.outcome == BuildOutcome.SOURCE_MISSING.value
        else "red"
    )
    title = (
        "[bold]VNish Donor Research Artifact[/bold] "
        f"({plan.resolved_sku or plan.sku})"
    )
    body = (
        f"[bold]Outcome:[/bold] {plan.outcome}\n"
        f"[bold]Family:[/bold] {plan.family}\n"
        f"[bold]Install supported:[/bold] {row.get('supported')}\n"
        f"[bold]Proof scope:[/bold] {row.get('proof_scope', 'structural_refusal')}\n"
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
    body += f"\n{row.get('message', plan.message)}\n"
    if row.get("detail"):
        body += f"\n[dim]{row['detail']}[/dim]"
    # Security-F2: any image this subcommand builds or delegates embeds /
    # boots a closed-source VNish vendor blob (the boot.bin first-stage).
    # Surface that trust posture unmissably whenever a VNish donor is
    # actually in play (BB delegation or XIL build/plan) — NOT on
    # structural refusals, which never touch a donor.
    if plan.family in (VnishFamily.BB.value, VnishFamily.XIL.value):
        body += (
            "\n[bold red]⚠ VENDOR-BLOB WARNING:[/bold red] this image "
            "embeds/uses an unaudited closed-source VNish vendor "
            "boot.bin. For exact S19j Pro BB, static analysis proves its "
            "runtime RSAVerify patch-to-success; other donor behavior may "
            "remain unresolved. DCENT_OS pins its SHA256 fail-closed but "
            "does NOT vouch for the closed blob's contents — "
            "only use on a miner where you accept that the boot chain "
            "trusts a third-party vendor blob.\n"
        )
    console.print(Panel(body, title=title, border_style=border))


def _print_sd_first_envelope(console: Console, *, fmt: str, result: dict) -> None:
    """Render the plan_sd_first_install result dict (table/json/csv)."""
    if fmt == "json":
        print(json.dumps({"result": result}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        # Flatten nested dicts to a compact JSON string so the row stays 1-line.
        flat = {
            k: (json.dumps(v) if isinstance(v, (dict, list)) else v)
            for k, v in result.items()
        }
        writer = csv.DictWriter(out, fieldnames=list(flat.keys()))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
        return

    state = result.get("sd_first_state", "")
    good = {"media_written", "image_built", "dry_run_ready"}
    border = (
        "green" if state in good
        else "red" if state in {"structural_refusal", "write_refused", "media_build_failed"}
        else "yellow"
    )
    analysis_only = result.get("proof_scope") == "local_artifact_only"
    title = (
        "[bold]SD Artifact Analysis[/bold] "
        if analysis_only
        else "[bold]SD-First DCENT_OS Install[/bold] "
    ) + f"({result.get('board_target', '')} -> {result.get('resolved_sku', '')})"
    body = (
        f"[bold]State:[/bold] {state}\n"
        f"[bold]Family:[/bold] {result.get('family', '')}\n"
        f"[bold]Supported:[/bold] {result.get('supported')}\n"
        f"[bold]Proof scope:[/bold] {result.get('proof_scope', '')}\n"
        f"[bold]Build outcome:[/bold] {result.get('build_outcome', '')}\n"
        f"[bold]Write outcome:[/bold] {result.get('write_outcome', '')}\n"
        f"[bold]Device contact:[/bold] {result.get('device_contact', '')}\n"
    )
    if result.get("output_image_path"):
        body += f"[bold]Output:[/bold] {result['output_image_path']}\n"
    if result.get("device"):
        body += f"[bold]Device:[/bold] {result['device']}\n"
    body += f"\n{result.get('message', '')}\n"
    if result.get("next_step"):
        body += f"\n[bold]Next step:[/bold] {result['next_step']}\n"
    body += (
        "\n[dim]Analysis-only output is not installable or bootable media.[/dim]"
        if analysis_only
        else "\n[dim]SD-first boot is non-destructive to NAND; a written card "
             "is NOT proof of boot.[/dim]"
    )
    console.print(Panel(body, title=title, border_style=border))


def run_install(args: argparse.Namespace) -> None:
    from dcent_toolbox.core.beta_enrollment import apply_enrollment
    apply_enrollment(args)
    console = Console()
    fmt = getattr(args, "output_format", "table")

    if getattr(args, "from_vnish_list", False):
        _print_from_vnish_list(console, fmt)
        return

    # ── SD-first executor: board-target driven build -> write chain ─────────
    board_target = getattr(args, "board_target", None)
    if board_target:
        from dcent_toolbox.core.sd_first_install import plan_sd_first_install

        payload = getattr(args, "payload", None)
        output = getattr(args, "output", None)
        device = getattr(args, "sd_device", None)
        result = plan_sd_first_install(
            board_target,
            payload_path=Path(payload) if payload else None,
            device=device,
            dry_run=bool(getattr(args, "sd_first_dry_run", False)),
            yes=bool(getattr(args, "sd_first_yes", False)),
            output_path=Path(output) if output else None,
            skip_payload_magic_check=bool(
                getattr(args, "skip_payload_magic_check", False)
            ),
            accept_lab_only_external_media=bool(
                getattr(args, "accept_lab_only_external_media", False)
            ),
            release_version=getattr(args, "release_version", None),
            release_channel=getattr(args, "release_channel", "beta"),
        )
        _print_sd_first_envelope(console, fmt=fmt, result=result)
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
