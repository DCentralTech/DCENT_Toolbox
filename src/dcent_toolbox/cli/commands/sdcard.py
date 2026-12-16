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
- `sdcard boot-inputs` — authenticated ordinary Hydro stock boot inputs.
- `sdcard devices` — observe local removable and USB disk paths.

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
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.progress import (
    BarColumn, Progress, TextColumn, TimeRemainingColumn, TransferSpeedColumn,
)
from rich.table import Table
from rich.text import Text

from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.core.config_migration import POOL_SOURCE_FIRMWARES
from dcent_toolbox.core.flash_readiness import build_flash_readiness
from dcent_toolbox.core.am1_legacy_external_media import (
    AM1_LEGACY_TARGETS,
    Am1LegacyExternalMediaError,
    analyze_am1_legacy_bundle,
    build_am1_legacy_external_media,
    verify_am1_legacy_external_media,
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
from dcent_toolbox.core.sdcard_devices import (
    DeviceDiscoveryError, DeviceDiscoveryTimeout, DeviceSelectionError, discover_sdcard_devices,
)
from dcent_toolbox.core.sdcard_writer import (
    WriteResult, detect_platform, emit_manifest, full_image_readback_verified, write_sdcard,
)
from dcent_toolbox.core.vnish_sd_builder import (
    BuildOutcome,
    FromVnishPlan,
    VnishFamily,
    build_from_vnish,
    list_skus,
    repo_root_from_here,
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
    "source_inspection_commands",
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
    from . import sdcard_bb_model, sdcard_boot_inputs, sdcard_cvitek_nopic_model, sdcard_entropy, sdcard_epic_umc, sdcard_s19_nopic_model, sdcard_s19_pro_plus_hydro_model, sdcard_s19xpplus_model, sdcard_s23_amlogic_bundle, sdcard_s23_hydro_model, sdcard_s23e_model
    sdcard_bb_model.register(sub)
    sdcard_boot_inputs.register(sub)
    sdcard_cvitek_nopic_model.register(sub)
    sdcard_entropy.register(sub)
    sdcard_epic_umc.register(sub)
    sdcard_s19_pro_plus_hydro_model.register(sub)
    sdcard_s19_nopic_model.register(sub)
    sdcard_s19xpplus_model.register(sub)
    sdcard_s23e_model.register(sub)
    sdcard_s23_hydro_model.register(sub)
    sdcard_s23_amlogic_bundle.register(sub)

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
    build_p.add_argument(
        "--allow-unpinned-boot",
        dest="allow_unpinned_boot",
        default=None,
        metavar="BOOT_FILE",
        help=(
            "SD-ADV-H3 pin law: targets outside the SHA-pinned AM1/S9 boot set "
            "are refused at the door. Pass the exact staged boot file name "
            "(BOOT.bin or BOOT.BIN) to deliberately admit one named unpinned "
            "boot chain for a lab build."
        ),
    )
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
        help="Analyze/build an exact S9i/S9j/S9D/T9+ host SD artifact or verify S9D/T9+ readback",
        description=(
            "Verify one exact AM1 sibling boot bundle, build a new regular-file FAT image, "
            "or recheck a S9 Dual or T9+ image against its independently retained SHA256."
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
        help="Directory containing the exact payloads and, without a recovery ZIP, BOOT.bin",
    )
    am1_artifact_mode = am1_artifact_p.add_mutually_exclusive_group()
    am1_artifact_mode.add_argument(
        "--output",
        help="Build a new regular .img file",
    )
    am1_artifact_mode.add_argument(
        "--verify-image",
        help="Reopen an ordinary S9 Dual or T9+ .img file and verify each FAT payload",
    )
    am1_artifact_p.add_argument(
        "--recovery-archive",
        help="Exact S9 Dual VNish 3.8.6, T9+ VNish 3.9, or T9+ SD-20Tools ZIP supplying BOOT.bin",
    )
    am1_artifact_p.add_argument(
        "--image-sha256",
        help="Independently retained full-image SHA256 used with --verify-image",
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

    classic_p = sub.add_parser(
        "classic-native", help="Verify or prepare a signed prebuilt Classic S19j Pro recovery-entry card",
        description=("Authenticate the complete prebuilt Classic native card and optionally create a new host copy. "
                     "No compiler, donor extraction or mtools is required. Enter the exact resident recovery/update "
                     "SD path; insertion-only boot is unproven and stock boot selection is preserved."),
    )
    classic_p.add_argument("operation", choices=("prepare", "recovery"))
    classic_p.add_argument("--board-target", default="am3-s19jpro-aml", choices=("am3-s19jpro-aml",))
    classic_p.add_argument("--image", required=True, help="Classic release ZIP, signed native-sd.img, or their release folder")
    classic_p.add_argument("--output", help="Fresh host output directory (Linux); omit to authenticate in place")
    classic_p.add_argument("--output-format", choices=("table", "json", "csv"), default="table")
    classic_p.set_defaults(func=run_classic_native)

    modern_p = sub.add_parser(
        "modern-native", help="Verify or copy a signed prebuilt S21 DEVELOPMENT managed card",
        description=("Authenticate the whole prebuilt S21 card and optionally create a new host copy. "
                     "No compiler, donor extraction or mtools is required. This exact DEVELOPMENT recipe "
                     "uses a disposable TEST model key; physical SD entry remains unqualified."),
    )
    modern_p.add_argument("operation", choices=("prepare", "recovery"))
    modern_p.add_argument("--board-target", default="am3-s21", choices=("am3-s21",))
    modern_p.add_argument("--image", required=True, help="Prebuilt managed-sd.img and its signed envelope sidecars, or their folder")
    modern_p.add_argument("--output", help="Fresh host output directory; omit to authenticate in place")
    modern_p.add_argument("--output-format", choices=("table", "json", "csv"), default="table")
    modern_p.set_defaults(func=run_modern_native)

    first_p = sub.add_parser(
        "first-boot", help="Prepare pool and network settings in a signed native SD image",
        description="Import operator pools/network into a fresh separate data partition. Signed firmware and mining-disabled defaults are preserved. No card is written.",
    )
    from dcent_toolbox.core.current_sd_install import TARGETS as current_install_targets
    from dcent_toolbox.core.installer import canonical_external_media_target
    first_p.add_argument("--board-target", required=True, type=canonical_external_media_target,
                         choices=sorted(current_install_targets))
    first_p.add_argument("--image", required=True,
                         help=("Pristine signed native .img, signed ZIP, or a release folder "
                               "containing the exact board and channel image or .img.zip"))
    first_p.add_argument("--release-version", help="Expected release version. Defaults to the authenticated version.")
    first_p.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
    first_p.add_argument("--pools", help="Source firmware configuration file; only pool endpoints are imported")
    first_p.add_argument("--source-firmware", choices=POOL_SOURCE_FIRMWARES, default="stock")
    first_network = first_p.add_mutually_exclusive_group()
    first_network.add_argument("--network", help="S40 IP/MASK/GW/DNS data or stock network.conf")
    first_network.add_argument("--dhcp", action="store_true", help="Explicitly select DHCP on first boot")
    first_p.add_argument("--network-format", choices=("static", "stock"), default="static")
    first_p.add_argument("--output", help="New host output directory; omit to review without creating files")
    first_p.add_argument("--output-format", choices=("table", "json", "csv"), default=argparse.SUPPRESS)
    first_p.set_defaults(func=run_first_boot)

    current_p = sub.add_parser(
        "current-native", help="Inspect, copy, update or recover signed current native SD image files",
        description="Use the signed current release's exact version/channel and board target. Updates preserve operator data from a clean offline snapshot. These operations prepare ordinary host files; no card is written.",
    )
    current_p.add_argument("operation", choices=("inspect", "prepare", "update", "recovery-copy"))
    current_p.add_argument("--board-target", required=True, type=canonical_external_media_target,
                           choices=sorted(current_install_targets))
    current_p.add_argument("--image", required=True,
                           help=("Signed native .img, signed ZIP, or a release folder "
                                 "containing the exact board and channel image or .img.zip"))
    current_p.add_argument("--release-version", help="Expected release version. Defaults to the authenticated version.")
    current_p.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
    current_p.add_argument("--current-image", help="Clean offline full-card snapshot; update only")
    current_p.add_argument("--output", help="Output folder; use --resume for an existing output")
    current_p.add_argument("--dry-run", action="store_true", help="Review inputs without preparing output files")
    current_p.add_argument("--resume", action="store_true", help="Continue a signed prepare, update or recovery-copy")
    current_p.add_argument("--expected-image-sha256",
                           help="Independently recorded digest of the signed image inside any supplied ZIP; required for resume")
    current_p.add_argument("--expected-snapshot-selection-sha256",
                           help="Independently recorded prior MBR and DATA digest from update review; required to resume update")
    current_p.add_argument("--output-format", choices=("table", "json", "csv"), default=argparse.SUPPRESS)
    current_p.set_defaults(func=run_current_native)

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
    am2_build_p.add_argument(
        "--repo-root",
        dest="am2_repo_root",
        type=Path,
        default=None,
        help="Builder workspace containing projects/dcentos (no automatic download)",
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

    aml_burn_p = sub.add_parser(
        "aml-burn",
        help="Compose the Amlogic vendor-window SD auto-burn card (SD-ADV-C1)",
        description=(
            "Host-side producer for the Amlogic AXG SD auto-burn card (the "
            "install-parity rail SD-ADV-C1 closed). The card rides the STOCK "
            "U-Boot SD-recovery/burn window exactly like VNish's 2-step "
            "cards: held, SHA-pinned vendor burn inputs (aml_sdc_burn.ini + "
            "aml_sdc_burn.UBOOT.ENC + the Bitmain stock "
            "aml_upgrade_package_enc.img) at the FAT root. The window only "
            "burns platform-key-encrypted packages (ROM OTP-AES wall), so "
            "the DCENT payload NEVER rides the burn slot: the card burns "
            "the STOCK image and DCENT_OS is applied post-install only by "
            "a network rail the target's storage profile admits "
            "(SD-ADV-M6; per-target — see --list: no burn-card target has "
            "an admitted DCENT persistent writer today). Plan-only without "
            "--output; "
            "--output composes a deterministic FAT16 .img (exclusive "
            "create, independently verified). For a stock-only image, "
            "retain the original composer receipt and use dcent recovery "
            "amlogic-stock-card-readback after transfer. The device burn "
            "stays the gated operator act."
        ),
        epilog=(
            "Examples:\n"
            "  dcent sdcard aml-burn --list\n"
            "  dcent sdcard aml-burn am3-s19xp\n"
            "  dcent sdcard aml-burn --help\n\n"
            "Support DCENT development: https://d-central.tech/fund/\n"
        ),
    )
    aml_burn_p.add_argument("target", nargs="?", default=None, help="AML board target (see --list for composition and vendor recovery routes)")
    aml_burn_p.add_argument("--output", "-o", default=None, help="Output .img path; compose (plan-only when omitted)")
    aml_burn_p.add_argument("--accept-s19xp-stock-erase", action="store_true",
                            help="Acknowledge the S19 XP bootloader and full-flash erase")
    aml_burn_p.add_argument("--confirm-model", help="Type the model read from the physical miner")
    aml_burn_p.add_argument("--confirm-board-revision", help="Type the revision read from the physical controller")
    aml_burn_p.add_argument("--stock-archive", default=None, help="Held Bitmain stock recovery archive (default: workspace corpus lookup)")
    aml_burn_p.add_argument("--capsule", default=None, help="Optional DCENT sysupgrade capsule to carry as post-install payload (model-matched admission)")
    aml_burn_p.add_argument("--list", dest="list_targets", action="store_true", help="List every public AML target's burn-card admissibility")
    aml_burn_p.add_argument("--output-format", choices=("table", "json"), default="table", help="Output format")
    aml_burn_p.set_defaults(func=run_aml_burn)

    write_p = sub.add_parser(
        "write",
        help="Write a raw SD image or signed Classic release ZIP (Windows/Linux/macOS)",
        description=(
            "Cross-platform raw SD-card writer. Windows: diskpart-offline + "
            "PhysicalDriveN binary write. Linux: dd bs=4M conv=fsync. macOS: "
            "diskutil unmountDisk + dd to /dev/rdiskN. Refuses oversized "
            "devices (>256 GB) without --yes; refuses OS-disk writes entirely. "
            "Signed Classic release ZIPs are authenticated and require full readback. "
            "JSON/CSV output reports state only; it never bypasses these gates."
        ),
    )
    write_p.add_argument("img_path", help="Path to a raw .img or signed Classic release ZIP")
    write_p.add_argument(
        "--device", required=True,
        help=(
            "Target raw device: \\\\.\\PhysicalDriveN on Windows, "
            "/dev/sdX on Linux, /dev/rdiskN on macOS."
        ),
    )
    write_p.add_argument(
        "--no-verify", dest="verify", action="store_false", default=True,
        help="Skip full-image post-write SHA256 verification (default: verify every image byte)",
    )
    write_p.add_argument(
        "--yes", dest="write_yes", action="store_true",
        help=(
            "Acknowledge the oversized-device gate (>256 GB). This does not "
            "override OS-disk refusal."
        ),
    )
    write_p.add_argument(
        "--historical-recovery", dest="historical_recovery", action="store_true",
        help=(
            "Explicitly authorize writing a known superseded Drop-1 image digest "
            "for intentional historical recovery only."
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
        help="Validate the local image and preview the write",
    )
    write_p.add_argument(
        "--check-device", action="store_true",
        help="Require a whole writable SD or USB candidate and check the image fit using host disk metadata",
    )
    write_p.add_argument(
        "--stock-evidence", type=Path, metavar="FILE",
        help="Use saved controller and hashboard observations for a stock Amlogic BHB42601 Classic ZIP. Requires --stock-bmu.",
    )
    write_p.add_argument(
        "--stock-bmu", type=Path, metavar="FILE",
        help="Verify the original Bitmain BMU with --stock-evidence. Enables the whole-device check.",
    )
    write_p.add_argument(
        "--manifest", default=None,
        help="Optional path to write the JSON manifest (default: alongside the image)",
    )
    write_p.set_defaults(func=run_write)

    devices_p = sub.add_parser(
        "devices", help="Find raw paths for local SD cards and USB storage",
        description="List whole-device candidates from read-only host disk metadata.",
    )
    devices_p.add_argument(
        "--wait-for-card", type=int, metavar="SECONDS",
        help="Wait 1–120 seconds for media after taking a baseline. Insert it when prompted.",
    )
    devices_p.add_argument("--for-readback", action="store_true", help="Include write-protected media for a read-only card check.")
    devices_p.set_defaults(func=run_devices)

    readback_p = sub.add_parser(
        "verify-card", help="Read back a prepared card against the signed Classic release ZIP",
        description="Authenticate the Classic ZIP and compare every image byte on the selected card read-only.",
    )
    readback_p.add_argument("release", type=Path, help="Publisher's signed Classic release ZIP")
    readback_p.add_argument("--device", required=True, help="Whole raw path from sdcard devices --for-readback")
    readback_p.add_argument("--stock-evidence", type=Path, metavar="FILE",
                            help="Saved stock Amlogic BHB42601 controller and hashboard observations")
    readback_p.add_argument("--stock-bmu", type=Path, metavar="FILE",
                            help="Original Bitmain BMU, authenticated together with --stock-evidence")
    readback_p.set_defaults(func=run_verify_card)

    install_p = sub.add_parser(
        "install",
        help="Write exact native beta SD media or inspect vendor-derived candidates",
        description=(
            "Native am1-s9 builds DCENT_OS SD media. Other admitted native AM1/AM2 targets "
            "accept a published .img with its detached .img.sig or a complete native bundle through "
            "--payload. If no version is supplied, the signed runtime manifest supplies it. Use --dry-run to inspect "
            "locally before selecting a removable device. Legacy vendor-image splices remain "
            "analysis-only; `dcent sdcard xilinx-dcent` owns its separate exact Xilinx route. "
            "Exact am3-bb-s19jpro uses the Experimental builder with separate lab acknowledgement. "
            "Exact am3-s19jpro-aml verifies or copies a signed Classic Amlogic card as ordinary files. "
            "Exact am3-s21 verifies a signed Amlogic management image for local review. "
            "Exact am2-s23e-u2h, am2-s19pro-hydro and am2-u3s21exph verify and export authenticated stock build inputs. "
            "Amlogic, CV1835 and legacy donors have no admitted splice/write contract in this "
            "consumer. Use `dcent board-advisor` to inspect other exact-board routes."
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
        help=("List exact local input routes and VNish evidence SKUs. "
              "CSV lists donor evidence. Use sdcard matrix for board readiness."),
    )
    install_p.add_argument(
        "--payload", "--firmware",
        dest="payload",
        default=None,
        help=(
            "For native AM1/AM2, use the current .img, its build folder, or a release folder "
            "containing the exact model and channel image or .img.zip. "
            "Keep the manifest or detached signature and other sidecars beside the image. "
            "A published image and its detached signature can also be supplied together in one ZIP. "
            "For am3-s19jpro-aml: signed native-sd.img and its manifest and signature, or their directory. "
            "For am3-s21: original signed pair or prepared management directory. For a separate configured "
            ".img or refresh directory, also supply --signed-base. "
            "For am3-bb-s19jpro: a first-party BBCtrl development .img or signed RAM recovery .img. "
            "For bcb100-s19jpro: a qualified default or P03 A1.2 diagnostic .img for verification or local copy. "
            "For bmm100 or bmm101: a model-bound diagnostic .img for verification or local copy. "
            "For am2-s19-88: original December 2022 Bitmain S19 merge BMU for local BHB42801 boot inputs. "
            "For am2-s23e-u2h: original public FR-1.8 stock BMU. "
            "For am2-s19pro-hydro and am2-u3s21exph: the exact original stock BMU for local boot inputs. "
            "Otherwise DCENT_OS payload to splice in place of VNish's update.image.gz "
            "(legacy xil-class analysis only), or the signed am3-bb-s19jpro SD payload "
            "tar for the exact Experimental BB builder. XIL payloads must "
            "start with a U-Boot legacy / VNish "
            "payload magic unless --skip-payload-magic-check is set. "
            "(--firmware is an accepted alias for the SD-first executor.)"
        ),
    )
    install_p.add_argument(
        "--signed-base", default=None,
        help=("Original signed S21 management .img or its directory for a configured --payload. "
              "Keep the detached .img.sig beside its image."),
    )
    install_p.add_argument(
        "--output", "-o",
        default=None,
        help="Output .img for XIL analysis or a new directory for Classic, S21, BBCtrl, BCB100 or S23e U2H files.",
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
            "exact am3-bb-s19jpro is lab-gated; aml/cv1835 donors have no admitted splice here."
        ),
    )
    install_p.add_argument(
        "--device", "--sd-device",
        dest="sd_device",
        default=None,
        help=(
            "Physical raw SD device for admitted native AM1/AM2 images or explicitly lab-gated "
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
    install_p.add_argument("--release-version", help="Require a specific signed native version. Omit to use the version from the signed runtime manifest.")
    install_p.add_argument("--release-channel", choices=("beta", "stable", "experimental", "lab-preview"), default="beta")
    install_p.add_argument("--accept-risk", action="store_true",
                           help="Acknowledge the displayed exact-board SD trial risk.")
    install_p.add_argument(
        "--historical-recovery", dest="historical_recovery", action="store_true",
        help=(
            "Explicitly authorize writing a known superseded Drop-1 image digest "
            "for intentional historical recovery only."
        ),
    )
    install_p.add_argument(
        "--donor-boot-bin", dest="donor_boot_bin", default=None, metavar="PATH",
        help=(
            "User-supplied stock-signed Zynq-7000 donor boot.bin for AM2 boards "
            "with RSA_EN eFuse burned (EFUSE_STATUS 0xF800D010 bit 0x400)."
        ),
    )
    install_p.add_argument("--hashboard-selector", help="Exact installed selector for a signed SD trial.")
    install_p.add_argument("--resume", action="store_true",
                           help="Continue an ordinary BBCtrl image copy in its existing --output directory.")
    install_p.add_argument("--expected-image-sha256",
                           help="Independently recorded whole-image SHA-256 from the BBCtrl review, required for --resume.")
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
        unpinned = getattr(args, "allow_unpinned_boot", None)
        result = build_sd_image(
            boot_dir,
            output,
            target_model=model,
            image_size_mb=size_mb,
            **({"allow_unpinned_boot": unpinned} if unpinned else {}),
        )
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

    # `get_jumper_guide` refuses unknown models with a classify-first
    # discriminator (SD-ADV-H2) — distinguish "unrecognized model" from a
    # named unsupported-model discriminator so automation can tell a
    # data gap from a deliberate board-class refusal.
    from dcent_toolbox.unlocks.sd_card_builder import JUMPER_GUIDE
    guide = get_jumper_guide(model)
    if guide.get("supported") is False and guide.get("discriminator") != "control-board-class-required":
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
                f"No explicit guide for model '{model}'. The classify-first "
                f"refusal was returned (no selector advice exists for an "
                f"unrecognized label). Caveat: {SDCARD_GUIDE_CAVEAT}."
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
        verify_path = getattr(args, "verify_image", None)
        expected_sha = getattr(args, "image_sha256", None)
        archive_path = getattr(args, "recovery_archive", None)
        archive = Path(archive_path) if archive_path is not None else None
        if verify_path is not None:
            if archive is None or expected_sha is None or args.bundle:
                raise Am1LegacyExternalMediaError(
                    "--verify-image requires --recovery-archive and --image-sha256 and takes no --bundle"
                )
            payload = verify_am1_legacy_external_media(
                args.board_target, Path(verify_path),
                recovery_archive=archive, expected_image_sha256=expected_sha,
            )
            success = True
        elif not args.bundle or expected_sha is not None:
            raise Am1LegacyExternalMediaError(
                "--bundle is required for analysis or build; --image-sha256 requires --verify-image"
            )
        elif args.output:
            payload = build_am1_legacy_external_media(
                args.board_target,
                Path(args.bundle),
                Path(args.output),
                image_size_mb=args.size,
                recovery_archive=archive,
            )
            success = True
        else:
            analysis = analyze_am1_legacy_bundle(
                args.board_target,
                Path(args.bundle),
                recovery_archive=archive,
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
        if payload.get("image_sha256"):
            console.print(f"  image SHA256: {payload.get('image_sha256')}")
        if payload.get("manifest_path"):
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


def run_classic_native(args: argparse.Namespace) -> int:
    """Authenticate/copy exact Classic media; no physical device is opened."""
    from dcent_toolbox.core.amlogic_native_sd import prepare_native_card
    return _run_prebuilt_amlogic(args, prepare_native_card)


def run_modern_native(args: argparse.Namespace) -> int:
    """Review/copy exact signed S21 DEVELOPMENT media as ordinary host files."""
    from dcent_toolbox.core.modern_amlogic_native_sd import prepare_native_card

    return _run_prebuilt_amlogic(args, prepare_native_card)


def run_first_boot(args: argparse.Namespace) -> int:
    """Prepare ordinary native media with separately identified operator data."""
    from dcent_toolbox.core.current_sd_copy import CopyError
    from dcent_toolbox.core.current_sd_first_boot import prepare_first_boot

    try:
        payload = prepare_first_boot(args.image, args.board_target, version=args.release_version,
            channel=args.release_channel, pools=args.pools, source_firmware=args.source_firmware,
            network=args.network, network_format=args.network_format, dhcp=args.dhcp, output=args.output)
        status = 0
    except (OSError, ValueError) as error:
        payload = {"state": "refused", "message": str(error), "device_contact": "none"}
        if isinstance(error, CopyError):
            payload["publication"] = error.outcome
        status = 2
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = {key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list, tuple)) else value
                for key, value in payload.items()}
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        console.print(payload["state"], markup=False)
        if payload.get("output_image"):
            console.print("  image: " + payload["output_image"], markup=False)
        if payload.get("message"):
            console.print("  " + payload["message"], markup=False)
        for warning in payload.get("pool_import_warnings", ()):
            console.print("  " + warning, markup=False)
        if status == 0:
            console.print("  signed firmware preserved; mining remains disabled; physical boot qualification pending")
    return status


def run_current_native(args: argparse.Namespace) -> int:
    """Expose the existing authenticated ordinary-file journey through the CLI."""
    from dcent_toolbox.core.current_sd_copy import CopyError
    from dcent_toolbox.core.current_sd_install import SCHEMAS
    from dcent_toolbox.core.native_sd_journey import describe_plan, execute_native_sd, plan_native_sd

    try:
        dry_run = getattr(args, "dry_run", False)
        plan = plan_native_sd(board_target=args.board_target, action=args.operation,
            image=args.image, current_image=args.current_image, output=args.output,
            release_version=args.release_version, release_channel=args.release_channel,
            resume=getattr(args, "resume", False),
            expected_image_sha256=getattr(args, "expected_image_sha256", None),
            expected_snapshot_selection_sha256=getattr(args, "expected_snapshot_selection_sha256", None),
            review_only=dry_run)
        if plan["inspection"].get("schema") not in SCHEMAS:
            raise ValueError("Choose a signed current native release image")
        if dry_run:
            result = {"state": "signed_current_native_sd_plan", "dry_run": True, **plan}
        else:
            result = execute_native_sd(plan)
        payload = {"state": "signed_current_native_sd_reviewed", **result,
                   "operation": args.operation, "device_contact": "none", "network_contact": "none",
                   "physical_media_written": False, "physical_qualification": "pending"}
        status = 0
    except (OSError, ValueError) as error:
        payload = {"state": "refused", "message": str(error), "operation": args.operation,
                   "device_contact": "none", "network_contact": "none", "physical_media_written": False}
        if isinstance(error, CopyError):
            payload["publication"] = error.outcome
        status = 2
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif fmt == "csv":
        flat = {key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list, tuple)) else value
                for key, value in payload.items()}
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        console.print(payload["state"], markup=False)
        if payload.get("output_image"):
            console.print("  image: " + payload["output_image"], markup=False)
        if payload.get("message"):
            console.print("  " + payload["message"], markup=False)
        if status == 0 and payload.get("dry_run"):
            console.print(describe_plan(plan), markup=False)
        elif status == 0:
            console.print("  signed current image verified; host files only; physical boot qualification pending")
    return status


def _run_prebuilt_amlogic(args: argparse.Namespace, prepare_native_card) -> int:
    from dcent_toolbox.core.current_sd_copy import CopyError

    try:
        payload = prepare_native_card(Path(args.image), args.board_target,
                                      output=Path(args.output) if args.output else None,
                                      operation=args.operation)
        status = 0
    except (OSError, ValueError) as error:
        payload = {"state": "refused", "board_target": args.board_target, "operation": args.operation,
                   "message": str(error), "nand_writes": False, "device_contact": "none", "network_contact": "none"}
        if isinstance(error, CopyError):
            payload["publication"] = error.outcome
        status = 2
    if args.output_format == "json":
        print(json.dumps({"result": payload}, indent=2))
    elif args.output_format == "csv":
        flat = {key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list, tuple)) else value
                for key, value in payload.items()}
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(flat))
        writer.writeheader()
        writer.writerow(flat)
        print(out.getvalue().rstrip())
    else:
        console = Console()
        console.print(payload["state"])
        if payload.get("version"):
            console.print("  release: " + payload["version"] + "; configured-authority signature verified", markup=False)
        if payload.get("output_image"):
            console.print("  image: " + payload["output_image"], markup=False)
        if payload.get("lifecycle"):
            console.print("  " + payload["lifecycle"], markup=False)
        if payload.get("message"):
            console.print("  " + payload["message"], markup=False)
        console.print("  physical boot qualification: pending")
    return status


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
        "source_inspection_commands": _join(readiness_row.source_inspection_commands),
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
# sdcard aml-burn (the SD-ADV-C1 Amlogic auto-burn card rail)
# ---------------------------------------------------------------------------

def run_aml_burn(args: argparse.Namespace) -> None:
    """Plan/compose the Amlogic vendor-window SD auto-burn card.

    Plan/compose split like every producer here: without ``--output`` the
    command admits + prints the plan (no files created); with ``--output``
    it composes the deterministic FAT16 card image (exclusive create,
    independent verification, sidecar manifest). Every refusal is loud.
    """
    console = Console()
    fmt = getattr(args, "output_format", "table")
    from dcent_toolbox.core.amlogic_sd_burn_card import (
        AmlSdBurnCardError,
        aml_burn_target_matrix,
        canonical_aml_burn_target,
        compose_aml_burn_card,
        default_stock_archive_path,
        plan_aml_burn_card,
    )

    if getattr(args, "list_targets", False):
        matrix = aml_burn_target_matrix()
        if fmt == "json":
            print(json.dumps({"targets": matrix}, indent=2))
            return
        table = Table(title="Amlogic SD auto-burn card targets (SD-ADV-C1)")
        table.add_column("Target")
        table.add_column("Label")
        table.add_column("Composable")
        table.add_column("Detail", overflow="fold")
        for row in matrix:
            table.add_row(
                row["target"],
                row["label"],
                "[green]yes[/green]" if row["admitted"] else "[red]no[/red]",
                row["detail"],
            )
        console.print(table)
        return

    target = getattr(args, "target", None)
    if not target:
        console.print("[red]aml-burn requires a target (or --list)[/red]")
        return
    # Target validation first: an unknown token must not be masked by a
    # missing-corpus archive error.
    try:
        target_spec = canonical_aml_burn_target(target)
    except AmlSdBurnCardError as exc:
        if fmt == "json":
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            console.print(f"[red]{exc}[/red]")
        return
    archive_arg = getattr(args, "stock_archive", None)
    archive = (Path(archive_arg) if archive_arg else
               default_stock_archive_path(target) if target_spec.admitted else Path("."))
    if archive is None:
        if fmt == "json":
            print(json.dumps({
                "success": False,
                "state": "plan_refused_stock_archive_unheld",
                "error": (
                    "held stock archive not found in the workspace corpus; "
                    "pass --stock-archive with the exact Bitmain recovery "
                    "archive (sha256-pinned admission)"
                ),
            }, indent=2))
        else:
            console.print(
                "[red]Held Bitmain stock archive not found; pass "
                "--stock-archive (sha256-pinned admission; no donor is "
                "fabricated).[/red]"
            )
        return
    capsule = getattr(args, "capsule", None)
    try:
        plan = plan_aml_burn_card(target, archive, capsule=capsule)
    except AmlSdBurnCardError as exc:
        if fmt == "json":
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            console.print(f"[red]{exc}[/red]")
        return

    output = getattr(args, "output", None)
    if output is None:
        payload = {**plan}
        payload.pop("stock_archive_path", None)
        if fmt == "json":
            print(json.dumps(payload, indent=2))
            return
        verdict = "[green]plan ready[/green]" if plan.get("admitted") else "[red]refused[/red]"
        console.print(f"AML auto-burn card plan for [bold]{plan['target']}[/bold]: {verdict}")
        console.print(f"  state: {plan['state']}")
        if plan.get("admitted"):
            console.print(f"  stock profile: {plan['stock_profile']} (sha256 {plan['stock_source_sha256'][:16]}…)")
            console.print(f"  software hint: {plan['software_build_hint']} (model proven: {plan['exact_physical_model_proven']})")
            reboot = "1" if plan["burn_effects"]["automatic_reboot"] else "0"
            console.print("  install mode: vendor window burns the STOCK image "
                          f"(erase_flash=1, reboot={reboot}, FULL ERASE); DCENT requires a separately admitted install rail")
            if reboot == "1":
                console.print("  [yellow]Original vendor recipe: AUTOMATIC REBOOT after burning[/yellow]")
            console.print("  dcent payload burned by window: [red]no[/red] (ROM OTP-AES wall)")
            if plan.get("compose_warning"):
                console.print(plan["compose_warning"], markup=False)
            console.print("  compose with --output <img> to materialize the card (exclusive create)")
        else:
            console.print(f"  refusal: {plan.get('refusal')}")
            console.print(f"  reroute: {plan.get('reroute')}")
        return

    try:
        result = compose_aml_burn_card(
            plan, Path(output), accept_s19xp_stock_erase=args.accept_s19xp_stock_erase,
            confirmed_model=args.confirm_model or "", confirmed_revision=args.confirm_board_revision or "",
        )
    except AmlSdBurnCardError as exc:
        if fmt == "json":
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            console.print(f"[red]{exc}[/red]")
        return
    if fmt == "json":
        print(json.dumps(result, indent=2, default=str))
        return
    console.print(
        f"[green]AML auto-burn card composed:[/green] {result['output']} "
        f"({result['image_bytes']} bytes, sha256 {result['image_sha256'][:16]}…)"
    )
    console.print(f"  verification: {result['verification']['state']} ({len(result['verification']['members'])} members)")
    console.print(f"  sidecar manifest: {result['sidecar']}", markup=False)
    if not plan["post_install_payload"]["requested"]:
        readback = shlex.join([
            "dcent", "recovery", "amlogic-stock-card-readback", str(Path(result["output"]).absolute()),
            "--board-target", target_spec.canonical, "--stock-archive", str(archive.absolute()),
            "--expected-image-sha256", result["image_sha256"],
        ])
        console.print("  Keep the original receipt separately. Update the image and ZIP paths after transfer.")
        console.print(f"  {readback}", markup=False, soft_wrap=True)
    if result["burn_effects"]["automatic_reboot"]:
        console.print("  [yellow]Original vendor recipe: FULL FLASH ERASE and AUTOMATIC REBOOT[/yellow]")
    console.print(
        "  next: [yellow]dcent sdcard write " + result['output'] +
        " --device <sd-device> --expected-sha256 " + result['image_sha256'] +
        "[/yellow] then insert + power through the stock SD-recovery entry "
        "(the burn is the gated operator act)."
    )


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
                    state="experimental-media-written-full-readback-verified",
                    success=True,
                    block_device_write="complete-full-readback-verified",
                    device_contact="removable-media-only",
                    message=(
                        "Experimental DCENT Xilinx image written with full-image "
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
    if build_args[:1] == ["--"]:
        build_args = build_args[1:]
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
    selected_root = getattr(args, "am2_repo_root", None)
    root_options = {} if selected_root is None else {
        "repo_root": Path(selected_root).expanduser()
    }
    result = prepare_am2_external_media(
        board_target,
        execute=not dry_run,
        builder_inputs=builder_inputs,
        **root_options,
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
                        "media and full-image readback matched. This is not a "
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
    script = repo_root_from_here() / "projects" / "dcentos" / "scripts" / "build_sd_s19pro.sh"
    if not script.exists():
        if fmt == "json":
            print(json.dumps({"success": False, "error": f"AM2 SD builder not found: {script}"}, indent=2))
        else:
            console.print(f"[red]AM2 SD builder not found: {script}[/red]")
        return

    build_args = list(getattr(args, "build_args", []))
    unsafe = _reject_unsafe_build_arg(build_args)
    if unsafe:
        if fmt == "json":
            print(json.dumps({"success": False, "error": unsafe}, indent=2))
        else:
            console.print(f"[red]{unsafe}[/red]")
        return

    cmd = ["bash", str(script)] + build_args
    try:
        proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
    except OSError as e:
        if fmt == "json":
            print(json.dumps({"success": False, "error": f"Failed to launch AM2 SD builder: {e}"}, indent=2))
        else:
            console.print(f"[red]Failed to launch AM2 SD builder: {e}[/red]")
        return

    if proc.stdout and fmt != "json":
        console.print(proc.stdout.rstrip())
    if proc.returncode != 0:
        if fmt == "json":
            print(json.dumps({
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
        print(json.dumps({
            "success": True,
            "target": args.target,
            "artifact_dir": args.artifact_dir,
            "actions": {
                "runtime": {
                    "kind": "runtime",
                    "state": "available",
                    "guidance": "Boot from SD and validate runtime behavior without touching NAND.",
                    "command_display": f"dcent install {args.target} --runtime-only --runtime-binary <path/to/dcentrald>{runtime_cfg} --artifact-dir {args.artifact_dir}",
                    "argv": ["dcent", "install", args.target, "--runtime-only", "--runtime-binary", "<path/to/dcentrald>",
                             *(["--runtime-config", args.runtime_config] if args.runtime_config else []),
                             "--artifact-dir", args.artifact_dir],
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


def run_devices(args: argparse.Namespace) -> int:
    platform = detect_platform()
    wait = args.wait_for_card
    for_readback = getattr(args, "for_readback", False)
    devices = []
    state, summary = "unavailable", ""
    try:
        if wait is not None and not 1 <= wait <= 120:
            raise DeviceDiscoveryError("--wait-for-card requires 1–120 seconds.")
        baseline = discover_sdcard_devices(platform, read_only=for_readback)
        if wait is None:
            devices = baseline
            state = "observed"
            summary = "Local SD and USB candidates." if devices else "No local SD or USB candidates found."
        else:
            seen = {disk.device for disk in baseline}
            print("Insert the card now.", file=sys.stderr, flush=True)
            deadline = time.monotonic() + wait
            while (remaining := deadline - time.monotonic()) > 0:
                time.sleep(min(0.5, remaining))
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    current = discover_sdcard_devices(platform, timeout=min(15, remaining), read_only=for_readback)
                except DeviceDiscoveryTimeout:
                    if remaining <= 15:
                        break
                    raise
                devices = [disk for disk in current if disk.device not in seen]
                if devices:
                    break
            if devices:
                state = "media_added" if len(devices) == 1 else "multiple_media_added"
                summary = "New media observed. Confirm the intended card by its size and model."
            else:
                state, summary = "timed_out", "No new candidate appeared before the timeout."
    except DeviceDiscoveryError as exc:
        summary = str(exc)

    fmt = getattr(args, "output_format", "table")
    status = 2 if state == "unavailable" else 1 if state == "timed_out" else 0
    if fmt == "json":
        print(json.dumps({"state": state, "platform": platform, "write_authorized": False,
                          **({"selection_scope": "readback"} if for_readback else {}),
                          "devices": [asdict(disk) for disk in devices], "summary": summary}, indent=2))
    elif fmt == "csv":
        writer = csv.writer(sys.stdout)
        writer.writerow(["device", "size_bytes", "transport", "model"])
        for disk in devices:
            writer.writerow([disk.device, disk.size_bytes, disk.transport, disk.model])
        if status:
            print(summary, file=sys.stderr)
    else:
        console = Console()
        console.print(summary, markup=False)
        if devices:
            table = Table("Raw device", "Bytes", "Transport", "Model")
            for disk in devices:
                table.add_row(Text(disk.device), f"{disk.size_bytes:,}", Text(disk.transport), Text(disk.model))
            console.print(table)
            if for_readback:
                console.print("Pass the confirmed raw path as --device to the readback command for your model.",
                              markup=False)
            else:
                console.print("Use the confirmed raw path with sdcard write --device.", markup=False)
    return status


def _review_classic_stock_args(stock_evidence: Path | None, stock_bmu: Path | None) -> dict:
    from .controlboard_route import review_classic_stock_source

    if stock_evidence is None or stock_bmu is None:
        raise ValueError("Supply --stock-evidence and --stock-bmu together.")
    return review_classic_stock_source(stock_evidence.expanduser(), stock_bmu.expanduser())


def run_verify_card(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.sdcard_writer import verify_classic_card

    stock_evidence = getattr(args, "stock_evidence", None)
    stock_bmu = getattr(args, "stock_bmu", None)
    stock_preflight = None
    try:
        if stock_evidence is not None or stock_bmu is not None:
            stock_preflight = {"status": "refused"}
            stock_preflight = _review_classic_stock_args(stock_evidence, stock_bmu)
        result = verify_classic_card(args.release.expanduser(), args.device)
    except (OSError, ValueError, DeviceDiscoveryError) as error:
        result = {
            "state": "card_readback_refused", "success": False, "proof_scope": "no_complete_readback",
            "device": args.device, "error": str(error),
        }
        if isinstance(error, DeviceSelectionError):
            result["reason"] = error.reason
    report = {**result, "writes_performed": False, "physical_boot_witnessed": False}
    if stock_preflight is not None:
        report["stock_preflight"] = stock_preflight
        if report["success"]:
            report["proof_scope"] = "signed_stock_classic_full_image_readback"

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        print(json.dumps(report, indent=2))
    elif fmt == "csv":
        fields = [
            "state", "success", "proof_scope", "device", "board_target", "version", "bytes_read", "sha256_source",
            "sha256_readback", "writes_performed", "physical_boot_witnessed", "reason", "error",
        ]
        row = report.copy()
        if stock_preflight is not None:
            fields.extend(("stock_preflight_status", "hashboard", "stock_merge_sha256", "controller_evidence_sha256"))
            row.update(stock_preflight_status=stock_preflight["status"],
                       hashboard=stock_preflight.get("identity", {}).get("hashboard"),
                       stock_merge_sha256=stock_preflight.get("stock_merge_sha256"),
                       controller_evidence_sha256=stock_preflight.get("controller_evidence_sha256"))
        writer = csv.DictWriter(sys.stdout, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerow(row)
    elif report["success"]:
        console = Console()
        console.print(f"Verified {report['bytes_read']:,} bytes on {report['device']} against Classic {report['version']}.", markup=False)
        if stock_preflight is not None:
            member = stock_preflight["selected_inner_bmu"]
            console.print(f"Stock profile {stock_preflight['identity']['hashboard']} matched {member['variant']}.", markup=False)
        console.print(report["lifecycle"], markup=False)
    else:
        message = report.get("error") or "The card differs from the signed release. Prepare the card again before booting."
        Console(stderr=True).print(message, markup=False)
    return 0 if report["success"] else 2


SDCARD_WRITE_STATE_WRITE_OK = "write_ok"
SDCARD_WRITE_STATE_WRITE_FAILED = "write_failed"
SDCARD_WRITE_STATE_IMAGE_NOT_FOUND = "image_not_found"
SDCARD_WRITE_STATE_DEVICE_INVALID = "device_invalid"
SDCARD_WRITE_STATE_OVERSIZED_REFUSED = "oversized_device_refused"
SDCARD_WRITE_STATE_OS_DISK_REFUSED = "os_disk_refused"
SDCARD_WRITE_STATE_VERIFY_MISMATCH = "verify_mismatch"
SDCARD_WRITE_STATE_SIGNATURE_MISMATCH = "signature_mismatch"
SDCARD_WRITE_STATE_DRY_RUN_OK = "dry_run_ok"
SDCARD_WRITE_STATE_DEVICE_CHECK_REFUSED = "device_check_refused"
SDCARD_WRITE_STATE_STOCK_PREFLIGHT_REFUSED = "stock_preflight_refused"

SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_READBACK = "block_device_write_and_readback_sample"
SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_FULL_READBACK = "block_device_write_and_full_image_readback"
SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_NO_VERIFY = "block_device_write_no_verify"
SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE = "local_artifact_unreadable"
SDCARD_WRITE_PROOF_LOCAL_PLAN_ONLY = "local_plan_only"
SDCARD_WRITE_PROOF_HOST_DEVICE_OBSERVED = "local_plan_and_host_disk_metadata"


def _write_next_action(state: str, result: WriteResult) -> str:
    if state == SDCARD_WRITE_STATE_DRY_RUN_OK:
        if result.stock_preflight is not None:
            return "Confirm the reported card details, then repeat the same command without --dry-run to write."
        if result.destination_check is not None:
            return "Confirm the reported card details, then repeat with --check-device and omit --dry-run to write."
        return (
            "Confirm the raw removable SD device in the OS disk manager, then "
            "rerun without --dry-run only when the device is correct."
        )
    if state == SDCARD_WRITE_STATE_WRITE_OK:
        if result.source_release is not None:
            return "Full-image readback matched. Keep the write manifest and use the Classic resident recovery/update SD entry."
        if result.sha256_match is None:
            return (
                "Write completed without readback verification; boot only in "
                "a controlled lab and preserve the write manifest."
            )
        readback = "Full-image readback" if full_image_readback_verified(result) else "Readback sample"
        return (
            f"{readback} matched. Preserve the manifest and boot the SD "
            "card according to the board-specific jumper/boot guide."
        )
    if state == SDCARD_WRITE_STATE_IMAGE_NOT_FOUND:
        return "Build or locate the .img first; run `dcent sdcard build` or pass the full image path."
    if state == SDCARD_WRITE_STATE_DEVICE_INVALID:
        return (
            "Pass a raw block device such as \\\\.\\PhysicalDriveN, /dev/sdX, "
            "or /dev/rdiskN. Do not pass a mounted partition."
        )
    if state == SDCARD_WRITE_STATE_DEVICE_CHECK_REFUSED:
        if result.destination_check["state"] == "image_does_not_fit":
            return "Choose a card with enough capacity for the image and repeat the preview."
        return "Use `dcent sdcard devices` to confirm the current card and repeat the preview."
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
        if Path(result.image_path).suffix.lower() == ".zip":
            return "Check the configured release publisher and obtain the matching signed Classic release ZIP."
        return (
            "The source image did not match its trusted SHA256 (a "
            "<img>.sha256 sidecar or --expected-sha256). Re-download or "
            "rebuild the image, or correct the hash reference; no device "
            "was touched."
        )
    if state == SDCARD_WRITE_STATE_STOCK_PREFLIGHT_REFUSED:
        return "Review the stock controller observations and original Bitmain BMU before repeating the preview."
    return "Review errors, confirm image path and raw device, then rerun with --dry-run first."


def _classify_write_result(result: WriteResult) -> tuple[str, str]:
    """Map a WriteResult into (state, proof_scope) for the envelope."""
    if result.destination_check is not None:
        state = result.destination_check["state"]
        if state == "startup_disk":
            return SDCARD_WRITE_STATE_OS_DISK_REFUSED, SDCARD_WRITE_PROOF_HOST_DEVICE_OBSERVED
        if state == "oversized":
            return SDCARD_WRITE_STATE_OVERSIZED_REFUSED, SDCARD_WRITE_PROOF_HOST_DEVICE_OBSERVED
        if state == "inventory_unavailable":
            return SDCARD_WRITE_STATE_DEVICE_CHECK_REFUSED, SDCARD_WRITE_PROOF_LOCAL_PLAN_ONLY
        if state != "eligible":
            return SDCARD_WRITE_STATE_DEVICE_CHECK_REFUSED, SDCARD_WRITE_PROOF_HOST_DEVICE_OBSERVED
        if result.dry_run and result.success:
            return SDCARD_WRITE_STATE_DRY_RUN_OK, SDCARD_WRITE_PROOF_HOST_DEVICE_OBSERVED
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
    if "signature/hash verification failed" in err_blob or "classic release validation failed" in err_blob:
        return SDCARD_WRITE_STATE_SIGNATURE_MISMATCH, SDCARD_WRITE_PROOF_LOCAL_ARTIFACT_UNREADABLE
    readback_scope = (
        SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_FULL_READBACK
        if full_image_readback_verified(result) or (
            not result.success and result.verification_scope == "full_image_sha256"
            and result.sha256_readback is not None
        )
        else SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_AND_READBACK
    )
    if result.success:
        if result.sha256_match is None:
            return SDCARD_WRITE_STATE_WRITE_OK, SDCARD_WRITE_PROOF_BLOCK_DEVICE_WRITE_NO_VERIFY
        return SDCARD_WRITE_STATE_WRITE_OK, readback_scope
    if result.sha256_match is False:
        return SDCARD_WRITE_STATE_VERIFY_MISMATCH, readback_scope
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
        "sha256_readback": result.sha256_readback or "",
        "verification_scope": result.verification_scope,
        "sha256_readback_sample": result.sha256_readback_sample or "",
        "sha256_match": result.sha256_match,
        "dry_run": result.dry_run,
        "errors": list(result.errors),
        "next_action": _write_next_action(state, result),
    }
    detail_fields = ("source_release", "destination_check", "stock_preflight")
    for field in detail_fields:
        if (value := getattr(result, field)) is not None:
            row[field] = value
    if fmt == "json":
        envelope = {"result": row, "manifest": result.manifest}
        if result.plan:
            envelope["plan"] = result.plan
        print(json.dumps(envelope, indent=2, default=str))
        return
    if fmt == "csv":
        flat = dict(row)
        flat["errors"] = ";".join(row["errors"])
        for field in detail_fields:
            if field in row:
                flat[field] = json.dumps(row[field], sort_keys=True)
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
        f"[bold]SHA256 (readback):[/bold] {result.sha256_readback or result.sha256_readback_sample or '-'}\n"
        f"[bold]SHA256 match:[/bold] {result.sha256_match}\n"
        f"[bold]Next action:[/bold] {row['next_action']}\n"
    )
    if result.errors:
        summary += "\n[bold red]Errors:[/bold red]\n" + "\n".join(f"  - {escape(e)}" for e in result.errors)
    if result.source_release is not None:
        release = result.source_release
        summary += (f"\n[bold]Signed Classic release:[/bold] {release['version']} ({release['board_target']})"
                    f"\n[bold]SHA256 (archive):[/bold] {release['archive']['sha256']}")
    if result.stock_preflight is not None:
        stock = result.stock_preflight
        summary += f"\n[bold]Stock preflight:[/bold] {stock['status']}"
        if stock["status"] == "verified":
            summary += (f" ({escape(stock['identity']['hashboard'])})"
                        f"\n[bold]SHA256 (Bitmain BMU):[/bold] {stock['stock_merge_sha256']}")
    if result.destination_check is not None:
        summary += f"\n[bold]Destination check:[/bold] {result.destination_check['state']}"
        observed = result.destination_check.get("observed")
        if observed is not None:
            summary += (f"\n[bold]Observed media:[/bold] {escape(observed['device'])}, "
                        f"{observed['size_bytes']:,} bytes, {escape(observed['transport'])}")
            if observed["model"]:
                summary += f", {escape(observed['model'])}"
    console.print(Panel(summary, title=title, border_style=color))


def run_write(args: argparse.Namespace) -> int | None:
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
    check_device = bool(getattr(args, "check_device", False))
    expected_sha256 = getattr(args, "expected_sha256", None)

    stock_preflight = None
    stock_evidence = getattr(args, "stock_evidence", None)
    stock_bmu = getattr(args, "stock_bmu", None)
    if stock_evidence is not None or stock_bmu is not None:
        try:
            if (stock_evidence is not None and stock_bmu is not None
                    and (img_path.suffix.lower() != ".zip" or not verify)):
                raise ValueError("Stock preflight requires a signed Classic ZIP and full-image readback.")
            stock_preflight = _review_classic_stock_args(stock_evidence, stock_bmu)
        except (OSError, ValueError) as exc:
            result = WriteResult(
                success=False,
                bytes_written=0,
                sha256_match=None,
                duration_s=0.0,
                platform=detect_platform(plat),
                device=device,
                image_path=str(img_path),
                dry_run=dry_run,
                errors=[str(exc)],
                stock_preflight={"status": "refused"},
            )
            _print_write_envelope(console, fmt=fmt, result=result, state=SDCARD_WRITE_STATE_STOCK_PREFLIGHT_REFUSED,
                                  proof_scope=SDCARD_WRITE_PROOF_LOCAL_PLAN_ONLY)
            return 2
        check_device = True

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
            check_device=check_device,
            historical_recovery=bool(getattr(args, "historical_recovery", False)),
        )

    if progress_bar is not None:
        with progress_bar:
            result = asyncio.run(_run())
    else:
        result = asyncio.run(_run())

    result.stock_preflight = stock_preflight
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
    if check_device or img_path.suffix.lower() == ".zip":
        return 0 if result.success else 2
    return None


# ---------------------------------------------------------------------------
# sdcard install --from-vnish — offline VNish donor analysis/delegation
# ---------------------------------------------------------------------------


def _print_install_list(console: Console, fmt: str) -> None:
    from dcent_toolbox.core.sd_first_install import local_sd_input_routes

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
                "local_input_routes": [
                    {"board_target": target, "input": description}
                    for target, description in local_sd_input_routes().items()
                ],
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

    inputs = Table(title="Exact SD install command inputs")
    inputs.add_column("Board target", style="cyan", no_wrap=True)
    inputs.add_column("Input to validate")
    for target, description in local_sd_input_routes().items():
        inputs.add_row(target, description)
    console.print(inputs)
    console.print(
        "Check an input with `dcent sdcard install --board-target TARGET --payload PATH --dry-run`.",
        soft_wrap=True,
    )
    console.print("See `dcent sdcard matrix` for board readiness and recovery commands.")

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
        "\n[dim]Donor splicing is unavailable here for Amlogic, CV1835 and legacy images. "
        "Use `dcent board-advisor` to inspect separate exact-board installation/recovery routes. See "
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
    proof_scope = result.get("proof_scope")
    title, note = {
        "local_artifact_only": (
            "SD Artifact Analysis", "Analysis-only output is not installable or bootable media.",
        ),
        "s21_management_media_local_verification": (
            "S21 Management Image Verification", "Resident SD boot qualification is pending for the exact S21 controller.",
        ),
        "s21_configured_management_media_local_verification": (
            "S21 Configured Image Verification", "Keep the matching signed base with the configured image.",
        ),
        "signed_whole_card_and_exact_resident_recovery_contract": (
            "Classic S19j Pro Image Verification", "Physical SD boot qualification is pending for the exact Classic controller.",
        ),
        "bcb100_diagnostic_media_local_verification": (
            "BCB100 Diagnostic Image Preparation", "Model-qualified diagnostic media. Physical SD boot qualification is pending.",
        ),
        "bmm_diagnostic_media_local_verification": (
            "Mini Miner Diagnostic Image Preparation", "Model-qualified diagnostic media. Physical SD boot qualification is pending.",
        ),
        "bbctrl_signed_ram_recovery_local_verification": (
            "BBCtrl Signed RAM Recovery", "Physical SD boot qualification is pending for the exact BBCtrl controller.",
        ),
        "authenticated_vendor_build_inputs_only": (
            "SD Artifact Analysis", "Use the authenticated stock inputs with the matching first-party runtime model.",
        ),
    }.get(proof_scope, (
        "SD-First DCENT_OS Install",
        "SD-first boot is non-destructive to NAND; a written card is NOT proof of boot.",
    ))
    title = f"[bold]{title}[/bold] ({result.get('board_target', '')} -> {result.get('resolved_sku', '')})"
    support_label = ("Physical write admitted" if proof_scope in {
        "s21_management_media_local_verification", "s21_configured_management_media_local_verification",
        "signed_whole_card_and_exact_resident_recovery_contract", "bcb100_diagnostic_media_local_verification",
        "bmm_diagnostic_media_local_verification",
        "bbctrl_signed_ram_recovery_local_verification",
        "authenticated_vendor_build_inputs_only",
    } else "Supported")
    body = (
        f"[bold]State:[/bold] {state}\n"
        f"[bold]Family:[/bold] {result.get('family', '')}\n"
        f"[bold]{support_label}:[/bold] {result.get('supported')}\n"
        f"[bold]Proof scope:[/bold] {result.get('proof_scope', '')}\n"
        f"[bold]Build outcome:[/bold] {result.get('build_outcome', '')}\n"
        f"[bold]Write outcome:[/bold] {result.get('write_outcome', '')}\n"
        f"[bold]Device contact:[/bold] {result.get('device_contact', '')}\n"
    )
    if result.get("risk_warning"):
        body += f"Risk warning: {result['risk_warning']}\n"
    if result.get("output_image_path"):
        body += f"[bold]Output:[/bold] {result['output_image_path']}\n"
    if proof_scope in ("bbctrl_signed_ram_recovery_local_verification", "bbctrl_development_media_local_verification"):
        digest = (result.get("build_plan") or {}).get("image_sha256")
        if digest:
            body += f"[bold]Image SHA-256[/bold]\n{digest}\n"
    if result.get("device"):
        body += f"[bold]Device:[/bold] {result['device']}\n"
    body += f"\n{result.get('message', '')}\n"
    if result.get("next_step"):
        body += f"\n[bold]Next step:[/bold] {result['next_step']}\n"
    body += f"\n[dim]{note}[/dim]"
    console.print(Panel(body, title=title, border_style=border))


def run_install(args: argparse.Namespace) -> int | None:
    from dcent_toolbox.core.beta_enrollment import apply_enrollment
    apply_enrollment(args)
    console = Console()
    fmt = getattr(args, "output_format", "table")

    signed_base = getattr(args, "signed_base", None)
    resume = getattr(args, "resume", False)
    expected_image_sha256 = getattr(args, "expected_image_sha256", None)
    if getattr(args, "from_vnish_list", False) and signed_base is None:
        if resume or expected_image_sha256 is not None:
            result = {"sd_first_state": "payload_invalid", "device_contact": "none",
                      "message": "Use --resume with an exact BBCtrl image and its existing output directory."}
            _print_sd_first_envelope(console, fmt=fmt, result=result)
            return 1
        _print_install_list(console, fmt)
        return

    # ── SD-first executor: board-target driven build -> write chain ─────────
    board_target = getattr(args, "board_target", None)
    if board_target or signed_base is not None or resume or expected_image_sha256 is not None:
        from dcent_toolbox.core.sd_first_install import SdFirstState, plan_sd_first_install

        payload = getattr(args, "payload", None)
        output = getattr(args, "output", None)
        device = getattr(args, "sd_device", None)
        try:
            from dcent_toolbox.core.b6_signed_profile import TRIAL_CHANNELS
            from dcent_toolbox.core.b6_trial_media import warning as b6_trial_warning
        except ImportError:
            TRIAL_CHANNELS = ()
            b6_trial_warning = None
        trial_channel = getattr(args, "release_channel", "beta")
        if b6_trial_warning is not None and trial_channel in TRIAL_CHANNELS:
            print(b6_trial_warning(board_target or "", trial_channel), file=sys.stderr, flush=True)
        result = plan_sd_first_install(
            board_target or "",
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
            accept_trial_risk=bool(getattr(args, "accept_risk", False)),
            trial_selector=getattr(args, "hashboard_selector", None),
            historical_recovery=bool(getattr(args, "historical_recovery", False)),
            s21_signed_base=Path(signed_base) if signed_base is not None else None,
            resume=resume,
            expected_image_sha256=expected_image_sha256,
            donor_boot_bin=(
                Path(getattr(args, "donor_boot_bin"))
                if getattr(args, "donor_boot_bin", None)
                else None
            ),
        )
        _print_sd_first_envelope(console, fmt=fmt, result=result)
        # Keep local artifact success distinct from install/boot authority.
        # Unknown terminal states must also fail automation closed.
        return 0 if result.get("sd_first_state") in (
            SdFirstState.DRY_RUN_READY,
            SdFirstState.IMAGE_BUILT,
            SdFirstState.MEDIA_WRITTEN,
            SdFirstState.ARTIFACT_PLAN_READY,
            SdFirstState.ARTIFACT_BUILT_UNVERIFIED,
            SdFirstState.VENDOR_INPUTS_VERIFIED,
            SdFirstState.VENDOR_INPUTS_EXPORTED,
        ) else 1

    sku = getattr(args, "from_vnish_sku", None)
    if not sku:
        message = (
            "Use --board-target TARGET with a local input, or --from-vnish SKU for donor analysis. "
            "Run dcent sdcard install --list to see the available inputs."
        )
        if fmt == "json":
            print(json.dumps({"result": {
                "outcome": "no_sku_specified",
                "message": message,
            }}, indent=2))
            return
        console.print(message)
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
