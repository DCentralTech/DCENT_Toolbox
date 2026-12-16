# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""package command - local firmware package inspection."""

from __future__ import annotations

import argparse
import csv
from dataclasses import asdict
import hashlib
import io
import json
import re
import sys
import tarfile
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.artifact_contract import (
    ArtifactContract,
    ArtifactInspectionError,
    SYSUPGRADE_AUTHORITY_PROFILE,
    UnreadableArtifactArchiveError,
    inspect_archive_contract,
    inspect_archive_contract_bytes,
    inspect_directory_contract,
    install_rejection,
    parse_manifest_json,
)
from dcent_toolbox.core.am2_vendor_capsule import (
    Am2CapsuleError,
    analyze_am2_vendor_capsule,
)
from dcent_toolbox.core.am1_sibling_sd_evidence import (
    AM1_SIBLING_TARGETS,
    Am1SiblingEvidenceError,
    analyze_am1_sibling_sd_bundle,
)
from dcent_toolbox.core.bcb100_external_media_evidence import (
    Bcb100EvidenceError,
    analyze_bcb100_held_corpus,
    write_bcb100_evidence_report,
)
from dcent_toolbox.core.bmm_boot_inputs import BMM_BOOT_TARGETS, process_bmm_boot_inputs
from dcent_toolbox.core.zynq_stock_boot_inputs import BootInputExportError
from dcent_toolbox.core.cv1835_bcb100_variant_evidence import analyze_cv1835_bcb100_variant_evidence
from dcent_toolbox.core.am3_bb_install_evidence import (
    AM3_BB_EVIDENCE_TARGETS,
    Am3BbEvidenceError,
    analyze_am3_bb_install_evidence,
    list_am3_bb_install_evidence_profiles,
    materialize_am3_bb_vendor_sd_image,
    write_am3_bb_install_evidence_report,
)
from dcent_toolbox.core.epic_umcos_beagleboard_package import (
    EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE,
    EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE,
    EpicUmcosBeagleboardNandAnalysis,
    EpicUmcosPackageError,
    analyze_epic_umcos_beagleboard_package,
)
from dcent_toolbox.core.epic_powerplay_swu_package import PowerplaySwuError
from dcent_toolbox.core.epic_umcos_xilinx_package import (
    COMPATIBILITY as EPIC_XILINX_COMPATIBILITY,
    analyze_epic_umcos_xilinx_package,
)
from dcent_toolbox.core.fit_image import FitImageError
from dcent_toolbox.core.firmware_validator import (
    SHA256_HEX_RE,
    candidate_dcentaxe_manifest_path,
    validate_dcentaxe_package_proof,
)
from dcent_toolbox.core.install_package import read_published_sysupgrade_pair, verify_detached_release_signature
from dcent_toolbox.core.published_sysupgrade import (
    published_sysupgrade_target,
    select_published_sysupgrade_pair,
)

DEVICE_CONTACT = "none"
INSPECTION_SCOPE = "local_artifact_only"
PROOF_LADDER_STATE = "local_artifact_only"

_EPIC_BEAGLEBOARD_PROFILES = {
    "v1.22.0": EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.evidence_target,
    "v1.28.4": EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE.evidence_target,
}


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "package",
        help="Inspect local firmware package metadata only; no scan, upload, or device contact",
    )
    sub = p.add_subparsers(dest="package_action", help="Package action")
    from dcent_toolbox.cli.commands import cv_minerfs_startup
    cv_minerfs_startup.register(sub)

    classic = sub.add_parser(
        "classic-candidate", help="Inspect or stage a local Classic AML candidate and its original recovery artifact",
        epilog="Support DCENT_: https://d-central.tech/fund/",
    )
    classic_sub = classic.add_subparsers(dest="classic_action", required=True)
    for action in ("inspect", "prepare", "update", "recovery"):
        action_p = classic_sub.add_parser(action, help=action.capitalize() + " local regular files only")
        action_p.add_argument("path", type=Path, help="Candidate TAR, or committed update directory for recovery")
        if action != "inspect":
            action_p.add_argument("--output", required=True, type=Path,
                                  help="New host directory (prepare/update) or file (recovery)")
        if action == "update":
            action_p.add_argument("--original", required=True, type=Path)
            action_p.add_argument("--expected-original-sha256", required=True)
        action_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
        action_p.set_defaults(func=run_classic_candidate)

    nopic = sub.add_parser(
        "nopic-candidate", help="Inspect or stage exact A126/Plus120 local candidate and recovery files",
        epilog="Support DCENT_: https://d-central.tech/fund/",
    )
    nopic_sub = nopic.add_subparsers(dest="nopic_action", required=True)
    for action in ("inspect", "prepare", "update", "recovery", "recover-original"):
        action_p = nopic_sub.add_parser(action, help=action.capitalize() + " local regular files only")
        path_help = {"recovery": "Committed update directory", "recover-original": "Retained original TAR"}
        action_p.add_argument("path", type=Path, help=path_help.get(action, "Candidate TAR or published release directory"))
        action_p.add_argument("--target", choices=("am3-s19jproa", "am3-s19jproplus"), required=True)
        if action != "inspect":
            action_p.add_argument("--output", required=True, type=Path,
                                  help="New host directory (prepare/update) or file (recovery)")
        if action == "update":
            action_p.add_argument("--original", required=True, type=Path)
            action_p.add_argument("--expected-original-sha256", required=True)
        if action == "recover-original":
            action_p.add_argument("--expected-original-sha256", required=True,
                                  help="The full SHA-256 recorded independently for this signed original")
        action_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
        action_p.set_defaults(func=run_nopic_candidate)

    from dcent_toolbox.core.nopic_operator_config import MODELS as nopic_config_models

    nopic_config = sub.add_parser("nopic-config", help="Verify or recover A126/Plus120 operator settings")
    nopic_config_sub = nopic_config.add_subparsers(dest="nopic_config_action", required=True)
    for action in ("inspect", "export"):
        action_p = nopic_config_sub.add_parser(action, help=action.capitalize() + " a local configuration capture")
        action_p.add_argument("path", type=Path, help="Ordinary file captured from /data/dcentrald.toml")
        action_p.add_argument("--runtime", required=True, type=Path, help="Independently trusted signed NoPIC runtime TAR")
        action_p.add_argument("--target", choices=tuple(nopic_config_models), required=True)
        action_p.add_argument("--expected-config-sha256", required=True, help="SHA-256 saved at configuration capture")
        if action == "export":
            action_p.add_argument("--output", required=True, type=Path, help="New private local TOML file")
        action_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
        action_p.set_defaults(func=run_nopic_config)
    nvdata = nopic_config_sub.add_parser("recover-ubi", help="Recover a saved NoPIC nvdata image in an isolated Linux guest")
    nvdata.add_argument("path", type=Path, help="Complete 185 MiB ordinary nvdata image without NAND OOB bytes")
    nvdata.add_argument("--runtime", required=True, type=Path, help="Independently trusted signed NoPIC runtime TAR")
    nvdata.add_argument("--target", choices=tuple(nopic_config_models), required=True)
    nvdata.add_argument("--expected-image-sha256", required=True, help="SHA-256 recorded when nvdata was captured")
    nvdata.add_argument("--guest-kernel", required=True, type=Path, help="Trusted local x86-64 Linux kernel file for QEMU")
    nvdata.add_argument("--kernel-release", required=True, help="Matching release installed under /lib/modules")
    nvdata.add_argument("--output", type=Path, help="New private TOML file. Omit for receipt-only inspection")
    nvdata.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
    nvdata.set_defaults(func=run_nopic_config)

    nopic_loader = sub.add_parser(
        "nopic-loader", help="Inspect, prepare or recover exact NoPIC loader files on this host",
        epilog="Support DCENT_: https://d-central.tech/fund/",
    )
    loader_sub = nopic_loader.add_subparsers(dest="nopic_loader_action", required=True)
    for action in ("inspect", "inspect-transaction", "prepare-host", "update", "recovery"):
        action_p = loader_sub.add_parser(action, help=action.capitalize() + " local regular files only")
        action_p.add_argument("path", type=Path, help="Seven-file loader directory or committed host transaction")
        action_p.add_argument("--target", choices=("am3-s19jproa", "am3-s19jproplus"), required=True)
        if action not in ("inspect", "inspect-transaction"):
            action_p.add_argument("--output", required=True, type=Path, help="New host directory")
        if action == "update":
            action_p.add_argument("--original", required=True, type=Path)
        if action in ("update", "recovery"):
            action_p.add_argument("--expected-original-sha256", required=action == "update")
        action_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
        action_p.set_defaults(func=run_nopic_loader)

    classic_loader = sub.add_parser(
        "classic-loader", help="Inspect, prepare or recover exact Classic AML loader files on this host",
        epilog="Support DCENT_: https://d-central.tech/fund/",
    )
    loader_sub = classic_loader.add_subparsers(dest="classic_loader_action", required=True)
    for action in ("inspect", "inspect-transaction", "prepare-host", "update", "recovery"):
        action_p = loader_sub.add_parser(action, help=action.capitalize() + " local regular files only")
        action_p.add_argument("path", type=Path, help="Seven-file Classic loader directory or committed host transaction")
        action_p.add_argument("--target", choices=("am3-s19jpro-aml",), required=True)
        if action not in ("inspect", "inspect-transaction"):
            action_p.add_argument("--output", required=True, type=Path, help="New host directory")
        if action == "update":
            action_p.add_argument("--original", required=True, type=Path)
        if action in ("update", "recovery"):
            action_p.add_argument("--expected-original-sha256", required=action == "update")
        action_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
        action_p.set_defaults(func=run_classic_loader)

    inspect_p = sub.add_parser(
        "inspect",
        help="Inspect local DCENT_axe package or typed DCENT_OS artifact; no device contact",
        description=(
            "Inspect a local firmware package without contacting a miner. "
            "DCENT_axe inspection checks companion manifest/payload files, factory flash map, and OTA slot metadata. "
            "DCENT_OS inspection checks sysupgrade tar metadata, payload hashes, and signature state. "
            "Typed offline-analysis artifacts are reported as explicitly non-installable; their payload digests and signature trust are not inferred. "
            "This does not prove live miner health, inactive-slot capacity, boot success, or rollback. "
            "It reports only the first proof-ladder rung: local_artifact_only."
        ),
    )
    inspect_p.add_argument(
        "path",
        help="Local DCENT_axe package or typed DCENT_OS artifact. Published TARs require their adjacent .tar.sig.",
    )
    inspect_p.add_argument("--release-board-target", metavar="BOARD",
                           help="Select one exact published sysupgrade archive from a release folder or require that board for a published file")
    inspect_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    inspect_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    inspect_p.set_defaults(func=run_inspect)

    stage_p = sub.add_parser(
        "stage-published", help="Stage, resume, and read back an exact signed release TAR pair",
    )
    stage_p.add_argument(
        "path", type=Path,
        help="Published TAR, release directory, or a ZIP containing one published TAR and its matching detached signature",
    )
    stage_p.add_argument("--release-board-target", required=True, metavar="BOARD", help="Exact signed package board")
    stage_p.add_argument("--output", required=True, type=Path, help="Ordinary host directory, new unless resuming")
    stage_p.add_argument("--resume", action="store_true", help="Complete a verified prefix in an existing staging directory")
    stage_p.add_argument(
        "--expected-archive-sha256",
        help="Independently recorded published TAR digest, required with --resume for loose and ZIP inputs",
    )
    stage_p.add_argument("--repair-transfer", action="store_true",
                         help="With --resume, repair a verified transfer that arrived before its complete detached signature")
    stage_p.set_defaults(func=run_stage_published)

    ready_p = sub.add_parser(
        "readiness",
        help="Report one-file packaging readiness; never invents a download URL",
        description=(
            "Inspect the one-file PyInstaller spec, fund link, and advertised "
            "download claims. Never fetches, never contacts a miner, and never "
            "accepts --yes. No published Windows/macOS/Linux download exists."
        ),
    )
    ready_p.add_argument(
        "--binary",
        metavar="PATH",
        default=None,
        help="Optional local one-file candidate to size-check (not a publication proof)",
    )
    ready_p.add_argument(
        "--url",
        default=None,
        help="Optional operator download URL. Recorded and refused; never fetched.",
    )
    ready_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    ready_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    ready_p.set_defaults(func=run_readiness)

    am2_p = sub.add_parser(
        "am2-capsule",
        help="Verify and describe a local AM2/Xilinx vendor capsule; never execute it",
        description=(
            "Analyze a local S17/T17/S19-family AM2 vendor update envelope, "
            "signature chain, checksums, and exact evidence-backed writer semantics. "
            "The command is read-only and never authorizes DCENT_OS installation."
        ),
    )
    am2_p.add_argument("path", help="Local vendor capsule tar or tar.gz")
    am2_p.add_argument(
        "--trusted-root",
        metavar="PEM",
        help="Explicit vendor RSA trust-root PEM; never auto-discovered",
    )
    am2_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    am2_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    am2_p.set_defaults(func=run_am2_capsule)

    am1_p = sub.add_parser(
        "am1-sibling-evidence",
        help="Inventory S11/S15/T15 SD evidence without granting build/write authority",
        description=(
            "Report held gaps or validate one local, manifest-bound AM1 sibling boot "
            "bundle. This is a read-only evidence preflight: even a complete candidate "
            "does not authorize an SD builder or block-device write."
        ),
    )
    am1_p.add_argument("target", choices=sorted(AM1_SIBLING_TARGETS))
    am1_p.add_argument("--bundle", type=Path, help="Local directory containing am1-sd-evidence.json")
    am1_p.add_argument(
        "--control-board-id",
        help="Exact observed controller variant (required to distinguish S11 variants)",
    )
    am1_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    am1_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    am1_p.set_defaults(func=run_am1_sibling_evidence)

    bcb100_p = sub.add_parser(
        "bcb100-evidence",
        help="Inventory held BCB100 SD/eMMC boot evidence; never build or write media",
        description=(
            "Validate the already-held BCB100 open-hardware and BOS build-selector "
            "sources, optionally inspect the published Braiins 26.04 eMMC package, and consume "
            "the independent external-media policy. No device or network contact is made."
        ),
    )
    bcb100_p.add_argument(
        "--braiins-emmc",
        type=Path,
        help="Local Braiins 26.04 BCB100 eMMC tar matching the published SHA-256",
    )
    bcb100_p.add_argument(
        "--corpus-root",
        type=Path,
        required=True,
        help="Local DCENT Projects workspace containing research/repos",
    )
    bcb100_p.add_argument(
        "--output",
        type=Path,
        help="Create a new local JSON report; existing, linked, or aliased paths are refused",
    )
    bcb100_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    bcb100_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    bcb100_p.set_defaults(func=run_bcb100_evidence)

    bmm_p = sub.add_parser(
        "bmm-boot-inputs",
        help="Inspect or export published BMM 100/101 boot components for local development",
    )
    bmm_p.add_argument("target", choices=BMM_BOOT_TARGETS)
    bmm_p.add_argument("action", choices=("inspect", "export", "verify", "resume"))
    bmm_p.add_argument("--stock-archive", type=Path, required=True, help="Local published Braiins eMMC tar")
    bmm_p.add_argument("--directory", type=Path, help="Ordinary export directory for export, verify or resume")
    bmm_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS)
    bmm_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS)
    bmm_p.set_defaults(func=run_bmm_boot_inputs)

    cv_variants_p = sub.add_parser(
        "cv1835-variant-evidence",
        help="Inventory held S19k Pro/S19 XP/T19/T21/S21 CV1835 evidence",
        description=(
            "Verify exact held CV1835 runtime overlays and eMMC recovery components, "
            "plus BCB100's declared hardware scope. This is host-only evidence "
            "analysis and never authorizes installation, recovery writes, or raw eMMC."
        ),
    )
    cv_variants_p.add_argument(
        "--corpus-root",
        type=Path,
        help="DCENT Projects workspace containing the held firmware corpus. Defaults to a detected checkout.",
    )
    cv_variants_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    cv_variants_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    cv_variants_p.set_defaults(func=run_cv1835_variant_evidence)

    am3_bb_p = sub.add_parser(
        "am3-bb-evidence",
        help="Verify exact held BeagleBone vendor SD/recovery evidence; never install",
        description=(
            "List or verify exact held S19-88, S19j, and S19j Pro BeagleBone "
            "vendor SD/recovery artifacts. An explicitly acknowledged output may "
            "materialize one exact vendor image as a new regular host file. The "
            "command never contacts a miner, opens a block device, or grants "
            "DCENT_OS external-media or persistent-install authority."
        ),
    )
    am3_bb_p.add_argument(
        "target",
        nargs="?",
        choices=AM3_BB_EVIDENCE_TARGETS,
        help="Exact BeagleBone evidence target; required unless --list is used",
    )
    am3_bb_p.add_argument(
        "--list",
        dest="list_profiles",
        action="store_true",
        help="List pinned profiles only; do not open the corpus",
    )
    am3_bb_p.add_argument(
        "--corpus-root",
        type=Path,
        help="DCENT Projects workspace containing the held firmware corpus. Defaults to a detected checkout.",
    )
    am3_output = am3_bb_p.add_mutually_exclusive_group()
    am3_output.add_argument(
        "--output",
        type=Path,
        help="Create one new evidence-report JSON; existing paths are refused",
    )
    am3_output.add_argument(
        "--vendor-image-output",
        type=Path,
        help="Create one exact vendor SD image as a regular host file only",
    )
    am3_bb_p.add_argument(
        "--accept-vendor-artifact",
        action="store_true",
        help=(
            "Acknowledge that --vendor-image-output contains vendor firmware, "
            "not DCENT_OS, and carries no device-write/install authority"
        ),
    )
    am3_bb_p.add_argument("--json", dest="output_format", action="store_const", const="json", default=argparse.SUPPRESS, help="Output as JSON")
    am3_bb_p.add_argument("--csv", dest="output_format", action="store_const", const="csv", default=argparse.SUPPRESS, help="Output as CSV")
    am3_bb_p.set_defaults(func=run_am3_bb_evidence)

    epic_bb = sub.add_parser(
        "epic-umcos-beagleboard",
        help="Check an exact ePIC stock BeagleBoard update archive on this host",
    )
    epic_inspect = epic_bb.add_subparsers(required=True).add_parser(
        "inspect", help="Verify a pinned ZIP and report its local artifact evidence",
    )
    epic_inspect.add_argument("path", type=Path, help="Local ePIC UMC OS release ZIP")
    epic_inspect.add_argument("--profile", required=True, choices=_EPIC_BEAGLEBOARD_PROFILES)
    epic_inspect.add_argument(
        "--json", dest="output_format", action="store_const", const="json",
        default=argparse.SUPPRESS, help="Output as JSON",
    )
    epic_inspect.set_defaults(func=run_epic_umcos_beagleboard)

    epic_xilinx = sub.add_parser(
        "epic-umcos-xilinx",
        help="Inspect the held ePIC stock Xilinx update ZIP and its FIT images",
    )
    xilinx_inspect = epic_xilinx.add_subparsers(required=True).add_parser("inspect")
    xilinx_inspect.add_argument("path", type=Path, help="Local ePIC UMC OS Xilinx release ZIP")
    xilinx_inspect.add_argument(
        "--json", dest="output_format", action="store_const", const="json",
        default=argparse.SUPPRESS, help="Output as JSON",
    )
    xilinx_inspect.set_defaults(func=run_epic_umcos_xilinx)

    p.set_defaults(func=lambda args: p.print_help())


def run_epic_umcos_xilinx(args: argparse.Namespace) -> int:
    result: dict[str, Any] = {
        "package_integrity_verified": False,
        "package_authenticity_verified": False,
        "live_mtd_mapping_verified": False,
        "device_contact": "none",
        "network_contact": "none",
        "device_write_authorized": False,
        "persistent_install_authorized": False,
    }
    try:
        analysis = analyze_epic_umcos_xilinx_package(args.path)
    except (PowerplaySwuError, FitImageError, OSError) as exc:
        result["error"] = str(exc)
    else:
        result.update(
            **asdict(analysis),
            package_integrity_verified=True,
            updater_hardware_compatibility=EPIC_XILINX_COMPATIBILITY,
        )
    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    else:
        console = Console(stderr="error" in result)
        if "error" in result:
            console.print(f"ePIC stock Xilinx inspection failed. {result['error']}", markup=False)
        else:
            console.print(f"ePIC stock Xilinx package integrity verified. ZIP SHA256 {result['source_sha256']}")
            for image in result["images"]:
                console.print(
                    f"{image['filename']}  {image['fit_bytes']:,} bytes  "
                    f"manifest destination {image['manifest_device']} + {image['manifest_offset']:#x}"
                )
    return 0 if result["package_integrity_verified"] else 2


def run_epic_umcos_beagleboard(args: argparse.Namespace) -> int:
    result: dict[str, Any] = {
        "profile": args.profile,
        "package_integrity_verified": False,
        "package_authenticity_verified": False,
        "device_contact": "none",
        "network_contact": "none",
        "persistent_install_authorized": False,
        "device_write_authorized": False,
    }
    try:
        analysis = analyze_epic_umcos_beagleboard_package(
            _EPIC_BEAGLEBOARD_PROFILES[args.profile], args.path,
        )
    except (EpicUmcosPackageError, OSError) as exc:
        result["error"] = str(exc)
    else:
        result.update(
            package_integrity_verified=analysis.package_integrity_verified,
            source_sha256=analysis.source_sha256,
            swu_sha256=analysis.zip_member.sha256,
            image_sha256=analysis.declared_image_sha256,
            updater_hardware_compatibility=analysis.hardware_compatibility,
        )
        if isinstance(analysis, EpicUmcosBeagleboardNandAnalysis):
            declaration = analysis.nand_declaration
            result["nand_declaration"] = {
                "profile_key": declaration.profile_key,
                "fdt_offset": analysis.fdt_offset,
                "fdt_bytes": declaration.dtb_bytes,
                "fdt_sha256": declaration.dtb_sha256,
                "partitions": [
                    {
                        "label": row.label,
                        "parent_relative_offset": row.parent_relative_offset,
                        "declared_bytes": row.declared_bytes,
                    }
                    for row in declaration.partitions
                ],
                "live_mtd_mapping_verified": declaration.authority.live_mtd_mapping,
            }

    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    else:
        console = Console(stderr="error" in result)
        if "error" in result:
            console.print(f"ePIC BeagleBoard {args.profile} inspection failed. {result['error']}", markup=False)
        else:
            console.print(f"ePIC BeagleBoard {args.profile} package integrity verified")
            console.print(f"ZIP SHA256  {result['source_sha256']}")
            if "nand_declaration" in result:
                partitions = len(result["nand_declaration"]["partitions"])
                console.print(f"Appended device tree declares {partitions} NAND partitions")
    return 0 if result["package_integrity_verified"] else 2


def run_classic_candidate(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.classic_aml_candidate import (
        BOUNDARIES, ClassicCandidateError, inspect_candidate, prepare_candidate, recover_candidate,
    )
    try:
        if args.classic_action == "inspect":
            result = inspect_candidate(args.path)
        elif args.classic_action == "recovery":
            result = recover_candidate(args.path, args.output)
        else:
            result = prepare_candidate(args.path, args.output,
                                       original=getattr(args, "original", None),
                                       expected_original_sha256=getattr(args, "expected_original_sha256", None))
    except (ClassicCandidateError, OSError, KeyError, TypeError) as error:
        result = {"status": "local_candidate_refused", "reason": str(error), **BOUNDARIES}
        code = 2
    else:
        code = 0
    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    else:
        Console().print(result["status"])
        if "reason" in result:
            Console().print(result["reason"])
        Console().print("Local files only. Boot entry validation and signed release admission remain pending.")
    return code


def run_nopic_candidate(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.nopic_aml_candidate import (
        BOUNDARIES, inspect_candidate, prepare_candidate, recover_candidate, recover_signed_original,
    )
    try:
        if args.nopic_action == "inspect":
            result = inspect_candidate(args.path, expected_target=args.target)
        elif args.nopic_action == "recovery":
            result = recover_candidate(args.path, args.output, expected_target=args.target)
        elif args.nopic_action == "recover-original":
            result = recover_signed_original(args.path, args.output, expected_target=args.target,
                                             expected_original_sha256=args.expected_original_sha256)
        else:
            result = prepare_candidate(args.path, args.output, expected_target=args.target,
                                       original=getattr(args, "original", None),
                                       expected_original_sha256=getattr(args, "expected_original_sha256", None))
    except (ValueError, OSError, KeyError, TypeError) as error:
        result = {"status": "local_nopic_candidate_refused", "reason": str(error), **BOUNDARIES}
        code = 2
    else:
        code = 0
    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    elif code:
        Console(stderr=True).print(result["status"] + ": " + result["reason"])
    else:
        Console().print(result["status"])
    return code


def run_nopic_config(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.nopic_operator_config import BOUNDARIES, inspect_operator_config

    try:
        if args.nopic_config_action == "recover-ubi":
            from dcent_toolbox.core.nopic_nvdata_recovery import recover_nvdata_config

            result = recover_nvdata_config(
                args.path, args.runtime, expected_target=args.target, expected_image_sha256=args.expected_image_sha256,
                guest_kernel=args.guest_kernel, kernel_release=args.kernel_release, output=args.output,
            )
        else:
            result = inspect_operator_config(args.path, args.runtime, expected_target=args.target,
                                             expected_config_sha256=args.expected_config_sha256,
                                             output=getattr(args, "output", None))
    except (ValueError, OSError) as error:
        result = {"status": "local_nopic_config_refused", "reason": str(error), **BOUNDARIES}
        code = 2
    else:
        code = 0
    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    elif code:
        Console(stderr=True).print(result["reason"], markup=False)
    else:
        console = Console()
        console.print(f"Verified {result['board_target']} configuration SHA-256 {result['config']['sha256']}")
        if "output" in result:
            console.print(f"Exported exact bytes to {result['output']}", markup=False)
    return code


def run_nopic_loader(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.nopic_aml_loader import (
        BOUNDARIES, inspect_package, inspect_transaction, prepare_host, recover_host,
    )
    try:
        if args.nopic_loader_action == "inspect":
            result = inspect_package(args.path, expected_target=args.target)
        elif args.nopic_loader_action == "inspect-transaction":
            result = inspect_transaction(args.path, expected_target=args.target)
        elif args.nopic_loader_action == "recovery":
            result = recover_host(args.path, args.output, expected_target=args.target,
                                  expected_original_sha256=getattr(args, "expected_original_sha256", None))
        else:
            result = prepare_host(args.path, args.output, expected_target=args.target,
                                  original=getattr(args, "original", None),
                                  expected_original_sha256=getattr(args, "expected_original_sha256", None))
    except (ValueError, OSError, KeyError, TypeError) as error:
        result = {"status": "local_nopic_loader_refused", "reason": str(error), **BOUNDARIES}
        code = 2
    else:
        code = 0
    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    elif code:
        Console(stderr=True).print(result["status"] + ": " + result["reason"])
    else:
        Console().print(result["status"])
    return code


def run_classic_loader(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.classic_aml_loader import (
        BOUNDARIES, inspect_package, inspect_transaction, prepare_host, recover_host,
    )
    try:
        if args.classic_loader_action == "inspect":
            result = inspect_package(args.path, expected_target=args.target)
        elif args.classic_loader_action == "inspect-transaction":
            result = inspect_transaction(args.path, expected_target=args.target)
        elif args.classic_loader_action == "recovery":
            result = recover_host(args.path, args.output, expected_target=args.target,
                                  expected_original_sha256=getattr(args, "expected_original_sha256", None))
        else:
            result = prepare_host(args.path, args.output, expected_target=args.target,
                                  original=getattr(args, "original", None),
                                  expected_original_sha256=getattr(args, "expected_original_sha256", None))
    except (ValueError, OSError, KeyError, TypeError) as error:
        result = {"status": "local_classic_loader_refused", "reason": str(error), **BOUNDARIES}
        code = 2
    else:
        code = 0
    if getattr(args, "output_format", "table") == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    elif code:
        Console(stderr=True).print(result["status"] + ": " + result["reason"])
    else:
        Console().print(result["status"])
    return code


def run_readiness(args: argparse.Namespace) -> int:
    """Plan-only one-file packaging status. No download, no --yes."""

    from dcent_toolbox.core.packaging_readiness import assess_packaging_readiness

    console = Console()
    fmt = getattr(args, "output_format", "table")
    binary = getattr(args, "binary", None)
    result = assess_packaging_readiness(
        advertised_download_url=getattr(args, "url", None),
        local_binary=Path(binary) if binary else None,
    )
    payload = result.to_dict()
    if fmt == "json":
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["field", "value"])
        for key, value in payload.items():
            writer.writerow([key, value])
        sys.stdout.write(buf.getvalue())
        return 0
    console.print(f"Status: {result.status}")
    console.print(result.reason)
    console.print(
        f"Python required: {result.python_runtime_required} · "
        f"customer downloadable: {result.customer_downloadable} · "
        f"url: {result.published_url or '(none)'}"
    )
    console.print(
        f"Spec ok: {result.spec_ok} · entry={result.entry_ok} "
        f"onefile={result.onefile_ok} hiddenimports={result.hiddenimports_ok} "
        f"fund={result.fund_link_ok}"
    )
    if result.next_action:
        console.print(f"Next: {result.next_action}")
    return 0


def run_inspect(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    release_board = getattr(args, "release_board_target", None)
    result = (inspect_package(Path(args.path), release_board_target=release_board)
              if release_board is not None else inspect_package(Path(args.path)))

    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2, default=str) + "\n")
        return

    if fmt == "csv":
        sys.stdout.write(_format_csv(result))
        return

    _print_table(console, result)


def run_am2_capsule(args: argparse.Namespace) -> int:
    """Render read-only AM2 vendor-capsule evidence."""

    try:
        result = analyze_am2_vendor_capsule(
            Path(args.path),
            trusted_root_pem=(
                Path(args.trusted_root) if getattr(args, "trusted_root", None) else None
            ),
        ).to_dict()
    except Am2CapsuleError as exc:
        result = {
            "vendor_capsule_contract_proven": False,
            "dcent_persistent_install_authorized": False,
            "execution_state": "not_started",
            "device_contact": "none",
            "proof_scope": "local-vendor-capsule-analysis",
            "blockers": [str(exc)],
        }

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2, default=str) + "\n")
    elif fmt == "csv":
        output = io.StringIO()
        fields = (
            "capsule_path",
            "envelope",
            "vendor_capsule_contract_proven",
            "dcent_persistent_install_authorized",
            "signer_chain_state",
            "payload_signature_state",
            "bootstrap_signature_state",
            "writer_profile",
            "device_contact",
            "execution_state",
            "blockers",
        )
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerow(
            {
                **{name: result.get(name, "") for name in fields},
                "blockers": "; ".join(result.get("blockers", [])),
            }
        )
        sys.stdout.write(output.getvalue())
    else:
        console = Console()
        proven = bool(result.get("vendor_capsule_contract_proven"))
        state = "verified" if proven else "refused"
        color = "green" if proven else "red"
        console.print(f"[{color}]AM2 vendor capsule: {state}[/{color}]")
        console.print(f"  envelope: {result.get('envelope', 'unknown')}")
        console.print(f"  writer: {result.get('writer_profile', 'unknown')}")
        console.print("  device contact: none")
        console.print("  DCENT persistent install authorized: false")
        for blocker in result.get("blockers", []):
            console.print(f"  [red]blocked:[/red] {blocker}")

    return 0 if result.get("vendor_capsule_contract_proven") else 2


def run_am1_sibling_evidence(args: argparse.Namespace) -> int:
    """Render a host-only AM1 sibling evidence inventory."""

    try:
        result = analyze_am1_sibling_sd_bundle(
            args.target,
            getattr(args, "bundle", None),
            control_board_id=getattr(args, "control_board_id", None),
        ).to_dict()
    except Am1SiblingEvidenceError as exc:
        result = {
            "board_target": args.target,
            "state": "evidence-refused",
            "builder_authorized": False,
            "block_device_write_authorized": False,
            "persistent_storage_write_authorized": False,
            "execution_state": "not_started",
            "device_contact": "none",
            "network_contact": "none",
            "proof_scope": "local-am1-sibling-evidence-preflight-only",
            "blockers": [str(exc)],
        }

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2, default=str) + "\n")
    elif fmt == "csv":
        sys.stdout.write(_format_csv(result))
    else:
        console = Console()
        console.print(f"AM1 sibling evidence: {result.get('state', 'unknown')}")
        console.print(f"  target: {result.get('board_target', args.target)}")
        console.print(f"  controller: {result.get('control_board_id', 'unresolved') or 'unresolved'}")
        console.print("  builder authorized: false")
        console.print("  block-device write authorized: false")
        for blocker in result.get("blockers", []):
            console.print(f"  [red]blocked:[/red] {blocker}")
        for gap in result.get("missing_evidence", []):
            console.print(f"  [yellow]gap:[/yellow] {gap}")
    return 2 if result.get("state") == "evidence-refused" else 0


def run_bcb100_evidence(args: argparse.Namespace) -> int:
    """Render the exact-target, host-only BCB100 evidence plan."""

    try:
        analysis = analyze_bcb100_held_corpus(
            args.corpus_root, braiins_emmc=getattr(args, "braiins_emmc", None)
        )
        if getattr(args, "output", None) is not None:
            write_bcb100_evidence_report(analysis, args.output)
        result = analysis.to_dict()
    except Bcb100EvidenceError as exc:
        result = {
            "board_target": "bcb100-s19jpro",
            "state": "evidence-refused",
            "proof_scope": "local-held-bcb100-source-inventory-only",
            "artifact_generation_authorized": False,
            "external_media_write_authorized": False,
            "persistent_storage_write_authorized": False,
            "raw_device_reachable": False,
            "execution_state": "not_started",
            "device_contact": "none",
            "network_contact": "none",
            "blockers": [str(exc)],
        }

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2, default=str) + "\n")
    elif fmt == "csv":
        sys.stdout.write(_format_csv(result))
    else:
        console = Console()
        console.print(f"BCB100 evidence: {result.get('state', 'unknown')}")
        console.print(f"  target: {result.get('board_target', 'bcb100-s19jpro')}")
        console.print("  artifact generation authorized: false")
        console.print("  external-media write authorized: false")
        console.print("  device contact: none")
        if release := result.get("braiins_emmc_package"):
            console.print(f"  matched eMMC release: {release['release']}")
            for revision, evidence in release["revisions"].items():
                board = evidence["fip_entries"]["hw-config"]["model"]
                console.print(f"  eMMC revision {revision} ({board})")
        for blocker in result.get("blockers", []):
            console.print(f"  [red]blocked:[/red] {blocker}")
        for gap in result.get("missing_evidence", []):
            console.print(f"  [yellow]gap:[/yellow] {gap}")
    return 2 if result.get("state") == "evidence-refused" else 0


def run_bmm_boot_inputs(args: argparse.Namespace) -> int:
    try:
        if (args.action == "inspect") != (args.directory is None):
            raise ValueError("Specify --directory for export, verify or resume only")
        result = process_bmm_boot_inputs(args.target, args.stock_archive, args.action, args.directory)
        code = 0
    except (OSError, ValueError) as exc:
        result = {
            "state": "bmm_stock_boot_inputs_refused",
            "board_target": args.target,
            "action": args.action,
            "error": str(exc),
            "output_created": isinstance(exc, BootInputExportError) and exc.output_created,
        }
        code = 2

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2) + "\n")
    elif fmt == "csv":
        sys.stdout.write(_format_csv(result))
    else:
        console = Console()
        if code:
            console.print(f"Mini Miner boot inputs refused: {result['error']}", markup=False)
        else:
            receipt = result["receipt"]
            console.print(f"{args.target} {receipt['package']['release']} boot inputs verified")
            if result["directory"] is not None:
                console.print(result["directory"], markup=False)
    return code


def _evidence_corpus_root(supplied: Path | None) -> Path:
    if supplied is not None:
        return supplied
    from dcent_toolbox.core.s19k_aml_first_install import find_workspace_root

    root = find_workspace_root()
    if root is None:
        raise ValueError("Specify --corpus-root for the DCENT Projects firmware corpus.")
    return root


def run_cv1835_variant_evidence(args: argparse.Namespace) -> int:
    """Render exact, host-only CV1835/BCB100 variant evidence."""

    try:
        result = analyze_cv1835_bcb100_variant_evidence(_evidence_corpus_root(args.corpus_root)).to_dict()
    except ValueError as exc:
        result = {
            "state": "evidence-refused",
            "proof_scope": "local-cv1835-bcb100-variant-evidence-only",
            "proof_ceiling": "no artifact identity established",
            "install_authorized": False,
            "recovery_write_authorized": False,
            "raw_device_reachable": False,
            "execution_state": "not_started",
            "device_contact": "none",
            "network_contact": "none",
            "blockers": [str(exc)],
        }

    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2, default=str) + "\n")
    elif fmt == "csv":
        sys.stdout.write(_format_csv(result))
    else:
        console = Console()
        console.print(f"CV1835/BCB100 variant evidence: {result.get('state', 'unknown')}")
        console.print("  device contact: none")
        console.print("  install authorized: false")
        console.print("  recovery write authorized: false")
        for row in result.get("model_coverage", []):
            console.print(
                f"  {row.get('model', 'unknown')}: "
                f"{row.get('cv1835_artifact_state', 'unknown')}"
            )
        for gap in result.get("global_gaps", []):
            console.print(f"  [yellow]gap:[/yellow] {gap}")
        for blocker in result.get("blockers", []):
            console.print(f"  [red]blocked:[/red] {blocker}")
    return 2 if result.get("state") == "evidence-refused" else 0


def run_am3_bb_evidence(args: argparse.Namespace) -> int:
    """Render exact AM3-BB evidence or materialize one host-only vendor image."""

    target = getattr(args, "target", None)
    list_profiles = bool(getattr(args, "list_profiles", False))
    if list_profiles:
        if (
            getattr(args, "output", None) is not None
            or getattr(args, "vendor_image_output", None) is not None
            or getattr(args, "accept_vendor_artifact", False)
        ):
            result = {
                "state": "evidence-refused",
                "route_kind": "evidence-analysis",
                "proof_ceiling": "profile inventory only",
                "device_contact_authorized": False,
                "network_contact_authorized": False,
                "block_device_write_authorized": False,
                "persistent_install_authorized": False,
                "device_contact": "none",
                "network_contact": "none",
                "blockers": [
                    "--list cannot be combined with output or acknowledgement options"
                ],
            }
            return _render_am3_bb_evidence(args, result, success=False)
        profiles = list(list_am3_bb_install_evidence_profiles())
        if target:
            profiles = [row for row in profiles if row["board_target"] == target]
        result: dict[str, Any] = {
            "kind": "am3_bb_evidence_profile_list",
            "state": "profile-inventory-only",
            "route_kind": "evidence-analysis",
            "profiles": profiles,
            "proof_ceiling": (
                "Pinned profile declarations only; no held source was opened and "
                "no vendor or DCENT_OS boot was proved."
            ),
            "proof_ladder_state": "local_artifact_only",
            "proof_scope": "local-am3-bb-profile-inventory-only",
            "device_contact_authorized": False,
            "network_contact_authorized": False,
            "block_device_write_authorized": False,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
        }
        return _render_am3_bb_evidence(args, result, success=True)

    if not target:
        result = {
            "state": "evidence-refused",
            "route_kind": "evidence-analysis",
            "proof_ceiling": "no exact target selected",
            "device_contact_authorized": False,
            "network_contact_authorized": False,
            "block_device_write_authorized": False,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
            "blockers": ["exact target is required unless --list is used"],
        }
        return _render_am3_bb_evidence(args, result, success=False)

    try:
        corpus_root = _evidence_corpus_root(args.corpus_root)
        analysis = analyze_am3_bb_install_evidence(
            corpus_root,
            board_target=target,
        )
        materialized = None
        if getattr(args, "vendor_image_output", None) is not None:
            materialized = materialize_am3_bb_vendor_sd_image(
                corpus_root,
                args.vendor_image_output,
                board_target=target,
                accept_vendor_artifact=bool(
                    getattr(args, "accept_vendor_artifact", False)
                ),
            )
        elif getattr(args, "accept_vendor_artifact", False):
            raise Am3BbEvidenceError(
                "--accept-vendor-artifact requires --vendor-image-output"
            )
        if getattr(args, "output", None) is not None:
            write_am3_bb_install_evidence_report(analysis, args.output)
        result = analysis.to_dict()
        result.update(
            {
                "route_kind": (
                    "vendor-host-artifact"
                    if materialized is not None
                    else "evidence-analysis"
                ),
                "dcent_route_kind": (
                    "external-removable-media"
                    if target == "am3-bb-s19jpro"
                    else "none"
                ),
                "vendor_host_artifact": materialized,
                "vendor_host_artifact_is_dcentos": False,
                "host_file_materialization_available": True,
                "proof_ladder_state": "local_artifact_only",
                "proof_scope": "local-am3-bb-evidence-analysis-only",
                "device_contact_authorized": False,
                "network_contact_authorized": False,
                "block_device_write_authorized": False,
                "analysis_is_not_dcent_install_authority": True,
            }
        )
    except ValueError as exc:
        result = {
            "board_target": target,
            "state": "evidence-refused",
            "route_kind": (
                "vendor-host-artifact"
                if getattr(args, "vendor_image_output", None) is not None
                else "evidence-analysis"
            ),
            "dcent_route_kind": (
                "external-removable-media"
                if target == "am3-bb-s19jpro"
                else "none"
            ),
            "proof_ceiling": "no exact held artifact identity established",
            "host_file_materialization_available": True,
            "proof_ladder_state": "local_artifact_only",
            "proof_scope": "local-am3-bb-evidence-analysis-only",
            "device_contact_authorized": False,
            "network_contact_authorized": False,
            "block_device_write_authorized": False,
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
            "blockers": [str(exc)],
        }
        return _render_am3_bb_evidence(args, result, success=False)
    return _render_am3_bb_evidence(args, result, success=True)


def _render_am3_bb_evidence(
    args: argparse.Namespace,
    result: dict[str, Any],
    *,
    success: bool,
) -> int:
    fmt = getattr(args, "output_format", "table")
    if fmt == "json":
        sys.stdout.write(json.dumps(result, indent=2, default=str) + "\n")
    elif fmt == "csv":
        output = io.StringIO()
        fields = (
            "board_target",
            "state",
            "route_kind",
            "dcent_route_kind",
            "proof_ceiling",
            "device_contact_authorized",
            "network_contact_authorized",
            "block_device_write_authorized",
            "persistent_install_authorized",
            "device_contact",
            "network_contact",
            "blockers",
        )
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        writer.writerow(
            {
                **{name: result.get(name, "") for name in fields},
                "blockers": "; ".join(result.get("blockers", [])),
            }
        )
        sys.stdout.write(output.getvalue())
    else:
        console = Console()
        console.print(f"AM3-BB evidence: {result.get('state', 'unknown')}")
        console.print(f"  target: {result.get('board_target', 'profile-list')}")
        console.print(f"  route kind: {result.get('route_kind', 'evidence-analysis')}")
        console.print(f"  proof ceiling: {result.get('proof_ceiling', 'unknown')}")
        console.print("  device contact authorized: false")
        console.print("  block-device write authorized: false")
        console.print("  persistent install authorized: false")
        for row in result.get("profiles", []):
            console.print(
                f"  {row.get('board_target')}: {row.get('route_kind')} "
                f"(DCENT route: {row.get('dcent_route_kind')})"
            )
        for blocker in result.get("blockers", []):
            console.print(f"  [red]blocked:[/red] {blocker}")
    return 0 if success else 2


def run_stage_published(args: argparse.Namespace) -> int:
    from dcent_toolbox.core.current_sd_copy import CopyError
    from dcent_toolbox.core.published_sysupgrade_stage import stage_published_sysupgrade

    try:
        result = stage_published_sysupgrade(args.path, args.output, board_target=args.release_board_target,
                                           resume=getattr(args, "resume", False),
                                           expected_archive_sha256=getattr(args, "expected_archive_sha256", None),
                                           repair_transfer=getattr(args, "repair_transfer", False))
    except CopyError as error:
        print(json.dumps({"state": "refused", "error": str(error), **error.outcome}, indent=2))
        return 2
    print(json.dumps(result, indent=2))
    return 0


def inspect_package(input_path: Path, *, release_board_target: str | None = None) -> dict[str, Any]:
    input_path = input_path.expanduser()
    if release_board_target is not None:
        try:
            input_path = select_published_sysupgrade_pair(input_path, release_board_target)
        except (OSError, ValueError) as exc:
            return _empty_result(input_path, None, False, str(exc))
    if published_sysupgrade_target(input_path.name):
        try:
            snapshot = read_published_sysupgrade_pair(input_path)
        except ValueError as exc:
            result = _empty_result(input_path, None, False, str(exc))
            result["archive_signature_status"] = "invalid"
            return result
        result = _maybe_inspect_dcentos_sysupgrade_tar(input_path, published_bytes=snapshot)
        if result is None:
            result = _empty_result(input_path, None, False, "Published archive has no DCENT_OS sysupgrade manifest.")
        result["archive_signature_status"] = "signed"
        result["archive_sha256"] = hashlib.sha256(snapshot).hexdigest()
        return result
    nopic_result = _maybe_inspect_nopic_candidate(input_path)
    if nopic_result is not None:
        return nopic_result
    classic_result = _maybe_inspect_classic_candidate(input_path)
    if classic_result is not None:
        return classic_result
    # The S19k check must run first: the sysupgrade-tar branch below
    # preempts non-sysupgrade tars with an "Invalid typed artifact
    # contract" _empty_result, and an S19k transition capsule would be
    # swallowed by it. Detection here is precise (schema/package_type
    # match on a bounded manifest read, or the canonical capsule name).
    s19k_result = _maybe_inspect_s19k_aml_transition_capsule(input_path)
    if s19k_result is not None:
        return s19k_result
    tar_result = _maybe_inspect_dcentos_sysupgrade_tar(input_path)
    if tar_result is not None:
        return tar_result
    sdcard_result = _maybe_inspect_am3_bb_sdcard_tar(input_path)
    if sdcard_result is not None:
        return sdcard_result
    typed_artifact_result = _maybe_inspect_offline_analysis_artifact(input_path)
    if typed_artifact_result is not None:
        return typed_artifact_result

    manifest_path, selected_payload_path, required_payload_name, manifest_error = _resolve_manifest_path(input_path)

    if manifest_error:
        return _empty_result(input_path, manifest_path, False, manifest_error)

    data, load_error = _load_manifest(manifest_path)
    if load_error:
        return _empty_result(input_path, manifest_path, False, load_error)

    if _is_dcentos_sysupgrade_manifest(data):
        return _inspect_dcentos_sysupgrade_manifest_file(input_path, manifest_path, data)

    valid, validator_message, proof = validate_dcentaxe_package_proof(
        manifest_path,
        selected_payload_path=selected_payload_path,
        required_payload_name=required_payload_name,
        require_payload_files=True,
    )

    payloads = _inspect_payloads(manifest_path, data)
    update_payload = _payload_by_name(payloads, "update")
    factory_payload = _payload_by_name(payloads, "factory")
    slot_size = _positive_int(data.get("ota", {}).get("slotSize") if isinstance(data.get("ota"), dict) else None)
    update_fits_slot = data.get("ota", {}).get("updateFitsSlot") if isinstance(data.get("ota"), dict) else None
    slot_fit = _slot_fit(slot_size, update_fits_slot, update_payload)

    recommended_command = _recommended_command(
        valid=valid,
        manifest_path=manifest_path,
        selected_payload_path=selected_payload_path,
        required_payload_name=required_payload_name,
        update_payload=update_payload,
        factory_payload=factory_payload,
    )

    return {
        "input_path": str(input_path),
        "manifest_path": str(manifest_path),
        "valid": valid,
        "validity": "valid" if valid else "invalid",
        "detail": validator_message,
        "inspection_scope": INSPECTION_SCOPE,
        "proof_ladder_state": PROOF_LADDER_STATE,
        "package_family": "DCENT_axe",
        "product": data.get("product", ""),
        "family": data.get("family", ""),
        "package_type": data.get("packageType", ""),
        "board_target": data.get("boardTarget", ""),
        "device_model": data.get("deviceModel", ""),
        "version": data.get("version", ""),
        "slot_size": slot_size,
        "update_fits_slot": update_fits_slot,
        "slot_fit": slot_fit,
        "sha_status": _overall_sha_status(payloads),
        "factory_flash_map_status": "verified"
        if proof and proof.factory_flash_map_verified
        else "invalid_or_missing",
        "signature_status": _dcentaxe_signature_status(data, proof),
        "payloads": payloads,
        "recommended_command": recommended_command,
        "next_step_state": "local_ok_target_action_required" if valid else "blocked_local_invalid",
        "device_contact": DEVICE_CONTACT,
    }


def _maybe_inspect_nopic_candidate(path: Path) -> dict[str, Any] | None:
    from dcent_toolbox.core.nopic_aml_candidate import inspect_candidate
    if not path.is_file() or path.is_symlink():
        return None
    try:
        with path.open("rb") as source:
            recognized = source.read(100).split(b"\0", 1)[0] == b"nopic-aml-candidate/CANDIDATE.json"
        if not recognized:
            return None
        report = inspect_candidate(path)
    except (ValueError, OSError) as error:
        return _empty_result(path, None, False, "Invalid NoPIC AML candidate: " + str(error))
    result = _empty_result(path, Path("CANDIDATE.json"), True, "Compact local NoPIC candidate verified")
    result.update({"package_family": "dcentos", "product": "DCENT_OS", "package_type": "nopic_aml_install_candidate",
                   "board_target": report["board_target"], "sha_status": "verified", "signature_status": "unsigned",
                   "recommended_command": "dcent package nopic-candidate inspect|prepare|update|recovery --target " + report["board_target"],
                   "next_step_state": "entry_and_release_admission_pending", "candidate": report})
    return result


def _maybe_inspect_classic_candidate(path: Path) -> dict[str, Any] | None:
    from dcent_toolbox.core.classic_aml_candidate import ClassicCandidateError, inspect_candidate
    if not path.is_file() or path.is_symlink():
        return None
    try:
        with path.open("rb") as source:
            recognized = source.read(100).split(b"\0", 1)[0] == b"classic-aml-candidate/CANDIDATE.json"
        if not recognized:
            return None
        report = inspect_candidate(path)
    except (ClassicCandidateError, OSError) as error:
        return _empty_result(path, None, False, "Invalid Classic AML candidate: " + str(error))
    result = _empty_result(path, Path("CANDIDATE.json"), True, "Compact local Classic candidate verified; boot entry pending")
    result.update({"package_family": "dcentos", "product": "DCENT_OS", "package_type": "classic_aml_install_candidate",
                   "board_target": report["board_target"], "sha_status": "verified", "signature_status": "unsigned",
                   "recommended_command": "dcent package classic-candidate inspect|prepare|update|recovery",
                   "next_step_state": "entry_and_release_admission_pending", "candidate": report})
    return result


def _empty_result(
    input_path: Path,
    manifest_path: Path | None,
    valid: bool,
    detail: str,
) -> dict[str, Any]:
    return {
        "input_path": str(input_path),
        "manifest_path": str(manifest_path) if manifest_path else "",
        "valid": valid,
        "validity": "valid" if valid else "invalid",
        "detail": detail,
        "inspection_scope": INSPECTION_SCOPE,
        "proof_ladder_state": PROOF_LADDER_STATE,
        "package_family": "",
        "product": "",
        "family": "",
        "package_type": "",
        "board_target": "",
        "device_model": "",
        "version": "",
        "slot_size": None,
        "update_fits_slot": None,
        "slot_fit": "unknown",
        "sha_status": "failed",
        "payloads": [],
        "recommended_command": "Fix local manifest/package before any install, OTA, or flash action",
        "next_step_state": "blocked_local_invalid",
        "device_contact": DEVICE_CONTACT,
    }


def _resolve_manifest_path(input_path: Path) -> tuple[Path, Path | None, str | None, str | None]:
    if input_path.is_dir():
        candidates = []
        for pattern in ("*-manifest.json", "MANIFEST.json", "manifest.json"):
            candidates.extend(sorted(input_path.glob(pattern)))
        if len(candidates) == 1:
            return candidates[0], None, None, None
        if not candidates:
            return input_path / "manifest.json", None, None, f"No manifest found in directory: {input_path}"
        return candidates[0], None, None, f"Multiple manifests found in directory: {input_path}"

    lower_name = input_path.name.lower()
    if lower_name.endswith("-manifest.json") or lower_name == "manifest.json":
        return input_path, None, None, None

    manifest_path = candidate_dcentaxe_manifest_path(input_path)
    if manifest_path is None:
        return input_path.with_suffix(input_path.suffix + ".manifest.json"), input_path, None, (
            "Input is not a DCENT_axe manifest, update payload, or factory payload"
        )

    required_payload_name = None
    if lower_name.endswith("-update.bin"):
        required_payload_name = "update"
    elif lower_name.endswith("-factory.bin"):
        required_payload_name = "factory"
    return manifest_path, input_path, required_payload_name, None


def _load_manifest(manifest_path: Path) -> tuple[dict[str, Any], str | None]:
    if not manifest_path.exists():
        return {}, f"Manifest not found: {manifest_path}"
    if not manifest_path.is_file():
        return {}, f"Manifest path is not a file: {manifest_path}"
    try:
        data = parse_manifest_json(
            manifest_path.read_bytes(),
            manifest_name=manifest_path.name,
        )
    except Exception as exc:
        return {}, f"Invalid manifest JSON: {exc}"
    return data, None


def _inspect_payloads(manifest_path: Path, data: dict[str, Any]) -> list[dict[str, Any]]:
    payloads = data.get("payloads")
    if isinstance(payloads, dict):
        rows = []
        for name, payload in payloads.items():
            if isinstance(payload, dict):
                payload_with_name = {"name": name, **payload}
            else:
                payload_with_name = {"name": name}
            rows.extend(_inspect_payloads_from_list(manifest_path, [payload_with_name]))
        return rows

    if not isinstance(payloads, list):
        return []

    return _inspect_payloads_from_list(manifest_path, payloads)


def _inspect_payloads_from_list(manifest_path: Path, payloads: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for payload in payloads:
        if not isinstance(payload, dict):
            rows.append({
                "name": "",
                "path": "",
                "declared_size": None,
                "local_size": None,
                "size_status": "invalid_entry",
                "sha256": "",
                "local_sha256": "",
                "sha_status": "invalid_entry",
            })
            continue

        name = payload.get("name")
        relative_path = payload.get("path")
        declared_size = payload.get("size")
        declared_sha = payload.get("sha256")
        local_path = _resolve_manifest_relative_payload_path(manifest_path, relative_path)
        local_size: int | None = None
        local_sha = ""

        if isinstance(declared_size, bool) or (declared_size is not None and not isinstance(declared_size, int)):
            size_status = "invalid_declared"
        elif local_path is None or not local_path.is_file():
            size_status = "file_missing"
        else:
            local_size = local_path.stat().st_size
            if declared_size is None:
                size_status = "not_declared"
            elif local_size == declared_size:
                size_status = "ok"
            else:
                size_status = "mismatch"

        sha_status = _payload_sha_status(local_path, declared_sha)
        if sha_status in ("ok", "mismatch"):
            try:
                local_sha = hashlib.sha256(local_path.read_bytes()).hexdigest() if local_path else ""
            except OSError:
                local_sha = ""

        rows.append({
            "name": str(name or ""),
            "path": str(relative_path or ""),
            "declared_size": declared_size if isinstance(declared_size, int) and not isinstance(declared_size, bool) else None,
            "local_size": local_size,
            "size_status": size_status,
            "sha256": declared_sha if isinstance(declared_sha, str) else "",
            "local_sha256": local_sha,
            "sha_status": sha_status,
        })
    return rows


def _resolve_manifest_relative_payload_path(manifest_path: Path, relative_path: Any) -> Path | None:
    if not isinstance(relative_path, str) or not relative_path.strip():
        return None
    candidate_rel = Path(relative_path)
    if candidate_rel.is_absolute() or ".." in candidate_rel.parts:
        return None

    direct = manifest_path.parent / candidate_rel
    if direct.is_file():
        return direct

    if candidate_rel.parts and candidate_rel.parts[0] == manifest_path.parent.name:
        from_archive_root = manifest_path.parent.parent / candidate_rel
        if from_archive_root.is_file():
            return from_archive_root

    return direct


def _payload_sha_status(local_path: Path | None, declared_sha: Any) -> str:
    if declared_sha is None:
        return "not_declared"
    if not isinstance(declared_sha, str):
        return "invalid_declared"
    if not SHA256_HEX_RE.match(declared_sha):
        return "invalid_shape"
    if local_path is None or not local_path.is_file():
        return "file_missing"
    try:
        local_sha = hashlib.sha256(local_path.read_bytes()).hexdigest()
    except OSError:
        return "read_error"
    return "ok" if local_sha == declared_sha else "mismatch"


def _payload_by_name(payloads: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    for payload in payloads:
        if payload.get("name") == name:
            return payload
    return None


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _slot_fit(
    slot_size: int | None,
    update_fits_slot: Any,
    update_payload: dict[str, Any] | None,
) -> str:
    if update_fits_slot is not True:
        return "does_not_fit" if update_fits_slot is False else "unknown"
    if slot_size is None or update_payload is None:
        return "unknown"
    update_size = update_payload.get("declared_size")
    if isinstance(update_size, int) and update_size > slot_size:
        return "does_not_fit"
    return "fits"


def _overall_sha_status(payloads: list[dict[str, Any]]) -> str:
    required = [_payload_by_name(payloads, name) for name in ("factory", "update")]
    if any(payload is None for payload in required):
        return "failed"
    statuses = [str(payload.get("sha_status")) for payload in required if payload]
    if any(status in {"mismatch", "invalid_shape", "invalid_declared", "file_missing", "read_error"} for status in statuses):
        return "failed"
    if statuses and all(status == "ok" for status in statuses):
        return "ok"
    return "unchecked"


def _dcentaxe_signature_status(data: dict[str, Any], proof: Any) -> str:
    has_ota_signature = bool(data.get("otaSignature"))
    has_bundle_signature = bool(data.get("signature"))
    if proof and proof.ota_signature_verified and proof.bundle_signature_verified:
        return "verified"
    if has_ota_signature or has_bundle_signature:
        return "present_unverified"
    return "unsigned"


def _maybe_inspect_offline_analysis_artifact(
    input_path: Path,
) -> dict[str, Any] | None:
    """Report a typed offline-analysis artifact without treating it as firmware.

    The shared contract reader is deliberately bounded and content-based.  A
    valid sysupgrade contract still falls through to the existing package
    verifier, which performs payload and signature verification.  This branch
    handles only the distinct ``ANALYSIS_MANIFEST.json`` contract.
    """

    if not input_path.exists():
        return None

    try:
        if input_path.is_dir():
            contract = inspect_directory_contract(input_path)
        elif input_path.is_file():
            if input_path.name.casefold() == "analysis_manifest.json":
                contract = inspect_directory_contract(input_path.parent)
            else:
                contract = inspect_archive_contract(input_path)
        else:
            return None
    except UnreadableArtifactArchiveError:
        # Raw DCENT_axe payloads and standalone JSON manifests are not tar
        # archives; their established companion-manifest flow handles them.
        return None
    except ArtifactInspectionError as exc:
        return _empty_result(
            input_path,
            None,
            False,
            f"Invalid typed artifact contract: {exc}",
        )

    if contract is None or not contract.is_analysis_manifest:
        return None
    return _offline_analysis_result(input_path, contract)


def _offline_analysis_result(
    input_path: Path,
    contract: ArtifactContract,
) -> dict[str, Any]:
    rejection = install_rejection(contract)
    detail = (
        "Valid typed DCENT_OS offline-analysis artifact contract. "
        f"{rejection or 'Persistent installation is not authorized.'} "
        "This bounded manifest inspection did not verify payload digests or "
        "establish signature trust."
    )
    manifest_path = (
        input_path / "ANALYSIS_MANIFEST.json"
        if input_path.is_dir()
        else Path("ANALYSIS_MANIFEST.json")
    )
    return {
        "input_path": str(input_path),
        "manifest_path": str(manifest_path),
        "valid": True,
        "validity": "valid_noninstallable",
        "detail": detail,
        "inspection_scope": INSPECTION_SCOPE,
        "proof_ladder_state": PROOF_LADDER_STATE,
        "package_family": contract.product,
        "product": contract.product,
        "family": "",
        "package_type": contract.package_type,
        "artifact_kind": contract.package_type,
        "maturity": contract.maturity,
        "installable": contract.installable,
        "board_target": contract.board_target,
        "device_model": contract.board_target,
        "version": "",
        "slot_size": None,
        "update_fits_slot": None,
        "slot_fit": "not_applicable",
        "sha_status": "not_verified",
        "signature_status": "not_verified",
        "payloads": [],
        "recommended_command": (
            "Keep this artifact offline for analysis only; no install, OTA, "
            "flash, or device-contacting action is authorized"
        ),
        "next_step_state": "blocked_noninstallable_artifact",
        "device_contact": DEVICE_CONTACT,
    }


def _maybe_inspect_dcentos_sysupgrade_tar(
    input_path: Path, *, published_bytes: bytes | None = None,
) -> dict[str, Any] | None:
    if published_bytes is None and not input_path.is_file():
        return None
    # Match the install loader's content-based archive dispatch. Keep the
    # established malformed-archive diagnostics for explicit tar suffixes.
    if input_path.suffix.lower() not in {".tar", ".tgz", ".gz"} and not tarfile.is_tarfile(input_path):
        return None

    try:
        artifact_contract = (inspect_archive_contract_bytes(published_bytes) if published_bytes is not None
                             else inspect_archive_contract(input_path))
    except ArtifactInspectionError as exc:
        return _empty_result(
            input_path,
            None,
            False,
            f"Invalid typed artifact contract: {exc}",
        )
    if (published_bytes is not None and artifact_contract is not None
            and artifact_contract.board_target != published_sysupgrade_target(input_path.name)):
        return _empty_result(input_path, None, False, "Published sysupgrade filename differs from its signed board_target.")
    authority_rejection = (
        install_rejection(artifact_contract)
        if artifact_contract is not None
        and artifact_contract.product == "DCENT_OS"
        and artifact_contract.package_type == "sysupgrade"
        else None
    )

    try:
        stream = (tarfile.open(input_path, "r:*") if published_bytes is None else
                  tarfile.open(fileobj=io.BytesIO(published_bytes), mode="r:*"))
        with stream as tar:
            names = [member.name.rstrip("/") for member in tar.getmembers()]
            prefixes = sorted({
                name.split("/", 1)[0]
                for name in names
                if name.startswith("sysupgrade-") and "/" in name
            })
            if not prefixes:
                return None
            if len(prefixes) != 1:
                return _empty_result(
                    input_path,
                    None,
                    False,
                    f"Multiple sysupgrade payload directories found: {', '.join(prefixes)}",
                )

            prefix = prefixes[0]
            manifest_name = f"{prefix}/MANIFEST.json"
            member_by_name = {
                member.name.rstrip("/"): member
                for member in tar.getmembers()
                if member.isfile()
            }
            manifest_member = member_by_name.get(manifest_name)
            if manifest_member is None:
                return _empty_result(input_path, Path(manifest_name), False, "Package is missing MANIFEST.json")

            manifest_file = tar.extractfile(manifest_member)
            if manifest_file is None:
                return _empty_result(input_path, Path(manifest_name), False, "Cannot read MANIFEST.json")
            manifest_bytes = manifest_file.read()
            try:
                data = parse_manifest_json(
                    manifest_bytes,
                    manifest_name="MANIFEST.json",
                )
            except ArtifactInspectionError as exc:
                return _empty_result(input_path, Path(manifest_name), False, f"Invalid MANIFEST.json: {exc}")

            if not _is_dcentos_sysupgrade_manifest(data):
                return None

            payloads = _inspect_dcentos_tar_payloads(tar, member_by_name, data)
            sig_status, sig_detail = _inspect_dcentos_tar_signature(
                tar,
                member_by_name,
                prefix,
                manifest_bytes,
                data,
            )
            return _dcentos_result(
                input_path=input_path,
                manifest_path=Path(manifest_name),
                data=data,
                prefix=prefix,
                payloads=payloads,
                signature_status=sig_status,
                signature_detail=sig_detail,
                authority_rejection=authority_rejection,
            )
    except tarfile.TarError as exc:
        return _empty_result(input_path, None, False, f"Invalid tar archive: {exc}")


def _maybe_inspect_am3_bb_sdcard_tar(input_path: Path) -> dict[str, Any] | None:
    if not input_path.is_file() or input_path.suffix.lower() not in {".tar", ".tgz", ".gz"}:
        return None

    board_family = "am3-bb"
    board_target = "am3-bb-s19jpro"
    payload_prefixes = (
        "dcentos-am3-bb-s19jpro-sdcard",
        # Legacy generic payload name kept for older artifacts.
        "dcentos-am3-bb-sdcard",
    )

    try:
        with tarfile.open(input_path, "r:*") as tar:
            members = tar.getmembers()
            names = [member.name.rstrip("/") for member in members]
            prefixes = sorted({
                name.split("/", 1)[0]
                for name in names
                if any(name.startswith(prefix) for prefix in payload_prefixes) and "/" in name
            })
            if not prefixes:
                return None
            if len(prefixes) != 1:
                return _empty_result(
                    input_path,
                    None,
                    False,
                    f"Multiple AM3-BB SD-card payload directories found: {', '.join(prefixes)}",
                )

            prefix = prefixes[0]
            member_by_name = {
                member.name.rstrip("/"): member
                for member in members
                if member.isfile()
            }
            required = ("uramdisk.image.gz", "README.txt")
            optional = ("rootfs.ext2",)
            pending_boot_artifacts = (
                "MLO",
                "u-boot.img",
                "uImage",
                "devicetree.dtb or am335x-s19jpro.dtb",
            )
            payloads = []
            errors = []
            for filename in required + optional:
                member = member_by_name.get(f"{prefix}/{filename}")
                status = "ok" if member is not None and member.size > 0 else "missing"
                if filename in required and status != "ok":
                    errors.append(f"AM3-BB SD-card payload is missing required {filename}.")
                payloads.append({
                    "name": filename,
                    "path": f"{prefix}/{filename}",
                    "declared_size": None,
                    "local_size": member.size if member is not None else None,
                    "size_status": status if filename in required else ("ok" if status == "ok" else "missing_optional"),
                    "sha256": "",
                    "local_sha256": _tar_member_sha256(tar, member) if member is not None else "",
                    "sha_status": "ok" if member is not None else "not_declared",
                })

            valid = not errors
            detail = (
                "Valid local AM3-BB S19j Pro SD payload tar; no block device "
                "or miner contact was used. This is not a standalone bootable "
                "SD image until verified AM335x/S19j Pro BB boot artifacts are "
                f"added separately: {', '.join(pending_boot_artifacts)}."
                if valid
                else " ".join(errors)
            )
            return {
                "input_path": str(input_path),
                "manifest_path": "",
                "valid": valid,
                "validity": "valid" if valid else "invalid",
                "detail": detail,
                "inspection_scope": INSPECTION_SCOPE,
                "proof_ladder_state": PROOF_LADDER_STATE,
                "package_family": "DCENT_OS_AM3_BB_SDCARD",
                "product": "DCENT_OS",
                "family": "antminer",
                "package_type": "sdcard_payload",
                "board_family": board_family,
                "board": board_target,
                "board_target": board_target,
                "device_model": board_target,
                "version": "",
                "slot_size": None,
                "update_fits_slot": None,
                "slot_fit": "not_applicable",
                "sha_status": "ok" if valid else "failed",
                "signature_status": "not_applicable",
                "payloads": payloads,
                "recommended_command": "Validate/stage locally with dcent sdcard am3-bb-validate or am3-bb-stage; add verified AM335x/S19j Pro BB boot artifacts before writing physical SD media.",
                "next_step_state": "local_ok_boot_artifacts_pending" if valid else "blocked_local_invalid",
                "device_contact": DEVICE_CONTACT,
            }
    except tarfile.TarError as exc:
        return _empty_result(input_path, None, False, f"Invalid tar archive: {exc}")


def _tar_member_sha256(tar: tarfile.TarFile, member: tarfile.TarInfo | None) -> str:
    if member is None:
        return ""
    file_obj = tar.extractfile(member)
    if file_obj is None:
        return ""
    # Stream in 64 KiB chunks so large rootfs blobs (100+ MB) don't
    # get loaded into RAM all at once.
    h = hashlib.sha256()
    while chunk := file_obj.read(65536):
        h.update(chunk)
    return h.hexdigest()


def _maybe_inspect_s19k_aml_transition_capsule(
    input_path: Path,
) -> dict[str, Any] | None:
    """Recognize an S19k Pro AML first-install transition capsule.

    Local-only delegation to the typed S19k lane inspector
    (``dcent s19k-aml-first-install inspect``): signature-first, exact
    geometry, fail-closed verdicts. This branch never contacts a device
    and never authorizes the persistent install — CLEAR_FOR_FLASH stays
    false on both sides — it only routes the capsule to its own surface
    instead of reporting "not a DCENT_axe manifest".
    """

    from dcent_toolbox.core.s19k_aml_first_install import (
        CAPSULE_PACKAGE_TYPE as S19K_CAPSULE_PACKAGE_TYPE,
        CAPSULE_SCHEMA as S19K_CAPSULE_SCHEMA,
        MANIFEST_MEMBER as S19K_MANIFEST_MEMBER,
        inspect_s19k_aml_capsule,
    )
    from dcent_toolbox.core.am2_xil_first_install import _read_capsule_members

    if not input_path.is_file() or input_path.suffix.lower() not in {".tar", ".tgz", ".gz"}:
        return None

    name_hit = input_path.name.startswith("DCENT_FIRSTINSTALL_AM3_S19kPro")
    schema_hit = False
    if not name_hit:
        try:
            files, _, _ = _read_capsule_members(input_path)
        except Exception:  # noqa: BLE001 - unreadable here simply means not this lane
            return None
        manifest_bytes = files.get(S19K_MANIFEST_MEMBER) if files else None
        if manifest_bytes is None:
            return None
        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        if not isinstance(manifest, dict):
            return None
        schema_hit = (
            manifest.get("package_type") == S19K_CAPSULE_PACKAGE_TYPE
            or manifest.get("schema") == S19K_CAPSULE_SCHEMA
        )
        if not schema_hit:
            return None

    report = inspect_s19k_aml_capsule(input_path)
    valid = report.verdict == "capsule_ready"
    if valid:
        detail = (
            "Valid local S19k Pro AML first-install transition capsule: "
            "detached signature, checksums, exact NAND geometry, and the "
            "typed contract all verified offline. CLEAR_FOR_FLASH=false "
            "everywhere: even a capsule_ready capsule authorizes no "
            "install — the run-dry apply gate still refuses."
        )
    else:
        detail = (
            f"S19k Pro AML transition capsule verdict is {report.verdict}"
            + (": " + "; ".join(report.failures) if report.failures else "")
            + ". Fix the capsule artifact before any install, OTA, or "
            "flash action."
        )
    signature_status = (
        "verified"
        if report.signature_state.startswith("verified")
        else ("failed" if report.signature_state else "not_verified")
    )
    return {
        "input_path": str(input_path),
        "manifest_path": S19K_MANIFEST_MEMBER,
        "valid": valid,
        "validity": "valid" if valid else "invalid",
        "detail": detail,
        "inspection_scope": INSPECTION_SCOPE,
        "proof_ladder_state": PROOF_LADDER_STATE,
        "package_family": "DCENT_OS_S19K_AML_TRANSITION",
        "product": "DCENT_OS",
        "family": "antminer",
        "package_type": S19K_CAPSULE_PACKAGE_TYPE,
        "board_family": "am3-aml",
        "board_target": report.board_target,
        "device_model": report.board_target,
        "version": report.version,
        "transition_mechanism": report.transition_mechanism,
        "capsule_verdict": report.verdict,
        "slot_size": None,
        "update_fits_slot": None,
        "slot_fit": "not_applicable",
        "sha_status": "verified" if valid else "failed_or_not_verified",
        "signature_status": signature_status,
        "signature_detail": report.signature_state,
        "payloads": [
            {"name": name, "size": report.payload_bytes}
            for name in report.members
        ],
        "recommended_command": (
            f"dcent s19k-aml-first-install inspect --capsule {input_path.name} "
            f"(then `dcent s19k-aml-first-install plan --board-target "
            f"{report.board_target or 'am3-s19kpro'} --source braiins-aml-s19k "
            f"--capsule {input_path.name}`)"
            if valid
            else "Fix the capsule artifact locally; no install, OTA, or flash action is authorized"
        ),
        "next_step_state": "local_ok_target_action_required" if valid else "blocked_local_invalid",
        "device_contact": DEVICE_CONTACT,
    }


def _inspect_dcentos_sysupgrade_manifest_file(
    input_path: Path,
    manifest_path: Path,
    data: dict[str, Any],
) -> dict[str, Any]:
    try:
        authority_rejection = install_rejection(inspect_directory_contract(manifest_path.parent))
    except ArtifactInspectionError as exc:
        return _empty_result(input_path, manifest_path, False, f"Invalid typed artifact contract: {exc}")
    payloads = _inspect_payloads(manifest_path, data)
    sig_status, sig_detail = _inspect_dcentos_filesystem_signature(manifest_path, data)
    board = str(_first_present(data, "board", "board_target", "boardTarget") or "")
    prefix = f"sysupgrade-{board}" if board else manifest_path.parent.name
    return _dcentos_result(
        input_path=input_path,
        manifest_path=manifest_path,
        data=data,
        prefix=prefix,
        payloads=payloads,
        signature_status=sig_status,
        signature_detail=sig_detail,
        authority_rejection=authority_rejection,
    )


def _is_dcentos_sysupgrade_manifest(data: dict[str, Any]) -> bool:
    package_type = _first_present(data, "package_type", "packageType")
    return (
        data.get("product") == "DCENT_OS"
        and package_type == "sysupgrade"
    )


def _first_present(data: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def _inspect_dcentos_tar_payloads(
    tar: tarfile.TarFile,
    member_by_name: dict[str, tarfile.TarInfo],
    data: dict[str, Any],
) -> list[dict[str, Any]]:
    payloads = data.get("payloads")
    if not isinstance(payloads, dict):
        return []

    rows = []
    for name, payload in payloads.items():
        if not isinstance(payload, dict):
            rows.append(_invalid_payload_row(str(name)))
            continue

        path = payload.get("path")
        declared_size = payload.get("size")
        declared_sha = payload.get("sha256")
        member = member_by_name.get(str(path)) if isinstance(path, str) else None
        local_size = member.size if member is not None else None

        if isinstance(declared_size, bool) or (declared_size is not None and not isinstance(declared_size, int)):
            size_status = "invalid_declared"
        elif member is None:
            size_status = "file_missing"
        elif declared_size is None:
            size_status = "not_declared"
        elif local_size == declared_size:
            size_status = "ok"
        else:
            size_status = "mismatch"

        local_sha = ""
        sha_status = _payload_tar_sha_status(tar, member, declared_sha)
        if sha_status in ("ok", "mismatch") and member is not None:
            file_obj = tar.extractfile(member)
            if file_obj is not None:
                local_sha = hashlib.sha256(file_obj.read()).hexdigest()

        rows.append({
            "name": str(name),
            "path": str(path or ""),
            "declared_size": declared_size if isinstance(declared_size, int) and not isinstance(declared_size, bool) else None,
            "local_size": local_size,
            "size_status": size_status,
            "sha256": declared_sha if isinstance(declared_sha, str) else "",
            "local_sha256": local_sha,
            "sha_status": sha_status,
        })
    return rows


def _invalid_payload_row(name: str) -> dict[str, Any]:
    return {
        "name": name,
        "path": "",
        "declared_size": None,
        "local_size": None,
        "size_status": "invalid_entry",
        "sha256": "",
        "local_sha256": "",
        "sha_status": "invalid_entry",
    }


def _payload_tar_sha_status(tar: tarfile.TarFile, member: tarfile.TarInfo | None, declared_sha: Any) -> str:
    if declared_sha is None:
        return "not_declared"
    if not isinstance(declared_sha, str):
        return "invalid_declared"
    if not SHA256_HEX_RE.match(declared_sha):
        return "invalid_shape"
    if member is None:
        return "file_missing"
    file_obj = tar.extractfile(member)
    if file_obj is None:
        return "read_error"
    local_sha = hashlib.sha256(file_obj.read()).hexdigest()
    return "ok" if local_sha == declared_sha else "mismatch"


def _inspect_dcentos_tar_signature(
    tar: tarfile.TarFile,
    member_by_name: dict[str, tarfile.TarInfo],
    prefix: str,
    manifest_bytes: bytes,
    data: dict[str, Any],
) -> tuple[str, str]:
    sig_member = member_by_name.get(f"{prefix}/MANIFEST.sig")
    key_member = member_by_name.get(f"{prefix}/release_ed25519.pub")
    if sig_member is None:
        return "unsigned", "Unsigned local package: target sysupgrade blocks install unless DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 is set in a controlled lab."
    if key_member is None:
        return "invalid", "Signed package is missing release_ed25519.pub."

    sig_obj = tar.extractfile(sig_member)
    key_obj = tar.extractfile(key_member)
    if sig_obj is None or key_obj is None:
        return "invalid", "Could not read package signature or release key."

    return _verify_dcentos_manifest_signature(
        manifest_bytes=manifest_bytes,
        signature=sig_obj.read(),
        pubkey_bytes=key_obj.read(),
        data=data,
        pubkey_path="release_ed25519.pub",
    )


def _inspect_dcentos_filesystem_signature(manifest_path: Path, data: dict[str, Any]) -> tuple[str, str]:
    sig_path = manifest_path.with_name("MANIFEST.sig")
    key_path = manifest_path.with_name("release_ed25519.pub")
    if not sig_path.is_file():
        return "unsigned", "Unsigned local package: target sysupgrade blocks install unless DCENT_ALLOW_UNSIGNED_SYSUPGRADE=1 is set in a controlled lab."
    if not key_path.is_file():
        return "invalid", "Signed package is missing release_ed25519.pub."
    try:
        return _verify_dcentos_manifest_signature(
            manifest_bytes=manifest_path.read_bytes(),
            signature=sig_path.read_bytes(),
            pubkey_bytes=key_path.read_bytes(),
            data=data,
            pubkey_path=str(key_path),
        )
    except OSError as exc:
        return "invalid", f"Could not read package signature or release key: {exc}"


def _verify_dcentos_manifest_signature(
    *,
    manifest_bytes: bytes,
    signature: bytes,
    pubkey_bytes: bytes,
    data: dict[str, Any],
    pubkey_path: str,
) -> tuple[str, str]:
    payloads = data.get("payloads")
    verification_key = payloads.get("verification_key") if isinstance(payloads, dict) else None
    declared_key_sha = verification_key.get("sha256") if isinstance(verification_key, dict) else None
    if not isinstance(declared_key_sha, str) or not SHA256_HEX_RE.match(declared_key_sha):
        return "invalid", "Signed package manifest is missing payloads.verification_key.sha256."
    actual_key_sha = hashlib.sha256(pubkey_bytes).hexdigest()
    if actual_key_sha != declared_key_sha:
        return "invalid", "release_ed25519.pub sha256 does not match MANIFEST.json."

    trust_error = verify_detached_release_signature(
        manifest_bytes=manifest_bytes,
        signature=signature,
        embedded_pubkey=pubkey_bytes,
    )
    if trust_error:
        if trust_error.startswith("Package signature UNVERIFIABLE"):
            return "unverifiable", trust_error
        return "invalid", trust_error
    return (
        "signed",
        f"MANIFEST.sig verifies against the configured D-Central release authority and {pubkey_path} matches that pin.",
    )


def _dcentos_result(
    *,
    input_path: Path,
    manifest_path: Path,
    data: dict[str, Any],
    prefix: str,
    payloads: list[dict[str, Any]],
    signature_status: str,
    signature_detail: str,
    authority_rejection: str | None,
) -> dict[str, Any]:
    board = str(_first_present(data, "board", "board_target", "boardTarget") or "")
    board_target = str(_first_present(data, "board_target", "boardTarget") or "")
    package_type = str(_first_present(data, "package_type", "packageType") or "")
    version = data.get("version")
    toolbox = data.get("toolbox") if isinstance(data.get("toolbox"), dict) else {}
    target_side_sysupgrade = _first_present(data, "target_side_sysupgrade", "targetSideSysupgrade")
    toolbox_target_side_sysupgrade = _first_present(toolbox, "target_side_sysupgrade", "targetSideSysupgrade")
    toolbox_install_mode = str(_first_present(toolbox, "install_mode", "installMode") or "")
    structural_errors = _dcentos_structural_errors(data, prefix, payloads, signature_status)
    sha_status = _dcentos_overall_sha_status(payloads)
    verified_runtime_only = (
        not structural_errors
        and sha_status == "ok"
        and signature_status == "signed"
        and data.get("manifest_profile") == SYSUPGRADE_AUTHORITY_PROFILE
        and type(data.get("schema")) is int and data["schema"] == 1
        and data.get("package_type") == "sysupgrade"
        and isinstance(version, str) and version and version == version.strip()
        and data.get("status") in ("release", "production", "stable")
        and data.get("artifact_maturity") == "experimental"
        and data.get("installable") is False
        and data.get("board") == data.get("board_target") == board_target
        and target_side_sysupgrade is False
        and toolbox_target_side_sysupgrade is False
        and toolbox.get("install_mode") == "package_only_denied"
        and all(toolbox.get(field) is None for field in (
            "install_command", "update_command", "upload_endpoint", "board_target_header",
        ))
        and all(payload.get("sha_status") == payload.get("size_status") == "ok" for payload in payloads)
    )
    _noninstallable_only_rejection = "artifact manifest explicitly declares installable false"
    has_blocking_authority_rejection = bool(
        authority_rejection and authority_rejection != _noninstallable_only_rejection
    )
    if has_blocking_authority_rejection:
        verified_runtime_only = False
    if authority_rejection:
        structural_errors.append(f"Mutation authority rejected: {authority_rejection}.")
    if (
        data.get("manifest_profile") == SYSUPGRADE_AUTHORITY_PROFILE
        and signature_status != "signed"
    ):
        structural_errors.append(
            "Authority-v1 package is not verified by the configured release key."
        )
    # Keep the historical install-oriented boolean for callers of this result.
    valid = not structural_errors and sha_status == "ok" and not verified_runtime_only
    detail_parts = []
    if verified_runtime_only:
        detail_parts.append(f"Verified local DCENT_OS runtime package for {board}. Installation and update are unavailable.")
    elif structural_errors:
        detail_parts.extend(structural_errors)
    else:
        detail_parts.append(f"Valid local DCENT_OS sysupgrade manifest for {board or 'unknown board'}")
    detail_parts.append(signature_detail)

    return {
        "input_path": str(input_path),
        "manifest_path": str(manifest_path),
        "valid": valid,
        "validity": "valid_noninstallable" if verified_runtime_only else ("valid" if valid else "invalid"),
        "detail": " ".join(detail_parts),
        "inspection_scope": INSPECTION_SCOPE,
        "proof_ladder_state": PROOF_LADDER_STATE,
        "package_family": "DCENT_OS",
        "product": data.get("product", ""),
        "family": data.get("family", ""),
        "package_type": package_type,
        "manifest_profile": data.get("manifest_profile", ""),
        "artifact_maturity": data.get("artifact_maturity", ""),
        "installable": data.get("installable"),
        "board_family": data.get("board_family", ""),
        "board": board,
        "board_target": board_target,
        "target_side_sysupgrade": target_side_sysupgrade,
        "toolbox_install_mode": toolbox_install_mode,
        "toolbox_target_side_sysupgrade": toolbox_target_side_sysupgrade,
        "device_model": board,
        "version": str(data.get("version") or ""),
        "slot_size": None,
        "update_fits_slot": None,
        "slot_fit": "unknown",
        "sha_status": sha_status,
        "signature_status": signature_status,
        "payloads": payloads,
        "recommended_command": (
            "Review the verified runtime package locally"
            if verified_runtime_only else _recommended_dcentos_command(input_path, valid, signature_status)
        ),
        "next_step_state": (
            "verified_runtime_only" if verified_runtime_only else _dcentos_next_step_state(valid, signature_status)
        ),
        "device_contact": DEVICE_CONTACT,
    }


def _dcentos_structural_errors(
    data: dict[str, Any],
    prefix: str,
    payloads: list[dict[str, Any]],
    signature_status: str,
) -> list[str]:
    errors = []
    if data.get("product") != "DCENT_OS":
        errors.append("Manifest product must be DCENT_OS.")
    if _first_present(data, "package_type", "packageType") != "sysupgrade":
        errors.append("Manifest package type must be sysupgrade.")
    board = _first_present(data, "board", "board_target", "boardTarget")
    if not isinstance(board, str) or not board:
        errors.append("Manifest is missing board/board_target.")
    elif prefix and prefix != f"sysupgrade-{board}":
        errors.append(f"Sysupgrade directory {prefix} does not match board {board}.")
    payload_names = {payload.get("name") for payload in payloads}
    required_payloads = (
        ("kernel", "rootfs", "metadata", "verification_key")
        if data.get("manifest_profile") == "dcentos.sysupgrade-authority/v1"
        else ("kernel", "rootfs")
    )
    for required in required_payloads:
        if required not in payload_names:
            errors.append(f"Manifest is missing required {required} payload.")
    for required in required_payloads:
        payload = _payload_by_name(payloads, required)
        if payload and payload.get("sha_status") != "ok":
            errors.append(f"Payload {required} sha256 status is {payload.get('sha_status')}.")
        if payload and payload.get("size_status") != "ok":
            errors.append(f"Payload {required} size status is {payload.get('size_status')}.")
    if signature_status == "invalid":
        errors.append("Package signature is invalid.")
    return errors


def _dcentos_overall_sha_status(payloads: list[dict[str, Any]]) -> str:
    required = [_payload_by_name(payloads, name) for name in ("kernel", "rootfs")]
    if any(payload is None for payload in required):
        return "failed"
    statuses = [str(payload.get("sha_status")) for payload in required if payload]
    return "ok" if statuses and all(status == "ok" for status in statuses) else "failed"


def _recommended_dcentos_command(input_path: Path, valid: bool, signature_status: str) -> str:
    if not valid:
        return "Fix local manifest/package before any install or sysupgrade action"
    if signature_status != "signed":
        return "Sign package before install; unsigned sysupgrade requires controlled lab override"
    return f"Local package is ready for a separate target dry-run: dcent install <target-ip> -f {_quote_path(input_path)} --dry-run"


def _dcentos_next_step_state(valid: bool, signature_status: str) -> str:
    if not valid:
        return "blocked_local_invalid"
    if signature_status != "signed":
        return "local_ok_unsigned_lab_only"
    return "local_ok_target_preflight_required"


def _recommended_command(
    *,
    valid: bool,
    manifest_path: Path,
    selected_payload_path: Path | None,
    required_payload_name: str | None,
    update_payload: dict[str, Any] | None,
    factory_payload: dict[str, Any] | None,
) -> str:
    if not valid:
        return "Fix local manifest/package before any install, OTA, or flash action"

    if selected_payload_path is not None and required_payload_name == "factory":
        return f"Local factory payload is ready for an explicit USB dry-run: dcent flash --serial <PORT> --firmware {_quote_path(selected_payload_path)} --dry-run"
    if selected_payload_path is not None and required_payload_name == "update":
        return (
            "Local update payload passed artifact checks; target preflight is still required. "
            f"Review the target-contacting OTA plan first: dcent ota update <target-ip> --firmware {_quote_path(selected_payload_path)} --dry-run"
        )

    if update_payload and update_payload.get("path"):
        update_path = manifest_path.parent / str(update_payload["path"])
        return (
            "Local update payload passed artifact checks; target preflight is still required. "
            f"Review the target-contacting OTA plan first: dcent ota update <target-ip> --firmware {_quote_path(update_path)} --dry-run"
        )
    if factory_payload and factory_payload.get("path"):
        factory_path = manifest_path.parent / str(factory_payload["path"])
        return f"Local factory payload is ready for an explicit USB dry-run: dcent flash --serial <PORT> --firmware {_quote_path(factory_path)} --dry-run"
    return "No install, OTA, or flash command recommended from local metadata"


def _quote_path(path: Path) -> str:
    text = str(path)
    if re.search(r"\s", text):
        return f'"{text}"'
    return text


def _format_size(value: Any) -> str:
    if not isinstance(value, int):
        return "unknown"
    if value >= 1024 * 1024:
        return f"{value / (1024 * 1024):.1f} MB"
    if value >= 1024:
        return f"{value / 1024:.1f} KB"
    return f"{value} B"


def _payload_sizes_summary(payloads: list[dict[str, Any]]) -> str:
    parts = []
    for payload in payloads:
        name = payload.get("name") or "unknown"
        declared = _format_size(payload.get("declared_size"))
        local = _format_size(payload.get("local_size"))
        parts.append(f"{name}={declared}/local:{local}")
    return ";".join(parts)


def _payloads_table_text(payloads: list[dict[str, Any]]) -> str:
    if not payloads:
        return "none"
    parts = []
    for payload in payloads:
        parts.append(
            f"{payload.get('name')}: {_format_size(payload.get('declared_size'))} "
            f"(local {_format_size(payload.get('local_size'))}, sha {payload.get('sha_status')})"
        )
    return "\n".join(parts)


def _format_csv(result: dict[str, Any]) -> str:
    output = io.StringIO()
    fieldnames = [
        "input_path",
        "manifest_path",
        "valid",
        "inspection_scope",
        "proof_ladder_state",
        "package_family",
        "product",
        "family",
        "package_type",
        "artifact_kind",
        "maturity",
        "installable",
        "board_target",
        "device_model",
        "version",
        "slot_size",
        "update_fits_slot",
        "slot_fit",
        "payload_sizes",
        "sha_status",
        "factory_flash_map_status",
        "signature_status",
        "archive_signature_status",
        "archive_sha256",
        "target_side_sysupgrade",
        "toolbox_install_mode",
        "toolbox_target_side_sysupgrade",
        "next_step_state",
        "recommended_command",
        "detail",
        "device_contact",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerow({
        "input_path": result.get("input_path", ""),
        "manifest_path": result.get("manifest_path", ""),
        "valid": result.get("valid", False),
        "inspection_scope": result.get("inspection_scope", INSPECTION_SCOPE),
        "proof_ladder_state": result.get("proof_ladder_state", PROOF_LADDER_STATE),
        "package_family": result.get("package_family", ""),
        "product": result.get("product", ""),
        "family": result.get("family", ""),
        "package_type": result.get("package_type", ""),
        "artifact_kind": result.get("artifact_kind", result.get("package_type", "")),
        "maturity": result.get("maturity", ""),
        "installable": result.get("installable", ""),
        "board_target": result.get("board_target", ""),
        "device_model": result.get("device_model", ""),
        "version": result.get("version", ""),
        "slot_size": result.get("slot_size", ""),
        "update_fits_slot": result.get("update_fits_slot", ""),
        "slot_fit": result.get("slot_fit", ""),
        "payload_sizes": _payload_sizes_summary(result.get("payloads", [])),
        "sha_status": result.get("sha_status", ""),
        "factory_flash_map_status": result.get("factory_flash_map_status", ""),
        "signature_status": result.get("signature_status", ""),
        "archive_signature_status": result.get("archive_signature_status", ""),
        "archive_sha256": result.get("archive_sha256", ""),
        "target_side_sysupgrade": result.get("target_side_sysupgrade", ""),
        "toolbox_install_mode": result.get("toolbox_install_mode", ""),
        "toolbox_target_side_sysupgrade": result.get("toolbox_target_side_sysupgrade", ""),
        "next_step_state": result.get("next_step_state", ""),
        "recommended_command": result.get("recommended_command", ""),
        "detail": result.get("detail", ""),
        "device_contact": result.get("device_contact", DEVICE_CONTACT),
    })
    return output.getvalue()


def _print_table(console: Console, result: dict[str, Any]) -> None:
    table = Table(title="Package Inspection")
    table.add_column("Field", style="cyan", no_wrap=True)
    table.add_column("Value")

    table.add_row("Input", str(result.get("input_path", "")))
    table.add_row("Manifest", str(result.get("manifest_path", "")))
    table.add_row("Inspection scope", str(result.get("inspection_scope", INSPECTION_SCOPE)))
    table.add_row("Proof ladder state", str(result.get("proof_ladder_state", PROOF_LADDER_STATE)))
    table.add_row("Package family", str(result.get("package_family") or result.get("product") or "unknown"))
    table.add_row("Product", str(result.get("product") or "unknown"))
    if result.get("next_step_state") == "verified_runtime_only":
        validity = "[green]verified (runtime only)[/green]"
    elif result.get("valid"):
        validity = (
            "[green]valid (non-installable)[/green]"
            if result.get("installable") is False
            else "[green]valid[/green]"
        )
    else:
        validity = "[red]invalid[/red]"
    table.add_row("Local validity", validity)
    table.add_row("Package type", str(result.get("package_type") or "unknown"))
    if result.get("artifact_kind"):
        table.add_row("Artifact kind", str(result["artifact_kind"]))
    if result.get("maturity"):
        table.add_row("Maturity", str(result["maturity"]))
    if "installable" in result:
        installable = result["installable"]
        if isinstance(installable, bool):
            installable_text = str(installable).lower()
        else:
            installable_text = str(installable or "unknown")
        table.add_row("Installable", installable_text)
    table.add_row("Board target", str(result.get("board_target") or "unknown"))
    table.add_row("Device model", str(result.get("device_model") or "unknown"))
    table.add_row("Version", str(result.get("version") or "unknown"))
    table.add_row("Manifest slot fit", f"{result.get('slot_fit')} (slot {_format_size(result.get('slot_size'))})")
    table.add_row("Payload sizes", _payloads_table_text(result.get("payloads", [])))
    table.add_row("SHA status", str(result.get("sha_status", "unknown")))
    if result.get("factory_flash_map_status"):
        table.add_row("Factory flash map", str(result.get("factory_flash_map_status")))
    if result.get("signature_status"):
        table.add_row("Signature", str(result.get("signature_status")))
    if result.get("archive_signature_status"):
        table.add_row("Detached archive signature", str(result["archive_signature_status"]))
    if result.get("package_family") == "DCENT_OS":
        table.add_row("Target-side sysupgrade", str(result.get("target_side_sysupgrade")))
        table.add_row("Toolbox install mode", str(result.get("toolbox_install_mode") or "unknown"))
        table.add_row("Toolbox target sysupgrade", str(result.get("toolbox_target_side_sysupgrade")))
    table.add_row("Next step state", str(result.get("next_step_state", "unknown")))
    table.add_row("Suggested next step", str(result.get("recommended_command", "")))
    table.add_row("Device contact", str(result.get("device_contact", DEVICE_CONTACT)))
    table.add_row("Detail", str(result.get("detail", "")))

    console.print(table)
