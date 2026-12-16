# SPDX-License-Identifier: GPL-3.0-only
"""Local ePIC UMC recovery archive and SD image commands."""

import argparse
import csv
import json
from pathlib import Path
import sys

from dcent_toolbox.core import epic_umc_sd_recovery as recovery
from dcent_toolbox.core.epic_umc_source_management import (
    prepare_source_autoboot,
    verify_source_autoboot,
    verify_source_management,
)
from dcent_toolbox.core.current_sd_copy import CopyError


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "epic-umc-recovery", help="Verify and prepare an exact ePIC UMC recovery image as an ordinary file",
    )
    commands = parser.add_subparsers(dest="epic_umc_recovery_action", required=True)
    variants = commands.add_parser("variants", help="List the published recovery archive names and SHA-256 pins")
    variants.set_defaults(func=run_variants)
    for action, help_text in (
        ("inspect", "Verify the original vendor ZIP, raw image and both GPT copies"),
        ("prepare", "Write and independently read back the original raw image in a new directory"),
        ("resume", "Finish an exact interrupted local image copy"),
        ("verify", "Check an ordinary raw image against the exact release pin"),
    ):
        command = commands.add_parser(action, help=help_text)
        command.add_argument("--rail", choices=tuple(recovery.PROFILES), required=True)
        if action == "verify":
            command.add_argument("--image", required=True, type=Path)
        else:
            command.add_argument("--archive", required=True, type=Path)
        if action == "inspect":
            command.add_argument("--boot-contract", action="store_true",
                                 help="Check the STM32 first stage, FIP roles and SDRAM configuration")
        if action in {"prepare", "resume"}:
            command.add_argument("--directory", required=True, type=Path)
        command.set_defaults(func=run)

    source_sd = subparsers.add_parser(
        "epic-umc-source-management", help="Check an ordinary ePIC UMC source-built management SD bundle",
    )
    actions = source_sd.add_subparsers(dest="epic_umc_source_management_action", required=True)
    for action, help_text, receipt in (
        ("verify", "Verify an exact management image and its companion outputs", "SOURCE-SD.json"),
        ("verify-autoboot", "Verify the automatic SD image, compiled loader and companion outputs", "AUTOBOOT-SD.json"),
        ("prepare-autoboot", "Prepare an automatic SD bundle in a new directory", "AUTOBOOT-SD.json"),
        ("resume-autoboot", "Finish a verified interrupted automatic SD preparation", "AUTOBOOT-SD.json"),
    ):
        verify = actions.add_parser(action, help=help_text)
        verify.add_argument("--rail", choices=tuple(recovery.PROFILES), required=True)
        verify.add_argument("--directory", required=True, type=Path)
        verify.add_argument("--receipt-sha256", required=True, help=f"Independently obtained SHA-256 of {receipt}")
        if action in {"prepare-autoboot", "resume-autoboot"}:
            verify.add_argument("--output", required=True, type=Path, help="Owned ordinary output directory")
        if action != "verify":
            verify.add_argument("--model", help="Exact single Antminer model observed by the operator")
            verify.add_argument("--hashboard", help="Observed hashboard ID from that model")
        verify.set_defaults(func=run_source_management)


def run_source_management(args) -> int:
    action = getattr(args, "epic_umc_source_management_action", "verify")
    try:
        if action in {"prepare-autoboot", "resume-autoboot"}:
            result = prepare_source_autoboot(args.directory, args.rail, args.receipt_sha256, args.output,
                                             model=args.model, hashboard=args.hashboard,
                                             resume=action == "resume-autoboot")
        elif action == "verify-autoboot":
            result = verify_source_autoboot(args.directory, args.rail, args.receipt_sha256,
                                            model=args.model, hashboard=args.hashboard)
        else:
            result = verify_source_management(args.directory, args.rail, args.receipt_sha256)
        status = 0
    except (OSError, ValueError) as error:
        flavor = "management" if action == "verify" else "autoboot"
        result = {"state": f"epic_umc_source_{flavor}_sd_refused", "rail": args.rail, "reason": str(error),
                  "device_contact": "none", "block_device_write_authorized": False}
        if isinstance(error, CopyError):
            result.update(error.outcome)
        status = 2
    output_format = getattr(args, "output_format", "table")
    if output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    elif output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(result))
        writer.writeheader()
        writer.writerow(result)
    else:
        stream = sys.stderr if status else sys.stdout
        for name, value in result.items():
            print(f"{name.replace('_', ' ').capitalize()}  {value}", file=stream)
    return status


def run_variants(args) -> int:
    result = recovery.list_variants()
    output_format = getattr(args, "output_format", "table")
    if output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    elif output_format == "csv":
        fields = ("rail", "label", "board_family", "release", "archive_name", "archive_bytes", "archive_sha256")
        writer = csv.DictWriter(sys.stdout, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(result["variants"])
    else:
        print(f"ePIC UMC replacement-board recovery  {result['publisher_release_url']}")
        for variant in result["variants"]:
            print(f"\n{variant['label']}  --rail {variant['rail']}")
            print(f"  Archive  {variant['archive_name']}")
            print(f"  SHA-256  {variant['archive_sha256']}")
        print("\nSelect the exact rail for ordinary-file inspect, prepare, resume or verify.")
        print(f"Signed QEMU development model documentation  {result['qemu_model_documentation']}")
        print(f"Source-built early boot documentation  {result['source_early_boot_documentation']}")
        print(f"Source SD with a development management root  {result['source_management_documentation']}")
        for variant in result["variants"]:
            print(f"  {variant['source_management_model_command']}")
        print(f"Source SD with automatic removable-media boot  {result['source_autoboot_documentation']}")
        for variant in result["variants"]:
            print(f"  {variant['source_autoboot_prepare_command']}")
    return 0


def run(args) -> int:
    action = args.epic_umc_recovery_action
    status = 0
    try:
        if action == "inspect":
            result = recovery.inspect_archive(args.archive, args.rail, boot_contract=args.boot_contract)
        elif action == "verify":
            result = recovery.verify_image(args.image, args.rail)
        else:
            result = recovery.prepare_image(args.archive, args.rail, args.directory, resume=action == "resume")
    except (OSError, ValueError) as error:
        result = {"state": "epic_umc_recovery_refused", "rail": args.rail, "reason": str(error),
                  "device_contact": "none", "block_device_write_authorized": False}
        if isinstance(error, CopyError):
            result.update(error.outcome)
        status = 2
    output_format = getattr(args, "output_format", "table")
    if output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        fields = ("state", "rail", "release", "image_path", "image_sha256", "gpt_crc_and_backup_verified",
                  "full_output_readback", "retained_prefix_bytes", "block_device_write_authorized", "reason")
        values = {name: result[name] for name in fields if name in result}
        if boot := result.get("early_boot"):
            values.update(stm32_compatible=" ".join(boot["compatible"]), memory_bytes=boot["memory_bytes"],
                          ddr_frequency_khz=boot["ddr_frequency_khz"], resident_boot_trust_verified=False)
        if output_format == "csv":
            writer = csv.DictWriter(sys.stdout, fieldnames=list(values))
            writer.writeheader()
            writer.writerow(values)
        else:
            stream = sys.stderr if status else sys.stdout
            for name, value in values.items():
                print(f"{name.replace('_', ' ').capitalize()}  {value}", file=stream)
    return status
