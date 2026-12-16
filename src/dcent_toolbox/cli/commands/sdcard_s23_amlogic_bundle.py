# SPDX-License-Identifier: GPL-3.0-only
"""Installed Toolbox interface for complete signed S23 Amlogic QEMU boot bundles."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from dcent_toolbox.core.s23_amlogic_boot_bundle import ModelBootTrust, copy_boot_bundle, prepare_boot_bundle, verify_boot_bundle
from dcent_toolbox.core.s23_hydro_model_media import BOOT_BUNDLE_PROFILES


def register(subparsers: argparse._SubParsersAction) -> None:
    bundle = subparsers.add_parser("amlogic-model-boot-bundle", aliases=["s23-amlogic-boot-bundle"],
                                  help="Prepare, verify, copy or resume a signed Amlogic QEMU boot bundle")
    actions = bundle.add_subparsers(dest="s23_boot_bundle_action", required=True)
    for action in ("prepare", "verify", "copy", "resume"):
        parser = actions.add_parser(action, allow_abbrev=False)
        parser.add_argument("--board-target", choices=tuple(BOOT_BUNDLE_PROFILES), required=True)
        parser.add_argument("--model-dir", type=Path, required=True, help="Signed management bundle directory")
        parser.add_argument("--model-public-key", type=Path, required=True, help="Independent Ed25519 public key")
        parser.add_argument("--trusted-key", type=Path, required=True, help="Independent RSA-2048 FIT public key")
        parser.add_argument("--expected-image-sha256", required=True, help="Independently retained raw image SHA-256")
        if action == "prepare":
            parser.add_argument("--boot-assets", type=Path, required=True, help="Directory with the model loader and control DTB")
            parser.add_argument("--image", type=Path, required=True, help="Ordinary .img or .img.gz input")
            parser.add_argument("--output", type=Path, required=True, help="New directory for the verified boot bundle")
        else:
            parser.add_argument("--bundle", type=Path, required=True, help="Complete source boot bundle")
            if action in ("copy", "resume"):
                parser.add_argument("--output", type=Path, required=True,
                                    help="New bundle directory for copy or existing private directory for resume")
        parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    trust = ModelBootTrust(args.model_dir, args.model_public_key, args.trusted_key, args.expected_image_sha256)
    action = args.s23_boot_bundle_action
    try:
        if action == "prepare":
            result = prepare_boot_bundle(args.board_target, args.boot_assets, args.image, trust, args.output)
        elif action in ("copy", "resume"):
            result = copy_boot_bundle(args.board_target, args.bundle, trust, args.output, resume=action == "resume")
        else:
            result = verify_boot_bundle(args.board_target, args.bundle, trust)
    except (OSError, ValueError, RuntimeError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        result = {"state": "signed_qemu_boot_bundle_refused", "action": action, "board_target": args.board_target,
                  "reason": str(error), "boot_or_install_authority": False, "device_contact": "none"}
    status = 2 if "reason" in result else 0
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    fields = ("state", "action", "board_target", "bundle", "receipt_sha256", "logical_bytes_written", "reason")
    summary = {field: result[field] for field in fields if field in result}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for field, value in summary.items():
            print(f"{field.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status
