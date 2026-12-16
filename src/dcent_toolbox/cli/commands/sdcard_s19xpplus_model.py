# SPDX-License-Identifier: GPL-3.0-only
"""Owner-file preparation for the signed S19 XP+ air QEMU cards."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import sys

from dcent_toolbox.core.current_sd_copy import CopyError
from dcent_toolbox.core.s19xpplus_fit_media import PROFILES, verify_local_model


def register(subparsers: argparse._SubParsersAction) -> None:
    command = subparsers.add_parser(
        "s19xpplus-model", help="Verify or prepare S19 XP+ air Xilinx and Cvitek QEMU cards",
        description="Authenticate signed development cards using ordinary Linux files for offline CPU-model testing.",
    )
    actions = command.add_subparsers(dest="xpplus_model_action", required=True)
    for action, help_text in (("verify", "Authenticate a raw or packed ordinary model image"),
                              ("prepare", "Publish an authenticated model image as a new ordinary .img")):
        child = actions.add_parser(action, help=help_text, allow_abbrev=False)
        child.add_argument("--board-target", required=True, choices=PROFILES)
        child.add_argument("--image", required=True, type=Path, help="Ordinary .img or .img.gz")
        child.add_argument("--trusted-key", required=True, type=Path, help="Independent RSA-2048 public key PEM")
        child.add_argument("--expected-image-sha256", required=True, help="Independently retained raw-image SHA-256")
        if action == "prepare":
            child.add_argument("--output", required=True, type=Path, help="New ordinary .img in an owned directory")
        child.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        result = verify_local_model(args.board_target, args.image, args.trusted_key, args.expected_image_sha256,
                                    output=getattr(args, "output", None))
        status = 0
    except (OSError, ValueError) as error:
        result = {"state": "s19xpplus_model_refused", "action": args.xpplus_model_action,
                  "board_target": args.board_target, "reason": str(error), "model_only": True,
                  "boot_or_install_authority": False, "physical_boot_verified": False,
                  "device_write_performed": False, "device_contact": "none", "network_contact": "none",
                  "output_created": isinstance(error, CopyError) and error.outcome.get("output_created", False)}
        status = 2
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    keys = ("state", "action", "board_target", "hashboard", "image_sha256", "input_format", "output_created",
            "model_only", "boot_or_install_authority", "reason")
    summary = {key: result[key] for key in keys if key in result}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for key, value in summary.items():
            print(f"{key.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status
