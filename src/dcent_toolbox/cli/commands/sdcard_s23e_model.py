# SPDX-License-Identifier: GPL-3.0-only
"""Ordinary-file verification, copying and recovery of S23e U2H QEMU media."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

from dcent_toolbox.core.s23e_sd_inputs import TARGET


def register(subparsers: argparse._SubParsersAction) -> None:
    command = subparsers.add_parser("s23e-model", help="Verify, copy or recover signed S23e U2H QEMU media")
    actions = command.add_subparsers(dest="s23e_model_action", required=True)
    for name, help_text in (
        ("verify", "Verify a producer or recovered model package"),
        ("prepare", "Copy a verified model package to a new directory"),
        ("recover", "Keep a used model card's DATA while replacing its signed BOOT"),
    ):
        child = actions.add_parser(name, help=help_text, allow_abbrev=False)
        child.add_argument("--board-target", required=True, choices=(TARGET,))
        child.add_argument("--model-fit-checker", type=Path, help="Optional pinned U-Boot host cross-check")
        if name == "recover":
            child.add_argument("--current-base", type=Path, required=True, help="Current producer or recovered package")
            child.add_argument("--replacement-base", type=Path, required=True, help="Replacement pristine producer package")
            child.add_argument("--used-card", type=Path, required=True, help="Ordinary current model card containing saved DATA")
            for role in ("current", "replacement"):
                child.add_argument(f"--{role}-receipt-sha256", required=True, help=f"Independently retained {role} receipt SHA-256")
        else:
            child.add_argument("--package", type=Path, required=True, help="Directory containing QEMU-MODEL.json and its files")
            child.add_argument("--receipt-sha256", required=True, help="Independently retained QEMU-MODEL.json SHA-256")
        if name != "verify":
            child.add_argument("--output", required=True, type=Path, help="New ordinary directory under an owned parent")
        child.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    from dcent_toolbox.core import s23e_model_media as media

    action = args.s23e_model_action
    try:
        if action == "recover":
            result = media.recover(
                current_base=args.current_base, current_receipt_sha256=args.current_receipt_sha256,
                used_card=args.used_card, replacement_base=args.replacement_base,
                replacement_receipt_sha256=args.replacement_receipt_sha256,
                model_fit_checker=args.model_fit_checker, output=args.output,
            )
            result = {**result, "model_owner_handoff": media.model_owner_handoff(result["fit_members"])}
        elif action == "prepare":
            result = media.prepare_package(args.package, args.receipt_sha256, args.model_fit_checker, args.output)
        else:
            result = media.verify_package(args.package, args.receipt_sha256, args.model_fit_checker)
        status = 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        result = {
            "state": "s23e_model_refused", "board_target": TARGET, "reason": str(error),
            "model_only": True, "permits_hardware_publication": False, "device_contact": "none", "network_contact": "none",
        }
        status = 2
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    keys = ("state", "board_target", "package_role", "output", "receipt_sha256", "model_owner_handoff", "model_only", "reason")
    summary = {key: result[key] for key in keys if key in result}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for key, value in summary.items():
            print(f"{key.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status
