# SPDX-License-Identifier: GPL-3.0-only
"""Toolbox commands for signed Cvitek development SD media."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from dcent_toolbox.core.cv1835_nopic_model_media import NOPIC_PROFILES, STANDARD_PROFILES, process_package


def register(subparsers: argparse._SubParsersAction) -> None:
    for name, profiles, label in (("cvitek-nopic-model", NOPIC_PROFILES, "Cvitek NoPIC"),
                                  ("cvitek-model", STANDARD_PROFILES, "Cvitek")):
        command = subparsers.add_parser(name, help=f"Verify or prepare a signed {label} development SD")
        actions = command.add_subparsers(dest="cvitek_model_action", required=True)
        for action in ("verify", "prepare"):
            child = actions.add_parser(action, allow_abbrev=False)
            child.add_argument("--board-target", choices=tuple(profiles), required=True)
            child.add_argument("--package", type=Path, required=True, help="Producer directory with QEMU-MODEL.json")
            child.add_argument("--receipt-sha256", required=True, help="Independently retained producer receipt SHA-256")
            if action == "prepare":
                child.add_argument("--output", type=Path, required=True, help="New ordinary output directory")
            child.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        result = process_package(args.board_target, args.package, args.receipt_sha256, output=getattr(args, "output", None))
        code = 0
    except (KeyError, OSError, TypeError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        kind = "cvitek_model" if args.board_target in STANDARD_PROFILES else "cvitek_nopic_model"
        result = {"state": f"signed_{kind}_refused", "board_target": args.board_target,
                  "reason": str(error), "model_only": True, "device_contact": "none"}
        code = 2
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return code
    summary = {field: result[field] for field in ("state", "board_target", "output", "receipt_sha256", "reason")
               if result.get(field) is not None}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=tuple(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for field, value in summary.items():
            print(f"{field.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if code else sys.stdout)
    return code
