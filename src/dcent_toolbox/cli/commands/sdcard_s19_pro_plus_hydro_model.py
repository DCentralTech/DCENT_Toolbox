# SPDX-License-Identifier: GPL-3.0-only
"""Installed ordinary-file commands for the signed S19 Pro+ Hydro model."""

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from dcent_toolbox.core import s19_pro_plus_hydro_model_media as media


def register(subparsers: argparse._SubParsersAction) -> None:
    model = subparsers.add_parser("s19-pro-plus-hydro-model", help="Verify or prepare the signed S19 Pro+ Hydro model")
    actions = model.add_subparsers(dest="model_action", required=True)
    for action in ("verify", "prepare"):
        command = actions.add_parser(action, allow_abbrev=False)
        command.add_argument("--package", type=Path, required=True, help="Signed ordinary model package directory")
        command.add_argument("--receipt-sha256", required=True, help="Independent SHA-256 of the model receipt")
        command.add_argument("--stock-bmu", type=Path, required=True, help="Exact original Bitmain March 2023 Pro+ Hydro BMU")
        command.add_argument("--stock-inputs", type=Path, required=True, help="Verified Toolbox stock boot-input export directory")
        if action == "prepare":
            command.add_argument("--output", type=Path, required=True, help="New ordinary package directory")
            command.add_argument("--used-card", type=Path, help="Matching ordinary model SD image whose complete DATA to retain")
        command.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        result = media.verify_or_prepare(args.package, args.receipt_sha256, args.stock_bmu, args.stock_inputs,
                                         output=getattr(args, "output", None), used_card=getattr(args, "used_card", None))
        status = 0
    except (OSError, ValueError, RuntimeError, KeyError, TypeError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        result = {"state": "s19_pro_plus_hydro_model_refused", "board_target": media.TARGET, "reason": str(error),
                  "model_only": True, "device_contact": "none", "permits_hardware_publication": False}
        status = 2
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    keys = ("state", "board_target", "receipt_sha256", "output", "retained_used_data", "published_receipt_sha256", "reason")
    summary = {key: result[key] for key in keys if key in result}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for key, value in summary.items():
            print(f"{key.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status
