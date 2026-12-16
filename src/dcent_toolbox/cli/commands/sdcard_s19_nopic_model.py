# SPDX-License-Identifier: GPL-3.0-only
"""Installed Toolbox commands for signed Zynq idle development media."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import UnsupportedAlgorithm

from dcent_toolbox.core.s19_nopic_model_media import (
    PROFILES, T21_PROFILES, model_state_prefix, process_package, recover_package,
)
from dcent_toolbox.core import s19j_xp_zynq_reference as s19j_xp
from dcent_toolbox.core.s21_hydro_hv_model import MODELS as HYDRO_HV_MODELS
from dcent_toolbox.core.s21e_xp_h6_model import TARGET as H6_TARGET
from dcent_toolbox.core.zynq_stock_boot_inputs import S21E_HYDRO


def register(subparsers: argparse._SubParsersAction) -> None:
    _register_model(subparsers, "s19-nopic-model", "S19 NoPIC Zynq", tuple(PROFILES))
    _register_model(subparsers, "t21-zynq-model", "T21 Zynq", tuple(T21_PROFILES))
    _register_model(subparsers, "s21e-hydro-model", "S21e Hydro FR-1.42 Zynq", (S21E_HYDRO.target,))
    _register_model(subparsers, "s21-hydro-hv-model", "S21 Hydro HV Zynq", tuple(HYDRO_HV_MODELS))
    _register_model(subparsers, "s21e-xp-h6-model", "S21e XP Hydro H6 Zynq", (H6_TARGET,))
    _register_model(subparsers, s19j_xp.COMMAND, "S19j XP BHB56804- Zynq", (s19j_xp.TARGET,), recover=False)


def _register_model(subparsers, name, label, targets, *, recover=True):
    actions_label = "Verify, prepare or recover" if recover else "Verify or prepare"
    command = subparsers.add_parser(name, help=f"{actions_label} signed {label} QEMU media")
    actions = command.add_subparsers(dest="nopic_model_action", required=True)
    for action in ("verify", "prepare"):
        child = actions.add_parser(action, allow_abbrev=False)
        child.add_argument("--board-target", required=True, choices=targets)
        child.add_argument("--package", required=True, type=Path, help="Package containing QEMU-MODEL.json")
        child.add_argument("--receipt-sha256", required=True, help="Independently retained model receipt SHA-256")
        if action == "prepare":
            child.add_argument("--output", required=True, type=Path, help="New ordinary output directory")
        child.set_defaults(func=run)
    if not recover:
        return
    recovery = actions.add_parser("recover", allow_abbrev=False, help="Replace verified model BOOT and keep the complete used DATA")
    recovery.add_argument("--board-target", required=True, choices=targets)
    recovery.add_argument("--current-package", required=True, type=Path, help="Signed current or recovered package matching the used BOOT")
    recovery.add_argument("--replacement-package", required=True, type=Path, help="Original signed same-target producer package supplying BOOT")
    for role in ("current", "replacement"):
        recovery.add_argument(f"--{role}-receipt-sha256", required=True, help=f"Independent {role} receipt SHA-256")
    recovery.add_argument("--used-card", required=True, type=Path, help="Matching ordinary raw model snapshot with DATA to retain")
    recovery.add_argument("--output", required=True, type=Path, help="New ordinary output package directory")
    recovery.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        if args.nopic_model_action == "recover":
            result = recover_package(
                args.board_target, current_package=args.current_package, current_receipt_sha256=args.current_receipt_sha256,
                replacement_package=args.replacement_package, replacement_receipt_sha256=args.replacement_receipt_sha256,
                used_card=args.used_card, output=args.output,
            )
        else:
            result = process_package(args.board_target, args.package, args.receipt_sha256, output=getattr(args, "output", None))
        status = 0
    except (OSError, ValueError, TypeError, KeyError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        result = {"state": model_state_prefix(args.board_target) + "_media_refused", "board_target": args.board_target,
                  "reason": str(error), "model_only": True, "device_contact": "none"}
        status = 2
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    fields = ("state", "board_target", "output", "receipt_sha256", "published_receipt_sha256", "reason")
    summary = {field: result[field] for field in fields if result.get(field) is not None}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for field, value in summary.items():
            print(f"{field.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status
