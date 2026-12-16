# SPDX-License-Identifier: GPL-3.0-only
"""Installed Toolbox entry points for signed Amlogic development cards."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from dcent_toolbox.core.current_sd_copy import CopyError
from dcent_toolbox.core.s23_hydro_model_media import MANAGEMENT_MEDIA_PROFILES, S19J_PRO_NOPIC_MODELS, verify_local_model
from dcent_toolbox.core.sdcard_devices import DeviceSelectionError


def register(subparsers: argparse._SubParsersAction) -> None:
    for profile in MANAGEMENT_MEDIA_PROFILES.values():
        model = subparsers.add_parser(f"{profile.slug}-model", help=f"Verify or prepare the signed {profile.title} QEMU card")
        actions = model.add_subparsers(dest="s23_hydro_model_action", required=True)
        stock_nopic = profile in S19J_PRO_NOPIC_MODELS
        available = ("verify", "prepare", "readback") if stock_nopic else ("verify", "prepare")
        for action in available:
            parser = actions.add_parser(action, allow_abbrev=False,
                                        help="Compare a prepared card with the authenticated stock model" if action == "readback" else None)
            parser.add_argument("--board-target", choices=(profile.target,), default=profile.target)
            parser.add_argument("--model-dir", type=Path, required=True, help="Signed management bundle directory")
            parser.add_argument("--model-public-key", type=Path, required=True, help="Independent Ed25519 public key")
            parser.add_argument("--image", type=Path, required=True, help="Ordinary .img or .img.gz")
            parser.add_argument("--trusted-key", type=Path, required=True, help="Independent RSA-2048 FIT public key")
            parser.add_argument("--expected-image-sha256", required=True, help="Independently retained raw-image SHA-256")
            if stock_nopic:
                parser.add_argument("--stock-evidence", type=Path, metavar="FILE",
                                    required=action == "readback",
                                    help="Saved exact stock controller and hashboard observations. Requires --stock-bmu.")
                parser.add_argument("--stock-bmu", type=Path, metavar="FILE",
                                    required=action == "readback",
                                    help="Original Bitmain merge. Requires --stock-evidence.")
            if action == "prepare":
                parser.add_argument("--output", type=Path, required=True, help="New ordinary .img in an owned directory")
            if action == "readback":
                parser.add_argument("--device", required=True, help="Whole raw path from sdcard devices --for-readback")
            parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    profile = MANAGEMENT_MEDIA_PROFILES[args.board_target]
    action = args.s23_hydro_model_action
    readback = action == "readback"
    stock_preflight = None
    model_report = None
    try:
        stock_evidence = getattr(args, "stock_evidence", None)
        stock_bmu = getattr(args, "stock_bmu", None)
        if readback or stock_evidence is not None or stock_bmu is not None:
            from .controlboard_route import review_nopic_stock_source

            if stock_evidence is None or stock_bmu is None:
                raise ValueError("Supply --stock-evidence and --stock-bmu together.")
            stock_preflight = review_nopic_stock_source(stock_evidence, stock_bmu, profile)
        output = None if readback else getattr(args, "output", None)
        model_report = verify_local_model(args.image, args.trusted_key, args.expected_image_sha256,
                                          args.model_dir, args.model_public_key, output=output, model=profile)
        result = _read_model_card(args.device, model_report) if readback else model_report
        status = 2 if readback and not result["success"] else 0
    except (OSError, ValueError, RuntimeError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        result = {"state": profile.slug.replace("-", "_") + "_model_refused", "action": action,
                  "board_target": profile.target, "reason": str(error), "model_only": True,
                  "boot_or_install_authority": False, "physical_boot_verified": False,
                  "device_write_performed": False, "device_contact": "none", "network_contact": "none",
                  "output_created": isinstance(error, CopyError) and error.outcome.get("output_created", False)}
        if readback:
            result.update(state="card_readback_refused", success=False, proof_scope="no_complete_readback", device=args.device)
            if model_report is not None:
                result["device_contact"] = "local_sd_card_check_attempted"
            if isinstance(error, DeviceSelectionError):
                result["device_reason"] = error.reason
        status = 2
    if readback and model_report is not None:
        result.update(model_report=model_report, hashboard=profile.model_variant)
    if stock_preflight is not None and (readback or status == 0):
        result.update(stock_lineage_verified=True, stock_preflight=stock_preflight)
    if args.output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    keys = ("state", "action", "board_target", "image_sha256", "input_format", "output_created",
            "stock_lineage_verified", "model_only", "boot_or_install_authority", "reason",
            "hashboard", "device", "bytes_read", "sha256_source", "sha256_readback", "device_reason")
    summary = {key: result[key] for key in keys if key in result}
    if args.output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for key, value in summary.items():
            print(f"{key.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status


def _read_model_card(device: str, model: dict) -> dict:
    from dcent_toolbox.core.sdcard_writer import readback_sdcard

    result = readback_sdcard(device, model["image_bytes"], model["image_sha256"])
    result.update(action="readback", board_target=model["board_target"], model_only=True,
                  boot_or_install_authority=False, physical_boot_verified=False, output_created=False,
                  device_write_performed=False, device_contact="local_sd_card", network_contact="none")
    if result["success"]:
        result["proof_scope"] = "signed_stock_amlogic_nopic_full_image_readback"
    else:
        result.update(proof_scope="full_image_digest_mismatch",
                      reason="The card differs from the authenticated Amlogic NoPIC model image.")
    return result
