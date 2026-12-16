# SPDX-License-Identifier: GPL-3.0-only
"""Verification, preparation and read-only card checks for signed BBCtrl models."""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import UnsupportedAlgorithm
from dcent_toolbox.core import am3_bb_merged_stock_boot_inputs as merged_stock
from dcent_toolbox.core import am3_bb_reference_model as reference
from dcent_toolbox.core.am3_bb_volatile_model import PROFILES, verify_local_model
from dcent_toolbox.core.current_sd_copy import CopyError
from dcent_toolbox.core.sdcard_devices import DeviceSelectionError


def register(subparsers: argparse._SubParsersAction) -> None:
    command = subparsers.add_parser(
        "bb-model", help="Verify, prepare or read back signed BBCtrl volatile model media",
        description="Authenticate exact signed development media with an independently trusted key and image digest. "
                    "Reference CPU models can be verified and prepared on ordinary host files. "
                    "The ZIP-backed stock card formats use Linux.",
    )
    actions = command.add_subparsers(dest="bb_model_action", required=True)
    for action, help_text in (("verify", "Authenticate a raw or packed ordinary model image"),
                              ("prepare", "Publish an authenticated model image as a new ordinary .img"),
                              ("readback", "Compare a stock C78 S19j Pro card with its authenticated model image")):
        child = actions.add_parser(action, help=help_text, allow_abbrev=False)
        if action == "readback":
            child.add_argument("--stock-evidence", required=True, type=Path,
                               help="Saved stock C78 controller and hashboard observations")
            child.add_argument("--device", required=True, help="Whole raw path from sdcard devices --for-readback")
        else:
            child.add_argument("--board-target", required=True, choices=(*PROFILES, *reference.PROFILES))
            child.add_argument("--hashboard", help="Exact hashboard selector for a board-specific model")
        child.add_argument("--image", required=True, type=Path, help="Original ordinary .img or .img.gz")
        child.add_argument("--stock-archive", "--stock-bmu", type=Path, required=action == "readback",
                           help="Original Bitmain stock input. For a S19j Pro NoPIC reference card, pair with --profile-evidence.")
        child.add_argument("--profile-evidence", type=Path, help="Exact compatibility observation JSON for the selected reference model")
        child.add_argument("--trusted-key", required=True, type=Path, help="Independent Ed25519 development public key PEM")
        child.add_argument("--expected-image-sha256", required=True, help="Independently retained SHA-256 of the raw image")
        if action == "prepare":
            child.add_argument("--output", required=True, type=Path, help="New ordinary .img in an owned directory")
        child.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    if args.bb_model_action == "readback":
        return run_readback(args)
    try:
        output = getattr(args, "output", None)
        if args.board_target in reference.PROFILES:
            if args.profile_evidence is None:
                raise ValueError("--profile-evidence is required for this BBCtrl CPU model")
            profile = reference.select_profile(args.board_target, args.hashboard)
            stock_receipt = None
            if args.stock_archive is not None:
                if profile.target != reference.S19J_PRO_NOPIC_TARGET:
                    raise ValueError("Combining stock inputs with a reference card requires the S19j Pro NoPIC BBCtrl model")
                stock_report = merged_stock.process_stock_boot_inputs(profile.target, args.stock_archive, "inspect")
                stock_receipt = stock_report["receipt"]
            result = reference.verify_local_model(profile, args.image, args.profile_evidence, args.trusted_key,
                                                  args.expected_image_sha256, output=output, stock_receipt=stock_receipt)
            if stock_receipt is not None:
                result.update(stock_lineage_verified=True, source_bmu=stock_receipt["source_bmu"],
                              selected_stock_member=stock_receipt["selected_inner_bmu"])
        else:
            if args.stock_archive is None:
                raise ValueError("--stock-archive or --stock-bmu is required for this BBCtrl model")
            if args.profile_evidence is not None:
                raise ValueError("--profile-evidence applies to BBCtrl reference models")
            hashboard = PROFILES[args.board_target].hashboard
            if hashboard is not None and args.hashboard != hashboard:
                raise ValueError(f"--hashboard {hashboard} is required for this exact BBCtrl model")
            if hashboard is None and args.hashboard is not None:
                raise ValueError("This BBCtrl model uses the exact stock source for its variant selection")
            result = verify_local_model(args.board_target, args.image, args.stock_archive, args.trusted_key,
                                        args.expected_image_sha256, output=output)
        status = 0
    except (OSError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        result = {"state": "bb_model_refused", "action": args.bb_model_action, "board_target": args.board_target,
                  "reason": str(error), "model_only": True, "boot_or_install_authority": False,
                  "device_write_performed": False, "device_contact": "none", "network_contact": "none",
                  "output_created": isinstance(error, CopyError) and error.outcome.get("output_created", False)}
        if output is not None:
            result["full_output_readback"] = isinstance(error, CopyError) and error.outcome.get("full_output_readback", False)
        status = 2
    return _emit(result, args.output_format, status)


def run_readback(args: argparse.Namespace) -> int:
    from dcent_toolbox.cli.commands.controlboard_route import review_c78_stock_model
    from dcent_toolbox.core.sdcard_writer import readback_sdcard

    receipt = {"action": "readback", "model_only": True, "boot_or_install_authority": False,
               "physical_boot_verified": False, "device_write_performed": False, "output_created": False,
               "network_contact": "none", "device": args.device}
    try:
        review = review_c78_stock_model(
            args.stock_evidence.expanduser(), args.stock_archive.expanduser(), args.image.expanduser(),
            args.trusted_key.expanduser(), args.expected_image_sha256, profile_evidence=args.profile_evidence,
        )
        model = review["report"]
        receipt.update(board_target=review["board_target"], hashboard=review["hashboard"],
                       stock_lineage_verified=review["stock_lineage_verified"], stock_preflight=review["stock_preflight"],
                       model_report=model)
        readback = readback_sdcard(args.device, model["image_bytes"], model["image_sha256"])
    except (OSError, RuntimeError, ValueError, UnsupportedAlgorithm, subprocess.SubprocessError) as error:
        receipt.update(state="card_readback_refused", success=False, proof_scope="no_complete_readback", reason=str(error))
        if isinstance(error, DeviceSelectionError):
            receipt["device_reason"] = error.reason
    else:
        receipt.update(readback)
        if readback["success"]:
            receipt["proof_scope"] = "signed_stock_c78_full_image_readback"
        else:
            receipt.update(proof_scope="full_image_digest_mismatch",
                           reason="The card differs from the authenticated C78 model image.")
    return _emit(receipt, args.output_format, 0 if receipt["success"] else 2)


def _emit(result: dict, output_format: str, status: int) -> int:
    if output_format == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
        return status
    if "profile_evidence" in result:
        result["hashboard"] = result["profile_evidence"]["hashboard"]
    keys = ("state", "action", "board_target", "hashboard", "image_path", "image_sha256", "input_format", "output_created",
            "full_output_readback", "stock_lineage_verified", "model_only", "boot_or_install_authority", "reason",
            "device", "bytes_read", "sha256_source", "sha256_readback", "device_reason")
    summary = {key: result[key] for key in keys if key in result}
    if output_format == "csv":
        writer = csv.DictWriter(sys.stdout, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    else:
        for key, value in summary.items():
            print(f"{key.replace('_', ' ').capitalize()}  {value}", file=sys.stderr if status else sys.stdout)
    return status
