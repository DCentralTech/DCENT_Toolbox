# SPDX-License-Identifier: GPL-3.0-only
"""Optional private entropy files; no device contact or release-image writes."""
from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
from pathlib import Path

FUND = "Support development: https://d-central.tech/fund/"


def register(subparsers):
    parent = subparsers.add_parser(
        "entropy", help="Prepare or rehearse optional private files on Linux",
        description="Prepare optional private entropy state, detached data or a file-only delivery rehearsal. Original signed images and normal installation remain unchanged. No physical device is written.",
        epilog=FUND)
    actions = parent.add_subparsers(dest="entropy_action", required=True)
    package = actions.add_parser("prepare-package", help="Create fresh private host-CRNG state", epilog=FUND)
    package.add_argument("--output", required=True, type=Path)
    package.add_argument("--helper", required=True, type=Path,
                         help="Caller-pinned native production seed-entropy ELF; caller verifies source/build provenance")
    package.add_argument("--helper-sha256", required=True)
    data = actions.add_parser("data", help="Validate or create fresh detached private data", epilog=FUND)
    for name, help_text in [
        ("image", "Pristine signed native image with all four original sidecars"),
        ("public-key", "Explicitly trusted release Ed25519 public key"),
        ("package", "Unused private entropy package"),
        ("output", "Fresh directory under a caller-private mode0700 parent"),
        ("tool-pins", "Explicit nine-tool path/SHA256 JSON manifest"),
    ]:
        data.add_argument("--"+name, required=True, type=Path, help=help_text)
    data.add_argument("--version", required=True)
    data.add_argument("--channel", choices=("beta", "stable"), default="beta")
    data.add_argument("--plan", action="store_true", help="Validate only; no claim, staging, formatting or data creation")
    rehearsal = actions.add_parser(
        "rehearse-file", help="Plan or perform one private ordinary-file delivery rehearsal",
        description="Authenticate the pristine source, then copy only to a fresh private ordinary file. Consumes a separate delivery claim; never writes a device or signs a personalized image.",
        epilog=FUND, allow_abbrev=False)
    for name, help_text in [
        ("image", "Original pristine signed native image with all four sidecars"),
        ("public-key", "Explicitly trusted Ed25519 public authority; never inferred from the image"),
        ("prepared", "Existing private data output from entropy data, containing data.ext4 and private-receipt.json"),
        ("package", "Original already claimed package used to prepare that detached data"),
        ("output", "Fresh ordinary-file output directory under a caller-owned mode0700 parent"),
    ]:
        rehearsal.add_argument("--"+name, required=True, type=Path, help=help_text)
    rehearsal.add_argument("--version", required=True)
    rehearsal.add_argument("--channel", choices=("beta", "stable"), default="beta")
    rehearsal.add_argument("--plan", action="store_true",
                           help="Validate without creating a delivery claim or personalized carrier; may retain a public-source snapshot and nonsecret plan")
    for parser in (package, data, rehearsal):
        parser.add_argument("--device-id", required=True, help="Operator declaration, not measured physical identity")
        parser.add_argument("--board-target", required=True)
        parser.add_argument("--transaction-id", required=True, help="Operator/install transaction UUID")
        parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    # Optional Linux feature only: registration and every existing command stay
    # importable on other hosts. No platform-specific core is imported there.
    if sys.platform != "linux":
        print(json.dumps({"status":"optional_entropy_requires_linux","installation_performed":False}),file=sys.stderr)
        return 1
    try:
        if args.entropy_action == "rehearse-file":
            return _run_rehearse_file(args)
        if args.entropy_action == "prepare-package":
            module = importlib.import_module("dcent_toolbox.core.device_entropy")
            argv = ["prepare", "--output", str(args.output), "--helper", str(args.helper),
                    "--helper-sha256", args.helper_sha256, "--board-target", args.board_target]
        else:
            module = importlib.import_module("dcent_toolbox.core.native_sd_entropy_data")
            argv = []
            for key in ("image","public_key","package","output","tool_pins","version","channel"):
                argv.extend(["--"+key.replace("_","-"),str(getattr(args,key))])
            argv.extend(["--target",args.board_target])
            if args.plan:
                argv.append("--plan")
        argv.extend(["--device-id",args.device_id,"--transaction-id",args.transaction_id])
        return module.main(argv)
    except (ImportError, OSError) as error:
        print(json.dumps({"status":"optional_entropy_incomplete","error_type":type(error).__name__,
                          "installation_performed":False}),file=sys.stderr)
        return 1


def _run_rehearse_file(args: argparse.Namespace) -> int:
    """Privacy barrier specific to the optional ordinary-file command."""
    try:
        module = importlib.import_module("dcent_toolbox.core.native_sd_entropy_delivery")
        declaration = module.prep.entropy._declaration(args.device_id, args.board_target, args.transaction_id)
        result = module.rehearse(
            image=args.image, target=args.board_target, version=args.version, channel=args.channel,
            public=args.public_key, prepared=args.prepared, package=args.package,
            declaration=declaration, output=args.output, plan=args.plan)
        expected = {
            "status": "file_delivery_plan_validated" if args.plan else "private_file_delivery_verified",
            "board_target": args.board_target, "data_bytes": 64 * 1024**2,
            "purpose": "ordinary-file-rehearsal-only", "physical_device_contact": False,
            "installation_performed": False, "delivery_claim_performed": not args.plan,
        }
        fields = set(expected) | {"source_image_sha256", "image_bytes"}
        if (not isinstance(result, dict) or set(result) != fields
                or any(type(result.get(k)) is not type(v) or result[k] != v for k, v in expected.items())
                or not isinstance(result["source_image_sha256"], str)
                or re.fullmatch("[0-9a-f]{64}", result["source_image_sha256"]) is None
                or type(result["image_bytes"]) is not int
                or not result["data_bytes"] < result["image_bytes"] <= 512 * 1024**2):
            raise ValueError("unexpected public file-rehearsal result")
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as error:
        # Even an unexpected selected-route failure must not echo private
        # material, paths or declarations. Existing actions keep their handler.
        print(json.dumps({"status": "optional_file_rehearsal_incomplete", "error_type": type(error).__name__,
                          "installation_performed": False, "physical_device_contact": False}), file=sys.stderr)
        return 1
