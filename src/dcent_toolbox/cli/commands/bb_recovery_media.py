# SPDX-License-Identifier: GPL-3.0-only
"""Local BBCtrl RAM-recovery keys, image composition and independent inspection."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess

from rich.console import Console

from dcent_toolbox.core.am3_bb_recovery_keys import create_transport_keys
from dcent_toolbox.core.am3_bb_recovery_media import (
    FACTS, compose_recovery_media, inspect_recovery_media,
)


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "bb-recovery-media", help="Compose or inspect a local BBCtrl RAM-recovery image",
        description="Local BBCtrl S19j RAM-recovery media. No miner or block-device writes; "
                    "native NAND installation remains a separate authority.",
        epilog="Support DCENT development: https://d-central.tech/fund/")
    modes = parser.add_subparsers(dest="mode", required=True)
    keys = modes.add_parser("keys", help="Generate private per-card transport keys")
    keys.add_argument("--output", required=True, type=Path, help="New private key directory")
    compose = modes.add_parser("compose", help="Build and independently inspect a regular image file")
    compose.add_argument("--bundle", required=True, type=Path, help="Recovery-only bundle")
    compose.add_argument("--operator-key", required=True, type=Path, help="Per-card operator.pub")
    compose.add_argument("--host-key", required=True, type=Path, help="Private Dropbear host key")
    compose.add_argument("--output", required=True, type=Path, help="New regular image file")
    compose.add_argument("--size-mib", type=int, default=1024)
    compose.add_argument("--repo-root", type=Path, help="Checkout containing the Linux host builder")
    inspect = modes.add_parser("inspect", help="Independently inspect an existing regular image")
    inspect.add_argument("--image", required=True, type=Path)
    for child in (compose, inspect):
        child.add_argument("--signing-preparation", action="store_true",
                           help="Explicitly admit unsigned recovery preparation; no install authority")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        if args.mode == "keys":
            result = {**create_transport_keys(args.output.expanduser()), **FACTS, "state": "keys_created"}
        elif args.mode == "compose":
            result = compose_recovery_media(
                args.bundle.expanduser(), args.output.expanduser(),
                operator_key=args.operator_key.expanduser(), host_key=args.host_key.expanduser(),
                image_mib=args.size_mib, signing_preparation=args.signing_preparation,
                repo_root=args.repo_root.expanduser() if args.repo_root else None)
        else:
            result = inspect_recovery_media(args.image.expanduser(),
                                            signing_preparation=args.signing_preparation)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result = {**FACTS, "state": "refused", "error": str(error)}
    if getattr(args, "output_format", "table") == "json":
        print(json.dumps(result, indent=2))
    else:
        console = Console()
        console.print("BBCtrl RAM recovery: " + result["state"])
        if "error" in result:
            console.print(result["error"])
        else:
            for name in ("image_path", "image_sha256", "signature_state", "key_directory"):
                if name in result:
                    console.print(f"{name}: {result[name]}")
            console.print("RAM recovery only. Physical boot has not been validated.")
    return 2 if result["state"] == "refused" else 0
