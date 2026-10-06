"""Check a signed Toolbox channel without downloading or running an installer."""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import sys

from dcent_toolbox import __version__
from dcent_toolbox.core import channel_feed as wire
from dcent_toolbox.core import self_update as update


def register(subparsers):
    parser = subparsers.add_parser("self-update", help="Check for a signed Toolbox update",
        description="Discover a signed update for this computer. This command never downloads or runs an installer.")
    parser.add_argument("--check", action="store_true", required=True)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--feed-file", type=Path, help="Source-checkout fixture feed (requires independent --public-key)")
    source.add_argument("--feed-url", help="Source-checkout explicit HTTPS feed (requires independent --public-key)")
    parser.add_argument("--public-key", type=Path, help="Source-checkout explicit Ed25519 trust key")
    parser.add_argument("--channel", choices=("beta", "stable"), help="Source-checkout channel; packaged builds use their fixed policy")
    parser.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    try:
        target = update.platform_target()
        explicit = any((args.feed_file, args.feed_url, args.public_key, args.channel))
        if explicit:
            if getattr(sys, "frozen", False):
                raise wire.FeedError("packaged Toolbox builds require their embedded trust policy")
            if not args.public_key or not (args.feed_file or args.feed_url) or not args.channel:
                raise wire.FeedError("explicit source checks require feed, --public-key and --channel together")
            key = wire.public_key(args.public_key)
            channel = args.channel
            raw = (wire.read_bounded(args.feed_file, wire.MAX_FEED_BYTES) if args.feed_file
                   else asyncio.run(update.fetch(args.feed_url)))
        else:
            policy = update.packaged_policy(target)
            key, channel = bytes.fromhex(policy["public_key"]), policy["release_channel"]
            raw = asyncio.run(update.fetch(policy["feed_url"]))
        result = update.check(raw, key, channel, target, __version__)
        if getattr(args, "output_format", "table") == "json":
            print(json.dumps(result, indent=2))
        elif result["update"]:
            row = result["update"]
            print(f"Verified Toolbox {row['version']} for {target}: {row['url']}")
            print(f"SHA-256: {row['sha256']} ({row['size']} bytes)")
            print("No installer was downloaded or run. Install only after verifying the downloaded artifact against this signed digest.")
        else:
            print(f"Toolbox signed update check: {result['status']} ({target}, {channel}).")
        return 0
    except (OSError, ValueError) as error:
        # No unsigned or stale response is substituted after any failure.
        print(f"Toolbox update check refused: {error}", file=sys.stderr)
        return 2
