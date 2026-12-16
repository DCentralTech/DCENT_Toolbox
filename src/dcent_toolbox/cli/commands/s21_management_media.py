# SPDX-License-Identifier: GPL-3.0-only
"""Expose ordinary-file composition, verification and BOOT refresh for S21."""
from __future__ import annotations

import argparse
import json
import sys

from dcent_toolbox.core.modern_amlogic_management_base import register_base
from dcent_toolbox.core.modern_amlogic_management_copy import (
    copy_management_media,
    select_management_inputs,
    verify_management_bundle,
)
from dcent_toolbox.core.modern_amlogic_management_refresh import register_refresh
from dcent_toolbox.core.modern_amlogic_management_runtime import _publisher_key, _read_file, register_inspect


def run_verify_bundle(args: argparse.Namespace) -> int:
    try:
        key = _publisher_key(_read_file(args.trusted_publisher_key, 4096))
        report = verify_management_bundle(args.bundle, key, version=args.release_version,
                                          channel=args.release_channel)
    except (OSError, ValueError, RecursionError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def run_resume_copy(args: argparse.Namespace) -> int:
    try:
        key = _publisher_key(_read_file(args.trusted_publisher_key, 4096))
        image, base = select_management_inputs(args.image, args.signed_base)
        report = copy_management_media(
            image, key, output=args.output, signed_base=base, version=args.release_version,
            channel=args.release_channel, resume=True, expected_image_sha256=args.expected_image_sha256,
        )
    except (OSError, ValueError, RecursionError) as error:
        print(str(error), file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "s21-management-media",
        help="Compose, verify and refresh ordinary S21 management images",
        description="Compose and authenticate S21 management bases or refresh BOOT with used data.",
    )
    operations = parser.add_subparsers(dest="operation", required=True)
    register_inspect(operations)
    register_refresh(operations)
    register_base(operations)
    verify = operations.add_parser(
        "verify-bundle",
        help="Authenticate a copied or refreshed S21 media bundle and check its readback receipt",
    )
    verify.add_argument("--bundle", required=True, help="Existing prepared S21 media directory")
    verify.add_argument("--trusted-publisher-key", required=True, help="Independent trusted raw32 or PEM public key")
    verify.add_argument("--release-version", required=True, help="Exact signed release version")
    verify.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
    verify.set_defaults(func=run_verify_bundle)

    resume = operations.add_parser("resume-copy", help="Complete authenticated prefixes in an interrupted S21 host copy")
    resume.add_argument("--image", required=True, help="Original signed or configured image, or complete source bundle")
    resume.add_argument("--signed-base", help="Original signed image for a separate configured image")
    resume.add_argument("--output", required=True, help="Existing private copy directory")
    resume.add_argument("--trusted-publisher-key", required=True, help="Independent trusted raw32 or PEM public key")
    resume.add_argument("--release-version", required=True, help="Exact signed release version")
    resume.add_argument("--release-channel", choices=("beta", "stable"), default="beta")
    resume.add_argument("--expected-image-sha256", required=True,
                        help="Independently retained digest of the chosen signed or configured image")
    resume.set_defaults(func=run_resume_copy)
