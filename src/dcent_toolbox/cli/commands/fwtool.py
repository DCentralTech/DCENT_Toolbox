# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Local fwtool/usign verification with an explicit candidate public key."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from dcent_toolbox.core.fwtool_image import (
    DEFAULT_LIMITS,
    FwtoolFormatError,
    FwtoolSignatureError,
    verify_fwtool_image,
)

_SCOPE = {
    "verification_scope": "signature_against_explicit_candidate_key",
    "publisher_identity": "not_established_by_this_check",
    "device_contact": "none",
    "network_contact": "none",
    "authorizes_installation": False,
}


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser(
        "verify-fwtool",
        help="Verify a local fwtool image against a supplied usign public key",
        description=(
            "Check the bounded INFO/signature trailer format and its usign signature "
            "over the lowercase SHA256 hex digest, using an explicit candidate key. "
            "Optionally match the complete image to a release SHA256. "
            "A supplied key does not establish publisher identity."
        ),
    )
    parser.add_argument("image", help="Ordinary local signed fwtool image file")
    parser.add_argument("--usign-key", required=True, help="Explicit candidate usign public-key file")
    parser.add_argument("--expected-sha256", help="Expected full image SHA256 (64 hexadecimal digits)")
    parser.add_argument("--json", dest="output_format", action="store_const", const="json",
                        default=argparse.SUPPRESS)
    parser.set_defaults(func=run)


def _identity(info: os.stat_result) -> tuple:
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _snapshot(path: Path, *, maximum: int) -> bytes:
    """Bounded immutable ordinary-file snapshot, with identity checks around I/O."""
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum:
        raise ValueError(f"nonempty ordinary file of at most {maximum} bytes required: {path}")
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _identity(opened) != _identity(before):
            raise ValueError(f"input changed before reading: {path}")
        chunks = []
        size = 0
        while size <= maximum:
            block = os.read(descriptor, min(1024 * 1024, maximum + 1 - size))
            if not block:
                break
            chunks.append(block)
            size += len(block)
        after = os.fstat(descriptor)
        if (_identity(opened) != _identity(after) or _identity(after) != _identity(path.lstat())
                or size != opened.st_size or size > maximum):
            raise ValueError(f"input changed while reading or exceeded its bound: {path}")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _verify(args: argparse.Namespace) -> dict:
    expected = args.expected_sha256
    if expected is not None:
        if re.fullmatch(r"[0-9a-fA-F]{64}", expected) is None:
            raise ValueError("--expected-sha256 requires exactly 64 hexadecimal digits")
        expected = expected.lower()
    image_bytes = _snapshot(Path(args.image), maximum=DEFAULT_LIMITS.max_image_bytes)
    actual_sha256 = hashlib.sha256(image_bytes).hexdigest()
    if expected is not None and actual_sha256 != expected:
        raise ValueError("full image SHA256 differs from --expected-sha256")
    key_bytes = _snapshot(Path(args.usign_key), maximum=1024)
    verified = verify_fwtool_image(image_bytes, candidate_public_key=key_bytes)
    image = verified.image
    return {
        "status": "verified",
        **_SCOPE,
        "signature_valid_against_candidate_key": True,
        "image_sha256": image.image_sha256,
        "image_bytes": len(image_bytes),
        "expected_sha256": expected,
        "expected_sha256_matches": True if expected is not None else None,
        "signed_prefix_sha256": image.signed_prefix_sha256,
        "signed_prefix_bytes": image.signed_prefix_bytes,
        "key_id": image.key_id_hex,
        "candidate_key_file_sha256": verified.candidate_key_file_sha256,
        "candidate_public_key_sha256": verified.candidate_public_key_sha256,
        "metadata": image.metadata,
    }


def run(args: argparse.Namespace) -> int:
    try:
        result = _verify(args)
    except (OSError, ValueError) as error:
        if isinstance(error, FwtoolSignatureError):
            kind = "signature"
        elif isinstance(error, FwtoolFormatError):
            kind = "format"
        else:
            kind = "input"
        result = {"status": "error", **_SCOPE, "error_kind": kind, "message": str(error)}
    if getattr(args, "output_format", "table") == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["status"] == "verified":
        print("Signature valid against the supplied candidate key.")
        print("Image SHA256: " + result["image_sha256"])
        print("Key ID: " + result["key_id"])
        if result["expected_sha256_matches"]:
            print("Expected full image SHA256 matches.")
        print("Publisher identity is not established by this check.")
    else:
        print("Verification failed: " + result["message"])
    return 0 if result["status"] == "verified" else 1
