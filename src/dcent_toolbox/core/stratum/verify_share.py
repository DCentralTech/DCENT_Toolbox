# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline Stratum share verifier.

Replays a share submission against ckpool's exact validation logic:

1. Build the coinbase = ``coinb1 || extranonce1 || extranonce2 || coinb2``.
2. SHA-256d the coinbase to get the coinbase hash.
3. Compute the merkle root from coinbase hash + merkle branches.
4. Build the 80-byte header (version | prev | merkle_root | ntime | nbits | nonce).
5. flip_80() — byte-swap each 4-byte word (ckpool quirk).
6. SHA-256d the flipped header.
7. Compare BE-display to the difficulty-derived target.

Extracted from ``tools/verify_share.py`` (161 LOC). The standalone
script still works and now imports the engine from here so the two
paths can't drift.

This module is engine-only (pure stdlib; no Rich, no argparse). The
``dcent stratum verify-share`` CLI wraps it.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Sequence


def sha256d(data: bytes) -> bytes:
    """Double SHA-256."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def hex2bin(hex_str: str) -> bytes:
    """Convert hex string to bytes (like ckpool's hex2bin)."""
    return bytes.fromhex(hex_str)


def flip_80(header: bytes) -> bytes:
    """Byte-swap each 4-byte word in an 80-byte header (ckpool flip_80)."""
    if len(header) != 80:
        raise ValueError(f"flip_80 requires exactly 80 bytes, got {len(header)}")
    result = bytearray(80)
    for i in range(0, 80, 4):
        result[i:i + 4] = header[i:i + 4][::-1]
    return bytes(result)


def flip_32(data: bytes) -> bytes:
    """Byte-swap each 4-byte word in a 32-byte value (ckpool flip_32)."""
    if len(data) != 32:
        raise ValueError(f"flip_32 requires exactly 32 bytes, got {len(data)}")
    return b"".join(data[i:i + 4][::-1] for i in range(0, 32, 4))


def compute_merkle_root(coinbase_hash: bytes, branches: Sequence[bytes]) -> bytes:
    """Compute merkle root from coinbase hash and branch hashes."""
    current = coinbase_hash
    for branch in branches:
        current = sha256d(current + branch)
    return current


def difficulty_to_target(difficulty: float) -> bytes:
    """Convert pool difficulty to 256-bit big-endian target."""
    # Guard on the VALUE, not int(difficulty): a legal sub-unity difficulty (0 < d < 1,
    # used by vardiff / low-power miners) truncated to int() == 0 and raised
    # ZeroDivisionError, and a fractional difficulty >= 1 (e.g. 1.5) truncated to 1 and
    # produced a target 1.5x too large (accepting shares that should fail).
    if difficulty <= 0:
        raise ValueError(f"difficulty must be > 0, got {difficulty}")
    pdiff1 = 0x00000000FFFF0000000000000000000000000000000000000000000000000000
    if float(difficulty).is_integer():
        target = pdiff1 // int(difficulty)      # exact for integer pool difficulty
    else:
        target = int(pdiff1 / difficulty)       # fractional / sub-unity difficulty
    target = min(target, (1 << 256) - 1)
    return target.to_bytes(32, "big")


@dataclass
class ShareVerification:
    """Result of replaying a single share through ckpool's pipeline.

    ``verified`` is the canonical "did ckpool accept this share" answer
    — header built normally, flipped, SHA-256d, BE-display <= target.

    The other variant fields (``no_flip_meets``, ``swap_nonce_meets``,
    ``swap_nonce_no_flip_meets``) are diagnostic alternates used by
    the original tool when debugging which byte order a given chip's
    nonce path uses.
    """

    job_id: str
    extranonce1_hex: str
    extranonce2_hex: str
    submit_nonce_hex: str
    submit_ntime_hex: str
    difficulty: float
    coinbase_hex: str
    coinbase_hash_hex: str
    merkle_root_hex: str
    header_raw_hex: str
    header_flipped_hex: str
    hash_be_display_hex: str
    target_hex: str
    verified: bool
    no_flip_meets: bool
    swap_nonce_meets: bool
    swap_nonce_no_flip_meets: bool

    def summary_lines(self) -> List[str]:
        """Render the same banner the standalone tool prints."""
        lines = [
            "=== Share Verification ===",
            f"Job: {self.job_id}",
            f"Extranonce1: {self.extranonce1_hex}",
            f"Extranonce2: {self.extranonce2_hex}",
            f"Nonce: {self.submit_nonce_hex}",
            f"Ntime: {self.submit_ntime_hex}",
            "",
            f"Coinbase hash: {self.coinbase_hash_hex}",
            f"Merkle root: {self.merkle_root_hex}",
            f"Header (raw): {self.header_raw_hex}",
            f"Header (flipped): {self.header_flipped_hex}",
            f"SHA-256d (BE display): {self.hash_be_display_hex}",
            f"First 4 bytes: {self.hash_be_display_hex[:8]}",
            f"Target (diff-{self.difficulty}): {self.target_hex}",
            f"Meets target: {self.verified}",
            "",
            f"NO-FLIP meets: {self.no_flip_meets}",
            f"SWAPPED NONCE flip meets: {self.swap_nonce_meets}",
            f"SWAPPED NONCE no-flip meets: {self.swap_nonce_no_flip_meets}",
        ]
        return lines


def verify_share(
    *,
    extranonce1_hex: str,
    extranonce2_size: int,
    job_id: str,
    prev_hash_hex: str,
    coinbase1_hex: str,
    coinbase2_hex: str,
    merkle_branches_hex: Sequence[str],
    version_hex: str,
    nbits_hex: str,
    ntime_hex: str,
    extranonce2_hex: str,
    submit_ntime_hex: str,
    submit_nonce_hex: str,
    difficulty: float = 256.0,
) -> ShareVerification:
    """Replay a Stratum share through ckpool's exact validation pipeline.

    All hex inputs are case-insensitive. ``extranonce2_size`` is accepted
    for parity with the upstream signature but is not validated here —
    callers that want the size check should compare
    ``len(extranonce2_hex) // 2 == extranonce2_size`` ahead of time.
    """
    _ = extranonce2_size  # accepted for signature parity

    # Step 1: build coinbase
    coinbase = (
        hex2bin(coinbase1_hex)
        + hex2bin(extranonce1_hex)
        + hex2bin(extranonce2_hex)
        + hex2bin(coinbase2_hex)
    )
    coinbase_hash = sha256d(coinbase)

    # Step 2: merkle root
    branches = [hex2bin(b) for b in merkle_branches_hex]
    merkle_root = compute_merkle_root(coinbase_hash, branches)

    # Step 3: 80-byte header
    header = bytearray(80)
    header[0:4] = hex2bin(version_hex)
    header[4:36] = hex2bin(prev_hash_hex)
    # merkle_root comes out of compute_merkle_root() in final (internal) byte order,
    # unlike every other field which is inserted pre-flip. flip_32 it so the single
    # flip_80 below restores it (ckpool inserts flip_32(merkle_root) for the same
    # reason); without this the merkle bytes are word-swapped and every replayed share
    # computes the wrong hash -- exactly the shares this tool exists to diagnose.
    header[36:68] = flip_32(merkle_root)
    header[68:72] = hex2bin(submit_ntime_hex)
    header[72:76] = hex2bin(nbits_hex)
    header[76:80] = hex2bin(submit_nonce_hex)
    header_bytes = bytes(header)

    # Step 4: flip + SHA-256d
    flipped = flip_80(header_bytes)
    hash_result = sha256d(flipped)
    hash_display = hash_result[::-1]

    target = difficulty_to_target(difficulty)
    verified = hash_display <= target

    # Step 5: diagnostic alternates (no-flip, swapped-nonce, both)
    hash_noflip_disp = sha256d(header_bytes)[::-1]
    no_flip_meets = hash_noflip_disp <= target

    header_sw = bytearray(header_bytes)
    nonce_bytes = hex2bin(submit_nonce_hex)
    header_sw[76:80] = nonce_bytes[::-1]
    swap_flip_disp = sha256d(flip_80(bytes(header_sw)))[::-1]
    swap_flip_meets = swap_flip_disp <= target
    swap_noflip_disp = sha256d(bytes(header_sw))[::-1]
    swap_noflip_meets = swap_noflip_disp <= target

    # Build the dataclass once
    _ = ntime_hex  # accepted for signature parity (we use submit_ntime)
    return ShareVerification(
        job_id=job_id,
        extranonce1_hex=extranonce1_hex,
        extranonce2_hex=extranonce2_hex,
        submit_nonce_hex=submit_nonce_hex,
        submit_ntime_hex=submit_ntime_hex,
        difficulty=difficulty,
        coinbase_hex=coinbase.hex(),
        coinbase_hash_hex=coinbase_hash.hex(),
        merkle_root_hex=merkle_root.hex(),
        header_raw_hex=header_bytes.hex(),
        header_flipped_hex=flipped.hex(),
        hash_be_display_hex=hash_display.hex(),
        target_hex=target.hex(),
        verified=verified,
        no_flip_meets=no_flip_meets,
        swap_nonce_meets=swap_flip_meets,
        swap_nonce_no_flip_meets=swap_noflip_meets,
    )


__all__ = [
    "ShareVerification",
    "compute_merkle_root",
    "difficulty_to_target",
    "flip_80",
    "hex2bin",
    "sha256d",
    "verify_share",
]
