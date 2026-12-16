# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Operator minting ceremony for the lab unit unit-identity stamp (ADV-S19-07).

The daemon-side story lives in
dcentos/dcentrald/dcentrald/src/wave55a_recipe_guard.rs and
``s19j_hybrid_mining.rs`` (the `lab unit` grandfather arm of the ADV-S17-01
variant-omission interlock). ADV-S18-02 added a durable per-unit stamp —
but as a bare MAC line it was self-mintable by ANY root shell with one
``printf`` on any sibling unit (ADV-S19-07, HIGH), which silently skipped
the LOKI-L4 chip-rail ladder adjudication. The stamp is now an
OPERATOR-SIGNED line: Ed25519 over ``MAC ‖ "xil25"`` under a fleet operator
key whose PUBLIC half is compiled into the signed image
(``DCENT_XIL25_UNIT_IDENTITY_PUBLIC_KEY_HEX``, the same build-env key
registry convention as the OTA/manifest pins). The PRIVATE half never
ships on any unit; it lives offline with the operator, and this module is
the only minter.

Stamp line format (v1) — one line, pasted verbatim into
``/etc/dcentos/xil25_unit_identity`` (root-owned, mode 0600)::

    xil25-unit-identity-v1 <mac> <signature-hex>

- ``<mac>`` — the pinned MAC in any accepted shape (``AA:BB:..``,
  ``aa-bb-..``, bare hex); both this minter and the daemon normalize to
  bare lowercase hex BEFORE signing/verifying so separators never change
  the signed bytes.
- ``<signature-hex>`` — 64-byte Ed25519 signature, 128 lowercase hex
  chars, over the message
  ``b"xil25-unit-identity-v1\\x00" + <normalized mac ascii>``.

Why Ed25519 and not the HMAC the finding named first: HMAC verification
requires the minting key itself, and the signed image is identical across
the fleet — a symmetric key shipped for verification would be readable by
exactly the adversary the stamp refuses (any root shell on a sibling),
re-opening the self-mint. Only the public half of an asymmetric pair can
live in the image honestly.

Why MAC and not MAC ‖ board serial: the only readable board serial is the
hashboard EEPROM at I2C 0x51, which needs wire bytes and the single-owner
bus service — the daemon's unit-identity check is contractually silent —
and zynq-bm3 exposes no /sys board serial. The signature binds the MAC
under the operator key; the domain tag blocks cross-protocol reuse.

No hardware contact: keygen/mint/verify are pure offline ceremonies on
host files. This module never writes to a unit; the operator pastes the
minted line themselves.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, Sequence

# --- Wire format (must match wave55a_recipe_guard.rs byte-for-byte) ---------

STAMP_TAG = "xil25-unit-identity-v1"
SIGNATURE_HEX_LEN = 128  # 64 raw bytes
PUBLIC_KEY_HEX_LEN = 64  # 32 raw bytes
PRIVATE_KEY_HEX_LEN = 64  # 32 raw seed bytes

DEGENERATE_MACS = frozenset({"000000000000", "ffffffffffff"})


class Xil25StampError(Exception):
    """Refusal from the stamp ceremony (fail-closed on every bad shape)."""


def normalize_mac(value: str) -> Optional[str]:
    """Normalize a MAC-shaped value to bare lowercase hex.

    Mirrors ``normalize_mac_for_unit_identity`` in the daemon: trims
    whitespace, strips ``:`` and ``-`` separators, requires exactly 12
    ASCII hex digits, lowercases, and refuses the all-zero (unprogrammed)
    and all-FF (broadcast) non-addresses. Returns ``None`` on any other
    shape.
    """
    stripped = "".join(
        ch for ch in value.strip() if ch not in (":", "-")
    )
    if len(stripped) != 12 or not all(ch in "0123456789abcdefABCDEF" for ch in stripped):
        return None
    lowered = stripped.lower()
    if lowered in DEGENERATE_MACS:
        return None
    return lowered


def signed_message(normalized_mac: str) -> bytes:
    """The exact bytes the operator signature covers (domain-separated)."""
    return STAMP_TAG.encode("ascii") + b"\x00" + normalized_mac.encode("ascii")


@dataclass(frozen=True)
class OperatorKeyPair:
    """One fleet operator signing key (Ed25519 seed + public half)."""

    private_bytes: bytes  # 32-byte seed — NEVER leaves the operator host
    public_bytes: bytes  # 32-byte verifying key — compiled into the image


def generate_operator_key(entropy: Optional[bytes] = None) -> OperatorKeyPair:
    """Generate a fresh fleet operator keypair.

    ``entropy`` (test hook) must be exactly 32 bytes; production uses
    ``os.urandom(32)``.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = entropy if entropy is not None else os.urandom(32)
    if len(seed) != 32:
        raise Xil25StampError("operator key seed must be exactly 32 bytes")
    key = Ed25519PrivateKey.from_private_bytes(seed)
    return OperatorKeyPair(
        private_bytes=seed,
        public_bytes=key.public_key().public_bytes_raw(),
    )


def mint_stamp_line(private_key: bytes, mac: str) -> str:
    """Mint the stamp line for ``mac`` under the operator private key.

    Returns the exact line to paste into
    ``/etc/dcentos/xil25_unit_identity``. Refuses non-MAC inputs (fail
    closed, same normalization as the daemon).
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if len(private_key) != 32:
        raise Xil25StampError("operator private key must be exactly 32 bytes")
    normalized = normalize_mac(mac)
    if normalized is None:
        raise Xil25StampError(
            f"refusing to mint: {mac!r} is not a usable unit-identity MAC "
            "(expected 12 hex digits after separator stripping; the all-zero "
            "and all-FF non-addresses never identify a unit)"
        )
    key = Ed25519PrivateKey.from_private_bytes(private_key)
    signature = key.sign(signed_message(normalized))
    return f"{STAMP_TAG} {normalized} {signature.hex()}"


def verify_stamp_line(
    stamp_line: str, live_mac: str, public_keys: Sequence[bytes]
) -> bool:
    """Mirror of the daemon verifier (pure, fail-closed).

    True only when the line parses per the v1 format, the pinned MAC
    matches the LIVE MAC after normalization, and the signature verifies
    under at least one supplied operator public key. Used by
    ``dcent xil25-stamp verify`` so the operator can confirm a stamp
    desk-side BEFORE pasting it onto the unit — the daemon runs the same
    logic (``xil25_unit_identity_stamp_verifies`` in
    wave55a_recipe_guard.rs) plus the root-owned 0400/0600 mode check.
    """
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError:  # pragma: no cover - cryptography is a core dep
        return False

    fields = stamp_line.split()
    if len(fields) != 3 or fields[0] != STAMP_TAG:
        return False
    pinned = normalize_mac(fields[1])
    if pinned is None:
        return False
    signature_hex = fields[2]
    if len(signature_hex) != SIGNATURE_HEX_LEN or not all(
        ch in "0123456789abcdefABCDEF" for ch in signature_hex
    ):
        return False
    live = normalize_mac(live_mac)
    if live is None or pinned != live:
        return False
    try:
        signature = bytes.fromhex(signature_hex)
        message = signed_message(pinned)
    except ValueError:  # pragma: no cover - length pre-checked
        return False
    for public in public_keys:
        if len(public) != 32:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
            return True
        except InvalidSignature:
            continue
    return False


def private_key_file_is_lawful(path: str) -> bool:
    """Convention bar for the operator private key file: mode 0400 or 0600.

    The private key is the mint authority — a group/other-readable (or
    writable) key file refuses the mint. ADV-S20-12: read-only 0400 is the
    SAFER convention and must not refuse (the old exact-``0600`` equality
    rejected a stricter key and the CLI then advised ``chmod 600`` — a
    widening of the owner-write bit). Owner-only 0400 or 0600, nothing
    looser. This mirrors the daemon's stamp-mode check in spirit
    (convention-hardening, not enforcement).
    """
    mode = os.stat(path).st_mode & 0o777
    return mode in (0o400, 0o600)
