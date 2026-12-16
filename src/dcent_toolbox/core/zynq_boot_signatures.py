# SPDX-License-Identifier: GPL-3.0-only
"""Read-only signature consistency checks for authenticated Zynq-7000 images."""

from __future__ import annotations

import hashlib
import struct

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

from .zynq_boot_image import (
    ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES,
    ZynqBootImageError,
    analyze_zynq_boot_image,
)


_CERTIFICATE_HEADER = 0x101
_BOOT_HEADER_WITH_REGISTER_INIT_BYTES = 0x8A0
_PRIMARY_KEY_OFFSET = 0x40
_SECONDARY_KEY_OFFSET = 0x280
_SECONDARY_SIGNATURE_OFFSET = 0x4C0
_SECTION_SIGNATURE_OFFSET = 0x5C0


class ZynqBootSignatureError(ZynqBootImageError):
    """The authentication profile or its embedded signatures failed verification."""


def _public_key(key_block: bytes, role: str) -> rsa.RSAPublicKey:
    modulus = int.from_bytes(key_block[:0x100], "little")
    exponent = int.from_bytes(key_block[0x200:0x204], "little")
    if modulus.bit_length() != 2048 or exponent != 65537:
        raise ZynqBootSignatureError(f"Unsupported {role} RSA-2048 key format")
    try:
        return rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError as error:
        raise ZynqBootSignatureError(f"Invalid {role} RSA public key") from error


def _verify(key, signature, digest, label):
    try:
        key.verify(signature[::-1], digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    except InvalidSignature as error:
        raise ZynqBootSignatureError(f"Invalid Zynq Bootgen {label} signature") from error


def verify_zynq_boot_signatures(image: bytes) -> dict:
    """Verify signing consistency under the embedded key across the image.

    Covers the RSA-2048/SHA-256 profile with one certificate per section.
    The embedded primary key has no independent device trust in this operation.
    """
    boot = analyze_zynq_boot_image(image)
    table = boot.image_header_table
    if table.header_auth_certificate_offset is None:
        raise ZynqBootSignatureError("Zynq Bootgen header table certificate is missing")
    if table.offset < _BOOT_HEADER_WITH_REGISTER_INIT_BYTES:
        raise ZynqBootSignatureError("Zynq Bootgen signed register initialization table is incomplete")
    sections = [("header_tables", table.offset, table.header_auth_certificate_offset)]
    for partition in boot.partitions:
        if partition.authentication_certificate_offset is None:
            raise ZynqBootSignatureError(f"Zynq Bootgen partition {partition.index} certificate is missing")
        sections.append(("fsbl" if partition.index == 0 else f"partition_{partition.index}",
                         partition.data_offset, partition.authentication_certificate_offset))

    primary_block = None
    rows = []
    image_view = memoryview(image)
    for role, start, offset in sections:
        end = offset + ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES
        cert = image[offset:end]
        if struct.unpack_from("<II", cert) != (_CERTIFICATE_HEADER, len(cert)):
            raise ZynqBootSignatureError(f"Unsupported Zynq Bootgen {role} certificate header")
        primary = cert[_PRIMARY_KEY_OFFSET:_SECONDARY_KEY_OFFSET]
        if primary_block is None:
            primary_block = primary
        elif primary != primary_block:
            raise ZynqBootSignatureError(f"Zynq Bootgen {role} primary key differs from the header table")
        secondary = cert[_SECONDARY_KEY_OFFSET:_SECONDARY_SIGNATURE_OFFSET]
        _verify(_public_key(primary, "primary"),
                cert[_SECONDARY_SIGNATURE_OFFSET:_SECTION_SIGNATURE_OFFSET],
                hashlib.sha256(secondary).digest(), f"{role} secondary key")

        ranges = []
        if role == "fsbl":
            # The FSBL signature covers the register initialization words as
            # part of the boot header, then the padded FSBL and cert prefix.
            ranges.append((0, _BOOT_HEADER_WITH_REGISTER_INIT_BYTES))
        ranges.append((start, offset + _SECTION_SIGNATURE_OFFSET))
        digest = hashlib.sha256()
        for lower, upper in ranges:
            digest.update(image_view[lower:upper])
        _verify(_public_key(secondary, "secondary"), cert[_SECTION_SIGNATURE_OFFSET:], digest.digest(), role)
        rows.append({"role": role, "certificate_offset": offset,
                     "signed_ranges": [{"offset": lower, "bytes": upper - lower} for lower, upper in ranges],
                     "section_sha256": digest.hexdigest()})

    return {"profile": "zynq-7000-rsa2048-sha256",
            "state": "all_bootgen_signatures_verified_with_embedded_keys",
            "image_sha256": boot.image_sha256,
            "embedded_primary_key_block_sha256": hashlib.sha256(primary_block).hexdigest(),
            "certificates": rows, "trust_anchor_admitted": False, "hardware_boot_verified": False}
