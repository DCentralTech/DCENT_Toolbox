# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, immutable-byte verifier for standard U-Boot legacy images.

The verifier checks the exact 64-byte header, header CRC, declared payload
extent, and payload CRC. It performs no file, device, network, boot, install,
or writer operation. Header identifiers are observations; consumers must
separately constrain the OS, architecture, image kind, and compression needed
for their exact profile.
"""

from __future__ import annotations

import binascii
from dataclasses import dataclass
import hashlib
import struct
from typing import Any, Dict, Optional


UBOOT_LEGACY_MAGIC = 0x27051956
UBOOT_LEGACY_HEADER_BYTES = 64

_OS_NAMES = {5: "linux"}
_ARCHITECTURE_NAMES = {2: "arm"}
_IMAGE_TYPE_NAMES = {2: "kernel", 3: "ramdisk"}
_COMPRESSION_NAMES = {0: "none", 1: "gzip"}


class UbootLegacyFormatError(ValueError):
    """The supplied bytes violate the bounded U-Boot legacy contract."""


@dataclass(frozen=True)
class UbootLegacyLimits:
    """Resource limits applied before CRC work on an untrusted snapshot."""

    max_total_bytes: int = 64 * 1024 * 1024
    max_payload_bytes: int = 64 * 1024 * 1024 - UBOOT_LEGACY_HEADER_BYTES


@dataclass(frozen=True)
class UbootLegacyImage:
    """Verified structural observations from one immutable image snapshot."""

    timestamp: int
    payload_size_bytes: int
    load_address: int
    entry_address: int
    header_crc32: int
    payload_crc32: int
    os_id: int
    architecture_id: int
    image_type_id: int
    compression_id: int
    name: str
    image_sha256: str
    header_sha256: str
    payload_sha256: str
    payload: bytes

    @property
    def os_name(self) -> Optional[str]:
        return _OS_NAMES.get(self.os_id)

    @property
    def architecture_name(self) -> Optional[str]:
        return _ARCHITECTURE_NAMES.get(self.architecture_id)

    @property
    def image_type_name(self) -> Optional[str]:
        return _IMAGE_TYPE_NAMES.get(self.image_type_id)

    @property
    def compression_name(self) -> Optional[str]:
        return _COMPRESSION_NAMES.get(self.compression_id)

    def to_evidence(self) -> Dict[str, Any]:
        """Return deterministic structural evidence without the payload bytes."""

        return {
            "architecture": {
                "id": self.architecture_id,
                "known_name": self.architecture_name,
            },
            "compression": {
                "id": self.compression_id,
                "known_name": self.compression_name,
            },
            "entry_address": self.entry_address,
            "format": "u-boot-legacy",
            "header": {
                "crc32": f"0x{self.header_crc32:08x}",
                "crc_state": "verified",
                "sha256": self.header_sha256,
                "size_bytes": UBOOT_LEGACY_HEADER_BYTES,
            },
            "image_type": {
                "id": self.image_type_id,
                "known_name": self.image_type_name,
            },
            "image_sha256": self.image_sha256,
            "load_address": self.load_address,
            "magic": f"0x{UBOOT_LEGACY_MAGIC:08x}",
            "name": self.name,
            "operating_system": {"id": self.os_id, "known_name": self.os_name},
            "payload": {
                "crc32": f"0x{self.payload_crc32:08x}",
                "crc_state": "verified",
                "sha256": self.payload_sha256,
                "size_bytes": self.payload_size_bytes,
            },
            "proof_scope": {
                "boot_authority": False,
                "device_contact": "none",
                "filesystem_mutation": False,
                "install_authority": False,
                "network_contact": "none",
                "payload_materializer_provided": False,
                "payload_substitution_authority": False,
                "recovery_authority": False,
                "structural_integrity_only": True,
                "writer_authority": False,
            },
            "timestamp": self.timestamp,
            "total_size_bytes": UBOOT_LEGACY_HEADER_BYTES + self.payload_size_bytes,
        }


def _positive_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _image_name(raw: bytes) -> str:
    terminator = raw.find(b"\x00")
    if terminator < 0:
        encoded = raw
    else:
        encoded = raw[:terminator]
        if any(raw[terminator + 1 :]):
            raise UbootLegacyFormatError("U-Boot name has nonzero bytes after its terminator")
    try:
        name = encoded.decode("ascii")
    except UnicodeDecodeError as exc:
        raise UbootLegacyFormatError("U-Boot name is not ASCII") from exc
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in name):
        raise UbootLegacyFormatError("U-Boot name contains a non-printable character")
    return name


def parse_uboot_legacy_image(
    data: bytes,
    *,
    limits: UbootLegacyLimits = UbootLegacyLimits(),
) -> UbootLegacyImage:
    """Verify one exact standard U-Boot legacy image byte snapshot."""

    if not isinstance(data, bytes):
        raise UbootLegacyFormatError("U-Boot input must be one immutable bytes snapshot")
    if not isinstance(limits, UbootLegacyLimits):
        raise UbootLegacyFormatError("U-Boot limits must use UbootLegacyLimits")
    if not _positive_integer(limits.max_total_bytes) or not _positive_integer(
        limits.max_payload_bytes
    ):
        raise UbootLegacyFormatError("U-Boot resource limits must be positive integers")
    if len(data) < UBOOT_LEGACY_HEADER_BYTES:
        raise UbootLegacyFormatError("U-Boot image is truncated")
    if len(data) > limits.max_total_bytes:
        raise UbootLegacyFormatError("U-Boot image exceeds bounded total-size policy")

    header_bytes = data[:UBOOT_LEGACY_HEADER_BYTES]
    fields = struct.unpack(">7I4B32s", header_bytes)
    magic, header_crc, timestamp, payload_size, load, entry, payload_crc = fields[:7]
    os_id, architecture_id, image_type_id, compression_id = fields[7:11]
    if magic != UBOOT_LEGACY_MAGIC:
        raise UbootLegacyFormatError("U-Boot magic mismatch")
    if payload_size > limits.max_payload_bytes:
        raise UbootLegacyFormatError("U-Boot payload exceeds bounded size policy")

    crc_header = bytearray(header_bytes)
    crc_header[4:8] = b"\x00" * 4
    if binascii.crc32(crc_header) & 0xFFFFFFFF != header_crc:
        raise UbootLegacyFormatError("U-Boot header CRC mismatch")

    payload = data[UBOOT_LEGACY_HEADER_BYTES:]
    if len(payload) != payload_size:
        raise UbootLegacyFormatError("U-Boot payload-size mismatch")
    if binascii.crc32(payload) & 0xFFFFFFFF != payload_crc:
        raise UbootLegacyFormatError("U-Boot payload CRC mismatch")

    return UbootLegacyImage(
        timestamp=timestamp,
        payload_size_bytes=payload_size,
        load_address=load,
        entry_address=entry,
        header_crc32=header_crc,
        payload_crc32=payload_crc,
        os_id=os_id,
        architecture_id=architecture_id,
        image_type_id=image_type_id,
        compression_id=compression_id,
        name=_image_name(fields[11]),
        image_sha256=hashlib.sha256(data).hexdigest(),
        header_sha256=hashlib.sha256(header_bytes).hexdigest(),
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        payload=payload,
    )


def require_uboot_legacy_profile(
    image: UbootLegacyImage,
    *,
    os_id: int,
    architecture_id: int,
    image_type_id: int,
    compression_id: int,
) -> UbootLegacyImage:
    """Fail closed unless verified header identifiers match an exact profile."""

    if not isinstance(image, UbootLegacyImage):
        raise UbootLegacyFormatError("U-Boot profile input must be a verified image")
    expected = (os_id, architecture_id, image_type_id, compression_id)
    if any(
        isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF
        for value in expected
    ):
        raise UbootLegacyFormatError("U-Boot profile identifiers must be bytes")
    observed = (
        image.os_id,
        image.architecture_id,
        image.image_type_id,
        image.compression_id,
    )
    if observed != expected:
        raise UbootLegacyFormatError("U-Boot OS/architecture/type/compression profile mismatch")
    return image


__all__ = [
    "UBOOT_LEGACY_HEADER_BYTES",
    "UBOOT_LEGACY_MAGIC",
    "UbootLegacyFormatError",
    "UbootLegacyImage",
    "UbootLegacyLimits",
    "parse_uboot_legacy_image",
    "require_uboot_legacy_profile",
]
