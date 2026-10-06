# SPDX-License-Identifier: GPL-3.0-only
"""Lossless, compare-and-swap preparation of the BB's single NAND environment.

The held BB environment decoder records a four-byte little-endian CRC followed
by NUL-separated entries in the 128-KiB mtd5 partition. Unlike AM2 redundant
environments there is no flag byte. This module prepares bytes only: boot
commands must come from the exact source/payload contract, never defaults.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from dataclasses import dataclass
from typing import Mapping

ENV_BYTES = 0x20000
_KEY = re.compile(rb"[^=\x00-\x20\x7f-\xff]+\Z")
_BOOT_KEYS = frozenset({"bootcmd", "bootargs", "uenvcmd"})


@dataclass(frozen=True)
class BootEnvironment:
    image: bytes
    entries: tuple[tuple[bytes, bytes], ...]
    padding: int

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.image).hexdigest()

    def values(self) -> dict[str, str]:
        return {key.decode("ascii"): value.decode("ascii") for key, value in self.entries}


def parse_environment(image: bytes) -> BootEnvironment:
    """Reject truncated, redundant, corrupt, ambiguous and non-text records."""
    if not isinstance(image, bytes) or len(image) != ENV_BYTES:
        raise ValueError("BB environment must be exactly one 128-KiB partition")
    body = image[4:]
    if struct.unpack("<I", image[:4])[0] != zlib.crc32(body):
        raise ValueError("BB environment CRC mismatch")
    end = body.find(b"\0\0")
    if end < 0:
        raise ValueError("BB environment lacks double-NUL termination")
    tail = body[end + 2:]
    # Canonical tools pad with either zero or erased bytes. Mixed/opaque tails
    # are not interpreted or silently discarded during a boot selector patch.
    padding = tail[0] if tail else 0
    if padding not in (0, 255) or any(byte != padding for byte in tail):
        raise ValueError("BB environment has nonuniform/unknown trailing data")
    entries: list[tuple[bytes, bytes]] = []
    seen: set[bytes] = set()
    for entry in body[:end].split(b"\0") if end else ():
        key, sep, value = entry.partition(b"=")
        if not sep or not _KEY.fullmatch(key) or key in seen:
            raise ValueError("BB environment key is invalid or duplicated")
        if any(byte < 32 or byte > 126 for byte in value):
            raise ValueError("BB environment value is not printable ASCII")
        seen.add(key)
        entries.append((key, value))
    return BootEnvironment(image, tuple(entries), padding)


def patch_boot_selection(
    image: bytes,
    *,
    expected_sha256: str,
    expected: Mapping[str, str],
    replacements: Mapping[str, str],
) -> bytes:
    """Patch existing boot selectors while preserving every other unit entry.

    Both a whole-partition digest and exact previous key values are required.
    Empty/missing selectors, deletion, identity/config edits and newly invented
    keys are refused. A captured backup itself is the only lossless revert
    image; this function never manufactures a purported factory environment.
    """
    original = parse_environment(image)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or original.sha256 != expected_sha256:
        raise ValueError("BB environment differs from the selected backup")
    if not replacements or set(expected) != set(replacements):
        raise ValueError("every replacement requires its exact previous value")
    if not set(replacements) <= _BOOT_KEYS:
        raise ValueError("only existing boot selection keys may be patched")
    values = original.values()
    for key, value in replacements.items():
        if key not in values or values[key] != expected[key]:
            raise ValueError("BB boot selector changed or is missing: " + key)
        if not isinstance(value, str) or not value.strip() or any(
            ord(char) < 32 or ord(char) > 126 for char in value
        ):
            raise ValueError("BB boot selector must be nonempty printable ASCII")
    entries = [key + b"=" + replacements.get(key.decode("ascii"), value.decode("ascii")).encode("ascii")
               for key, value in original.entries]
    body = b"\0".join(entries) + b"\0\0"
    if len(body) > ENV_BYTES - 4:
        raise ValueError("BB boot selection exceeds its fixed environment partition")
    body = body.ljust(ENV_BYTES - 4, bytes([original.padding]))
    result = struct.pack("<I", zlib.crc32(body)) + body
    parse_environment(result)
    return result


def verify_environment_restore(current: bytes, backup: bytes, *, expected_backup_sha256: str) -> bytes:
    """Select the original exact bytes, including their original padding/CRC."""
    parse_environment(current)
    original = parse_environment(backup)
    if original.sha256 != expected_backup_sha256:
        raise ValueError("BB restore environment differs from the pinned backup")
    current_values, original_values = parse_environment(current).values(), original.values()
    preserved = (set(current_values) | set(original_values)) - _BOOT_KEYS
    if any(current_values.get(key) != original_values.get(key) for key in preserved):
        raise ValueError("BB unit identity/config differs from the restore backup")
    return backup
