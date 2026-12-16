# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure codec for one explicitly supported nonredundant U-Boot environment format.

The fixed 65,536-byte record is LE32 IEEE CRC-32 followed by 65,532 bytes.
CRC covers the entire data region, including deliberate zero padding. Entries
are ordered, NUL-separated ASCII ``name=value`` pairs with a double-NUL end.

Supported names match [A-Za-z_][A-Za-z0-9_.-]*. Values contain only printable
ASCII (space through tilde), including empty values and additional '=' signs.
Names are case-sensitive and unique. All bytes after the end must be zero.
This is a documented text subset, not a universal parser for every U-Boot
environment. No board, boot-command, device, trust or redundancy policy exists
here. The module performs no file/device/network I/O and has no CLI.
"""

import re
import struct
import zlib
from collections.abc import Sequence
from typing import Tuple

TOTAL_SIZE = 65536
PREFIX_SIZE = 4
DATA_SIZE = TOTAL_SIZE - PREFIX_SIZE
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*", re.ASCII)


class EnvFormatError(ValueError):
    """Invalid or unsupported data; reason is a stable, non-content error code."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def _text(name: str, value: str) -> None:
    if not isinstance(name, str) or not isinstance(value, str):
        raise EnvFormatError("type")
    if _NAME.fullmatch(name) is None:
        raise EnvFormatError("name")
    if any(ord(char) < 0x20 or ord(char) > 0x7e for char in value):
        raise EnvFormatError("text")


def encode(assignments: Sequence) -> bytes:
    """Return a record from an ordered sequence of (name, value) text pairs.

    This function neither interprets values nor changes assignment order. A
    sequence is required so generators cannot evade the entry-count bound.
    Duplicate keys and unsupported text are errors; nothing is normalized.
    """
    if not isinstance(assignments, Sequence) or isinstance(assignments, (str, bytes, bytearray)):
        raise EnvFormatError("type")
    # Every nonempty assignment needs at least three bytes, plus the final NUL.
    if len(assignments) > (DATA_SIZE - 1) // 3:
        raise EnvFormatError("capacity")
    seen = set()
    chunks = []
    used = 1
    for pair in assignments:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise EnvFormatError("type")
        name, value = pair
        if not isinstance(name, str) or not isinstance(value, str):
            raise EnvFormatError("type")
        size = len(name) + len(value) + 2  # '=' and this entry's NUL
        if size > DATA_SIZE - used:
            raise EnvFormatError("capacity")
        _text(name, value)
        if name in seen:
            raise EnvFormatError("duplicate")
        seen.add(name)
        chunks.append((name + "=" + value).encode("ascii") + b"\0")
        used += size
    payload = b"".join(chunks) + b"\0" if chunks else b"\0\0"
    data = payload + bytes(DATA_SIZE - len(payload))
    return struct.pack("<I", zlib.crc32(data) & 0xffffffff) + data


def decode(record: bytes) -> Tuple[Tuple[str, str], ...]:
    """Validate the complete record and return immutable, ordered text pairs.

    Exact extent and full-region CRC are checked before textual structure. A
    valid CRC alone does not excuse missing termination, duplicate assignments,
    unsupported text or nonzero padding after the first double-NUL.
    """
    if not isinstance(record, bytes):
        raise EnvFormatError("type")
    if len(record) != TOTAL_SIZE:
        raise EnvFormatError("size")
    data = record[PREFIX_SIZE:]
    expected = struct.unpack_from("<I", record)[0]
    if expected != zlib.crc32(data) & 0xffffffff:
        raise EnvFormatError("crc")
    end = data.find(b"\0\0")
    if end < 0:
        raise EnvFormatError("termination")
    if any(data[end + 2:]):
        raise EnvFormatError("padding")
    if end == 0:
        return ()
    seen = set()
    result = []
    for raw in data[:end].split(b"\0"):
        if b"=" not in raw:
            raise EnvFormatError("assignment")
        name_raw, value_raw = raw.split(b"=", 1)
        try:
            name, value = name_raw.decode("ascii"), value_raw.decode("ascii")
        except UnicodeDecodeError as error:
            raise EnvFormatError("text") from error
        _text(name, value)
        if name in seen:
            raise EnvFormatError("duplicate")
        seen.add(name)
        result.append((name, value))
    return tuple(result)
