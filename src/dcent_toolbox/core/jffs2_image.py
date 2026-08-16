# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, immutable verifier for raw JFFS2 firmware images.

The verifier walks an exact byte snapshot, validates every common-header CRC,
and validates the node/data or node/name CRCs of inode and directory-entry
nodes. It deliberately does not decompress data, reconstruct the log-structured
filesystem, mount it, extract it, or confer runtime/install/write authority.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any


JFFS2_MAGIC = 0x1985
RAW_DIRENT = 0xE001
RAW_INODE = 0xE002
RAW_CLEANMARKER = 0x2003
RAW_PADDING = 0x2004
COMMON_HEADER_SIZE = 12
DIRENT_HEADER_SIZE = 40
INODE_HEADER_SIZE = 68
MAX_IMAGE_BYTES = 128 * 1024 * 1024
MAX_NODE_BYTES = 16 * 1024 * 1024
MAX_NODE_COUNT = 500_000
MAX_NAME_BYTES = 254

_NODE_KIND = {
    RAW_DIRENT: "dirent",
    RAW_INODE: "inode",
    RAW_CLEANMARKER: "cleanmarker",
    RAW_PADDING: "padding",
}
_COMPRESSION_KIND = {
    0: "none",
    1: "zero",
    2: "rtime",
    3: "rubinmips",
    4: "copy",
    5: "dynrubin",
    6: "zlib",
    7: "lzo",
}
_DIRENT_KIND = {
    0: "unknown",
    1: "fifo",
    2: "character-device",
    4: "directory",
    6: "block-device",
    8: "regular-file",
    10: "symlink",
    12: "socket",
}


class Jffs2ImageError(ValueError):
    """The snapshot cannot support a bounded raw-JFFS2 evidence result."""


@dataclass(frozen=True)
class Jffs2NodeTypeEvidence:
    """Count of one validated raw JFFS2 node type."""

    raw_type_hex: str
    kind: str
    count: int


@dataclass(frozen=True)
class Jffs2CompressionEvidence:
    """Stored-data summary for one declared inode compression algorithm."""

    compression_id: int
    kind: str
    inode_node_count: int
    stored_bytes: int
    declared_uncompressed_bytes: int


@dataclass(frozen=True)
class Jffs2DirentTypeEvidence:
    """Directory-entry count for one POSIX file-type code."""

    type_id: int
    kind: str
    dirent_node_count: int


@dataclass(frozen=True)
class Jffs2ImageEvidence:
    """Deterministic, non-authorizing evidence for one exact JFFS2 image."""

    image_size: int
    image_sha256: str
    format: str
    byte_order: str
    node_count: int
    node_types: tuple[Jffs2NodeTypeEvidence, ...]
    compression: tuple[Jffs2CompressionEvidence, ...]
    dirent_types: tuple[Jffs2DirentTypeEvidence, ...]
    inode_node_count: int
    dirent_node_count: int
    unique_inode_number_count: int
    unique_referenced_inode_count: int
    unique_parent_inode_count: int
    tombstone_dirent_count: int
    maximum_inode_number: int
    maximum_node_version: int
    stored_inode_data_bytes: int
    declared_uncompressed_inode_bytes: int
    erased_ff_bytes: int
    erased_span_count: int
    alignment_padding_bytes: int
    header_crc_verified_count: int
    inode_node_crc_verified_count: int
    inode_data_crc_verified_count: int
    dirent_node_crc_verified_count: int
    dirent_name_crc_verified_count: int
    integrity_status: str
    authenticated: bool = False
    decompression_performed: bool = False
    filesystem_semantics_verified: bool = False
    extraction_authority: bool = False
    mount_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


def _jffs2_crc32(data: bytes) -> int:
    """Return the JFFS2 CRC32 result (initial/final XOR both 0xffffffff)."""
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _byte_order(raw: bytes) -> tuple[str, str]:
    if raw[:2] == b"\x85\x19":
        return "little", "<"
    if raw[:2] == b"\x19\x85":
        return "big", ">"
    raise Jffs2ImageError("image does not begin with little- or big-endian JFFS2 magic")


def _require_crc(*, stored: int, covered: bytes, label: str) -> None:
    computed = _jffs2_crc32(covered)
    if stored != computed:
        raise Jffs2ImageError(
            f"{label} CRC32 mismatch: stored=0x{stored:08x}, computed=0x{computed:08x}"
        )


def _parse_inode(
    raw: bytes,
    *,
    offset: int,
    total_length: int,
    prefix: str,
) -> tuple[int, int, int, int, int]:
    if total_length < INODE_HEADER_SIZE:
        raise Jffs2ImageError(f"inode at 0x{offset:x} is shorter than its fixed header")
    values = struct.unpack_from(f"{prefix}IIIHHIIIIIIIBBHII", raw, offset + 12)
    inode_number = values[0]
    version = values[1]
    compressed_size = values[10]
    decompressed_size = values[11]
    compression = values[12]
    data_crc = values[15]
    node_crc = values[16]
    if inode_number == 0:
        raise Jffs2ImageError(f"inode at 0x{offset:x} has inode number zero")
    if compression not in _COMPRESSION_KIND:
        raise Jffs2ImageError(f"inode at 0x{offset:x} has unsupported compression ID {compression}")
    if compressed_size > MAX_NODE_BYTES or total_length != INODE_HEADER_SIZE + compressed_size:
        raise Jffs2ImageError(f"inode at 0x{offset:x} has inconsistent compressed-data bounds")
    if decompressed_size > MAX_NODE_BYTES:
        raise Jffs2ImageError(f"inode at 0x{offset:x} exceeds the declared-data bound")
    if compression == 1 and compressed_size != 0:
        raise Jffs2ImageError(f"zero-compressed inode at 0x{offset:x} carries stored bytes")
    _require_crc(stored=node_crc, covered=raw[offset : offset + 60], label="inode node")
    data = raw[offset + INODE_HEADER_SIZE : offset + total_length]
    _require_crc(stored=data_crc, covered=data, label="inode data")
    return inode_number, version, compression, compressed_size, decompressed_size


def _parse_dirent(
    raw: bytes,
    *,
    offset: int,
    total_length: int,
    prefix: str,
) -> tuple[int, int, int, int, bool]:
    if total_length < DIRENT_HEADER_SIZE:
        raise Jffs2ImageError(f"dirent at 0x{offset:x} is shorter than its fixed header")
    parent_inode, version, inode_number, _mctime = struct.unpack_from(
        f"{prefix}IIII", raw, offset + 12
    )
    name_size = raw[offset + 28]
    dirent_type = raw[offset + 29]
    if raw[offset + 30 : offset + 32] != b"\x00\x00":
        raise Jffs2ImageError(f"dirent at 0x{offset:x} has non-zero reserved bytes")
    node_crc, name_crc = struct.unpack_from(f"{prefix}II", raw, offset + 32)
    if parent_inode == 0:
        raise Jffs2ImageError(f"dirent at 0x{offset:x} has parent inode zero")
    if not 1 <= name_size <= MAX_NAME_BYTES or total_length != DIRENT_HEADER_SIZE + name_size:
        raise Jffs2ImageError(f"dirent at 0x{offset:x} has inconsistent name bounds")
    if dirent_type not in _DIRENT_KIND:
        raise Jffs2ImageError(f"dirent at 0x{offset:x} has unsupported type {dirent_type}")
    name = raw[offset + DIRENT_HEADER_SIZE : offset + total_length]
    if b"\x00" in name or b"/" in name or name in (b".", b".."):
        raise Jffs2ImageError(f"dirent at 0x{offset:x} has an unsafe component name")
    _require_crc(stored=node_crc, covered=raw[offset : offset + 32], label="dirent node")
    _require_crc(stored=name_crc, covered=name, label="dirent name")
    return parent_inode, version, inode_number, dirent_type, inode_number == 0


def analyze_jffs2_image(raw: bytes) -> Jffs2ImageEvidence:
    """Validate one immutable raw JFFS2 image without decompressing or extracting."""
    if type(raw) is not bytes:
        raise Jffs2ImageError("image must be supplied as immutable bytes")
    if len(raw) > MAX_IMAGE_BYTES:
        raise Jffs2ImageError(f"image exceeds the {MAX_IMAGE_BYTES}-byte analysis bound")
    if len(raw) < COMMON_HEADER_SIZE or len(raw) % 4 != 0:
        raise Jffs2ImageError("image must be at least one header and four-byte aligned")
    byte_order, prefix = _byte_order(raw)

    node_types: Counter[int] = Counter()
    compression_nodes: Counter[int] = Counter()
    compression_stored: Counter[int] = Counter()
    compression_declared: Counter[int] = Counter()
    dirent_types: Counter[int] = Counter()
    inode_numbers: set[int] = set()
    referenced_inodes: set[int] = set()
    parent_inodes: set[int] = set()
    maximum_inode = 0
    maximum_version = 0
    tombstone_count = 0
    erased_bytes = 0
    erased_spans = 0
    alignment_padding = 0
    offset = 0
    node_count = 0

    while offset < len(raw):
        if raw[offset : offset + 4] == b"\xff" * 4:
            erased_spans += 1
            while offset + 4 <= len(raw) and raw[offset : offset + 4] == b"\xff" * 4:
                erased_bytes += 4
                offset += 4
            continue
        if len(raw) - offset < COMMON_HEADER_SIZE:
            raise Jffs2ImageError(f"truncated common header at 0x{offset:x}")
        magic, raw_type, total_length, header_crc = struct.unpack_from(f"{prefix}HHII", raw, offset)
        if magic != JFFS2_MAGIC:
            raise Jffs2ImageError(f"invalid node magic at 0x{offset:x}")
        if raw_type not in _NODE_KIND:
            raise Jffs2ImageError(f"unsupported raw node type 0x{raw_type:04x} at 0x{offset:x}")
        if (
            total_length < COMMON_HEADER_SIZE
            or total_length > MAX_NODE_BYTES
            or total_length > len(raw) - offset
        ):
            raise Jffs2ImageError(f"invalid node length {total_length} at 0x{offset:x}")
        _require_crc(
            stored=header_crc,
            covered=raw[offset : offset + 8],
            label=f"node at 0x{offset:x} header",
        )
        node_count += 1
        if node_count > MAX_NODE_COUNT:
            raise Jffs2ImageError(f"image exceeds the {MAX_NODE_COUNT}-node analysis bound")
        node_types[raw_type] += 1

        if raw_type == RAW_INODE:
            inode, version, compression, stored_size, declared_size = _parse_inode(
                raw,
                offset=offset,
                total_length=total_length,
                prefix=prefix,
            )
            inode_numbers.add(inode)
            maximum_inode = max(maximum_inode, inode)
            maximum_version = max(maximum_version, version)
            compression_nodes[compression] += 1
            compression_stored[compression] += stored_size
            compression_declared[compression] += declared_size
        elif raw_type == RAW_DIRENT:
            parent, version, inode, dirent_type, tombstone = _parse_dirent(
                raw,
                offset=offset,
                total_length=total_length,
                prefix=prefix,
            )
            parent_inodes.add(parent)
            if inode != 0:
                referenced_inodes.add(inode)
            maximum_inode = max(maximum_inode, parent, inode)
            maximum_version = max(maximum_version, version)
            dirent_types[dirent_type] += 1
            tombstone_count += int(tombstone)
        elif raw_type == RAW_CLEANMARKER and total_length != COMMON_HEADER_SIZE:
            raise Jffs2ImageError(f"cleanmarker at 0x{offset:x} has invalid length")

        aligned_end = (offset + total_length + 3) & ~3
        if aligned_end > len(raw):
            raise Jffs2ImageError(f"node alignment at 0x{offset:x} exceeds the image")
        padding = raw[offset + total_length : aligned_end]
        if padding != b"\xff" * len(padding):
            raise Jffs2ImageError(f"node at 0x{offset:x} has non-erased alignment padding")
        alignment_padding += len(padding)
        offset = aligned_end

    inode_count = node_types[RAW_INODE]
    dirent_count = node_types[RAW_DIRENT]
    return Jffs2ImageEvidence(
        image_size=len(raw),
        image_sha256=hashlib.sha256(raw).hexdigest(),
        format="jffs2",
        byte_order=byte_order,
        node_count=node_count,
        node_types=tuple(
            Jffs2NodeTypeEvidence(
                raw_type_hex=f"0x{raw_type:04x}",
                kind=_NODE_KIND[raw_type],
                count=count,
            )
            for raw_type, count in sorted(node_types.items())
        ),
        compression=tuple(
            Jffs2CompressionEvidence(
                compression_id=compression,
                kind=_COMPRESSION_KIND[compression],
                inode_node_count=count,
                stored_bytes=compression_stored[compression],
                declared_uncompressed_bytes=compression_declared[compression],
            )
            for compression, count in sorted(compression_nodes.items())
        ),
        dirent_types=tuple(
            Jffs2DirentTypeEvidence(
                type_id=dirent_type,
                kind=_DIRENT_KIND[dirent_type],
                dirent_node_count=count,
            )
            for dirent_type, count in sorted(dirent_types.items())
        ),
        inode_node_count=inode_count,
        dirent_node_count=dirent_count,
        unique_inode_number_count=len(inode_numbers),
        unique_referenced_inode_count=len(referenced_inodes),
        unique_parent_inode_count=len(parent_inodes),
        tombstone_dirent_count=tombstone_count,
        maximum_inode_number=maximum_inode,
        maximum_node_version=maximum_version,
        stored_inode_data_bytes=sum(compression_stored.values()),
        declared_uncompressed_inode_bytes=sum(compression_declared.values()),
        erased_ff_bytes=erased_bytes,
        erased_span_count=erased_spans,
        alignment_padding_bytes=alignment_padding,
        header_crc_verified_count=node_count,
        inode_node_crc_verified_count=inode_count,
        inode_data_crc_verified_count=inode_count,
        dirent_node_crc_verified_count=dirent_count,
        dirent_name_crc_verified_count=dirent_count,
        integrity_status=(
            "jffs2-header-node-stored-data-and-name-crcs-verified-"
            "without-decompression-not-authenticated"
        ),
    )


__all__ = [
    "Jffs2CompressionEvidence",
    "Jffs2DirentTypeEvidence",
    "Jffs2ImageError",
    "Jffs2ImageEvidence",
    "Jffs2NodeTypeEvidence",
    "analyze_jffs2_image",
]
