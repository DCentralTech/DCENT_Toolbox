# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, immutable SquashFS-v4 superblock and metadata-table verifier.

This module validates an exact byte snapshot without decompressing metadata or
file data. It proves bounded container geometry, not filesystem contents,
authenticity, mountability, or permission to install/write the image.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import asdict, dataclass
from typing import Any


SQUASHFS_MAGIC = 0x73717368
SUPERBLOCK_SIZE = 96
METADATA_BLOCK_SIZE = 8192
INVALID_TABLE_START = 0xFFFFFFFFFFFFFFFF
MAX_IMAGE_BYTES = 256 * 1024 * 1024
MAX_METADATA_BLOCKS = 131_072
_COMPRESSORS = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
_FLAGS = {
    0x001: "uncompressed-inodes",
    0x002: "uncompressed-data",
    0x004: "check-data",
    0x008: "uncompressed-fragments",
    0x010: "no-fragments",
    0x020: "always-fragments",
    0x040: "duplicates",
    0x080: "exportable",
    0x100: "no-xattrs",
    0x200: "compressor-options",
    0x400: "uncompressed-ids",
}
_KNOWN_FLAGS_MASK = sum(_FLAGS)


class SquashfsImageError(ValueError):
    """The byte snapshot cannot support bounded SquashFS-v4 evidence."""


@dataclass(frozen=True)
class SquashfsMetadataTableEvidence:
    """Framed metadata-block summary for one SquashFS table."""

    kind: str
    block_count: int
    first_block_offset: int
    end_offset: int
    stored_payload_bytes: int
    framed_bytes: int
    uncompressed_block_count: int


@dataclass(frozen=True)
class SquashfsImageEvidence:
    """Deterministic, non-authorizing evidence for an exact SquashFS image."""

    image_size: int
    image_sha256: str
    format: str
    byte_order: str
    version: str
    mkfs_time_unix: int
    inode_count: int
    fragment_count: int
    id_count: int
    block_size: int
    block_log: int
    compression_id: int
    compression: str
    flags_hex: str
    flag_names: tuple[str, ...]
    root_inode_reference_hex: str
    root_inode_metadata_block_index: int
    root_inode_uncompressed_offset: int
    bytes_used: int
    trailing_padding_bytes: int
    trailing_padding_kind: str
    data_region_bytes: int
    inode_table_start: int
    directory_table_start: int
    fragment_table_index_start: int
    export_table_index_start: int
    id_table_index_start: int
    xattr_table_present: bool
    metadata_tables: tuple[SquashfsMetadataTableEvidence, ...]
    metadata_block_count: int
    metadata_stored_payload_bytes: int
    metadata_uncompressed_block_count: int
    verification_status: str
    authenticated: bool = False
    metadata_decompression_performed: bool = False
    file_data_verified: bool = False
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


@dataclass(frozen=True)
class _MetadataFrame:
    offset: int
    stored_size: int
    uncompressed: bool
    end: int


def _byte_order(raw: bytes) -> tuple[str, str]:
    if raw[:4] == b"hsqs":
        return "little", "<"
    if raw[:4] == b"sqsh":
        return "big", ">"
    raise SquashfsImageError("image does not begin with SquashFS magic")


def _metadata_frame(
    raw: bytes,
    *,
    offset: int,
    limit: int,
    prefix: str,
    label: str,
) -> _MetadataFrame:
    if offset < SUPERBLOCK_SIZE or offset + 2 > limit:
        raise SquashfsImageError(f"{label} metadata header is out of bounds")
    header = struct.unpack_from(f"{prefix}H", raw, offset)[0]
    stored_size = header & 0x7FFF
    uncompressed = bool(header & 0x8000)
    if stored_size == 0 or stored_size > METADATA_BLOCK_SIZE:
        raise SquashfsImageError(f"{label} metadata block has invalid stored size {stored_size}")
    end = offset + 2 + stored_size
    if end > limit:
        raise SquashfsImageError(f"{label} metadata block exceeds its bounded table span")
    return _MetadataFrame(
        offset=offset,
        stored_size=stored_size,
        uncompressed=uncompressed,
        end=end,
    )


def _sequential_table(
    raw: bytes,
    *,
    start: int,
    end: int,
    prefix: str,
    kind: str,
    max_blocks: int,
) -> tuple[_MetadataFrame, ...]:
    if start >= end:
        raise SquashfsImageError(f"{kind} metadata span is empty or reversed")
    frames: list[_MetadataFrame] = []
    offset = start
    while offset < end:
        if len(frames) >= max_blocks:
            raise SquashfsImageError("image exceeds the global metadata-block bound")
        frame = _metadata_frame(
            raw,
            offset=offset,
            limit=end,
            prefix=prefix,
            label=kind,
        )
        frames.append(frame)
        offset = frame.end
    if offset != end:
        raise SquashfsImageError(f"{kind} metadata blocks do not exactly fill their span")
    return tuple(frames)


def _index_pointers(
    raw: bytes,
    *,
    index_start: int,
    count: int,
    bytes_used: int,
    prefix: str,
    kind: str,
) -> tuple[int, ...]:
    if count <= 0:
        raise SquashfsImageError(f"{kind} index has no entries")
    index_bytes = count * 8
    if index_start < SUPERBLOCK_SIZE or index_start + index_bytes > bytes_used:
        raise SquashfsImageError(f"{kind} index exceeds bytes_used")
    pointers = struct.unpack_from(f"{prefix}{count}Q", raw, index_start)
    if any(pointer < SUPERBLOCK_SIZE or pointer >= index_start for pointer in pointers):
        raise SquashfsImageError(f"{kind} index contains an out-of-range metadata pointer")
    if tuple(sorted(set(pointers))) != pointers:
        raise SquashfsImageError(f"{kind} metadata pointers are not unique and increasing")
    return pointers


def _indexed_table(
    raw: bytes,
    *,
    pointers: tuple[int, ...],
    index_start: int,
    prefix: str,
    kind: str,
) -> tuple[_MetadataFrame, ...]:
    frames: list[_MetadataFrame] = []
    for index, pointer in enumerate(pointers):
        limit = pointers[index + 1] if index + 1 < len(pointers) else index_start
        frame = _metadata_frame(raw, offset=pointer, limit=limit, prefix=prefix, label=kind)
        if frame.end != limit:
            raise SquashfsImageError(f"{kind} metadata block does not exactly reach its boundary")
        frames.append(frame)
    return tuple(frames)


def _table_evidence(kind: str, frames: tuple[_MetadataFrame, ...]) -> SquashfsMetadataTableEvidence:
    return SquashfsMetadataTableEvidence(
        kind=kind,
        block_count=len(frames),
        first_block_offset=frames[0].offset,
        end_offset=frames[-1].end,
        stored_payload_bytes=sum(frame.stored_size for frame in frames),
        framed_bytes=sum(frame.stored_size + 2 for frame in frames),
        uncompressed_block_count=sum(frame.uncompressed for frame in frames),
    )


def analyze_squashfs_image(raw: bytes) -> SquashfsImageEvidence:
    """Validate one immutable SquashFS-v4 image without decompression or extraction."""
    if type(raw) is not bytes:
        raise SquashfsImageError("image must be supplied as immutable bytes")
    if len(raw) > MAX_IMAGE_BYTES:
        raise SquashfsImageError(f"image exceeds the {MAX_IMAGE_BYTES}-byte analysis bound")
    if len(raw) < SUPERBLOCK_SIZE:
        raise SquashfsImageError("image is shorter than the 96-byte SquashFS superblock")
    byte_order, prefix = _byte_order(raw)
    values = struct.unpack_from(f"{prefix}5I6H8Q", raw, 0)
    (
        magic,
        inode_count,
        mkfs_time,
        block_size,
        fragment_count,
        compression_id,
        block_log,
        flags,
        id_count,
        major,
        minor,
        root_inode,
        bytes_used,
        id_table_start,
        xattr_table_start,
        inode_table_start,
        directory_table_start,
        fragment_table_start,
        export_table_start,
    ) = values
    if magic != SQUASHFS_MAGIC:
        raise SquashfsImageError("decoded SquashFS magic is invalid")
    if (major, minor) != (4, 0):
        raise SquashfsImageError(f"unsupported SquashFS version {major}.{minor}; expected 4.0")
    if compression_id not in _COMPRESSORS:
        raise SquashfsImageError(f"unsupported SquashFS compression ID {compression_id}")
    if inode_count == 0 or id_count == 0 or fragment_count == 0:
        raise SquashfsImageError("superblock declares an empty required table")
    if (
        block_size < 4096
        or block_size > 1024 * 1024
        or block_size & (block_size - 1)
        or block_log != block_size.bit_length() - 1
    ):
        raise SquashfsImageError("superblock block size/log geometry is invalid")
    if flags & ~_KNOWN_FLAGS_MASK:
        raise SquashfsImageError(f"superblock has unknown flags 0x{flags:04x}")
    if flags & 0x200:
        raise SquashfsImageError("compressor-options images are outside this bounded verifier")
    if flags & 0x004:
        raise SquashfsImageError("check-data framing is outside this bounded verifier")
    if flags & 0x010:
        raise SquashfsImageError("no-fragments flag contradicts the required fragment table")
    if not SUPERBLOCK_SIZE < bytes_used <= len(raw):
        raise SquashfsImageError("superblock bytes_used is outside the exact image")
    if xattr_table_start != INVALID_TABLE_START:
        raise SquashfsImageError("xattr tables are outside this bounded verifier")
    if fragment_table_start == INVALID_TABLE_START or export_table_start == INVALID_TABLE_START:
        raise SquashfsImageError("required fragment/export table is absent")
    if not flags & 0x080:
        raise SquashfsImageError("export table is present without the exportable flag")

    trailing_size = len(raw) - bytes_used
    if trailing_size == 0:
        trailing_kind = "none"
    elif raw.count(0, bytes_used) == trailing_size:
        trailing_kind = "zero"
    elif raw.count(0xFF, bytes_used) == trailing_size:
        trailing_kind = "erased-ff"
    else:
        raise SquashfsImageError("bytes after bytes_used are not uniform zero/0xff padding")

    if not (
        SUPERBLOCK_SIZE
        <= inode_table_start
        < directory_table_start
        < fragment_table_start
        < export_table_start
        < id_table_start
        < bytes_used
    ):
        raise SquashfsImageError("superblock table offsets are not strictly ordered")

    fragment_index_count = (fragment_count + 511) // 512
    export_index_count = (inode_count + 1023) // 1024
    id_index_count = (id_count + 2047) // 2048
    indexed_block_count = fragment_index_count + export_index_count + id_index_count
    if indexed_block_count > MAX_METADATA_BLOCKS:
        raise SquashfsImageError("image exceeds the global metadata-block bound")
    fragment_pointers = _index_pointers(
        raw,
        index_start=fragment_table_start,
        count=fragment_index_count,
        bytes_used=bytes_used,
        prefix=prefix,
        kind="fragment",
    )
    export_pointers = _index_pointers(
        raw,
        index_start=export_table_start,
        count=export_index_count,
        bytes_used=bytes_used,
        prefix=prefix,
        kind="export",
    )
    id_pointers = _index_pointers(
        raw,
        index_start=id_table_start,
        count=id_index_count,
        bytes_used=bytes_used,
        prefix=prefix,
        kind="id",
    )
    if fragment_pointers[0] <= directory_table_start:
        raise SquashfsImageError("fragment metadata overlaps the directory table")
    if export_pointers[0] != fragment_table_start + fragment_index_count * 8:
        raise SquashfsImageError("export metadata does not begin after the fragment index")
    if id_pointers[0] != export_table_start + export_index_count * 8:
        raise SquashfsImageError("id metadata does not begin after the export index")
    if id_table_start + id_index_count * 8 != bytes_used:
        raise SquashfsImageError("id index does not end exactly at bytes_used")

    inode_frames = _sequential_table(
        raw,
        start=inode_table_start,
        end=directory_table_start,
        prefix=prefix,
        kind="inode",
        max_blocks=MAX_METADATA_BLOCKS - indexed_block_count,
    )
    directory_frames = _sequential_table(
        raw,
        start=directory_table_start,
        end=fragment_pointers[0],
        prefix=prefix,
        kind="directory",
        max_blocks=MAX_METADATA_BLOCKS - indexed_block_count - len(inode_frames),
    )
    fragment_frames = _indexed_table(
        raw,
        pointers=fragment_pointers,
        index_start=fragment_table_start,
        prefix=prefix,
        kind="fragment",
    )
    export_frames = _indexed_table(
        raw,
        pointers=export_pointers,
        index_start=export_table_start,
        prefix=prefix,
        kind="export",
    )
    id_frames = _indexed_table(
        raw,
        pointers=id_pointers,
        index_start=id_table_start,
        prefix=prefix,
        kind="id",
    )
    if flags & 0x001 and not all(frame.uncompressed for frame in inode_frames):
        raise SquashfsImageError("uncompressed-inodes flag contradicts inode metadata framing")
    if flags & 0x400 and not all(frame.uncompressed for frame in id_frames):
        raise SquashfsImageError("uncompressed-ids flag contradicts ID metadata framing")

    root_block_offset = root_inode >> 16
    root_uncompressed_offset = root_inode & 0xFFFF
    inode_relative_offsets = [frame.offset - inode_table_start for frame in inode_frames]
    if root_block_offset not in inode_relative_offsets:
        raise SquashfsImageError("root inode references an unknown inode metadata block")
    if root_uncompressed_offset >= METADATA_BLOCK_SIZE:
        raise SquashfsImageError("root inode uncompressed offset exceeds one metadata block")
    root_frame_index = inode_relative_offsets.index(root_block_offset)
    root_frame = inode_frames[root_frame_index]
    if root_frame.uncompressed and root_uncompressed_offset >= root_frame.stored_size:
        raise SquashfsImageError("root inode offset exceeds its uncompressed metadata frame")

    tables = tuple(
        _table_evidence(kind, frames)
        for kind, frames in (
            ("inode", inode_frames),
            ("directory", directory_frames),
            ("fragment", fragment_frames),
            ("export", export_frames),
            ("id", id_frames),
        )
    )
    return SquashfsImageEvidence(
        image_size=len(raw),
        image_sha256=hashlib.sha256(raw).hexdigest(),
        format="squashfs-v4",
        byte_order=byte_order,
        version=f"{major}.{minor}",
        mkfs_time_unix=mkfs_time,
        inode_count=inode_count,
        fragment_count=fragment_count,
        id_count=id_count,
        block_size=block_size,
        block_log=block_log,
        compression_id=compression_id,
        compression=_COMPRESSORS[compression_id],
        flags_hex=f"0x{flags:04x}",
        flag_names=tuple(name for bit, name in _FLAGS.items() if flags & bit),
        root_inode_reference_hex=f"0x{root_inode:016x}",
        root_inode_metadata_block_index=root_frame_index,
        root_inode_uncompressed_offset=root_uncompressed_offset,
        bytes_used=bytes_used,
        trailing_padding_bytes=trailing_size,
        trailing_padding_kind=trailing_kind,
        data_region_bytes=inode_table_start - SUPERBLOCK_SIZE,
        inode_table_start=inode_table_start,
        directory_table_start=directory_table_start,
        fragment_table_index_start=fragment_table_start,
        export_table_index_start=export_table_start,
        id_table_index_start=id_table_start,
        xattr_table_present=False,
        metadata_tables=tables,
        metadata_block_count=sum(table.block_count for table in tables),
        metadata_stored_payload_bytes=sum(table.stored_payload_bytes for table in tables),
        metadata_uncompressed_block_count=sum(table.uncompressed_block_count for table in tables),
        verification_status=(
            "squashfs-v4-superblock-index-and-metadata-frame-geometry-verified-"
            "without-decompression-or-content-crc-not-authenticated"
        ),
    )


__all__ = [
    "SquashfsImageError",
    "SquashfsImageEvidence",
    "SquashfsMetadataTableEvidence",
    "analyze_squashfs_image",
]
