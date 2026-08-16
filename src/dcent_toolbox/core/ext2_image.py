# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, immutable ext2 allocation-geometry verifier.

The analyzer accepts one exact byte snapshot. It verifies a deliberately small
ext2 revision-0/revision-1 feature subset, classic group descriptors, bitmap
padding, allocation counters, and allocation of descriptor-named metadata. It
does not traverse inodes or directories and exposes no mount or write surface.
"""

from __future__ import annotations

import hashlib
import struct
import uuid
from dataclasses import asdict, dataclass
from typing import Any


SUPERBLOCK_OFFSET = 1024
SUPERBLOCK_SIZE = 1024
EXT2_MAGIC = 0xEF53
MAX_IMAGE_BYTES = 128 * 1024 * 1024
MAX_GROUPS = 8192

_COMPAT_FEATURES = {
    0x0008: "extended-attributes",
    0x0010: "resize-inode",
    0x0020: "directory-index",
}
_INCOMPAT_FEATURES = {0x0002: "directory-entry-file-type"}
_RO_COMPAT_FEATURES = {
    0x0001: "sparse-superblocks",
    0x0002: "large-files",
}
_SUPPORTED_COMPAT = sum(_COMPAT_FEATURES)
_SUPPORTED_INCOMPAT = sum(_INCOMPAT_FEATURES)
_SUPPORTED_RO_COMPAT = sum(_RO_COMPAT_FEATURES)
_STATE_NAMES = {1: "clean", 2: "errors-detected"}
_ERROR_BEHAVIOR_NAMES = {
    0: "unspecified-zero",
    1: "continue",
    2: "remount-read-only",
    3: "panic",
}


class Ext2ImageError(ValueError):
    """The byte snapshot cannot support bounded ext2 evidence."""


@dataclass(frozen=True)
class Ext2GroupEvidence:
    """Allocation evidence for one classic ext2 block group."""

    group_index: int
    first_block: int
    block_count: int
    inode_count: int
    block_bitmap_block: int
    inode_bitmap_block: int
    inode_table_first_block: int
    inode_table_block_count: int
    flags_hex: str
    flag_names: tuple[str, ...]
    free_block_count: int
    free_inode_count: int
    used_directory_count: int
    block_bitmap_sha256: str
    inode_bitmap_sha256: str
    bitmap_counters_verified: bool
    bitmap_padding_bits_allocated: bool
    metadata_blocks_allocated: bool


@dataclass(frozen=True)
class Ext2ImageEvidence:
    """Deterministic, non-authorizing evidence for an exact ext2 image."""

    image_size: int
    image_sha256: str
    format: str
    byte_order: str
    revision: int
    creator_os: str
    volume_label: str
    filesystem_uuid: str
    filesystem_state: str
    errors_behavior: str
    inode_count: int
    block_count: int
    reserved_block_count: int
    free_block_count: int
    free_inode_count: int
    first_data_block: int
    block_size: int
    fragment_size: int
    blocks_per_group: int
    inodes_per_group: int
    inode_size: int
    first_non_reserved_inode: int
    group_count: int
    group_descriptor_table_offset: int
    group_descriptor_table_bytes: int
    reserved_group_descriptor_blocks: int
    compatible_features_hex: str
    compatible_feature_names: tuple[str, ...]
    incompatible_features_hex: str
    incompatible_feature_names: tuple[str, ...]
    read_only_compatible_features_hex: str
    read_only_compatible_feature_names: tuple[str, ...]
    groups: tuple[Ext2GroupEvidence, ...]
    used_directory_count: int
    bitmap_counter_group_count_verified: int
    bitmap_padding_group_count_verified: int
    metadata_allocation_group_count_verified: int
    verification_status: str
    authenticated: bool = False
    filesystem_checksums_available: bool = False
    inode_contents_verified: bool = False
    directory_contents_verified: bool = False
    file_data_verified: bool = False
    decompression_performed: bool = False
    extraction_authority: bool = False
    mount_authority: bool = False
    materialization_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


def _u16(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<H", raw, offset)[0]


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _s32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<i", raw, offset)[0]


def _feature_names(value: int, names: dict[int, str]) -> tuple[str, ...]:
    return tuple(name for bit, name in names.items() if value & bit)


def _bitmap_free_count(bitmap: bytes, valid_bits: int) -> int:
    full_bytes, remaining_bits = divmod(valid_bits, 8)
    used = sum(value.bit_count() for value in bitmap[:full_bytes])
    if remaining_bits:
        used += (bitmap[full_bytes] & ((1 << remaining_bits) - 1)).bit_count()
    return valid_bits - used


def _bitmap_padding_is_allocated(bitmap: bytes, valid_bits: int) -> bool:
    full_bytes, remaining_bits = divmod(valid_bits, 8)
    if remaining_bits:
        padding_mask = 0xFF ^ ((1 << remaining_bits) - 1)
        if bitmap[full_bytes] & padding_mask != padding_mask:
            return False
        full_bytes += 1
    return all(value == 0xFF for value in bitmap[full_bytes:])


def _bitmap_marks_allocated(bitmap: bytes, relative_block: int) -> bool:
    return bool(bitmap[relative_block // 8] & (1 << (relative_block % 8)))


def _decode_ascii_field(raw: bytes, *, label: str) -> str:
    value = raw.split(b"\x00", 1)[0]
    try:
        return value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Ext2ImageError(f"ext2 {label} is not ASCII") from exc


def analyze_ext2_image(raw: bytes) -> Ext2ImageEvidence:
    """Verify bounded ext2 group geometry and allocation bitmap coherence."""
    if type(raw) is not bytes:
        raise Ext2ImageError("image must be supplied as immutable bytes")
    if len(raw) > MAX_IMAGE_BYTES:
        raise Ext2ImageError(f"image exceeds the {MAX_IMAGE_BYTES}-byte analysis bound")
    if len(raw) < SUPERBLOCK_OFFSET + SUPERBLOCK_SIZE:
        raise Ext2ImageError("image is shorter than the ext2 superblock region")

    superblock = SUPERBLOCK_OFFSET
    magic = _u16(raw, superblock + 56)
    if magic != EXT2_MAGIC:
        raise Ext2ImageError("image does not contain ext2 superblock magic")

    inode_count = _u32(raw, superblock)
    block_count = _u32(raw, superblock + 4)
    reserved_block_count = _u32(raw, superblock + 8)
    free_block_count = _u32(raw, superblock + 12)
    free_inode_count = _u32(raw, superblock + 16)
    first_data_block = _u32(raw, superblock + 20)
    log_block_size = _u32(raw, superblock + 24)
    log_fragment_size = _s32(raw, superblock + 28)
    if log_block_size > 2 or log_fragment_size < 0 or log_fragment_size > 2:
        raise Ext2ImageError("ext2 block/fragment size exponent is unsupported")
    block_size = 1024 << log_block_size
    fragment_size = 1024 << log_fragment_size

    blocks_per_group = _u32(raw, superblock + 32)
    fragments_per_group = _u32(raw, superblock + 36)
    inodes_per_group = _u32(raw, superblock + 40)
    filesystem_state = _u16(raw, superblock + 58)
    errors_behavior = _u16(raw, superblock + 60)
    creator_os = _u32(raw, superblock + 72)
    revision = _u32(raw, superblock + 76)
    encoded_first_inode = _u32(raw, superblock + 84)
    encoded_inode_size = _u16(raw, superblock + 88)
    block_group_number = _u16(raw, superblock + 90)
    compatible_features = _u32(raw, superblock + 92)
    incompatible_features = _u32(raw, superblock + 96)
    read_only_compatible_features = _u32(raw, superblock + 100)
    reserved_group_descriptor_blocks = _u16(raw, superblock + 206)

    if revision not in (0, 1):
        raise Ext2ImageError(f"unsupported ext2 revision {revision}")
    if creator_os != 0:
        raise Ext2ImageError("only Linux-created ext2 images are supported")
    if filesystem_state not in _STATE_NAMES:
        raise Ext2ImageError("ext2 filesystem state is invalid")
    if errors_behavior not in _ERROR_BEHAVIOR_NAMES:
        raise Ext2ImageError("ext2 error behavior is invalid")
    if block_group_number != 0:
        raise Ext2ImageError("primary ext2 superblock declares a non-zero block group")
    if compatible_features & ~_SUPPORTED_COMPAT:
        raise Ext2ImageError("ext2 image has unsupported compatible features")
    if incompatible_features & ~_SUPPORTED_INCOMPAT:
        raise Ext2ImageError("ext2 image has unsupported incompatible features")
    if read_only_compatible_features & ~_SUPPORTED_RO_COMPAT:
        raise Ext2ImageError("ext2 image has unsupported read-only-compatible features")
    if not compatible_features & 0x0010 and reserved_group_descriptor_blocks:
        raise Ext2ImageError("ext2 reserves group-descriptor blocks without resize-inode")

    if revision == 0:
        if compatible_features or incompatible_features or read_only_compatible_features:
            raise Ext2ImageError("revision-0 ext2 image declares dynamic-revision features")
        if encoded_first_inode or encoded_inode_size not in (0, 128):
            raise Ext2ImageError("revision-0 ext2 inode geometry is invalid")
        first_non_reserved_inode = 11
        inode_size = 128
    else:
        first_non_reserved_inode = encoded_first_inode
        inode_size = encoded_inode_size
        if first_non_reserved_inode < 11:
            raise Ext2ImageError("dynamic ext2 first non-reserved inode is invalid")
        if inode_size < 128 or inode_size > block_size or inode_size & (inode_size - 1):
            raise Ext2ImageError("dynamic ext2 inode size is invalid")

    expected_first_data_block = 1 if block_size == 1024 else 0
    if first_data_block != expected_first_data_block:
        raise Ext2ImageError("ext2 first-data-block geometry is invalid")
    if block_size != fragment_size or blocks_per_group != fragments_per_group:
        raise Ext2ImageError("ext2 block/fragment geometry is inconsistent")
    bitmap_capacity = block_size * 8
    if (
        inode_count == 0
        or block_count <= first_data_block
        or blocks_per_group == 0
        or blocks_per_group > bitmap_capacity
        or inodes_per_group == 0
        or inodes_per_group > bitmap_capacity
    ):
        raise Ext2ImageError("ext2 group geometry is invalid")
    if block_count * block_size != len(raw):
        raise Ext2ImageError("ext2 block count does not exactly match image size")
    if free_block_count > block_count or reserved_block_count > block_count:
        raise Ext2ImageError("ext2 global block counters are invalid")
    if free_inode_count > inode_count or first_non_reserved_inode > inode_count:
        raise Ext2ImageError("ext2 global inode counters are invalid")
    if first_non_reserved_inode > inodes_per_group:
        raise Ext2ImageError("ext2 first non-reserved inode exceeds the first group")

    block_group_count = (block_count - first_data_block + blocks_per_group - 1) // blocks_per_group
    inode_group_count = (inode_count + inodes_per_group - 1) // inodes_per_group
    if block_group_count != inode_group_count:
        raise Ext2ImageError("ext2 block-group and inode-group counts disagree")
    if not 0 < block_group_count <= MAX_GROUPS:
        raise Ext2ImageError("ext2 group count exceeds the analysis bound")

    descriptor_table_offset = 2 * block_size if block_size == 1024 else block_size
    descriptor_table_bytes = block_group_count * 32
    if descriptor_table_offset + descriptor_table_bytes > len(raw):
        raise Ext2ImageError("ext2 group descriptor table is out of bounds")

    groups: list[Ext2GroupEvidence] = []
    summed_free_blocks = 0
    summed_free_inodes = 0
    summed_used_directories = 0
    inode_table_block_count = (inodes_per_group * inode_size + block_size - 1) // block_size
    for group_index in range(block_group_count):
        descriptor_offset = descriptor_table_offset + group_index * 32
        block_bitmap_block = _u32(raw, descriptor_offset)
        inode_bitmap_block = _u32(raw, descriptor_offset + 4)
        inode_table_first_block = _u32(raw, descriptor_offset + 8)
        group_free_blocks = _u16(raw, descriptor_offset + 12)
        group_free_inodes = _u16(raw, descriptor_offset + 14)
        used_directories = _u16(raw, descriptor_offset + 16)
        group_flags = _u16(raw, descriptor_offset + 18)
        if group_flags & ~0x0004 or (revision == 0 and group_flags):
            raise Ext2ImageError("ext2 group descriptor has unsupported flags")
        if any(raw[descriptor_offset + 20 : descriptor_offset + 32]):
            raise Ext2ImageError("ext2 group descriptor reserved fields are non-zero")

        group_first_block = first_data_block + group_index * blocks_per_group
        group_block_count = min(blocks_per_group, block_count - group_first_block)
        group_inode_count = min(
            inodes_per_group,
            inode_count - group_index * inodes_per_group,
        )
        group_end_block = group_first_block + group_block_count
        if not (
            group_first_block <= block_bitmap_block < group_end_block
            and group_first_block <= inode_bitmap_block < group_end_block
            and group_first_block <= inode_table_first_block < group_end_block
            and inode_table_first_block + inode_table_block_count <= group_end_block
        ):
            raise Ext2ImageError("ext2 group metadata pointer is outside its block group")
        metadata_blocks = (
            block_bitmap_block,
            inode_bitmap_block,
            *range(
                inode_table_first_block,
                inode_table_first_block + inode_table_block_count,
            ),
        )
        if len(set(metadata_blocks)) != len(metadata_blocks):
            raise Ext2ImageError("ext2 group metadata block ranges overlap")
        required_metadata_blocks = metadata_blocks
        if group_index == 0:
            primary_superblock_block = SUPERBLOCK_OFFSET // block_size
            primary_descriptor_first_block = descriptor_table_offset // block_size
            primary_descriptor_block_count = (descriptor_table_bytes + block_size - 1) // block_size
            reserved_descriptor_first_block = (
                primary_descriptor_first_block + primary_descriptor_block_count
            )
            primary_metadata_blocks = (
                primary_superblock_block,
                *range(
                    primary_descriptor_first_block,
                    primary_descriptor_first_block + primary_descriptor_block_count,
                ),
                *range(
                    reserved_descriptor_first_block,
                    reserved_descriptor_first_block + reserved_group_descriptor_blocks,
                ),
            )
            if not all(
                group_first_block <= block < group_end_block for block in primary_metadata_blocks
            ):
                raise Ext2ImageError("ext2 primary superblock/table exceeds the first group")
            if set(primary_metadata_blocks) & set(metadata_blocks):
                raise Ext2ImageError("ext2 group metadata overlaps the primary superblock/table")
            required_metadata_blocks += primary_metadata_blocks
        if (
            group_free_blocks > group_block_count
            or group_free_inodes > group_inode_count
            or used_directories > group_inode_count - group_free_inodes
        ):
            raise Ext2ImageError("ext2 group allocation counters are invalid")

        block_bitmap_offset = block_bitmap_block * block_size
        inode_bitmap_offset = inode_bitmap_block * block_size
        block_bitmap = raw[block_bitmap_offset : block_bitmap_offset + block_size]
        inode_bitmap = raw[inode_bitmap_offset : inode_bitmap_offset + block_size]
        if len(block_bitmap) != block_size or len(inode_bitmap) != block_size:
            raise Ext2ImageError("ext2 allocation bitmap is out of bounds")
        if _bitmap_free_count(block_bitmap, group_block_count) != group_free_blocks:
            raise Ext2ImageError("ext2 block bitmap disagrees with group free-block count")
        if _bitmap_free_count(inode_bitmap, group_inode_count) != group_free_inodes:
            raise Ext2ImageError("ext2 inode bitmap disagrees with group free-inode count")
        if not _bitmap_padding_is_allocated(
            block_bitmap, group_block_count
        ) or not _bitmap_padding_is_allocated(inode_bitmap, group_inode_count):
            raise Ext2ImageError("ext2 bitmap padding contains a free allocation bit")
        if not all(
            _bitmap_marks_allocated(block_bitmap, block - group_first_block)
            for block in required_metadata_blocks
        ):
            raise Ext2ImageError("ext2 required metadata block is marked free")

        summed_free_blocks += group_free_blocks
        summed_free_inodes += group_free_inodes
        summed_used_directories += used_directories
        groups.append(
            Ext2GroupEvidence(
                group_index=group_index,
                first_block=group_first_block,
                block_count=group_block_count,
                inode_count=group_inode_count,
                block_bitmap_block=block_bitmap_block,
                inode_bitmap_block=inode_bitmap_block,
                inode_table_first_block=inode_table_first_block,
                inode_table_block_count=inode_table_block_count,
                flags_hex=f"0x{group_flags:04x}",
                flag_names=("inode-table-zeroed",) if group_flags & 0x0004 else (),
                free_block_count=group_free_blocks,
                free_inode_count=group_free_inodes,
                used_directory_count=used_directories,
                block_bitmap_sha256=hashlib.sha256(block_bitmap).hexdigest(),
                inode_bitmap_sha256=hashlib.sha256(inode_bitmap).hexdigest(),
                bitmap_counters_verified=True,
                bitmap_padding_bits_allocated=True,
                metadata_blocks_allocated=True,
            )
        )

    if summed_free_blocks != free_block_count:
        raise Ext2ImageError("ext2 group free-block counts disagree with the superblock")
    if summed_free_inodes != free_inode_count:
        raise Ext2ImageError("ext2 group free-inode counts disagree with the superblock")

    volume_label = _decode_ascii_field(raw[superblock + 120 : superblock + 136], label="label")
    filesystem_uuid = str(uuid.UUID(bytes=raw[superblock + 104 : superblock + 120]))
    group_tuple = tuple(groups)
    return Ext2ImageEvidence(
        image_size=len(raw),
        image_sha256=hashlib.sha256(raw).hexdigest(),
        format=f"ext2-revision-{revision}",
        byte_order="little",
        revision=revision,
        creator_os="linux",
        volume_label=volume_label,
        filesystem_uuid=filesystem_uuid,
        filesystem_state=_STATE_NAMES[filesystem_state],
        errors_behavior=_ERROR_BEHAVIOR_NAMES[errors_behavior],
        inode_count=inode_count,
        block_count=block_count,
        reserved_block_count=reserved_block_count,
        free_block_count=free_block_count,
        free_inode_count=free_inode_count,
        first_data_block=first_data_block,
        block_size=block_size,
        fragment_size=fragment_size,
        blocks_per_group=blocks_per_group,
        inodes_per_group=inodes_per_group,
        inode_size=inode_size,
        first_non_reserved_inode=first_non_reserved_inode,
        group_count=block_group_count,
        group_descriptor_table_offset=descriptor_table_offset,
        group_descriptor_table_bytes=descriptor_table_bytes,
        reserved_group_descriptor_blocks=reserved_group_descriptor_blocks,
        compatible_features_hex=f"0x{compatible_features:08x}",
        compatible_feature_names=_feature_names(compatible_features, _COMPAT_FEATURES),
        incompatible_features_hex=f"0x{incompatible_features:08x}",
        incompatible_feature_names=_feature_names(incompatible_features, _INCOMPAT_FEATURES),
        read_only_compatible_features_hex=f"0x{read_only_compatible_features:08x}",
        read_only_compatible_feature_names=_feature_names(
            read_only_compatible_features,
            _RO_COMPAT_FEATURES,
        ),
        groups=group_tuple,
        used_directory_count=summed_used_directories,
        bitmap_counter_group_count_verified=len(group_tuple),
        bitmap_padding_group_count_verified=len(group_tuple),
        metadata_allocation_group_count_verified=len(group_tuple),
        verification_status=(
            "ext2-superblock-group-descriptor-allocation-bitmap-and-counter-"
            "coherence-verified-no-native-checksum-not-authenticated"
        ),
    )


__all__ = [
    "Ext2GroupEvidence",
    "Ext2ImageError",
    "Ext2ImageEvidence",
    "analyze_ext2_image",
]
