"""Exact held and hostile regressions for the immutable SquashFS verifier."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

import dcent_toolbox.core.squashfs_image as squashfs_image
from dcent_toolbox.core.squashfs_image import SquashfsImageError, analyze_squashfs_image


ROOT = Path(__file__).resolve().parents[3]
HELD_PATH = ROOT / "projects" / "dcentos" / "dcentos_rootfs.squashfs"
HELD_SIZE = 14_635_008
HELD_SHA256 = "e4d338a8f6d297966410a6cf5996a3f5b20b95a18d487f87af405bf4f5337dc4"
HELD_ENCODED_PATH = (
    ROOT
    / "knowledge-base"
    / "extractions"
    / "bitmain-stock-s19jpro-20221226"
    / "unpacked"
    / "inner"
    / "BBCtrl_rootfs.sqsh"
)
HELD_ENCODED_SIZE = 6_884_705
HELD_ENCODED_SHA256 = "228d0e27b5014171faed72d901a1ee91852eb7a9dc174b32edefda556e4f0932"

INODE_START = 96
DIRECTORY_START = 102
FRAGMENT_METADATA_START = 108
FRAGMENT_INDEX_START = 126
EXPORT_METADATA_START = 134
EXPORT_INDEX_START = 144
ID_METADATA_START = 152
ID_INDEX_START = 158
BYTES_USED = 166


def _synthetic_image(*, prefix: str = "<", padding: bytes = b"\x00\x00") -> bytes:
    raw = bytearray(BYTES_USED + len(padding))
    struct.pack_into(f"{prefix}H", raw, INODE_START, 0x8004)
    raw[INODE_START + 2 : DIRECTORY_START] = b"INOD"
    struct.pack_into(f"{prefix}H", raw, DIRECTORY_START, 0x8004)
    raw[DIRECTORY_START + 2 : FRAGMENT_METADATA_START] = b"DIRE"
    struct.pack_into(f"{prefix}H", raw, FRAGMENT_METADATA_START, 0x8010)
    raw[FRAGMENT_METADATA_START + 2 : FRAGMENT_INDEX_START] = b"F" * 16
    struct.pack_into(f"{prefix}Q", raw, FRAGMENT_INDEX_START, FRAGMENT_METADATA_START)
    struct.pack_into(f"{prefix}H", raw, EXPORT_METADATA_START, 0x8008)
    raw[EXPORT_METADATA_START + 2 : EXPORT_INDEX_START] = b"E" * 8
    struct.pack_into(f"{prefix}Q", raw, EXPORT_INDEX_START, EXPORT_METADATA_START)
    struct.pack_into(f"{prefix}H", raw, ID_METADATA_START, 0x8004)
    raw[ID_METADATA_START + 2 : ID_INDEX_START] = b"ID00"
    struct.pack_into(f"{prefix}Q", raw, ID_INDEX_START, ID_METADATA_START)
    raw[BYTES_USED:] = padding
    struct.pack_into(
        f"{prefix}5I6H8Q",
        raw,
        0,
        0x73717368,
        1,
        1_700_000_000,
        4096,
        1,
        1,
        12,
        0x0080,
        1,
        4,
        0,
        0,
        BYTES_USED,
        ID_INDEX_START,
        0xFFFFFFFFFFFFFFFF,
        INODE_START,
        DIRECTORY_START,
        FRAGMENT_INDEX_START,
        EXPORT_INDEX_START,
    )
    return bytes(raw)


def _pack(raw: bytearray, offset: int, format_code: str, value: int, prefix: str = "<") -> None:
    struct.pack_into(f"{prefix}{format_code}", raw, offset, value)


def test_exact_held_squashfs_superblock_index_and_metadata_geometry():
    raw = HELD_PATH.read_bytes()

    assert len(raw) == HELD_SIZE
    assert hashlib.sha256(raw).hexdigest() == HELD_SHA256
    evidence = analyze_squashfs_image(raw)

    assert evidence.image_size == HELD_SIZE
    assert evidence.image_sha256 == HELD_SHA256
    assert evidence.format == "squashfs-v4"
    assert evidence.byte_order == "little"
    assert evidence.version == "4.0"
    assert evidence.mkfs_time_unix == 1_774_391_711
    assert evidence.inode_count == 1_379
    assert evidence.fragment_count == 124
    assert evidence.id_count == 1
    assert evidence.block_size == 131_072
    assert evidence.block_log == 17
    assert (evidence.compression_id, evidence.compression) == (4, "xz")
    assert evidence.flags_hex == "0x00c0"
    assert evidence.flag_names == ("duplicates", "exportable")
    assert evidence.root_inode_reference_hex == "0x000000001f6e1b3b"
    assert evidence.root_inode_metadata_block_index == 5
    assert evidence.root_inode_uncompressed_offset == 6_971
    assert evidence.bytes_used == 14_634_512
    assert evidence.trailing_padding_bytes == 496
    assert evidence.trailing_padding_kind == "zero"
    assert evidence.data_region_bytes == 14_609_380
    assert evidence.inode_table_start == 14_609_476
    assert evidence.directory_table_start == 14_619_140
    assert evidence.fragment_table_index_start == 14_632_610
    assert evidence.export_table_index_start == 14_634_482
    assert evidence.id_table_index_start == 14_634_504
    assert evidence.xattr_table_present is False
    assert [item.__dict__ for item in evidence.metadata_tables] == [
        {
            "kind": "inode",
            "block_count": 6,
            "first_block_offset": 14_609_476,
            "end_offset": 14_619_140,
            "stored_payload_bytes": 9_652,
            "framed_bytes": 9_664,
            "uncompressed_block_count": 0,
        },
        {
            "kind": "directory",
            "block_count": 4,
            "first_block_offset": 14_619_140,
            "end_offset": 14_631_872,
            "stored_payload_bytes": 12_724,
            "framed_bytes": 12_732,
            "uncompressed_block_count": 0,
        },
        {
            "kind": "fragment",
            "block_count": 1,
            "first_block_offset": 14_631_872,
            "end_offset": 14_632_610,
            "stored_payload_bytes": 736,
            "framed_bytes": 738,
            "uncompressed_block_count": 0,
        },
        {
            "kind": "export",
            "block_count": 2,
            "first_block_offset": 14_632_618,
            "end_offset": 14_634_482,
            "stored_payload_bytes": 1_860,
            "framed_bytes": 1_864,
            "uncompressed_block_count": 0,
        },
        {
            "kind": "id",
            "block_count": 1,
            "first_block_offset": 14_634_498,
            "end_offset": 14_634_504,
            "stored_payload_bytes": 4,
            "framed_bytes": 6,
            "uncompressed_block_count": 1,
        },
    ]
    assert evidence.metadata_block_count == 14
    assert evidence.metadata_stored_payload_bytes == 24_976
    assert evidence.metadata_uncompressed_block_count == 1
    assert evidence.authenticated is False
    assert evidence.metadata_decompression_performed is False
    assert evidence.file_data_verified is False
    assert evidence.filesystem_semantics_verified is False
    assert evidence.extraction_authority is False
    assert evidence.mount_authority is False
    assert evidence.install_authority is False
    assert evidence.runtime_authority is False
    assert evidence.write_authority is False
    assert evidence.device_io is False


@pytest.mark.parametrize("prefix,expected", [("<", "little"), (">", "big")])
def test_synthetic_little_and_big_endian_images_verify(prefix: str, expected: str):
    raw = _synthetic_image(prefix=prefix, padding=b"\xff\xff")

    evidence = analyze_squashfs_image(raw)

    assert evidence.byte_order == expected
    assert evidence.metadata_block_count == 5
    assert evidence.metadata_stored_payload_bytes == 36
    assert evidence.metadata_uncompressed_block_count == 5
    assert evidence.trailing_padding_kind == "erased-ff"
    assert evidence.root_inode_metadata_block_index == 0
    assert evidence.to_dict() == analyze_squashfs_image(raw).to_dict()


def test_exact_held_encoded_sqsh_is_a_pinned_negative_control():
    raw = HELD_ENCODED_PATH.read_bytes()

    assert len(raw) == HELD_ENCODED_SIZE
    assert hashlib.sha256(raw).hexdigest() == HELD_ENCODED_SHA256
    assert raw[:4] == b"hsqs"
    with pytest.raises(SquashfsImageError, match="unsupported SquashFS version"):
        analyze_squashfs_image(raw)


@pytest.mark.parametrize("bad", [bytearray(96), memoryview(bytes(96)), "hsqs"])
def test_refuses_mutable_or_non_bytes_input(bad):
    with pytest.raises(SquashfsImageError, match="immutable bytes"):
        analyze_squashfs_image(bad)


def test_refuses_size_bound_short_and_wrong_magic(monkeypatch):
    monkeypatch.setattr(squashfs_image, "MAX_IMAGE_BYTES", 100)
    with pytest.raises(SquashfsImageError, match="analysis bound"):
        analyze_squashfs_image(_synthetic_image())

    monkeypatch.setattr(squashfs_image, "MAX_IMAGE_BYTES", 256 * 1024 * 1024)
    with pytest.raises(SquashfsImageError, match="shorter than"):
        analyze_squashfs_image(b"hsqs")
    with pytest.raises(SquashfsImageError, match="does not begin"):
        analyze_squashfs_image(b"UBI#" + bytes(92))


def test_refuses_version_compression_block_geometry_and_unknown_flags():
    bad_version = bytearray(_synthetic_image())
    _pack(bad_version, 28, "H", 3)
    with pytest.raises(SquashfsImageError, match="unsupported SquashFS version"):
        analyze_squashfs_image(bytes(bad_version))

    bad_compression = bytearray(_synthetic_image())
    _pack(bad_compression, 20, "H", 99)
    with pytest.raises(SquashfsImageError, match="unsupported SquashFS compression"):
        analyze_squashfs_image(bytes(bad_compression))

    bad_block_log = bytearray(_synthetic_image())
    _pack(bad_block_log, 22, "H", 13)
    with pytest.raises(SquashfsImageError, match="block size/log geometry"):
        analyze_squashfs_image(bytes(bad_block_log))

    bad_flags = bytearray(_synthetic_image())
    _pack(bad_flags, 24, "H", 0x880)
    with pytest.raises(SquashfsImageError, match="unknown flags"):
        analyze_squashfs_image(bytes(bad_flags))


def test_refuses_out_of_scope_flags_xattrs_and_missing_export():
    compressor_options = bytearray(_synthetic_image())
    _pack(compressor_options, 24, "H", 0x280)
    with pytest.raises(SquashfsImageError, match="compressor-options"):
        analyze_squashfs_image(bytes(compressor_options))

    check_data = bytearray(_synthetic_image())
    _pack(check_data, 24, "H", 0x084)
    with pytest.raises(SquashfsImageError, match="check-data framing"):
        analyze_squashfs_image(bytes(check_data))

    no_fragments = bytearray(_synthetic_image())
    _pack(no_fragments, 24, "H", 0x090)
    with pytest.raises(SquashfsImageError, match="no-fragments flag"):
        analyze_squashfs_image(bytes(no_fragments))

    xattrs = bytearray(_synthetic_image())
    _pack(xattrs, 56, "Q", 120)
    with pytest.raises(SquashfsImageError, match="xattr tables"):
        analyze_squashfs_image(bytes(xattrs))

    missing_export = bytearray(_synthetic_image())
    _pack(missing_export, 88, "Q", 0xFFFFFFFFFFFFFFFF)
    with pytest.raises(SquashfsImageError, match="required fragment/export table"):
        analyze_squashfs_image(bytes(missing_export))


def test_refuses_empty_tables_bad_bytes_used_and_mixed_trailing_bytes():
    empty = bytearray(_synthetic_image())
    _pack(empty, 4, "I", 0)
    with pytest.raises(SquashfsImageError, match="empty required table"):
        analyze_squashfs_image(bytes(empty))

    bad_used = bytearray(_synthetic_image())
    _pack(bad_used, 40, "Q", len(bad_used) + 1)
    with pytest.raises(SquashfsImageError, match="bytes_used"):
        analyze_squashfs_image(bytes(bad_used))

    mixed_trailing = _synthetic_image(padding=b"\x00\xff")
    with pytest.raises(SquashfsImageError, match="not uniform"):
        analyze_squashfs_image(mixed_trailing)


def test_refuses_reordered_offsets_and_indexes_outside_bytes_used():
    reordered = bytearray(_synthetic_image())
    _pack(reordered, 72, "Q", INODE_START)
    with pytest.raises(SquashfsImageError, match="not strictly ordered"):
        analyze_squashfs_image(bytes(reordered))

    outside = bytearray(_synthetic_image())
    _pack(outside, 80, "Q", BYTES_USED - 1)
    with pytest.raises(SquashfsImageError, match="not strictly ordered"):
        analyze_squashfs_image(bytes(outside))


def test_refuses_zero_oversized_and_truncated_metadata_frames():
    zero = bytearray(_synthetic_image())
    _pack(zero, INODE_START, "H", 0)
    with pytest.raises(SquashfsImageError, match="invalid stored size 0"):
        analyze_squashfs_image(bytes(zero))

    oversized = bytearray(_synthetic_image())
    _pack(oversized, INODE_START, "H", 8193)
    with pytest.raises(SquashfsImageError, match="invalid stored size 8193"):
        analyze_squashfs_image(bytes(oversized))

    truncated = bytearray(_synthetic_image())
    _pack(truncated, INODE_START, "H", 5)
    with pytest.raises(SquashfsImageError, match="exceeds its bounded table span"):
        analyze_squashfs_image(bytes(truncated))


def test_refuses_bad_index_pointer_and_metadata_boundary():
    out_of_range = bytearray(_synthetic_image())
    _pack(out_of_range, FRAGMENT_INDEX_START, "Q", 8)
    with pytest.raises(SquashfsImageError, match="out-of-range metadata pointer"):
        analyze_squashfs_image(bytes(out_of_range))

    boundary_gap = bytearray(_synthetic_image())
    _pack(boundary_gap, FRAGMENT_METADATA_START, "H", 0x800F)
    with pytest.raises(SquashfsImageError, match="does not exactly reach its boundary"):
        analyze_squashfs_image(bytes(boundary_gap))


def test_refuses_global_metadata_block_bound_before_large_index_unpack(monkeypatch):
    raw = bytearray(_synthetic_image())
    _pack(raw, 16, "I", 513)
    monkeypatch.setattr(squashfs_image, "MAX_METADATA_BLOCKS", 3)

    with pytest.raises(SquashfsImageError, match="global metadata-block bound"):
        analyze_squashfs_image(bytes(raw))

    monkeypatch.setattr(squashfs_image, "MAX_METADATA_BLOCKS", 4)
    with pytest.raises(SquashfsImageError, match="global metadata-block bound"):
        analyze_squashfs_image(_synthetic_image())


def test_refuses_duplicate_index_pointers():
    raw = bytearray(_synthetic_image(padding=b"\x00" * 8))
    _pack(raw, 26, "H", 2_049)
    _pack(raw, 40, "Q", len(raw))
    _pack(raw, ID_INDEX_START + 8, "Q", ID_METADATA_START)

    with pytest.raises(SquashfsImageError, match="not unique and increasing"):
        analyze_squashfs_image(bytes(raw))


def test_refuses_metadata_framing_that_contradicts_uncompressed_flags():
    compressed_inode = bytearray(_synthetic_image())
    _pack(compressed_inode, 24, "H", 0x081)
    _pack(compressed_inode, INODE_START, "H", 4)
    with pytest.raises(SquashfsImageError, match="uncompressed-inodes flag"):
        analyze_squashfs_image(bytes(compressed_inode))

    compressed_id = bytearray(_synthetic_image())
    _pack(compressed_id, 24, "H", 0x480)
    _pack(compressed_id, ID_METADATA_START, "H", 4)
    with pytest.raises(SquashfsImageError, match="uncompressed-ids flag"):
        analyze_squashfs_image(bytes(compressed_id))


def test_refuses_index_layout_and_final_id_index_drift():
    export_gap = bytearray(_synthetic_image())
    _pack(export_gap, EXPORT_INDEX_START, "Q", EXPORT_METADATA_START + 1)
    with pytest.raises(SquashfsImageError, match="export metadata does not begin"):
        analyze_squashfs_image(bytes(export_gap))

    id_gap = bytearray(_synthetic_image())
    _pack(id_gap, ID_INDEX_START, "Q", ID_METADATA_START + 1)
    with pytest.raises(SquashfsImageError, match="id metadata does not begin"):
        analyze_squashfs_image(bytes(id_gap))

    final_gap = bytearray(_synthetic_image())
    _pack(final_gap, 40, "Q", BYTES_USED - 1)
    with pytest.raises(SquashfsImageError, match="id index exceeds bytes_used"):
        analyze_squashfs_image(bytes(final_gap))


def test_refuses_root_inode_unknown_block_and_oversized_uncompressed_offset():
    unknown = bytearray(_synthetic_image())
    _pack(unknown, 32, "Q", 1 << 16)
    with pytest.raises(SquashfsImageError, match="unknown inode metadata block"):
        analyze_squashfs_image(bytes(unknown))

    oversized = bytearray(_synthetic_image())
    _pack(oversized, 32, "Q", 8192)
    with pytest.raises(SquashfsImageError, match="uncompressed offset"):
        analyze_squashfs_image(bytes(oversized))

    past_uncompressed_frame = bytearray(_synthetic_image())
    _pack(past_uncompressed_frame, 32, "Q", 4)
    with pytest.raises(SquashfsImageError, match="uncompressed metadata frame"):
        analyze_squashfs_image(bytes(past_uncompressed_frame))


def test_public_api_exposes_no_decompress_extract_mount_install_or_write_surface():
    public = set(squashfs_image.__all__)

    assert public == {
        "SquashfsImageError",
        "SquashfsImageEvidence",
        "SquashfsMetadataTableEvidence",
        "analyze_squashfs_image",
    }
    assert not any(
        token in name.lower()
        for name in public
        for token in ("decompress", "extract", "mount", "install", "device", "write")
    )
