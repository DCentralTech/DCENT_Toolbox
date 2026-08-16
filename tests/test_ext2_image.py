"""Exact held and hostile regressions for the immutable ext2 verifier."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

import dcent_toolbox.core.ext2_image as ext2_image
from dcent_toolbox.core.ext2_image import Ext2ImageError, analyze_ext2_image


ROOT = Path(__file__).resolve().parents[3]
HELD_CASES = (
    {
        "path": ROOT
        / "knowledge-base"
        / "extractions"
        / "antminer-stock"
        / "s19jpro"
        / "stock-20210515"
        / "ramdisk.cpio",
        "size": 104_857_600,
        "sha256": "6f6039479ff5031da5a58b8525c8c3b3894158e1821b193754012f24c55959d2",
        "revision": 0,
        "uuid": "00000000-0000-0000-0000-000000000000",
        "blocks": 102_400,
        "inodes": 30_056,
        "reserved": 5_120,
        "free_blocks": 89_773,
        "free_inodes": 29_753,
        "blocks_per_group": 7_880,
        "inodes_per_group": 2_312,
        "groups": 13,
        "reserved_gdt": 0,
        "directories": 33,
        "compat": "0x00000000",
        "incompat": "0x00000000",
        "ro_compat": "0x00000000",
        "first_bitmap": "090aaa6298c24cebad1d28cfd380b047d95313cb7d24c2575b2391dbc6e01667",
        "last_bitmap": "fbacebb261c5dcd7d0c22dd38a8598d745d975061d7d79a89c3dfcfd5ae873f6",
    },
    {
        "path": ROOT
        / "knowledge-base"
        / "extractions"
        / "antminer-stock"
        / "s9j"
        / "sd-card-recovery-stock"
        / "ramdisk.cpio",
        "size": 41_943_040,
        "sha256": "6d5257bb6651485fc505284f62cc9c1ab64477807f2ff9344de0e8ad79b53c8a",
        "revision": 1,
        "uuid": "275e4ef2-4268-4245-a001-ce05d474c4b7",
        "blocks": 40_960,
        "inodes": 10_240,
        "reserved": 0,
        "free_blocks": 1_888,
        "free_inodes": 8_764,
        "blocks_per_group": 8_192,
        "inodes_per_group": 2_048,
        "groups": 5,
        "reserved_gdt": 159,
        "directories": 166,
        "compat": "0x00000038",
        "incompat": "0x00000002",
        "ro_compat": "0x00000003",
        "first_bitmap": "b914dcaf4772fb73d98545e5317adbe5cdbb7fe8fe203ff1d894941a48972fae",
        "last_bitmap": "32d004e82a8c104e3062e6e42bf6ab2fc0989ff089f62c9d52deb98dfbdd8465",
    },
    {
        "path": ROOT
        / "knowledge-base"
        / "extractions"
        / "antminer-stock"
        / "t9plus"
        / "sd-20tools"
        / "t9+"
        / "ramdisk.cpio",
        "size": 41_943_040,
        "sha256": "111d768430d325542dcc622ce5ca6ab3333318302665591f174156d4efe611a9",
        "revision": 1,
        "uuid": "1e950601-c8df-457b-8f40-8b2d08c465db",
        "blocks": 40_960,
        "inodes": 10_240,
        "reserved": 0,
        "free_blocks": 1_845,
        "free_inodes": 8_657,
        "blocks_per_group": 8_192,
        "inodes_per_group": 2_048,
        "groups": 5,
        "reserved_gdt": 159,
        "directories": 211,
        "compat": "0x00000038",
        "incompat": "0x00000002",
        "ro_compat": "0x00000001",
        "first_bitmap": "a940f417d38d26d67fb98c6cf8bcbf4b1737b1f2c383c1c69abae5ef2042a0b9",
        "last_bitmap": "3bc136ed82638e8867f5db4035da81981f8a7238152a4ba4e6586e5c28fa0e8d",
    },
)
HELD_NEWC_PATH = (
    ROOT
    / "knowledge-base"
    / "extractions"
    / "bitmain-stock-s19jpro-20221226"
    / "unpacked"
    / "inner"
    / "CVCtrl_BHB42XXX.tar"
)
HELD_NEWC_SIZE = 17_107_533
HELD_NEWC_SHA256 = "5b79d088a160849964dceaf1d5d06e9b948ab1de626bb07128948d736a1c75a8"

SUPERBLOCK = 1024
DESCRIPTOR = 2048
BLOCK_BITMAP = 3 * 1024
INODE_BITMAP = 4 * 1024


def _synthetic_image(*, revision: int = 0) -> bytes:
    raw = bytearray(8 * 1024)
    block_bitmap = bytearray(b"\xff" * 1024)
    block_bitmap[0] = 0xBF  # blocks 1..6 allocated, block 7 free, padding allocated
    inode_bitmap = bytearray(b"\xff" * 1024)
    inode_bitmap[0] = 0x03  # inodes 1 and 2 allocated
    inode_bitmap[1] = 0x00  # inodes 3..16 free
    raw[BLOCK_BITMAP : BLOCK_BITMAP + 1024] = block_bitmap
    raw[INODE_BITMAP : INODE_BITMAP + 1024] = inode_bitmap

    struct.pack_into("<I", raw, SUPERBLOCK, 16)
    struct.pack_into("<I", raw, SUPERBLOCK + 4, 8)
    struct.pack_into("<I", raw, SUPERBLOCK + 8, 0)
    struct.pack_into("<I", raw, SUPERBLOCK + 12, 1)
    struct.pack_into("<I", raw, SUPERBLOCK + 16, 14)
    struct.pack_into("<I", raw, SUPERBLOCK + 20, 1)
    struct.pack_into("<I", raw, SUPERBLOCK + 24, 0)
    struct.pack_into("<i", raw, SUPERBLOCK + 28, 0)
    struct.pack_into("<I", raw, SUPERBLOCK + 32, 7)
    struct.pack_into("<I", raw, SUPERBLOCK + 36, 7)
    struct.pack_into("<I", raw, SUPERBLOCK + 40, 16)
    struct.pack_into("<H", raw, SUPERBLOCK + 56, 0xEF53)
    struct.pack_into("<H", raw, SUPERBLOCK + 58, 1)
    struct.pack_into("<H", raw, SUPERBLOCK + 60, 1 if revision else 0)
    struct.pack_into("<I", raw, SUPERBLOCK + 72, 0)
    struct.pack_into("<I", raw, SUPERBLOCK + 76, revision)
    if revision:
        struct.pack_into("<I", raw, SUPERBLOCK + 84, 11)
        struct.pack_into("<H", raw, SUPERBLOCK + 88, 128)
        struct.pack_into("<I", raw, SUPERBLOCK + 92, 0x38)
        struct.pack_into("<I", raw, SUPERBLOCK + 96, 0x02)
        struct.pack_into("<I", raw, SUPERBLOCK + 100, 0x01)
    raw[SUPERBLOCK + 120 : SUPERBLOCK + 124] = b"test"

    struct.pack_into("<IIIHHH", raw, DESCRIPTOR, 3, 4, 5, 1, 14, 1)
    struct.pack_into("<H", raw, DESCRIPTOR + 18, 4 if revision else 0)
    return bytes(raw)


def _pack(raw: bytearray, offset: int, code: str, value: int) -> None:
    struct.pack_into(f"<{code}", raw, offset, value)


@pytest.mark.parametrize("case", HELD_CASES, ids=("s19-rev0", "s9j-rev1", "t9plus-rev1"))
def test_exact_held_ext2_allocation_geometry(case):
    raw = case["path"].read_bytes()

    assert len(raw) == case["size"]
    assert hashlib.sha256(raw).hexdigest() == case["sha256"]
    evidence = analyze_ext2_image(raw)

    assert evidence.image_size == case["size"]
    assert evidence.image_sha256 == case["sha256"]
    assert evidence.format == f"ext2-revision-{case['revision']}"
    assert evidence.byte_order == "little"
    assert evidence.creator_os == "linux"
    assert evidence.volume_label in {"linux", "ramdisk"}
    assert evidence.filesystem_uuid == case["uuid"]
    assert evidence.block_size == 1024
    assert evidence.fragment_size == 1024
    assert evidence.block_count == case["blocks"]
    assert evidence.inode_count == case["inodes"]
    assert evidence.reserved_block_count == case["reserved"]
    assert evidence.free_block_count == case["free_blocks"]
    assert evidence.free_inode_count == case["free_inodes"]
    assert evidence.blocks_per_group == case["blocks_per_group"]
    assert evidence.inodes_per_group == case["inodes_per_group"]
    assert evidence.inode_size == 128
    assert evidence.first_non_reserved_inode == 11
    assert evidence.group_count == case["groups"]
    assert evidence.group_descriptor_table_offset == 2048
    assert evidence.group_descriptor_table_bytes == case["groups"] * 32
    assert evidence.reserved_group_descriptor_blocks == case["reserved_gdt"]
    assert evidence.compatible_features_hex == case["compat"]
    assert evidence.incompatible_features_hex == case["incompat"]
    assert evidence.read_only_compatible_features_hex == case["ro_compat"]
    assert evidence.used_directory_count == case["directories"]
    assert evidence.groups[0].block_bitmap_sha256 == case["first_bitmap"]
    assert evidence.groups[-1].block_bitmap_sha256 == case["last_bitmap"]
    assert evidence.bitmap_counter_group_count_verified == case["groups"]
    assert evidence.bitmap_padding_group_count_verified == case["groups"]
    assert evidence.metadata_allocation_group_count_verified == case["groups"]
    assert all(group.bitmap_counters_verified for group in evidence.groups)
    assert all(group.bitmap_padding_bits_allocated for group in evidence.groups)
    assert all(group.metadata_blocks_allocated for group in evidence.groups)
    assert evidence.authenticated is False
    assert evidence.filesystem_checksums_available is False
    assert evidence.inode_contents_verified is False
    assert evidence.directory_contents_verified is False
    assert evidence.file_data_verified is False
    assert evidence.decompression_performed is False
    assert evidence.extraction_authority is False
    assert evidence.mount_authority is False
    assert evidence.materialization_authority is False
    assert evidence.install_authority is False
    assert evidence.runtime_authority is False
    assert evidence.write_authority is False
    assert evidence.device_io is False


@pytest.mark.parametrize("revision", [0, 1])
def test_synthetic_revision_zero_and_one_verify_deterministically(revision: int):
    raw = _synthetic_image(revision=revision)

    evidence = analyze_ext2_image(raw)

    assert evidence.revision == revision
    assert evidence.group_count == 1
    assert evidence.free_block_count == 1
    assert evidence.free_inode_count == 14
    assert evidence.groups[0].flags_hex == ("0x0004" if revision else "0x0000")
    assert evidence.to_dict() == analyze_ext2_image(raw).to_dict()


def test_exact_newc_file_is_a_pinned_negative_control():
    raw = HELD_NEWC_PATH.read_bytes()

    assert len(raw) == HELD_NEWC_SIZE
    assert hashlib.sha256(raw).hexdigest() == HELD_NEWC_SHA256
    assert raw.startswith(b"070701")
    with pytest.raises(Ext2ImageError, match="does not contain ext2"):
        analyze_ext2_image(raw)


@pytest.mark.parametrize("bad", [bytearray(2048), memoryview(bytes(2048)), "ext2"])
def test_refuses_mutable_or_non_bytes_input(bad):
    with pytest.raises(Ext2ImageError, match="immutable bytes"):
        analyze_ext2_image(bad)


def test_refuses_size_bound_short_and_wrong_magic(monkeypatch):
    monkeypatch.setattr(ext2_image, "MAX_IMAGE_BYTES", 4096)
    with pytest.raises(Ext2ImageError, match="analysis bound"):
        analyze_ext2_image(_synthetic_image())

    monkeypatch.setattr(ext2_image, "MAX_IMAGE_BYTES", 128 * 1024 * 1024)
    with pytest.raises(Ext2ImageError, match="shorter than"):
        analyze_ext2_image(bytes(2047))
    with pytest.raises(Ext2ImageError, match="does not contain ext2"):
        analyze_ext2_image(bytes(2048))


def test_refuses_hostile_block_and_fragment_shifts_before_allocation():
    hostile_block = bytearray(_synthetic_image())
    _pack(hostile_block, SUPERBLOCK + 24, "I", 31)
    with pytest.raises(Ext2ImageError, match="size exponent"):
        analyze_ext2_image(bytes(hostile_block))

    hostile_fragment = bytearray(_synthetic_image())
    _pack(hostile_fragment, SUPERBLOCK + 28, "i", -1)
    with pytest.raises(Ext2ImageError, match="size exponent"):
        analyze_ext2_image(bytes(hostile_fragment))


def test_refuses_revision_creator_state_error_and_feature_drift():
    bad_revision = bytearray(_synthetic_image())
    _pack(bad_revision, SUPERBLOCK + 76, "I", 2)
    with pytest.raises(Ext2ImageError, match="unsupported ext2 revision"):
        analyze_ext2_image(bytes(bad_revision))

    bad_creator = bytearray(_synthetic_image())
    _pack(bad_creator, SUPERBLOCK + 72, "I", 1)
    with pytest.raises(Ext2ImageError, match="Linux-created"):
        analyze_ext2_image(bytes(bad_creator))

    bad_state = bytearray(_synthetic_image())
    _pack(bad_state, SUPERBLOCK + 58, "H", 3)
    with pytest.raises(Ext2ImageError, match="filesystem state"):
        analyze_ext2_image(bytes(bad_state))

    bad_errors = bytearray(_synthetic_image())
    _pack(bad_errors, SUPERBLOCK + 60, "H", 4)
    with pytest.raises(Ext2ImageError, match="error behavior"):
        analyze_ext2_image(bytes(bad_errors))

    for offset, value, message in (
        (SUPERBLOCK + 92, 0x04, "compatible features"),
        (SUPERBLOCK + 96, 0x04, "incompatible features"),
        (SUPERBLOCK + 100, 0x04, "read-only-compatible features"),
    ):
        bad_feature = bytearray(_synthetic_image(revision=1))
        _pack(bad_feature, offset, "I", value)
        with pytest.raises(Ext2ImageError, match=message):
            analyze_ext2_image(bytes(bad_feature))


def test_refuses_revision_specific_inode_geometry():
    revision_zero_features = bytearray(_synthetic_image())
    _pack(revision_zero_features, SUPERBLOCK + 92, "I", 0x08)
    with pytest.raises(Ext2ImageError, match="revision-0.*features"):
        analyze_ext2_image(bytes(revision_zero_features))

    revision_zero_inode = bytearray(_synthetic_image())
    _pack(revision_zero_inode, SUPERBLOCK + 88, "H", 256)
    with pytest.raises(Ext2ImageError, match="revision-0.*inode geometry"):
        analyze_ext2_image(bytes(revision_zero_inode))

    dynamic_inode = bytearray(_synthetic_image(revision=1))
    _pack(dynamic_inode, SUPERBLOCK + 88, "H", 127)
    with pytest.raises(Ext2ImageError, match="dynamic ext2 inode size"):
        analyze_ext2_image(bytes(dynamic_inode))

    unexpected_reserved_gdt = bytearray(_synthetic_image())
    _pack(unexpected_reserved_gdt, SUPERBLOCK + 206, "H", 1)
    with pytest.raises(Ext2ImageError, match="without resize-inode"):
        analyze_ext2_image(bytes(unexpected_reserved_gdt))


def test_refuses_block_fragment_group_and_exact_size_drift():
    first_block = bytearray(_synthetic_image())
    _pack(first_block, SUPERBLOCK + 20, "I", 0)
    with pytest.raises(Ext2ImageError, match="first-data-block"):
        analyze_ext2_image(bytes(first_block))

    fragments = bytearray(_synthetic_image())
    _pack(fragments, SUPERBLOCK + 36, "I", 6)
    with pytest.raises(Ext2ImageError, match="block/fragment geometry"):
        analyze_ext2_image(bytes(fragments))

    empty_group = bytearray(_synthetic_image())
    _pack(empty_group, SUPERBLOCK + 32, "I", 0)
    _pack(empty_group, SUPERBLOCK + 36, "I", 0)
    with pytest.raises(Ext2ImageError, match="group geometry"):
        analyze_ext2_image(bytes(empty_group))

    bad_size = bytearray(_synthetic_image())
    _pack(bad_size, SUPERBLOCK + 4, "I", 9)
    with pytest.raises(Ext2ImageError, match="exactly match image size"):
        analyze_ext2_image(bytes(bad_size))


def test_refuses_global_counters_and_group_count_exhaustion(monkeypatch):
    bad_blocks = bytearray(_synthetic_image())
    _pack(bad_blocks, SUPERBLOCK + 12, "I", 9)
    with pytest.raises(Ext2ImageError, match="global block counters"):
        analyze_ext2_image(bytes(bad_blocks))

    bad_reserved = bytearray(_synthetic_image())
    _pack(bad_reserved, SUPERBLOCK + 8, "I", 9)
    with pytest.raises(Ext2ImageError, match="global block counters"):
        analyze_ext2_image(bytes(bad_reserved))

    bad_inodes = bytearray(_synthetic_image())
    _pack(bad_inodes, SUPERBLOCK + 16, "I", 17)
    with pytest.raises(Ext2ImageError, match="global inode counters"):
        analyze_ext2_image(bytes(bad_inodes))

    monkeypatch.setattr(ext2_image, "MAX_GROUPS", 0)
    with pytest.raises(Ext2ImageError, match="group count exceeds"):
        analyze_ext2_image(_synthetic_image())


def test_refuses_group_descriptor_flags_reserved_bytes_pointers_and_overlap():
    flags = bytearray(_synthetic_image())
    _pack(flags, DESCRIPTOR + 18, "H", 1)
    with pytest.raises(Ext2ImageError, match="unsupported flags"):
        analyze_ext2_image(bytes(flags))

    revision_zero_flag = bytearray(_synthetic_image())
    _pack(revision_zero_flag, DESCRIPTOR + 18, "H", 4)
    with pytest.raises(Ext2ImageError, match="unsupported flags"):
        analyze_ext2_image(bytes(revision_zero_flag))

    reserved = bytearray(_synthetic_image())
    reserved[DESCRIPTOR + 20] = 1
    with pytest.raises(Ext2ImageError, match="reserved fields"):
        analyze_ext2_image(bytes(reserved))

    pointer = bytearray(_synthetic_image())
    _pack(pointer, DESCRIPTOR, "I", 8)
    with pytest.raises(Ext2ImageError, match="outside its block group"):
        analyze_ext2_image(bytes(pointer))

    overlap = bytearray(_synthetic_image())
    _pack(overlap, DESCRIPTOR + 4, "I", 3)
    with pytest.raises(Ext2ImageError, match="metadata block ranges overlap"):
        analyze_ext2_image(bytes(overlap))

    primary_overlap = bytearray(_synthetic_image())
    _pack(primary_overlap, DESCRIPTOR, "I", 2)
    with pytest.raises(Ext2ImageError, match="primary superblock/table"):
        analyze_ext2_image(bytes(primary_overlap))


def test_refuses_group_counter_bitmap_and_superblock_sum_drift():
    group_counter = bytearray(_synthetic_image())
    _pack(group_counter, DESCRIPTOR + 12, "H", 8)
    with pytest.raises(Ext2ImageError, match="group allocation counters"):
        analyze_ext2_image(bytes(group_counter))

    block_bitmap = bytearray(_synthetic_image())
    block_bitmap[BLOCK_BITMAP] |= 0x40
    with pytest.raises(Ext2ImageError, match="block bitmap disagrees"):
        analyze_ext2_image(bytes(block_bitmap))

    inode_bitmap = bytearray(_synthetic_image())
    inode_bitmap[INODE_BITMAP] |= 0x04
    with pytest.raises(Ext2ImageError, match="inode bitmap disagrees"):
        analyze_ext2_image(bytes(inode_bitmap))

    superblock_sum = bytearray(_synthetic_image())
    _pack(superblock_sum, SUPERBLOCK + 12, "I", 2)
    with pytest.raises(Ext2ImageError, match="disagree with the superblock"):
        analyze_ext2_image(bytes(superblock_sum))


def test_refuses_free_bitmap_padding_and_descriptor_metadata_block():
    padding = bytearray(_synthetic_image())
    padding[BLOCK_BITMAP] &= 0x7F
    with pytest.raises(Ext2ImageError, match="bitmap padding"):
        analyze_ext2_image(bytes(padding))

    metadata = bytearray(_synthetic_image())
    metadata[BLOCK_BITMAP] &= ~(1 << 2)
    _pack(metadata, DESCRIPTOR + 12, "H", 2)
    _pack(metadata, SUPERBLOCK + 12, "I", 2)
    with pytest.raises(Ext2ImageError, match="required metadata block is marked free"):
        analyze_ext2_image(bytes(metadata))


def test_refuses_non_ascii_volume_label():
    raw = bytearray(_synthetic_image())
    raw[SUPERBLOCK + 120] = 0xFF

    with pytest.raises(Ext2ImageError, match="label is not ASCII"):
        analyze_ext2_image(bytes(raw))


def test_public_api_exposes_no_traversal_extract_mount_install_or_write_surface():
    public = set(ext2_image.__all__)

    assert public == {
        "Ext2GroupEvidence",
        "Ext2ImageError",
        "Ext2ImageEvidence",
        "analyze_ext2_image",
    }
    assert not any(
        token in name.lower()
        for name in public
        for token in (
            "read",
            "traverse",
            "extract",
            "mount",
            "material",
            "install",
            "runtime",
            "device",
            "write",
        )
    )
