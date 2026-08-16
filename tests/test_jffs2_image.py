"""Exact held and hostile regressions for the raw-JFFS2 verifier."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

import pytest

import dcent_toolbox.core.jffs2_image as jffs2_image
from dcent_toolbox.core.jffs2_image import Jffs2ImageError, analyze_jffs2_image


ROOT = Path(__file__).resolve().parents[3]
HELD_PATH = (
    ROOT
    / "knowledge-base"
    / "extractions"
    / "antminer-stock"
    / "s9"
    / "bos-2017-05-03"
    / "c5"
    / "angstrom_rootfs.jffs2"
)
HELD_SIZE = 20_422_880
HELD_SHA256 = "51d52c104c3514963008acd048e3e27ae05dbaf6ec6105ece62faad94ef72258"
HELD_UBI_PATH = (
    ROOT
    / "knowledge-base"
    / "extractions"
    / "antminer-stock"
    / "s9"
    / "autofreq-201907311618-user-Update2UBI-sig"
    / "fw_extracted"
    / "xilinx"
    / "rootfs.jffs2"
)
HELD_UBI_SIZE = 48_889_856
HELD_UBI_SHA256 = "606f103e33c2e53edc93bc7e1f02e0a35093577b03d84dff76f4a53b4110d904"

ROOT_INODE_OFFSET = 0
DIRENT_OFFSET = 76
FILE_INODE_OFFSET = 120


def _crc(data: bytes) -> int:
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _common_header(*, prefix: str, node_type: int, total_length: int) -> bytes:
    header = bytearray(12)
    struct.pack_into(f"{prefix}HHI", header, 0, 0x1985, node_type, total_length)
    struct.pack_into(f"{prefix}I", header, 8, _crc(header[:8]))
    return bytes(header)


def _inode(
    *,
    prefix: str,
    inode: int,
    mode: int,
    data: bytes,
    compression: int = 0,
) -> bytes:
    total_length = 68 + len(data)
    node = bytearray(total_length)
    node[:12] = _common_header(prefix=prefix, node_type=0xE002, total_length=total_length)
    values = (
        inode,
        1,
        mode,
        0,
        0,
        len(data),
        0,
        0,
        0,
        0,
        len(data),
        len(data),
        compression,
        0,
        0,
        _crc(data),
        0,
    )
    struct.pack_into(f"{prefix}IIIHHIIIIIIIBBHII", node, 12, *values)
    struct.pack_into(f"{prefix}I", node, 64, _crc(node[:60]))
    node[68:] = data
    return bytes(node)


def _dirent(*, prefix: str, name: bytes = b"file") -> bytes:
    total_length = 40 + len(name)
    node = bytearray(total_length)
    node[:12] = _common_header(prefix=prefix, node_type=0xE001, total_length=total_length)
    struct.pack_into(f"{prefix}IIII", node, 12, 1, 1, 2, 0)
    node[28] = len(name)
    node[29] = 8
    struct.pack_into(f"{prefix}I", node, 32, _crc(node[:32]))
    struct.pack_into(f"{prefix}I", node, 36, _crc(name))
    node[40:] = name
    return bytes(node)


def _aligned(node: bytes) -> bytes:
    return node + b"\xff" * ((-len(node)) % 4)


def _synthetic_image(*, prefix: str = "<") -> bytes:
    return b"".join(
        (
            _aligned(_inode(prefix=prefix, inode=1, mode=0o040755, data=b"")),
            b"\xff" * 8,
            _aligned(_dirent(prefix=prefix)),
            _aligned(_inode(prefix=prefix, inode=2, mode=0o100644, data=b"hello")),
        )
    )


def _rewrite_header_crc(raw: bytearray, offset: int, prefix: str = "<") -> None:
    struct.pack_into(f"{prefix}I", raw, offset + 8, _crc(raw[offset : offset + 8]))


def _rewrite_inode_node_crc(raw: bytearray, offset: int, prefix: str = "<") -> None:
    struct.pack_into(f"{prefix}I", raw, offset + 64, _crc(raw[offset : offset + 60]))


def test_exact_held_jffs2_image_full_crc_and_node_summary():
    raw = HELD_PATH.read_bytes()

    assert len(raw) == HELD_SIZE
    assert hashlib.sha256(raw).hexdigest() == HELD_SHA256
    evidence = analyze_jffs2_image(raw)

    assert evidence.image_size == HELD_SIZE
    assert evidence.image_sha256 == HELD_SHA256
    assert evidence.format == "jffs2"
    assert evidence.byte_order == "little"
    assert evidence.node_count == 12_799
    assert [(item.raw_type_hex, item.kind, item.count) for item in evidence.node_types] == [
        ("0xe001", "dirent", 2_041),
        ("0xe002", "inode", 10_758),
    ]
    assert evidence.inode_node_count == 10_758
    assert evidence.dirent_node_count == 2_041
    assert evidence.unique_inode_number_count == 2_041
    assert evidence.unique_referenced_inode_count == 2_041
    assert evidence.unique_parent_inode_count == 104
    assert evidence.tombstone_dirent_count == 0
    assert evidence.maximum_inode_number == 2_042
    assert evidence.maximum_node_version == 2_040
    assert evidence.stored_inode_data_bytes == 19_568_411
    assert evidence.declared_uncompressed_inode_bytes == 36_149_958
    assert evidence.erased_ff_bytes == 1_972
    assert evidence.erased_span_count == 102
    assert evidence.alignment_padding_bytes == 16_438
    assert evidence.header_crc_verified_count == 12_799
    assert evidence.inode_node_crc_verified_count == 10_758
    assert evidence.inode_data_crc_verified_count == 10_758
    assert evidence.dirent_node_crc_verified_count == 2_041
    assert evidence.dirent_name_crc_verified_count == 2_041
    assert [item.__dict__ for item in evidence.compression] == [
        {
            "compression_id": 0,
            "kind": "none",
            "inode_node_count": 2_900,
            "stored_bytes": 6_360_408,
            "declared_uncompressed_bytes": 6_360_408,
        },
        {
            "compression_id": 2,
            "kind": "rtime",
            "inode_node_count": 13,
            "stored_bytes": 352,
            "declared_uncompressed_bytes": 414,
        },
        {
            "compression_id": 6,
            "kind": "zlib",
            "inode_node_count": 7_845,
            "stored_bytes": 13_207_651,
            "declared_uncompressed_bytes": 29_789_136,
        },
    ]
    assert [
        (item.type_id, item.kind, item.dirent_node_count) for item in evidence.dirent_types
    ] == [
        (1, "fifo", 1),
        (2, "character-device", 38),
        (4, "directory", 141),
        (6, "block-device", 40),
        (8, "regular-file", 1_330),
        (10, "symlink", 491),
    ]
    assert evidence.authenticated is False
    assert evidence.decompression_performed is False
    assert evidence.filesystem_semantics_verified is False
    assert evidence.extraction_authority is False
    assert evidence.mount_authority is False
    assert evidence.install_authority is False
    assert evidence.runtime_authority is False
    assert evidence.write_authority is False
    assert evidence.device_io is False


@pytest.mark.parametrize("prefix,expected", [("<", "little"), (">", "big")])
def test_synthetic_little_and_big_endian_images_verify(prefix: str, expected: str):
    raw = _synthetic_image(prefix=prefix)

    evidence = analyze_jffs2_image(raw)

    assert evidence.byte_order == expected
    assert evidence.node_count == 3
    assert evidence.inode_node_count == 2
    assert evidence.dirent_node_count == 1
    assert evidence.erased_ff_bytes == 8
    assert evidence.erased_span_count == 1
    assert evidence.alignment_padding_bytes == 3
    assert evidence.stored_inode_data_bytes == 5
    assert evidence.to_dict() == analyze_jffs2_image(raw).to_dict()


def test_same_suffix_held_ubi_is_a_pinned_negative_control():
    raw = HELD_UBI_PATH.read_bytes()

    assert len(raw) == HELD_UBI_SIZE
    assert hashlib.sha256(raw).hexdigest() == HELD_UBI_SHA256
    assert raw[:4] == b"UBI#"
    with pytest.raises(Jffs2ImageError, match="does not begin"):
        analyze_jffs2_image(raw)


@pytest.mark.parametrize("bad", [bytearray(12), memoryview(bytes(12)), "8519"])
def test_refuses_mutable_or_non_bytes_input(bad):
    with pytest.raises(Jffs2ImageError, match="immutable bytes"):
        analyze_jffs2_image(bad)


def test_refuses_size_bound_short_unaligned_and_non_jffs2(monkeypatch):
    monkeypatch.setattr(jffs2_image, "MAX_IMAGE_BYTES", 10)
    with pytest.raises(Jffs2ImageError, match="analysis bound"):
        analyze_jffs2_image(bytes(12))

    monkeypatch.setattr(jffs2_image, "MAX_IMAGE_BYTES", 128 * 1024 * 1024)
    with pytest.raises(Jffs2ImageError, match="at least one header"):
        analyze_jffs2_image(b"\x85\x19")
    with pytest.raises(Jffs2ImageError, match="four-byte aligned"):
        analyze_jffs2_image(b"\x85\x19" + bytes(11))
    with pytest.raises(Jffs2ImageError, match="does not begin"):
        analyze_jffs2_image(b"UBI#" + bytes(8))


def test_refuses_header_crc_type_and_length_drift():
    bad_crc = bytearray(_synthetic_image())
    bad_crc[8] ^= 1
    with pytest.raises(Jffs2ImageError, match="header CRC32 mismatch"):
        analyze_jffs2_image(bytes(bad_crc))

    bad_type = bytearray(_synthetic_image())
    struct.pack_into("<H", bad_type, 2, 0xE008)
    _rewrite_header_crc(bad_type, ROOT_INODE_OFFSET)
    with pytest.raises(Jffs2ImageError, match="unsupported raw node type"):
        analyze_jffs2_image(bytes(bad_type))

    bad_length = bytearray(_synthetic_image())
    struct.pack_into("<I", bad_length, 4, 11)
    _rewrite_header_crc(bad_length, ROOT_INODE_OFFSET)
    with pytest.raises(Jffs2ImageError, match="invalid node length"):
        analyze_jffs2_image(bytes(bad_length))


def test_refuses_inode_node_data_compression_and_declared_size_drift():
    bad_node = bytearray(_synthetic_image())
    bad_node[ROOT_INODE_OFFSET + 20] ^= 1
    with pytest.raises(Jffs2ImageError, match="inode node CRC32 mismatch"):
        analyze_jffs2_image(bytes(bad_node))

    bad_data = bytearray(_synthetic_image())
    bad_data[FILE_INODE_OFFSET + 68] ^= 1
    with pytest.raises(Jffs2ImageError, match="inode data CRC32 mismatch"):
        analyze_jffs2_image(bytes(bad_data))

    bad_compression = bytearray(_synthetic_image())
    bad_compression[FILE_INODE_OFFSET + 56] = 8
    _rewrite_inode_node_crc(bad_compression, FILE_INODE_OFFSET)
    with pytest.raises(Jffs2ImageError, match="unsupported compression ID"):
        analyze_jffs2_image(bytes(bad_compression))

    bad_declared = bytearray(_synthetic_image())
    struct.pack_into("<I", bad_declared, FILE_INODE_OFFSET + 52, 17 * 1024 * 1024)
    _rewrite_inode_node_crc(bad_declared, FILE_INODE_OFFSET)
    with pytest.raises(Jffs2ImageError, match="declared-data bound"):
        analyze_jffs2_image(bytes(bad_declared))


def test_refuses_dirent_node_name_and_component_drift():
    bad_node = bytearray(_synthetic_image())
    bad_node[DIRENT_OFFSET + 16] ^= 2
    with pytest.raises(Jffs2ImageError, match="dirent node CRC32 mismatch"):
        analyze_jffs2_image(bytes(bad_node))

    bad_name_crc = bytearray(_synthetic_image())
    bad_name_crc[DIRENT_OFFSET + 40] ^= 1
    with pytest.raises(Jffs2ImageError, match="dirent name CRC32 mismatch"):
        analyze_jffs2_image(bytes(bad_name_crc))

    unsafe_name = bytearray(_synthetic_image())
    unsafe_name[DIRENT_OFFSET + 40] = ord("/")
    struct.pack_into("<I", unsafe_name, DIRENT_OFFSET + 36, _crc(b"/ile"))
    with pytest.raises(Jffs2ImageError, match="unsafe component name"):
        analyze_jffs2_image(bytes(unsafe_name))


def test_refuses_non_erased_alignment_padding():
    raw = bytearray(_synthetic_image())
    raw[-1] = 0

    with pytest.raises(Jffs2ImageError, match="non-erased alignment padding"):
        analyze_jffs2_image(bytes(raw))


def test_public_api_exposes_no_decompress_extract_mount_install_or_write_surface():
    public = set(jffs2_image.__all__)

    assert public == {
        "Jffs2CompressionEvidence",
        "Jffs2DirentTypeEvidence",
        "Jffs2ImageError",
        "Jffs2ImageEvidence",
        "Jffs2NodeTypeEvidence",
        "analyze_jffs2_image",
    }
    assert not any(
        token in name.lower()
        for name in public
        for token in ("decompress", "extract", "mount", "install", "device", "write")
    )
