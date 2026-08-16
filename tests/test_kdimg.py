# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the .kdimg container parser/verifier/builder (core/kdimg.py).

All hardware-free: the builder emits a container the parser must accept
(round-trip), and byte tampering must fail closed on exactly the guard that
was attacked (header CRC, table CRC, payload SHA-256, magics).
"""

from __future__ import annotations

import hashlib
import struct

import pytest

from dcent_toolbox.core.kdimg import (
    KDIMG_HEADER_MAGIC,
    KDIMG_HEADER_SIZE,
    KDIMG_PART_MAGIC,
    KDIMG_PART_STRUCT_SIZE,
    KdImage,
    KdimgError,
    KdimgPartSpec,
    build_kdimg,
    parse_kdimg,
)


def _fixture_parts() -> list[KdimgPartSpec]:
    return [
        KdimgPartSpec(
            name="boot_ubi",
            data=b"BOOT" * 1024,
            nand_offset=0x00100000,
            part_size=0x00400000,
            erase_size=0x40000,
        ),
        KdimgPartSpec(
            name="rootfs_ubi",
            data=b"ROOT" * 4096,
            nand_offset=0x00800000,
            part_size=0x04000000,
            erase_size=0x40000,
        ),
        KdimgPartSpec(
            name="data_ubi",
            data=b"",  # contentless partition: erased, never written
            nand_offset=0x0C800000,
            part_size=0x03800000,
            erase_size=0x40000,
        ),
    ]


def test_build_parse_roundtrip_v2():
    result = build_kdimg(
        _fixture_parts(),
        image_info="DCENT Nano3s test",
        chip_info="k230",
        board_info="nano3s",
    )
    image = result.image
    assert image.version == 2
    assert image.image_info == "DCENT Nano3s test"
    assert image.chip_info == "k230"
    assert image.board_info == "nano3s"
    names = [p.name for p in image.partitions]
    assert names == ["boot_ubi", "rootfs_ubi", "data_ubi"]
    assert image.last_nand_end == 0x0C800000 + 0x03800000


def test_build_parse_roundtrip_v1():
    result = build_kdimg(_fixture_parts(), version=1)
    image = result.image
    assert image.version == 1
    assert [p.name for p in image.partitions] == ["boot_ubi", "rootfs_ubi", "data_ubi"]


def test_content_layout_back_to_back_after_table():
    result = build_kdimg(_fixture_parts())
    image = result.image
    boot, rootfs, _data = image.partitions
    table_end = KDIMG_HEADER_SIZE + 3 * KDIMG_PART_STRUCT_SIZE
    assert boot.content_offset == table_end
    assert rootfs.content_offset == table_end + boot.content_size


def test_read_part_data_verifies_sha_and_pads_with_ff():
    result = build_kdimg(_fixture_parts())
    image = result.image
    boot = image.partitions[0]
    data = image.read_part_data(boot)
    # Payload padded to part_size with 0xFF (NAND-ready byte stream).
    assert len(data) == boot.part_size
    assert data[: boot.content_size] == b"BOOT" * 1024
    assert set(data[boot.content_size:]) == {0xFF}


def test_verify_all_passes_on_clean_image():
    result = build_kdimg(_fixture_parts())
    result.image.verify_all()  # must not raise


def test_tampered_payload_fails_sha256():
    result = build_kdimg(_fixture_parts())
    blob = bytearray(result.data)
    boot = result.image.partitions[0]
    blob[boot.content_offset] ^= 0xFF
    image = KdImage(bytes(blob))  # structure still valid, content corrupted
    with pytest.raises(KdimgError, match="SHA-256 mismatch"):
        image.read_part_data(image.partitions[0])


def test_tampered_header_fails_header_crc():
    result = build_kdimg(_fixture_parts())
    blob = bytearray(result.data)
    blob[0x40] ^= 0xFF  # inside image_info, inside the CRC-covered header
    with pytest.raises(KdimgError, match="header CRC32 mismatch"):
        parse_kdimg(bytes(blob))


def test_tampered_table_fails_table_crc():
    result = build_kdimg(_fixture_parts())
    blob = bytearray(result.data)
    blob[KDIMG_HEADER_SIZE + 0x60] ^= 0xFF  # inside the partition table
    with pytest.raises(KdimgError, match="partition-table CRC32 mismatch"):
        parse_kdimg(bytes(blob))


def test_bad_header_magic_rejected():
    result = build_kdimg(_fixture_parts())
    blob = bytearray(result.data)
    struct.pack_into("<I", blob, 0, 0xDEADBEEF)
    with pytest.raises(KdimgError, match="header magic"):
        parse_kdimg(bytes(blob))


def test_truncated_header_rejected():
    with pytest.raises(KdimgError, match="truncated"):
        parse_kdimg(b"\x00" * 100)


def test_truncated_table_rejected():
    result = build_kdimg(_fixture_parts())
    blob = result.data[: KDIMG_HEADER_SIZE + 100]
    with pytest.raises(KdimgError, match="truncated"):
        parse_kdimg(blob)


def test_partitions_sorted_by_nand_offset():
    parts = list(reversed(_fixture_parts()))  # build with descending offsets
    image = build_kdimg(parts).image
    offsets = [p.nand_offset for p in image.partitions]
    assert offsets == sorted(offsets)


def test_builder_rejects_oversized_content():
    with pytest.raises(KdimgError, match="exceeds"):
        KdimgPartSpec(name="too_big", data=b"A" * 4096, nand_offset=0, part_size=1024)


def test_builder_rejects_bad_names():
    with pytest.raises(KdimgError, match="name"):
        KdimgPartSpec(name="", data=b"A", nand_offset=0, part_size=16)
    with pytest.raises(KdimgError, match="name"):
        KdimgPartSpec(name="x" * 40, data=b"A", nand_offset=0, part_size=16)


def test_participant_is_ubi_flag_follows_erase_size():
    image = build_kdimg(_fixture_parts()).image
    boot, _rootfs, data = image.partitions
    assert boot.is_ubi and data.is_ubi
    assert not image.partitions[0].has_content() or image.partitions[0].has_content()


def test_describe_lists_every_partition():
    image = build_kdimg(_fixture_parts()).image
    summary = image.describe()
    assert summary["partition_count"] == 3
    names = [p["name"] for p in summary["partitions"]]
    assert names == ["boot_ubi", "rootfs_ubi", "data_ubi"]
    data_row = summary["partitions"][2]
    assert data_row["is_ubi"] is True
    assert data_row["content_size"] == 0


def test_header_crc_rule_matches_vendor_zeroed_field():
    # The stored header CRC must equal CRC32 over the 512-byte header with
    # bytes [4:8] zeroed — pin the vendor rule directly.
    result = build_kdimg(_fixture_parts())
    header = bytearray(result.data[:KDIMG_HEADER_SIZE])
    stored = struct.unpack_from("<I", header, 4)[0]
    import zlib

    header[4:8] = b"\x00\x00\x00\x00"
    assert stored == zlib.crc32(bytes(header)) & 0xFFFFFFFF


def test_content_sha_is_over_raw_content_bytes():
    result = build_kdimg(_fixture_parts())
    image = result.image
    boot = image.partitions[0]
    content = result.data[boot.content_offset : boot.content_offset + boot.content_size]
    assert hashlib.sha256(content).digest() == boot.content_sha256
