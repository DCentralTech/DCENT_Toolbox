"""Synthetic refusal and exact held regressions for the UBI image verifier."""

from __future__ import annotations

import hashlib
import struct
import zlib
from pathlib import Path

import pytest

import dcent_toolbox.core.ubi_image as ubi_image
from dcent_toolbox.core.ubi_image import UbiImageError, analyze_ubi_image


ROOT = Path(__file__).resolve().parents[3]
PEB_SIZE = 32 * 1024
VID_OFFSET = 64
DATA_OFFSET = 512
VTBL_RECORD_SIZE = 172
VTBL_RECORDS = 128

HELD_IMAGES = {
    "research/extractions/antminer-stock/s9/autofreq-201907311618-user-Update2UBI-sig/fw_extracted/xilinx/rootfs.jffs2": {
        "size": 48_889_856,
        "sha256": "606f103e33c2e53edc93bc7e1f02e0a35093577b03d84dff76f4a53b4110d904",
        "pebs": 373,
        "image_sequence": 345_759_260,
        "reserved_pebs": 371,
        "volume_table_sha256": "dfa0d8e4d796495b2a029119dce6d38452a52571a7ac6c01220863f1d5649c2c",
    },
    "research/extractions/antminer-stock/s9/bos-2017-05-03/xilinx/rootfs.jffs2": {
        "size": 48_758_784,
        "sha256": "8e01d67d63f9e8f27e14189ed1cb6e4d833f202826373a3fe1cc41c7cdacc407",
        "pebs": 372,
        "image_sequence": 773_316_328,
        "reserved_pebs": 370,
        "volume_table_sha256": "abb83451a15e7b3f95ac23847efd370a466461437618128dc2c36c3378cefd1b",
    },
    "research/extractions/antminer-stock/s9i/sd-recovery-stock/bin/angstrom_rootfs.jffs2": {
        "size": 25_427_968,
        "sha256": "3c3ce5bf06d358c3227fffd6eca192b4d62cf93f9c42007c47647134addea5dd",
        "pebs": 194,
        "image_sequence": 1_111_531_575,
        "reserved_pebs": 192,
        "volume_table_sha256": "3f0a1ae93f0bf5c12b58199df022ba91abd09cf75de66035f0c7d88f31a460e9",
    },
    "research/extractions/antminer-stock/s9i/sd-recovery-stock/bin/rootfs.jffs2": {
        "size": 48_889_856,
        "sha256": "0e58b4b4858c15b45de43a4d060c151e3e2d4dc64e58008a83d2c255cbd33c6f",
        "pebs": 373,
        "image_sequence": 4_854_661,
        "reserved_pebs": 371,
        "volume_table_sha256": "dfa0d8e4d796495b2a029119dce6d38452a52571a7ac6c01220863f1d5649c2c",
    },
    "research/extractions/antminer-stock/s9j/sd-card-recovery-stock/bin/angstrom_rootfs.jffs2": {
        "size": 25_427_968,
        "sha256": "e4b22980ad6ce0be0ab4ce50d97bd82292ec8a54d2935a4a80e2f52bad0adb2a",
        "pebs": 194,
        "image_sequence": 683_086_220,
        "reserved_pebs": 192,
        "volume_table_sha256": "3f0a1ae93f0bf5c12b58199df022ba91abd09cf75de66035f0c7d88f31a460e9",
    },
    "research/extractions/antminer-stock/s9j/sd-card-recovery-stock/bin/rootfs.jffs2": {
        "size": 48_889_856,
        "sha256": "c86c415abd7c9bd80fb6f6d3456805666d2263ac5452384fbf97c449ce8d5877",
        "pebs": 373,
        "image_sequence": 385_863_478,
        "reserved_pebs": 371,
        "volume_table_sha256": "dfa0d8e4d796495b2a029119dce6d38452a52571a7ac6c01220863f1d5649c2c",
    },
    "research/extractions/antminer-stock/t9plus/sd-20tools/t9+/bin/angstrom_rootfs.jffs2": {
        "size": 21_889_024,
        "sha256": "b5744c346cfb1976cf4e948a4d562383cddd1e31c02b344895d632a771d4c1db",
        "pebs": 167,
        "image_sequence": 1_785_240_847,
        "reserved_pebs": 165,
        "volume_table_sha256": "00c415767d6b287ff47f32ada482c67c72f966416809434092bd4872d6a6718f",
    },
    "research/extractions/antminer-stock/t9plus/sd-20tools/t9+/bin/rootfs.jffs2": {
        "size": 45_088_768,
        "sha256": "bf5962119d078956fc8ea6548154deab6b1de33c82c6515975f89e3c0ba977c0",
        "pebs": 344,
        "image_sequence": 1_086_671_775,
        "reserved_pebs": 342,
        "volume_table_sha256": "a0dada1c1a671d9a705b41b035fee5a08ac662f8faa10cea622d92fdbcbc8c6c",
    },
    "research/firmware-archive/avalon-k230/stock/nano3s-aup-payloads/rootfs.bin": {
        "size": 21_495_808,
        "sha256": "69ba50d162aaed3bc821eb219e45cf87e8cbc3dcc3b59efeb2de847732bdea30",
        "pebs": 164,
        "image_sequence": 1_690_480_003,
        "reserved_pebs": 331,
        "physical_pebs": 162,
        "volume_name": "ubi_rootfs_part",
        "volume_table_sha256": "6fc54d07bbeeb9620790dbb9fe47c0ef32ba6e5698695abd257f7744223b8d06",
    },
}

HELD_TRUE_JFFS2 = (
    "research/extractions/antminer-stock/s9/bos-2017-05-03/c5/angstrom_rootfs.jffs2"
)
HELD_TRUE_JFFS2_SIZE = 20_422_880
HELD_TRUE_JFFS2_SHA256 = "51d52c104c3514963008acd048e3e27ae05dbaf6ec6105ece62faad94ef72258"


def _crc(data: bytes) -> int:
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _ec_header(*, image_sequence: int = 7, data_offset: int = DATA_OFFSET) -> bytes:
    header = bytearray(64)
    header[:4] = b"UBI#"
    header[4] = 1
    struct.pack_into(">Q", header, 8, 0)
    struct.pack_into(">I", header, 16, VID_OFFSET)
    struct.pack_into(">I", header, 20, data_offset)
    struct.pack_into(">I", header, 24, image_sequence)
    struct.pack_into(">I", header, 60, _crc(header[:60]))
    return bytes(header)


def _vid_header(
    *,
    volume_id: int,
    logical_number: int,
    volume_type: int = 1,
    compatibility: int = 0,
    payload: bytes = b"",
    sequence_number: int = 0,
) -> bytes:
    header = bytearray(64)
    header[:4] = b"UBI!"
    header[4] = 1
    header[5] = volume_type
    header[7] = compatibility
    struct.pack_into(">I", header, 8, volume_id)
    struct.pack_into(">I", header, 12, logical_number)
    if volume_type == 2:
        struct.pack_into(">I", header, 20, len(payload))
        struct.pack_into(">I", header, 24, 1)
        struct.pack_into(">I", header, 32, _crc(payload))
    struct.pack_into(">Q", header, 40, sequence_number)
    struct.pack_into(">I", header, 60, _crc(header[:60]))
    return bytes(header)


def _volume_table(*, reserved_pebs: int, volume_type: int = 1) -> bytes:
    table = bytearray(VTBL_RECORD_SIZE * VTBL_RECORDS)
    name = b"rootfs"
    for volume_id in range(VTBL_RECORDS):
        start = volume_id * VTBL_RECORD_SIZE
        record = bytearray(VTBL_RECORD_SIZE)
        if volume_id == 0:
            struct.pack_into(">I", record, 0, reserved_pebs)
            struct.pack_into(">I", record, 4, 1)
            record[12] = volume_type
            struct.pack_into(">H", record, 14, len(name))
            record[16 : 16 + len(name)] = name
            record[144] = 1
        struct.pack_into(">I", record, 168, _crc(record[:168]))
        table[start : start + VTBL_RECORD_SIZE] = record
    return bytes(table)


def _synthetic_ubi(
    *,
    logical_numbers: tuple[int, ...] = (0,),
    volume_type: int = 1,
) -> bytes:
    peb_count = 2 + len(logical_numbers)
    image = bytearray(b"\xff" * (PEB_SIZE * peb_count))
    payload = bytearray(48)
    payload[:4] = b"\x31\x18\x10\x06"
    struct.pack_into("<I", payload, 16, len(payload))
    payload[20] = 6
    struct.pack_into(
        "<4I",
        payload,
        32,
        512,
        PEB_SIZE - DATA_OFFSET,
        len(logical_numbers),
        max(len(logical_numbers), 1),
    )
    payload = bytes(payload)
    table = _volume_table(
        reserved_pebs=max(logical_numbers, default=-1) + 1, volume_type=volume_type
    )
    for peb_index in range(peb_count):
        base = peb_index * PEB_SIZE
        image[base : base + 64] = _ec_header()
        if peb_index < 2:
            vid = _vid_header(
                volume_id=0x7FFFEFFF,
                logical_number=peb_index,
                compatibility=5,
            )
            image[base + DATA_OFFSET : base + DATA_OFFSET + len(table)] = table
        else:
            vid = _vid_header(
                volume_id=0,
                logical_number=logical_numbers[peb_index - 2],
                volume_type=volume_type,
                payload=payload,
            )
            image[base + DATA_OFFSET : base + DATA_OFFSET + len(payload)] = payload
        image[base + VID_OFFSET : base + VID_OFFSET + 64] = vid
    return bytes(image)


def _rewrite_crc(buffer: bytearray, header_offset: int) -> None:
    struct.pack_into(
        ">I", buffer, header_offset + 60, _crc(buffer[header_offset : header_offset + 60])
    )


@pytest.mark.parametrize("relative,expected", HELD_IMAGES.items())
def test_exact_held_ubi_image(relative: str, expected: dict[str, int | str]):
    raw = (ROOT / relative).read_bytes()

    assert len(raw) == expected["size"]
    assert hashlib.sha256(raw).hexdigest() == expected["sha256"]
    evidence = analyze_ubi_image(raw)

    assert evidence.image_size == expected["size"]
    assert evidence.image_sha256 == expected["sha256"]
    assert evidence.format == "ubi"
    assert evidence.ubi_version == 1
    assert evidence.peb_size == 131_072
    assert evidence.peb_count == expected["pebs"]
    assert evidence.vid_header_offset == 2_048
    assert evidence.data_offset == 4_096
    assert evidence.leb_size == 126_976
    assert evidence.image_sequence == expected["image_sequence"]
    assert evidence.erase_counter_min == evidence.erase_counter_max == 0
    assert evidence.ec_header_crc_verified_count == expected["pebs"]
    assert evidence.vid_header_crc_verified_count == expected["pebs"]
    assert evidence.empty_vid_peb_count == 0
    assert evidence.layout_peb_indices == (0, 1)
    assert evidence.volume_table_copy_count == 2
    assert evidence.volume_table_sha256 == expected["volume_table_sha256"]
    assert evidence.volume_table_record_crc_verified_count == 256
    assert len(evidence.volumes) == 1
    volume = evidence.volumes[0]
    assert volume.volume_id == 0
    assert volume.name == expected.get("volume_name", "rootfs")
    assert volume.volume_type == "dynamic"
    assert volume.reserved_pebs == expected["reserved_pebs"]
    assert volume.physical_peb_count == expected.get("physical_pebs", expected["reserved_pebs"])
    assert volume.logical_block_min == 0
    assert volume.logical_block_max == expected.get("physical_pebs", expected["reserved_pebs"]) - 1
    assert volume.logical_blocks_contiguous_from_zero is True
    assert volume.autoresize is True
    assert volume.leb_capacity_bytes == 126_976
    assert volume.first_payload_magic_hex == "31181006"
    assert volume.payload_kind == "ubifs"
    assert volume.ubifs_min_io_size == 2_048
    assert volume.ubifs_leb_size == 126_976
    assert volume.ubifs_leb_count == expected.get("physical_pebs", expected["reserved_pebs"])
    assert volume.ubifs_max_leb_count >= volume.ubifs_leb_count
    if expected.get("volume_name") == "ubi_rootfs_part":
        assert volume.ubifs_max_leb_count == 330
    assert evidence.authenticated is False
    assert evidence.extraction_authority is False
    assert evidence.install_authority is False
    assert evidence.runtime_authority is False
    assert evidence.write_authority is False
    assert evidence.device_io is False


def test_synthetic_dynamic_and_static_images_verify_deterministically():
    dynamic = analyze_ubi_image(_synthetic_ubi())
    static = analyze_ubi_image(_synthetic_ubi(volume_type=2))

    assert dynamic.peb_size == PEB_SIZE
    assert dynamic.volumes[0].volume_type == "dynamic"
    assert dynamic.volumes[0].ubifs_min_io_size == 512
    assert dynamic.volumes[0].ubifs_leb_size == PEB_SIZE - DATA_OFFSET
    assert dynamic.static_data_crc_verified_count == 0
    assert dynamic.to_dict() == analyze_ubi_image(_synthetic_ubi()).to_dict()
    assert static.volumes[0].volume_type == "static"
    assert static.static_data_crc_verified_count == 1
    assert static.volumes[0].static_data_crc_verified_count == 1


def test_magic_only_synthetic_ubifs_keeps_optional_geometry_unclaimed():
    raw = bytearray(_synthetic_ubi())
    first_payload = 2 * PEB_SIZE + DATA_OFFSET
    raw[first_payload + 20] = 0

    volume = analyze_ubi_image(bytes(raw)).volumes[0]
    assert volume.payload_kind == "ubifs"
    assert volume.ubifs_min_io_size is None
    assert volume.ubifs_leb_size is None
    assert volume.ubifs_leb_count is None
    assert volume.ubifs_max_leb_count is None


def test_same_suffix_true_jffs2_is_a_pinned_negative_control():
    raw = (ROOT / HELD_TRUE_JFFS2).read_bytes()

    assert len(raw) == HELD_TRUE_JFFS2_SIZE
    assert hashlib.sha256(raw).hexdigest() == HELD_TRUE_JFFS2_SHA256
    assert raw[:2] == b"\x85\x19"
    with pytest.raises(UbiImageError, match="cannot determine"):
        analyze_ubi_image(raw)


@pytest.mark.parametrize("bad", [bytearray(96 * 1024), memoryview(bytes(96 * 1024)), "UBI#"])
def test_refuses_mutable_or_non_bytes_input(bad):
    with pytest.raises(UbiImageError, match="immutable bytes"):
        analyze_ubi_image(bad)


def test_refuses_image_bound_and_unrecognized_geometry(monkeypatch):
    monkeypatch.setattr(ubi_image, "MAX_IMAGE_BYTES", 10)
    with pytest.raises(UbiImageError, match="analysis bound"):
        analyze_ubi_image(bytes(11))

    monkeypatch.setattr(ubi_image, "MAX_IMAGE_BYTES", 512 * 1024 * 1024)
    with pytest.raises(UbiImageError, match="cannot determine"):
        analyze_ubi_image(bytes(96 * 1024))


def test_refuses_ec_and_vid_header_crc_drift():
    ec_bad = bytearray(_synthetic_ubi())
    ec_bad[60] ^= 1
    with pytest.raises(UbiImageError, match="erase-counter header CRC32 mismatch"):
        analyze_ubi_image(bytes(ec_bad))

    vid_bad = bytearray(_synthetic_ubi())
    vid_bad[VID_OFFSET + 60] ^= 1
    with pytest.raises(UbiImageError, match="VID header CRC32 mismatch"):
        analyze_ubi_image(bytes(vid_bad))


def test_refuses_header_version_padding_and_geometry_drift():
    bad_version = bytearray(_synthetic_ubi())
    bad_version[4] = 2
    _rewrite_crc(bad_version, 0)
    with pytest.raises(UbiImageError, match="erase-counter version"):
        analyze_ubi_image(bytes(bad_version))

    bad_padding = bytearray(_synthetic_ubi())
    bad_padding[28] = 1
    _rewrite_crc(bad_padding, 0)
    with pytest.raises(UbiImageError, match="erase-counter padding"):
        analyze_ubi_image(bytes(bad_padding))

    mixed_geometry = bytearray(_synthetic_ubi())
    second = PEB_SIZE
    struct.pack_into(">I", mixed_geometry, second + 20, DATA_OFFSET + 64)
    _rewrite_crc(mixed_geometry, second)
    with pytest.raises(UbiImageError, match="one VID/data geometry"):
        analyze_ubi_image(bytes(mixed_geometry))

    mixed_sequence = bytearray(_synthetic_ubi())
    struct.pack_into(">I", mixed_sequence, second + 24, 8)
    _rewrite_crc(mixed_sequence, second)
    with pytest.raises(UbiImageError, match="one image sequence"):
        analyze_ubi_image(bytes(mixed_sequence))


def test_refuses_vid_type_padding_and_table_disagreement():
    bad_type = bytearray(_synthetic_ubi())
    volume_vid = 2 * PEB_SIZE + VID_OFFSET
    bad_type[volume_vid + 5] = 3
    _rewrite_crc(bad_type, volume_vid)
    with pytest.raises(UbiImageError, match="unsupported volume type"):
        analyze_ubi_image(bytes(bad_type))

    bad_padding = bytearray(_synthetic_ubi())
    bad_padding[volume_vid + 48] = 1
    _rewrite_crc(bad_padding, volume_vid)
    with pytest.raises(UbiImageError, match="VID-header padding"):
        analyze_ubi_image(bytes(bad_padding))

    mismatched_pad = bytearray(_synthetic_ubi())
    struct.pack_into(">I", mismatched_pad, volume_vid + 28, 1)
    _rewrite_crc(mismatched_pad, volume_vid)
    with pytest.raises(UbiImageError, match="table data padding"):
        analyze_ubi_image(bytes(mismatched_pad))


def test_refuses_duplicate_volume_logical_block_identity():
    with pytest.raises(UbiImageError, match="duplicate volume/logical-block"):
        analyze_ubi_image(_synthetic_ubi(logical_numbers=(0, 0)))


def test_refuses_different_or_crc_corrupt_layout_tables():
    different = bytearray(_synthetic_ubi())
    different[PEB_SIZE + DATA_OFFSET + 16] ^= 1
    with pytest.raises(UbiImageError, match="layout-volume tables differ"):
        analyze_ubi_image(bytes(different))

    corrupt = bytearray(_synthetic_ubi())
    for base in (DATA_OFFSET, PEB_SIZE + DATA_OFFSET):
        corrupt[base + 168] ^= 1
    with pytest.raises(UbiImageError, match="volume-table record 0 CRC32 mismatch"):
        analyze_ubi_image(bytes(corrupt))


def test_refuses_non_ascii_volume_name_even_with_recomputed_crcs():
    raw = bytearray(_synthetic_ubi())
    for table_base in (DATA_OFFSET, PEB_SIZE + DATA_OFFSET):
        raw[table_base + 16] = 0x80
        struct.pack_into(">I", raw, table_base + 168, _crc(raw[table_base : table_base + 168]))

    with pytest.raises(UbiImageError, match="name is not printable ASCII"):
        analyze_ubi_image(bytes(raw))


def test_refuses_out_of_bound_volume_table_reservation():
    raw = bytearray(_synthetic_ubi())
    for table_base in (DATA_OFFSET, PEB_SIZE + DATA_OFFSET):
        struct.pack_into(">I", raw, table_base, 4095)
        struct.pack_into(">I", raw, table_base + 168, _crc(raw[table_base : table_base + 168]))

    with pytest.raises(UbiImageError, match="reservations exceed"):
        analyze_ubi_image(bytes(raw))


def test_refuses_static_payload_crc_drift():
    raw = bytearray(_synthetic_ubi(volume_type=2))
    raw[2 * PEB_SIZE + DATA_OFFSET] ^= 1

    with pytest.raises(UbiImageError, match="static data CRC32 mismatch"):
        analyze_ubi_image(bytes(raw))


def test_public_api_exposes_no_extract_install_device_or_write_surface():
    public = set(ubi_image.__all__)

    assert public == {
        "UbiImageError",
        "UbiImageEvidence",
        "UbiVolumeEvidence",
        "analyze_ubi_image",
    }
    assert not any(
        token in name.lower()
        for name in public
        for token in ("extract", "install", "materialize", "device", "write")
    )
