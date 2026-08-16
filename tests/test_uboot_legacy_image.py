# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import binascii
import hashlib
from pathlib import Path
import struct

import pytest

from dcent_toolbox.core.uboot_legacy_image import (
    UBOOT_LEGACY_HEADER_BYTES,
    UBOOT_LEGACY_MAGIC,
    UbootLegacyFormatError,
    UbootLegacyLimits,
    parse_uboot_legacy_image,
    require_uboot_legacy_profile,
)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_S9_UIMAGE = _REPO_ROOT / (
    "research/extractions/antminer-stock/s9/"
    "autofreq-201907311618-user-Update2UBI-sig/fw_extracted/xilinx/uImage"
)


def _uimage(
    payload: bytes = b"bounded-payload",
    *,
    magic: int = UBOOT_LEGACY_MAGIC,
    os_id: int = 5,
    architecture_id: int = 2,
    image_type_id: int = 2,
    compression_id: int = 0,
    name: bytes = b"synthetic",
) -> bytes:
    name_field = name.ljust(32, b"\x00")
    assert len(name_field) == 32
    header = bytearray(
        struct.pack(
            ">7I4B32s",
            magic,
            0,
            1_700_000_000,
            len(payload),
            0x02000000,
            0x02000000,
            binascii.crc32(payload) & 0xFFFFFFFF,
            os_id,
            architecture_id,
            image_type_id,
            compression_id,
            name_field,
        )
    )
    struct.pack_into(">I", header, 4, binascii.crc32(header) & 0xFFFFFFFF)
    return bytes(header) + payload


def test_parser_verifies_header_payload_and_emits_non_authorizing_evidence() -> None:
    snapshot = _uimage()
    image = parse_uboot_legacy_image(snapshot)

    assert image.payload == b"bounded-payload"
    assert image.os_name == "linux"
    assert image.architecture_name == "arm"
    assert image.image_type_name == "kernel"
    assert image.compression_name == "none"
    assert image.name == "synthetic"
    evidence = image.to_evidence()
    assert evidence["header"]["crc_state"] == "verified"
    assert evidence["payload"]["crc_state"] == "verified"
    assert evidence["payload"]["sha256"] == hashlib.sha256(b"bounded-payload").hexdigest()
    assert evidence["image_sha256"] == hashlib.sha256(snapshot).hexdigest()
    assert evidence["total_size_bytes"] == len(snapshot)
    assert evidence["proof_scope"] == {
        "boot_authority": False,
        "device_contact": "none",
        "filesystem_mutation": False,
        "install_authority": False,
        "network_contact": "none",
        "payload_materializer_provided": False,
        "payload_substitution_authority": False,
        "recovery_authority": False,
        "structural_integrity_only": True,
        "writer_authority": False,
    }


@pytest.mark.parametrize("snapshot", [bytearray(_uimage()), memoryview(_uimage())])
def test_parser_requires_one_immutable_byte_snapshot(snapshot: object) -> None:
    with pytest.raises(UbootLegacyFormatError, match="immutable bytes snapshot"):
        parse_uboot_legacy_image(snapshot)  # type: ignore[arg-type]


def test_parser_refuses_magic_header_crc_payload_size_and_payload_crc_drift() -> None:
    with pytest.raises(UbootLegacyFormatError, match="magic mismatch"):
        parse_uboot_legacy_image(_uimage(magic=0x27053956))

    bad_header = bytearray(_uimage())
    bad_header[8] ^= 1
    with pytest.raises(UbootLegacyFormatError, match="header CRC mismatch"):
        parse_uboot_legacy_image(bytes(bad_header))

    with pytest.raises(UbootLegacyFormatError, match="payload-size mismatch"):
        parse_uboot_legacy_image(_uimage() + b"trailing")

    bad_payload = bytearray(_uimage())
    bad_payload[-1] ^= 1
    with pytest.raises(UbootLegacyFormatError, match="payload CRC mismatch"):
        parse_uboot_legacy_image(bytes(bad_payload))


def test_parser_enforces_global_and_declared_payload_bounds() -> None:
    image = _uimage(payload=b"1234567890")
    with pytest.raises(UbootLegacyFormatError, match="bounded total-size"):
        parse_uboot_legacy_image(
            image,
            limits=UbootLegacyLimits(
                max_total_bytes=len(image) - 1,
                max_payload_bytes=100,
            ),
        )
    with pytest.raises(UbootLegacyFormatError, match="bounded size policy"):
        parse_uboot_legacy_image(
            image,
            limits=UbootLegacyLimits(max_total_bytes=100, max_payload_bytes=9),
        )
    with pytest.raises(UbootLegacyFormatError, match="positive integers"):
        parse_uboot_legacy_image(
            image,
            limits=UbootLegacyLimits(max_total_bytes=0, max_payload_bytes=9),
        )
    with pytest.raises(UbootLegacyFormatError, match="must use UbootLegacyLimits"):
        parse_uboot_legacy_image(image, limits=None)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("name", "message"),
    (
        (b"non-ascii-\xff", "not ASCII"),
        (b"control-\x01", "non-printable"),
        (b"terminated\x00hidden", "nonzero bytes after its terminator"),
    ),
)
def test_parser_refuses_ambiguous_or_non_ascii_name(name: bytes, message: str) -> None:
    with pytest.raises(UbootLegacyFormatError, match=message):
        parse_uboot_legacy_image(_uimage(name=name))


def test_exact_profile_check_keeps_unknown_or_wrong_header_ids_non_authorizing() -> None:
    image = parse_uboot_legacy_image(
        _uimage(os_id=99, architecture_id=98, image_type_id=97, compression_id=96)
    )
    assert image.os_name is None
    assert image.architecture_name is None
    assert image.image_type_name is None
    assert image.compression_name is None
    with pytest.raises(UbootLegacyFormatError, match="profile mismatch"):
        require_uboot_legacy_profile(
            image,
            os_id=5,
            architecture_id=2,
            image_type_id=2,
            compression_id=0,
        )
    with pytest.raises(UbootLegacyFormatError, match="identifiers must be bytes"):
        require_uboot_legacy_profile(
            image,
            os_id=256,
            architecture_id=2,
            image_type_id=2,
            compression_id=0,
        )
    with pytest.raises(UbootLegacyFormatError, match="must be a verified image"):
        require_uboot_legacy_profile(
            object(),  # type: ignore[arg-type]
            os_id=5,
            architecture_id=2,
            image_type_id=2,
            compression_id=0,
        )


@pytest.mark.skipif(not _HELD_S9_UIMAGE.is_file(), reason="exact held S9 uImage absent")
def test_exact_held_s9_uimage_positive_control() -> None:
    snapshot = _HELD_S9_UIMAGE.read_bytes()
    assert len(snapshot) == 3_799_480
    assert hashlib.sha256(snapshot).hexdigest() == (
        "5c40205477e1c7e8925d2deb65bd1a8888d5cd3d21448d2433bf5fdbbf1295a1"
    )

    image = parse_uboot_legacy_image(
        snapshot,
        limits=UbootLegacyLimits(
            max_total_bytes=4 * 1024 * 1024,
            max_payload_bytes=4 * 1024 * 1024 - UBOOT_LEGACY_HEADER_BYTES,
        ),
    )
    require_uboot_legacy_profile(
        image,
        os_id=5,
        architecture_id=2,
        image_type_id=2,
        compression_id=0,
    )
    assert image.payload_size_bytes == 3_799_416
    assert image.payload_sha256 == (
        "2ede9247216a6174d51c5accdf44646c2684939d27e6a674142baaf9aca70344"
    )
    assert image.name == "Linux-3.14.0-xilinx-g16220c3"
    assert image.load_address == 0x00008000
    assert image.entry_address == 0x00008000
