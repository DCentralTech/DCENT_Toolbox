# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the verified AMLSECU! boot-header parser (2026-10-12 lane).

Synthetic fixtures mirror the byte layout verified against the held corpus
(S19k Pro 2024, S21Imm 2024, S21++/S21 Pro/S21 Pro+ 2026 Bitmain datafiles;
VNish S21 SD kit PARTITION_boot 2021 and dtb_meson1_ENC). No live device
contact, no corpus dependency, no decryption.
"""

from __future__ import annotations

import struct

import pytest

from dcent_toolbox.bmu.amlsecu_boot import (
    AMLSECU_BLOCK_OFFSET,
    AMLSECU_HEADER_SIGNATURE_OFFSET,
    AMLSECU_HEADER_SIGNATURE_SIZE,
    AMLSECU_RECORD_SIZE,
    AMLSECU_VERSION_OBSERVED,
    FLEET_KEY_DIGEST_SHA256,
    KNOWN_BOOT_MAGICS,
    AmlsecuBootParseError,
    parse_amlsecu_boot,
    parse_digest_prefixed_enc,
)

FLEET = bytes.fromhex(FLEET_KEY_DIGEST_SHA256)


def _build_boot_image(
    *,
    boot_magic: bytes = b"ANDROID!",
    version: int = AMLSECU_VERSION_OBSERVED,
    timestamp: bytes = b"2024080612234318",
    records=None,
    signature: bytes = b"\xA5" * AMLSECU_HEADER_SIGNATURE_SIZE,
    tail: int = 0x400,
) -> bytes:
    """Build a synthetic AMLSECU boot image with the verified layout.

    Default records mirror the S21Imm datafile geometry
    (src=0x800/0x5c1000/0xe62000 chain, 0x800 granularity).
    """
    if records is None:
        records = [
            (0x800, 0x5C00E6, 0x5C0800),
            (0x5C1000, 0x8A0D5D, 0x8A1000),
            (0xE62000, 0x6F98, 0x7800),
        ]
    image_end = records[-1][0] + records[-1][2] + tail
    blob = bytearray(image_end)
    blob[0:8] = boot_magic
    # minimal android-ish header: kernel/ramdisk/second sizes at 8/16/24
    sizes = [r[2] for r in records] + [0] * (3 - len(records))
    struct.pack_into("<3I", blob, 8, *sizes[:3])
    struct.pack_into("<I", blob, 36, 2048)  # page size
    base = AMLSECU_BLOCK_OFFSET
    blob[base : base + 8] = b"AMLSECU!"
    struct.pack_into("<II", blob, base + 8, version, len(records))
    blob[base + 0x10 : base + 0x20] = timestamp
    for i, (src, data_len, region) in enumerate(records):
        ro = base + 0x20 + i * AMLSECU_RECORD_SIZE
        struct.pack_into("<5I", blob, ro, src, data_len, region, 0x800, region)
        blob[ro + 0x40 : ro + 0x60] = FLEET
    blob[
        AMLSECU_HEADER_SIGNATURE_OFFSET : AMLSECU_HEADER_SIGNATURE_OFFSET
        + AMLSECU_HEADER_SIGNATURE_SIZE
    ] = signature
    return bytes(blob)


# ============================================================================
# parse_amlsecu_boot — happy paths
# ============================================================================


def test_parses_verified_layout_s21imm_geometry():
    blob = _build_boot_image()
    hdr = parse_amlsecu_boot(blob)
    assert hdr.boot_magic == b"ANDROID!"
    assert hdr.version == 0x905
    assert hdr.record_count == 3
    assert hdr.build_timestamp == "2024080612234318"
    assert len(hdr.records) == 3
    r0, r1, r2 = hdr.records
    assert (r0.src_offset, r0.data_length, r0.region_size) == (
        0x800,
        0x5C00E6,
        0x5C0800,
    )
    assert r0.granularity == 0x800
    assert r0.region_size_repeat == r0.region_size
    assert r0.key_digest == FLEET_KEY_DIGEST_SHA256
    assert r0.uses_fleet_digest is True
    # regions chain exactly, like every held image
    assert r1.src_offset == r0.region_end == 0x5C1000
    assert r2.src_offset == r1.region_end == 0xE62000
    assert hdr.records_chain is True
    assert hdr.all_records_fleet_digest is True


def test_mnudaid_magic_accepted():
    blob = _build_boot_image(boot_magic=b"MNUDAID!")
    hdr = parse_amlsecu_boot(blob)
    assert hdr.boot_magic == b"MNUDAID!"
    assert KNOWN_BOOT_MAGICS == (b"ANDROID!", b"MNUDAID!")


def test_header_signature_sha256_surfaced():
    import hashlib

    sig = bytes(range(256)) * 2
    blob = _build_boot_image(signature=sig)
    hdr = parse_amlsecu_boot(blob)
    assert hdr.header_signature_sha256 == hashlib.sha256(sig).hexdigest()


def test_to_dict_is_json_safe_and_complete():
    import json

    blob = _build_boot_image()
    d = parse_amlsecu_boot(blob).to_dict()
    encoded = json.dumps(d)  # must not raise
    assert '"payload_encrypted": true' in encoded
    assert d["all_records_fleet_digest"] is True
    assert d["records_chain"] is True
    assert d["fleet_key_digest"] == FLEET_KEY_DIGEST_SHA256
    assert d["records"][0]["key_digest"] == FLEET_KEY_DIGEST_SHA256


# ============================================================================
# parse_amlsecu_boot — failures
# ============================================================================


def test_rejects_non_bytes():
    with pytest.raises(AmlsecuBootParseError):
        parse_amlsecu_boot("not bytes")


def test_rejects_truncated_header():
    with pytest.raises(AmlsecuBootParseError, match="too small"):
        parse_amlsecu_boot(b"ANDROID!" + b"\x00" * 0x100)


def test_rejects_unknown_boot_magic():
    blob = _build_boot_image()
    bad = b"X" + blob[1:]
    with pytest.raises(AmlsecuBootParseError, match="boot magic"):
        parse_amlsecu_boot(bad)


def test_rejects_missing_amlsecu_magic():
    blob = bytearray(_build_boot_image())
    blob[AMLSECU_BLOCK_OFFSET : AMLSECU_BLOCK_OFFSET + 8] = b"\x00" * 8
    with pytest.raises(AmlsecuBootParseError, match="magic absent"):
        parse_amlsecu_boot(bytes(blob))


def test_rejects_absurd_record_count():
    blob = bytearray(_build_boot_image())
    struct.pack_into("<I", blob, AMLSECU_BLOCK_OFFSET + 0xC, 99)
    with pytest.raises(AmlsecuBootParseError, match="record count"):
        parse_amlsecu_boot(bytes(blob))


def test_rejects_region_overrun():
    # truncate the image so the last region claims past EOF
    blob = _build_boot_image(
        records=[(0x800, 0x100, 0x2000), (0x2800, 0x100, 0x2000)]
    )
    truncated = blob[: 0x2800 + 0x1000]
    with pytest.raises(AmlsecuBootParseError, match="overruns image"):
        parse_amlsecu_boot(truncated)


def test_rejects_data_length_over_region():
    blob = _build_boot_image(records=[(0x800, 0x2000, 0x1000)])
    with pytest.raises(AmlsecuBootParseError, match="exceeds region"):
        parse_amlsecu_boot(blob)


def test_rejects_region_inside_header():
    blob = _build_boot_image(records=[(0x400, 0x100, 0x1000)])
    with pytest.raises(AmlsecuBootParseError, match="inside the header"):
        parse_amlsecu_boot(blob)


def test_non_chaining_records_flagged_not_fatal():
    # gap between regions: still parseable, records_chain must be False
    blob = _build_boot_image(
        records=[(0x800, 0x100, 0x1000), (0x2000, 0x100, 0x1000)]
    )
    hdr = parse_amlsecu_boot(blob)
    assert hdr.records_chain is False
    assert hdr.records[1].src_offset != hdr.records[0].region_end


def test_foreign_digest_flagged():
    blob = bytearray(_build_boot_image())
    ro = AMLSECU_BLOCK_OFFSET + 0x20 + 0x40
    blob[ro : ro + 32] = b"\x11" * 32
    hdr = parse_amlsecu_boot(bytes(blob))
    assert hdr.records[0].key_digest == "11" * 32
    assert hdr.records[0].uses_fleet_digest is False
    assert hdr.all_records_fleet_digest is False


# ============================================================================
# parse_digest_prefixed_enc
# ============================================================================


def test_digest_prefixed_enc_describes_dtb_shape():
    ct = b"\xCC" * 100
    desc = parse_digest_prefixed_enc(FLEET + ct)
    assert desc["key_digest"] == FLEET_KEY_DIGEST_SHA256
    assert desc["matches_fleet_digest"] is True
    assert desc["ciphertext_offset"] == 32
    assert desc["ciphertext_length"] == 100
    assert desc["payload_encrypted"] is True


def test_digest_prefixed_enc_rejects_short():
    with pytest.raises(AmlsecuBootParseError, match="too small"):
        parse_digest_prefixed_enc(b"\x00" * 8)
