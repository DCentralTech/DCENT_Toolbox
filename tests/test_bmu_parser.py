"""Tests for the BMU container parser.

The sample BMU file is the dev-kit's
``DCENT_OS_DEVELOPMENT_KIT_FROMRE1/DCENT_OS_DEVELOPMENT_KIT/FIRMWARE_BMU/s19j_firmware.bmu``
(131 MB). When that file is not available the tests are skipped — they
do not synthesize a fake BMU because the byte-level layout is the whole
point.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from dcent_toolbox.bmu import (
    BMU_MAGIC,
    PARTITION_TABLE_OFFSET,
    PARTITION_TABLE_STRIDE,
    SIGNED_PARTITION_MAGIC,
    extract_bmu,
    parse_bmu,
)
from dcent_toolbox.bmu.parser import BmuGlobalHeader, BmuSignedHeader


_REPO_ROOT = Path(__file__).resolve().parents[3]
_SAMPLE_BMU = (
    _REPO_ROOT
    / "DCENT_OS_DEVELOPMENT_KIT_FROMRE1"
    / "DCENT_OS_DEVELOPMENT_KIT"
    / "FIRMWARE_BMU"
    / "s19j_firmware.bmu"
)
_HELD_T21_BMU = _REPO_ROOT / "Latest Bitmain FW" / "FR-1.20(251113-T21).bmu"

_EXPECTED_VARIANTS = {
    "CVCtrl_BHB42XXX",
    "zynq7007_BHB42XXX",
    "AMLCtrl_BHB42XXX",
    "BBCtrl_BHB42XXX",
    "AMLCtrl_BHB42601",
    "BBCtrl_BHB42601",
    "zynq7007_BHB42601",
    "zynq7007",
    "BBCtrl",
    "AMLCtrl",
}


_requires_live_bmu = pytest.mark.skipif(
    not _SAMPLE_BMU.is_file(),
    reason=f"sample BMU not available at {_SAMPLE_BMU}",
)
_requires_held_t21 = pytest.mark.skipif(
    not _HELD_T21_BMU.is_file(),
    reason=f"held T21 BMU not available at {_HELD_T21_BMU}",
)


@_requires_held_t21
def test_held_t21_descriptor_filenames_are_not_shifted():
    """Exact raw 0x24 descriptor bases bind all three filenames correctly."""
    raw = _HELD_T21_BMU.read_bytes()
    assert len(raw) == 46_856_380
    assert hashlib.sha256(raw).hexdigest() == (
        "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd"
    )
    assert struct.unpack_from("<I", raw, 0x08)[0] == PARTITION_TABLE_OFFSET == 0x24
    assert struct.unpack_from("<I", raw, 0x0C)[0] == 3

    expected = (
        (0x24, "update.bmu", "AMLCtrl_BHB6870X", 0x4000, 15_938_560),
        (0xD0, "update.bmu", "zynq7007_BHB6870X", 0xF37400, 18_160_450),
        (0x17C, "update.bmu", "CVCtrl_BHB6870X", 0x2088F42, 12_740_986),
    )
    for base, filename, variant, offset, size in expected:
        assert raw[base + 0x04 : base + 0x04 + len(filename)] == filename.encode()
        assert raw[base + 0x64 : base + 0x64 + len(variant)] == variant.encode()
        assert struct.unpack_from("<I", raw, base + 0xA4)[0] == offset
        assert struct.unpack_from("<I", raw, base + 0xA8)[0] == size

    parsed = parse_bmu(_HELD_T21_BMU)
    assert [part.filename for part in parsed.partitions] == ["update.bmu"] * 3
    assert [part.variant_name for part in parsed.partitions] == [
        "AMLCtrl_BHB6870X",
        "zynq7007_BHB6870X",
        "CVCtrl_BHB6870X",
    ]


@_requires_live_bmu
def test_global_header_magic_and_part_count():
    """Parser correctly decodes the BMU global header."""
    container = parse_bmu(_SAMPLE_BMU)
    assert container.header.magic == BMU_MAGIC
    assert container.header.part_count == 10
    assert container.header.data_start == 0x4000
    assert container.header.filename.startswith("update.bmu")


def test_global_header_from_bytes_rejects_bad_magic():
    """Direct header decode rejects wrong magic values."""
    bad = bytes([0x00, 0x00, 0x00, 0x00]) + bytes(60)
    with pytest.raises(ValueError, match="magic mismatch"):
        BmuGlobalHeader.from_bytes(bad)


@_requires_live_bmu
def test_partition_table_finds_all_10_variants():
    """All 10 partition variant names are recovered from the sample."""
    container = parse_bmu(_SAMPLE_BMU)
    variants = {p.variant_name for p in container.partitions}
    # Drop empty placeholders that can appear in trailing rows.
    variants.discard("")
    assert _EXPECTED_VARIANTS.issubset(variants), (
        f"expected variants {_EXPECTED_VARIANTS} subset of {variants}"
    )
    assert len(container.partitions) == 10


@_requires_live_bmu
def test_partition_table_first_record_is_cvctrl():
    """Per dev-kit §4.3, partition 0 is CVCtrl_BHB42XXX at offset 0x4000."""
    container = parse_bmu(_SAMPLE_BMU)
    assert container.partitions[0].variant_name == "CVCtrl_BHB42XXX"
    assert container.partitions[0].bmu_offset == 0x4000
    # Per dev-kit §4.3 the CVCtrl bootloader is "12.5 MB".
    size = container.partitions[0].part_size
    assert 11.5 * 1024 * 1024 <= size <= 13.0 * 1024 * 1024


@_requires_live_bmu
def test_zynq7007_partition_has_signed_header():
    """The zynq7007_BHB42XXX partition is signed (0x2601 magic)."""
    container = parse_bmu(_SAMPLE_BMU)
    z = next(p for p in container.partitions if p.variant_name == "zynq7007_BHB42XXX")
    assert z.is_signed is True
    assert z.signed_header is not None
    assert z.signed_header.magic == SIGNED_PARTITION_MAGIC
    # Per dev-kit §4.5, zynq7007 algorithm flags are 0x0000FE01.
    assert z.signed_header.algorithm_flags == 0x0000FE01
    # AES IV is 8 bytes; samples have non-zero IVs.
    assert len(z.signed_header.aes_iv) == 8
    assert z.signed_header.aes_iv != b"\x00" * 8


@_requires_live_bmu
def test_amlctrl_partition_has_correct_algorithm_flags():
    """AMLCtrl_BHB42XXX algorithm flags = 0x00000201 per dev-kit §4.5."""
    container = parse_bmu(_SAMPLE_BMU)
    a = next(p for p in container.partitions if p.variant_name == "AMLCtrl_BHB42XXX")
    assert a.is_signed
    assert a.signed_header is not None
    assert a.signed_header.algorithm_flags == 0x00000201


@_requires_live_bmu
def test_bbctrl_partition_has_correct_algorithm_flags():
    """BBCtrl_BHB42XXX algorithm flags = 0x0000F601 per dev-kit §4.5."""
    container = parse_bmu(_SAMPLE_BMU)
    b = next(p for p in container.partitions if p.variant_name == "BBCtrl_BHB42XXX")
    assert b.is_signed
    assert b.signed_header is not None
    assert b.signed_header.algorithm_flags == 0x0000F601


@_requires_live_bmu
def test_cvctrl_partition_layout():
    """CVCtrl bootloader: dev-kit §4.3 says "no 0x2601" but the live sample
    DOES carry a 0x2601 header. The parser reflects the file, not the doc.

    The dev-kit table table is wrong here; this test records the truth.
    The bootloader payload AFTER the 0x2601 preamble is still
    AES-encrypted with an OTP-derived key (cannot be decrypted offline),
    so signature verification proceeds the same way as the other signed
    partitions.
    """
    container = parse_bmu(_SAMPLE_BMU)
    cv = next(p for p in container.partitions if p.variant_name == "CVCtrl_BHB42XXX")
    # Reality: CVCtrl carries a 0x2601 signed header in this sample.
    assert cv.is_signed is True
    assert cv.signed_header is not None
    # Per dev-kit §4.5, CVCtrl is not in the algorithm flags table; observed
    # value differs from zynq7007/AMLCtrl/BBCtrl (record it for future RE).
    assert cv.signed_header.algorithm_flags not in (0x0000FE01, 0x00000201, 0x0000F601)


@_requires_live_bmu
def test_signed_header_embedded_pem_is_present():
    """Embedded PEM RSA pubkey is recoverable from each signed partition."""
    container = parse_bmu(_SAMPLE_BMU)
    for part in container.signed_partitions():
        sh = part.signed_header
        assert sh is not None, f"{part.variant_name} reported signed but no header"
        assert sh.embedded_pubkey_pem.startswith(b"-----BEGIN PUBLIC KEY-----"), (
            f"{part.variant_name} embedded PEM does not begin with marker"
        )
        assert b"-----END PUBLIC KEY-----" in sh.embedded_pubkey_pem


@_requires_live_bmu
def test_extract_bmu_writes_partition_files(tmp_path):
    """extract_bmu writes one file per non-empty partition."""
    out_dir = tmp_path / "bmu-extracted"
    written = extract_bmu(_SAMPLE_BMU, out_dir)
    # We expect at least the signed partitions + the CVCtrl bootloader.
    assert len(written) >= 4
    for f in written:
        assert f.is_file()
        assert f.stat().st_size > 0
    # Every signed partition variant should have a file (or a de-duped
    # variant with .NN suffix).
    container = parse_bmu(_SAMPLE_BMU)
    expected_variants = {p.variant_name for p in container.partitions if p.part_size > 0}
    for v in expected_variants:
        # Sanitized base name + optional .NN suffix.
        match = any(f.stem.startswith(v.replace("/", "_")) for f in written)
        assert match, f"no extracted file for variant {v}"


def test_signed_header_from_bytes_returns_none_on_unsigned_payload():
    """Direct call with a non-0x2601 payload returns None."""
    payload = bytes([0xDE, 0xAD]) + bytes(64)
    assert BmuSignedHeader.from_bytes(payload) is None


def test_parser_rejects_truncated_file(tmp_path):
    """A 32-byte file is too short to be a BMU."""
    short_path = tmp_path / "short.bmu"
    short_path.write_bytes(b"\xab\xab\xab\xab" + b"\x00" * 28)
    with pytest.raises(ValueError, match="truncated"):
        parse_bmu(short_path)


def test_parser_rejects_missing_file(tmp_path):
    missing = tmp_path / "missing.bmu"
    with pytest.raises(FileNotFoundError):
        parse_bmu(missing)


# ====================================================================
# Synthetic-fixture tests for RE3 errata (no live BMU sample needed)
# --------------------------------------------------------------------
# RE3 ``DCENT_OS_DEVELOPMENT_KITRE3/.../RE_DELIVERABLES/errata_corrections.md``
# is the canonical authority for two BMU layout corrections originally
# applied in W10.10:
#
#   Erratum 1: partition table entry stride is 0xAC (172 B), NOT 128 B.
#   Erratum 2: CVCtrl partitions DO carry the 0x2601 signed-partition
#              header (dev-kit doc claimed they didn't).
#
# These tests synthesize tiny BMU fixtures so they run even when the
# 131 MB live sample isn't checked in.
# ====================================================================


def _build_synthetic_bmu(
    partitions: list[tuple[str, bytes]],
    *,
    data_start: int = 0x4000,
) -> bytes:
    """Build a minimal valid BMU container in memory.

    ``partitions`` is a list of ``(variant_name, payload_bytes)`` tuples.
    Each partition is recorded at 0xAC stride starting at offset 0x24,
    and payloads are placed sequentially starting at ``data_start``.
    """
    part_count = len(partitions)
    # Layout: 0x24-byte header + (part_count * 0xAC) + payloads at 0x4000.
    table_size = part_count * PARTITION_TABLE_STRIDE
    if PARTITION_TABLE_OFFSET + table_size > data_start:
        raise ValueError("synthetic BMU: partition table overflows data_start")

    # Fixed header. The first descriptor starts at header_len and supplies the
    # bytes historically read as the tail of a 64-byte global-header window.
    header = bytearray(PARTITION_TABLE_OFFSET)
    struct.pack_into("<I", header, 0x00, BMU_MAGIC)  # magic
    struct.pack_into("<I", header, 0x04, 0x0000000A)  # version
    struct.pack_into("<I", header, 0x08, 0x24)  # header_len
    struct.pack_into("<I", header, 0x0C, part_count)  # part_count
    struct.pack_into("<I", header, 0x10, PARTITION_TABLE_STRIDE)  # 0xAC
    struct.pack_into("<I", header, 0x14, data_start)  # data_start
    struct.pack_into("<I", header, 0x18, 0x67000000)  # timestamp
    # Partition table (entries at 0xAC stride starting at 0x24).
    table = bytearray(table_size)
    payload_blob = bytearray()
    cursor = data_start
    for i, (variant_name, payload) in enumerate(partitions):
        entry = bytearray(PARTITION_TABLE_STRIDE)
        # byte 0 length +0x04: Filename (64 B, null-padded)
        fname = f"{variant_name}.bin".encode("ascii")[:64]
        entry[0] = len(fname)
        entry[0x04 : 0x04 + len(fname)] = fname
        # +0x64: VariantName (32 B, null-padded)
        name_bytes = variant_name.encode("ascii")[:32]
        entry[0x64 : 0x64 + len(name_bytes)] = name_bytes
        # +0x84: HWVersion
        hw = b"Antminer S19j Pro"
        entry[0x84 : 0x84 + len(hw)] = hw
        # +0xA4: BMUOffset (LE u32)
        struct.pack_into("<I", entry, 0xA4, cursor)
        # +0xA8: PartSize (LE u32)
        struct.pack_into("<I", entry, 0xA8, len(payload))
        table[i * PARTITION_TABLE_STRIDE : (i + 1) * PARTITION_TABLE_STRIDE] = entry
        payload_blob.extend(payload)
        cursor += len(payload)

    # Assemble: header + table + zero-fill to data_start + payloads.
    blob = bytearray()
    blob.extend(header)
    blob.extend(b"\x00" * (PARTITION_TABLE_OFFSET - len(blob)))
    blob.extend(table)
    blob.extend(b"\x00" * (data_start - len(blob)))
    blob.extend(payload_blob)
    return bytes(blob)


def _build_2601_payload(algorithm_flags: int = 0x0000FE01, body_len: int = 64) -> bytes:
    """Build a synthetic 0x2601 signed-partition payload.

    Layout per parser.BmuSignedHeader.from_bytes + dev-kit §4.4:
      [0x00] magic 0x2601 BE  (2 B)
      [0x02] AES IV/Nonce      (8 B)
      [0x0A] algorithm_flags   (4 B LE)
      [0x0E] reserved zeros    (8 B)
      [0x16] trailer marker    (2 B LE = 0xC301 = 0x01C3 BE)
      [0x18] PEM RSA-2048      (~452 B, terminated by END marker)
      [N]    encrypted body    (body_len bytes)
    """
    head = bytearray()
    head.extend(struct.pack(">H", SIGNED_PARTITION_MAGIC))  # 0x2601 BE
    head.extend(b"\x8b\x73\xfe\x69\x5d\x7c\x3b\x88")  # AES IV (8 B)
    head.extend(struct.pack("<I", algorithm_flags))  # alg flags LE
    head.extend(b"\x00" * 8)  # reserved
    head.extend(struct.pack("<H", 0xC301))  # trailer marker
    # Synthetic PEM block (parser only requires marker presence).
    pem = (
        b"-----BEGIN PUBLIC KEY-----\n"
        b"MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsynthetic_test_key\n"
        b"-----END PUBLIC KEY-----\n"
    )
    head.extend(pem)
    # Pad PEM region out so the header occupies the full 476 B before body.
    pad_needed = 476 - len(head)
    if pad_needed > 0:
        head.extend(b"\x00" * pad_needed)
    elif pad_needed < 0:
        head = head[:476]
    head.extend(b"\xaa" * body_len)  # encrypted body placeholder
    return bytes(head)


def test_bmu_partition_stride_is_0xAC(tmp_path):
    """Errata 1 (RE3): partition table stride is 0xAC (172 B), NOT 128 B.

    Build a 3-partition BMU with entries placed at 0xAC stride and
    confirm the parser walks them correctly. If the parser were still
    using a 128-byte stride it would land mid-record on entry 1+ and
    fail to recover the variant names.
    """
    payload_a = _build_2601_payload(algorithm_flags=0x0000FE01)
    payload_b = _build_2601_payload(algorithm_flags=0x00000201)
    payload_c = _build_2601_payload(algorithm_flags=0x0000F601)

    blob = _build_synthetic_bmu(
        [
            ("zynq7007_BHB42XXX", payload_a),
            ("AMLCtrl_BHB42XXX", payload_b),
            ("BBCtrl_BHB42XXX", payload_c),
        ]
    )
    fixture = tmp_path / "stride.bmu"
    fixture.write_bytes(blob)

    # The stride constant itself must be 0xAC (cheap regression guard).
    assert PARTITION_TABLE_STRIDE == 0xAC

    container = parse_bmu(fixture)
    fixture.unlink()
    assert parse_bmu(fixture, snapshot=blob) == container
    assert container.header.part_count == 3
    assert [p.variant_name for p in container.partitions] == [
        "zynq7007_BHB42XXX",
        "AMLCtrl_BHB42XXX",
        "BBCtrl_BHB42XXX",
    ]
    assert [p.filename for p in container.partitions] == [
        "zynq7007_BHB42XXX.bin",
        "AMLCtrl_BHB42XXX.bin",
        "BBCtrl_BHB42XXX.bin",
    ]
    # bmu_offsets must be monotonically increasing past data_start.
    offsets = [p.bmu_offset for p in container.partitions]
    assert offsets[0] == 0x4000
    assert offsets[1] > offsets[0]
    assert offsets[2] > offsets[1]
    # Each partition's payload starts with the 0x2601 magic.
    assert all(p.is_signed for p in container.partitions)


def test_bmu_descriptor_uses_declared_64_byte_filename_field(tmp_path):
    """Filenames longer than 32 bytes must not be truncated or shifted."""
    long_variant = "AMLCtrl_" + "X" * 36
    blob = _build_synthetic_bmu([(long_variant, _build_2601_payload())])
    fixture = tmp_path / "long-filename.bmu"
    fixture.write_bytes(blob)

    partition = parse_bmu(fixture).partitions[0]
    assert partition.filename == f"{long_variant}.bin"
    assert len(partition.filename.encode("utf-8")) > 32


def test_bmu_descriptor_rejects_filename_length_above_field(tmp_path):
    blob = bytearray(_build_synthetic_bmu([("AMLCtrl", _build_2601_payload())]))
    blob[PARTITION_TABLE_OFFSET] = 65
    fixture = tmp_path / "bad-filename-length.bmu"
    fixture.write_bytes(blob)

    with pytest.raises(ValueError, match="filename length 65 exceeds 64"):
        parse_bmu(fixture)


def test_bmu_rejects_header_or_table_geometry_outside_file(tmp_path):
    bad_header = bytearray(64)
    struct.pack_into("<I", bad_header, 0x00, BMU_MAGIC)
    struct.pack_into("<I", bad_header, 0x08, 0x1000)
    header_fixture = tmp_path / "bad-header-len.bmu"
    header_fixture.write_bytes(bad_header)
    with pytest.raises(ValueError, match="header_len 4096 exceeds file size 64"):
        parse_bmu(header_fixture)

    bad_stride = bytearray(_build_synthetic_bmu([("AMLCtrl", _build_2601_payload())]))
    struct.pack_into("<I", bad_stride, 0x10, 0x80)
    stride_fixture = tmp_path / "bad-stride.bmu"
    stride_fixture.write_bytes(bad_stride)
    with pytest.raises(ValueError, match="partition stride 128 does not equal 172"):
        parse_bmu(stride_fixture)

    bad_data_start = bytearray(_build_synthetic_bmu([("AMLCtrl", _build_2601_payload())]))
    struct.pack_into(
        "<I",
        bad_data_start,
        0x14,
        PARTITION_TABLE_OFFSET + PARTITION_TABLE_STRIDE - 1,
    )
    data_fixture = tmp_path / "bad-data-start.bmu"
    data_fixture.write_bytes(bad_data_start)
    with pytest.raises(ValueError, match="does not follow table end"):
        parse_bmu(data_fixture)


def test_bmu_rejects_partition_ranges_outside_data_or_overlapping(tmp_path):
    payload = _build_2601_payload()
    before_data = bytearray(_build_synthetic_bmu([("AMLCtrl", payload)]))
    struct.pack_into("<I", before_data, PARTITION_TABLE_OFFSET + 0xA4, 0x4000 - 1)
    before_fixture = tmp_path / "partition-before-data.bmu"
    before_fixture.write_bytes(before_data)
    with pytest.raises(ValueError, match="outside data region"):
        parse_bmu(before_fixture)

    past_end = bytearray(_build_synthetic_bmu([("AMLCtrl", payload)]))
    struct.pack_into("<I", past_end, PARTITION_TABLE_OFFSET + 0xA8, len(past_end))
    end_fixture = tmp_path / "partition-past-end.bmu"
    end_fixture.write_bytes(past_end)
    with pytest.raises(ValueError, match="outside data region"):
        parse_bmu(end_fixture)

    overlapping = bytearray(_build_synthetic_bmu([("AMLCtrl", payload), ("CVCtrl", payload)]))
    first_offset = struct.unpack_from("<I", overlapping, PARTITION_TABLE_OFFSET + 0xA4)[0]
    struct.pack_into(
        "<I",
        overlapping,
        PARTITION_TABLE_OFFSET + PARTITION_TABLE_STRIDE + 0xA4,
        first_offset,
    )
    overlap_fixture = tmp_path / "overlapping-partitions.bmu"
    overlap_fixture.write_bytes(overlapping)
    with pytest.raises(ValueError, match="partitions 0 and 1 overlap"):
        parse_bmu(overlap_fixture)


def test_bmu_cvctrl_partition_has_0x2601_header(tmp_path):
    """Errata 2 (RE3): CVCtrl partitions DO carry the 0x2601 signed
    partition header. The original W10 dev-kit doc claimed they didn't.
    """
    cv_payload = _build_2601_payload(algorithm_flags=0x12345678)
    blob = _build_synthetic_bmu([("CVCtrl_BHB42XXX", cv_payload)])
    fixture = tmp_path / "cvctrl.bmu"
    fixture.write_bytes(blob)

    container = parse_bmu(fixture)
    assert len(container.partitions) == 1
    cv = container.partitions[0]
    assert cv.variant_name == "CVCtrl_BHB42XXX"
    # The whole point of the RE3 erratum 2: CVCtrl IS signed.
    assert cv.is_signed is True, "RE3 errata_corrections.md erratum 2: CVCtrl carries 0x2601 header"
    assert cv.signed_header is not None
    assert cv.signed_header.magic == SIGNED_PARTITION_MAGIC
    assert cv.signed_header.algorithm_flags == 0x12345678
    assert len(cv.signed_header.aes_iv) == 8
    assert cv.signed_header.aes_iv != b"\x00" * 8
    assert b"-----BEGIN PUBLIC KEY-----" in cv.signed_header.embedded_pubkey_pem
