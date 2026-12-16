# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
import hashlib
import os
from pathlib import Path
import struct

import pytest

from dcent_toolbox.core.zynq_boot_image import (
    ZYNQ_BOOT_HEADER_VERSION,
    ZYNQ_IDENTIFICATION_WORD,
    ZYNQ_IMAGE_HEADER_TABLE_VERSION,
    ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES,
    ZYNQ_WIDTH_DETECTION_WORD,
    ZynqBootImageError,
    ZynqBootImageLimits,
    analyze_zynq_boot_image,
)
from dcent_toolbox.core.zynq_boot_signatures import verify_zynq_boot_signatures


_WORKSPACE_ROOT = Path(__file__).resolve().parents[3]

_HELD_BOOT_IMAGES = (
    (
        "research/extractions/antminer-stock/s9/"
        "autofreq-201907311618-user-Update2UBI-sig/fw_extracted/xilinx/BOOT.bin",
        2_559_872,
        "112dce2e35662fb7423f711b216f3ed23d603a5de6bb633d755517c5e072bf38",
        "Zynq7010_BTC.elf",
        0,
    ),
    (
        "research/extractions/antminer-stock/s9/bos-2017-05-03/xilinx/BOOT.bin",
        2_559_872,
        "8d595fee76e56da21e8b01200b8e01ae059757a65207633845bceded501909ec",
        "Zynq7010.elf",
        0,
    ),
    (
        "research/extractions/antminer-stock/s9i/sd-recovery-stock/BOOT.bin",
        2_559_264,
        "4004015bba6ff3d64c7626d3be2e24bf4486fe4bad1261be7b880ca6ef693e1c",
        "Zynq7010.elf",
        0,
    ),
    (
        "research/extractions/antminer-stock/t17e/unknown-sd/SD_T17e/BOOT.bin",
        2_751_032,
        "1bb18abbecbd45c33f81a9d5d3175b7f723d3fa87fb5d18a79462680e8c486bf",
        "Zynq7000_BTC.elf",
        0,
    ),
    (
        "research/extractions/antminer-stock/t17/unknown-any/T17_SD/bin/BOOT.bin",
        2_735_664,
        "6aaab55cf376aa32c58c0a03ac3ae974cc42582ba006288bec5f76a34d077b91",
        "boot_make.elf",
        0,
    ),
    (
        "research/extractions/antminer-stock/t17e/unknown-sd/SD_T17e/bin/BOOT.bin",
        2_735_664,
        "8ddf0498b19949fcf52cb186c5e31dfb27c06e410817c9193424a44604736648",
        "bm1396.elf",
        0,
    ),
    (
        "research/extractions/re-armada/S9D-xilinx-vnish-3.9.0/fw/xilinx/BOOT.bin",
        2_559_872,
        "4de34ed8e4b1a81b00af22648cee855cd7dde000e0c14ccab2d3f9dd0217bb81",
        "Zynq7010_BTC.elf",
        0,
    ),
    (
        "research/extractions/vnish-farm/s9/sd-vnish-3.9.0-original/BOOT.bin",
        2_559_256,
        "34df6623c43aceed08e5541ef5d3e4c062c92efbf0317b966e218eb91ff0c315",
        "Zynq7010.elf",
        0,
    ),
    (
        "research/extractions/vnish-farm/t9plus/sd-vnish-3.9.0-original/bin/BOOT.bin",
        2_559_872,
        "fcc08aa48b62549a2ec4db5fe29783bbd9d5a2ac14d3d0322887a06917802b01",
        "Zynq7010_BTC.elf",
        0,
    ),
    # Four identities admitted 2026-10-13 (test-debt lane, wave 11) from the
    # 2026-09-01 asicminingsupplies acquisition batch (recorded in-repo by the
    # wave-10 ledger 217f1c773 and wave-11 corpus verdicts 3bdb69f1a; also
    # e6b85d66 gained two further path copies from the 2026-09-13 mskminers
    # batch, bd73b7e0a). Each parses as a checksum-valid plaintext Zynq
    # Bootgen image with the admitted table geometry, so the census sentinel
    # correctly refused to leave them unpinned. Admission here is evidence
    # classification only: every authority flag stays False and certificates
    # stay present-not-cryptographically-verified.
    (
        "research/extractions/asicminingsupplies/s11-all-20190801/fw/7007/BOOT.bin",
        2_752_048,
        "e7353cb4a4b06434f3fc36b203fb0c794c54dc70491d319c23b0df3bfdaab222",
        "Zynq7000_BTC.elf",
        0,
    ),
    (
        "research/extractions/asicminingsupplies/s15-om-20191213/fw/BOOT.bin",
        2_735_664,
        "e6b85d66e226856203588794afb56da458716129852848c2c6069cb0ba84ab32",
        "bm1391_bsp.elf",
        0,
    ),
    (
        "research/extractions/asicminingsupplies/s21-hydro-20240519/components/BOOT.bin",
        2_788_480,
        "e1d25505e66e2c5c153749776a2fe3e67e13fda9eacb74b319f8820f6a122d94",
        "Zynq7007_miner.elf",
        4,
    ),
    (
        "research/extractions/asicminingsupplies/s9-hydro-xilinx-20190920/fw/xilinx/BOOT.bin",
        2_559_872,
        "331223be286eb5e12211116095bc54343ec4036d5fe665861cd21b239c6e6254",
        "Zynq7010_T9_plus_water_cool.elf",
        0,
    ),
    (
        "research/repos/HashSource/Antminer-Firmware-Internals/"
        "Antminer_S19_Pro_Hydro_Unpack/BOOT.bin",
        2_788_160,
        "d48645b3a7e6c04b0dcb5049ff8c920abd480bbfe48f100927389d1032839498",
        "Zynq7007_miner.elf",
        4,
    ),
    (
        "research/repos/HashSource/Antminer-Firmware-Internals/"
        "Antminer_S19_Pro_zynq7007_BHB42XXX/BOOT.bin",
        2_788_544,
        "5938dad3f8e7a2f8a0ca70b7d9b0497ca7ba7f0ff22033e27be33d6b986032c8",
        "Zynq7007_miner.elf",
        4,
    ),
)


def _inverse_checksum(words: list[int]) -> int:
    return (~sum(words)) & 0xFFFFFFFF


def _encoded_name(name: bytes) -> bytes:
    decoded = (name + b"\x00").ljust((len(name) + 4) // 4 * 4, b"\x00")
    return b"".join(decoded[index : index + 4][::-1] for index in range(0, len(decoded), 4))


def _synthetic_boot_image(*, signed: bool = False, canonical_count: bool = False) -> bytes:
    image_header_table_offset = 0x100
    image_header_offset = 0x140
    partition_header_offset = 0x180
    table_end = 0x200
    payload = b"synthetic-fsbl!".ljust(16, b"\x00")
    certificate_gap_bytes = 16 if signed else 0

    if signed:
        header_auth_offset = 0x240
        source_offset = header_auth_offset + ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES
        partition_auth_offset = source_offset + len(payload) + certificate_gap_bytes
        total_partition_length = (
            len(payload) + certificate_gap_bytes + ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES
        )
    else:
        header_auth_offset = 0
        source_offset = table_end
        partition_auth_offset = 0
        total_partition_length = len(payload)

    image = bytearray([0xFF]) * (source_offset + total_partition_length)
    boot_words = [0] * 40
    boot_words[:8] = [0xEAFFFFFE] * 8
    boot_words[8] = ZYNQ_WIDTH_DETECTION_WORD
    boot_words[9] = ZYNQ_IDENTIFICATION_WORD
    boot_words[10] = 0
    boot_words[11] = ZYNQ_BOOT_HEADER_VERSION
    boot_words[12] = source_offset
    boot_words[13] = len(payload)
    boot_words[14] = 0
    boot_words[15] = 0
    boot_words[16] = len(payload)
    boot_words[17] = 1
    boot_words[18] = _inverse_checksum(boot_words[8:18])
    boot_words[38] = image_header_table_offset
    boot_words[39] = partition_header_offset
    struct.pack_into("<40I", image, 0, *boot_words)

    iht_words = [
        ZYNQ_IMAGE_HEADER_TABLE_VERSION,
        1,
        partition_header_offset // 4,
        image_header_offset // 4,
        header_auth_offset // 4,
        *([0xFFFFFFFF] * 11),
    ]
    struct.pack_into("<16I", image, image_header_table_offset, *iht_words)

    name = b"synthetic.elf"
    image_header = bytearray([0xFF]) * 64
    data_section_count = 1 if canonical_count else 0
    name_length_or_legacy_count = len(name) if canonical_count else 1
    struct.pack_into(
        "<4I",
        image_header,
        0,
        0,
        partition_header_offset // 4,
        data_section_count,
        name_length_or_legacy_count,
    )
    encoded_name = _encoded_name(name)
    image_header[16 : 16 + len(encoded_name)] = encoded_name
    image[image_header_offset:partition_header_offset] = image_header

    attributes = 0x8010 if signed else 0x10
    partition_words = [
        len(payload) // 4,
        len(payload) // 4,
        total_partition_length // 4,
        0,
        0,
        source_offset // 4,
        attributes,
        1,
        0,
        image_header_offset // 4,
        partition_auth_offset // 4,
        0,
        0,
        0,
        0,
        0,
    ]
    partition_words[15] = _inverse_checksum(partition_words[:15])
    struct.pack_into("<16I", image, partition_header_offset, *partition_words)
    struct.pack_into("<16I", image, partition_header_offset + 64, *([0] * 15), 0xFFFFFFFF)

    if signed:
        header_cert = bytes((index * 17 + 3) & 0xFF for index in range(1728))
        partition_cert = bytes((index * 29 + 5) & 0xFF for index in range(1728))
        image[header_auth_offset:source_offset] = header_cert
        image[source_offset : source_offset + len(payload)] = payload
        image[partition_auth_offset : partition_auth_offset + 1728] = partition_cert
    else:
        image[source_offset : source_offset + len(payload)] = payload
    return bytes(image)


def _rechecksum_boot(image: bytearray) -> None:
    words = list(struct.unpack_from("<40I", image, 0))
    words[18] = _inverse_checksum(words[8:18])
    struct.pack_into("<I", image, 0x48, words[18])


def _rechecksum_partition(image: bytearray, offset: int = 0x180) -> None:
    words = list(struct.unpack_from("<16I", image, offset))
    words[15] = _inverse_checksum(words[:15])
    struct.pack_into("<I", image, offset + 0x3C, words[15])


def _case_insensitive_boot_bin_candidates() -> tuple[Path, ...]:
    """Walk regular files without following held extraction symlinks/junctions."""

    root = _WORKSPACE_ROOT / "knowledge-base"
    pending = [root]
    candidates: list[Path] = []
    while pending:
        directory = pending.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = tuple(iterator)
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
                elif entry.name.casefold() == "boot.bin" and entry.is_file(follow_symlinks=False):
                    candidates.append(Path(entry.path))
            except OSError:
                continue
    return tuple(sorted(candidates, key=lambda path: path.as_posix().casefold()))


@pytest.mark.parametrize("canonical_count", [False, True])
@pytest.mark.parametrize("signed", [False, True])
def test_synthetic_positive_controls_are_bounded_and_non_authorizing(
    canonical_count: bool,
    signed: bool,
) -> None:
    snapshot = _synthetic_boot_image(signed=signed, canonical_count=canonical_count)
    evidence = analyze_zynq_boot_image(snapshot)

    assert evidence.image_sha256 == hashlib.sha256(snapshot).hexdigest()
    assert evidence.image_count == evidence.partition_count == 1
    assert evidence.images[0].observed_name == "synthetic.elf"
    assert evidence.images[0].partition_count_encoding == (
        "data-section-count" if canonical_count else "legacy-name-length-field"
    )
    assert evidence.partition_header_checksum_verified_count == 1
    assert evidence.authentication_certificate_present_count == (2 if signed else 0)
    assert evidence.signature_cryptographically_verified_count == 0
    assert not evidence.authenticated
    assert not evidence.trust_anchor_admitted
    authority_fields = {
        "boot_authority",
        "device_io",
        "extraction_authority",
        "install_authority",
        "materialization_authority",
        "network_io",
        "payload_substitution_authority",
        "recovery_authority",
        "runtime_authority",
        "write_authority",
    }
    document = evidence.to_dict()
    assert all(document[field] is False for field in authority_fields)
    assert asdict(evidence) == document


@pytest.mark.parametrize("wrapper", [bytearray, memoryview])
def test_requires_one_immutable_snapshot(wrapper: object) -> None:
    with pytest.raises(ZynqBootImageError, match="immutable bytes"):
        analyze_zynq_boot_image(wrapper(_synthetic_boot_image()))  # type: ignore[operator]


def test_global_and_table_walk_bounds_fail_closed() -> None:
    snapshot = _synthetic_boot_image()
    with pytest.raises(ZynqBootImageError, match="bounded total-size"):
        analyze_zynq_boot_image(
            snapshot,
            limits=ZynqBootImageLimits(max_total_bytes=len(snapshot) - 1),
        )
    with pytest.raises(ZynqBootImageError, match="positive integers"):
        analyze_zynq_boot_image(snapshot, limits=ZynqBootImageLimits(max_images=0))
    with pytest.raises(ZynqBootImageError, match="format maximum"):
        analyze_zynq_boot_image(snapshot, limits=ZynqBootImageLimits(max_partitions=15))
    with pytest.raises(ZynqBootImageError, match="must use ZynqBootImageLimits"):
        analyze_zynq_boot_image(snapshot, limits=None)  # type: ignore[arg-type]

    hostile = bytearray(snapshot)
    struct.pack_into("<I", hostile, 0x104, 15)
    with pytest.raises(ZynqBootImageError, match="partition count"):
        analyze_zynq_boot_image(bytes(hostile))


def test_boot_header_magic_encryption_checksum_and_offset_drift_refuse() -> None:
    for offset, message in (
        (0, "boot-vector"),
        (0x20, "width-detection"),
        (0x24, "identification"),
        (0x48, "checksum"),
    ):
        broken = bytearray(_synthetic_boot_image())
        broken[offset] ^= 1
        with pytest.raises(ZynqBootImageError, match=message):
            analyze_zynq_boot_image(bytes(broken))

    encrypted = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", encrypted, 0x28, 0xA5C3C5A3)
    _rechecksum_boot(encrypted)
    with pytest.raises(ZynqBootImageError, match="encrypted"):
        analyze_zynq_boot_image(bytes(encrypted))

    hostile_offset = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", hostile_offset, 0x9C, 0xFFFFFFFC)
    with pytest.raises(ZynqBootImageError, match="partition-header table|pointers"):
        analyze_zynq_boot_image(bytes(hostile_offset))


def test_image_header_chain_name_and_count_drift_refuse() -> None:
    cycle = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", cycle, 0x140, 0x140 // 4)
    with pytest.raises(ZynqBootImageError, match="extent|cycle"):
        analyze_zynq_boot_image(bytes(cycle))

    non_ascii = bytearray(_synthetic_boot_image())
    non_ascii[0x153] = 0xFF
    with pytest.raises(ZynqBootImageError, match="not ASCII"):
        analyze_zynq_boot_image(bytes(non_ascii))

    count_mismatch = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", count_mismatch, 0x14C, 2)
    with pytest.raises(ZynqBootImageError, match="counts|partition count"):
        analyze_zynq_boot_image(bytes(count_mismatch))

    reserved = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", reserved, 0x114, 0)
    with pytest.raises(ZynqBootImageError, match="reserved words"):
        analyze_zynq_boot_image(bytes(reserved))


@pytest.mark.parametrize(
    ("field_offset", "value", "message"),
    (
        (0x18, 0x40010, "unknown attribute"),
        (0x18, 0x1010, "payload checksums"),
        (0x24, 0, "back-reference"),
        (0x2C, 1, "reserved words"),
    ),
)
def test_partition_attribute_backreference_and_reserved_drift_refuse(
    field_offset: int,
    value: int,
    message: str,
) -> None:
    broken = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", broken, 0x180 + field_offset, value)
    _rechecksum_partition(broken)
    with pytest.raises(ZynqBootImageError, match=message):
        analyze_zynq_boot_image(bytes(broken))


def test_partition_checksum_extent_terminator_and_padding_drift_refuse() -> None:
    checksum = bytearray(_synthetic_boot_image())
    checksum[0x1BC] ^= 1
    with pytest.raises(ZynqBootImageError, match="partition-header checksum"):
        analyze_zynq_boot_image(bytes(checksum))

    extent = bytearray(_synthetic_boot_image())
    struct.pack_into("<I", extent, 0x188, 0xFFFFFFFF)
    _rechecksum_partition(extent)
    with pytest.raises(ZynqBootImageError, match="outside the immutable snapshot"):
        analyze_zynq_boot_image(bytes(extent))

    terminator = bytearray(_synthetic_boot_image())
    terminator[0x1C0] = 1
    with pytest.raises(ZynqBootImageError, match="terminator"):
        analyze_zynq_boot_image(bytes(terminator))

    padding = bytearray(_synthetic_boot_image(signed=True))
    padding[0x200] = 0
    with pytest.raises(ZynqBootImageError, match="table padding"):
        analyze_zynq_boot_image(bytes(padding))

    with pytest.raises(ZynqBootImageError, match="final partition extent"):
        analyze_zynq_boot_image(_synthetic_boot_image() + b"\xff")


def test_authentication_declarations_and_certificate_extents_never_imply_trust() -> None:
    signed = analyze_zynq_boot_image(_synthetic_boot_image(signed=True))
    assert signed.image_header_table.header_authentication_status.startswith("present-")
    assert signed.partitions[0].authentication_status.startswith("present-")
    assert signed.partitions[0].authentication_certificate_size == 1728
    assert not signed.partitions[0].signature_cryptographically_verified

    broken = bytearray(_synthetic_boot_image(signed=True))
    struct.pack_into("<I", broken, 0x180 + 0x28, 0x91C // 4)
    _rechecksum_partition(broken)
    with pytest.raises(ZynqBootImageError, match="auth-certificate extent"):
        analyze_zynq_boot_image(bytes(broken))


def test_authenticated_payload_to_certificate_padding_drift_refuses_synthetic_and_held() -> None:
    synthetic = bytearray(_synthetic_boot_image(signed=True))
    synthetic_evidence = analyze_zynq_boot_image(bytes(synthetic))
    synthetic_partition = synthetic_evidence.partitions[0]
    synthetic_payload_end = (
        synthetic_partition.data_offset + synthetic_partition.encrypted_length_bytes
    )
    assert synthetic_partition.authentication_certificate_offset is not None
    assert synthetic_payload_end < synthetic_partition.authentication_certificate_offset
    assert synthetic[synthetic_payload_end] == 0xFF
    synthetic[synthetic_payload_end] = 0
    with pytest.raises(ZynqBootImageError, match="payload-to-auth-certificate padding"):
        analyze_zynq_boot_image(bytes(synthetic))

    held_path = _WORKSPACE_ROOT / _HELD_BOOT_IMAGES[-1][0]
    if not held_path.is_file():
        pytest.skip("exact held authenticated Zynq BOOT.bin absent")
    held = bytearray(held_path.read_bytes())
    held_evidence = analyze_zynq_boot_image(bytes(held))
    held_partition = held_evidence.partitions[0]
    held_payload_end = held_partition.data_offset + held_partition.encrypted_length_bytes
    assert held_partition.authentication_certificate_offset is not None
    assert held_payload_end < held_partition.authentication_certificate_offset
    assert held[held_payload_end] == 0xFF
    held[held_payload_end] = 0
    with pytest.raises(ZynqBootImageError, match="payload-to-auth-certificate padding"):
        analyze_zynq_boot_image(bytes(held))


@pytest.mark.parametrize(
    ("relative_path", "size_bytes", "sha256", "first_name", "certificate_count"),
    _HELD_BOOT_IMAGES,
)
def test_all_exact_held_plaintext_identities_are_positive_controls(
    relative_path: str,
    size_bytes: int,
    sha256: str,
    first_name: str,
    certificate_count: int,
) -> None:
    path = _WORKSPACE_ROOT / relative_path
    if not path.is_file():
        pytest.skip(f"exact held Zynq BOOT.bin absent: {relative_path}")
    snapshot = path.read_bytes()
    assert len(snapshot) == size_bytes
    assert hashlib.sha256(snapshot).hexdigest() == sha256

    evidence = analyze_zynq_boot_image(snapshot)
    assert evidence.image_size == size_bytes
    assert evidence.image_sha256 == sha256
    assert evidence.boot_header.source_offset == 0x1700
    assert evidence.boot_header.image_header_table_offset == 0x8C0
    assert evidence.boot_header.partition_header_table_offset == 0xC80
    assert evidence.image_header_table.first_image_header_offset == 0x900
    assert evidence.image_count == 3
    assert evidence.partition_count == 3
    assert evidence.partition_header_checksum_verified_count == 3
    assert [image.observed_name for image in evidence.images][0] == first_name
    assert evidence.images[-1].observed_name == "u-boot.elf"
    assert evidence.authentication_certificate_present_count == certificate_count
    assert evidence.signature_cryptographically_verified_count == 0
    assert not evidence.authenticated
    assert not evidence.trust_anchor_admitted
    last = evidence.partitions[-1]
    assert last.data_offset + last.total_length_bytes == size_bytes


def test_exhaustive_current_held_census_admits_only_the_exact_pinned_identity_set() -> None:
    knowledge_base = _WORKSPACE_ROOT / "knowledge-base"
    if not knowledge_base.is_dir():
        pytest.skip("workspace held corpus absent")

    identity_paths: dict[tuple[int, str], list[Path]] = {}
    identity_payloads: dict[tuple[int, str], bytes] = {}
    readable_path_count = 0
    for path in _case_insensitive_boot_bin_candidates():
        try:
            payload = path.read_bytes()
        except OSError:
            continue
        readable_path_count += 1
        identity = (len(payload), hashlib.sha256(payload).hexdigest())
        identity_paths.setdefault(identity, []).append(path)
        identity_payloads.setdefault(identity, payload)

    admitted_identities = {
        (size_bytes, sha256) for _, size_bytes, sha256, _, _ in _HELD_BOOT_IMAGES
    }
    current_identities = set(identity_paths)
    refused_identities = current_identities - admitted_identities

    # Census repin 2026-10-13 (test-debt lane, wave 11): the held corpus grew
    # after the 2026-08-11 pin (5feeaf726) through three acquisition batches
    # recorded in-repo -- vnish-new-wave-2026-08-20 (15235acbf),
    # extractions/asicminingsupplies 2026-09-01 (wave-10 ledger 217f1c773 and
    # wave-11 corpus verdicts 3bdb69f1a), and extractions/mskminers 2026-09-13
    # (bd73b7e0a). Four of the new identities are checksum-valid plaintext
    # Bootgen images with the admitted geometry and are now pinned as admitted
    # (see _HELD_BOOT_IMAGES); the rest only add refused identities and
    # duplicate paths of already-admitted images.
    # The 2026-11-06 S21+ Hydro acquisition adds its single gzip CVCtrl
    # component. That artifact has a BOOT.bin name and a different format.
    assert readable_path_count == 165
    assert len(current_identities) == 61
    assert admitted_identities <= current_identities
    assert len(admitted_identities) == 15
    assert len(refused_identities) == 46
    assert sum(len(identity_paths[item]) for item in admitted_identities) == 114
    assert sum(len(identity_paths[item]) for item in refused_identities) == 51
    assert Counter(size for size, _ in refused_identities) == Counter(
        {
            49_152: 8,
            81_920: 29,
            397_800: 2,
            7_896_208: 1,
            8_014_774: 1,
            8_027_028: 1,
            8_034_059: 1,
            8_048_683: 1,
            8_052_604: 1,
            8_064_637: 1,
        }
    )
    assert Counter(
        size
        for identity, paths in identity_paths.items()
        if identity in refused_identities
        for size, _ in [identity]
        for _path in paths
    ) == Counter(
        {
            49_152: 8,
            81_920: 31,
            397_800: 5,
            7_896_208: 1,
            8_014_774: 1,
            8_027_028: 1,
            8_034_059: 1,
            8_048_683: 1,
            8_052_604: 1,
            8_064_637: 1,
        }
    )

    evidence_document = (
        _WORKSPACE_ROOT / "projects/dcent-toolbox/docs/held-zynq-boot-image-evidence.md"
    ).read_text(encoding="utf-8")
    for _size, sha256 in current_identities:
        assert sha256 in evidence_document

    observed_admitted: set[tuple[int, str]] = set()
    for identity, payload in identity_payloads.items():
        if identity in admitted_identities:
            evidence = analyze_zynq_boot_image(payload)
            assert (evidence.image_size, evidence.image_sha256) == identity
            if evidence.authentication_certificate_present_count:
                checked = verify_zynq_boot_signatures(payload)
                assert len(checked["certificates"]) == evidence.authentication_certificate_present_count
                assert not checked["trust_anchor_admitted"]
            observed_admitted.add(identity)
        else:
            with pytest.raises(ZynqBootImageError):
                analyze_zynq_boot_image(payload)
    assert observed_admitted == admitted_identities


def test_exact_wrapped_installer_is_a_negative_control_not_plaintext_bootgen() -> None:
    path = _WORKSPACE_ROOT / (
        "research/extractions/vnish-firmware/sd_s19pro_extracted/BOOT.BIN"
    )
    if not path.is_file():
        pytest.skip("exact held wrapped S19 Pro installer absent")
    snapshot = path.read_bytes()
    assert len(snapshot) == 81_920
    assert hashlib.sha256(snapshot).hexdigest() == (
        "8b6d4f440bcc9bf694217c253997b4f9eecc9e57f429ba1a66d3fc768d399809"
    )
    with pytest.raises(ZynqBootImageError, match="boot-vector|width-detection"):
        analyze_zynq_boot_image(snapshot)
