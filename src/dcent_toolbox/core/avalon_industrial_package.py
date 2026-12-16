# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact host-only admission of the twelve held Avalon industrial AUP packages.

The registry pins every held Canaan Avalon industrial K210 update package in
the D-Central firmware archive: eight A13-A15 era vendor-release ZIPs and four
A12 era packages whose chain of custody is a third-party mirror (repo HEAD
``d140bd0ff8114356c9c052c6a687f93fc33c04bc``), held as deterministic
single-member repack ZIPs.  Each admitted ZIP contains one AUP-v2 member whose
target lists, CRC fields, and K210 payload SHA-256 trailer are
byte-consistent.  These are integrity checks, not authentication: no package
carries an asymmetric signature.  Filenames say things like A15xI/A3197S or
A1246/A3200LC-Plus, but each AUP only declares updater-facing identifiers such
as ``MM4v2_X3_LC`` / ``MM319``/``MM319_OOW`` or ``MM3v2_X2`` /
``MM315``/``MM315_OOW``.  Neither a physical product identity nor an ASIC
identity is inferred from any filename.

Every K210 payload sets ``aes_enable=1`` and remains opaque without a held key
or decryptor.  No writer, partition map, or recovery outcome exists in any
artifact.  This module reads only local regular files and does not extract to
disk, materialize media, invoke the existing Avalon live-upgrade backend,
contact hardware, register a route, or authorize installation.

Two entry points share one fail-closed admission ceiling:

- :func:`analyze_avalon_industrial_package` keeps the original strict API: it
  verifies one pinned evidence target and raises
  :class:`AvalonIndustrialError` on any mismatch.
- :func:`inspect_held_avalon_industrial_package` /
  :func:`inspect_all_held_avalon_industrial_packages` report per-profile state
  without raising on absent or non-matching held files (``absent`` / ``refused``
  / verified states), so a registry sweep cannot break other toolbox paths.

Cross-era structural facts for the full 12-package corpus are documented in
research/avalon/K210_AUP_CROSS_ERA_ANALYSIS.md.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
from typing import Optional
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile, ZipInfo
import zlib

__all__ = [
    "AVALON_A15XI_PACKAGE_PROFILE",
    "AVALON_INDUSTRIAL_EVIDENCE_TARGETS",
    "AVALON_INDUSTRIAL_PACKAGE_REGISTRY",
    "AvalonIndustrialAnalysis",
    "AvalonIndustrialError",
    "AvalonIndustrialMember",
    "analyze_avalon_industrial_package",
    "inspect_all_held_avalon_industrial_packages",
    "inspect_held_avalon_industrial_package",
]


MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_MEMBER_BYTES = 2 * 1024 * 1024
_AUP_MAGIC = b"AUP format" + b"\0" * 6

# Provenance split inside the held corpus: the eight A13-A15 packages arrived
# as vendor-release ZIPs; the four A12 packages are byte-pinned third-party
# mirror redistributions.  Both boundaries carry the never-redistribute rule.
_MIRROR_REPO_HEAD = "d140bd0ff8114356c9c052c6a687f93fc33c04bc"
_VENDOR_PROVENANCE_STATE = "canaan-vendor-release-zip"
_VENDOR_PROVENANCE_DETAIL = (
    "Canaan vendor release zip held in the D-Central firmware archive; "
    "provenance is the vendor distribution chain; authorized RE and "
    "stock-restore evidence on D-Central-operated hardware only; never "
    "redistribute"
)
_MIRROR_PROVENANCE_STATE = (
    "third-party-mirror-asicminingsupplies-repo-head-"
    "d140bd0ff8114356c9c052c6a687f93fc33c04bc-never-redistribute"
)
_MIRROR_PROVENANCE_DETAIL = (
    "third-party mirror github.com/asicminingsupplies/ASIC-Firmware-Repository "
    "Canaan/A12 at repo HEAD d140bd0ff8114356c9c052c6a687f93fc33c04bc (mirror "
    "head date 2025-01-21); held as a deterministic single-member local repack "
    "zip of the mirror download; chain of custody is the mirror, not Canaan; "
    "authorized RE and stock-restore evidence on D-Central-operated hardware "
    "only; never redistribute"
)

_VERIFIED_STATE = (
    "exact-held-avalon-aup-integrity-verified-authentication-install-denied"
)
_ABSENT_STATE = (
    "absent-held-source-not-present-admission-not-attempted-install-denied"
)
_REFUSED_STATE = (
    "refused-held-source-not-exact-integrity-not-verified-authentication-"
    "install-denied"
)
_VERIFIED_INTEGRITY_STATE = (
    "zip-crc-aup-crcs-and-k210-sha256-self-consistent"
)
_VERIFIED_PAYLOAD_STATE = (
    "opaque-aes-enable-1-marker; algorithm-key-plaintext-and-device-fuse-"
    "posture-not-proven-by-held-artifact"
)
_ABSENT_INTEGRITY_STATE = "not-evaluated-held-source-absent"
_ABSENT_PAYLOAD_STATE = "not-evaluated-held-source-absent"
_REFUSED_INTEGRITY_STATE = "held-source-bytes-do-not-match-the-exact-profile-pin"
_REFUSED_PAYLOAD_STATE = "not-evaluated-admission-refused"


class AvalonIndustrialError(ValueError):
    """The exact Avalon host-evidence boundary failed closed."""


@dataclass(frozen=True)
class AvalonIndustrialMember:
    """Exact identity of the single regular ZIP member.

    The optional fields default to the historical single-profile contract
    (one DEFLATED member created by a DOS-flagged zipper with no extra
    fields).  Held vendor ZIPs deviate in places (two are STORED with NTFS
    extra fields; the mirror repacks use Unix mode external attributes and a
    deterministic 1980-01-01 timestamp), so every deviation is pinned
    explicitly in the profile instead of being accepted loosely.
    """

    name: str
    size_bytes: int
    compressed_size_bytes: int
    crc32: int
    sha256: str
    compress_type: int = ZIP_DEFLATED
    create_system: int = 0
    create_version: int = 20
    extract_version: int = 20
    external_attr: int = 32
    internal_attr: int = 0
    extra: bytes = b""
    comment: bytes = b""
    volume: int = 0
    date_time: Optional[tuple] = None


@dataclass(frozen=True)
class _Profile:
    evidence_target: str
    source_relative: str
    source_name: str
    source_size_bytes: int
    source_sha256: str
    member: AvalonIndustrialMember
    firmware_version: str
    hardware_ids: tuple
    software_ids: tuple
    payload_size_bytes: int
    payload_crc32: int
    header_crc32: int
    aes_enable: int
    app_size_bytes: int
    k210_trailer_sha256: str
    first_ciphertext_block_hex: str
    era: str
    product_family: str
    archive_product_label: str
    archive_asic_label: str
    provenance_state: str
    provenance_detail: str


AVALON_A15XI_PACKAGE_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a15xi-aup-24090201",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A15xI-A3197S-LC2409020125462b203d0d8f1-53ce.zip"
    ),
    source_name="A15xI-A3197S-LC2409020125462b203d0d8f1-53ce.zip",
    source_size_bytes=1_084_763,
    source_sha256=("9fa5ad9ce40ca1284462beaeb83ba1459291a47c96d0a8fb018a8f30695ca6b9"),
    member=AvalonIndustrialMember(
        "A15xI-A3197S-LC_24090201_25462b2_03d0d8f (1).aup",
        1_084_301,
        1_084_569,
        0x1E08C429,
        "f48d42c6c8942041735a209e585f6ad85d59c37ba480882ab1f521fcdec7ff75",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=32,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(2024, 9, 24, 20, 52, 14),
    ),
    firmware_version="24090201_25462b2_03d0d8f",
    hardware_ids=("MM4v2_X3_LC",),
    software_ids=("MM319", "MM319_OOW"),
    payload_size_bytes=1_084_101,
    payload_crc32=0x8B6A49C0,
    header_crc32=0x3F204022,
    aes_enable=1,
    app_size_bytes=1_084_064,
    k210_trailer_sha256=("82629c7be0c5b3812917974484942b0edd8c65aea9b1b630d647a86bca6743a6"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a15",
    product_family="A15xI",
    archive_product_label="A15xI liquid-cooled",
    archive_asic_label="A3197S",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A1246_22062202_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1246-aup-22062202",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1246-A3200LC-Plus-Temp75-2HASH_22062202-mirror-repack.zip"
    ),
    source_name="A1246-A3200LC-Plus-Temp75-2HASH_22062202-mirror-repack.zip",
    source_size_bytes=809_324,
    source_sha256=("407cd5f43efb22e55945ea0d2e76fed3bd9773f922a3106d2eaf9a477a4b3993"),
    member=AvalonIndustrialMember(
        "A1246-A3200LC-Plus-P3600W-New-Temp75-2HASH_22062202_be77c30_a769bbf.aup",
        808_909,
        809_084,
        0x49F9A212,
        "6ec22eab5f781cbf646733edca8f1cf99ea0a4aeb9d451ec648384538ad666ac",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=27_525_120,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(1980, 1, 1, 0, 0, 0),
    ),
    firmware_version="22062202_be77c30_a769bbf",
    hardware_ids=("MM3v2_X2",),
    software_ids=("MM315", "MM315_OOW"),
    payload_size_bytes=808_709,
    payload_crc32=0xA2099536,
    header_crc32=0x4720322F,
    aes_enable=1,
    app_size_bytes=808_672,
    k210_trailer_sha256=("ee1f33d71deefe7c182f5ae05a60b9ebac092e1eb29e8a569b2cecfdcabd6dcf"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a12",
    product_family="A1246",
    archive_product_label="A1246 A3200LC-Plus 2HASH",
    archive_asic_label="A3200LC-Plus",
    provenance_state=_MIRROR_PROVENANCE_STATE,
    provenance_detail=_MIRROR_PROVENANCE_DETAIL,
)

_A1246_22011901_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1246-aup-22011901",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1246-A3201-Plus-Temp65_22011901-mirror-repack.zip"
    ),
    source_name="A1246-A3201-Plus-Temp65_22011901-mirror-repack.zip",
    source_size_bytes=801_429,
    source_sha256=("b1819e1728f7970c4614a9cb851ffcd3a0c840e9b4bf5b7e643fca8fe524c416"),
    member=AvalonIndustrialMember(
        "A1246-A3201-Plus-P3600W-New-Temp65_22011901_4ec6bb0_3e42b91.aup",
        801_037,
        801_205,
        0xDC432C7B,
        "16c999607fa2c937e90b06434abf292159e3d1b8ac78b58d57fa2e616bdfffb3",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=27_525_120,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(1980, 1, 1, 0, 0, 0),
    ),
    firmware_version="22011901_4ec6bb0_3e42b91",
    hardware_ids=("MM3v2_X3",),
    software_ids=("MM314", "MM314_OOW"),
    payload_size_bytes=800_837,
    payload_crc32=0x3825AAC,
    header_crc32=0x8F5431F1,
    aes_enable=1,
    app_size_bytes=800_800,
    k210_trailer_sha256=("550fe5bf9311f36d8a8e1399dd68a3da10ed04f8a272f4c8fcac3de698d88587"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a12",
    product_family="A1246",
    archive_product_label="A1246 A3201-Plus",
    archive_asic_label="A3201-Plus",
    provenance_state=_MIRROR_PROVENANCE_STATE,
    provenance_detail=_MIRROR_PROVENANCE_DETAIL,
)

_A1246_22011902_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1246-aup-22011902",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1246-A3201-Plus-Temp70-2HASH_22011902-mirror-repack.zip"
    ),
    source_name="A1246-A3201-Plus-Temp70-2HASH_22011902-mirror-repack.zip",
    source_size_bytes=801_443,
    source_sha256=("5b0ca30a45e4c6574dab6a34624a780bd45d56abe8f8b76165e8ea073e0e19d3"),
    member=AvalonIndustrialMember(
        "A1246-A3201-Plus-P3600W-New-Temp70-2HASH_22011902_4ec6bb0_3e42b91.aup",
        801_037,
        801_207,
        0x199BEB04,
        "20f1679703dc66298acb1776d98a2f15de90d3c215aca9a3265ea0134b84c2ed",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=27_525_120,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(1980, 1, 1, 0, 0, 0),
    ),
    firmware_version="22011902_4ec6bb0_3e42b91",
    hardware_ids=("MM3v2_X2",),
    software_ids=("MM314", "MM314_OOW"),
    payload_size_bytes=800_837,
    payload_crc32=0xC65A9DD3,
    header_crc32=0x730969F9,
    aes_enable=1,
    app_size_bytes=800_800,
    k210_trailer_sha256=("107320db29996f5b7b88d98817180194ebb5cf243d94bb3d9bf973dd3dace43f"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a12",
    product_family="A1246",
    archive_product_label="A1246 A3201-Plus 2HASH",
    archive_asic_label="A3201-Plus",
    provenance_state=_MIRROR_PROVENANCE_STATE,
    provenance_detail=_MIRROR_PROVENANCE_DETAIL,
)

_A1246N_23021601_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1246n-aup-23021601",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1246N-A3200-Plus-Temp75_23021601-mirror-repack.zip"
    ),
    source_name="A1246N-A3200-Plus-Temp75_23021601-mirror-repack.zip",
    source_size_bytes=1_070_448,
    source_sha256=("956f3935426a74539ad07e4901ac99583bcd9d6553ba445340bfa47eb0752aaf"),
    member=AvalonIndustrialMember(
        "A1246N-A3200-Plus-P3600W-New-Temp75_23021601_66620f1_27c9e34.aup",
        1_069_965,
        1_070_222,
        0x01F89951,
        "3157ce909f389985f0e8625b2b5d4bf28eb91f8619285bd08d12b6327d6d90fb",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=27_525_120,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(1980, 1, 1, 0, 0, 0),
    ),
    firmware_version="23021601_66620f1_27c9e34",
    hardware_ids=("MM3v2_X3",),
    software_ids=("MM315", "MM315_OOW"),
    payload_size_bytes=1_069_765,
    payload_crc32=0xB85542F8,
    header_crc32=0x9B03B09C,
    aes_enable=1,
    app_size_bytes=1_069_728,
    k210_trailer_sha256=("8ae09c647ed4ca8d94e63f1f441c5d1e45a89c36954aa5306fa5ef1cab6269d2"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a12",
    product_family="A1246N",
    archive_product_label="A1246N A3200-Plus",
    archive_asic_label="A3200-Plus",
    provenance_state=_MIRROR_PROVENANCE_STATE,
    provenance_detail=_MIRROR_PROVENANCE_DETAIL,
)

_A1346_24041001_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1346-aup-24041001",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1346-A3200C-Plus-Temp752404100108b09550196aba-8719.zip"
    ),
    source_name="A1346-A3200C-Plus-Temp752404100108b09550196aba-8719.zip",
    source_size_bytes=1_082_528,
    source_sha256=("ea4a836f975ea4ed5b1220d89644bc39c4fc704a2f76047c4068e8bfec28b3e6"),
    member=AvalonIndustrialMember(
        "A1346-A3200C-Plus-Temp75_24041001_08b0955_0196aba.aup",
        1_082_061,
        1_082_324,
        0x1A230F55,
        "c35efbce4d9c6dca9637e7575c45bd3b8e81323b6d657552ff7707de0b4c17cc",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=32,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(2024, 10, 28, 16, 56, 44),
    ),
    firmware_version="24041001_08b0955_0196aba",
    hardware_ids=("MM4v1_X3",),
    software_ids=("MM317", "MM317_OOW"),
    payload_size_bytes=1_081_861,
    payload_crc32=0x135502DC,
    header_crc32=0x38DE92BF,
    aes_enable=1,
    app_size_bytes=1_081_824,
    k210_trailer_sha256=("e56594976e9584600805aa458fd5ca8c2d50e2eecfc4306ad226bb708f1e4752"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a13",
    product_family="A1346",
    archive_product_label="A1346 A3200C-Plus",
    archive_asic_label="A3200C-Plus",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A1346N_23052402_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1346n-aup-23052402",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1346N-A3200C-Plus-Temp75230524026d4cd9852772d0-2c4d-77ad.zip"
    ),
    source_name="A1346N-A3200C-Plus-Temp75230524026d4cd9852772d0-2c4d-77ad.zip",
    source_size_bytes=1_081_569,
    source_sha256=("684dc6767f2eff38e2cb2f13d9899b5a0e3376876f0b90d6513e8566387d1e8f"),
    member=AvalonIndustrialMember(
        "A1346N-A3200C-Plus-Temp75_23052402_6d4cd98_52772d0.aup",
        1_081_229,
        1_081_327,
        0x0E43C89D,
        "377c938f59b52244ebabd5d353a6abda1f24b0925493390e3e105bf1744f19b6",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=31,
        extract_version=20,
        external_attr=32,
        internal_attr=0,
        extra=bytes.fromhex(
            "0a0020000000000001001800b6ed77821e8ed9017a213f2943a3da010a373e2943a3da01"
        ),
        comment=b"",
        volume=0,
        date_time=(2023, 5, 24, 17, 2, 46),
    ),
    firmware_version="23052402_6d4cd98_52772d0",
    hardware_ids=("MM3v2_X3",),
    software_ids=("MM317", "MM317_OOW"),
    payload_size_bytes=1_081_029,
    payload_crc32=0x93B2850B,
    header_crc32=0x07AF68AB,
    aes_enable=1,
    app_size_bytes=1_080_992,
    k210_trailer_sha256=("792577ed06f47747247ceb38dae947ba20a1724366232b28ef55b08905cbc92f"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a13",
    product_family="A1346N",
    archive_product_label="A1346N A3200C-Plus",
    archive_asic_label="A3200C-Plus",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A1466HS_24102511_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1466hs-aup-24102511",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1466HS_A14x-A3198S-Temp70_MPO5000_APP_24102511_08b0955_aeae7e2t-d3cc.zip"
    ),
    source_name=(
        "A1466HS_A14x-A3198S-Temp70_MPO5000_APP_24102511_08b0955_aeae7e2t-d3cc.zip"
    ),
    source_size_bytes=1_079_874,
    source_sha256=("ef1d0f9ef82ee8030b62afd42053adf44cdfc4db4f70e1a276f94de956e16f52"),
    member=AvalonIndustrialMember(
        "A1466HS_A14x-A3198S-Temp70_MPO5000_APP_24102511_08b0955_aeae7e2t.aup",
        1_079_373,
        1_079_640,
        0xC738D527,
        "28a4cf22cad7fbc75f4316bc684256c5bd135d71341a4726c92a8f118d89ee70",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=32,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(2024, 11, 26, 13, 0, 10),
    ),
    firmware_version="24102511_08b0955_aeae7e2t",
    hardware_ids=("MM4v1_X3_LC",),
    software_ids=("MM318_X2", "MM318_X2_OOW"),
    payload_size_bytes=1_079_173,
    payload_crc32=0xEA1FE3C3,
    header_crc32=0x93AEBD1D,
    aes_enable=1,
    app_size_bytes=1_079_136,
    k210_trailer_sha256=("2fc96fd2789b66e6e69e7ae10133016441c4486bd4a9cd15d664bdaefac3ddd0"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a14",
    product_family="A1466HS",
    archive_product_label="A1466HS A14x MPO5000 APP",
    archive_asic_label="A3198S",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A14X_24061401_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a14x-aup-24061401",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A14x-A3198S-Temp702406140108b0955841e057-c365.zip"
    ),
    source_name="A14x-A3198S-Temp702406140108b0955841e057-c365.zip",
    source_size_bytes=1_083_761,
    source_sha256=("e69606341ea56a9927b8c929dac13756264de1d75a866c4251997bc96520076d"),
    member=AvalonIndustrialMember(
        "A14x-A3198S-Temp70_24061401_08b0955_841e057.aup",
        1_083_533,
        1_083_533,
        0x897B4357,
        "2a52255858b6046afed527842b1a96ec46c7844cad573d25f174ff6248b9a0bc",
        compress_type=0,
        create_system=0,
        create_version=63,
        extract_version=10,
        external_attr=32,
        internal_attr=0,
        extra=bytes.fromhex(
            "0a0020000000000001001800eb8fa7985bf8da01abfc6dec5bf8da0161606dec5bf8da01"
        ),
        comment=b"",
        volume=0,
        date_time=(2024, 8, 27, 16, 32, 6),
    ),
    firmware_version="24061401_08b0955_841e057",
    hardware_ids=("MM4v1_X3",),
    software_ids=("MM318_X2", "MM318_X2_OOW"),
    payload_size_bytes=1_083_333,
    payload_crc32=0x0A2DBBC1,
    header_crc32=0x3E222488,
    aes_enable=1,
    app_size_bytes=1_083_296,
    k210_trailer_sha256=("0393e634435c60f93e801dabd59a457df32876474836c1f69a31e5c4399f7809"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a14",
    product_family="A14x",
    archive_product_label="A14x",
    archive_asic_label="A3198S",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A14XI_24043002_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a14xi-aup-24043002",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A14xI-A3198S-LC2404300208b0955e9f87ac1-813d.zip"
    ),
    source_name="A14xI-A3198S-LC2404300208b0955e9f87ac1-813d.zip",
    source_size_bytes=1_079_155,
    source_sha256=("a2b49f19a93d294251dc9fa5299d315cdb6631b6d5f74d93896411c5ddaa9ec5"),
    member=AvalonIndustrialMember(
        "A14xI-A3198S-LC_24043002_08b0955_e9f87ac (1).aup",
        1_078_925,
        1_078_925,
        0x019D725B,
        "de68bf38cf27a84c54cbc1364190508dc6a4de1cb28f60aa38ae41e177dae348",
        compress_type=0,
        create_system=0,
        create_version=63,
        extract_version=10,
        external_attr=32,
        internal_attr=0,
        extra=bytes.fromhex(
            "0a002000000000000100180091996aa05bf8da01525c6fec5bf8da0100c06eec5bf8da01"
        ),
        comment=b"",
        volume=0,
        date_time=(2024, 8, 27, 16, 32, 18),
    ),
    firmware_version="24043002_08b0955_e9f87ac",
    hardware_ids=("MM4v1_X3_LC",),
    software_ids=("MM318_X2", "MM318_X2_OOW"),
    payload_size_bytes=1_078_725,
    payload_crc32=0xD53E20B9,
    header_crc32=0x6964CC69,
    aes_enable=1,
    app_size_bytes=1_078_688,
    k210_trailer_sha256=("5f7817bca5e842a8cc16772c08736add8761e41b506e320f9ce3267c241f3f6b"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a14",
    product_family="A14xI",
    archive_product_label="A14xI liquid-cooled",
    archive_asic_label="A3198S",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A1566HS_24071901_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a1566hs-aup-24071901",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A1566HS_A15xI-A3197S-LC_24071901_25462b2_629a6f2t-d625.zip"
    ),
    source_name="A1566HS_A15xI-A3197S-LC_24071901_25462b2_629a6f2t-d625.zip",
    source_size_bytes=1_084_644,
    source_sha256=("9e2b56c43ee05d0f91675b473ebcebcc92b60a883ec6a77f73c7346c19974317"),
    member=AvalonIndustrialMember(
        "A1566HS_A15xI-A3197S-LC_24071901_25462b2_629a6f2t.aup",
        1_084_173,
        1_084_440,
        0xF35BCB78,
        "d3ad130292c04e70eea484e004c406adb3fb1496ea32b48925e197c72759bbe5",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=32,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(2024, 11, 26, 16, 48, 6),
    ),
    firmware_version="24071901_25462b2_629a6f2t",
    hardware_ids=("MM4v2_X3_LC",),
    software_ids=("MM319", "MM319_OOW"),
    payload_size_bytes=1_083_973,
    payload_crc32=0x99991E54,
    header_crc32=0xF1AA82CD,
    aes_enable=1,
    app_size_bytes=1_083_936,
    k210_trailer_sha256=("81997fb06981d4071122bc0a38a857f453c54a62014def1a86f88d77d240e42a"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a15",
    product_family="A1566HS",
    archive_product_label="A1566HS A15xI liquid-cooled",
    archive_asic_label="A3197S",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_A15X_24082801_PROFILE = _Profile(
    evidence_target="held-avalon-industrial-a15x-aup-24082801",
    source_relative=(
        "research/firmware-archive/avalon-industrial/"
        "A15x-A3197S-Temp702408280125462b23a3e74f-93e9.zip"
    ),
    source_name="A15x-A3197S-Temp702408280125462b23a3e74f-93e9.zip",
    source_size_bytes=1_086_676,
    source_sha256=("74f293c9ade16559f79f431a4d367208379fc5a5186c9b0897ec2cdc942a294d"),
    member=AvalonIndustrialMember(
        "A15x-A3197S-Temp70_24082801_25462b2_3a3e74f.aup",
        1_086_221,
        1_086_484,
        0x05988182,
        "201e06a38b32cfe1ff5503b200b994c40a321b02aa94b5b38c96b55874703e47",
        compress_type=ZIP_DEFLATED,
        create_system=0,
        create_version=20,
        extract_version=20,
        external_attr=32,
        internal_attr=0,
        extra=b"",
        comment=b"",
        volume=0,
        date_time=(2024, 9, 20, 22, 30, 4),
    ),
    firmware_version="24082801_25462b2_3a3e74f",
    hardware_ids=("MM4v2_X3",),
    software_ids=("MM319", "MM319_OOW"),
    payload_size_bytes=1_086_021,
    payload_crc32=0x5DBA71F2,
    header_crc32=0x20EF8007,
    aes_enable=1,
    app_size_bytes=1_085_984,
    k210_trailer_sha256=("38b46f8f9eeafb6f5aead2b809832a39cb93d7d1be286ad69c2f50f755370521"),
    first_ciphertext_block_hex="2a1ffede6fef83cb246788b090d2607e",
    era="a15",
    product_family="A15x",
    archive_product_label="A15x",
    archive_asic_label="A3197S",
    provenance_state=_VENDOR_PROVENANCE_STATE,
    provenance_detail=_VENDOR_PROVENANCE_DETAIL,
)

_REGISTRY_ORDER = (
    _A1246_22011901_PROFILE,
    _A1246_22011902_PROFILE,
    _A1246_22062202_PROFILE,
    _A1246N_23021601_PROFILE,
    _A1346N_23052402_PROFILE,
    _A1346_24041001_PROFILE,
    _A14XI_24043002_PROFILE,
    _A14X_24061401_PROFILE,
    _A1466HS_24102511_PROFILE,
    _A1566HS_24071901_PROFILE,
    _A15X_24082801_PROFILE,
    AVALON_A15XI_PACKAGE_PROFILE,
)

AVALON_INDUSTRIAL_PACKAGE_REGISTRY = {
    profile.evidence_target: profile for profile in _REGISTRY_ORDER
}
AVALON_INDUSTRIAL_EVIDENCE_TARGETS = tuple(
    profile.evidence_target for profile in _REGISTRY_ORDER
)


@dataclass(frozen=True)
class AvalonIndustrialAnalysis:
    """Machine-readable proof ceiling for one exact held package.

    In the ``absent`` and ``refused`` states the pinned fact fields describe
    the registry expectation, not bytes observed on disk; only the verified
    state reports observations, and every authority boolean is False in every
    state.
    """

    evidence_target: str
    state: str
    source_path: str
    source_size_bytes: int
    source_sha256: str
    zip_member: AvalonIndustrialMember
    archive_product_label: str
    archive_asic_label: str
    archive_label_state: str
    aup_format_version: int
    aup_header_size_bytes: int
    firmware_version: str
    hardware_ids: tuple
    software_ids: tuple
    updater_target_contract_state: str
    payload_size_bytes: int
    payload_crc32: str
    header_crc32: str
    aes_enable: int
    app_size_bytes: int
    k210_trailer_sha256: str
    first_ciphertext_block_hex: str
    payload_state: str
    integrity_state: str
    authentication_state: str
    writer_semantics_state: str
    recovery_semantics_state: str
    era: str = ""
    provenance_state: str = ""
    provenance_detail: str = ""
    exact_held_package_admitted: bool = False
    package_integrity_verified: bool = False
    package_authenticity_verified: bool = False
    physical_product_identity_proven: bool = False
    asic_identity_proven: bool = False
    package_materialization_authorized: bool = False
    new_toolbox_route_authorized: bool = False
    live_upgrade_authorized: bool = False
    device_write_authorized: bool = False
    persistent_install_authorized: bool = False
    operator_execution_authorized: bool = False
    dcent_payload_substitution_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    dcent_build_target: str = ""
    blockers: tuple = ()


@dataclass(frozen=True)
class _AupEvidence:
    header_size: int
    firmware_version: str
    hardware_ids: tuple
    software_ids: tuple
    payload_size: int
    payload_crc: int
    header_crc: int
    aes_enable: int
    app_size: int
    trailer_sha256: str
    first_ciphertext_block_hex: str


def _workspace_root() -> Path:
    candidates = (Path.cwd(), Path(__file__).resolve(), *Path(__file__).resolve().parents)
    for candidate in candidates:
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            return candidate
    raise AvalonIndustrialError("workspace root containing held evidence was not found")


def _is_reparse_point(path_stat: os.stat_result) -> bool:
    attributes = getattr(path_stat, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(attributes & reparse_flag)


def _same_identity(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev,
        left.st_ino,
        left.st_mode,
        left.st_size,
        left.st_nlink,
    ) == (
        right.st_dev,
        right.st_ino,
        right.st_mode,
        right.st_size,
        right.st_nlink,
    )


def _read_exact_source(source: Path, profile: _Profile) -> bytes:
    if source.name != profile.source_name:
        raise AvalonIndustrialError("source basename does not match the exact profile")
    try:
        before = source.lstat()
    except OSError as exc:
        raise AvalonIndustrialError(f"source is unavailable: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
        raise AvalonIndustrialError("source symlink/reparse point refused")
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise AvalonIndustrialError("source must be one singly-linked regular file")
    if before.st_size != profile.source_size_bytes:
        raise AvalonIndustrialError("source size does not match the exact profile")
    if before.st_size > MAX_SOURCE_BYTES:
        raise AvalonIndustrialError("source exceeds the parser admission ceiling")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise AvalonIndustrialError(f"source open failed closed: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if not _same_identity(before, opened):
            raise AvalonIndustrialError("source identity changed while opening")
        remaining = opened.st_size
        digest = hashlib.sha256()
        chunks: list = []
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise AvalonIndustrialError("source was truncated while reading")
            digest.update(chunk)
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise AvalonIndustrialError("source grew while reading")
        after = os.fstat(descriptor)
        if not _same_identity(opened, after):
            raise AvalonIndustrialError("source identity changed while reading")
        if digest.hexdigest() != profile.source_sha256:
            raise AvalonIndustrialError("source SHA256 does not match the exact profile")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _zip_member_is_exact(info: ZipInfo, contract: AvalonIndustrialMember) -> bool:
    return (
        info.filename == contract.name
        and not info.is_dir()
        and info.file_size == contract.size_bytes
        and info.compress_size == contract.compressed_size_bytes
        and info.CRC == contract.crc32
        and info.flag_bits == 0
        and info.compress_type == contract.compress_type
        and info.create_system == contract.create_system
        and info.create_version == contract.create_version
        and info.extract_version == contract.extract_version
        and info.external_attr == contract.external_attr
        and info.internal_attr == contract.internal_attr
        and info.extra == contract.extra
        and info.comment == contract.comment
        and info.volume == contract.volume
        and (
            contract.date_time is None
            or tuple(info.date_time) == tuple(contract.date_time)
        )
        and info.filename == Path(info.filename).name
    )


def _parse_exact_zip(zip_bytes: bytes, contract: AvalonIndustrialMember) -> bytes:
    """Read one exact regular member in memory; never extracts a ZIP path."""

    if len(zip_bytes) > MAX_SOURCE_BYTES:
        raise AvalonIndustrialError("ZIP exceeds the parser admission ceiling")
    try:
        with ZipFile(io.BytesIO(zip_bytes), mode="r") as archive:
            if archive.comment:
                raise AvalonIndustrialError("ZIP archive comment is not admitted")
            infos = archive.infolist()
            if len(infos) != 1 or not _zip_member_is_exact(infos[0], contract):
                raise AvalonIndustrialError("ZIP member identity/structure is not exact")
            if infos[0].file_size > MAX_MEMBER_BYTES:
                raise AvalonIndustrialError("ZIP member exceeds the expansion ceiling")
            data = archive.read(infos[0])
            if len(data) != contract.size_bytes:
                raise AvalonIndustrialError("ZIP member size changed while reading")
            if hashlib.sha256(data).hexdigest() != contract.sha256:
                raise AvalonIndustrialError("ZIP member SHA256 mismatch")
            if archive.testzip() is not None:
                raise AvalonIndustrialError("ZIP member CRC validation failed")
            return data
    except (BadZipFile, EOFError, OSError, RuntimeError, zlib.error) as exc:
        raise AvalonIndustrialError(f"invalid exact ZIP source: {exc}") from exc


def _fixed_ascii(raw: bytes, label: str) -> str:
    value, separator, padding_bytes = raw.partition(b"\0")
    padding = separator + padding_bytes
    if not value or (padding and set(padding) != {0}):
        raise AvalonIndustrialError(f"AUP {label} is not canonically NUL-padded")
    try:
        return value.decode("ascii")
    except UnicodeDecodeError as exc:
        raise AvalonIndustrialError(f"AUP {label} is not ASCII") from exc


def _parse_aup(aup: bytes, profile: _Profile) -> _AupEvidence:
    if len(aup) != profile.member.size_bytes or len(aup) > MAX_MEMBER_BYTES:
        raise AvalonIndustrialError("AUP size is not exact")
    if aup[:16] != _AUP_MAGIC:
        raise AvalonIndustrialError("AUP magic is not exact")
    format_version, payload_size = struct.unpack_from("<II", aup, 16)
    firmware_version = _fixed_ascii(aup[24:88], "firmware version")
    payload_crc = struct.unpack_from("<I", aup, 88)[0]
    hardware_count, software_count = struct.unpack_from("<II", aup, 92)
    if (format_version, hardware_count, software_count) != (2, 1, 2):
        raise AvalonIndustrialError("AUP v2 target-list geometry is not exact")
    header_size = 100 + 32 * (hardware_count + software_count) + 4
    cursor = 100
    hardware_ids = tuple(
        _fixed_ascii(aup[cursor + 32 * index : cursor + 32 * (index + 1)], "hardware id")
        for index in range(hardware_count)
    )
    cursor += 32 * hardware_count
    software_ids = tuple(
        _fixed_ascii(aup[cursor + 32 * index : cursor + 32 * (index + 1)], "software id")
        for index in range(software_count)
    )
    header_crc = struct.unpack_from("<I", aup, header_size - 4)[0]
    payload = aup[header_size:]
    if (
        firmware_version != profile.firmware_version
        or hardware_ids != profile.hardware_ids
        or software_ids != profile.software_ids
        or payload_size != profile.payload_size_bytes
        or len(payload) != payload_size
        or payload_crc != profile.payload_crc32
        or zlib.crc32(payload) & 0xFFFFFFFF != payload_crc
        or header_crc != profile.header_crc32
        or zlib.crc32(aup[: header_size - 4]) & 0xFFFFFFFF != header_crc
    ):
        raise AvalonIndustrialError("AUP header/target/CRC contract failed")

    aes_enable = payload[0]
    app_size = struct.unpack_from("<I", payload, 1)[0]
    if len(payload) != 5 + app_size + 32:
        raise AvalonIndustrialError("K210 payload framing is not exact")
    app_bytes = payload[5 : 5 + app_size]
    trailer = payload[-32:]
    computed_sha = hashlib.sha256(payload[:-32]).digest()
    if (
        aes_enable != profile.aes_enable
        or app_size != profile.app_size_bytes
        or app_size % 16 != 0
        or trailer != computed_sha
        or trailer.hex() != profile.k210_trailer_sha256
        or app_bytes[:16].hex() != profile.first_ciphertext_block_hex
    ):
        raise AvalonIndustrialError("opaque K210 payload integrity contract failed")
    return _AupEvidence(
        header_size,
        firmware_version,
        hardware_ids,
        software_ids,
        payload_size,
        payload_crc,
        header_crc,
        aes_enable,
        app_size,
        trailer.hex(),
        app_bytes[:16].hex(),
    )


def _verify_exact_profile(profile: _Profile, source: Path) -> _AupEvidence:
    """Run the full raising verification chain for one pinned profile."""

    source_bytes = _read_exact_source(source, profile)
    aup = _parse_exact_zip(source_bytes, profile.member)
    return _parse_aup(aup, profile)


def _profile_blockers(profile: _Profile) -> tuple:
    mirror = profile.provenance_state == _MIRROR_PROVENANCE_STATE
    blockers = [
        (
            "AUP supplies CRC-32 and SHA-256 integrity checks but no asymmetric "
            "signature or independently authenticated trust anchor"
        ),
        (
            f"{profile.product_family} and {profile.archive_asic_label} appear only "
            "in archive/member names; the AUP target contract declares "
            f"{profile.hardware_ids[0]} and "
            f"{profile.software_ids[0]}/{profile.software_ids[1]}"
        ),
        "aes_enable=1 payload is opaque; no usable decryption key or plaintext writer is held",
        "artifact contains no flash writer, partition geometry, rollback procedure, or capacity proof",
        (
            "no physical product identity, retained live-upgrade transcript, boot "
            "result, recovery result, or device fuse posture is held"
        ),
    ]
    if mirror:
        blockers.append(
            "third-party-mirror provenance: chain of custody is the mirror repo "
            f"HEAD {_MIRROR_REPO_HEAD}, not Canaan directly; never redistribute"
        )
        blockers.append(
            "the integrity-valid mirror-redistributed payload does not authorize "
            "DCENT payload substitution"
        )
    else:
        blockers.append(
            "the integrity-valid vendor payload does not authorize DCENT payload substitution"
        )
    return tuple(blockers)


def _analysis(
    profile: _Profile,
    evidence: Optional[_AupEvidence],
    state: str,
    source: Path,
    integrity_state: str,
    payload_state: str,
    admission_blocker: Optional[str] = None,
) -> AvalonIndustrialAnalysis:
    verified = evidence is not None
    blockers = _profile_blockers(profile)
    if admission_blocker is not None:
        blockers = (admission_blocker, *blockers)
    return AvalonIndustrialAnalysis(
        evidence_target=profile.evidence_target,
        state=state,
        source_path=str(source),
        source_size_bytes=profile.source_size_bytes,
        source_sha256=profile.source_sha256,
        zip_member=profile.member,
        archive_product_label=profile.archive_product_label,
        archive_asic_label=profile.archive_asic_label,
        archive_label_state="filename-only-not-physical-or-cryptographic-identity",
        aup_format_version=2,
        aup_header_size_bytes=evidence.header_size if verified else 200,
        firmware_version=evidence.firmware_version if verified else profile.firmware_version,
        hardware_ids=evidence.hardware_ids if verified else profile.hardware_ids,
        software_ids=evidence.software_ids if verified else profile.software_ids,
        updater_target_contract_state="exact-aup-declared-identifiers-only",
        payload_size_bytes=(
            evidence.payload_size if verified else profile.payload_size_bytes
        ),
        payload_crc32=(
            f"0x{evidence.payload_crc:08x}"
            if verified
            else f"0x{profile.payload_crc32:08x}"
        ),
        header_crc32=(
            f"0x{evidence.header_crc:08x}" if verified else f"0x{profile.header_crc32:08x}"
        ),
        aes_enable=evidence.aes_enable if verified else profile.aes_enable,
        app_size_bytes=evidence.app_size if verified else profile.app_size_bytes,
        k210_trailer_sha256=(
            evidence.trailer_sha256 if verified else profile.k210_trailer_sha256
        ),
        first_ciphertext_block_hex=(
            evidence.first_ciphertext_block_hex
            if verified
            else profile.first_ciphertext_block_hex
        ),
        payload_state=payload_state,
        integrity_state=integrity_state,
        authentication_state=(
            "absent-at-aup-container-layer-no-asymmetric-signature-or-independent-trust-anchor"
        ),
        writer_semantics_state="absent-package-contains-no-device-writer-or-partition-map",
        recovery_semantics_state="not-proven-no-retained-boot-recovery-or-rollback-result",
        era=profile.era,
        provenance_state=profile.provenance_state,
        provenance_detail=profile.provenance_detail,
        exact_held_package_admitted=verified,
        package_integrity_verified=verified,
        package_authenticity_verified=False,
        physical_product_identity_proven=False,
        asic_identity_proven=False,
        package_materialization_authorized=False,
        new_toolbox_route_authorized=False,
        live_upgrade_authorized=False,
        device_write_authorized=False,
        persistent_install_authorized=False,
        operator_execution_authorized=False,
        dcent_payload_substitution_authorized=False,
        device_contact="none",
        network_contact="none",
        dcent_build_target="",
        blockers=blockers,
    )


def analyze_avalon_industrial_package(
    evidence_target: str = AVALON_A15XI_PACKAGE_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> AvalonIndustrialAnalysis:
    """Admit and inspect one exact package without extraction or external action.

    Strict fail-closed API (unchanged from the original single-profile module):
    any deviation from the pinned profile raises :class:`AvalonIndustrialError`.
    """

    profile = AVALON_INDUSTRIAL_PACKAGE_REGISTRY.get(evidence_target)
    if profile is None:
        raise AvalonIndustrialError("unsupported exact Avalon evidence target")
    if source is None:
        root = Path(repo_root) if repo_root is not None else _workspace_root()
        source = root / profile.source_relative
    source = Path(source)
    evidence = _verify_exact_profile(profile, source)
    return _analysis(
        profile,
        evidence,
        _VERIFIED_STATE,
        source,
        _VERIFIED_INTEGRITY_STATE,
        _VERIFIED_PAYLOAD_STATE,
    )


def inspect_held_avalon_industrial_package(
    evidence_target: str,
    *,
    repo_root: Optional[Path] = None,
) -> AvalonIndustrialAnalysis:
    """Report one registry profile's admission state without raising.

    Missing held sources report the ``absent`` state and non-matching bytes
    report the ``refused`` state; neither is an exception, so a registry sweep
    cannot break other toolbox paths.  Only an unregistered evidence target
    raises.  Verification success carries exactly the same fail-closed ceiling
    as :func:`analyze_avalon_industrial_package`: integrity verification only,
    authentication/install/flash/write authority denied in every state.
    """

    profile = AVALON_INDUSTRIAL_PACKAGE_REGISTRY.get(evidence_target)
    if profile is None:
        raise AvalonIndustrialError("unsupported exact Avalon evidence target")
    root = Path(repo_root) if repo_root is not None else _workspace_root()
    source = root / profile.source_relative
    try:
        source.lstat()
    except OSError:
        return _analysis(
            profile,
            None,
            _ABSENT_STATE,
            source,
            _ABSENT_INTEGRITY_STATE,
            _ABSENT_PAYLOAD_STATE,
        )
    try:
        evidence = _verify_exact_profile(profile, source)
    except AvalonIndustrialError as exc:
        return _analysis(
            profile,
            None,
            _REFUSED_STATE,
            source,
            _REFUSED_INTEGRITY_STATE,
            _REFUSED_PAYLOAD_STATE,
            admission_blocker=f"exact-profile admission refused: {exc}",
        )
    return _analysis(
        profile,
        evidence,
        _VERIFIED_STATE,
        source,
        _VERIFIED_INTEGRITY_STATE,
        _VERIFIED_PAYLOAD_STATE,
    )


def inspect_all_held_avalon_industrial_packages(
    *,
    repo_root: Optional[Path] = None,
) -> dict:
    """Sweep the full 12-profile registry; absent or corrupt files never raise."""

    return {
        target: inspect_held_avalon_industrial_package(target, repo_root=repo_root)
        for target in AVALON_INDUSTRIAL_EVIDENCE_TARGETS
    }
