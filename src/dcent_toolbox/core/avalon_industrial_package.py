# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact host-only admission of one held Avalon industrial AUP package.

The admitted ZIP contains one AUP-v2 member whose target lists, CRC fields,
and K210 payload SHA-256 trailer are byte-consistent.  These are integrity
checks, not authentication: the package has no asymmetric signature.  Its
filename says A15xI/A3197S, but the AUP itself only declares the updater-facing
``MM4v2_X3_LC`` and ``MM319``/``MM319_OOW`` identifiers.  Neither a physical
product identity nor an ASIC identity is inferred from the filename.

The K210 payload sets ``aes_enable=1`` and remains opaque without a held key or
decryptor.  No writer, partition map, or recovery outcome exists in the
artifact.  This module reads only local regular files and does not extract to
disk, materialize media, invoke the existing Avalon live-upgrade backend,
contact hardware, register a route, or authorize installation.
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
    "AvalonIndustrialAnalysis",
    "AvalonIndustrialError",
    "AvalonIndustrialMember",
    "analyze_avalon_industrial_package",
]


MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_MEMBER_BYTES = 2 * 1024 * 1024
_AUP_MAGIC = b"AUP format" + b"\0" * 6


class AvalonIndustrialError(ValueError):
    """The exact Avalon host-evidence boundary failed closed."""


@dataclass(frozen=True)
class AvalonIndustrialMember:
    """Exact identity of the single regular ZIP member."""

    name: str
    size_bytes: int
    compressed_size_bytes: int
    crc32: int
    sha256: str


@dataclass(frozen=True)
class _Profile:
    evidence_target: str
    source_relative: str
    source_name: str
    source_size_bytes: int
    source_sha256: str
    member: AvalonIndustrialMember
    firmware_version: str
    hardware_ids: tuple[str, ...]
    software_ids: tuple[str, ...]
    payload_size_bytes: int
    payload_crc32: int
    header_crc32: int
    aes_enable: int
    app_size_bytes: int
    k210_trailer_sha256: str
    first_ciphertext_block_hex: str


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
)


@dataclass(frozen=True)
class AvalonIndustrialAnalysis:
    """Machine-readable proof ceiling for the exact held package."""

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
    hardware_ids: tuple[str, ...]
    software_ids: tuple[str, ...]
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
    exact_held_package_admitted: bool
    package_integrity_verified: bool
    package_authenticity_verified: bool
    physical_product_identity_proven: bool
    asic_identity_proven: bool
    package_materialization_authorized: bool
    new_toolbox_route_authorized: bool
    live_upgrade_authorized: bool
    device_write_authorized: bool
    persistent_install_authorized: bool
    operator_execution_authorized: bool
    dcent_payload_substitution_authorized: bool
    device_contact: str
    network_contact: str
    dcent_build_target: str
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class _AupEvidence:
    header_size: int
    firmware_version: str
    hardware_ids: tuple[str, ...]
    software_ids: tuple[str, ...]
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
            candidate / "the toolbox"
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
        chunks: list[bytes] = []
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
        and info.compress_type == ZIP_DEFLATED
        and info.create_system == 0
        and info.create_version == 20
        and info.extract_version == 20
        and info.external_attr == 32
        and info.internal_attr == 0
        and info.extra == b""
        and info.comment == b""
        and info.volume == 0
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


def analyze_avalon_industrial_package(
    evidence_target: str = AVALON_A15XI_PACKAGE_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> AvalonIndustrialAnalysis:
    """Admit and inspect the exact package without extraction or external action."""

    profile = AVALON_A15XI_PACKAGE_PROFILE
    if evidence_target != profile.evidence_target:
        raise AvalonIndustrialError("unsupported exact Avalon evidence target")
    if source is None:
        root = Path(repo_root) if repo_root is not None else _workspace_root()
        source = root / profile.source_relative
    source = Path(source)
    source_bytes = _read_exact_source(source, profile)
    aup = _parse_exact_zip(source_bytes, profile.member)
    evidence = _parse_aup(aup, profile)
    return AvalonIndustrialAnalysis(
        evidence_target=profile.evidence_target,
        state="exact-held-avalon-aup-integrity-verified-authentication-install-denied",
        source_path=str(source),
        source_size_bytes=profile.source_size_bytes,
        source_sha256=profile.source_sha256,
        zip_member=profile.member,
        archive_product_label="A15xI liquid-cooled",
        archive_asic_label="A3197S",
        archive_label_state="filename-only-not-physical-or-cryptographic-identity",
        aup_format_version=2,
        aup_header_size_bytes=evidence.header_size,
        firmware_version=evidence.firmware_version,
        hardware_ids=evidence.hardware_ids,
        software_ids=evidence.software_ids,
        updater_target_contract_state="exact-aup-declared-identifiers-only",
        payload_size_bytes=evidence.payload_size,
        payload_crc32=f"0x{evidence.payload_crc:08x}",
        header_crc32=f"0x{evidence.header_crc:08x}",
        aes_enable=evidence.aes_enable,
        app_size_bytes=evidence.app_size,
        k210_trailer_sha256=evidence.trailer_sha256,
        first_ciphertext_block_hex=evidence.first_ciphertext_block_hex,
        payload_state=(
            "opaque-aes-enable-1-marker; algorithm-key-plaintext-and-device-fuse-"
            "posture-not-proven-by-held-artifact"
        ),
        integrity_state="zip-crc-aup-crcs-and-k210-sha256-self-consistent",
        authentication_state=(
            "absent-at-aup-container-layer-no-asymmetric-signature-or-independent-trust-anchor"
        ),
        writer_semantics_state="absent-package-contains-no-device-writer-or-partition-map",
        recovery_semantics_state="not-proven-no-retained-boot-recovery-or-rollback-result",
        exact_held_package_admitted=True,
        package_integrity_verified=True,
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
        blockers=(
            "AUP supplies CRC-32 and SHA-256 integrity checks but no asymmetric signature or independently authenticated trust anchor",
            "A15xI and A3197S appear only in archive/member names; the AUP target contract declares MM4v2_X3_LC and MM319/MM319_OOW",
            "aes_enable=1 payload is opaque; no usable decryption key or plaintext writer is held",
            "artifact contains no flash writer, partition geometry, rollback procedure, or capacity proof",
            "no physical product identity, retained live-upgrade transcript, boot result, recovery result, or device fuse posture is held",
            "the integrity-valid vendor payload does not authorize DCENT payload substitution",
        ),
    )
