# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact host-only admission of held ePIC UMC OS BeagleBoard updates.

Each admitted ZIP contains one stored SWUpdate archive.  The SWU is an
exact CRC-newc (``070702``) CPIO with ``sw-description``, a postinstall shell
script, one padded image, and a trailer.  The CPIO checksums and the SHA-256
values declared by ``sw-description`` are self-consistent, but neither the ZIP
nor SWU contains a signature or independently authenticated trust anchor.

The manifest's ``antminer-beagleboard-umcos-bms-nand-r1`` value is an exact
updater-facing compatibility identifier, not proof of a physical board or
miner model.  The postinstall script explicitly erases and rewrites
``/dev/mtd11``.  That destructive recipe is exposed only as evidence: no held
partition capacity/ECC/bad-block/backup/rollback proof or retained device
result makes it safe to execute.

This module parses local regular-file bytes in memory.  It does not extract or
materialize members, execute the retained script, contact a device or network,
register an update route, write media or flash, or authorize recovery or
installation.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
from typing import Any, Optional
from zipfile import BadZipFile, ZIP_STORED, ZipFile, ZipInfo

from .am3_bb_declared_nand_layout import (
    DeclaredNandInventory,
    DeclaredNandLayoutError,
    inventory_epic_umcos_bb_declaration,
)
from .raw_arm_zimage_inventory import RawArmZimageError, inventory_raw_arm_zimage

__all__ = [
    "EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE",
    "EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE",
    "EpicUmcosBeagleboardAnalysis",
    "EpicUmcosBeagleboardNandAnalysis",
    "EpicUmcosCpioMember",
    "EpicUmcosPackageError",
    "EpicUmcosZipMember",
    "analyze_epic_umcos_beagleboard_package",
]


MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_SWU_BYTES = 32 * 1024 * 1024
MAX_CPIO_MEMBERS = 8
MAX_CPIO_NAME_BYTES = 128
_CPIO_HEADER_SIZE = 110
_CPIO_MAGIC = b"070702"
_HEX_UPPER = frozenset(b"0123456789ABCDEF")


class EpicUmcosPackageError(ValueError):
    """The exact host-evidence boundary failed closed."""


@dataclass(frozen=True)
class EpicUmcosZipMember:
    """Exact identity of the single stored SWU member."""

    name: str
    size_bytes: int
    compressed_size_bytes: int
    crc32: int
    sha256: str


@dataclass(frozen=True)
class EpicUmcosCpioMember:
    """Exact CRC-newc member identity and geometry."""

    index: int
    header_offset: int
    data_offset: int
    name: str
    inode: int
    mode: int
    uid: int
    gid: int
    nlink: int
    mtime: int
    size_bytes: int
    device_major: int
    device_minor: int
    checksum: int
    sha256: str


@dataclass(frozen=True)
class _Profile:
    evidence_target: str
    source_relative: Optional[str]
    source_name: str
    source_size_bytes: int
    source_sha256: str
    zip_member: EpicUmcosZipMember
    cpio_members: tuple[EpicUmcosCpioMember, ...]
    cpio_tail_zero_bytes: int
    version: str
    updater_product: str
    hardware_compatibility: str
    padded_image_zero_bytes: int = 1591
    gzip_window: Optional[tuple[int, int]] = None
    fdt_sha256: Optional[str] = None


def _cpio_member(
    index: int,
    header_offset: int,
    data_offset: int,
    name: str,
    inode: int,
    mode: int,
    uid: int,
    gid: int,
    nlink: int,
    mtime: int,
    size: int,
    device_major: int,
    device_minor: int,
    checksum: int,
    sha256: str,
) -> EpicUmcosCpioMember:
    return EpicUmcosCpioMember(
        index,
        header_offset,
        data_offset,
        name,
        inode,
        mode,
        uid,
        gid,
        nlink,
        mtime,
        size,
        device_major,
        device_minor,
        checksum,
        sha256,
    )


EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE = _Profile(
    evidence_target="held-epic-umcos-beagleboard-v1.22.0-swu",
    source_relative=(
        "research/firmware-archive/epic-umcos/v1.22.0/"
        "powerplay-beagleboard-epic-antminer-update-v1.22.0-28830069.zip"
    ),
    source_name=("powerplay-beagleboard-epic-antminer-update-v1.22.0-28830069.zip"),
    source_size_bytes=29_601_504,
    source_sha256="f36f47a718fd7ecacc0eb2461c37ae9654506eeb3846ced5cd8609c4beb4c8ec",
    zip_member=EpicUmcosZipMember(
        name="powerplay-beagleboard-epic-antminer-update-v1.22.0-28830069.swu",
        size_bytes=29_601_280,
        compressed_size_bytes=29_601_280,
        crc32=0x790B1E8C,
        sha256="128e8cc6595a862cc6c4b8bfba94c7346e40c50225c0d7958d33459cec775506",
    ),
    cpio_members=(
        _cpio_member(
            0,
            0x0,
            0x80,
            "sw-description",
            201572,
            0o100644,
            1000,
            1000,
            1,
            1781344981,
            763,
            253,
            3,
            0xC6F2,
            "30317be7734b4af258ce2f743ffd05848cccf13316422151de9c44bebc8603b6",
        ),
        _cpio_member(
            1,
            0x37C,
            0x408,
            "kernel-mtd11-postinstall.sh",
            201571,
            0o100755,
            1000,
            1000,
            1,
            1781344981,
            168,
            253,
            3,
            0x339F,
            "7b5e56917a89b8b161483a1e7ee918484f75c4c2e6941f84bb82794ba1ff4b29",
        ),
        _cpio_member(
            2,
            0x4B0,
            0x544,
            "zImage.am335x-bone-antminer.padded",
            201570,
            0o100644,
            1000,
            1000,
            1,
            1781344981,
            29_599_744,
            253,
            3,
            0xE3C879F1,
            "6e19bc293cbe82cf7941d84ec6e0a48e1d2530214c5c43864eec9590f980692b",
        ),
        _cpio_member(
            3,
            0x1C3AD44,
            0x1C3ADC0,
            "TRAILER!!!",
            0,
            0,
            0,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ),
    cpio_tail_zero_bytes=64,
    version="1.22.0",
    updater_product="antminer-beagleboard-umcos-bms-nand",
    hardware_compatibility="antminer-beagleboard-umcos-bms-nand-r1",
)


EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE = _Profile(
    evidence_target="held-epic-umcos-beagleboard-v1.28.4-swu",
    source_relative=None,
    source_name="powerplay-beagleboard-epic-antminer-update-v1.28.4-68fe0042.zip",
    source_size_bytes=30_332_640,
    source_sha256="b78f00a408d7b0bf81d2a830bb2a7c6fdaed3c0acbfbd669753dbc03f7dda9ef",
    zip_member=EpicUmcosZipMember(
        name="powerplay-beagleboard-epic-antminer-update-v1.28.4-68fe0042.swu",
        size_bytes=30_332_416,
        compressed_size_bytes=30_332_416,
        crc32=0x9B89E711,
        sha256="d61f75ff832c57796f1ac5dd20f347a61391940ca70798fb147d5c2f1b01ca8f",
    ),
    cpio_members=(
        _cpio_member(
            0, 0x0, 0x80, "sw-description", 5676057, 0o100644, 1000, 1000, 1,
            1793495029, 763, 252, 1, 0xC73E,
            "c77404ed192305c19ad3298f7ce81ee971db7f59aef3f1d3b436b4d94de311fb",
        ),
        _cpio_member(
            1, 0x37C, 0x408, "kernel-mtd11-postinstall.sh", 5676035, 0o100755, 1000, 1000, 1,
            1793495029, 168, 252, 1, 0x339F,
            "7b5e56917a89b8b161483a1e7ee918484f75c4c2e6941f84bb82794ba1ff4b29",
        ),
        _cpio_member(
            2, 0x4B0, 0x544, "zImage.am335x-bone-antminer.padded", 5676020, 0o100644, 1000, 1000, 1,
            1793495029, 30_330_880, 252, 1, 0xE951D56F,
            "736c8e7b745a56ed7d4cb835d805fd02b521dbe606956754b45af79c62cde846",
        ),
        _cpio_member(
            3, 0x1CED544, 0x1CED5C0, "TRAILER!!!", 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
    ),
    cpio_tail_zero_bytes=64,
    version="1.28.4",
    updater_product="antminer-beagleboard-umcos-bms-nand",
    hardware_compatibility="antminer-beagleboard-umcos-bms-nand-r1",
    padded_image_zero_bytes=1375,
    gzip_window=(30_140, 30_228_212),
    fdt_sha256="581d9a54ae0718ce08ac3df8a95607bf4580e99d5dd60acbc3a45d01fcc172af",
)

_PROFILES = {
    profile.evidence_target: profile
    for profile in (EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE, EPIC_UMCOS_BEAGLEBOARD_V1284_PROFILE)
}


@dataclass(frozen=True)
class EpicUmcosBeagleboardAnalysis:
    """Machine-readable proof ceiling for the exact held update package."""

    evidence_target: str
    state: str
    source_path: str
    source_size_bytes: int
    source_sha256: str
    zip_member: EpicUmcosZipMember
    cpio_format: str
    cpio_members: tuple[EpicUmcosCpioMember, ...]
    cpio_tail_zero_bytes: int
    version: str
    updater_product: str
    hardware_compatibility: tuple[str, ...]
    updater_target_contract_state: str
    declared_image_sha256: str
    declared_script_sha256: str
    padded_image_trailing_zero_bytes: int
    observed_writer_commands: tuple[str, ...]
    observed_writer_target: str
    writer_recipe_state: str
    distribution_label: str
    provenance_state: str
    integrity_state: str
    authentication_state: str
    exact_held_package_admitted: bool
    package_integrity_verified: bool
    package_authenticity_verified: bool
    signed_sw_description_present: bool
    release_provenance_verified: bool
    updater_target_contract_verified: bool
    physical_board_identity_proven: bool
    antminer_model_identity_proven: bool
    am335x_controller_identity_proven: bool
    mtd11_geometry_proven: bool
    recovery_outcome_verified: bool
    package_extraction_authorized: bool
    package_materialization_authorized: bool
    new_toolbox_route_authorized: bool
    operator_execution_authorized: bool
    ota_update_authorized: bool
    external_media_write_authorized: bool
    device_write_authorized: bool
    recovery_execution_authorized: bool
    persistent_install_authorized: bool
    dcent_payload_substitution_authorized: bool
    device_contact: str
    network_contact: str
    dcent_build_target: str
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class EpicUmcosBeagleboardNandAnalysis(EpicUmcosBeagleboardAnalysis):
    """Join one pinned package's appended FDT to its NAND declaration."""

    fdt_offset: int
    nand_declaration: DeclaredNandInventory


def _workspace_root() -> Path:
    candidates = (Path.cwd(), Path(__file__).resolve(), *Path(__file__).resolve().parents)
    for candidate in candidates:
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            return candidate
    raise EpicUmcosPackageError("workspace root containing held evidence was not found")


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
        raise EpicUmcosPackageError("source basename does not match the exact profile")
    try:
        before = source.lstat()
    except OSError as exc:
        raise EpicUmcosPackageError(f"source is unavailable: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
        raise EpicUmcosPackageError("source symlink/reparse point refused")
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise EpicUmcosPackageError("source must be one singly-linked regular file")
    if before.st_size != profile.source_size_bytes:
        raise EpicUmcosPackageError("source size does not match the exact profile")
    if before.st_size > MAX_SOURCE_BYTES:
        raise EpicUmcosPackageError("source exceeds the parser admission ceiling")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise EpicUmcosPackageError(f"source open failed closed: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if not _same_identity(before, opened):
            raise EpicUmcosPackageError("source identity changed while opening")
        remaining = opened.st_size
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise EpicUmcosPackageError("source was truncated while reading")
            digest.update(chunk)
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise EpicUmcosPackageError("source grew while reading")
        after = os.fstat(descriptor)
        if not _same_identity(opened, after):
            raise EpicUmcosPackageError("source identity changed while reading")
        if digest.hexdigest() != profile.source_sha256:
            raise EpicUmcosPackageError("source SHA256 does not match the exact profile")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _zip_member_is_exact(info: ZipInfo, contract: EpicUmcosZipMember) -> bool:
    return (
        info.filename == contract.name
        and info.filename == Path(info.filename).name
        and not info.is_dir()
        and info.file_size == contract.size_bytes
        and info.compress_size == contract.compressed_size_bytes
        and info.CRC == contract.crc32
        and info.compress_type == ZIP_STORED
        and info.flag_bits == 0
        and info.create_system == 3
        and info.create_version == 30
        and info.extract_version == 10
        and info.external_attr == 0x81A40000
        and info.internal_attr == 0
        and info.extra == b""
        and info.comment == b""
        and info.volume == 0
    )


def _parse_exact_zip(zip_bytes: bytes, contract: EpicUmcosZipMember) -> bytes:
    """Read the one exact SWU in memory; never extracts a ZIP path."""

    if len(zip_bytes) > MAX_SOURCE_BYTES:
        raise EpicUmcosPackageError("ZIP exceeds the parser admission ceiling")
    try:
        with ZipFile(io.BytesIO(zip_bytes), mode="r") as archive:
            if archive.comment:
                raise EpicUmcosPackageError("ZIP archive comment is not admitted")
            infos = archive.infolist()
            if len(infos) != 1 or not _zip_member_is_exact(infos[0], contract):
                raise EpicUmcosPackageError("ZIP member identity/structure is not exact")
            if infos[0].file_size > MAX_SWU_BYTES:
                raise EpicUmcosPackageError("SWU exceeds the inspection ceiling")
            swu = archive.read(infos[0])
            if len(swu) != contract.size_bytes:
                raise EpicUmcosPackageError("SWU size changed while reading")
            if hashlib.sha256(swu).hexdigest() != contract.sha256:
                raise EpicUmcosPackageError("SWU SHA256 mismatch")
            if archive.testzip() is not None:
                raise EpicUmcosPackageError("ZIP member CRC validation failed")
            return swu
    except (BadZipFile, EOFError, OSError, RuntimeError) as exc:
        raise EpicUmcosPackageError(f"invalid exact ZIP source: {exc}") from exc


def _hex_field(field: bytes, label: str) -> int:
    if len(field) != 8 or any(byte not in _HEX_UPPER for byte in field):
        raise EpicUmcosPackageError(f"CPIO {label} is not canonical uppercase hex")
    return int(field, 16)


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _parse_exact_crc_cpio(swu: bytes, profile: _Profile) -> dict[str, bytes]:
    if len(swu) != profile.zip_member.size_bytes or len(swu) > MAX_SWU_BYTES:
        raise EpicUmcosPackageError("SWU size is not exact")
    if hashlib.sha256(swu).hexdigest() != profile.zip_member.sha256:
        raise EpicUmcosPackageError("SWU SHA256 does not match the exact profile")

    members: list[EpicUmcosCpioMember] = []
    payloads: dict[str, bytes] = {}
    offset = 0
    for index in range(MAX_CPIO_MEMBERS):
        if offset + _CPIO_HEADER_SIZE > len(swu):
            raise EpicUmcosPackageError("CPIO header is truncated")
        header = swu[offset : offset + _CPIO_HEADER_SIZE]
        if header[:6] != _CPIO_MAGIC:
            raise EpicUmcosPackageError("CPIO must use exact CRC-newc magic")
        fields = [
            _hex_field(header[6 + field * 8 : 14 + field * 8], "header field")
            for field in range(13)
        ]
        (
            inode,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            size,
            device_major,
            device_minor,
            rdevice_major,
            rdevice_minor,
            name_size,
            checksum,
        ) = fields
        if rdevice_major != 0 or rdevice_minor != 0:
            raise EpicUmcosPackageError("CPIO special-device metadata is not admitted")
        if not (1 < name_size <= MAX_CPIO_NAME_BYTES):
            raise EpicUmcosPackageError("CPIO name size is unsafe")
        name_end = offset + _CPIO_HEADER_SIZE + name_size
        if name_end > len(swu):
            raise EpicUmcosPackageError("CPIO member name is truncated")
        raw_name = swu[offset + _CPIO_HEADER_SIZE : name_end]
        if raw_name[-1:] != b"\0" or b"\0" in raw_name[:-1]:
            raise EpicUmcosPackageError("CPIO member name is not canonical NUL-terminated")
        try:
            name = raw_name[:-1].decode("ascii")
        except UnicodeDecodeError as exc:
            raise EpicUmcosPackageError("CPIO member name is not ASCII") from exc
        if (
            not name
            or name in payloads
            or name != Path(name).name
            or "/" in name
            or "\\" in name
            or ":" in name
            or name in {".", ".."}
        ):
            raise EpicUmcosPackageError("CPIO path/duplicate member is not admitted")
        data_offset = _align4(name_end)
        if any(swu[name_end:data_offset]):
            raise EpicUmcosPackageError("CPIO name alignment padding is nonzero")
        data_end = data_offset + size
        aligned_end = _align4(data_end)
        if size > MAX_SWU_BYTES or data_end > len(swu) or aligned_end > len(swu):
            raise EpicUmcosPackageError("CPIO member payload is out of bounds")
        if any(swu[data_end:aligned_end]):
            raise EpicUmcosPackageError("CPIO data alignment padding is nonzero")
        payload = swu[data_offset:data_end]
        if sum(payload) & 0xFFFFFFFF != checksum:
            raise EpicUmcosPackageError("CPIO CRC-newc additive checksum mismatch")
        member = _cpio_member(
            index,
            offset,
            data_offset,
            name,
            inode,
            mode,
            uid,
            gid,
            nlink,
            mtime,
            size,
            device_major,
            device_minor,
            checksum,
            hashlib.sha256(payload).hexdigest(),
        )
        members.append(member)
        payloads[name] = payload
        offset = aligned_end
        if name == "TRAILER!!!":
            break
    else:
        raise EpicUmcosPackageError("CPIO trailer missing before member ceiling")

    if tuple(members) != profile.cpio_members:
        raise EpicUmcosPackageError("CPIO member identity/geometry/hash contract failed")
    tail = swu[offset:]
    if tail != b"\0" * profile.cpio_tail_zero_bytes:
        raise EpicUmcosPackageError("CPIO archive tail is not the exact zero pad")
    return payloads


def _expected_manifest(profile: _Profile) -> dict[str, Any]:
    image = profile.cpio_members[2]
    script = profile.cpio_members[1]
    return {
        "software": {
            profile.updater_product: {
                "version": profile.version,
                "hardware-compatibility": [profile.hardware_compatibility],
                "images": [
                    {
                        "name": "kernel-mtd11",
                        "version": profile.version,
                        "filename": image.name,
                        "sha256": image.sha256,
                        "type": "rawfile",
                        "path": f"/tmp/{image.name}",
                    }
                ],
                "scripts": [
                    {
                        "filename": script.name,
                        "sha256": script.sha256,
                        "type": "postinstall",
                    }
                ],
            }
        }
    }


def _parse_manifest(data: bytes, profile: _Profile) -> None:
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EpicUmcosPackageError(f"sw-description is not exact JSON: {exc}") from exc
    if document != _expected_manifest(profile):
        raise EpicUmcosPackageError("sw-description target/writer contract is not exact")


_EXACT_WRITER_SCRIPT = b"""#!/bin/sh

set -eu

IMAGE_PATH="/tmp/zImage.am335x-bone-antminer.padded"

flash_erase /dev/mtd11 0 0
nandwrite -p /dev/mtd11 "${IMAGE_PATH}"
sync
rm -f "${IMAGE_PATH}"
"""


def _parse_writer_script(data: bytes) -> None:
    if data != _EXACT_WRITER_SCRIPT:
        raise EpicUmcosPackageError("postinstall destructive writer recipe is not exact")


def _validate_padded_image(
    data: bytes, contract: EpicUmcosCpioMember, expected_zero_bytes: int = 1591,
) -> int:
    if len(data) != contract.size_bytes or hashlib.sha256(data).hexdigest() != contract.sha256:
        raise EpicUmcosPackageError("padded image identity is not exact")
    if not data.startswith(b"\x00\x00\xa0\xe1" * 6):
        raise EpicUmcosPackageError("padded image ARM entry marker is not exact")
    trailing_zero_bytes = len(data) - len(data.rstrip(b"\0"))
    if trailing_zero_bytes != expected_zero_bytes:
        raise EpicUmcosPackageError("padded image zero-tail geometry is not exact")
    return trailing_zero_bytes


def analyze_epic_umcos_beagleboard_package(
    evidence_target: str = EPIC_UMCOS_BEAGLEBOARD_V1220_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> EpicUmcosBeagleboardAnalysis:
    """Admit and inspect the exact package without extraction or external action."""

    profile = _PROFILES.get(evidence_target)
    if profile is None:
        raise EpicUmcosPackageError("unsupported exact ePIC UMC OS evidence target")
    if source is None:
        if profile.source_relative is None:
            raise EpicUmcosPackageError("this exact profile requires an explicit local source path")
        root = Path(repo_root) if repo_root is not None else _workspace_root()
        source = root / profile.source_relative
    source = Path(source)
    source_bytes = _read_exact_source(source, profile)
    swu = _parse_exact_zip(source_bytes, profile.zip_member)
    payloads = _parse_exact_crc_cpio(swu, profile)
    _parse_manifest(payloads["sw-description"], profile)
    _parse_writer_script(payloads["kernel-mtd11-postinstall.sh"])
    image = payloads["zImage.am335x-bone-antminer.padded"]
    trailing_zero_bytes = _validate_padded_image(image, profile.cpio_members[2], profile.padded_image_zero_bytes)
    analysis = EpicUmcosBeagleboardAnalysis(
        evidence_target=profile.evidence_target,
        state="exact-held-epic-swu-integrity-verified-all-writer-authority-denied",
        source_path=str(source),
        source_size_bytes=profile.source_size_bytes,
        source_sha256=profile.source_sha256,
        zip_member=profile.zip_member,
        cpio_format="070702 CRC-newc",
        cpio_members=profile.cpio_members,
        cpio_tail_zero_bytes=profile.cpio_tail_zero_bytes,
        version=profile.version,
        updater_product=profile.updater_product,
        hardware_compatibility=(profile.hardware_compatibility,),
        updater_target_contract_state=(
            "exact-unsigned-sw-description-identifier-only-not-physical-identity"
        ),
        declared_image_sha256=profile.cpio_members[2].sha256,
        declared_script_sha256=profile.cpio_members[1].sha256,
        padded_image_trailing_zero_bytes=trailing_zero_bytes,
        observed_writer_commands=(
            "flash_erase /dev/mtd11 0 0",
            'nandwrite -p /dev/mtd11 "${IMAGE_PATH}"',
        ),
        observed_writer_target="/dev/mtd11",
        writer_recipe_state=(
            "exact-destructive-vendor-recipe-observed-only; no-execution-or-write-authority"
        ),
        distribution_label="ePIC UMC OS / PowerPlay v1.22.0",
        provenance_state=(
            "held-archive-and-research-record-only; release-channel-origin-not-cryptographically-verified"
        ),
        integrity_state=(
            "exact-zip-swu-crc-newc-checksums-member-sha256-manifest-hashes-and-image-padding"
        ),
        authentication_state=(
            "absent; no-sw-description-signature-package-signature-or-independent-trust-anchor"
        ),
        exact_held_package_admitted=True,
        package_integrity_verified=True,
        package_authenticity_verified=False,
        signed_sw_description_present=False,
        release_provenance_verified=False,
        updater_target_contract_verified=True,
        physical_board_identity_proven=False,
        antminer_model_identity_proven=False,
        am335x_controller_identity_proven=False,
        mtd11_geometry_proven=False,
        recovery_outcome_verified=False,
        package_extraction_authorized=False,
        package_materialization_authorized=False,
        new_toolbox_route_authorized=False,
        operator_execution_authorized=False,
        ota_update_authorized=False,
        external_media_write_authorized=False,
        device_write_authorized=False,
        recovery_execution_authorized=False,
        persistent_install_authorized=False,
        dcent_payload_substitution_authorized=False,
        device_contact="none",
        network_contact="none",
        dcent_build_target="",
        blockers=(
            "the held ZIP/SWU has no sw-description signature, package signature, certificate, or independent trust anchor",
            "the held archive path and research record do not cryptographically prove release-channel provenance",
            "the updater compatibility value does not prove a physical BeagleBoard, AM335x controller, or Antminer model",
            "the destructive /dev/mtd11 recipe lacks independently proven partition capacity, ECC, bad-block, backup, and rollback contracts",
            "no retained device identity, preflight, write, reboot, recovery, failure, or rollback transcript is held",
            "the exact third-party payload does not authorize extraction, execution, writes, installation, or DCENT payload substitution",
        ),
    )
    if profile.gzip_window is None:
        return analysis

    gzip_offset, gzip_candidate_bytes = profile.gzip_window
    try:
        inventory = inventory_raw_arm_zimage(
            image, gzip_offset=gzip_offset, gzip_candidate_bytes=gzip_candidate_bytes,
        )
        declaration = inventory_epic_umcos_bb_declaration(inventory.fdt_snapshot)
    except (RawArmZimageError, DeclaredNandLayoutError) as exc:
        raise EpicUmcosPackageError(f"appended NAND declaration rejected: {exc}") from exc
    if declaration.dtb_sha256 != profile.fdt_sha256:
        raise EpicUmcosPackageError("appended FDT SHA256 does not match the exact profile")
    return EpicUmcosBeagleboardNandAnalysis(
        **vars(analysis), fdt_offset=inventory.fdt_offset, nand_declaration=declaration,
    )
