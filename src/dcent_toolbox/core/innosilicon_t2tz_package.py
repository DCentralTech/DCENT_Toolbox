# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact host-only analysis of the held Innosilicon T2Tz VNish package.

The archive name contains ``original``, but the admitted bytes do not support
stock-firmware attribution: ``runme.sh`` identifies the VNish team and the
rootfs carries an exact ``Innosilicon T2TZ`` / ``Vnish`` / ``3.1.9`` marker.
The detached RSA chain is internally valid against a VNish master public key
recovered from the exact signed rootfs.  That proves package consistency, not
independent first-party provenance or trust in that self-contained root.

The nested installer has no model gate.  It erases and writes SPL plus an A/B
U-Boot, kernel, and UBI rootfs slot, then changes saved boot flags.  This module
only reports those facts.  It never extracts to disk, materializes a package,
executes shell, contacts a miner, registers a route, or authorizes a write.
"""

from __future__ import annotations

import builtins
from dataclasses import dataclass, field
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import tarfile
from types import FunctionType
from typing import Optional
import zlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

__all__ = [
    "INNOSILICON_T2TZ_PACKAGE_PROFILE",
    "InnosiliconT2tzAnalysis",
    "InnosiliconT2tzError",
    "InnosiliconT2tzMember",
    "InnosiliconT2tzStorageWrite",
    "analyze_innosilicon_t2tz_package",
]


MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_MEMBER_BYTES = 24 * 1024 * 1024
MAX_DECLARED_BYTES = 32 * 1024 * 1024
UBI_PEB_BYTES = 131_072
_FW_INFO = (
    b'{\n    "miner": "Innosilicon T2TZ",\n'
    b'    "fw_name": "Vnish",\n'
    b'    "fw_version": "3.1.9",\n'
    b'    "build_time": "2022-02-18 21:06:19"\n}'
)
_PEM_BEGIN = b"-----BEGIN PUBLIC KEY-----\n"
_PEM_END = b"-----END PUBLIC KEY-----\n"


class InnosiliconT2tzError(ValueError):
    """The exact held-package evidence boundary failed closed."""


@dataclass(frozen=True)
class InnosiliconT2tzMember:
    """One exact regular archive member."""

    name: str
    size_bytes: int
    sha256: str
    role: str


@dataclass(frozen=True)
class InnosiliconT2tzStorageWrite:
    """A destructive operation described by the held installer, never authority."""

    device: str
    payload: str
    payload_size_bytes: int
    condition: str
    operation: str


@dataclass(frozen=True)
class _Profile:
    evidence_target: str
    source_relative: str
    source_name: str
    source_size_bytes: int
    source_sha256: str
    outer_members: tuple[InnosiliconT2tzMember, ...]
    inner_members: tuple[InnosiliconT2tzMember, ...]


INNOSILICON_T2TZ_PACKAGE_PROFILE = _Profile(
    evidence_target="held-innosilicon-t2tz-vnish-3.1.9-update",
    source_relative=(
        "research/firmware-archive/innosilicon/inno-t2tz-original-v3.1.9-update.tar"
    ),
    source_name="inno-t2tz-original-v3.1.9-update.tar",
    source_size_bytes=15_605_760,
    source_sha256=("381208bb47789d4886e2d52d2b910c5b7b360facc094b951854962785249c166"),
    outer_members=(
        InnosiliconT2tzMember(
            "fw.tar.gz",
            15_588_077,
            "8524eec9ca0cc1635f199efa105c3f017c2b3d4402fd265e1dc58b3eca960d14",
            "signed nested firmware archive",
        ),
        InnosiliconT2tzMember(
            "fw.tar.gz.sig",
            512,
            "07a740fba92e94c0795aecd105159db85c916cf18aa6d1c1a3639a6df12eb3f6",
            "RSA PKCS#1 v1.5 SHA-256 signature over fw.tar.gz",
        ),
        InnosiliconT2tzMember(
            "runme.sh",
            1_154,
            "c79ee754aa05613c74743a917444662aabf2545e60854a21fe2b21ab4ddb9985",
            "VNish bootstrap that verifies then executes install.sh",
        ),
        InnosiliconT2tzMember(
            "runme.sh.sig",
            512,
            "38399633778eb9916748d8e10fe77302a02455969c6263c42f47274a45f3e8d0",
            "held-root signature over runme.sh",
        ),
        InnosiliconT2tzMember(
            "sign-public.pem",
            800,
            "26bcb5e6e8234b46fb0b60dad1754e6efd8a1a16979d2fd4508ee5647e9f66b4",
            "4096-bit RSA payload signing key",
        ),
        InnosiliconT2tzMember(
            "sign-public.pem.sig",
            512,
            "c82b7eea0b5147f04f898c7e7f7ff86b39fd144e5a96d87c7234e66b73b531db",
            "held-root signature over payload signing key",
        ),
    ),
    inner_members=(
        InnosiliconT2tzMember(
            "fw.md5",
            218,
            "43282381392f53cfcd01ac60b3747913d6271b7decf7899bd874d8f23f7ae20e",
            "nested compatibility checksums; integrity convenience, not trust root",
        ),
        InnosiliconT2tzMember(
            "install.sh",
            1_209,
            "7efe799722899f9773099c579449c5da9c54e1b2e844259b96f38b46d2925d3e",
            "destructive A/B NAND installer with no model gate",
        ),
        InnosiliconT2tzMember(
            "rootfs.ubi",
            20_840_448,
            "494192360e344604f31ad4213bdb696a9f6c44369afcd4fc582669da9ed7fcc5",
            "159-PEB UBI rootfs carrying exact T2TZ/VNish/3.1.9 marker",
        ),
        InnosiliconT2tzMember(
            "spl.bin",
            4_096,
            "90435338e8add47c58d40c2063e1a0d8ec5bde2c913042f4331dfe6b983c6d29",
            "SPL written to fixed /dev/mtd0",
        ),
        InnosiliconT2tzMember(
            "u-boot.bin",
            262_144,
            "0cab3dd9ef0d3e1df03a6d3e4189e7489173d93af0e3f6625b94bd4d73b7160d",
            "U-Boot written to inactive A/B slot",
        ),
        InnosiliconT2tzMember(
            "uImage",
            3_350_160,
            "2b628eeeab07a0afc0e9308280fb7ec3dd8bbac423c974ad1681ee41575eab61",
            "CRC-valid legacy ARM Linux 4.14 kernel image",
        ),
    ),
)

# The analyzer closes over detached primitive rows, never this public profile or
# its publicly reachable nested dataclass instances.
_ANALYZER_CANONICAL = (
    INNOSILICON_T2TZ_PACKAGE_PROFILE.evidence_target,
    INNOSILICON_T2TZ_PACKAGE_PROFILE.source_relative,
    INNOSILICON_T2TZ_PACKAGE_PROFILE.source_name,
    INNOSILICON_T2TZ_PACKAGE_PROFILE.source_size_bytes,
    INNOSILICON_T2TZ_PACKAGE_PROFILE.source_sha256,
    tuple(
        (member.name, member.size_bytes, member.sha256, member.role)
        for member in INNOSILICON_T2TZ_PACKAGE_PROFILE.outer_members
    ),
    tuple(
        (member.name, member.size_bytes, member.sha256, member.role)
        for member in INNOSILICON_T2TZ_PACKAGE_PROFILE.inner_members
    ),
)


@dataclass(frozen=True)
class InnosiliconT2tzAnalysis:
    """Machine-readable ceiling for the exact held package."""

    evidence_target: str
    state: str
    source_path: str
    source_size_bytes: int
    source_sha256: str
    outer_members: tuple[InnosiliconT2tzMember, ...]
    inner_members: tuple[InnosiliconT2tzMember, ...]
    hardware_model_claim: str
    software_vendor: str
    software_version: str
    archive_filename_attribution: str
    exact_payload_identity_state: str
    signer_key_pem_sha256: str
    signer_key_spki_sha256: str
    held_master_key_pem_sha256: str
    held_master_key_spki_sha256: str
    payload_signature_state: str
    signer_signature_state: str
    bootstrap_signature_state: str
    signer_integrity_state: str
    external_provenance_state: str
    nested_checksum_state: str
    rootfs_format: str
    rootfs_peb_size_bytes: int
    rootfs_peb_count: int
    kernel_format: str
    kernel_name: str
    writer_sha256: str
    model_gate_state: str
    storage_writes: tuple[InnosiliconT2tzStorageWrite, ...]
    environment_mutations: tuple[str, ...]
    device_contact: str
    network_contact: str
    dcent_build_target: str
    blockers: tuple[str, ...]
    receipt_verified: bool = field(default=False, init=False)
    exact_held_package_admitted: bool = field(default=False, init=False)
    vendor_package_integrity_verified: bool = field(default=False, init=False)
    vendor_package_provenance_verified: bool = field(default=False, init=False)
    physical_board_identity_proven: bool = field(default=False, init=False)
    package_materialization_authorized: bool = field(default=False, init=False)
    toolbox_route_authorized: bool = field(default=False, init=False)
    device_write_authorized: bool = field(default=False, init=False)
    persistent_install_authorized: bool = field(default=False, init=False)
    operator_execution_authorized: bool = field(default=False, init=False)
    dcent_payload_substitution_authorized: bool = field(default=False, init=False)


def _workspace_root(*, _path_type=Path, _error_type=InnosiliconT2tzError) -> Path:
    candidates = (
        _path_type.cwd(),
        _path_type(__file__).resolve(),
        *_path_type(__file__).resolve().parents,
    )
    for candidate in candidates:
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            return candidate
    raise _error_type("workspace root containing held evidence was not found")


def _is_reparse_point(
    path_stat: os.stat_result,
    *,
    _getattr=getattr,
    _reparse_flag=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
    _bool=bool,
) -> bool:
    attributes = _getattr(path_stat, "st_file_attributes", 0)
    return _bool(attributes & _reparse_flag)


def _same_identity(left: os.stat_result, right: os.stat_result) -> bool:
    return (
        left.st_dev,
        left.st_ino,
        left.st_mode,
        left.st_size,
        left.st_nlink,
        left.st_mtime_ns,
    ) == (
        right.st_dev,
        right.st_ino,
        right.st_mode,
        right.st_size,
        right.st_nlink,
        right.st_mtime_ns,
    )


def _same_after_read(left: os.stat_result, right: os.stat_result, *, _same=_same_identity) -> bool:
    return _same(left, right) and left.st_ctime_ns == right.st_ctime_ns


def _read_exact_source(
    source: Path,
    profile: _Profile,
    *,
    _error_type=InnosiliconT2tzError,
    _s_islnk=stat.S_ISLNK,
    _s_isreg=stat.S_ISREG,
    _o_rdonly=os.O_RDONLY,
    _o_binary=getattr(os, "O_BINARY", 0),
    _o_cloexec=getattr(os, "O_CLOEXEC", 0),
    _o_nofollow=getattr(os, "O_NOFOLLOW", 0),
    _os_lstat=os.lstat,
    _os_getcwd=os.getcwd,
    _os_open=os.open,
    _os_read=os.read,
    _os_fstat=os.fstat,
    _os_close=os.close,
    _max_source_bytes=MAX_SOURCE_BYTES,
    _sha256=hashlib.sha256,
    _min=min,
    _len=len,
    _tuple=tuple,
    _reversed=reversed,
    _zip=zip,
    _getattr=getattr,
    _path_type=Path,
    _is_reparse=_is_reparse_point,
    _same_identity_fn=_same_identity,
    _same_after_read_fn=_same_after_read,
    _os_error=OSError,
) -> bytes:
    if source.name != profile.source_name:
        raise _error_type("source basename does not match the exact profile")
    absolute = source if source.is_absolute() else _path_type(_os_getcwd()) / source
    component_paths = _tuple(_reversed((absolute, *absolute.parents)))
    try:
        component_stats = _tuple(_os_lstat(component) for component in component_paths)
    except _os_error as exc:
        raise _error_type(f"source is unavailable: {exc}") from exc
    if _len(component_paths) != _len(component_stats):
        raise _error_type("source component census failed closed")
    for info in component_stats:
        if _s_islnk(info.st_mode) or _is_reparse(info):
            raise _error_type("source path component symlink/reparse point refused")
    before = component_stats[-1]
    if _s_islnk(before.st_mode) or _is_reparse(before):
        raise _error_type("source symlink/reparse point refused")
    if not _s_isreg(before.st_mode) or before.st_nlink != 1:
        raise _error_type("source must be one singly-linked regular file")
    if before.st_size != profile.source_size_bytes:
        raise _error_type("source size does not match the exact profile")
    if before.st_size > _max_source_bytes:
        raise _error_type("source exceeds the parser admission ceiling")
    flags = _o_rdonly | _o_binary | _o_cloexec | _o_nofollow
    try:
        descriptor = _os_open(absolute, flags)
    except _os_error as exc:
        raise _error_type(f"source open failed closed: {exc}") from exc
    try:
        opened = _os_fstat(descriptor)
        if not _same_identity_fn(before, opened):
            raise _error_type("source identity changed while opening")
        remaining = opened.st_size
        chunks: list[bytes] = []
        digest = _sha256()
        while remaining:
            chunk = _os_read(descriptor, _min(1024 * 1024, remaining))
            if not chunk:
                raise _error_type("source was truncated while reading")
            chunks.append(chunk)
            digest.update(chunk)
            remaining -= _len(chunk)
        if _os_read(descriptor, 1):
            raise _error_type("source grew while reading")
        after = _os_fstat(descriptor)
        if (
            not _s_isreg(after.st_mode)
            or after.st_nlink != 1
            or _is_reparse(after)
            or not _same_after_read_fn(opened, after)
        ):
            raise _error_type("source identity changed while reading")
        if digest.hexdigest() != profile.source_sha256:
            raise _error_type("source SHA256 does not match the exact profile")
        try:
            after_components = _tuple(_os_lstat(component) for component in component_paths)
        except _os_error as exc:
            raise _error_type(f"source path changed while reading: {exc}") from exc
        for before_component, after_component in _zip(component_stats, after_components):
            before_identity = (
                before_component.st_dev,
                before_component.st_ino,
                before_component.st_mode,
                before_component.st_nlink,
                before_component.st_size,
                before_component.st_mtime_ns,
                before_component.st_ctime_ns,
                _getattr(before_component, "st_file_attributes", 0),
            )
            after_identity = (
                after_component.st_dev,
                after_component.st_ino,
                after_component.st_mode,
                after_component.st_nlink,
                after_component.st_size,
                after_component.st_mtime_ns,
                after_component.st_ctime_ns,
                _getattr(after_component, "st_file_attributes", 0),
            )
            if (
                _s_islnk(after_component.st_mode)
                or _is_reparse(after_component)
                or before_identity != after_identity
            ):
                raise _error_type("source path component changed while reading")
        return b"".join(chunks)
    finally:
        _os_close(descriptor)


def _parse_exact_tar(
    archive_bytes: bytes,
    expected: tuple[InnosiliconT2tzMember, ...],
    *,
    mode: str,
    label: str,
    _error_type=InnosiliconT2tzError,
    _tuple=tuple,
    _len=len,
    _set=set,
    _any=any,
    _path_type=Path,
    _tar_open=tarfile.open,
    _bytes_io=io.BytesIO,
    _zip=zip,
    _max_member_bytes=MAX_MEMBER_BYTES,
    _max_declared_bytes=MAX_DECLARED_BYTES,
    _sha256=hashlib.sha256,
    _caught=(tarfile.TarError, EOFError, OSError, zlib.error),
) -> dict[str, bytes]:
    expected_names = _tuple(member.name for member in expected)
    if _len(expected_names) != _len(_set(expected_names)):
        raise _error_type(f"internal {label} profile contains duplicates")
    if _any(
        not name or name != _path_type(name).name or "/" in name or "\\" in name
        for name in expected_names
    ):
        raise _error_type(f"internal {label} profile has an unsafe path")
    try:
        with _tar_open(fileobj=_bytes_io(archive_bytes), mode=mode) as archive:
            if archive.pax_headers:
                raise _error_type(f"{label} global PAX headers refused")
            members = archive.getmembers()
            if _tuple(member.name for member in members) != expected_names:
                raise _error_type(f"{label} member order/identity is not exact")
            if _len(members) != _len(expected):
                raise _error_type(f"{label} member count is not exact")
            files: dict[str, bytes] = {}
            declared = 0
            for info, contract in _zip(members, expected):
                if (
                    not info.isreg()
                    or info.linkname
                    or info.sparse is not None
                    or info.pax_headers
                    or info.size != contract.size_bytes
                    or info.size > _max_member_bytes
                ):
                    raise _error_type(f"{label} member structure is not exact: {contract.name}")
                declared += info.size
                if declared > _max_declared_bytes:
                    raise _error_type(f"{label} expanded-size ceiling exceeded")
                stream = archive.extractfile(info)
                if stream is None:
                    raise _error_type(f"{label} member cannot be read: {contract.name}")
                data = stream.read(contract.size_bytes + 1)
                if _len(data) != contract.size_bytes:
                    raise _error_type(f"{label} member size changed: {contract.name}")
                if _sha256(data).hexdigest() != contract.sha256:
                    raise _error_type(f"{label} member SHA256 mismatch: {contract.name}")
                files[contract.name] = data
            return files
    except _caught as exc:
        raise _error_type(f"invalid {label}: {exc}") from exc


def _rsa_key(
    pem: bytes,
    label: str,
    *,
    _load=serialization.load_pem_public_key,
    _rsa_type=rsa.RSAPublicKey,
    _isinstance=isinstance,
    _error_type=InnosiliconT2tzError,
    _caught=(TypeError, ValueError),
) -> rsa.RSAPublicKey:
    try:
        key = _load(pem)
    except _caught as exc:
        raise _error_type(f"invalid {label} RSA PEM") from exc
    if not _isinstance(key, _rsa_type) or key.key_size != 4096:
        raise _error_type(f"{label} must be one 4096-bit RSA public key")
    return key


def _spki_sha256(
    key: rsa.RSAPublicKey,
    *,
    _encoding=serialization.Encoding.DER,
    _format=serialization.PublicFormat.SubjectPublicKeyInfo,
    _sha256=hashlib.sha256,
) -> str:
    encoded = key.public_bytes(
        _encoding,
        _format,
    )
    return _sha256(encoded).hexdigest()


def _verify(
    key: rsa.RSAPublicKey,
    signature: bytes,
    payload: bytes,
    *,
    _padding=padding.PKCS1v15,
    _hash=hashes.SHA256,
    _caught=(InvalidSignature, TypeError, ValueError),
) -> bool:
    try:
        key.verify(signature, payload, _padding(), _hash())
    except _caught:
        return False
    return True


def _one_exact_embedded_pem(
    rootfs: bytes,
    *,
    _pem_begin=_PEM_BEGIN,
    _pem_end=_PEM_END,
    _len=len,
    _sha256=hashlib.sha256,
    _error_type=InnosiliconT2tzError,
) -> bytes:
    start = rootfs.find(_pem_begin)
    if start < 0 or rootfs.find(_pem_begin, start + 1) >= 0:
        raise _error_type("rootfs must contain exactly one public-key marker")
    end = rootfs.find(_pem_end, start)
    if end < 0:
        raise _error_type("rootfs held master public key is truncated")
    pem = rootfs[start : end + _len(_pem_end)]
    if start != 1_770_440 or _len(pem) != 800:
        raise _error_type("rootfs held master public-key placement is not exact")
    if _sha256(pem).hexdigest() != (
        "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071"
    ):
        raise _error_type("rootfs held master public-key hash mismatch")
    return pem


def _validate_rootfs(
    rootfs: bytes,
    *,
    _len=len,
    _peb_bytes=UBI_PEB_BYTES,
    _range=range,
    _int_from_bytes=int.from_bytes,
    _crc32=zlib.crc32,
    _fw_info=_FW_INFO,
    _one_pem=_one_exact_embedded_pem,
    _error_type=InnosiliconT2tzError,
) -> bytes:
    if _len(rootfs) != 159 * _peb_bytes:
        raise _error_type("rootfs UBI geometry is not exact")
    for offset in _range(0, _len(rootfs), _peb_bytes):
        header = rootfs[offset : offset + 64]
        if header[:4] != b"UBI#" or header[4] != 1:
            raise _error_type("rootfs UBI erase-counter header is invalid")
        stored_crc = _int_from_bytes(header[60:64], "big")
        computed_crc = _crc32(header[:60]) ^ 0xFFFFFFFF
        if stored_crc != computed_crc:
            raise _error_type("rootfs UBI erase-counter CRC is invalid")
    marker_offset = rootfs.find(_fw_info)
    if marker_offset != 1_710_488 or rootfs.find(_fw_info, marker_offset + 1) >= 0:
        raise _error_type("exact T2TZ/VNish/3.1.9 rootfs marker is absent")
    return _one_pem(rootfs)


def _validate_uimage(
    image: bytes,
    *,
    _len=len,
    _unpack=struct.unpack,
    _struct_error=struct.error,
    _bytearray=bytearray,
    _crc32=zlib.crc32,
    _error_type=InnosiliconT2tzError,
) -> str:
    if _len(image) != 3_350_160:
        raise _error_type("uImage size is not exact")
    try:
        fields = _unpack(">7I4B32s", image[:64])
    except _struct_error as exc:
        raise _error_type("uImage header is truncated") from exc
    magic, header_crc, timestamp, payload_size, load, entry, data_crc = fields[:7]
    os_id, arch, image_type, compression, raw_name = fields[7:]
    header = _bytearray(image[:64])
    header[4:8] = b"\0\0\0\0"
    payload = image[64:]
    name = raw_name.rstrip(b"\0")
    if (
        magic != 0x27051956
        or header_crc != _crc32(header) & 0xFFFFFFFF
        or timestamp != 1_591_767_972
        or payload_size != _len(payload)
        or load != 0x80008000
        or entry != 0x80008000
        or data_crc != _crc32(payload) & 0xFFFFFFFF
        or (os_id, arch, image_type, compression) != (5, 2, 2, 0)
        or name != b"Linux-4.14.0-inno-g8c75082"
    ):
        raise _error_type("legacy ARM kernel image contract failed")
    return name.decode("ascii")


def _validate_md5_manifest(
    files: dict[str, bytes],
    *,
    _unicode_error=UnicodeDecodeError,
    _error_type=InnosiliconT2tzError,
    _len=len,
    _set=set,
    _md5=hashlib.md5,
) -> None:
    try:
        lines = files["fw.md5"].decode("ascii").splitlines()
    except _unicode_error as exc:
        raise _error_type("fw.md5 is not ASCII") from exc
    expected_names = {"u-boot.bin", "rootfs.ubi", "install.sh", "spl.bin", "uImage"}
    observed: set[str] = _set()
    for line in lines:
        parts = line.split()
        if _len(parts) != 2 or _len(parts[0]) != 32 or parts[1] not in expected_names:
            raise _error_type("fw.md5 member contract is invalid")
        digest, name = parts
        if name in observed or _md5(files[name], usedforsecurity=False).hexdigest() != digest:
            raise _error_type("fw.md5 checksum mismatch")
        observed.add(name)
    if observed != expected_names:
        raise _error_type("fw.md5 coverage is not exact")


def _validate_writer(script: bytes, *, _any=any, _error_type=InnosiliconT2tzError) -> None:
    required = (
        b"CUR_IMAGE_FLAG=$(fw_printenv -n image_flag)",
        b"SPL_DEV=/dev/mtd0",
        b"UBOOT_DEV=/dev/mtd2",
        b"UIMAGE_DEV=/dev/mtd5",
        b"ROOTFS_DEV=/dev/mtd7",
        b"UBOOT_DEV=/dev/mtd1",
        b"UIMAGE_DEV=/dev/mtd4",
        b"ROOTFS_DEV=/dev/mtd6",
        b"flash_erase $SPL_DEV 0x0 0x0",
        b"nandwrite -p -s 0x0 $SPL_DEV spl.bin",
        b"ubiformat $ROOTFS_DEV -f rootfs.ubi -y",
        b"fw_setenv update_flag 1",
        b"fw_setenv image_flag $IMAGE_FLAG",
    )
    forbidden_model_gates = (b"T2TZ", b"fw-info", b"board_name", b"miner_model")
    if _any(marker not in script for marker in required) or _any(
        marker in script for marker in forbidden_model_gates
    ):
        raise _error_type("exact no-model-gate A/B writer contract failed")


def _storage_writes() -> tuple[InnosiliconT2tzStorageWrite, ...]:
    sizes = {
        member.name: member.size_bytes for member in INNOSILICON_T2TZ_PACKAGE_PROFILE.inner_members
    }
    return (
        InnosiliconT2tzStorageWrite(
            "/dev/mtd0", "spl.bin", sizes["spl.bin"], "always present", "erase+nandwrite"
        ),
        InnosiliconT2tzStorageWrite(
            "/dev/mtd2",
            "u-boot.bin",
            sizes["u-boot.bin"],
            "current image_flag=a; target B",
            "erase+nandwrite",
        ),
        InnosiliconT2tzStorageWrite(
            "/dev/mtd5",
            "uImage",
            sizes["uImage"],
            "current image_flag=a; target B",
            "erase+nandwrite",
        ),
        InnosiliconT2tzStorageWrite(
            "/dev/mtd7",
            "rootfs.ubi",
            sizes["rootfs.ubi"],
            "current image_flag=a; target B",
            "ubiformat",
        ),
        InnosiliconT2tzStorageWrite(
            "/dev/mtd1",
            "u-boot.bin",
            sizes["u-boot.bin"],
            "current image_flag is not a; target A",
            "erase+nandwrite",
        ),
        InnosiliconT2tzStorageWrite(
            "/dev/mtd4",
            "uImage",
            sizes["uImage"],
            "current image_flag is not a; target A",
            "erase+nandwrite",
        ),
        InnosiliconT2tzStorageWrite(
            "/dev/mtd6",
            "rootfs.ubi",
            sizes["rootfs.ubi"],
            "current image_flag is not a; target A",
            "ubiformat",
        ),
    )


def _legacy_analyze_innosilicon_t2tz_package(
    evidence_target: str = INNOSILICON_T2TZ_PACKAGE_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> InnosiliconT2tzAnalysis:
    """Admit and analyze the exact local package without extracting or executing."""

    profile = INNOSILICON_T2TZ_PACKAGE_PROFILE
    if evidence_target != profile.evidence_target:
        raise InnosiliconT2tzError("unsupported exact Innosilicon evidence target")
    if source is None:
        root = Path(repo_root) if repo_root is not None else _workspace_root()
        source = root / profile.source_relative
    source = Path(source)
    source_bytes = _read_exact_source(source, profile)
    outer = _parse_exact_tar(source_bytes, profile.outer_members, mode="r:", label="outer tar")
    inner = _parse_exact_tar(
        outer["fw.tar.gz"], profile.inner_members, mode="r:gz", label="nested tar"
    )

    held_master_pem = _validate_rootfs(inner["rootfs.ubi"])
    kernel_name = _validate_uimage(inner["uImage"])
    _validate_md5_manifest(inner)
    _validate_writer(inner["install.sh"])
    signer_key = _rsa_key(outer["sign-public.pem"], "payload signer")
    master_key = _rsa_key(held_master_pem, "held VNish master")
    payload_ok = _verify(signer_key, outer["fw.tar.gz.sig"], outer["fw.tar.gz"])
    signer_ok = _verify(master_key, outer["sign-public.pem.sig"], outer["sign-public.pem"])
    bootstrap_ok = _verify(master_key, outer["runme.sh.sig"], outer["runme.sh"])
    if not (payload_ok and signer_ok and bootstrap_ok):
        raise InnosiliconT2tzError("exact RSA signature chain is invalid")
    if b"Developed by vnish team" not in outer["runme.sh"]:
        raise InnosiliconT2tzError("VNish bootstrap attribution marker is absent")

    return InnosiliconT2tzAnalysis(
        evidence_target=profile.evidence_target,
        state="exact-held-vnish-t2tz-package-integrity-verified-install-denied",
        source_path=str(source),
        source_size_bytes=profile.source_size_bytes,
        source_sha256=profile.source_sha256,
        outer_members=profile.outer_members,
        inner_members=profile.inner_members,
        hardware_model_claim="Innosilicon T2TZ",
        software_vendor="VNish",
        software_version="3.1.9",
        archive_filename_attribution=(
            "misleading: filename says original, admitted bootstrap/rootfs say VNish"
        ),
        exact_payload_identity_state="exact-rootfs-marker-inno-t2tz-vnish-3.1.9",
        signer_key_pem_sha256=hashlib.sha256(outer["sign-public.pem"]).hexdigest(),
        signer_key_spki_sha256=_spki_sha256(signer_key),
        held_master_key_pem_sha256=hashlib.sha256(held_master_pem).hexdigest(),
        held_master_key_spki_sha256=_spki_sha256(master_key),
        payload_signature_state="verified-rsa-pkcs1v15-sha256",
        signer_signature_state="verified-against-held-vnish-master",
        bootstrap_signature_state="verified-against-held-vnish-master",
        signer_integrity_state="internally-consistent-held-vnish-chain",
        external_provenance_state="not-independently-first-party-anchored",
        nested_checksum_state="all-five-md5-values-match-not-a-trust-anchor",
        rootfs_format="ubi-v1-exact-159-peb",
        rootfs_peb_size_bytes=UBI_PEB_BYTES,
        rootfs_peb_count=159,
        kernel_format="legacy-u-boot-arm-linux-kernel-crc-valid",
        kernel_name=kernel_name,
        writer_sha256=hashlib.sha256(inner["install.sh"]).hexdigest(),
        model_gate_state="absent-in-exact-writer",
        storage_writes=_storage_writes(),
        environment_mutations=(
            "fw_setenv update_flag 1 after u-boot write",
            "fw_setenv image_flag to the opposite A/B slot",
        ),
        exact_held_package_admitted=True,
        vendor_package_integrity_verified=True,
        vendor_package_provenance_verified=False,
        physical_board_identity_proven=False,
        package_materialization_authorized=False,
        toolbox_route_authorized=False,
        device_write_authorized=False,
        persistent_install_authorized=False,
        operator_execution_authorized=False,
        dcent_payload_substitution_authorized=False,
        device_contact="none",
        network_contact="none",
        dcent_build_target="",
        blockers=(
            "held VNish master key is recovered from the exact signed payload corpus, not an independently authenticated first-party source",
            "archive filename says original, but exact bootstrap and rootfs identify VNish",
            "exact install.sh contains no T2TZ or other hardware/model admission gate",
            "writer erases/writes SPL and an A/B U-Boot, kernel, and UBI rootfs slot, then changes saved boot flags",
            "no physical board identity, partition-capacity proof, retained console transcript, boot result, or recovery proof is held",
            "the signed vendor payload contract does not authorize DCENT payload substitution",
        ),
    )


def _make_analyzer(
    canonical,
    profile_type,
    member_type,
    write_type,
    analysis_type,
    error_type,
    *,
    module_file,
    path_type,
    str_type,
    tuple_type,
    zip_type,
    read_source,
    parse_tar,
    validate_rootfs,
    validate_uimage,
    validate_md5,
    validate_writer,
    rsa_key,
    spki_sha256,
    verify_signature,
    sha256,
    builtins_mapping,
    function_type,
    object_new,
    set_frozen,
):
    (
        target,
        source_relative,
        source_name,
        source_size,
        source_sha,
        outer_rows,
        inner_rows,
    ) = canonical

    # Admission helpers remain importable for narrow parser unit tests, but
    # their publicly reachable function objects are not a trust dependency.
    # Build private functions from the immutable code objects and detached
    # default dictionaries while the module is importing.  Later mutation of
    # a public helper's ``__code__``/defaults therefore cannot alter admission.
    def private_function(function, replacements=()):
        cloned = function_type(
            function.__code__,
            {"__builtins__": builtins_mapping},
            function.__name__,
            function.__defaults__,
            function.__closure__,
        )
        keyword_defaults = dict(function.__kwdefaults__ or {})
        keyword_defaults.update(replacements)
        cloned.__kwdefaults__ = keyword_defaults
        return cloned

    private_is_reparse = private_function(_is_reparse_point)
    private_same_identity = private_function(_same_identity)
    private_same_after_read = private_function(
        _same_after_read,
        (("_same", private_same_identity),),
    )
    private_one_pem = private_function(_one_exact_embedded_pem)
    read_source = private_function(
        read_source,
        (
            ("_is_reparse", private_is_reparse),
            ("_same_identity_fn", private_same_identity),
            ("_same_after_read_fn", private_same_after_read),
        ),
    )
    parse_tar = private_function(parse_tar)
    validate_rootfs = private_function(
        validate_rootfs,
        (("_one_pem", private_one_pem),),
    )
    validate_uimage = private_function(validate_uimage)
    validate_md5 = private_function(validate_md5)
    validate_writer = private_function(validate_writer)
    rsa_key = private_function(rsa_key)
    spki_sha256 = private_function(spki_sha256)
    verify_signature = private_function(verify_signature)

    def frozen_instance(instance_type, values):
        instance = object_new(instance_type)
        for name, value in values:
            set_frozen(instance, name, value)
        return instance

    def fresh_member(row):
        return frozen_instance(
            member_type,
            tuple_type(
                zip_type(
                    ("name", "size_bytes", "sha256", "role"),
                    row,
                )
            ),
        )

    def fresh_profile():
        return frozen_instance(
            profile_type,
            (
                ("evidence_target", target),
                ("source_relative", source_relative),
                ("source_name", source_name),
                ("source_size_bytes", source_size),
                ("source_sha256", source_sha),
                ("outer_members", tuple_type(fresh_member(row) for row in outer_rows)),
                ("inner_members", tuple_type(fresh_member(row) for row in inner_rows)),
            ),
        )

    def workspace_root():
        resolved_module = path_type(module_file).resolve()
        candidates = (path_type.cwd(), resolved_module, *resolved_module.parents)
        for candidate in candidates:
            if (candidate / "knowledge-base").is_dir() and (
                candidate / "projects/dcent-toolbox"
            ).is_dir():
                return candidate
        raise error_type("workspace root containing held evidence was not found")

    def fresh_writes(profile):
        sizes = {member.name: member.size_bytes for member in profile.inner_members}

        def write(device, payload, condition, operation):
            return frozen_instance(
                write_type,
                (
                    ("device", device),
                    ("payload", payload),
                    ("payload_size_bytes", sizes[payload]),
                    ("condition", condition),
                    ("operation", operation),
                ),
            )

        return (
            write("/dev/mtd0", "spl.bin", "always present", "erase+nandwrite"),
            write(
                "/dev/mtd2",
                "u-boot.bin",
                "current image_flag=a; target B",
                "erase+nandwrite",
            ),
            write(
                "/dev/mtd5",
                "uImage",
                "current image_flag=a; target B",
                "erase+nandwrite",
            ),
            write(
                "/dev/mtd7",
                "rootfs.ubi",
                "current image_flag=a; target B",
                "ubiformat",
            ),
            write(
                "/dev/mtd1",
                "u-boot.bin",
                "current image_flag is not a; target A",
                "erase+nandwrite",
            ),
            write(
                "/dev/mtd4",
                "uImage",
                "current image_flag is not a; target A",
                "erase+nandwrite",
            ),
            write(
                "/dev/mtd6",
                "rootfs.ubi",
                "current image_flag is not a; target A",
                "ubiformat",
            ),
        )

    def analyze(evidence_target=target, source=None, *, repo_root=None):
        """Admit and analyze the exact local package without extracting or executing."""

        profile = fresh_profile()
        if evidence_target != target:
            raise error_type("unsupported exact Innosilicon evidence target")
        if source is None:
            root = path_type(repo_root) if repo_root is not None else workspace_root()
            source = root / source_relative
        source = path_type(source)
        source_bytes = read_source(source, profile)
        outer = parse_tar(source_bytes, profile.outer_members, mode="r:", label="outer tar")
        inner = parse_tar(
            outer["fw.tar.gz"], profile.inner_members, mode="r:gz", label="nested tar"
        )

        held_master_pem = validate_rootfs(inner["rootfs.ubi"])
        kernel_name = validate_uimage(inner["uImage"])
        validate_md5(inner)
        validate_writer(inner["install.sh"])
        signer_key = rsa_key(outer["sign-public.pem"], "payload signer")
        master_key = rsa_key(held_master_pem, "held VNish master")
        payload_ok = verify_signature(signer_key, outer["fw.tar.gz.sig"], outer["fw.tar.gz"])
        signer_ok = verify_signature(
            master_key, outer["sign-public.pem.sig"], outer["sign-public.pem"]
        )
        bootstrap_ok = verify_signature(master_key, outer["runme.sh.sig"], outer["runme.sh"])
        if not (payload_ok and signer_ok and bootstrap_ok):
            raise error_type("exact RSA signature chain is invalid")
        if b"Developed by vnish team" not in outer["runme.sh"]:
            raise error_type("VNish bootstrap attribution marker is absent")

        receipt = frozen_instance(
            analysis_type,
            (
                ("evidence_target", target),
                (
                    "state",
                    "exact-held-vnish-t2tz-package-integrity-verified-install-denied",
                ),
                ("source_path", str_type(source)),
                ("source_size_bytes", source_size),
                ("source_sha256", source_sha),
                ("outer_members", profile.outer_members),
                ("inner_members", profile.inner_members),
                ("hardware_model_claim", "Innosilicon T2TZ"),
                ("software_vendor", "VNish"),
                ("software_version", "3.1.9"),
                (
                    "archive_filename_attribution",
                    "misleading: filename says original, admitted bootstrap/rootfs say VNish",
                ),
                (
                    "exact_payload_identity_state",
                    "exact-rootfs-marker-inno-t2tz-vnish-3.1.9",
                ),
                (
                    "signer_key_pem_sha256",
                    sha256(outer["sign-public.pem"]).hexdigest(),
                ),
                ("signer_key_spki_sha256", spki_sha256(signer_key)),
                ("held_master_key_pem_sha256", sha256(held_master_pem).hexdigest()),
                ("held_master_key_spki_sha256", spki_sha256(master_key)),
                ("payload_signature_state", "verified-rsa-pkcs1v15-sha256"),
                ("signer_signature_state", "verified-against-held-vnish-master"),
                ("bootstrap_signature_state", "verified-against-held-vnish-master"),
                ("signer_integrity_state", "internally-consistent-held-vnish-chain"),
                ("external_provenance_state", "not-independently-first-party-anchored"),
                ("nested_checksum_state", "all-five-md5-values-match-not-a-trust-anchor"),
                ("rootfs_format", "ubi-v1-exact-159-peb"),
                ("rootfs_peb_size_bytes", 131_072),
                ("rootfs_peb_count", 159),
                ("kernel_format", "legacy-u-boot-arm-linux-kernel-crc-valid"),
                ("kernel_name", kernel_name),
                ("writer_sha256", sha256(inner["install.sh"]).hexdigest()),
                ("model_gate_state", "absent-in-exact-writer"),
                ("storage_writes", fresh_writes(profile)),
                (
                    "environment_mutations",
                    (
                        "fw_setenv update_flag 1 after u-boot write",
                        "fw_setenv image_flag to the opposite A/B slot",
                    ),
                ),
                ("device_contact", "none"),
                ("network_contact", "none"),
                ("dcent_build_target", ""),
                (
                    "blockers",
                    (
                        "held VNish master key is recovered from the exact signed payload corpus, not an independently authenticated first-party source",
                        "archive filename says original, but exact bootstrap and rootfs identify VNish",
                        "exact install.sh contains no T2TZ or other hardware/model admission gate",
                        "writer erases/writes SPL and an A/B U-Boot, kernel, and UBI rootfs slot, then changes saved boot flags",
                        "no physical board identity, partition-capacity proof, retained console transcript, boot result, or recovery proof is held",
                        "the signed vendor payload contract does not authorize DCENT payload substitution",
                    ),
                ),
            ),
        )
        for name in (
            "receipt_verified",
            "exact_held_package_admitted",
            "vendor_package_integrity_verified",
            "vendor_package_provenance_verified",
            "physical_board_identity_proven",
            "package_materialization_authorized",
            "toolbox_route_authorized",
            "device_write_authorized",
            "persistent_install_authorized",
            "operator_execution_authorized",
            "dcent_payload_substitution_authorized",
        ):
            set_frozen(receipt, name, False)
        for name in (
            "receipt_verified",
            "exact_held_package_admitted",
            "vendor_package_integrity_verified",
        ):
            set_frozen(receipt, name, True)
        return receipt

    analyze.__name__ = "analyze_innosilicon_t2tz_package"
    return analyze


analyze_innosilicon_t2tz_package = _make_analyzer(
    _ANALYZER_CANONICAL,
    _Profile,
    InnosiliconT2tzMember,
    InnosiliconT2tzStorageWrite,
    InnosiliconT2tzAnalysis,
    InnosiliconT2tzError,
    module_file=__file__,
    path_type=Path,
    str_type=str,
    tuple_type=tuple,
    zip_type=zip,
    read_source=_read_exact_source,
    parse_tar=_parse_exact_tar,
    validate_rootfs=_validate_rootfs,
    validate_uimage=_validate_uimage,
    validate_md5=_validate_md5_manifest,
    validate_writer=_validate_writer,
    rsa_key=_rsa_key,
    spki_sha256=_spki_sha256,
    verify_signature=_verify,
    sha256=hashlib.sha256,
    builtins_mapping=dict(vars(builtins)),
    function_type=FunctionType,
    object_new=object.__new__,
    set_frozen=object.__setattr__,
)
_ANALYZER_CANONICAL = None
_make_analyzer = None
