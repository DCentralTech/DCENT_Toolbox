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

from dataclasses import dataclass
import hashlib
import io
import os
from pathlib import Path
import stat
import struct
import tarfile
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
    exact_held_package_admitted: bool
    vendor_package_integrity_verified: bool
    vendor_package_provenance_verified: bool
    physical_board_identity_proven: bool
    package_materialization_authorized: bool
    toolbox_route_authorized: bool
    device_write_authorized: bool
    persistent_install_authorized: bool
    operator_execution_authorized: bool
    dcent_payload_substitution_authorized: bool
    device_contact: str
    network_contact: str
    dcent_build_target: str
    blockers: tuple[str, ...]


def _workspace_root() -> Path:
    candidates = (Path.cwd(), Path(__file__).resolve(), *Path(__file__).resolve().parents)
    for candidate in candidates:
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "the toolbox"
        ).is_dir():
            return candidate
    raise InnosiliconT2tzError("workspace root containing held evidence was not found")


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
        raise InnosiliconT2tzError("source basename does not match the exact profile")
    try:
        before = source.lstat()
    except OSError as exc:
        raise InnosiliconT2tzError(f"source is unavailable: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
        raise InnosiliconT2tzError("source symlink/reparse point refused")
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise InnosiliconT2tzError("source must be one singly-linked regular file")
    if before.st_size != profile.source_size_bytes:
        raise InnosiliconT2tzError("source size does not match the exact profile")
    if before.st_size > MAX_SOURCE_BYTES:
        raise InnosiliconT2tzError("source exceeds the parser admission ceiling")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise InnosiliconT2tzError(f"source open failed closed: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if not _same_identity(before, opened):
            raise InnosiliconT2tzError("source identity changed while opening")
        remaining = opened.st_size
        chunks: list[bytes] = []
        digest = hashlib.sha256()
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise InnosiliconT2tzError("source was truncated while reading")
            chunks.append(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise InnosiliconT2tzError("source grew while reading")
        after = os.fstat(descriptor)
        if not _same_identity(opened, after):
            raise InnosiliconT2tzError("source identity changed while reading")
        if digest.hexdigest() != profile.source_sha256:
            raise InnosiliconT2tzError("source SHA256 does not match the exact profile")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _parse_exact_tar(
    archive_bytes: bytes,
    expected: tuple[InnosiliconT2tzMember, ...],
    *,
    mode: str,
    label: str,
) -> dict[str, bytes]:
    expected_names = tuple(member.name for member in expected)
    if len(expected_names) != len(set(expected_names)):
        raise InnosiliconT2tzError(f"internal {label} profile contains duplicates")
    if any(
        not name or name != Path(name).name or "/" in name or "\\" in name
        for name in expected_names
    ):
        raise InnosiliconT2tzError(f"internal {label} profile has an unsafe path")
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode=mode) as archive:
            if archive.pax_headers:
                raise InnosiliconT2tzError(f"{label} global PAX headers refused")
            members = archive.getmembers()
            if tuple(member.name for member in members) != expected_names:
                raise InnosiliconT2tzError(f"{label} member order/identity is not exact")
            if len(members) != len(expected):
                raise InnosiliconT2tzError(f"{label} member count is not exact")
            files: dict[str, bytes] = {}
            declared = 0
            for info, contract in zip(members, expected):
                if (
                    not info.isreg()
                    or info.linkname
                    or info.sparse is not None
                    or info.pax_headers
                    or info.size != contract.size_bytes
                    or info.size > MAX_MEMBER_BYTES
                ):
                    raise InnosiliconT2tzError(
                        f"{label} member structure is not exact: {contract.name}"
                    )
                declared += info.size
                if declared > MAX_DECLARED_BYTES:
                    raise InnosiliconT2tzError(f"{label} expanded-size ceiling exceeded")
                stream = archive.extractfile(info)
                if stream is None:
                    raise InnosiliconT2tzError(f"{label} member cannot be read: {contract.name}")
                data = stream.read(contract.size_bytes + 1)
                if len(data) != contract.size_bytes:
                    raise InnosiliconT2tzError(f"{label} member size changed: {contract.name}")
                if hashlib.sha256(data).hexdigest() != contract.sha256:
                    raise InnosiliconT2tzError(f"{label} member SHA256 mismatch: {contract.name}")
                files[contract.name] = data
            return files
    except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
        raise InnosiliconT2tzError(f"invalid {label}: {exc}") from exc


def _rsa_key(pem: bytes, label: str) -> rsa.RSAPublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (TypeError, ValueError) as exc:
        raise InnosiliconT2tzError(f"invalid {label} RSA PEM") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size != 4096:
        raise InnosiliconT2tzError(f"{label} must be one 4096-bit RSA public key")
    return key


def _spki_sha256(key: rsa.RSAPublicKey) -> str:
    encoded = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(encoded).hexdigest()


def _verify(key: rsa.RSAPublicKey, signature: bytes, payload: bytes) -> bool:
    try:
        key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, TypeError, ValueError):
        return False
    return True


def _one_exact_embedded_pem(rootfs: bytes) -> bytes:
    start = rootfs.find(_PEM_BEGIN)
    if start < 0 or rootfs.find(_PEM_BEGIN, start + 1) >= 0:
        raise InnosiliconT2tzError("rootfs must contain exactly one public-key marker")
    end = rootfs.find(_PEM_END, start)
    if end < 0:
        raise InnosiliconT2tzError("rootfs held master public key is truncated")
    pem = rootfs[start : end + len(_PEM_END)]
    if start != 1_770_440 or len(pem) != 800:
        raise InnosiliconT2tzError("rootfs held master public-key placement is not exact")
    if hashlib.sha256(pem).hexdigest() != (
        "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071"
    ):
        raise InnosiliconT2tzError("rootfs held master public-key hash mismatch")
    return pem


def _validate_rootfs(rootfs: bytes) -> bytes:
    if len(rootfs) != 159 * UBI_PEB_BYTES:
        raise InnosiliconT2tzError("rootfs UBI geometry is not exact")
    for offset in range(0, len(rootfs), UBI_PEB_BYTES):
        header = rootfs[offset : offset + 64]
        if header[:4] != b"UBI#" or header[4] != 1:
            raise InnosiliconT2tzError("rootfs UBI erase-counter header is invalid")
        stored_crc = int.from_bytes(header[60:64], "big")
        computed_crc = zlib.crc32(header[:60]) ^ 0xFFFFFFFF
        if stored_crc != computed_crc:
            raise InnosiliconT2tzError("rootfs UBI erase-counter CRC is invalid")
    marker_offset = rootfs.find(_FW_INFO)
    if marker_offset != 1_710_488 or rootfs.find(_FW_INFO, marker_offset + 1) >= 0:
        raise InnosiliconT2tzError("exact T2TZ/VNish/3.1.9 rootfs marker is absent")
    return _one_exact_embedded_pem(rootfs)


def _validate_uimage(image: bytes) -> str:
    if len(image) != 3_350_160:
        raise InnosiliconT2tzError("uImage size is not exact")
    try:
        fields = struct.unpack(">7I4B32s", image[:64])
    except struct.error as exc:
        raise InnosiliconT2tzError("uImage header is truncated") from exc
    magic, header_crc, timestamp, payload_size, load, entry, data_crc = fields[:7]
    os_id, arch, image_type, compression, raw_name = fields[7:]
    header = bytearray(image[:64])
    header[4:8] = b"\0\0\0\0"
    payload = image[64:]
    name = raw_name.rstrip(b"\0")
    if (
        magic != 0x27051956
        or header_crc != zlib.crc32(header) & 0xFFFFFFFF
        or timestamp != 1_591_767_972
        or payload_size != len(payload)
        or load != 0x80008000
        or entry != 0x80008000
        or data_crc != zlib.crc32(payload) & 0xFFFFFFFF
        or (os_id, arch, image_type, compression) != (5, 2, 2, 0)
        or name != b"Linux-4.14.0-inno-g8c75082"
    ):
        raise InnosiliconT2tzError("legacy ARM kernel image contract failed")
    return name.decode("ascii")


def _validate_md5_manifest(files: dict[str, bytes]) -> None:
    try:
        lines = files["fw.md5"].decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise InnosiliconT2tzError("fw.md5 is not ASCII") from exc
    expected_names = {"u-boot.bin", "rootfs.ubi", "install.sh", "spl.bin", "uImage"}
    observed: set[str] = set()
    for line in lines:
        parts = line.split()
        if len(parts) != 2 or len(parts[0]) != 32 or parts[1] not in expected_names:
            raise InnosiliconT2tzError("fw.md5 member contract is invalid")
        digest, name = parts
        if (
            name in observed
            or hashlib.md5(files[name], usedforsecurity=False).hexdigest() != digest
        ):
            raise InnosiliconT2tzError("fw.md5 checksum mismatch")
        observed.add(name)
    if observed != expected_names:
        raise InnosiliconT2tzError("fw.md5 coverage is not exact")


def _validate_writer(script: bytes) -> None:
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
    if any(marker not in script for marker in required) or any(
        marker in script for marker in forbidden_model_gates
    ):
        raise InnosiliconT2tzError("exact no-model-gate A/B writer contract failed")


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


def analyze_innosilicon_t2tz_package(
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
