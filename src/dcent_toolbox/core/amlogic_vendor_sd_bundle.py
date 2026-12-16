# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, host-only admission for one incomplete Amlogic L9 SD bundle.

The held archive is useful evidence of a vendor SD-card workflow, but it is not
a complete recovery bundle: ``aml_sdc_burn.UBOOT.ENC`` is a 131-byte Git LFS
pointer rather than the referenced 818,688-byte bootloader.  The remaining
opaque encrypted payloads cannot close that gap, and the admitted scripts
explicitly erase flash, write NAND, and change the saved boot environment.

This module therefore admits one byte-exact local archive and may materialize
its five exact members into a new ordinary host directory.  It never writes an
external medium, opens a device, executes a vendor script, contacts a network,
or grants boot, recovery, payload-substitution, or installation authority.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import tarfile
from typing import Optional
import zlib

__all__ = [
    "AMLOGIC_L9_VENDOR_SD_PROFILE",
    "AmlogicVendorSdAnalysis",
    "AmlogicVendorSdError",
    "AmlogicVendorSdMaterialization",
    "AmlogicVendorSdMember",
    "analyze_amlogic_vendor_sd_bundle",
    "materialize_amlogic_vendor_sd_bundle",
]


MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_MEMBER_BYTES = 32 * 1024 * 1024
MAX_TOTAL_MEMBER_BYTES = 48 * 1024 * 1024
MANIFEST_NAME = "dcent-host-evidence-manifest.json"
MANIFEST_SCHEMA = "dcentos.amlogic_incomplete_vendor_sd_bundle.v1"
_LFS_POINTER = (
    b"version https://git-lfs.github.com/spec/v1\n"
    b"oid sha256:5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691\n"
    b"size 818688\n"
)
_AUTOSCRIPT_COMMANDS = (
    b"fatload usb 0 0x2200000 aml_boot_package.enc\n"
    b"nand erase.part boot\n"
    b"nand write 0x2200000 0x2200000 0x1900000\n"
    b'setenv nandboot "nand read 0x2200000 0x2200000 0x1900000; '
    b'go 0x2200000"\n'
    b'setenv bootcmd "run nandboot"\n'
    b"saveenv"
)


class AmlogicVendorSdError(ValueError):
    """An exact Amlogic host-evidence boundary failed closed."""


@dataclass(frozen=True)
class AmlogicVendorSdMember:
    """One exact regular member of the held archive."""

    name: str
    size_bytes: int
    sha256: str
    role: str


@dataclass(frozen=True)
class _Profile:
    evidence_target: str
    archive_label: str
    source_relative: str
    source_name: str
    source_size_bytes: int
    source_sha256: str
    members: tuple[AmlogicVendorSdMember, ...]


AMLOGIC_L9_VENDOR_SD_PROFILE = _Profile(
    evidence_target="held-amlogic-l9-vendor-sd-v1.2.6-rc5",
    archive_label="Antminer L9",
    source_relative=(
        "research/firmware-archive/vnish-farm-2026-05-01/"
        "antminer/v1.2.6-rc5/L9/"
        "vnishfarm-l9-aml-sd-v1.2.6-rc5-install.tar.gz"
    ),
    source_name="vnishfarm-l9-aml-sd-v1.2.6-rc5-install.tar.gz",
    source_size_bytes=41_816_275,
    source_sha256=("0d6efc84852df14e84f09df94d7c251008e88199c47e52be8a2f193768c3c582"),
    members=(
        AmlogicVendorSdMember(
            "aml_autoscript",
            288,
            "17008a3ff72915dc485eaeef3fd69dcb89d68cc801d2fe720c89a1252bb6f3ee",
            "CRC-valid legacy U-Boot script with destructive NAND/env commands",
        ),
        AmlogicVendorSdMember(
            "aml_boot_package.enc",
            19_385_976,
            "0d69bed134a1d75d4750f1c119f4380c5834849e8179b549f7f48fe4955fe5f9",
            "opaque encrypted NAND boot payload",
        ),
        AmlogicVendorSdMember(
            "aml_sdc_burn.UBOOT.ENC",
            131,
            "a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5",
            "Git LFS pointer; referenced SD bootloader bytes are not in the member",
        ),
        AmlogicVendorSdMember(
            "aml_sdc_burn.ini",
            602,
            "a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744",
            "vendor burn recipe requesting bootloader and flash erasure",
        ),
        AmlogicVendorSdMember(
            "aml_upgrade_package_enc.img",
            22_991_024,
            "be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74",
            "opaque encrypted upgrade payload",
        ),
    ),
)


@dataclass(frozen=True)
class AmlogicVendorSdAnalysis:
    """Fail-closed interpretation of the exact held bytes."""

    evidence_target: str
    archive_label: str
    state: str
    source_path: str
    source_size_bytes: int
    source_sha256: str
    members: tuple[AmlogicVendorSdMember, ...]
    autoscript_format: str
    autoscript_name: str
    autoscript_destructive_commands: tuple[str, ...]
    burn_configuration_observations: tuple[str, ...]
    lfs_pointer_oid_sha256: str
    lfs_pointer_expected_size_bytes: int
    bundle_complete: bool
    physical_board_identity_proven: bool
    exact_vendor_recovery_verified: bool
    host_materialization_authorized: bool
    external_media_write_authorized: bool
    operator_boot_authorized: bool
    vendor_writer_execution_authorized: bool
    dcent_payload_substitution_authorized: bool
    persistent_install_authorized: bool
    device_contact: str
    network_contact: str
    dcent_build_target: str
    blockers: tuple[str, ...]


@dataclass(frozen=True)
class AmlogicVendorSdMaterialization:
    """Result of a plan or exact ordinary-directory materialization."""

    analysis: AmlogicVendorSdAnalysis
    state: str
    success: bool
    output_directory: str
    manifest_path: str
    note: str


def _workspace_root() -> Path:
    candidates = (Path.cwd(), *_parents_inclusive(Path(__file__).resolve()))
    for candidate in candidates:
        if (candidate / "knowledge-base").is_dir() and (
            candidate / "projects/dcent-toolbox"
        ).is_dir():
            return candidate
    raise AmlogicVendorSdError("workspace root containing held evidence was not found")


def _parents_inclusive(path: Path) -> tuple[Path, ...]:
    return (path, *path.parents)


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
        raise AmlogicVendorSdError("source basename does not match the exact profile")
    try:
        before = source.lstat()
    except OSError as exc:
        raise AmlogicVendorSdError(f"source is unavailable: {exc}") from exc
    if stat.S_ISLNK(before.st_mode) or _is_reparse_point(before):
        raise AmlogicVendorSdError("source symlink/reparse point refused")
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise AmlogicVendorSdError("source must be one singly-linked regular file")
    if before.st_size != profile.source_size_bytes:
        raise AmlogicVendorSdError("source size does not match the exact profile")
    if before.st_size > MAX_ARCHIVE_BYTES:
        raise AmlogicVendorSdError("source exceeds the parser admission ceiling")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        raise AmlogicVendorSdError(f"source open failed closed: {exc}") from exc
    try:
        opened = os.fstat(descriptor)
        if not _same_identity(before, opened):
            raise AmlogicVendorSdError("source identity changed while opening")
        chunks: list[bytes] = []
        remaining = opened.st_size
        digest = hashlib.sha256()
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise AmlogicVendorSdError("source was truncated while reading")
            chunks.append(chunk)
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise AmlogicVendorSdError("source grew while reading")
        after = os.fstat(descriptor)
        if not _same_identity(opened, after):
            raise AmlogicVendorSdError("source identity changed while reading")
        if digest.hexdigest() != profile.source_sha256:
            raise AmlogicVendorSdError("source SHA256 does not match the exact profile")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _parse_exact_tar(
    archive_bytes: bytes,
    expected: tuple[AmlogicVendorSdMember, ...],
) -> dict[str, bytes]:
    """Return exact regular members; never writes archive-controlled paths."""

    if len(archive_bytes) > MAX_ARCHIVE_BYTES:
        raise AmlogicVendorSdError("archive exceeds the parser admission ceiling")
    expected_names = tuple(member.name for member in expected)
    if len(set(expected_names)) != len(expected_names):
        raise AmlogicVendorSdError("internal member profile contains duplicates")
    if any(
        not name or name != Path(name).name or "/" in name or "\\" in name
        for name in expected_names
    ):
        raise AmlogicVendorSdError("internal member profile contains an unsafe path")
    try:
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as archive:
            if archive.pax_headers:
                raise AmlogicVendorSdError("global PAX headers are not admitted")
            members = archive.getmembers()
            if tuple(member.name for member in members) != expected_names:
                raise AmlogicVendorSdError("archive member order/identity is not exact")
            if len(members) != len(expected):
                raise AmlogicVendorSdError("archive member count is not exact")
            output: dict[str, bytes] = {}
            total = 0
            for info, contract in zip(members, expected):
                if (
                    not info.isreg()
                    or info.linkname
                    or info.sparse is not None
                    or info.pax_headers
                    or info.size != contract.size_bytes
                    or info.size > MAX_MEMBER_BYTES
                ):
                    raise AmlogicVendorSdError(
                        f"archive member structure is not exact: {contract.name}"
                    )
                total += info.size
                if total > MAX_TOTAL_MEMBER_BYTES:
                    raise AmlogicVendorSdError("archive expanded-size ceiling exceeded")
                extracted = archive.extractfile(info)
                if extracted is None:
                    raise AmlogicVendorSdError(f"archive member cannot be read: {contract.name}")
                data = extracted.read(contract.size_bytes + 1)
                if len(data) != contract.size_bytes:
                    raise AmlogicVendorSdError(f"archive member size changed: {contract.name}")
                if hashlib.sha256(data).hexdigest() != contract.sha256:
                    raise AmlogicVendorSdError(f"archive member SHA256 mismatch: {contract.name}")
                output[contract.name] = data
            return output
    except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
        raise AmlogicVendorSdError(f"invalid gzip/tar source: {exc}") from exc


def _validate_autoscript(data: bytes) -> tuple[str, ...]:
    if len(data) != 288:
        raise AmlogicVendorSdError("aml_autoscript size is not exact")
    try:
        fields = struct.unpack(">7I4B32s", data[:64])
    except struct.error as exc:
        raise AmlogicVendorSdError("aml_autoscript header is truncated") from exc
    magic, header_crc, timestamp, payload_size, load, entry, data_crc = fields[:7]
    os_id, arch, image_type, compression, raw_name = fields[7:]
    header = bytearray(data[:64])
    header[4:8] = b"\0\0\0\0"
    payload = data[64:]
    if (
        magic != 0x27051956
        or header_crc != zlib.crc32(header) & 0xFFFFFFFF
        or timestamp != 1_743_527_142
        or payload_size != len(payload)
        or load != 0
        or entry != 0
        or data_crc != zlib.crc32(payload) & 0xFFFFFFFF
        or (os_id, arch, image_type, compression) != (5, 22, 6, 0)
        or raw_name.rstrip(b"\0") != b"Restore autoscript"
        or payload[:8] != struct.pack(">II", len(_AUTOSCRIPT_COMMANDS), 0)
        or payload[8:] != _AUTOSCRIPT_COMMANDS
    ):
        raise AmlogicVendorSdError("aml_autoscript legacy-image contract failed")
    return tuple(line.decode("ascii") for line in _AUTOSCRIPT_COMMANDS.splitlines())


def _validate_semantics(members: dict[str, bytes]) -> tuple[str, ...]:
    commands = _validate_autoscript(members["aml_autoscript"])
    if members["aml_sdc_burn.UBOOT.ENC"] != _LFS_POINTER:
        raise AmlogicVendorSdError("bootloader member is not the exact LFS pointer")
    burn_config = members["aml_sdc_burn.ini"]
    required = (
        b"erase_bootloader    =1",
        b"erase_flash         =1",
        b"reboot              =0",
        b"package     =aml_upgrade_package_enc.img",
    )
    if any(marker not in burn_config for marker in required):
        raise AmlogicVendorSdError("burn configuration contract failed")
    return commands


def analyze_amlogic_vendor_sd_bundle(
    evidence_target: str = AMLOGIC_L9_VENDOR_SD_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
) -> AmlogicVendorSdAnalysis:
    """Admit and interpret the one exact held archive without external action."""

    profile = AMLOGIC_L9_VENDOR_SD_PROFILE
    if evidence_target != profile.evidence_target:
        raise AmlogicVendorSdError("unsupported exact Amlogic evidence target")
    if source is None:
        root = Path(repo_root) if repo_root is not None else _workspace_root()
        source = root / profile.source_relative
    source = Path(source)
    archive_bytes = _read_exact_source(source, profile)
    members = _parse_exact_tar(archive_bytes, profile.members)
    commands = _validate_semantics(members)
    return AmlogicVendorSdAnalysis(
        evidence_target=profile.evidence_target,
        archive_label=profile.archive_label,
        state="exact-held-incomplete-vendor-sd-bundle-verified",
        source_path=str(source),
        source_size_bytes=profile.source_size_bytes,
        source_sha256=profile.source_sha256,
        members=profile.members,
        autoscript_format="legacy-u-boot-script-crc-valid",
        autoscript_name="Restore autoscript",
        autoscript_destructive_commands=commands,
        burn_configuration_observations=(
            "erase_bootloader=1",
            "erase_flash=1",
            "reboot=0",
            "package=aml_upgrade_package_enc.img",
        ),
        lfs_pointer_oid_sha256=("5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691"),
        lfs_pointer_expected_size_bytes=818_688,
        bundle_complete=False,
        physical_board_identity_proven=False,
        exact_vendor_recovery_verified=False,
        host_materialization_authorized=True,
        external_media_write_authorized=False,
        operator_boot_authorized=False,
        vendor_writer_execution_authorized=False,
        dcent_payload_substitution_authorized=False,
        persistent_install_authorized=False,
        device_contact="none",
        network_contact="none",
        dcent_build_target="",
        blockers=(
            "aml_sdc_burn.UBOOT.ENC contains only a Git LFS pointer, not the "
            "referenced 818,688-byte bootloader",
            "both encrypted package members remain opaque and are not validated "
            "as complete or model-compatible payloads",
            "the archive/directory label is not independent physical board identity",
            "the vendor recipes request flash erasure, NAND writes, and saved boot-env "
            "mutation; none are authorized here",
            "no retained boot transcript, recovery outcome, or DCENT payload proof exists",
        ),
    )


def _refuse_non_host_output(output: Path) -> None:
    rendered = str(output)
    lowered = rendered.lower().replace("/", "\\")
    if lowered.startswith(("\\\\.\\", "\\\\?\\", "\\device\\")):
        raise AmlogicVendorSdError("device namespace output refused")
    if re.match(r"^[a-z]:[^\\/]", lowered):
        raise AmlogicVendorSdError("drive-relative output refused")
    if ":" in Path(rendered).name:
        raise AmlogicVendorSdError("alternate data stream output refused")
    if Path(rendered).name.upper().split(".", 1)[0] in {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{number}" for number in range(1, 10)),
        *(f"LPT{number}" for number in range(1, 10)),
    }:
        raise AmlogicVendorSdError("reserved device-name output refused")
    try:
        resolved_parent = output.parent.resolve(strict=True)
    except OSError as exc:
        raise AmlogicVendorSdError(f"output parent is unavailable: {exc}") from exc
    parent_stat = output.parent.lstat()
    if (
        stat.S_ISLNK(parent_stat.st_mode)
        or _is_reparse_point(parent_stat)
        or not stat.S_ISDIR(parent_stat.st_mode)
    ):
        raise AmlogicVendorSdError("output parent must be a real host directory")
    resolved_text = str(resolved_parent).lower().replace("\\", "/")
    if resolved_text == "/dev" or resolved_text.startswith("/dev/"):
        raise AmlogicVendorSdError("device-tree output refused")
    if output.exists() or output.is_symlink():
        raise AmlogicVendorSdError("output directory must not already exist")


def _write_exclusive(path: Path, data: bytes) -> None:
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise AmlogicVendorSdError(f"short host write: {path.name}")
            view = view[written:]
        os.fsync(descriptor)
        os.lseek(descriptor, 0, os.SEEK_SET)
        digest = hashlib.sha256()
        remaining = len(data)
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise AmlogicVendorSdError(f"short host readback: {path.name}")
            digest.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1) or digest.hexdigest() != hashlib.sha256(data).hexdigest():
            raise AmlogicVendorSdError(f"host readback mismatch: {path.name}")
        opened = os.fstat(descriptor)
        current = path.lstat()
        if not _same_identity(opened, current):
            raise AmlogicVendorSdError(f"host output identity changed: {path.name}")
    finally:
        os.close(descriptor)


def materialize_amlogic_vendor_sd_bundle(
    output_directory: Path,
    evidence_target: str = AMLOGIC_L9_VENDOR_SD_PROFILE.evidence_target,
    source: Optional[Path] = None,
    *,
    repo_root: Optional[Path] = None,
    execute: bool = False,
    acknowledge_incomplete_vendor_bundle: bool = False,
) -> AmlogicVendorSdMaterialization:
    """Create exact ordinary host files, never recovery media or a device write."""

    analysis = analyze_amlogic_vendor_sd_bundle(
        evidence_target,
        source,
        repo_root=repo_root,
    )
    source_path = Path(analysis.source_path)
    output = Path(output_directory)
    _refuse_non_host_output(output)
    if not execute:
        return AmlogicVendorSdMaterialization(
            analysis,
            "plan-ready-incomplete-host-evidence-only",
            True,
            str(output),
            str(output / MANIFEST_NAME),
            "No output created; vendor bundle remains incomplete and non-authorizing.",
        )
    if not acknowledge_incomplete_vendor_bundle:
        return AmlogicVendorSdMaterialization(
            analysis,
            "acknowledgement-required",
            False,
            str(output),
            str(output / MANIFEST_NAME),
            "Acknowledge that the held bootloader member is only an LFS pointer.",
        )

    archive_bytes = _read_exact_source(source_path, AMLOGIC_L9_VENDOR_SD_PROFILE)
    member_bytes = _parse_exact_tar(archive_bytes, analysis.members)
    _validate_semantics(member_bytes)
    os.mkdir(output, mode=0o700)
    try:
        for member in analysis.members:
            _write_exclusive(output / member.name, member_bytes[member.name])
        manifest_data = {
            "schema": MANIFEST_SCHEMA,
            **asdict(analysis),
            "proof_stage": "exact_host_directory_materialized",
            "host_materialization_only": True,
            "bundle_complete": False,
            "bootloader_member_is_lfs_pointer": True,
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "vendor_writer_execution_authorized": False,
            "dcent_payload_substitution_authorized": False,
            "persistent_install_authorized": False,
        }
        manifest = output / MANIFEST_NAME
        _write_exclusive(
            manifest,
            (json.dumps(manifest_data, indent=2, sort_keys=True) + "\n").encode(),
        )
        # Re-admit the source after publication so source mutation never produces
        # a successful result.
        analyze_amlogic_vendor_sd_bundle(evidence_target, source_path)
    except Exception:
        # The new directory is intentionally retained as visibly partial.  No
        # pre-existing path is removed or overwritten by failure cleanup.
        raise
    return AmlogicVendorSdMaterialization(
        analysis,
        "exact-incomplete-host-evidence-materialized-readback-verified",
        True,
        str(output),
        str(output / MANIFEST_NAME),
        "Five exact host files created; no recovery/media/device authority granted.",
    )
