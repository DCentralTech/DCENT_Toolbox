# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, read-only census of held but unrouted AM2/Xilinx media.

The entries here are evidence that a model-labelled vendor media archive is
held locally.  They are not evidence that DCENT_OS can replace the payload,
that the media has booted, or that any vendor NAND installer is safe to run.

Analysis opens the archive once, verifies its regular-file identity, size, and
SHA256 from that handle, then seeks the same handle to inspect the bounded ZIP
or tar member table, or a single-BMU header plus component hashes. No member is
extracted or materialized. All device, boot, payload-substitution, and
installation authority remains false.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import re
import stat
import tarfile
from typing import BinaryIO, Final, Optional
import zipfile

from dcent_toolbox.bmu.parser import BmuSingleHeader, SINGLE_BMU_HEADER_LEN


MAX_ARCHIVE_BYTES: Final = 64 * 1024 * 1024
S19_PRO_HYDRO_120_ARCHIVE_TARGET: Final = "am2-xil-s19pro-hydro-120"
S19_PRO_HYDRO_120_TARGET: Final = "am2-s19pro-hydro-120"
MAX_ARCHIVE_MEMBERS: Final = 64
MAX_MEMBER_BYTES: Final = 128 * 1024 * 1024
MAX_TOTAL_DECLARED_BYTES: Final = 256 * 1024 * 1024
MAX_MEMBER_NAME_BYTES: Final = 512


@dataclass(frozen=True)
class XilinxHeldMediaProfile:
    board_target: str
    model: str
    relative_path: str
    size_bytes: int
    sha256: str
    archive_format: str
    expected_member_count: int
    expected_regular_member_count: int
    expected_total_declared_bytes: int
    expected_member_names: tuple[str, ...]
    registered_policy_target: bool
    evidence_ceiling: str
    expected_firmware_version: str = ""
    expected_miner_type_hash: Optional[int] = None
    expected_content_bitmap: Optional[int] = None
    expected_component_sha256: tuple[str, ...] = ()


def _modern_profile(
    slug: str,
    board_target: str,
    model: str,
    size_bytes: int,
    sha256: str,
) -> XilinxHeldMediaProfile:
    archive_name = f"vnishfarm-{slug}-xil-sd-v1.2.6-rc5-install.tar.gz"
    image_name = f"vnishfarm-{slug}-xil-sd-v1.2.6-rc5-install.img"
    return XilinxHeldMediaProfile(
        board_target=board_target,
        model=model,
        relative_path=(
            "research/firmware-archive/vnish-farm-2026-05-01/"
            f"antminer/v1.2.6-rc5/{slug}/{archive_name}"
        ),
        size_bytes=size_bytes,
        sha256=sha256,
        archive_format="tar-gzip",
        expected_member_count=1,
        expected_regular_member_count=1,
        expected_total_declared_bytes=52_429_312,
        expected_member_names=(image_name,),
        registered_policy_target=False,
        evidence_ceiling=(
            "exact held vendor SD-install archive and outer raw-image metadata only; "
            "inner disk, boot, signature, and NAND-installer semantics are not admitted"
        ),
    )


HELD_XILINX_MEDIA: Final[dict[str, XilinxHeldMediaProfile]] = {
    "am2-s17plus": XilinxHeldMediaProfile(
        board_target="am2-s17plus",
        model="Antminer S17+",
        relative_path=(
            "research/firmware-archive/vnish-farm-2026-05-01/"
            "antminer/older_models/SD_Antminer-S17+-2.0.4-original.zip"
        ),
        size_bytes=34_294_608,
        sha256="1f5ebc1fef812803a0ea8b6184bf1bb2c162a0c49bae42fc257a1d955aa2fca9",
        archive_format="zip",
        expected_member_count=5,
        expected_regular_member_count=5,
        expected_total_declared_bytes=34_448_931,
        expected_member_names=(
            "Antminer-S17+-2.0.4-original.tar.gz",
            "devicetree.dtb",
            "passwd.txt",
            "uImage",
            "uramdisk.image.gz",
        ),
        registered_policy_target=True,
        evidence_ceiling=(
            "exact held vendor loose-file ZIP metadata; no BOOT.bin/FSBL first stage "
            "and no recovery materialization profile"
        ),
    ),
    "am2-t17plus": XilinxHeldMediaProfile(
        board_target="am2-t17plus",
        model="Antminer T17+",
        relative_path=(
            "research/firmware-archive/vnish-farm-2026-05-01/"
            "antminer/older_models/SD_Antminer-T17+-2.0.4-original.zip"
        ),
        size_bytes=34_277_451,
        sha256="a28b7eabcff289af1a771c216b0dc83e3d5ea716fec30d73f04c51586d3915ea",
        archive_format="zip",
        expected_member_count=5,
        expected_regular_member_count=5,
        expected_total_declared_bytes=34_431_774,
        expected_member_names=(
            "Antminer-T17+-2.0.4-original.tar.gz",
            "devicetree.dtb",
            "passwd.txt",
            "uImage",
            "uramdisk.image.gz",
        ),
        registered_policy_target=True,
        evidence_ceiling=(
            "exact held vendor loose-file ZIP metadata; no BOOT.bin/FSBL first stage "
            "and no recovery materialization profile"
        ),
    ),
    "am2-s17e": XilinxHeldMediaProfile(
        board_target="am2-s17e",
        model="Antminer S17e",
        relative_path=(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/x17/s17e/SD-S17e.zip"
        ),
        size_bytes=48_844_056,
        sha256="74b8b553e39b487a382cb7f1a6def12ba06630bfb6923640650db953fe9f2bbc",
        archive_format="zip",
        expected_member_count=13,
        expected_regular_member_count=11,
        expected_total_declared_bytes=53_860_257,
        expected_member_names=(),
        registered_policy_target=True,
        evidence_ceiling=(
            "exact held stock SD ZIP and bounded outer member metadata only; "
            "member payloads, selector, boot, and recovery remain unverified"
        ),
    ),
    "am2-t17e": XilinxHeldMediaProfile(
        board_target="am2-t17e",
        model="Antminer T17e",
        relative_path=(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/x17/t17e/SD_T17e.zip"
        ),
        size_bytes=48_748_519,
        sha256="5eca68d32fbe724b43a2e66ba9d7d8102efa3f41dee67442c2bbc2d95eb8f238",
        archive_format="zip",
        expected_member_count=11,
        expected_regular_member_count=9,
        expected_total_declared_bytes=53_640_670,
        expected_member_names=(),
        registered_policy_target=True,
        evidence_ceiling=(
            "exact held stock SD ZIP and bounded outer member metadata only; "
            "member payloads, selector, boot, and recovery remain unverified"
        ),
    ),
    "am2-xil-s21e-xp-hydro": XilinxHeldMediaProfile(
        board_target="am2-xil-s21e-xp-hydro",
        model="Antminer S21e XP Hydro",
        relative_path=("Latest Bitmain FW/Antminer-S21e-XP-Hyd.-release-202501061507.bmu"),
        size_bytes=18_155_947,
        sha256="e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491",
        archive_format="single-bmu",
        expected_member_count=7,
        expected_regular_member_count=7,
        expected_total_declared_bytes=18_151_851,
        expected_member_names=(
            "BOOT.bin",
            "devicetree.dtb",
            "uImage",
            "minerfs.image.gz",
            "update.image.gz",
            "crl.tar.gz",
            "miner.btm.tar.gz",
        ),
        registered_policy_target=False,
        evidence_ceiling=(
            "this census invocation proves exact held single-BMU identity, bounded header, "
            "component names, sizes, and hashes only; the separate read-only S21e boot/rootfs "
            "analyzer is not run here; no BoardDesc, payload substitution, boot, install, "
            "recovery, or writer authority"
        ),
        expected_firmware_version="20250106",
        expected_miner_type_hash=0x7AC599F8D7CEF945,
        expected_content_bitmap=0xFE00,
        expected_component_sha256=(
            "e1d25505e66e2c5c153749776a2fe3e67e13fda9eacb74b319f8820f6a122d94",
            "47e56969ce80ae9b1374aea555bf49d3c47637c6207ee33d70a20e7f214e45c0",
            "7344bfb65260c7fe9dd76478040e5642405248c9c409fd12565f7d8d0aac5edd",
            "5c062f0a50fc1475575119352e273651599aedb1d1805ff8ed97fbb0de127e59",
            "b9a9743c7e811d0b6997dbf1df66b02936d23a238589ae2b0e2def62666a6a82",
            "ae7e69ea8c7cfe41dc10e30fcb8c0abd565f5d0eb39d9671c7347d7a866fe035",
            "db8fc594b151db9160ccc4ac6fe180ccd21b1545f5f980d791c40f3ab2f5d0ea",
        ),
    ),
    "am2-xil-s19-88": _modern_profile(
        "s19-88",
        "am2-xil-s19-88",
        "Antminer S19 88T",
        17_207_798,
        "fa74fe014640129af940c571c816d3156b9a27f604df4f2df5ad2d3b65a01148",
    ),
    "am2-xil-s19-hydro": _modern_profile(
        "s19-hydro",
        "am2-xil-s19-hydro",
        "Antminer S19 Hydro",
        17_216_720,
        "e4548392a3449a66f78415dd0e7d351611de0edb0dd9a947eb65609e65a46a4f",
    ),
    "am2-xil-s19a": _modern_profile(
        "s19a",
        "am2-xil-s19a",
        "Antminer S19a",
        17_215_872,
        "59fe85630b45618ca0c6c917a2c1ff10c2a59d412ddfdca85634f8e2522bc22b",
    ),
    "am2-xil-s19apro": _modern_profile(
        "s19apro",
        "am2-xil-s19apro",
        "Antminer S19a Pro",
        17_210_865,
        "103596cce09ed20688a42e3c27f110a2c23146281e64eb852cfa3c4fecd5e8e3",
    ),
    "am2-xil-s19e-xp-hydro": _modern_profile(
        "s19e-xp-hydro",
        "am2-xil-s19e-xp-hydro",
        "Antminer S19E XP Hydro",
        17_214_786,
        "55ffb10bb7b4b3e1820f2124c5ab36dc5bd38028336372218e54d9812dd86570",
    ),
    "am2-xil-s19i": _modern_profile(
        "s19i",
        "am2-xil-s19i",
        "Antminer S19i",
        17_213_260,
        "44642b96620ab21d46ebbc94e1c4d770e4540ab95e377a8378d676580ea75e8d",
    ),
    "am2-xil-s19j-plus": _modern_profile(
        "s19j-plus",
        "am2-xil-s19j-plus",
        "Antminer S19j+",
        17_216_325,
        "7bd0bcbd91483684ae52dd65bb6ce5d080b7e8e10f8442ad33e2831512464d72",
    ),
    "am2-xil-s19j-xp": _modern_profile(
        "s19j-xp",
        "am2-xil-s19j-xp",
        "Antminer S19j XP",
        17_216_318,
        "9edcf1fba02d6fb6f53b1bce842ecdc3eee86192650ab9821a3be483d04c72b1",
    ),
    "am2-xil-s19jpro-plus": _modern_profile(
        "s19jpro-plus",
        "am2-xil-s19jpro-plus",
        "Antminer S19j Pro+",
        17_213_384,
        "bd4b74b67b9078d7a16e484c4c70781211f41d65d2fdfd600282b8514f613d31",
    ),
    "am2-xil-s19kpro": _modern_profile(
        "s19kpro",
        "am2-xil-s19kpro",
        "Antminer S19k Pro",
        17_212_378,
        "a3ac3fa8fa48c23f7bd74f2df452b4940883c05810581becf968eece29a100ef",
    ),
    "am2-xil-s19pro-a": _modern_profile(
        "s19pro-a",
        "am2-xil-s19pro-a",
        "Antminer S19 Pro A",
        17_215_450,
        "bbe73bc28521b621c9321dbcc11290a1829b7208c1fba101cdae2d8a17e6d478",
    ),
    "am2-xil-s19pro-hydro": _modern_profile(
        "s19pro-hydro",
        "am2-xil-s19pro-hydro",
        "Antminer S19 Pro Hydro",
        17_208_839,
        "d0734b5dd9cd00cad6805471fb41a58f6bd98042502f5f32dd4e17a50b2b8a2d",
    ),
    S19_PRO_HYDRO_120_ARCHIVE_TARGET: _modern_profile(
        "s19pro-hydro-120",
        S19_PRO_HYDRO_120_ARCHIVE_TARGET,
        "Antminer S19 Pro Hydro (120)",
        17_208_152,
        "8a961eafcba2c52a52f0dc5b8051a0871fc613cde871e463d924665d3dc9c8cb",
    ),
    "am2-xil-s19pro-plus-hydro": _modern_profile(
        "s19pro-plus-hydro",
        "am2-xil-s19pro-plus-hydro",
        "Antminer S19 Pro+ Hydro",
        17_207_655,
        "516c4bee1b9cfeb91a50a7a6c5a59e0d5697cfe3012fd51927ded66684df9da1",
    ),
    "am2-xil-s19xp-hydro": _modern_profile(
        "s19xp-hydro",
        "am2-xil-s19xp-hydro",
        "Antminer S19 XP Hydro",
        17_210_877,
        "0bc4707ec513e457f0c150105091de6ea4194272f8cb04532d5177acbe86854b",
    ),
    "am2-xil-t19-hydro": _modern_profile(
        "t19-hydro",
        "am2-xil-t19-hydro",
        "Antminer T19 Hydro",
        17_203_585,
        "ed0ad6fbe0dac199020e0ad697ac6be8d761ede5e5a1751748e4764598300023",
    ),
    "am2-xil-t19pro-hydro": _modern_profile(
        "t19pro-hydro",
        "am2-xil-t19pro-hydro",
        "Antminer T19 Pro Hydro",
        17_212_771,
        "15b76867abe125f876741e4b636d3636ee6b6dba9b99c7bd3bf4ee52b971560b",
    ),
    "am2-xil-s21plus-hydro": _modern_profile(
        "s21plus-hydro",
        "am2-xil-s21plus-hydro",
        "Antminer S21+ Hydro",
        17_214_670,
        "55b88cd1c14f934c826ecfd6f8a1e96ebad94413817d0809585a665e62ee78f1",
    ),
    "am2-xil-s21xp-hydro": _modern_profile(
        "s21xp-hydro",
        "am2-xil-s21xp-hydro",
        "Antminer S21 XP Hydro",
        17_218_839,
        "380f6264230dca3b7bf711b15ae93bdb221eeac51887b4a171e7b1b564594485",
    ),
}


@dataclass(frozen=True)
class XilinxHeldArchiveMember:
    name: str
    kind: str
    size_bytes: int
    compressed_size_bytes: Optional[int]


@dataclass(frozen=True)
class XilinxHeldMediaAnalysis:
    board_target: str
    model: str
    state: str
    route_class: str
    registered_policy_target: bool
    archive_path: str
    archive_size_bytes: int
    archive_sha256: str
    archive_format: str
    members: tuple[XilinxHeldArchiveMember, ...]
    member_count: int
    regular_member_count: int
    total_declared_bytes: int
    evidence_ceiling: str
    blockers: tuple[str, ...]
    firmware_version: str = ""
    miner_type_header_hash: Optional[int] = None
    content_bitmap: Optional[int] = None
    component_sha256: tuple[str, ...] = ()
    archive_identity_verified: bool = True
    archive_metadata_verified: bool = True
    analysis_authorized: bool = True
    materialization_authorized: bool = False
    external_media_write_authorized: bool = False
    operator_boot_authorized: bool = False
    dcent_payload_substitution_authorized: bool = False
    dcent_install_authorized: bool = False
    persistent_install_authorized: bool = False
    cold_boot_witnessed: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "not_started"
    proof_scope: str = "exact-held-vendor-archive-outer-metadata-only"

    def to_dict(self) -> dict:
        return asdict(self)


class XilinxHeldMediaError(ValueError):
    """Raised when held-media identity or archive metadata is unsafe."""


def held_xilinx_media_profiles() -> tuple[XilinxHeldMediaProfile, ...]:
    """Return the immutable target ledger without touching the filesystem."""
    return tuple(HELD_XILINX_MEDIA[target] for target in sorted(HELD_XILINX_MEDIA))


def _profile(board_target: str) -> XilinxHeldMediaProfile:
    target = (board_target or "").strip().lower()
    profile = HELD_XILINX_MEDIA.get(target)
    if profile is None:
        choices = ", ".join(sorted(HELD_XILINX_MEDIA))
        raise XilinxHeldMediaError(
            f"unsupported held Xilinx media target {target!r}; expected one of: {choices}"
        )
    return profile


def _resolve_source(corpus_root: Path, profile: XilinxHeldMediaProfile) -> Path:
    supplied_root = Path(corpus_root)
    try:
        root_before = supplied_root.lstat()
        root = supplied_root.resolve(strict=True)
    except OSError as exc:
        raise XilinxHeldMediaError(f"cannot resolve corpus root: {exc}") from exc
    if supplied_root.is_symlink() or not stat.S_ISDIR(root_before.st_mode):
        raise XilinxHeldMediaError("corpus root must be a real directory, not a symlink")

    candidate = root / profile.relative_path
    try:
        resolved = candidate.resolve(strict=True)
        common = Path(os.path.commonpath((str(root), str(resolved))))
    except (OSError, ValueError) as exc:
        raise XilinxHeldMediaError(
            f"cannot resolve held archive for {profile.board_target}: {exc}"
        ) from exc
    if common != root:
        raise XilinxHeldMediaError("held archive escapes the supplied corpus root")
    return candidate


def _safe_member_name(name: str) -> None:
    if not name or "\x00" in name or "\\" in name:
        raise XilinxHeldMediaError(f"unsafe or empty archive member name: {name!r}")
    if len(name.encode("utf-8")) > MAX_MEMBER_NAME_BYTES:
        raise XilinxHeldMediaError("archive member name exceeds the bounded policy")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        raise XilinxHeldMediaError(f"absolute archive member path refused: {name!r}")
    trimmed = name[:-1] if name.endswith("/") else name
    parts = trimmed.split("/")
    if not trimmed or any(part in {"", ".", ".."} for part in parts):
        raise XilinxHeldMediaError(f"unsafe archive member path refused: {name!r}")


def _inspect_zip(handle: BinaryIO) -> tuple[XilinxHeldArchiveMember, ...]:
    members: list[XilinxHeldArchiveMember] = []
    names: set[str] = set()
    try:
        with zipfile.ZipFile(handle, mode="r") as archive:
            infos = archive.infolist()
            if not 0 < len(infos) <= MAX_ARCHIVE_MEMBERS:
                raise XilinxHeldMediaError("ZIP member count is outside the bounded policy")
            total = 0
            for info in infos:
                _safe_member_name(info.filename)
                if info.filename in names:
                    raise XilinxHeldMediaError(
                        f"duplicate ZIP member name refused: {info.filename!r}"
                    )
                names.add(info.filename)
                if info.flag_bits & 0x1:
                    raise XilinxHeldMediaError(
                        f"encrypted ZIP member is unsupported: {info.filename!r}"
                    )
                mode = info.external_attr >> 16
                file_type = stat.S_IFMT(mode)
                is_directory = info.is_dir()
                if file_type == stat.S_IFLNK:
                    raise XilinxHeldMediaError(f"ZIP symlink member refused: {info.filename!r}")
                if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                    raise XilinxHeldMediaError(
                        f"ZIP special-file member refused: {info.filename!r}"
                    )
                if not 0 <= info.file_size <= MAX_MEMBER_BYTES:
                    raise XilinxHeldMediaError("ZIP member size exceeds the bounded policy")
                if not 0 <= info.compress_size <= MAX_ARCHIVE_BYTES:
                    raise XilinxHeldMediaError(
                        "ZIP compressed member size exceeds the bounded policy"
                    )
                total += info.file_size
                if total > MAX_TOTAL_DECLARED_BYTES:
                    raise XilinxHeldMediaError("ZIP declared payload exceeds the bounded policy")
                members.append(
                    XilinxHeldArchiveMember(
                        name=info.filename,
                        kind="directory" if is_directory else "regular",
                        size_bytes=info.file_size,
                        compressed_size_bytes=info.compress_size,
                    )
                )
    except (zipfile.BadZipFile, NotImplementedError) as exc:
        raise XilinxHeldMediaError(f"invalid or unsupported ZIP metadata: {exc}") from exc
    return tuple(members)


def _inspect_tar_gzip(handle: BinaryIO) -> tuple[XilinxHeldArchiveMember, ...]:
    members: list[XilinxHeldArchiveMember] = []
    names: set[str] = set()
    total = 0
    try:
        # Streaming mode lets us reject an oversized declared member before
        # tarfile attempts to seek/decompress through its body.
        with tarfile.open(fileobj=handle, mode="r|gz") as archive:
            for info in archive:
                if len(members) >= MAX_ARCHIVE_MEMBERS:
                    raise XilinxHeldMediaError("tar member count exceeds the bounded policy")
                _safe_member_name(info.name)
                if info.name in names:
                    raise XilinxHeldMediaError(f"duplicate tar member name refused: {info.name!r}")
                names.add(info.name)
                if not (info.isreg() or info.isdir()) or info.issparse():
                    raise XilinxHeldMediaError(
                        f"tar link/special/sparse member refused: {info.name!r}"
                    )
                if not 0 <= info.size <= MAX_MEMBER_BYTES:
                    raise XilinxHeldMediaError("tar member size exceeds the bounded policy")
                total += info.size
                if total > MAX_TOTAL_DECLARED_BYTES:
                    raise XilinxHeldMediaError("tar declared payload exceeds the bounded policy")
                members.append(
                    XilinxHeldArchiveMember(
                        name=info.name,
                        kind="directory" if info.isdir() else "regular",
                        size_bytes=info.size,
                        compressed_size_bytes=None,
                    )
                )
    except (tarfile.TarError, EOFError) as exc:
        raise XilinxHeldMediaError(f"invalid or unsupported tar-gzip metadata: {exc}") from exc
    if not members:
        raise XilinxHeldMediaError("tar archive has no members")
    return tuple(members)


def _inspect_single_bmu(
    handle: BinaryIO,
) -> tuple[tuple[XilinxHeldArchiveMember, ...], dict[str, object]]:
    """Inspect a bounded single-BMU from the already identity-checked handle."""
    handle.seek(0)
    header_bytes = handle.read(SINGLE_BMU_HEADER_LEN)
    try:
        header = BmuSingleHeader.from_bytes(header_bytes)
    except ValueError as exc:
        raise XilinxHeldMediaError(f"invalid single-BMU header: {exc}") from exc
    if header.file_count != header.content_popcount:
        raise XilinxHeldMediaError("single-BMU bitmap/file-count mismatch")
    handle.seek(0, os.SEEK_END)
    file_size = handle.tell()
    if header.expected_file_size() != file_size:
        raise XilinxHeldMediaError("single-BMU size does not match its bounded header")

    names: set[str] = set()
    members: list[XilinxHeldArchiveMember] = []
    component_hashes: list[str] = []
    for descriptor in header.files:
        _safe_member_name(descriptor.name)
        if descriptor.name in names:
            raise XilinxHeldMediaError(
                f"duplicate single-BMU component name refused: {descriptor.name!r}"
            )
        names.add(descriptor.name)
        if not 0 <= descriptor.size <= MAX_MEMBER_BYTES:
            raise XilinxHeldMediaError("single-BMU component exceeds the bounded policy")
        if descriptor.data_offset + descriptor.size > file_size:
            raise XilinxHeldMediaError("single-BMU component extends beyond the container")
        handle.seek(descriptor.data_offset)
        digest = hashlib.sha256()
        remaining = descriptor.size
        while remaining:
            chunk = handle.read(min(1024 * 1024, remaining))
            if not chunk:
                raise XilinxHeldMediaError("single-BMU component is truncated")
            digest.update(chunk)
            remaining -= len(chunk)
        component_hashes.append(digest.hexdigest())
        members.append(
            XilinxHeldArchiveMember(
                name=descriptor.name,
                kind="regular",
                size_bytes=descriptor.size,
                compressed_size_bytes=None,
            )
        )
    return tuple(members), {
        "firmware_version": header.firmware_version,
        "miner_type_header_hash": header.miner_type_hash,
        "content_bitmap": header.content_bitmap,
        "component_sha256": tuple(component_hashes),
    }


def _inspect_same_handle(
    handle: BinaryIO,
    archive_format: str,
) -> tuple[tuple[XilinxHeldArchiveMember, ...], dict[str, object]]:
    handle.seek(0)
    if archive_format == "zip":
        return _inspect_zip(handle), {}
    if archive_format == "tar-gzip":
        return _inspect_tar_gzip(handle), {}
    if archive_format == "single-bmu":
        return _inspect_single_bmu(handle)
    raise XilinxHeldMediaError(f"unsupported pinned archive format: {archive_format}")


def analyze_xilinx_held_media(
    board_target: str,
    corpus_root: Path,
) -> XilinxHeldMediaAnalysis:
    """Verify one exact held archive and inspect only bounded outer metadata."""
    profile = _profile(board_target)
    source = _resolve_source(Path(corpus_root), profile)
    try:
        before = source.lstat()
    except OSError as exc:
        raise XilinxHeldMediaError(f"cannot stat held archive: {exc}") from exc
    if source.is_symlink() or not stat.S_ISREG(before.st_mode):
        raise XilinxHeldMediaError("held archive must be a regular non-symlink file")
    if before.st_nlink != 1:
        raise XilinxHeldMediaError("held archive must not have hard-link aliases")
    if before.st_size != profile.size_bytes or before.st_size > MAX_ARCHIVE_BYTES:
        raise XilinxHeldMediaError(
            f"held archive size mismatch: observed {before.st_size}, expected {profile.size_bytes}"
        )

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(source, flags)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            opened = os.fstat(handle.fileno())
            if not os.path.samestat(before, opened):
                raise XilinxHeldMediaError("held archive identity changed while opening")
            digest = hashlib.sha256()
            observed_size = 0
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                observed_size += len(chunk)
                if observed_size > MAX_ARCHIVE_BYTES:
                    raise XilinxHeldMediaError("held archive exceeds the bounded policy")
                digest.update(chunk)
            hashed = os.fstat(handle.fileno())
            if not os.path.samestat(opened, hashed) or hashed.st_size != observed_size:
                raise XilinxHeldMediaError("held archive identity changed while hashing")
            observed_sha256 = digest.hexdigest()
            if observed_size != profile.size_bytes or observed_sha256 != profile.sha256:
                raise XilinxHeldMediaError(
                    "held archive bytes do not match the exact size/SHA256 ledger"
                )
            members, format_metadata = _inspect_same_handle(handle, profile.archive_format)
            inspected = os.fstat(handle.fileno())
            if not os.path.samestat(opened, inspected) or inspected.st_size != observed_size:
                raise XilinxHeldMediaError(
                    "held archive identity changed while inspecting metadata"
                )
            path_after = source.lstat()
            if not os.path.samestat(opened, path_after):
                raise XilinxHeldMediaError("held archive pathname identity changed during analysis")
    except OSError as exc:
        raise XilinxHeldMediaError(f"cannot safely inspect held archive: {exc}") from exc

    regular_count = sum(member.kind == "regular" for member in members)
    total_declared = sum(member.size_bytes for member in members)
    names = tuple(member.name for member in members)
    if len(members) != profile.expected_member_count:
        raise XilinxHeldMediaError("held archive member count differs from the pinned ledger")
    if regular_count != profile.expected_regular_member_count:
        raise XilinxHeldMediaError(
            "held archive regular-member count differs from the pinned ledger"
        )
    if total_declared != profile.expected_total_declared_bytes:
        raise XilinxHeldMediaError(
            "held archive declared payload size differs from the pinned ledger"
        )
    if profile.expected_member_names and names != profile.expected_member_names:
        raise XilinxHeldMediaError("held archive member names differ from the pinned ledger")
    if (
        profile.expected_firmware_version
        and format_metadata.get("firmware_version") != profile.expected_firmware_version
    ):
        raise XilinxHeldMediaError("single-BMU firmware version differs from the pinned ledger")
    if (
        profile.expected_miner_type_hash is not None
        and format_metadata.get("miner_type_header_hash") != profile.expected_miner_type_hash
    ):
        raise XilinxHeldMediaError("single-BMU miner-type hash differs from the pinned ledger")
    if (
        profile.expected_content_bitmap is not None
        and format_metadata.get("content_bitmap") != profile.expected_content_bitmap
    ):
        raise XilinxHeldMediaError("single-BMU content bitmap differs from the pinned ledger")
    if profile.expected_component_sha256 and (
        format_metadata.get("component_sha256") != profile.expected_component_sha256
    ):
        raise XilinxHeldMediaError("single-BMU component hashes differ from the pinned ledger")

    blockers = (
        "No exact DCENT_OS build/install target is authorized by this census entry.",
        "Archive verification and outer metadata do not prove physical SD selection or boot.",
        "Member payload substitution and vendor NAND-installer execution are forbidden.",
        "No archive member may be materialized or written to block media by this module.",
    )
    return XilinxHeldMediaAnalysis(
        board_target=profile.board_target,
        model=profile.model,
        state="held-vendor-media-verified-analysis-only",
        route_class="vendor-media-evidence-only",
        registered_policy_target=profile.registered_policy_target,
        archive_path=str(source),
        archive_size_bytes=observed_size,
        archive_sha256=observed_sha256,
        archive_format=profile.archive_format,
        members=members,
        member_count=len(members),
        regular_member_count=regular_count,
        total_declared_bytes=total_declared,
        evidence_ceiling=profile.evidence_ceiling,
        blockers=blockers,
        firmware_version=str(format_metadata.get("firmware_version", "")),
        miner_type_header_hash=format_metadata.get("miner_type_header_hash"),
        content_bitmap=format_metadata.get("content_bitmap"),
        component_sha256=format_metadata.get("component_sha256", ()),
        proof_scope=(
            "exact-held-single-bmu-header-and-component-hashes-only"
            if profile.archive_format == "single-bmu"
            else "exact-held-vendor-archive-outer-metadata-only"
        ),
    )


def analyze_xilinx_held_media_corpus(
    corpus_root: Path,
) -> tuple[XilinxHeldMediaAnalysis, ...]:
    """Verify every pinned entry, stopping at the first unsafe archive."""
    return tuple(
        analyze_xilinx_held_media(profile.board_target, corpus_root)
        for profile in held_xilinx_media_profiles()
    )


__all__ = [
    "HELD_XILINX_MEDIA",
    "MAX_ARCHIVE_BYTES",
    "XilinxHeldArchiveMember",
    "XilinxHeldMediaAnalysis",
    "XilinxHeldMediaError",
    "XilinxHeldMediaProfile",
    "analyze_xilinx_held_media",
    "analyze_xilinx_held_media_corpus",
    "held_xilinx_media_profiles",
]
