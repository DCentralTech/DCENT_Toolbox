# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Profile-bound K230 stock-rootfs UBI rebuild and mutation planning.

This module closes the byte/geometry boundary around a filesystem patcher; it
does not extract or modify a filesystem itself. A caller must preserve the
extracted tree's ownership, modes, links, and device nodes, run the rendered
``mkfs.ubifs``/``ubinize`` plan, and supply the resulting immutable bytes for
verification here. Only then can the helper emit a replacement-only KDIMG.

No function performs device, USB, network, signing, or private-key I/O. The
returned records explicitly grant no release, install, runtime, or write
authority.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from pathlib import PurePosixPath
from typing import Any, Mapping

from dcent_toolbox.core.k230_image_build import (
    K230ImageBuildError,
    build_stock_mutation_kdimg,
    image_map_for,
    stock_slot_source_from_k230_aup,
)
from dcent_toolbox.core.kdimg import KdimgBuildResult
from dcent_toolbox.core.ubi_image import UbiImageError, UbiImageEvidence, analyze_ubi_image


class K230UbiPatchError(ValueError):
    """A donor, rebuild plan, or rebuilt UBI violates its exact profile."""


@dataclass(frozen=True)
class K230RootfsPatchProfile:
    """Exact immutable donor and output contract for one rootfs slot."""

    profile_id: str
    model_key: str
    physical_slot_name: str
    slot_offset: int
    slot_size: int
    donor_size: int
    donor_sha256: str
    volume_id: int
    volume_name: str
    volume_type: str
    peb_size: int
    serialized_peb_count: int
    physical_data_peb_count: int
    vid_header_offset: int
    data_offset: int
    min_io_size: int
    leb_size: int
    reserved_pebs: int
    ubifs_max_leb_count: int
    autoresize: bool
    stock_rcs_sha256: str
    stock_busybox_sha256: str
    expected_extracted_file_count: int
    required_init_anchors: tuple[bytes, ...]
    stock_access_binaries_absent: tuple[str, ...]
    access_payload_policy: str


@dataclass(frozen=True)
class K230RootfsPatchPlan:
    """Non-executing tool plan derived from one admitted donor snapshot."""

    profile: K230RootfsPatchProfile
    donor_image_sequence: int
    donor_volume_table_sha256: str
    donor_ubi_integrity_status: str
    mkfs_ubifs_argv_template: tuple[str, ...]
    ubinize_argv_template: tuple[str, ...]
    ubinize_config_template: str
    release_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


@dataclass(frozen=True)
class K230RootfsCandidateEvidence:
    """Verified UBI geometry for one rebuilt rootfs candidate."""

    profile_id: str
    model_key: str
    physical_slot_name: str
    image_size: int
    image_sha256: str
    changed_from_donor: bool
    serialized_peb_count: int
    physical_data_peb_count: int
    ubifs_leb_count: int
    ubifs_max_leb_count: int
    integrity_status: str
    release_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


@dataclass(frozen=True)
class K230RootfsContentEvidence:
    """Bounded content checks for one complete donor filesystem extraction."""

    profile_id: str
    model_key: str
    file_count: int
    stock_rcs_sha256: str
    stock_busybox_sha256: str
    init_anchor_count: int
    stock_access_binaries_present: tuple[str, ...]
    stock_owner_launch_preserved: bool
    filesystem_metadata_verified: bool = False
    static_access_payload_present: bool = False
    patch_ready: bool = False
    release_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


@dataclass(frozen=True)
class K230RootfsMutationBuild:
    """Replacement-only KDIMG plus its non-authorizing candidate evidence."""

    kdimg: KdimgBuildResult
    candidate: K230RootfsCandidateEvidence


NANO3S_MM319_ROOTFS_PROFILE = K230RootfsPatchProfile(
    profile_id="nano3s-mm319-rootfs-v1",
    model_key="nano3s",
    physical_slot_name="rootfs",
    slot_offset=0x1200000,
    slot_size=0x3000000,
    donor_size=21_495_808,
    donor_sha256="69ba50d162aaed3bc821eb219e45cf87e8cbc3dcc3b59efeb2de847732bdea30",
    volume_id=0,
    volume_name="ubi_rootfs_part",
    volume_type="dynamic",
    peb_size=131_072,
    serialized_peb_count=164,
    physical_data_peb_count=162,
    vid_header_offset=2_048,
    data_offset=4_096,
    min_io_size=2_048,
    leb_size=126_976,
    reserved_pebs=331,
    ubifs_max_leb_count=330,
    autoresize=True,
    stock_rcs_sha256="37b5281e4bcd585728b86b26a32a19ec24597d7ec0f85770031a2b9d366a74be",
    stock_busybox_sha256="485a9654fb21ebe2ba24dafcce216ef1a044dcbe9f30df2cc088699dd0e45a46",
    expected_extracted_file_count=1_521,
    required_init_anchors=(
        b"ubiattach /dev/ubi_ctrl -m 9",
        b"mount -t ubifs /dev/ubi1_0  /mntapp",
        b"ubiattach /dev/ubi_ctrl -m 10",
        b"mount -t ubifs /dev/ubi2_0  /data",
        b"/etc/user_permission_chg.sh",
        b"cd /mntapp/release/linux/app",
        b"./mm_miner &",
    ),
    stock_access_binaries_absent=("usr/sbin/sshd", "usr/sbin/dropbear", "usr/bin/dropbear"),
    access_payload_policy="external-static-key-only-service-required",
)

_PROFILES = {"nano3s": NANO3S_MM319_ROOTFS_PROFILE}
_SAFE_CONFIG_BASENAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")


def rootfs_patch_profile_for(model_key: str) -> K230RootfsPatchProfile:
    """Return an exact admitted rootfs patch profile or fail closed."""
    try:
        return _PROFILES[model_key]
    except KeyError:
        raise K230UbiPatchError(
            f"no admitted K230 rootfs patch profile for {model_key!r}"
        ) from None


def _require_exact_profile(profile: K230RootfsPatchProfile) -> None:
    if type(profile) is not K230RootfsPatchProfile or profile != NANO3S_MM319_ROOTFS_PROFILE:
        raise K230UbiPatchError("rootfs patch profile is not the exact admitted Nano 3S profile")


def _rootfs_slot(profile: K230RootfsPatchProfile) -> tuple[int, int]:
    parts = {part.name: part for part in image_map_for(profile.model_key)}
    part = parts.get("rootfs")
    if part is None or len(part.slots) != 1:
        raise K230UbiPatchError("profile model does not have one exact rootfs slot")
    slot = part.slots[0]
    return slot.offset, slot.size


def _require_profile_geometry(
    evidence: UbiImageEvidence,
    profile: K230RootfsPatchProfile,
    *,
    donor: bool,
) -> None:
    expected_image = (
        profile.peb_size,
        profile.vid_header_offset,
        profile.data_offset,
        profile.leb_size,
    )
    actual_image = (
        evidence.peb_size,
        evidence.vid_header_offset,
        evidence.data_offset,
        evidence.leb_size,
    )
    if actual_image != expected_image:
        raise K230UbiPatchError("rootfs UBI image geometry differs from the admitted profile")
    if len(evidence.volumes) != 1:
        raise K230UbiPatchError("rootfs UBI must contain exactly one volume")
    volume = evidence.volumes[0]
    expected_volume = (
        profile.volume_id,
        profile.volume_name,
        profile.volume_type,
        profile.reserved_pebs,
        profile.autoresize,
        profile.leb_size,
        "ubifs",
        profile.min_io_size,
        profile.leb_size,
        profile.ubifs_max_leb_count,
    )
    actual_volume = (
        volume.volume_id,
        volume.name,
        volume.volume_type,
        volume.reserved_pebs,
        volume.autoresize,
        volume.leb_capacity_bytes,
        volume.payload_kind,
        volume.ubifs_min_io_size,
        volume.ubifs_leb_size,
        volume.ubifs_max_leb_count,
    )
    if actual_volume != expected_volume:
        raise K230UbiPatchError("rootfs UBI volume geometry differs from the admitted profile")
    if (
        not volume.logical_blocks_contiguous_from_zero
        or volume.logical_block_min != 0
        or volume.logical_block_max != volume.physical_peb_count - 1
        or volume.ubifs_leb_count != volume.physical_peb_count
        or evidence.peb_count != volume.physical_peb_count + 2
        or volume.physical_peb_count > profile.ubifs_max_leb_count
    ):
        raise K230UbiPatchError("rootfs UBI serialized LEB set is inconsistent")
    if donor and (
        evidence.peb_count != profile.serialized_peb_count
        or volume.physical_peb_count != profile.physical_data_peb_count
    ):
        raise K230UbiPatchError("rootfs donor population differs from the admitted artifact")


def _render_ubinize_config(profile: K230RootfsPatchProfile, ubifs_basename: str) -> str:
    if type(ubifs_basename) is not str or not _SAFE_CONFIG_BASENAME.fullmatch(ubifs_basename):
        raise K230UbiPatchError("UBIFS config image name must be one safe basename")
    return (
        "[rootfs]\n"
        "mode=ubi\n"
        f"image={ubifs_basename}\n"
        f"vol_id={profile.volume_id}\n"
        f"vol_type={profile.volume_type}\n"
        f"vol_name={profile.volume_name}\n"
        "vol_alignment=1\n"
        f"vol_size={profile.reserved_pebs * profile.leb_size}\n"
        "vol_flags=autoresize\n"
    )


def validate_nano3s_rootfs_content_inventory(
    files: Mapping[str, bytes],
) -> K230RootfsContentEvidence:
    """Verify load-bearing content in one complete MM319 rootfs extraction.

    ``files`` must enumerate every extracted non-directory entry by normalized
    relative POSIX path. This check deliberately does not claim that the
    extraction preserved ownership, modes, links, or device nodes; that remains
    a separate Linux build-host gate before a patched filesystem is buildable.
    """
    profile = NANO3S_MM319_ROOTFS_PROFILE
    if not isinstance(files, Mapping):
        raise K230UbiPatchError("rootfs content inventory must be a path-to-bytes mapping")
    if len(files) != profile.expected_extracted_file_count:
        raise K230UbiPatchError(
            "rootfs content inventory does not contain the exact admitted file count"
        )
    normalized: dict[str, bytes] = {}
    for name, data in files.items():
        if type(name) is not str or type(data) is not bytes:
            raise K230UbiPatchError("rootfs content inventory entries must be string/bytes pairs")
        path = PurePosixPath(name)
        if (
            not name
            or "\\" in name
            or "\x00" in name
            or path.is_absolute()
            or path.as_posix() != name
            or any(part in {"", ".", ".."} for part in path.parts)
        ):
            raise K230UbiPatchError(f"rootfs content path is not normalized: {name!r}")
        normalized[name] = data

    try:
        rcs = normalized["etc/init.d/rcS"]
        busybox = normalized["bin/busybox"]
    except KeyError as exc:
        raise K230UbiPatchError(f"rootfs content inventory lacks {exc.args[0]!r}") from exc
    rcs_sha256 = hashlib.sha256(rcs).hexdigest()
    busybox_sha256 = hashlib.sha256(busybox).hexdigest()
    if rcs_sha256 != profile.stock_rcs_sha256:
        raise K230UbiPatchError("rootfs content inventory has the wrong stock rcS")
    if busybox_sha256 != profile.stock_busybox_sha256:
        raise K230UbiPatchError("rootfs content inventory has the wrong static BusyBox")

    cursor = 0
    for anchor in profile.required_init_anchors:
        offset = rcs.find(anchor, cursor)
        if offset < 0:
            raise K230UbiPatchError("stock rcS lacks or reorders a required init anchor")
        cursor = offset + len(anchor)
    present_access = tuple(
        path for path in profile.stock_access_binaries_absent if path in normalized
    )
    if present_access:
        raise K230UbiPatchError(
            "Nano 3S access policy drifted; expected stock access binaries to be absent"
        )
    return K230RootfsContentEvidence(
        profile_id=profile.profile_id,
        model_key=profile.model_key,
        file_count=len(normalized),
        stock_rcs_sha256=rcs_sha256,
        stock_busybox_sha256=busybox_sha256,
        init_anchor_count=len(profile.required_init_anchors),
        stock_access_binaries_present=present_access,
        stock_owner_launch_preserved=True,
    )


def plan_k230_rootfs_patch(stock_rootfs_ubi: bytes, model_key: str) -> K230RootfsPatchPlan:
    """Verify an exact donor and render its non-executing rebuild plan."""
    profile = rootfs_patch_profile_for(model_key)
    _require_exact_profile(profile)
    if type(stock_rootfs_ubi) is not bytes:
        raise K230UbiPatchError("stock rootfs donor must be immutable bytes")
    if (
        len(stock_rootfs_ubi) != profile.donor_size
        or hashlib.sha256(stock_rootfs_ubi).hexdigest() != profile.donor_sha256
    ):
        raise K230UbiPatchError("stock rootfs bytes do not match the exact admitted donor")
    if _rootfs_slot(profile) != (profile.slot_offset, profile.slot_size):
        raise K230UbiPatchError("rootfs patch profile disagrees with the model NAND map")
    try:
        evidence = analyze_ubi_image(stock_rootfs_ubi)
    except UbiImageError as exc:
        raise K230UbiPatchError(f"stock rootfs UBI is invalid: {exc}") from exc
    _require_profile_geometry(evidence, profile, donor=True)
    ubifs_name = "rootfs.ubifs"
    config_name = "ubinize.cfg"
    return K230RootfsPatchPlan(
        profile=profile,
        donor_image_sequence=evidence.image_sequence,
        donor_volume_table_sha256=evidence.volume_table_sha256,
        donor_ubi_integrity_status=evidence.integrity_status,
        mkfs_ubifs_argv_template=(
            "mkfs.ubifs",
            "-q",
            "-r",
            "<EXTRACTED_ROOT>",
            "-o",
            ubifs_name,
            "-m",
            str(profile.min_io_size),
            "-e",
            str(profile.leb_size),
            "-c",
            str(profile.ubifs_max_leb_count),
        ),
        ubinize_argv_template=(
            "ubinize",
            "-o",
            "rootfs.ubi",
            "-m",
            str(profile.min_io_size),
            "-p",
            str(profile.peb_size),
            config_name,
        ),
        ubinize_config_template=_render_ubinize_config(profile, ubifs_name),
    )


def validate_k230_rootfs_candidate(
    rebuilt_rootfs_ubi: bytes,
    plan: K230RootfsPatchPlan,
) -> K230RootfsCandidateEvidence:
    """Verify rebuilt bytes against the donor-derived output geometry."""
    if type(plan) is not K230RootfsPatchPlan:
        raise K230UbiPatchError("candidate validation requires an exact patch plan")
    _require_exact_profile(plan.profile)
    if type(rebuilt_rootfs_ubi) is not bytes or not rebuilt_rootfs_ubi:
        raise K230UbiPatchError("rebuilt rootfs must be nonempty immutable bytes")
    profile = plan.profile
    if len(rebuilt_rootfs_ubi) > profile.slot_size:
        raise K230UbiPatchError("rebuilt rootfs exceeds its exact physical slot")
    try:
        evidence = analyze_ubi_image(rebuilt_rootfs_ubi)
    except UbiImageError as exc:
        raise K230UbiPatchError(f"rebuilt rootfs UBI is invalid: {exc}") from exc
    _require_profile_geometry(evidence, profile, donor=False)
    volume = evidence.volumes[0]
    assert volume.ubifs_leb_count is not None
    assert volume.ubifs_max_leb_count is not None
    digest = hashlib.sha256(rebuilt_rootfs_ubi).hexdigest()
    return K230RootfsCandidateEvidence(
        profile_id=profile.profile_id,
        model_key=profile.model_key,
        physical_slot_name=profile.physical_slot_name,
        image_size=len(rebuilt_rootfs_ubi),
        image_sha256=digest,
        changed_from_donor=digest != profile.donor_sha256,
        serialized_peb_count=evidence.peb_count,
        physical_data_peb_count=volume.physical_peb_count,
        ubifs_leb_count=volume.ubifs_leb_count,
        ubifs_max_leb_count=volume.ubifs_max_leb_count,
        integrity_status=evidence.integrity_status,
    )


def build_nano3s_rootfs_mutation_kdimg(
    stock_aup: bytes,
    rebuilt_rootfs_ubi: bytes,
) -> K230RootfsMutationBuild:
    """Build a Nano 3S KDIMG containing only the verified rootfs replacement."""
    try:
        donor = stock_slot_source_from_k230_aup(stock_aup, "nano3s")
    except K230ImageBuildError as exc:
        raise K230UbiPatchError(f"Nano 3S AUP donor is not admitted: {exc}") from exc
    rootfs = donor.payload_for("rootfs")
    if rootfs is None:
        raise K230UbiPatchError("admitted Nano 3S AUP unexpectedly lacks rootfs bytes")
    plan = plan_k230_rootfs_patch(rootfs.data, "nano3s")
    candidate = validate_k230_rootfs_candidate(rebuilt_rootfs_ubi, plan)
    if not candidate.changed_from_donor:
        raise K230UbiPatchError("rootfs mutation candidate is byte-identical to its donor")
    try:
        result = build_stock_mutation_kdimg(
            donor,
            "nano3s",
            {"rootfs": rebuilt_rootfs_ubi},
            image_info="DCENT Nano 3S rootfs-only first-light mutation",
            board_info="Canaan Nano 3S MM319 stock chain + patched rootfs",
        )
    except K230ImageBuildError as exc:
        raise K230UbiPatchError(f"rootfs-only mutation KDIMG build failed: {exc}") from exc
    if [part.name for part in result.image.partitions] != ["rootfs"]:
        raise K230UbiPatchError("rootfs mutation builder broadened the physical write set")
    return K230RootfsMutationBuild(kdimg=result, candidate=candidate)


__all__ = [
    "K230RootfsCandidateEvidence",
    "K230RootfsContentEvidence",
    "K230RootfsMutationBuild",
    "K230RootfsPatchPlan",
    "K230RootfsPatchProfile",
    "K230UbiPatchError",
    "NANO3S_MM319_ROOTFS_PROFILE",
    "build_nano3s_rootfs_mutation_kdimg",
    "plan_k230_rootfs_patch",
    "rootfs_patch_profile_for",
    "validate_nano3s_rootfs_content_inventory",
    "validate_k230_rootfs_candidate",
]
