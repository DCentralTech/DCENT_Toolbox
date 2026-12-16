# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, host-only AM3 BeagleBone install evidence and materialization.

The held VNish SD archives contain distinct AM335x boot artifacts for the
S19-88, S19j, S19j+, S19j Pro, S19j Pro-A and S19j Pro+. The Pro-A and Pro+
also have separate NAND archives with model-specific ramdisk metadata.
The held Bitmain S19j/S19j+/S19j Pro ``sd2nand``
archives additionally prove a destructive factory recovery flow.  They do not
prove a backup/readback/rollback transaction.  Their twelve-part recovery DTB
also conflicts with the legacy ten-part ``mtdparts`` string embedded in the
held U-Boot payload, so runtime layout identity remains mandatory.

This module therefore does two deliberately narrow things:

* hash and structurally inspect exact, already-held vendor archives; and
* optionally materialize the verified *vendor* SD image as a new regular file.

It never contacts a miner, invokes a helper, opens a block device, or grants a
DCENT_OS persistent-install authority.  The S19j Pro DCENT_OS builder remains
a separate Experimental, cold-boot-pending capability.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import secrets
import stat
import struct
import tarfile
from typing import BinaryIO
import zipfile

from dcent_toolbox.core.classic_aml_candidate import (
    ClassicCandidateError,
    cpio_entries,
    gunzip,
    object_json,
)
from dcent_toolbox.core.uboot_legacy_image import (
    UbootLegacyFormatError,
    parse_uboot_legacy_image,
    require_uboot_legacy_profile,
)

__all__ = [
    "AM3_BB_EVIDENCE_TARGETS",
    "Am3BbEvidenceError",
    "Am3BbInstallEvidence",
    "analyze_am3_bb_install_evidence",
    "list_am3_bb_install_evidence_profiles",
    "materialize_am3_bb_vendor_sd_image",
    "write_am3_bb_install_evidence_report",
]


MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 40 * 1024 * 1024
SECTOR_BYTES = 512
MAX_NAND_INITRAMFS_BYTES = 32 * 1024 * 1024

_CORPUS_ROOT = Path("research/firmware-archive/vnish-farm-2026-05-01")
_STOCK_NAMES = (
    "bin/",
    "bin/update.bmu",
    "devicetree.dtb",
    "devicetree.dtb.sig",
    "miner.btm",
    "miner.btm.sig",
    "uEnv.txt",
    "uImage",
    "uImage.sig",
    "update.image.gz",
    "update.image.gz.sig",
)
_VNISH_PARTITIONS = (
    (0x80, 0x0C, 1, 65_536),
    (0x00, 0x83, 65_537, 4_096),
    (0x00, 0x83, 69_633, 32_768),
    (0x00, 0x00, 0, 0),
)
_VNISH_NAND_GEOMETRY = (
    (0, "spl", 0x0000000, 0x020000),
    (1, "spl-backup1", 0x0020000, 0x020000),
    (2, "spl-backup2", 0x0040000, 0x020000),
    (3, "spl-backup3", 0x0060000, 0x020000),
    (4, "u-boot", 0x0080000, 0x1C0000),
    (5, "bootenv", 0x0240000, 0x020000),
    (6, "fdt", 0x0260000, 0x020000),
    (7, "kernel", 0x0280000, 0x580000),
    (8, "root", 0x0800000, 0x1400000),
    (9, "config", 0x1C00000, 0x200000),
    (10, "sig", 0x1E00000, 0x200000),
    (11, "nvdata", 0x2000000, 0x6000000),
)
_STOCK_RECOVERY_NAND_GEOMETRY = (
    (0, "spl", 0x0000000, 0x020000),
    (1, "spl_backup1", 0x0020000, 0x020000),
    (2, "spl_backup2", 0x0040000, 0x020000),
    (3, "spl_backup3", 0x0060000, 0x020000),
    (4, "u-boot", 0x0080000, 0x1C0000),
    (5, "bootenv", 0x0240000, 0x020000),
    (6, "fdt", 0x0260000, 0x020000),
    (7, "kernel", 0x0280000, 0x500000),
    (8, "root", 0x0800000, 0x1400000),
    (9, "config", 0x1C00000, 0x200000),
    (10, "sig", 0x1E00000, 0x200000),
    (11, "nvdata", 0x2000000, 0x6000000),
)
_STOCK_UBOOT_MTDPARTS = (
    "mtdparts=omap2-nand.0:128k(SPL),128k(SPL.backup1),128k(SPL.backup2),"
    "128k(SPL.backup3),1792k(u-boot),128k(u-boot-env),128k(fdt),5m(kernel),"
    "20m(rootfs),-(usrdata)"
)
_STOCK_SHARED_HASHES = {
    "uEnv.txt": "2f20477db34c7d00e0beed6879dd7acfbd05e21f4b84e862402699f5641358c7",
    "uImage": "a6ed2c06c84e10b4118e76d265f0f2555fd9066f9ca05a8001d76d5269934c1e",
    "devicetree.dtb": "03926d8f61f8b1af900131fd799c8b21635cc4f84bf4020fefed54a4b6232361",
    "update.image.gz": "0605e49e885aa0bce5e5d472ac5d17d4501ca5348e813434c5dd6570002d4619",
}


class Am3BbEvidenceError(ValueError):
    """Raised when exact local source identity or output safety fails."""


@dataclass(frozen=True)
class _VnishNandProfile:
    archive: str
    archive_size: int
    archive_sha256: str
    ramdisk_size: int
    ramdisk_sha256: str
    fw_info_sha256: str
    model: str
    miner: str


@dataclass(frozen=True)
class _Profile:
    target: str
    vendor_model: str
    vnish_archive: str
    vnish_archive_size: int
    vnish_archive_sha256: str
    vnish_image_member: str
    vnish_image_size: int
    vnish_image_sha256: str
    vnish_boot_bin_sha256: str
    vnish_kernel_sha256: str
    vnish_dtb_sha256: str
    vnish_update_sha256: str
    partitions: tuple[tuple[int, int, int, int], ...] = _VNISH_PARTITIONS
    stock_archive: str | None = None
    stock_archive_size: int | None = None
    stock_archive_sha256: str | None = None
    stock_update_bmu_sha256: str | None = None
    stock_component_hashes: tuple[tuple[str, str], ...] = ()
    stock_uboot_mtdparts: str = _STOCK_UBOOT_MTDPARTS
    stock_hardware_variant: str | None = None
    vnish_nand: _VnishNandProfile | None = None
    stock_source_boundary: str | None = None


_PROFILES = {
    "am3-bb-s19-88": _Profile(
        target="am3-bb-s19-88",
        vendor_model="Antminer S19 88T BeagleBone",
        vnish_archive=(
            "antminer/v1.2.6-rc5/s19-88/vnishfarm-s19-88-bb-sd-v1.2.6-rc5-install.tar.gz"
        ),
        vnish_archive_size=15_983_112,
        vnish_archive_sha256=("90258062f4c872a7b92da9728c7b41ccc96a99afc7f7b5b5e062fe5cc92eeeed"),
        vnish_image_member="vnishfarm-s19-88-bb-sd-v1.2.6-rc5-install.img",
        vnish_image_size=52_429_312,
        vnish_image_sha256=("35aaabd2238b3ed0be8f42eba67afdf50a0959bf9d14b55afeb2a05a15cf9cfc"),
        vnish_boot_bin_sha256=("e61ac8ddaa2e5a8e21a665405053eecdc9f0300b437e20ce1ade6441c1d52208"),
        vnish_kernel_sha256=("30f680948c44ee340ff23a62cae3a238802a1bd2837b6e4fb670ae36d65fba7e"),
        vnish_dtb_sha256=("080e7fd2b053e01fcbcb511cb533e8042669ace8dcd2f8cf43d742b1b8a62852"),
        vnish_update_sha256=("25cfe897e96dd2e3b732689de5c5d7362824b69caef4882debeeca597dae12a0"),
    ),
    "am3-bb-s19j": _Profile(
        target="am3-bb-s19j",
        vendor_model="Antminer S19j BeagleBone",
        vnish_archive=("antminer/v1.2.6-rc5/s19j/vnishfarm-s19j-bb-sd-v1.2.6-rc5-install.tar.gz"),
        vnish_archive_size=15_979_862,
        vnish_archive_sha256=("9b8b5c2127ad4a0690b129cb4128f814c5d7afb79033890169e204b19f2c4fe6"),
        vnish_image_member="vnishfarm-s19j-bb-sd-v1.2.6-rc5-install.img",
        vnish_image_size=52_429_312,
        vnish_image_sha256=("f5096d60e2a42848272f83c0faea7ea78680f226b2f864edcf5f7a74cc561e72"),
        vnish_boot_bin_sha256=("afc5c411d53d99fbf7006e65068ab3b8bd81b781e961924f1dc7fc77c1d429eb"),
        vnish_kernel_sha256=("30f680948c44ee340ff23a62cae3a238802a1bd2837b6e4fb670ae36d65fba7e"),
        vnish_dtb_sha256=("080e7fd2b053e01fcbcb511cb533e8042669ace8dcd2f8cf43d742b1b8a62852"),
        vnish_update_sha256=("dc868f6acb74cc99de36f51b4565885ab3682983a1352e1e45a693e5f68c62a5"),
        stock_archive=("stock/x19/s19j/Antminer-S19j-Release-sd2nand-BBCtrl-20210622.zip"),
        stock_archive_size=19_568_022,
        stock_archive_sha256=("03493871e5884e92620f9cf88d3b3dd620763ffbded516f2520cd5089431206c"),
        stock_update_bmu_sha256=(
            "47d5b703f214dce7bbfae19402c3cdb2cf0bfe140b133022b1b157555741ffb4"
        ),
        stock_component_hashes=tuple(_STOCK_SHARED_HASHES.items()),
    ),
    "am3-bb-s19jpro": _Profile(
        target="am3-bb-s19jpro",
        vendor_model="Antminer S19j Pro BeagleBone",
        vnish_archive=(
            "antminer/v1.2.6-rc5/s19jpro/vnishfarm-s19jpro-bb-sd-v1.2.6-rc5-install.tar.gz"
        ),
        vnish_archive_size=15_983_121,
        vnish_archive_sha256=("1b5b2e84bd15039662ddb335b1cc7c1aaa1477c1e17d2170d3d6e7039e3e9a42"),
        vnish_image_member="vnishfarm-s19jpro-bb-sd-v1.2.6-rc5-install.img",
        vnish_image_size=52_429_312,
        vnish_image_sha256=("18e7f76a4e04c31442ba10cdc0a1aea02b2dc03f3c01acf7e96a31f3a29a4e88"),
        vnish_boot_bin_sha256=("3c393f31ea506e3c06612cbf4d6c1c5172826677dded205cc25d06051a4b5246"),
        vnish_kernel_sha256=("30f680948c44ee340ff23a62cae3a238802a1bd2837b6e4fb670ae36d65fba7e"),
        vnish_dtb_sha256=("080e7fd2b053e01fcbcb511cb533e8042669ace8dcd2f8cf43d742b1b8a62852"),
        vnish_update_sha256=("398659f088450640c976f2808924c786c86c62a30c77cdd5137165f7fa68cfb8"),
        stock_archive=("stock/x19/s19jpro/Antminer-S19j-Pro-Release-sd2nand-BBCtrl-20210622.zip"),
        stock_archive_size=19_568_446,
        stock_archive_sha256=("cb3302b81f854a9155c34dec073873114331028c449943758453ea2bbbf89491"),
        stock_update_bmu_sha256=(
            "c32f5b74de973e3d730d87d45a69c75ab654d689e3a7a2ef5a2d076dd66258b0"
        ),
        stock_component_hashes=tuple(_STOCK_SHARED_HASHES.items()),
    ),
    "am3-bb-s19j-plus": _Profile(
        target="am3-bb-s19j-plus",
        vendor_model="Antminer S19j+ BeagleBone",
        vnish_archive=(
            "antminer/v1.2.6-rc5/s19j-plus/vnishfarm-s19j-plus-bb-sd-v1.2.6-rc5-install.tar.gz"
        ),
        vnish_archive_size=17_104_848,
        vnish_archive_sha256=("d6200a2c0b375766bed22107c16eae5bfc96c48ecd7afb545d6c2d5d7df594e3"),
        vnish_image_member="vnishfarm-s19j-plus-bb-sd-v1.2.6-rc5-install.img",
        vnish_image_size=52_429_312,
        vnish_image_sha256=("1cefde513d7a84fede9518606de0b7054c7838e398cdd586ad8200e6c4306277"),
        vnish_boot_bin_sha256=("b33065a6718c3063c030abbc4ef527ee463b1c02fcbf749119aebbf8654ffc0b"),
        vnish_kernel_sha256=("30f680948c44ee340ff23a62cae3a238802a1bd2837b6e4fb670ae36d65fba7e"),
        vnish_dtb_sha256=("080e7fd2b053e01fcbcb511cb533e8042669ace8dcd2f8cf43d742b1b8a62852"),
        vnish_update_sha256=("a3526207b17fd0e3dfc3c114867bb3dc22f422fa5130c4ec9c7b86557a7ca34a"),
        stock_archive="stock/x19/s19j-plus/Antminer-S19j+-Release-sd2nand-BBCtrl-2022-12262043.zip",
        stock_archive_size=19_615_883,
        stock_archive_sha256="98b0d1b9d17b3042981b5032064db2d89bce2781fb7762489145fb405329d403",
        stock_update_bmu_sha256="7c664c1f0f182cf9bc75380f585c96223e1cbdf11327ac998227acd0b7aea6b4",
        stock_component_hashes=tuple(_STOCK_SHARED_HASHES.items()),
        stock_uboot_mtdparts=_STOCK_UBOOT_MTDPARTS.replace(",-(usrdata)", ", -(usrdata)"),
        stock_hardware_variant="BBCtrl_BHB42701",
    ),
    "am3-bb-s19jpro-a": _Profile(
        target="am3-bb-s19jpro-a",
        vendor_model="Antminer S19j Pro-A BeagleBone",
        vnish_archive=(
            "antminer/v1.2.6-rc5/s19jpro-a/vnishfarm-s19jpro-a-bb-sd-v1.2.6-rc5-install.tar.gz"
        ),
        vnish_archive_size=15_982_158,
        vnish_archive_sha256="366487e9ea31900f29ae6d4d0125a3bb4afb75de3d13cf1fb9e7a53091a44a7f",
        vnish_image_member="vnishfarm-s19jpro-a-bb-sd-v1.2.6-rc5-install.img",
        vnish_image_size=52_429_312,
        vnish_image_sha256="6e561d8c2ca967929e36b845de43d4588785ebab5c242c1cd408796250460982",
        vnish_boot_bin_sha256="c437520bcf222a7cac1a710845c75a6fce6aeb87efb1254e1324ac69f1f53487",
        vnish_kernel_sha256="30f680948c44ee340ff23a62cae3a238802a1bd2837b6e4fb670ae36d65fba7e",
        vnish_dtb_sha256="080e7fd2b053e01fcbcb511cb533e8042669ace8dcd2f8cf43d742b1b8a62852",
        vnish_update_sha256="3af1d4d2143c884a94bad927323bcd0afdf808ee9821ed0400045725f745627a",
        vnish_nand=_VnishNandProfile(
            archive=("antminer/v1.2.6-rc5/s19jpro-a/"
                     "vnishfarm-s19jpro-a-bb-nand-v1.2.6-rc5-install.tar.gz"),
            archive_size=16_110_473,
            archive_sha256="37ddb3be5e224c15df665da2689b3a49fdbb8493001c423060a54706f3b8e768",
            ramdisk_size=13_316_937,
            ramdisk_sha256="5b6f8a4a9ed474efa989f22280449cd5edd26f693942231b9c1b09781eb5a887",
            fw_info_sha256="1203a0357e82eb75320655b7943e500e71026181887d2f55c9608e37408a76e4",
            model="s19jpro-a",
            miner="Antminer S19j Pro A",
        ),
        stock_source_boundary=(
            "The separately authenticated December 2022 BBCtrl_BHB42601_A merged BMU "
            "provides stock boot-input evidence only."
        ),
    ),
    "am3-bb-s19jpro-plus": _Profile(
        target="am3-bb-s19jpro-plus",
        vendor_model="Antminer S19j Pro+ BeagleBone",
        vnish_archive=("antminer/v1.2.6-rc5/s19jpro-plus/"
                       "vnishfarm-s19jpro-plus-bb-sd-v1.2.6-rc5-install.tar.gz"),
        vnish_archive_size=15_981_951,
        vnish_archive_sha256="4d78f571b0b4b244bc27bf6c10f995c12f806aea7462e7fefbff9bfcca568da1",
        vnish_image_member="vnishfarm-s19jpro-plus-bb-sd-v1.2.6-rc5-install.img",
        vnish_image_size=52_429_312,
        vnish_image_sha256="3d8370bb18edce954a4dc8dd19a8cde3bc4140acf082c3ae4d2809e355899dc8",
        vnish_boot_bin_sha256="2eabd9e1e7db6ed23287e6ac09d98d80d3c68df700f335963bc31f0f537790ae",
        vnish_kernel_sha256="30f680948c44ee340ff23a62cae3a238802a1bd2837b6e4fb670ae36d65fba7e",
        vnish_dtb_sha256="080e7fd2b053e01fcbcb511cb533e8042669ace8dcd2f8cf43d742b1b8a62852",
        vnish_update_sha256="841d6604a3993711669d955c9de313df534131ee4b7c6cb00cf3edf545cec257",
        vnish_nand=_VnishNandProfile(
            archive=("antminer/v1.2.6-rc5/s19jpro-plus/"
                     "vnishfarm-s19jpro-plus-bb-nand-v1.2.6-rc5-install.tar.gz"),
            archive_size=16_112_856,
            archive_sha256="31bef4130c578cc2b149d3659130fae0f192801000c7aab2b522fb5b73d80833",
            ramdisk_size=13_319_113,
            ramdisk_sha256="0a0ba753d564446d12c659dab7f6159e5c5e649489921d8bd27c887b9030136d",
            fw_info_sha256="d2fabf2ffeed0f4818fb934274948bf9b37cd700303c3731e8d2e2e0928c83c5",
            model="s19jpro-plus",
            miner="Antminer S19j Pro+",
        ),
        stock_source_boundary="The held June 2023 S19j Pro+ merged stock BMU has no BBCtrl component.",
    ),
}
AM3_BB_EVIDENCE_TARGETS = tuple(_PROFILES)


@dataclass(frozen=True)
class Am3BbSourceEvidence:
    role: str
    path: str
    size: int
    sha256: str
    state: str = "exact-held-regular-file-verified"


@dataclass(frozen=True)
class Am3BbNandEvidence:
    archive: Am3BbSourceEvidence
    components: tuple[Am3BbSourceEvidence, ...]
    fw_info_sha256: str
    firmware_identity: dict[str, str]


@dataclass(frozen=True)
class Am3BbInstallEvidence:
    board_target: str
    vendor_model: str
    state: str
    proof_scope: str
    proof_ceiling: str
    vnish_sd_archive: Am3BbSourceEvidence
    vnish_sd_image_member: str
    vnish_sd_image_size: int
    vnish_sd_image_sha256: str
    vnish_boot_bin_sha256: str
    vnish_kernel_sha256: str
    vnish_dtb_sha256: str
    vnish_update_sha256: str
    sd_partition_geometry: tuple[dict[str, int], ...]
    model_specific_boot_artifact: bool
    vnish_dtb_nand_geometry: tuple[dict[str, int | str], ...]
    stock_recovery_archive: Am3BbSourceEvidence | None
    stock_recovery_layout: str
    stock_recovery_dtb_nand_geometry: tuple[dict[str, int | str], ...]
    stock_embedded_uboot_mtdparts: str | None
    stock_layout_sources_conflict: bool
    stock_recovery_behavior: tuple[str, ...]
    root_escalation_evidence: str
    dcent_payload_state: str
    blockers: tuple[str, ...]
    vendor_sd_host_file_materialization_authorized: bool = True
    dcent_external_media_write_authorized_by_this_evidence: bool = False
    persistent_install_authorized: bool = False
    raw_nand_write_authorized: bool = False
    boot_witness: str = "not_observed_by_this_analyzer"
    device_contact: str = "none"
    network_contact: str = "none"
    helper_execution: str = "none"
    vnish_nand_install_evidence: Am3BbNandEvidence | None = None

    def to_dict(self) -> dict[str, object]:
        report = asdict(self)
        if self.vnish_nand_install_evidence is None:
            del report["vnish_nand_install_evidence"]
        return report


def list_am3_bb_install_evidence_profiles() -> tuple[dict[str, object], ...]:
    """List exact pinned profiles without opening the corpus or granting authority."""

    return tuple(
        {
            "board_target": profile.target,
            "vendor_model": profile.vendor_model,
            "profile_state": "pinned-held-source-declaration-unverified-this-run",
            "route_kind": "vendor-host-artifact",
            "dcent_route_kind": (
                "external-removable-media" if profile.target == "am3-bb-s19jpro" else "none"
            ),
            "vnish_archive": (_CORPUS_ROOT / profile.vnish_archive).as_posix(),
            "vnish_archive_sha256": profile.vnish_archive_sha256,
            "vnish_image_sha256": profile.vnish_image_sha256,
            "vnish_boot_bin_sha256": profile.vnish_boot_bin_sha256,
            **({
                "vnish_nand_archive": (_CORPUS_ROOT / profile.vnish_nand.archive).as_posix(),
                "vnish_nand_archive_sha256": profile.vnish_nand.archive_sha256,
            } if profile.vnish_nand is not None else {}),
            "stock_recovery_held": profile.stock_archive is not None,
            "proof_ceiling": (
                "profile inventory only; run exact analysis to verify held bytes; "
                "vendor image is not a DCENT_OS image or install proof"
            ),
            "host_file_materialization_available": True,
            "device_contact_authorized": False,
            "network_contact_authorized": False,
            "block_device_write_authorized": False,
            "persistent_install_authorized": False,
        }
        for profile in _PROFILES.values()
    )


def _profile(board_target: str) -> _Profile:
    try:
        return _PROFILES[board_target]
    except KeyError as exc:
        raise Am3BbEvidenceError(
            f"board_target must be one of {tuple(_PROFILES)!r}; got {board_target!r}"
        ) from exc


def _workspace_root(workspace_root: Path) -> Path:
    supplied = Path(workspace_root)
    if supplied.is_symlink():
        raise Am3BbEvidenceError("workspace_root must not be a symlink")
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise Am3BbEvidenceError(f"cannot resolve workspace_root: {exc}") from exc
    if not root.is_dir():
        raise Am3BbEvidenceError("workspace_root must be a directory")
    return root


def _open_regular(path: Path, role: str, expected_size: int) -> int:
    try:
        identity = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise Am3BbEvidenceError(f"missing or unreadable {role}: {path}: {exc}") from exc
    if stat.S_ISLNK(identity.st_mode) or not stat.S_ISREG(identity.st_mode):
        raise Am3BbEvidenceError(f"{role} must be a regular non-symlink file")
    if identity.st_nlink != 1:
        raise Am3BbEvidenceError(f"{role} must not be multiply linked")
    if identity.st_size != expected_size or identity.st_size > MAX_ARCHIVE_BYTES:
        raise Am3BbEvidenceError(f"{role} size does not match the exact held artifact")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Am3BbEvidenceError(f"cannot safely open {role}: {exc}") from exc
    opened = os.fstat(descriptor)
    if (
        not stat.S_ISREG(opened.st_mode)
        or opened.st_nlink != 1
        or (identity.st_dev, identity.st_ino, identity.st_size)
        != (opened.st_dev, opened.st_ino, opened.st_size)
    ):
        os.close(descriptor)
        raise Am3BbEvidenceError(f"{role} identity changed before inspection")
    return descriptor


def _hash_fd(descriptor: int) -> str:
    os.lseek(descriptor, 0, os.SEEK_SET)
    digest = hashlib.sha256()
    while True:
        chunk = os.read(descriptor, 1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
    os.lseek(descriptor, 0, os.SEEK_SET)
    return digest.hexdigest()


def _hash_stream(stream: BinaryIO, *, first_sector: bytearray | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        if first_sector is not None and len(first_sector) < SECTOR_BYTES:
            first_sector.extend(chunk[: SECTOR_BYTES - len(first_sector)])
        digest.update(chunk)
        total += len(chunk)
    return digest.hexdigest(), total


def _check_mbr(sector: bytes, profile: _Profile) -> None:
    if len(sector) != SECTOR_BYTES or sector[510:512] != b"\x55\xaa":
        raise Am3BbEvidenceError("VNish SD image lacks an exact DOS MBR signature")
    observed = []
    for index in range(4):
        entry = sector[446 + index * 16 : 462 + index * 16]
        observed.append((entry[0], entry[4], *struct.unpack_from("<II", entry, 8)))
    if tuple(observed) != profile.partitions:
        raise Am3BbEvidenceError("VNish SD image partition geometry is not exact")


def _inspect_vnish_archive(root: Path, profile: _Profile) -> Am3BbSourceEvidence:
    relative = _CORPUS_ROOT / profile.vnish_archive
    path = root / relative
    descriptor = _open_regular(path, "VNish SD archive", profile.vnish_archive_size)
    try:
        before = os.fstat(descriptor)
        if _hash_fd(descriptor) != profile.vnish_archive_sha256:
            raise Am3BbEvidenceError("VNish SD archive SHA256 does not match the exact pin")
        with os.fdopen(os.dup(descriptor), "rb") as source:
            with tarfile.open(fileobj=source, mode="r:gz") as archive:
                members = archive.getmembers()
                if len(members) != 1:
                    raise Am3BbEvidenceError("VNish archive must contain exactly one member")
                member = members[0]
                if (
                    not member.isfile()
                    or member.name != profile.vnish_image_member
                    or member.size != profile.vnish_image_size
                    or member.linkname
                ):
                    raise Am3BbEvidenceError("VNish archive image member is not exact")
                stream = archive.extractfile(member)
                if stream is None:
                    raise Am3BbEvidenceError("VNish archive image member cannot be read")
                first_sector = bytearray()
                image_sha, image_size = _hash_stream(stream, first_sector=first_sector)
                if image_size != profile.vnish_image_size:
                    raise Am3BbEvidenceError("VNish SD image size changed while reading")
                if image_sha != profile.vnish_image_sha256:
                    raise Am3BbEvidenceError("VNish SD image SHA256 does not match the exact pin")
                _check_mbr(bytes(first_sector), profile)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ) or _hash_fd(descriptor) != profile.vnish_archive_sha256:
            raise Am3BbEvidenceError("VNish SD archive changed while inspected")
    except (OSError, tarfile.TarError) as exc:
        if isinstance(exc, Am3BbEvidenceError):
            raise
        raise Am3BbEvidenceError(f"cannot inspect VNish SD archive: {exc}") from exc
    finally:
        os.close(descriptor)
    return Am3BbSourceEvidence(
        role="vnish-v1.2.6-rc5-sd-install-archive",
        path=relative.as_posix(),
        size=profile.vnish_archive_size,
        sha256=profile.vnish_archive_sha256,
    )


def _nand_firmware_identity(data: bytes, nand: _VnishNandProfile) -> dict[str, str]:
    try:
        image = require_uboot_legacy_profile(
            parse_uboot_legacy_image(data),
            os_id=5,
            architecture_id=2,
            image_type_id=3,
            compression_id=1,
        )
        entries = cpio_entries(gunzip(image.payload, MAX_NAND_INITRAMFS_BYTES))
        fields, fw_info = entries["etc/fw-info"]
        if not stat.S_ISREG(fields[1]) or fields[4] != 1:
            raise Am3BbEvidenceError("VNish NAND etc/fw-info must be a single-link regular file")
        if len(fw_info) > 4096 or hashlib.sha256(fw_info).hexdigest() != nand.fw_info_sha256:
            raise Am3BbEvidenceError("VNish NAND etc/fw-info SHA256 or size does not match")
        observed = object_json(fw_info)
    except (UbootLegacyFormatError, ClassicCandidateError, UnicodeError, KeyError) as exc:
        raise Am3BbEvidenceError(f"cannot inspect VNish NAND ramdisk identity: {exc}") from exc
    expected = {
        "fw_name": "Vnish",
        "fw_version": "1.2.6-rc5",
        "install_type": "nand",
        "miner": nand.miner,
        "model": nand.model,
        "platform": "bb",
    }
    if any(observed.get(key) != value for key, value in expected.items()):
        raise Am3BbEvidenceError("VNish NAND etc/fw-info does not identify the exact BBCtrl model")
    return expected


def _inspect_vnish_nand_archive(root: Path, profile: _Profile) -> Am3BbNandEvidence | None:
    nand = profile.vnish_nand
    if nand is None:
        return None

    relative = _CORPUS_ROOT / nand.archive
    descriptor = _open_regular(root / relative, "VNish NAND archive", nand.archive_size)
    expected = (
        ("devicetree.dtb", 30_823, profile.vnish_dtb_sha256),
        ("uImage", 3_056_896, profile.vnish_kernel_sha256),
        ("uramdisk.image.gz", nand.ramdisk_size, nand.ramdisk_sha256),
    )
    components = []
    try:
        before = os.fstat(descriptor)
        if _hash_fd(descriptor) != nand.archive_sha256:
            raise Am3BbEvidenceError("VNish NAND archive SHA256 does not match the exact pin")
        with os.fdopen(os.dup(descriptor), "rb") as source:
            with tarfile.open(fileobj=source, mode="r|gz") as archive:
                for name, size, digest in expected:
                    member = archive.next()
                    if (
                        member is None or not member.isfile() or member.name != name
                        or member.size != size or member.linkname or member.sparse is not None
                    ):
                        raise Am3BbEvidenceError(f"VNish NAND archive member is not exact: {name}")
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise Am3BbEvidenceError(f"VNish NAND archive member cannot be read: {name}")
                    with stream:
                        body = stream.read(size + 1)
                    if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
                        raise Am3BbEvidenceError(f"VNish NAND component SHA256 or size mismatch: {name}")
                    components.append(Am3BbSourceEvidence(
                        role=name, path=name, size=size, sha256=digest,
                        state="exact-held-archive-member-verified",
                    ))
                if archive.next() is not None:
                    raise Am3BbEvidenceError("VNish NAND archive contains an unexpected member")
        # The ramdisk is the final exact regular member of this inventory.
        identity = _nand_firmware_identity(body, nand)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
        ) or _hash_fd(descriptor) != nand.archive_sha256:
            raise Am3BbEvidenceError("VNish NAND archive changed while inspected")
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise Am3BbEvidenceError(f"cannot inspect VNish NAND archive: {exc}") from exc
    finally:
        os.close(descriptor)
    return Am3BbNandEvidence(
        archive=Am3BbSourceEvidence(
            role="vnish-v1.2.6-rc5-nand-install-archive",
            path=relative.as_posix(),
            size=nand.archive_size,
            sha256=nand.archive_sha256,
        ),
        components=tuple(components),
        fw_info_sha256=nand.fw_info_sha256,
        firmware_identity=identity,
    )


def _safe_zip_name(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(name) and not path.is_absolute() and ".." not in path.parts and "\\" not in name


def _stock_archive_members(
    archive: zipfile.ZipFile, profile: _Profile, *, collect: bool = False,
) -> dict[str, bytes]:
    infos = archive.infolist()
    names = tuple(info.filename for info in infos)
    if names != _STOCK_NAMES:
        raise Am3BbEvidenceError("stock sd2nand archive member inventory is not exact")
    total = 0
    for info in infos:
        if not _safe_zip_name(info.filename) or info.flag_bits & 0x1:
            raise Am3BbEvidenceError("stock sd2nand archive contains an unsafe member")
        mode = (info.external_attr >> 16) & 0xFFFF
        if mode and stat.S_ISLNK(mode):
            raise Am3BbEvidenceError("stock sd2nand archive contains a symlink")
        if not info.is_dir():
            if not 0 < info.file_size <= MAX_ZIP_MEMBER_BYTES:
                raise Am3BbEvidenceError("stock sd2nand member exceeds the safety limit or is empty")
            total += info.file_size
    if total > MAX_ZIP_TOTAL_BYTES:
        raise Am3BbEvidenceError("stock sd2nand archive expands beyond the safety limit")

    expected_hashes = dict(profile.stock_component_hashes)
    expected_hashes["bin/update.bmu"] = profile.stock_update_bmu_sha256
    files = {}
    for info in infos:
        name = info.filename
        if collect and not info.is_dir():
            body = archive.read(info)
            if len(body) != info.file_size:
                raise Am3BbEvidenceError(f"stock sd2nand archive member size differs: {name}")
            files[name] = body
        if name in expected_hashes:
            if collect:
                observed = hashlib.sha256(files[name]).hexdigest()
            else:
                with archive.open(info) as stream:
                    observed, _ = _hash_stream(stream)
            if observed != expected_hashes[name]:
                raise Am3BbEvidenceError(f"stock sd2nand component SHA256 mismatch: {name}")
    return files


def _inspect_stock_archive(root: Path, profile: _Profile) -> Am3BbSourceEvidence | None:
    if profile.stock_archive is None:
        return None
    assert profile.stock_archive_size is not None
    assert profile.stock_archive_sha256 is not None
    assert profile.stock_update_bmu_sha256 is not None
    relative = _CORPUS_ROOT / profile.stock_archive
    path = root / relative
    descriptor = _open_regular(path, "stock sd2nand archive", profile.stock_archive_size)
    try:
        before = os.fstat(descriptor)
        if _hash_fd(descriptor) != profile.stock_archive_sha256:
            raise Am3BbEvidenceError("stock sd2nand archive SHA256 does not match the exact pin")
        with os.fdopen(os.dup(descriptor), "rb") as source:
            with zipfile.ZipFile(source) as archive:
                _stock_archive_members(archive, profile)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ) or _hash_fd(descriptor) != profile.stock_archive_sha256:
            raise Am3BbEvidenceError("stock sd2nand archive changed while inspected")
    except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
        if isinstance(exc, Am3BbEvidenceError):
            raise
        raise Am3BbEvidenceError(f"cannot inspect stock sd2nand archive: {exc}") from exc
    finally:
        os.close(descriptor)
    return Am3BbSourceEvidence(
        role="bitmain-stock-sd2nand-recovery-archive",
        path=relative.as_posix(),
        size=profile.stock_archive_size,
        sha256=profile.stock_archive_sha256,
    )


def analyze_am3_bb_install_evidence(
    workspace_root: Path,
    *,
    board_target: str,
) -> Am3BbInstallEvidence:
    """Validate exact held sources and return a no-contact install boundary."""

    profile = _profile(board_target)
    root = _workspace_root(workspace_root)
    vnish = _inspect_vnish_archive(root, profile)
    nand_evidence = _inspect_vnish_nand_archive(root, profile)
    stock = _inspect_stock_archive(root, profile)
    has_dcent_payload = board_target == "am3-bb-s19jpro"
    blockers = [
        "No held flow backs up and read-verifies every NAND target before erase/write.",
        "No target-witnessed power-loss rollback transaction is held.",
        "The held vendor SD boot.bin is model-specific; shared AM335x kernel/DTB "
        "bytes do not authorize model inheritance.",
        "The existing stock-root escalation capability is not bound to an exact "
        "target board, runtime version, and vendor firmware hash by this evidence.",
    ]
    if stock is None:
        blockers.append(
            f"No exact held stock {profile.vendor_model} sd2nand recovery archive was found; "
            "no stock-to-VNish DTB layout comparison is proven for this target."
        )
        if profile.stock_source_boundary is not None:
            blockers.append(profile.stock_source_boundary)
    else:
        if profile.stock_hardware_variant is not None:
            blockers.append(f"The exact stock recovery archive covers {profile.stock_hardware_variant} only.")
        blockers.append(
            "The stock recovery DTB and VNish DTB both expose twelve partitions, "
            "but their kernel bounds differ (0x500000 versus 0x580000)."
        )
        blockers.append(
            "The stock recovery DTB's twelve-part layout conflicts with the "
            "legacy ten-part mtdparts string embedded in its U-Boot payload."
        )
    if not has_dcent_payload:
        blockers.append(f"No exact DCENT_OS payload/hardware contract exists for {board_target}.")
    else:
        blockers.append(
            "The separate S19j Pro DCENT_OS builder pins v1.2.6 boot.bin "
            "394bd5271f25dd2a2d9939f2b5b7dd52f763a184a4ca18b9131f2544d9d846ba, "
            "not this rc5 donor, and lacks a cold-boot witness."
        )
    state = (
        "exact-vendor-sd-and-stock-recovery-evidence-verified"
        if stock is not None
        else "exact-vendor-sd-evidence-verified-stock-recovery-missing"
    )
    proof_scope = "exact-held-archive-hash-image-hash-and-mbr-inspection-only"
    if nand_evidence is not None:
        state = "exact-vendor-sd-and-nand-evidence-verified-stock-recovery-missing"
        proof_scope = "exact-held-sd-image-mbr-and-nand-ramdisk-identity-inspection-only"
    geometry = tuple(
        {
            "index": index,
            "boot_flag": part[0],
            "type": part[1],
            "start_lba": part[2],
            "sectors": part[3],
        }
        for index, part in enumerate(profile.partitions, start=1)
        if part[3]
    )
    vnish_nand = tuple(
        {"index": index, "label": label, "offset": offset, "size": size}
        for index, label, offset, size in _VNISH_NAND_GEOMETRY
    )
    stock_nand = (
        tuple(
            {"index": index, "label": label, "offset": offset, "size": size}
            for index, label, offset, size in _STOCK_RECOVERY_NAND_GEOMETRY
        )
        if stock is not None
        else ()
    )
    return Am3BbInstallEvidence(
        board_target=board_target,
        vendor_model=profile.vendor_model,
        state=state,
        proof_scope=proof_scope,
        proof_ceiling="vendor-external-media-source-verified-not-dcent-boot-proven",
        vnish_sd_archive=vnish,
        vnish_sd_image_member=profile.vnish_image_member,
        vnish_sd_image_size=profile.vnish_image_size,
        vnish_sd_image_sha256=profile.vnish_image_sha256,
        vnish_boot_bin_sha256=profile.vnish_boot_bin_sha256,
        vnish_kernel_sha256=profile.vnish_kernel_sha256,
        vnish_dtb_sha256=profile.vnish_dtb_sha256,
        vnish_update_sha256=profile.vnish_update_sha256,
        sd_partition_geometry=geometry,
        model_specific_boot_artifact=True,
        vnish_dtb_nand_geometry=vnish_nand,
        stock_recovery_archive=stock,
        stock_recovery_layout=(
            "exact-stock-recovery-dtb-12-part-auto-erase-write-with-conflicting-legacy-uboot-env"
            if stock is not None
            else "not-held-for-exact-target"
        ),
        stock_recovery_dtb_nand_geometry=stock_nand,
        stock_embedded_uboot_mtdparts=(profile.stock_uboot_mtdparts if stock is not None else None),
        stock_layout_sources_conflict=stock is not None,
        stock_recovery_behavior=(
            "S37bitmainer_setup mounts SD and invokes updateporc.sh automatically",
            "updateporc.sh verifies BMU/component signatures before writes",
            "updateporc.sh erases/writes mtd4,mtd6,mtd7,mtd8,mtd10 when payloads exist",
            "S37bitmainer_setup clears config or erases mtd9",
            "no backup, post-write readback, or rollback is implemented by the held scripts",
        )
        if stock is not None
        else (),
        root_escalation_evidence=(
            "Toolbox has an operator-gated stock miner:miner/port-22322 planner "
            "and uid=0 readback executor; exact target board/runtime/vendor-hash "
            "admission and per-target live witness are not established here"
        ),
        dcent_payload_state=(
            "separate-s19jpro-v1.2.6-bootbin-394bd527-builder-experimental-cold-boot-pending"
            if has_dcent_payload
            else "missing-exact-target-payload-and-hardware-contract"
        ),
        blockers=tuple(blockers),
        vnish_nand_install_evidence=nand_evidence,
    )


def _exclusive_atomic_publish(parent: Path, destination: Path, payload: bytes) -> Path:
    if destination.exists() or destination.is_symlink():
        raise Am3BbEvidenceError("output must not already exist")
    temp = parent / f".{destination.name}.dcent-am3-{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(temp, flags, 0o600)
    except OSError as exc:
        raise Am3BbEvidenceError(f"cannot create exclusive output staging file: {exc}") from exc
    try:
        offset = 0
        while offset < len(payload):
            written = os.write(descriptor, payload[offset : offset + 1024 * 1024])
            if written <= 0:
                raise Am3BbEvidenceError("short write while staging output")
            offset += written
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.link(temp, destination, follow_symlinks=False)
    except OSError as exc:
        raise Am3BbEvidenceError(f"cannot atomically publish output: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
    return destination


def _output_destination(output: Path) -> tuple[Path, Path]:
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise Am3BbEvidenceError("output must not already exist")
    supplied_parent = output.parent
    if supplied_parent.is_symlink():
        raise Am3BbEvidenceError("output parent must not be a symlink")
    try:
        parent = supplied_parent.resolve(strict=True)
    except OSError as exc:
        raise Am3BbEvidenceError(f"output parent is unavailable: {exc}") from exc
    if not parent.is_dir():
        raise Am3BbEvidenceError("output parent must be a directory")
    return parent, parent / output.name


def materialize_am3_bb_vendor_sd_image(
    workspace_root: Path,
    output: Path,
    *,
    board_target: str,
    accept_vendor_artifact: bool = False,
) -> dict[str, object]:
    """Extract one exact vendor image to a new regular file, never a device."""

    if not accept_vendor_artifact:
        raise Am3BbEvidenceError("explicit vendor-artifact acknowledgement is required")
    evidence = analyze_am3_bb_install_evidence(workspace_root, board_target=board_target)
    profile = _profile(board_target)
    root = _workspace_root(workspace_root)
    parent, destination = _output_destination(output)
    archive_path = root / _CORPUS_ROOT / profile.vnish_archive
    descriptor = _open_regular(archive_path, "VNish SD archive", profile.vnish_archive_size)
    try:
        if _hash_fd(descriptor) != profile.vnish_archive_sha256:
            raise Am3BbEvidenceError("VNish SD archive changed after preflight")
        with os.fdopen(os.dup(descriptor), "rb") as source:
            with tarfile.open(fileobj=source, mode="r:gz") as archive:
                member = archive.getmember(profile.vnish_image_member)
                stream = archive.extractfile(member)
                if stream is None:
                    raise Am3BbEvidenceError("VNish SD image cannot be read")
                image = stream.read(profile.vnish_image_size + 1)
        if len(image) != profile.vnish_image_size:
            raise Am3BbEvidenceError("VNish SD image size changed before materialization")
        if hashlib.sha256(image).hexdigest() != profile.vnish_image_sha256:
            raise Am3BbEvidenceError("VNish SD image hash changed before materialization")
        _check_mbr(image[:SECTOR_BYTES], profile)
        _exclusive_atomic_publish(parent, destination, image)
    except (OSError, tarfile.TarError, KeyError) as exc:
        if isinstance(exc, Am3BbEvidenceError):
            raise
        raise Am3BbEvidenceError(f"cannot materialize VNish SD image: {exc}") from exc
    finally:
        os.close(descriptor)
    return {
        "board_target": board_target,
        "output": str(destination),
        "size": profile.vnish_image_size,
        "sha256": profile.vnish_image_sha256,
        "artifact_kind": "exact-held-vendor-sd-image",
        "proof_ceiling": evidence.proof_ceiling,
        "dcent_external_media_write_authorized_by_this_evidence": False,
        "persistent_install_authorized": False,
        "device_contact": "none",
        "block_device_write": "none",
    }


def write_am3_bb_install_evidence_report(
    evidence: Am3BbInstallEvidence,
    output: Path,
) -> Path:
    """Atomically publish a new JSON report without replacing any file."""

    parent, destination = _output_destination(output)
    payload = (json.dumps(evidence.to_dict(), indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _exclusive_atomic_publish(parent, destination, payload)
