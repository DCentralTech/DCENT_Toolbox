# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""No-contact CV1835/BCB100 variant and recovery evidence inventory.

This module deliberately stops below installation authority.  It verifies
model-scoped, already-held CV1835 runtime overlays and recovery payload
components in memory.  It also records the much narrower statement made by
the held BCB100 source: the replacement board is declared compatible with
non-Hydro S19 models.  That statement is hardware-scope evidence, not proof
that DCENT_OS has bootable BCB100 bytes.

The CV1835 recovery bundles contain eMMC payload components (including CIMG
wrapped kernel/GPT/minerfs/signature images), a FIP, and a RAM-boot ITB.  They
are not standalone SD-card disk images and the held bundles do not include an
exact bootstrap/transport, backup, readback, or rollback contract.  Nothing
here opens a raw device, contacts a miner, executes a helper, or authorizes a
write to GPT, FIP, boot, or eMMC.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import tarfile
from typing import Final
import xml.etree.ElementTree as ET
import zipfile
import zlib

__all__ = [
    "Cv1835VariantEvidenceError",
    "Cv1835VariantEvidenceInventory",
    "analyze_cv1835_bcb100_variant_evidence",
    "load_verified_cv1835_recovery_components",
]


MAX_HELD_ARTIFACT_BYTES: Final = 32 * 1024 * 1024
MAX_FW_INFO_BYTES: Final = 4096
MAX_MINERFS_CPIO_BYTES: Final = 64 * 1024 * 1024
SHARED_BOOT_HELPER_SHA256: Final = (
    "715f18b4aea1923f5ba76c18a37b76bf8428876c0d498b1e95d9d7fa21617576"
)
SHARED_BOOTOS_SHA256: Final = (
    "eeee7e91b9b8835705c1f1a61d726ce75dcd9a890eef66e00a56361dcf48035a"
)
SHARED_UPDATEOS_SHA256: Final = (
    "54b79373f645e19f251e25b4db6a912ba9c712b43aab538121627176d53f4934"
)
_VNISHFARM_RC5_BOOTOS_SHA256: Final = (
    "89efcb62882d6d7c2a5f000fb982b6f57a01932da323a1ecf7619e0792d989a3"
)
_VNISHFARM_RC5_UPDATEOS_SHA256: Final = (
    "c082f5fd41d953958a5f0d0136cf0d039ec6910edac6f625cb7f3f89183463a6"
)
SHARED_PARTITION_XML_SHA256: Final = (
    "1e06d0a31039333a30d22f8bccdaca6dd2baf3c56c977847f41274501e4c4522"
)

_BCB100_README = Path("research/repos/BCB100/README.md")
_VNISHFARM_RC5 = Path("research/firmware-archive/vnish-farm-2026-05-01/antminer/v1.2.6-rc5")
_RUNTIME_MEMBER_NAMES = frozenset(
    {
        "overlay.tar.gz",
        "scripts",
        "scripts/boot",
        "scripts/bootos.sh",
        "scripts/updateos.sh",
    }
)
_RECOVERY_MEMBER_NAMES = frozenset(
    {
        "boot.emmc",
        "fip.bin",
        "gpt.img",
        "minerfs.gz",
        "partition_emmc_miner.xml",
        "ramboot.itb",
        "sig.bin",
    }
)


class Cv1835VariantEvidenceError(ValueError):
    """Raised when an exact held artifact cannot be safely identified."""


@dataclass(frozen=True)
class _RuntimeProfile:
    evidence_id: str
    model: str
    model_key: str
    version: str
    relative_path: Path
    archive_sha256: str
    overlay_sha256: str
    fw_info_sha256: str
    bootos_sha256: str = SHARED_BOOTOS_SHA256
    updateos_sha256: str = SHARED_UPDATEOS_SHA256


@dataclass(frozen=True)
class _RecoveryProfile:
    evidence_id: str
    model: str
    model_key: str
    relative_path: Path
    archive_format: str
    archive_sha256: str
    member_sha256: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class _AlternativeProfile:
    evidence_id: str
    model: str
    platform: str
    relative_path: Path
    archive_sha256: str


@dataclass(frozen=True)
class Cv1835RuntimeArtifactEvidence:
    evidence_id: str
    model: str
    model_key: str
    platform: str
    version: str
    install_type: str
    path: str
    archive_sha256: str
    overlay_sha256: str
    fw_info_sha256: str
    boot_helper_sha256: str
    bootos_sha256: str
    updateos_sha256: str
    state: str = "exact-model-scoped-cv-runtime-overlay"
    physical_board_identity_proven: bool = False
    runtime_execution_authorized: bool = False


@dataclass(frozen=True)
class CimgMemberEvidence:
    member: str
    image_name: str
    container_payload_size: int
    payload_size: int
    destination_lba: int
    crc32: str
    inner_sha256: str
    inner_format: str
    sha256: str
    crc32_verified: bool = True


@dataclass(frozen=True)
class Cv1835RecoveryBundleEvidence:
    evidence_id: str
    model: str
    model_key: str
    path: str
    archive_format: str
    archive_sha256: str
    cimg_members: tuple[CimgMemberEvidence, ...]
    partition_labels: tuple[str, ...]
    partition_start_lbas: tuple[tuple[str, int], ...]
    physical_partition_size_kib: int
    minerfs_compile_time: str
    minerfs_identity_state: str
    member_sha256: tuple[tuple[str, str], ...]
    state: str = "exact-model-scoped-held-emmc-components"
    standalone_sd_disk_image: bool = False
    bootstrap_transport_proven: bool = False
    signature_verified: bool = False
    recovery_write_authorized: bool = False


@dataclass(frozen=True)
class HeldAlternativePlatformEvidence:
    evidence_id: str
    model: str
    platform: str
    path: str
    archive_sha256: str
    state: str = "exact-held-non-cv-artifact"


@dataclass(frozen=True)
class Bcb100ScopeEvidence:
    source_path: str
    source_sha256: str
    vendor_declared_scope: str
    excluded_scope: str
    claim_kind: str = "hardware-compatibility-claim"
    bootable_dcentos_bytes_held: bool = False
    model_specific_dcentos_boot_proven: bool = False


@dataclass(frozen=True)
class Cv1835Bcb100ModelCoverage:
    model: str
    cv1835_artifact_state: str
    runtime_artifact_ids: tuple[str, ...]
    recovery_bundle_ids: tuple[str, ...]
    held_non_cv_artifact_ids: tuple[str, ...]
    bcb100_scope_state: str
    controller_identification_ceiling: str
    recovery_planning_ceiling: str
    required_next_evidence: tuple[str, ...]
    installation_authorized: bool = False


@dataclass(frozen=True)
class Cv1835VariantEvidenceInventory:
    state: str
    proof_scope: str
    proof_ceiling: str
    runtime_artifacts: tuple[Cv1835RuntimeArtifactEvidence, ...]
    recovery_bundles: tuple[Cv1835RecoveryBundleEvidence, ...]
    alternative_platform_artifacts: tuple[HeldAlternativePlatformEvidence, ...]
    bcb100_scope: Bcb100ScopeEvidence
    model_coverage: tuple[Cv1835Bcb100ModelCoverage, ...]
    cross_variant_findings: tuple[str, ...]
    global_gaps: tuple[str, ...]
    forbidden_actions: tuple[str, ...]
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "not_started"
    raw_device_reachable: bool = False
    install_authorized: bool = False
    recovery_write_authorized: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


_RUNTIME_PROFILES: Final = (
    _RuntimeProfile(
        evidence_id="cv-s19kpro-awesome-1.2.6-overlay",
        model="Antminer S19k Pro",
        model_key="s19kpro",
        version="1.2.6",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-s19kpro-cv-nand-v1.2.6-install.tar.gz"
        ),
        archive_sha256=(
            "eaf603c7c43e186e489cb68d71835acb46665d48bc0d1369530c277b8c627389"
        ),
        overlay_sha256=(
            "68a433d971ec66c5866b597728e46a52724a65b7a9b76d3ccd888b8669180600"
        ),
        fw_info_sha256=(
            "24a5dee2ab0e186655cc7b92600fe114302263257dfa06d2a677650528a10438"
        ),
    ),
    _RuntimeProfile(
        evidence_id="cv-s19xp-awesome-1.2.6-overlay",
        model="Antminer S19 XP",
        model_key="s19xp",
        version="1.2.6",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-s19xp-cv-nand-v1.2.6-install.tar.gz"
        ),
        archive_sha256=(
            "467c70921dbf6bf8c300f52493ec74f18028031b584c392a768415db8ef3f7ba"
        ),
        overlay_sha256=(
            "7f356457407bf9964e4cc3ef6eb5b3ea251dfa14689b01e1e9d84339f3d9ee0f"
        ),
        fw_info_sha256=(
            "c73c775220d0d2b129a3aa77ce67b33fd6d1b95c2fc50983043125ae42c64c75"
        ),
    ),
    _RuntimeProfile(
        evidence_id="cv-s19xp-awesome-1.2.7-overlay",
        model="Antminer S19 XP",
        model_key="s19xp",
        version="1.2.7",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-s19xp-cv-nand-v1.2.7-install.tar.gz"
        ),
        archive_sha256=(
            "af37c3a48c81caf34f9469b0512ca6ecdbafc65aa2131a620372a0f4e216be07"
        ),
        overlay_sha256=(
            "d8c691c8d84db76427aff24e30333c72fcc9c616da999b0ee7a93fb72b78d058"
        ),
        fw_info_sha256=(
            "3ba7e8cdcd9f5bdcf39027dcd9a62715e933fc7c64426649bedf05445c4a4b2b"
        ),
    ),
    _RuntimeProfile(
        evidence_id="cv-t21-awesome-1.2.6-overlay",
        model="Antminer T21",
        model_key="t21",
        version="1.2.6",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-t21-cv-nand-v1.2.6-install.tar.gz"
        ),
        archive_sha256=(
            "bcef1c1008d19903cfc3efeb3e9af3cbd00bba187d2cbb2898706f56de4de80e"
        ),
        overlay_sha256=(
            "3f47e53f5ba91e9d72fb4aec9c5b3143e565c464d6fb72bce996329f7b0b55a4"
        ),
        fw_info_sha256=(
            "12caf474a88a7a4477bbe2d943ae5423878d83409131a60d94982e16695e2290"
        ),
    ),
    _RuntimeProfile(
        evidence_id="cv-s19-88-vnishfarm-1.2.6-rc5-overlay",
        model="Antminer S19 (88)",
        model_key="s19-88",
        version="1.2.6-rc5",
        relative_path=_VNISHFARM_RC5 / "s19-88/vnishfarm-s19-88-cv-nand-v1.2.6-rc5-install.tar.gz",
        archive_sha256="b5646acd36bd7fa93964830f974febdd6d084a253e7d73d1c5b83bafa92e73ec",
        overlay_sha256="b4c2e6ce3ec30391f2f86ef3ade51a10efde6e9cf28a1944d81de6f401b43e33",
        fw_info_sha256="500839efe0d94f188e667c0c51b7b40c75e2970dfdbbaeb74f7daa2da34751e2",
        bootos_sha256=_VNISHFARM_RC5_BOOTOS_SHA256,
        updateos_sha256=_VNISHFARM_RC5_UPDATEOS_SHA256,
    ),
    _RuntimeProfile(
        evidence_id="cv-s19-126-vnishfarm-1.2.6-rc5-overlay",
        model="Antminer S19 (126)",
        model_key="s19-126",
        version="1.2.6-rc5",
        relative_path=_VNISHFARM_RC5 / "s19-126/vnishfarm-s19-126-cv-nand-v1.2.6-rc5-install.tar.gz",
        archive_sha256="cde3f8bef482c717f599febf10ee718f754195ccae8bff24ca937327f051bede",
        overlay_sha256="367668efbdc8c7878e3859f8b6f0c68561a3861d3d4647d15f9567c684a9c047",
        fw_info_sha256="ae0f0a730b8f4995697154579197d2cf0b9a54620a0e33501ff2bcba1508e805",
        bootos_sha256=_VNISHFARM_RC5_BOOTOS_SHA256,
        updateos_sha256=_VNISHFARM_RC5_UPDATEOS_SHA256,
    ),
    _RuntimeProfile(
        evidence_id="cv-s19j-vnishfarm-1.2.6-rc5-overlay",
        model="Antminer S19J",
        model_key="s19j",
        version="1.2.6-rc5",
        relative_path=_VNISHFARM_RC5 / "s19j/vnishfarm-s19j-cv-nand-v1.2.6-rc5-install.tar.gz",
        archive_sha256="663cad036276a2d66f1b9d9da272a6f0f26e534628ae538fbd550fe24edf98df",
        overlay_sha256="e628cd50ab27122b0ce3b99e08d13dbdb0ed6c8f37b06f1851ed42ad00b705e0",
        fw_info_sha256="b22fe64966c75fa6f7790367c330e29aee266f1835aa5ab727ba085ef2c075a9",
        bootos_sha256=_VNISHFARM_RC5_BOOTOS_SHA256,
        updateos_sha256=_VNISHFARM_RC5_UPDATEOS_SHA256,
    ),
    _RuntimeProfile(
        evidence_id="cv-s19j-plus-vnishfarm-1.2.6-rc5-overlay",
        model="Antminer S19j+",
        model_key="s19j-plus",
        version="1.2.6-rc5",
        relative_path=_VNISHFARM_RC5 / "s19j-plus/vnishfarm-s19j-plus-cv-nand-v1.2.6-rc5-install.tar.gz",
        archive_sha256="4d20f205b22ec475af4c3d1135edb08c42264e55867abdc037e5408886103fe1",
        overlay_sha256="d044a73cfb64c366a31f41c1a7d4f617d9c16d766ca5a9af3489cd986c6b9d24",
        fw_info_sha256="872c0faefae64a35815f0a5a2c3b60cd2a645accd0aa1f52d63cfdc020f6db5a",
        bootos_sha256=_VNISHFARM_RC5_BOOTOS_SHA256,
        updateos_sha256=_VNISHFARM_RC5_UPDATEOS_SHA256,
    ),
)

S19_SERIES_RUNTIME_PROFILES = {
    f"cv1835-{profile.model_key}": profile
    for profile in _RUNTIME_PROFILES
    if profile.model_key in {"s19-88", "s19-126", "s19j", "s19j-plus"} and profile.version == "1.2.6-rc5"
}


_RECOVERY_PROFILES: Final = (
    _RecoveryProfile(
        evidence_id="cv-s19kpro-stock-sd2nand-components",
        model="Antminer S19k Pro",
        model_key="s19kpro",
        relative_path=Path(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/"
            "x19/s19kpro/s19k-pro-release-sd2nand-cvctrl-202311151447.tar.gz"
        ),
        archive_format="tar.gz",
        archive_sha256=(
            "f9e73a4af90af9faacb4ce468cf85de6ea5a580005750a32eb0cc2ea0ac3b22d"
        ),
        member_sha256=(
            ("boot.emmc", "4ac26ee077ef33826e26e15b5a6de6767d0760da2d88a135e9bbea51391df927"),
            ("fip.bin", "7071db8f26940ce3f24dbd6afe445ca72bce84ca4f1a4e214e8393fbd062b96b"),
            ("gpt.img", "9efd801d8749e120448ad29f6244f5d8e7ad640500e32f7b1cafb1d160c7cd55"),
            ("minerfs.gz", "4fb54ab21833633c1e5c9070cd0773ca3f311555589e823f7307f7a6d8ee29f5"),
            ("partition_emmc_miner.xml", SHARED_PARTITION_XML_SHA256),
            ("ramboot.itb", "931307d04c2c99e8215c502b6b8a19355fc4f7372a34c9e6164a2ccc9f2cfbf7"),
            ("sig.bin", "7e9193ac37296057085578641f427cc5c87bea4e34566b5540bd9b47ba052e92"),
        ),
    ),
    _RecoveryProfile(
        evidence_id="cv-s19xp-stock-sd2nand-components",
        model="Antminer S19 XP",
        model_key="s19xp",
        relative_path=Path(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/"
            "x19/s19xp/s19xp-sd2nand-cvctrl-202210311901.tar.gz"
        ),
        archive_format="tar.gz",
        archive_sha256=(
            "2972504e134ac704266ee015a1d12a378e6a6917e9e4452823a17b8773b8aebc"
        ),
        member_sha256=(
            ("boot.emmc", "5d9a3f7f59abf38c43bb15af6666076f6e2fc7569879ec089d221ffe1c128456"),
            ("fip.bin", "e335909efcdf7e2385fbd61b559513313d845cfe7c4ad4d9c96a7e9ae891f235"),
            ("gpt.img", "0dcef9c9a69b5f9e25618649da2117914260a26b94928606b9a0b1743695961e"),
            ("minerfs.gz", "fd66b377184177ab4710cf9737023d0d49d318d4d344f1440929b6ca73e6bacd"),
            ("partition_emmc_miner.xml", SHARED_PARTITION_XML_SHA256),
            ("ramboot.itb", "1af2ebdc4cd8823a9406b4dd31df34b72009d0afe2162880d2f62042e7690df4"),
            ("sig.bin", "7190c7d39e5932ec68d1ac3880d26bd027ccf81dee4bf0166e4e0f05d53dcc4b"),
        ),
    ),
    _RecoveryProfile(
        evidence_id="cv-s19jxp-stock-sd2nand-components",
        model="Antminer S19j XP",
        model_key="s19j-xp",
        relative_path=Path(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/"
            "x19/s19j-xp/S19j-XP-sd2nand-cvctrl-202311171546.tar.gz"
        ),
        archive_format="tar.gz",
        archive_sha256=(
            "f4191c9e01a60f24708bbd1d233b000a7a4facc53c9d095546ee633a7977bd71"
        ),
        member_sha256=(
            ("boot.emmc", "6f59ce159c024cced8e73627333d0644afe471ba29af17a96224cba907c60f13"),
            ("fip.bin", "149b7fdb13c8a57ec17a558b8c45f0bda488b6fd2c5b780ebd78ba92c7a159c4"),
            ("gpt.img", "3fb864a5f726e97234e7b99c93ba167d1160788ae470d7a5af65c159841eebb8"),
            ("minerfs.gz", "8bc96b2417056abbecfd6b89868354df5e31cf27fa18494e68cdbebd631994b0"),
            ("partition_emmc_miner.xml", SHARED_PARTITION_XML_SHA256),
            ("ramboot.itb", "e84d5f8077c5d230363473b212a4475b7e24b0549a0dc878193747094a49d2d5"),
            ("sig.bin", "9eb356af0686f36957a2c9b6567ee6beeccf51f22b0c2504445a8f821f3b3d4a"),
        ),
    ),
    _RecoveryProfile(
        evidence_id="cv-s19pro-stock-sd2nand-components",
        model="Antminer S19 Pro",
        model_key="s19pro",
        relative_path=Path(
            "research/firmware-archive/vnish-farm-2026-05-01/stock/"
            "x19/s19pro/Antminer-S19-Pro-sd2nand-cvctrl-202303111402.tar.gz"
        ),
        archive_format="tar.gz",
        archive_sha256=(
            "8984cd9ea858a5ad19f1389740b7c5060fcea344d7bb8bd7178991133f9d46bb"
        ),
        member_sha256=(
            ("boot.emmc", "5f78a65ee0c9343ed10e1c18150a702aa9985d9e1286609a9d2436dbde350551"),
            ("fip.bin", "cc2894e19c8b0d5756bd0e2d8714b8dd9d56855a9e38c4e19ffb340b47a0c53b"),
            ("gpt.img", "6a6da9817224cc946e92b6e02bbc6d878955d370c248381e8435ff2371d02de1"),
            ("minerfs.gz", "ab5a710287dd8c984aa5192f49dafb53359018bc7c524203cf763e826a1a7147"),
            ("partition_emmc_miner.xml", SHARED_PARTITION_XML_SHA256),
            ("ramboot.itb", "6a5c37ac2715b2c999bc9cc834f8481134dcf91f5025c09998a0f9732e7a2a2d"),
            ("sig.bin", "1163ae6cea5c2515845a1b4128d9b0c4d3878d776382d3ff2d7fa8b5b65d2604"),
        ),
    ),
    _RecoveryProfile(
        evidence_id="cv-t21-held-unlock-components",
        model="Antminer T21",
        model_key="t21",
        relative_path=Path(
            "research/firmware-archive/vnish-farm-2026-05-01/"
            "unlock/unlock_t21_cvitek.zip"
        ),
        archive_format="zip",
        archive_sha256=(
            "41af2e15ba3f8269691a61bf1585050a2dc8e721f66a9b902366e79aa5c0701d"
        ),
        member_sha256=(
            ("boot.emmc", "bed8811cd965c04cc4b4af58c9af2ab9543eb393e30fdf4be58c30797d617542"),
            ("fip.bin", "cc2894e19c8b0d5756bd0e2d8714b8dd9d56855a9e38c4e19ffb340b47a0c53b"),
            ("gpt.img", "9efd801d8749e120448ad29f6244f5d8e7ad640500e32f7b1cafb1d160c7cd55"),
            ("minerfs.gz", "b6a6e63af46169a6a665279b4ab3ee6ab71e1c9d8f104d6d7ad7769bac24fb7e"),
            ("partition_emmc_miner.xml", SHARED_PARTITION_XML_SHA256),
            ("ramboot.itb", "931307d04c2c99e8215c502b6b8a19355fc4f7372a34c9e6164a2ccc9f2cfbf7"),
            ("sig.bin", "c63ee9fc1f73980f37370c4473cc243757198f91fee29c0e19fb0dce0138e892"),
        ),
    ),
)


_ALTERNATIVE_PROFILES: Final = (
    _AlternativeProfile(
        evidence_id="t19-awesome-1.2.6-xil-nand",
        model="Antminer T19",
        platform="xil",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-t19-xil-nand-v1.2.6-install.tar.gz"
        ),
        archive_sha256=(
            "c4cecfcdc228c4e3b5a0b515ef4b594262cd3a4b40bf1042d16236ad40278c67"
        ),
    ),
    _AlternativeProfile(
        evidence_id="s21-awesome-1.2.6-aml-nand",
        model="Antminer S21",
        platform="aml",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-s21-aml-nand-v1.2.6-install.tar.gz"
        ),
        archive_sha256=(
            "0546cb9251f496bd1e8b52032bc0a4afc4ef659e605b84abf3ba9df5f3aa3830"
        ),
    ),
    _AlternativeProfile(
        evidence_id="s21-awesome-1.2.7-aml-nand",
        model="Antminer S21",
        platform="aml",
        relative_path=Path(
            "research/firmware-archive/"
            "awesome-s21-aml-nand-v1.2.7-install.tar.gz"
        ),
        archive_sha256=(
            "cf6a2953758d98da2cfbae6a14c04cf37cf031c47ecfbbfadefd1ef4f077dd0e"
        ),
    ),
)


def _resolve_workspace(workspace_root: Path) -> Path:
    supplied = Path(workspace_root)
    if supplied.is_symlink():
        raise Cv1835VariantEvidenceError("workspace_root must not be a symlink")
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise Cv1835VariantEvidenceError(
            f"cannot resolve workspace_root: {exc}"
        ) from exc
    if not root.is_dir():
        raise Cv1835VariantEvidenceError("workspace_root must be a directory")
    return root


def _read_held_regular_file(path: Path, role: str) -> bytes:
    try:
        path_identity = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise Cv1835VariantEvidenceError(
            f"missing or unreadable held {role}: {path}: {exc}"
        ) from exc
    if stat.S_ISLNK(path_identity.st_mode):
        raise Cv1835VariantEvidenceError(f"held {role} must not be a symlink")
    if not stat.S_ISREG(path_identity.st_mode):
        raise Cv1835VariantEvidenceError(f"held {role} must be a regular file")
    if path_identity.st_nlink != 1:
        raise Cv1835VariantEvidenceError(
            f"held {role} must not be multiply linked"
        )
    if path_identity.st_size <= 0:
        raise Cv1835VariantEvidenceError(f"held {role} must not be empty")
    if path_identity.st_size > MAX_HELD_ARTIFACT_BYTES:
        raise Cv1835VariantEvidenceError(
            f"held {role} exceeds the {MAX_HELD_ARTIFACT_BYTES} byte limit"
        )

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Cv1835VariantEvidenceError(
            f"cannot open held {role}: {path}: {exc}"
        ) from exc
    chunks: list[bytes] = []
    total = 0
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise Cv1835VariantEvidenceError(
                f"held {role} changed type or link count before inspection"
            )
        if (before.st_dev, before.st_ino) != (
            path_identity.st_dev,
            path_identity.st_ino,
        ):
            raise Cv1835VariantEvidenceError(
                f"held {role} path identity changed before inspection"
            )
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_HELD_ARTIFACT_BYTES:
                raise Cv1835VariantEvidenceError(
                    f"held {role} grew beyond its inspection limit"
                )
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise Cv1835VariantEvidenceError(
                f"held {role} changed while it was inspected"
            )
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def _require_sha256(payload: bytes, expected: str, role: str) -> str:
    observed = hashlib.sha256(payload).hexdigest()
    if observed != expected:
        raise Cv1835VariantEvidenceError(
            f"{role} SHA256 mismatch: expected {expected}, observed {observed}"
        )
    return observed


def _unique_tar_members(
    archive: tarfile.TarFile,
    expected_names: frozenset[str],
    role: str,
) -> dict[str, tarfile.TarInfo]:
    members = archive.getmembers()
    names = [member.name for member in members]
    if len(names) != len(set(names)):
        raise Cv1835VariantEvidenceError(f"{role} contains duplicate member names")
    if set(names) != expected_names:
        raise Cv1835VariantEvidenceError(
            f"{role} member set mismatch: observed {sorted(names)}"
        )
    return {member.name: member for member in members}


def _tar_member_bytes(
    archive: tarfile.TarFile,
    member: tarfile.TarInfo,
    role: str,
) -> bytes:
    if not member.isfile():
        raise Cv1835VariantEvidenceError(f"{role} must be a regular archive member")
    stream = archive.extractfile(member)
    if stream is None:
        raise Cv1835VariantEvidenceError(f"cannot read {role}")
    payload = stream.read()
    if len(payload) != member.size:
        raise Cv1835VariantEvidenceError(f"short read while inspecting {role}")
    return payload


def _inspect_runtime_profile(
    root: Path, profile: _RuntimeProfile,
) -> Cv1835RuntimeArtifactEvidence:
    return _inspect_runtime_archive(root / profile.relative_path, profile)


def inspect_cv1835_runtime_archive(archive: Path, evidence_id: str) -> Cv1835RuntimeArtifactEvidence:
    """Read the explicitly supplied original archive against one exact profile."""
    for profile in _RUNTIME_PROFILES:
        if profile.evidence_id == evidence_id:
            return _inspect_runtime_archive(archive, profile)
    raise Cv1835VariantEvidenceError(f"Unknown Cvitek runtime evidence profile {evidence_id!r}")


def _inspect_runtime_archive(archive_path: Path, profile: _RuntimeProfile) -> Cv1835RuntimeArtifactEvidence:
    payload = _read_held_regular_file(archive_path, profile.evidence_id)
    archive_sha256 = _require_sha256(
        payload, profile.archive_sha256, profile.evidence_id
    )
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            members = _unique_tar_members(
                archive, _RUNTIME_MEMBER_NAMES, profile.evidence_id
            )
            if not members["scripts"].isdir():
                raise Cv1835VariantEvidenceError(
                    f"{profile.evidence_id} scripts member must be a directory"
                )
            overlay = _tar_member_bytes(
                archive, members["overlay.tar.gz"], "overlay.tar.gz"
            )
            boot = _tar_member_bytes(archive, members["scripts/boot"], "scripts/boot")
            bootos = _tar_member_bytes(
                archive, members["scripts/bootos.sh"], "scripts/bootos.sh"
            )
            updateos = _tar_member_bytes(
                archive, members["scripts/updateos.sh"], "scripts/updateos.sh"
            )
    except (tarfile.TarError, OSError) as exc:
        raise Cv1835VariantEvidenceError(
            f"cannot parse {profile.evidence_id}: {exc}"
        ) from exc

    overlay_sha256 = _require_sha256(
        overlay, profile.overlay_sha256, f"{profile.evidence_id} overlay"
    )
    boot_sha256 = _require_sha256(
        boot, SHARED_BOOT_HELPER_SHA256, f"{profile.evidence_id} boot helper"
    )
    bootos_sha256 = _require_sha256(
        bootos, profile.bootos_sha256, f"{profile.evidence_id} bootos helper"
    )
    updateos_sha256 = _require_sha256(
        updateos, profile.updateos_sha256, f"{profile.evidence_id} update helper"
    )

    try:
        with tarfile.open(fileobj=io.BytesIO(overlay), mode="r:gz") as inner:
            matches = [member for member in inner.getmembers() if member.name == "etc/fw-info"]
            if len(matches) != 1:
                raise Cv1835VariantEvidenceError(
                    f"{profile.evidence_id} overlay must contain one etc/fw-info"
                )
            fw_info = _tar_member_bytes(inner, matches[0], "etc/fw-info")
    except (tarfile.TarError, OSError) as exc:
        raise Cv1835VariantEvidenceError(
            f"cannot parse {profile.evidence_id} overlay: {exc}"
        ) from exc
    if len(fw_info) > MAX_FW_INFO_BYTES:
        raise Cv1835VariantEvidenceError("etc/fw-info exceeds its inspection limit")
    fw_info_sha256 = _require_sha256(
        fw_info, profile.fw_info_sha256, f"{profile.evidence_id} fw-info"
    )
    try:
        identity = json.loads(fw_info.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Cv1835VariantEvidenceError(
            f"{profile.evidence_id} fw-info is not valid UTF-8 JSON"
        ) from exc
    expected_identity = {
        "miner": profile.model,
        "model": profile.model_key,
        "platform": "cv",
        "fw_version": profile.version,
        "install_type": "nand",
    }
    mismatches = {
        key: (value, identity.get(key))
        for key, value in expected_identity.items()
        if identity.get(key) != value
    }
    if mismatches:
        raise Cv1835VariantEvidenceError(
            f"{profile.evidence_id} fw-info identity mismatch: {mismatches}"
        )
    return Cv1835RuntimeArtifactEvidence(
        evidence_id=profile.evidence_id,
        model=profile.model,
        model_key=profile.model_key,
        platform="cv",
        version=profile.version,
        install_type="nand",
        path=profile.relative_path.as_posix(),
        archive_sha256=archive_sha256,
        overlay_sha256=overlay_sha256,
        fw_info_sha256=fw_info_sha256,
        boot_helper_sha256=boot_sha256,
        bootos_sha256=bootos_sha256,
        updateos_sha256=updateos_sha256,
    )


def _parse_cimg(member: str, payload: bytes, sha256: str) -> CimgMemberEvidence:
    if len(payload) < 128 or payload[:4] != b"CIMG":
        raise Cv1835VariantEvidenceError(f"{member} is not a bounded CIMG v1 image")
    version, header_size, image_count, container_payload_size = struct.unpack_from(
        "<IIII", payload, 4
    )
    if (version, header_size, image_count) != (1, 64, 1):
        raise Cv1835VariantEvidenceError(
            f"{member} has unsupported CIMG header values "
            f"{(version, header_size, image_count)}"
        )
    if container_payload_size != len(payload) - header_size:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG container length does not match its exact file size"
        )
    raw_name = payload[20:64].split(b"\x00", 1)[0]
    try:
        image_name = raw_name.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG image name is not ASCII"
        ) from exc
    expected_names = {
        "boot.emmc": "kernel",
        "gpt.img": "gpt",
        "minerfs.gz": "minerfs",
        "sig.bin": "sig",
    }
    if image_name != expected_names[member]:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG image name mismatch: {image_name!r}"
        )
    entry_type, payload_size, destination_lba, expected_crc32 = struct.unpack_from(
        "<IIII", payload, 0x40
    )
    if entry_type != 1:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG entry type is not the held type 1"
        )
    if payload_size != len(payload) - 128:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG entry payload length does not match its exact file size"
        )
    if any(payload[0x50:0x80]):
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG reserved entry bytes are not zero"
        )
    expected_lba = {
        "boot.emmc": 8192,
        "gpt.img": 0,
        "minerfs.gz": 43008,
        "sig.bin": 108544,
    }[member]
    if destination_lba != expected_lba:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG destination LBA mismatch: {destination_lba}"
        )
    inner = payload[0x80:]
    observed_crc32 = zlib.crc32(inner) & 0xFFFFFFFF
    if observed_crc32 != expected_crc32:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG CRC32 mismatch: expected {expected_crc32:08x}, "
            f"observed {observed_crc32:08x}"
        )
    if member == "boot.emmc" and inner[:4] == b"\xd0\r\xfe\xed":
        inner_format = "u-boot-fit"
    elif member == "minerfs.gz" and inner[:2] == b"\x1f\x8b":
        inner_format = "gzip"
    elif member == "gpt.img" and inner[512:520] == b"EFI PART":
        inner_format = "gpt-disk-prefix"
    elif member == "sig.bin" and inner.startswith(b"-----BEGIN PUBLIC KEY-----"):
        inner_format = "pem-public-key-bundle"
    else:
        raise Cv1835VariantEvidenceError(
            f"{member} CIMG inner payload format is not the held format"
        )
    return CimgMemberEvidence(
        member=member,
        image_name=image_name,
        container_payload_size=container_payload_size,
        payload_size=payload_size,
        destination_lba=destination_lba,
        crc32=f"{expected_crc32:08x}",
        inner_sha256=hashlib.sha256(inner).hexdigest(),
        inner_format=inner_format,
        sha256=sha256,
    )


def _parse_gpt_partition_starts(payload: bytes) -> tuple[tuple[str, int], ...]:
    inner = payload[0x80:]
    sector_size = 512
    if len(inner) < 34 * sector_size or inner[sector_size : sector_size + 8] != b"EFI PART":
        raise Cv1835VariantEvidenceError("gpt.img does not contain the held GPT prefix")
    entry_lba = struct.unpack_from("<Q", inner, sector_size + 72)[0]
    entry_count = struct.unpack_from("<I", inner, sector_size + 80)[0]
    entry_size = struct.unpack_from("<I", inner, sector_size + 84)[0]
    if (entry_lba, entry_count, entry_size) != (2, 128, 128):
        raise Cv1835VariantEvidenceError("gpt.img GPT entry geometry changed")
    expected = (
        ("kernel", 8192, 32768),
        ("marker", 40960, 2048),
        ("minerfs", 43008, 65536),
        ("sig", 108544, 4096),
        ("config", 112640, 17824),
        ("miner", 130464, 17824),
        ("nvdata", 148288, 2097152),
    )
    observed: list[tuple[str, int, int]] = []
    entries_offset = entry_lba * sector_size
    for index in range(len(expected)):
        offset = entries_offset + index * entry_size
        entry = inner[offset : offset + entry_size]
        if len(entry) != entry_size or entry[:16] == b"\x00" * 16:
            raise Cv1835VariantEvidenceError("gpt.img has a missing held partition entry")
        first_lba, last_lba = struct.unpack_from("<QQ", entry, 32)
        try:
            name = entry[56:128].decode("utf-16le").split("\x00", 1)[0]
        except UnicodeDecodeError as exc:
            raise Cv1835VariantEvidenceError(
                "gpt.img partition name is not valid UTF-16LE"
            ) from exc
        observed.append((name, first_lba, last_lba - first_lba + 1))
    if tuple(observed) != expected:
        raise Cv1835VariantEvidenceError(
            f"gpt.img partition topology mismatch: {observed}"
        )
    return tuple((name, start) for name, start, _ in observed)


def _extract_cpio_compile_time(payload: bytes) -> str:
    inner = payload[0x80:]
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(inner), mode="rb") as stream:
            unpacked = stream.read(MAX_MINERFS_CPIO_BYTES + 1)
    except (OSError, EOFError) as exc:
        raise Cv1835VariantEvidenceError(
            f"minerfs CIMG inner gzip is invalid: {exc}"
        ) from exc
    if len(unpacked) > MAX_MINERFS_CPIO_BYTES:
        raise Cv1835VariantEvidenceError("minerfs cpio exceeds its inspection limit")
    offset = 0
    matches: list[bytes] = []
    while offset + 110 <= len(unpacked):
        header = unpacked[offset : offset + 110]
        if header[:6] not in {b"070701", b"070702"}:
            raise Cv1835VariantEvidenceError("minerfs is not a bounded newc archive")
        try:
            fields = [
                int(header[index : index + 8], 16)
                for index in range(6, 110, 8)
            ]
        except ValueError as exc:
            raise Cv1835VariantEvidenceError(
                "minerfs newc header contains a non-hex field"
            ) from exc
        file_size = fields[6]
        name_size = fields[11]
        if name_size <= 1 or name_size > 4096 or file_size > MAX_MINERFS_CPIO_BYTES:
            raise Cv1835VariantEvidenceError("minerfs newc member bounds are invalid")
        offset += 110
        name_end = offset + name_size
        if name_end > len(unpacked) or unpacked[name_end - 1] != 0:
            raise Cv1835VariantEvidenceError("minerfs newc member name is truncated")
        try:
            name = unpacked[offset : name_end - 1].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Cv1835VariantEvidenceError(
                "minerfs newc member name is not UTF-8"
            ) from exc
        offset = (name_end + 3) & ~3
        data_end = offset + file_size
        if data_end > len(unpacked):
            raise Cv1835VariantEvidenceError("minerfs newc member data is truncated")
        data = unpacked[offset:data_end]
        offset = (data_end + 3) & ~3
        if name == "TRAILER!!!":
            break
        if name == "usr/bin/compile_time":
            matches.append(data)
    if len(matches) != 1 or len(matches[0]) > 1024:
        raise Cv1835VariantEvidenceError(
            "minerfs must contain one bounded usr/bin/compile_time"
        )
    try:
        return matches[0].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise Cv1835VariantEvidenceError(
            "minerfs compile_time is not UTF-8"
        ) from exc


def _read_recovery_members(
    payload: bytes, profile: _RecoveryProfile
) -> dict[str, bytes]:
    if profile.archive_format == "tar.gz":
        try:
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                members = _unique_tar_members(
                    archive, _RECOVERY_MEMBER_NAMES, profile.evidence_id
                )
                return {
                    name: _tar_member_bytes(archive, members[name], name)
                    for name in sorted(_RECOVERY_MEMBER_NAMES)
                }
        except (tarfile.TarError, OSError) as exc:
            raise Cv1835VariantEvidenceError(
                f"cannot parse {profile.evidence_id}: {exc}"
            ) from exc
    if profile.archive_format == "zip":
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                infos = archive.infolist()
                names = [info.filename for info in infos]
                if len(names) != len(set(names)):
                    raise Cv1835VariantEvidenceError(
                        f"{profile.evidence_id} contains duplicate member names"
                    )
                if set(names) != _RECOVERY_MEMBER_NAMES:
                    raise Cv1835VariantEvidenceError(
                        f"{profile.evidence_id} member set mismatch: {sorted(names)}"
                    )
                if any(info.is_dir() or info.flag_bits & 0x1 for info in infos):
                    raise Cv1835VariantEvidenceError(
                        f"{profile.evidence_id} contains a directory or encrypted member"
                    )
                return {name: archive.read(name) for name in sorted(names)}
        except (zipfile.BadZipFile, OSError) as exc:
            raise Cv1835VariantEvidenceError(
                f"cannot parse {profile.evidence_id}: {exc}"
            ) from exc
    raise Cv1835VariantEvidenceError(
        f"unsupported held archive format: {profile.archive_format}"
    )


def _inspect_recovery_profile(
    root: Path, profile: _RecoveryProfile
) -> Cv1835RecoveryBundleEvidence:
    payload = _read_held_regular_file(
        root / profile.relative_path, profile.evidence_id
    )
    evidence, _ = _inspect_recovery_archive(payload, profile)
    return evidence


def _inspect_recovery_archive(
    payload: bytes, profile: _RecoveryProfile
) -> tuple[Cv1835RecoveryBundleEvidence, dict[str, bytes]]:
    archive_sha256 = _require_sha256(
        payload, profile.archive_sha256, profile.evidence_id
    )
    members = _read_recovery_members(payload, profile)
    expected_hashes = dict(profile.member_sha256)
    observed_hashes = tuple(
        (
            name,
            _require_sha256(
                members[name], expected_hashes[name], f"{profile.evidence_id} {name}"
            ),
        )
        for name in sorted(members)
    )
    hash_map = dict(observed_hashes)
    cimg_members = tuple(
        _parse_cimg(name, members[name], hash_map[name])
        for name in ("boot.emmc", "gpt.img", "minerfs.gz", "sig.bin")
    )
    partition_start_lbas = _parse_gpt_partition_starts(members["gpt.img"])
    minerfs_compile_time = _extract_cpio_compile_time(members["minerfs.gz"])
    if profile.model in minerfs_compile_time:
        minerfs_identity_state = "exact-model-string"
    elif (
        profile.model == "Antminer S19 Pro"
        and "Antminer BHB42XXX" in minerfs_compile_time
    ):
        minerfs_identity_state = "generic-cvctrl-family-string"
    else:
        raise Cv1835VariantEvidenceError(
            f"{profile.evidence_id} minerfs compile_time model mismatch"
        )
    if members["ramboot.itb"][:4] != b"\xd0\r\xfe\xed":
        raise Cv1835VariantEvidenceError(
            f"{profile.evidence_id} ramboot.itb lacks the FDT magic"
        )
    try:
        partition_root = ET.fromstring(members["partition_emmc_miner.xml"])
    except ET.ParseError as exc:
        raise Cv1835VariantEvidenceError(
            f"{profile.evidence_id} partition XML is invalid"
        ) from exc
    if partition_root.tag != "physical_partition":
        raise Cv1835VariantEvidenceError("unexpected CV recovery partition root")
    try:
        physical_size = int(partition_root.attrib["size_in_kb"])
    except (KeyError, ValueError) as exc:
        raise Cv1835VariantEvidenceError(
            "CV recovery partition XML has no valid physical size"
        ) from exc
    partition_labels = tuple(
        partition.attrib.get("label", "")
        for partition in partition_root.findall("partition")
    )
    if partition_labels != (
        "kernel",
        "marker",
        "minerfs",
        "sig",
        "config",
        "miner",
        "nvdata",
    ) or physical_size != 3_700_000:
        raise Cv1835VariantEvidenceError(
            f"{profile.evidence_id} partition topology is not the held CV topology"
        )
    evidence = Cv1835RecoveryBundleEvidence(
        evidence_id=profile.evidence_id,
        model=profile.model,
        model_key=profile.model_key,
        path=profile.relative_path.as_posix(),
        archive_format=profile.archive_format,
        archive_sha256=archive_sha256,
        cimg_members=cimg_members,
        partition_labels=partition_labels,
        partition_start_lbas=partition_start_lbas,
        physical_partition_size_kib=physical_size,
        minerfs_compile_time=minerfs_compile_time,
        minerfs_identity_state=minerfs_identity_state,
        member_sha256=observed_hashes,
    )
    return evidence, members


def _inspect_alternative_profile(
    root: Path, profile: _AlternativeProfile
) -> HeldAlternativePlatformEvidence:
    payload = _read_held_regular_file(
        root / profile.relative_path, profile.evidence_id
    )
    archive_sha256 = _require_sha256(
        payload, profile.archive_sha256, profile.evidence_id
    )
    return HeldAlternativePlatformEvidence(
        evidence_id=profile.evidence_id,
        model=profile.model,
        platform=profile.platform,
        path=profile.relative_path.as_posix(),
        archive_sha256=archive_sha256,
    )


def _inspect_bcb100_scope(root: Path) -> Bcb100ScopeEvidence:
    payload = _read_held_regular_file(root / _BCB100_README, "BCB100 README")
    required = (
        b"final production release of Braiins BCB100",
        b"Compatible with all s19 models with the exception of Hydro models.",
        b"Full support of Braiins OS+",
        b"STM32MP157CAB3",
        b"128 MB RAM and 4GB of eMMC memory",
        b"the MPU will boot OS from the SD card",
    )
    missing = [token.decode("ascii") for token in required if token not in payload]
    if missing:
        raise Cv1835VariantEvidenceError(
            f"BCB100 README is missing expected scope declarations: {missing}"
        )
    return Bcb100ScopeEvidence(
        source_path=_BCB100_README.as_posix(),
        source_sha256=hashlib.sha256(payload).hexdigest(),
        vendor_declared_scope="all S19 models",
        excluded_scope="Hydro models",
    )


def _coverage_rows(
    runtime: tuple[Cv1835RuntimeArtifactEvidence, ...],
    recovery: tuple[Cv1835RecoveryBundleEvidence, ...],
    alternatives: tuple[HeldAlternativePlatformEvidence, ...],
) -> tuple[Cv1835Bcb100ModelCoverage, ...]:
    def ids(items: tuple, model: str) -> tuple[str, ...]:
        return tuple(item.evidence_id for item in items if item.model == model)

    rows: list[Cv1835Bcb100ModelCoverage] = []
    for model in (
        "Antminer S19 (88)",
        "Antminer S19 (126)",
        "Antminer S19 Pro",
        "Antminer S19J",
        "Antminer S19j+",
        "Antminer S19j XP",
        "Antminer S19k Pro",
        "Antminer S19 XP",
        "Antminer T19",
        "Antminer T21",
        "Antminer S21",
    ):
        runtime_ids = ids(runtime, model)
        recovery_ids = ids(recovery, model)
        alternative_ids = ids(alternatives, model)
        if runtime_ids or recovery_ids:
            artifact_state = "exact-model-scoped-cv-artifacts-held"
            identification_ceiling = (
                "artifact identity proven; physical controller identity still needs "
                "read-only model/platform/subtype/SoC and storage witnesses"
            )
        else:
            artifact_state = "no-exact-model-scoped-cv-artifact-held"
            identification_ceiling = (
                "held exact artifacts identify another platform only; CV1835 claims "
                "remain secondary until a model-scoped raw artifact or board witness"
            )
        recovery_ceiling = (
            "model-scoped stock eMMC components held; no standalone SD image, "
            "bootstrap/transport, backup, readback, or rollback contract"
            if recovery_ids else "no exact model-scoped CV1835 recovery bundle held"
        )
        bcb_scope = (
            "vendor-declared-compatible-non-hydro-s19-family"
            if model.startswith("Antminer S19")
            else "outside-vendor-declared-s19-family"
        )
        rows.append(
            Cv1835Bcb100ModelCoverage(
                model=model,
                cv1835_artifact_state=artifact_state,
                runtime_artifact_ids=runtime_ids,
                recovery_bundle_ids=recovery_ids,
                held_non_cv_artifact_ids=alternative_ids,
                bcb100_scope_state=bcb_scope,
                controller_identification_ceiling=identification_ceiling,
                recovery_planning_ceiling=recovery_ceiling,
                required_next_evidence=(
                    "exact read-only /etc/fw-info plus /etc/subtype capture",
                    "exact /proc/device-tree model/compatible and SoC identity capture",
                    "exact read-only eMMC identity and partition-table capture",
                    "model-scoped recovery bootstrap/transport and power-loss rollback witness",
                ),
            )
        )
    return tuple(rows)


def analyze_cv1835_bcb100_variant_evidence(
    workspace_root: Path,
) -> Cv1835VariantEvidenceInventory:
    """Verify the exact held corpus and return a no-contact coverage matrix."""

    root = _resolve_workspace(workspace_root)
    runtime = tuple(_inspect_runtime_profile(root, item) for item in _RUNTIME_PROFILES)
    recovery = tuple(
        _inspect_recovery_profile(root, item) for item in _RECOVERY_PROFILES
    )
    alternatives = tuple(
        _inspect_alternative_profile(root, item) for item in _ALTERNATIVE_PROFILES
    )
    bcb100_scope = _inspect_bcb100_scope(root)

    recovery_by_id = {item.evidence_id: item for item in recovery}
    s19k = dict(
        recovery_by_id["cv-s19kpro-stock-sd2nand-components"].member_sha256
    )
    t21 = dict(recovery_by_id["cv-t21-held-unlock-components"].member_sha256)
    if not (
        s19k["gpt.img"] == t21["gpt.img"]
        and s19k["ramboot.itb"] == t21["ramboot.itb"]
    ):
        raise Cv1835VariantEvidenceError(
            "held S19k Pro/T21 shared recovery components changed"
        )

    return Cv1835VariantEvidenceInventory(
        state="held-exact-variant-evidence-verified-install-still-barred",
        proof_scope="host-only exact artifact identity and recovery-component topology",
        proof_ceiling=(
            "model-scoped CV runtime overlays and separately held recovery components; BCB100 vendor hardware scope "
            "for non-Hydro S19 only"
        ),
        runtime_artifacts=runtime,
        recovery_bundles=recovery,
        alternative_platform_artifacts=alternatives,
        bcb100_scope=bcb100_scope,
        model_coverage=_coverage_rows(runtime, recovery, alternatives),
        cross_variant_findings=(
            "S19k Pro 1.2.6, S19 XP 1.2.6/1.2.7, and T21 1.2.6 use byte-identical boot, bootos, and updateos helpers",
            "S19 (88), S19 (126), and S19j+ 1.2.6-rc5 share the boot binary and a separate bootos/updateos helper pair",
            "runtime overlays carry exact model/platform/version identity in etc/fw-info",
            "the 1.2.6-rc5 overlay rows provide runtime file custody only; model-scoped storage geometry and recovery are still open",
            "all five held recovery bundles declare the same 3,700,000 KiB kernel/marker/minerfs/sig/config/miner/nvdata topology",
            "S19k Pro and T21 share exact GPT and ramboot bytes while their kernel, FIP, minerfs, and signature bytes differ",
            "shared helpers or recovery components do not authorize inheritance from the exact S19j Pro runtime executor",
            "BCB100 source declares all non-Hydro S19 models compatible, which covers S19k Pro and S19 XP but not T19, T21, or S21",
        ),
        global_gaps=(
            "no exact T19 CV1835 raw runtime or recovery artifact is held; the pinned held T19 artifact is Xilinx",
            "no exact S21 CV1835 raw runtime or recovery artifact is held; the pinned held S21 artifacts are Amlogic",
            "no exact physical-board witness binds any inspected overlay or recovery bundle to a currently attached controller",
            "the recovery bundles contain eMMC payload components, not a standalone external-media image or proven host transport",
            "no backup/readback/rollback/power-loss contract authorizes applying the held GPT, FIP, kernel, minerfs, or signature components",
            "BCB100 bootable output bytes and exact BSP/TF-A/U-Boot/Linux sources remain absent from the held bos-build checkout",
        ),
        forbidden_actions=(
            "contact a miner or network endpoint",
            "execute a vendor helper",
            "write or open a raw block device",
            "write GPT, FIP, boot, kernel, minerfs, signature, or raw eMMC",
            "treat a shared helper or filename as model inheritance",
            "claim BCB100 DCENT_OS boot support from a hardware compatibility sentence",
        ),
    )


def load_verified_cv1835_recovery_components(
    workspace_root: Path,
    *,
    evidence_id: str,
) -> tuple[Cv1835RecoveryBundleEvidence, dict[str, bytes]]:
    """Return exact held component bytes after the full no-contact inspection.

    The bytes are returned only for host-side analysis or preparation.  This
    does not return a transport, an external-media image, or write authority.
    """

    root = _resolve_workspace(workspace_root)
    matches = [item for item in _RECOVERY_PROFILES if item.evidence_id == evidence_id]
    if len(matches) != 1:
        allowed = ", ".join(item.evidence_id for item in _RECOVERY_PROFILES)
        raise Cv1835VariantEvidenceError(
            f"unknown exact CV recovery evidence_id {evidence_id!r}; allowed: {allowed}"
        )
    profile = matches[0]
    archive = _read_held_regular_file(
        root / profile.relative_path, profile.evidence_id
    )
    return _inspect_recovery_archive(archive, profile)
