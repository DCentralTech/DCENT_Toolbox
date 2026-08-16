# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline evidence gate for Amlogic stock handlers and recovery media.

This module answers a deliberately narrow question: what does a held stock
BMU prove about the update handler which would receive it?  It hashes local
artifacts, decodes the vendor subtype dispatch key, verifies the portions of
the inner RSA chain which can be verified from held material, and inventories
an optional Amlogic recovery bundle.  It never contacts a miner, writes media,
or authorizes an install.

The distinction between *package integrity* and *handler acceptance* is load
bearing.  A component and its master signature can verify under the embedded
``miner.pem`` while the Bitmain generation root which authenticates that key
is still unavailable.  Likewise, a merge-BMU can name an exact marketing
model without naming the target control-board PCB.  Neither condition grants
first-install authority.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import Enum
import hashlib
from pathlib import Path
import re
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from dcent_toolbox.bmu.parser import (
    BmuSingleHeader,
    city_hash64,
    parse_bmu,
    parse_single_bmu,
)
from dcent_toolbox.bmu.verify import BITMAIN_ROOT_PUBKEYS

__all__ = [
    "AMLOGIC_SIGNED_HANDLER_PROFILES",
    "AmlogicHandlerAssessment",
    "AmlogicHandlerProfile",
    "HandlerEvidenceStatus",
    "RecoveryBundleStatus",
    "inspect_amlogic_signed_handler",
]

MAX_STOCK_BMU_BYTES = 512 * 1024 * 1024
MAX_INNER_BMU_BYTES = 64 * 1024 * 1024
MAX_RECOVERY_MEMBER_BYTES = 64 * 1024 * 1024
HASH_CHUNK_BYTES = 1024 * 1024
_VALID_PCBS = frozenset({"C76", "C81", "C83", "CBE"})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class HandlerEvidenceStatus(str, Enum):
    """Strength/refusal state of a local stock package assessment."""

    EXACT_PRELOCK_PACKAGE = "exact_prelock_package"
    EXACT_RECOVERY_WINDOW_PACKAGE = "exact_recovery_window_package"
    EXACT_USB_WINDOW_PACKAGE = "exact_usb_window_package"
    EXACT_LATE_LOCK_PACKAGE = "exact_late_lock_package"
    REFUSED_UNKNOWN_ARTIFACT = "refused_unknown_artifact"
    REFUSED_PROFILE_MISMATCH = "refused_profile_mismatch"
    REFUSED_DISPATCH_MISMATCH = "refused_dispatch_mismatch"
    REFUSED_PCB_OBSERVATION = "refused_pcb_observation"


class RecoveryBundleStatus(str, Enum):
    """Static state of an optional Amlogic card/world-mode bundle."""

    NOT_SUPPLIED = "not_supplied"
    EXACT_FAMILY_FULL_ERASE = "exact_family_full_erase"
    EXACT_FAMILY_IRREVERSIBLE = "exact_family_irreversible"
    INCOMPLETE_GIT_LFS_POINTER = "incomplete_git_lfs_pointer"
    UNRECOGNIZED = "unrecognized"


@dataclass(frozen=True)
class AmlogicHandlerProfile:
    """Hash-pinned model provenance for one buildable DCENT_OS profile."""

    package_target: str
    model_id: str
    marketing_name: str
    firmware_date: date
    stock_filename: str
    size: int
    sha256: str
    container_kind: str


AMLOGIC_SIGNED_HANDLER_PROFILES: dict[str, AmlogicHandlerProfile] = {
    "am3-s19jpro-aml": AmlogicHandlerProfile(
        "am3-s19jpro-aml",
        "s19jpro",
        "Antminer S19j Pro",
        date(2022, 12, 26),
        "Antminer-S19j-Pro-merge-release-20221226125147.bmu",
        137_416_061,
        "47ae203e33fe04baa22ae5ba6218878d60e111afdec7d7213c4206cebd6d20f5",
        "merge_bmu",
    ),
    "am3-s19xp": AmlogicHandlerProfile(
        "am3-s19xp",
        "s19xp",
        "Antminer S19 XP",
        date(2025, 2, 7),
        "Antminer-S19-XP-merge-release-20250208020137.bmu",
        48_129_170,
        "caf79ed9bfea49ac166b8752c18beb13bf11798838fccf8d3bb60c102279a0c2",
        "merge_bmu",
    ),
    "am3-s19kpro": AmlogicHandlerProfile(
        "am3-s19kpro",
        "s19kpro",
        "Antminer S19k Pro",
        date(2025, 10, 10),
        "FR-1.28(251010-S19k Pro).bmu",
        44_604_212,
        "46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c",
        "merge_bmu",
    ),
    "am3-s21": AmlogicHandlerProfile(
        "am3-s21",
        "s21",
        "Antminer S21",
        date(2025, 10, 9),
        "FR-1.12(251009-S21).bmu",
        15_944_704,
        "fd2d7a73c47012a86401c970097692a3055aad75d807e94e7572a6ac01c1ba37",
        "single_bmu",
    ),
    "am3-s21pro": AmlogicHandlerProfile(
        "am3-s21pro",
        "s21pro",
        "Antminer S21 Pro",
        date(2026, 7, 9),
        "FR-1.115(260709-S21-Pro).bmu",
        16_808_960,
        "cd5e09b883b857513910e9d3e7826cb3df12a825a487f6b92d9e975f207f8d6b",
        "single_bmu",
    ),
    "am3-s21xp": AmlogicHandlerProfile(
        "am3-s21xp",
        "s21xp",
        "Antminer S21 XP",
        date(2026, 7, 2),
        "FR-1.149(260702-S21-XP).bmu",
        16_825_344,
        "d54227935e7eccd2b1a7fc6e96f96cebd37cca4996e5682fe6e0660173f8d82c",
        "single_bmu",
    ),
    "am3-t21": AmlogicHandlerProfile(
        "am3-t21",
        "t21",
        "Antminer T21",
        date(2025, 11, 13),
        "FR-1.20(251113-T21).bmu",
        46_856_380,
        "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
        "merge_bmu",
    ),
}

_PROFILE_BY_SHA256 = {
    profile.sha256: profile for profile in AMLOGIC_SIGNED_HANDLER_PROFILES.values()
}

# The one directly held FileParser is from the *CVCtrl* member of the 2022
# S19j Pro merge package.  It proves the dispatch/RSA algorithm, not that a
# late AMLCtrl rootfs contains the same bytes or accepts a recovery handler.
_KNOWN_FILEPARSERS = {
    "196ff5be446b0140675c4ef44f4b4d0320121d1054239737cd14f4b1f6fe0aae": (
        "s19jpro_20221226_cvctrl",
        20_184,
    ),
    "665c21f1ee3f9b36e1f52de2f119e9009a654d292a13b272b21f08d29724baed": (
        "hashsource_s19pro_hydro",
        23_912,
    ),
    "ae035876da111d7e99def9ef426665bb0f2db564b5a6e8266558ab7a058addfe": (
        "hashsource_zynq7007_bhb42xxx",
        23_912,
    ),
    "b9ceacc731141ba6ffb5ae1135e252f6f023c2298cc3430039ed90596cff94d6": (
        "hashsource_sd_update",
        11_620,
    ),
}

_RECOVERY_MEMBERS = (
    "aml_sdc_burn.ini",
    "aml_sdc_burn.UBOOT.ENC",
    "aml_upgrade_package_enc.img",
)
_RECOVERY_FAMILIES = {
    (
        "a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744",
        "5438fb730e9610bfdbb96c454d92cfb626980f21a358f695f9b2c155a7bf3691",
        "3279fe28bbec1a23264175515663795f69ec4e68922420673ed5e9fc3d256819",
    ): "s19_family",
    (
        "23026acac61ff4144e0e70521a91f7d527fd3bb8c31d22efce980900ebf2c5f0",
        "1743104b76a64c0e9d549ed65c752d92f9deb11788878fdb8bb88aac0c1ba7d1",
        "d1311315a4b48628e6ec47766626fbfcb71e3d559c437868f3885dd9dc118560",
    ): "s21_family",
    (
        "23026acac61ff4144e0e70521a91f7d527fd3bb8c31d22efce980900ebf2c5f0",
        "3f97b14c19aafba6e708683f537e63f357adca0e004634deac056dc6e4daa631",
        "257889dde2fa5da4992ef7c4a6b63c8172e2d77024f2b73b610deb9326662d21",
    ): "t21_family",
}
_LFS_RECOVERY_TRIO = (
    "a37b0bd7b0fd1442b4ee84a5e824808326990ee3f83155eefabcf5a820f70744",
    "a9d64cb744e987d249f6feeac35c0294248f802a425e6db0665733f904a1f7b5",
    "be2a3e147d0de0bda57404c78a41da4fde9aa9554ffac5c8e32cdbc6c6212b74",
)
_KNOWN_SECURE_BOOT_SET_SHA256 = "c3b77476bfc640ed6de797b200718ed7c8088ed0472647705669ebe6c8f3682d"


@dataclass(frozen=True)
class _InnerVerification:
    subtype_hash: int
    firmware_version: str
    size_matches: bool
    bitmap_matches: bool
    root_key_ids: tuple[str, ...]
    payload_signatures_verified: bool
    master_signature_verified: bool


@dataclass(frozen=True)
class _RecoveryEvidence:
    status: RecoveryBundleStatus
    family: Optional[str]
    hashes: tuple[str, ...]
    outer_magic: Optional[str]
    legacy_image_magic_at_8: bool
    full_flash_erase_requested: bool
    secure_boot_set_present: bool
    secure_boot_set_sha256: Optional[str]


@dataclass(frozen=True)
class AmlogicHandlerAssessment:
    """Fail-closed result of inspecting local stock/handler evidence."""

    status: HandlerEvidenceStatus
    package_target: str
    model_id: Optional[str]
    marketing_name: Optional[str]
    stock_filename: str
    stock_size: int
    stock_sha256: str
    firmware_date: Optional[str]
    lock_epoch: Optional[str]
    container_kind: Optional[str]
    exact_artifact_match: bool
    internal_marketing_model_bound: bool
    amlctrl_members: tuple[str, ...]
    accepted_subtype_hashes: tuple[str, ...]
    inner_firmware_versions: tuple[str, ...]
    observed_subtype: Optional[str]
    observed_subtype_match: Optional[bool]
    observed_pcb: Optional[str]
    pcb_inferred: bool
    vendor_root_authenticated: bool
    payload_signatures_verified: bool
    master_signatures_verified: bool
    fileparser_evidence: Optional[str]
    fileparser_hash: Optional[str]
    fileparser_late_aml_bound: bool
    recovery_bundle_status: RecoveryBundleStatus
    recovery_family: Optional[str]
    recovery_hashes: tuple[str, ...]
    recovery_outer_magic: Optional[str]
    recovery_legacy_image_magic_at_8: bool
    full_flash_erase_requested: bool
    secure_boot_set_present: bool
    handler_acceptance_proven: bool
    blockers: tuple[str, ...]
    required_evidence: tuple[str, ...]
    admitted: bool = False
    prepared: bool = False
    execution_authorized: bool = False
    install_authorized: bool = False
    first_install_authorized: bool = False
    recovery_authorized: bool = False
    persistent_update_authorized: bool = False
    destructive_execution: bool = False
    device_contact: str = "none"

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "package_target": self.package_target,
            "model_id": self.model_id,
            "marketing_name": self.marketing_name,
            "stock_filename": self.stock_filename,
            "stock_size": self.stock_size,
            "stock_sha256": self.stock_sha256,
            "firmware_date": self.firmware_date,
            "lock_epoch": self.lock_epoch,
            "container_kind": self.container_kind,
            "exact_artifact_match": self.exact_artifact_match,
            "internal_marketing_model_bound": self.internal_marketing_model_bound,
            "amlctrl_members": list(self.amlctrl_members),
            "accepted_subtype_hashes": list(self.accepted_subtype_hashes),
            "inner_firmware_versions": list(self.inner_firmware_versions),
            "observed_subtype": self.observed_subtype,
            "observed_subtype_match": self.observed_subtype_match,
            "observed_pcb": self.observed_pcb,
            "pcb_inferred": self.pcb_inferred,
            "vendor_root_authenticated": self.vendor_root_authenticated,
            "payload_signatures_verified": self.payload_signatures_verified,
            "master_signatures_verified": self.master_signatures_verified,
            "fileparser_evidence": self.fileparser_evidence,
            "fileparser_hash": self.fileparser_hash,
            "fileparser_late_aml_bound": self.fileparser_late_aml_bound,
            "recovery_bundle_status": self.recovery_bundle_status.value,
            "recovery_family": self.recovery_family,
            "recovery_hashes": list(self.recovery_hashes),
            "recovery_outer_magic": self.recovery_outer_magic,
            "recovery_legacy_image_magic_at_8": (self.recovery_legacy_image_magic_at_8),
            "full_flash_erase_requested": self.full_flash_erase_requested,
            "secure_boot_set_present": self.secure_boot_set_present,
            "handler_acceptance_proven": self.handler_acceptance_proven,
            "blockers": list(self.blockers),
            "required_evidence": list(self.required_evidence),
            "admitted": self.admitted,
            "prepared": self.prepared,
            "execution_authorized": self.execution_authorized,
            "install_authorized": self.install_authorized,
            "first_install_authorized": self.first_install_authorized,
            "recovery_authorized": self.recovery_authorized,
            "persistent_update_authorized": self.persistent_update_authorized,
            "destructive_execution": self.destructive_execution,
            "device_contact": self.device_contact,
        }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _regular_bounded_file(path: Path, maximum: int) -> int:
    if path.is_symlink():
        raise ValueError(f"refusing symlink evidence path: {path}")
    if not path.is_file():
        raise FileNotFoundError(f"evidence file not found: {path}")
    size = path.stat().st_size
    if size <= 0 or size > maximum:
        raise ValueError(f"evidence size {size} is outside 1..{maximum}: {path}")
    return size


def _hash_region(handle, offset: int, size: int) -> bytes:
    handle.seek(offset)
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = handle.read(min(HASH_CHUNK_BYTES, remaining))
        if not chunk:
            raise ValueError("inner BMU region is truncated")
        digest.update(chunk)
        remaining -= len(chunk)
    return digest.digest()


def _verify_inner_region(path: Path, offset: int, size: int) -> _InnerVerification:
    if offset < 0 or size < 2048 or size > MAX_INNER_BMU_BYTES:
        raise ValueError("inner BMU region is outside the bounded verification envelope")
    if offset + size > path.stat().st_size:
        raise ValueError("inner BMU region extends past the source file")

    with path.open("rb") as handle:
        handle.seek(offset)
        header = BmuSingleHeader.from_bytes(handle.read(2048))
        miner_key = serialization.load_pem_public_key(header.miner_pem)
        if not isinstance(miner_key, rsa.RSAPublicKey) or miner_key.key_size != 2048:
            raise ValueError("embedded miner key is not RSA-2048")

        roots: list[str] = []
        for key_id, pem in BITMAIN_ROOT_PUBKEYS.items():
            try:
                root_key = serialization.load_pem_public_key(pem)
                root_key.verify(
                    header.pem_signature,
                    header.miner_pem,
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
                roots.append(key_id)
            except (InvalidSignature, ValueError, TypeError):
                continue

        data_digests: list[bytes] = []
        signature_digests: list[bytes] = []
        payload_results: list[bool] = []
        for component in header.files:
            data_end = component.data_offset + component.size
            signature_end = component.sig_offset + 256
            if data_end > size or signature_end > size:
                raise ValueError("inner BMU component extends past its declared region")
            data_digest = _hash_region(handle, offset + component.data_offset, component.size)
            handle.seek(offset + component.sig_offset)
            signature = handle.read(256)
            if len(signature) != 256:
                raise ValueError("inner BMU component signature is truncated")
            data_digests.append(data_digest)
            signature_digests.append(hashlib.sha256(signature).digest())
            try:
                miner_key.verify(
                    signature,
                    data_digest,
                    padding.PKCS1v15(),
                    Prehashed(hashes.SHA256()),
                )
                payload_results.append(True)
            except InvalidSignature:
                payload_results.append(False)

        composite = (
            hashlib.sha256(header.raw_header).digest()
            + b"".join(data_digests)
            + b"".join(signature_digests)
        )
        handle.seek(offset + size - 256)
        master_signature = handle.read(256)
        master_verified = False
        if len(master_signature) == 256:
            try:
                miner_key.verify(
                    master_signature,
                    composite,
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
                master_verified = True
            except InvalidSignature:
                pass

    return _InnerVerification(
        subtype_hash=header.miner_type_hash,
        firmware_version=header.firmware_version,
        size_matches=header.expected_file_size() == size,
        bitmap_matches=header.content_popcount == header.file_count,
        root_key_ids=tuple(roots),
        payload_signatures_verified=bool(payload_results) and all(payload_results),
        master_signature_verified=master_verified,
    )


def _lock_epoch(firmware_date: date) -> tuple[str, HandlerEvidenceStatus]:
    if firmware_date < date(2024, 3, 1):
        return "pre_lock", HandlerEvidenceStatus.EXACT_PRELOCK_PACKAGE
    if date(2024, 7, 1) <= firmware_date < date(2025, 3, 1):
        return (
            "locked_recovery_window",
            HandlerEvidenceStatus.EXACT_RECOVERY_WINDOW_PACKAGE,
        )
    if firmware_date < date(2025, 9, 1):
        return "locked_usb_window", HandlerEvidenceStatus.EXACT_USB_WINDOW_PACKAGE
    return "late_lock", HandlerEvidenceStatus.EXACT_LATE_LOCK_PACKAGE


def _inspect_fileparser(path: Optional[Path]) -> tuple[Optional[str], Optional[str]]:
    if path is None:
        return None, None
    path = Path(path)
    size = _regular_bounded_file(path, 1024 * 1024)
    digest = _sha256(path)
    known = _KNOWN_FILEPARSERS.get(digest)
    if known is None or known[1] != size:
        return "unrecognized_fileparser", digest
    return known[0], digest


def _inspect_recovery_bundle(path: Optional[Path]) -> _RecoveryEvidence:
    if path is None:
        return _RecoveryEvidence(
            RecoveryBundleStatus.NOT_SUPPLIED,
            None,
            (),
            None,
            False,
            False,
            False,
            None,
        )
    root = Path(path)
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"recovery evidence is not a real directory: {root}")

    members = [root / name for name in _RECOVERY_MEMBERS]
    if any(not member.is_file() or member.is_symlink() for member in members):
        return _RecoveryEvidence(
            RecoveryBundleStatus.UNRECOGNIZED,
            None,
            (),
            None,
            False,
            False,
            False,
            None,
        )
    for member in members:
        _regular_bounded_file(member, MAX_RECOVERY_MEMBER_BYTES)
    member_hashes = tuple(_sha256(member) for member in members)
    with members[2].open("rb") as handle:
        image_header = handle.read(12)
    outer_magic = (
        f"{int.from_bytes(image_header[:4], 'little'):08x}" if len(image_header) >= 4 else None
    )
    legacy_magic = len(image_header) >= 12 and image_header[8:12] == b"\x56\x19\xb5\x27"

    ini = members[0].read_text(encoding="ascii", errors="replace")
    full_erase = bool(
        re.search(r"(?m)^\s*erase_bootloader\s*=\s*1\s*$", ini)
        or re.search(r"(?m)^\s*erase_flash\s*=\s*1\s*$", ini)
    )
    secure_boot = root / "SECURE_BOOT_SET"
    secure_present = secure_boot.is_file() and not secure_boot.is_symlink()
    secure_hash = None
    if secure_present:
        _regular_bounded_file(secure_boot, MAX_RECOVERY_MEMBER_BYTES)
        secure_hash = _sha256(secure_boot)

    if member_hashes == _LFS_RECOVERY_TRIO:
        status = RecoveryBundleStatus.INCOMPLETE_GIT_LFS_POINTER
        family = None
    else:
        family = _RECOVERY_FAMILIES.get(member_hashes)
        if family is None:
            status = RecoveryBundleStatus.UNRECOGNIZED
        elif secure_present:
            status = RecoveryBundleStatus.EXACT_FAMILY_IRREVERSIBLE
        else:
            status = RecoveryBundleStatus.EXACT_FAMILY_FULL_ERASE
    return _RecoveryEvidence(
        status,
        family,
        member_hashes,
        outer_magic,
        legacy_magic,
        full_erase,
        secure_present,
        secure_hash,
    )


def _refused(
    *,
    status: HandlerEvidenceStatus,
    package_target: str,
    stock_path: Path,
    size: int,
    digest: str,
    blocker: str,
) -> AmlogicHandlerAssessment:
    return AmlogicHandlerAssessment(
        status=status,
        package_target=package_target,
        model_id=None,
        marketing_name=None,
        stock_filename=stock_path.name,
        stock_size=size,
        stock_sha256=digest,
        firmware_date=None,
        lock_epoch=None,
        container_kind=None,
        exact_artifact_match=False,
        internal_marketing_model_bound=False,
        amlctrl_members=(),
        accepted_subtype_hashes=(),
        inner_firmware_versions=(),
        observed_subtype=None,
        observed_subtype_match=None,
        observed_pcb=None,
        pcb_inferred=False,
        vendor_root_authenticated=False,
        payload_signatures_verified=False,
        master_signatures_verified=False,
        fileparser_evidence=None,
        fileparser_hash=None,
        fileparser_late_aml_bound=False,
        recovery_bundle_status=RecoveryBundleStatus.NOT_SUPPLIED,
        recovery_family=None,
        recovery_hashes=(),
        recovery_outer_magic=None,
        recovery_legacy_image_magic_at_8=False,
        full_flash_erase_requested=False,
        secure_boot_set_present=False,
        handler_acceptance_proven=False,
        blockers=(blocker,),
        required_evidence=("an exact hash-pinned stock artifact for the requested profile",),
    )


def inspect_amlogic_signed_handler(
    stock_bmu: Path,
    *,
    package_target: str,
    observed_subtype: Optional[str] = None,
    observed_pcb: Optional[str] = None,
    fileparser_path: Optional[Path] = None,
    recovery_bundle: Optional[Path] = None,
) -> AmlogicHandlerAssessment:
    """Inspect held Amlogic handler evidence without contacting hardware.

    ``package_target`` is an explicit operator claim, not a value inferred
    from the filename.  The stock artifact must match a pinned size+SHA row.
    ``observed_subtype`` and ``observed_pcb`` are also explicit observations;
    neither is derived from the marketing model.
    """

    stock_path = Path(stock_bmu)
    size = _regular_bounded_file(stock_path, MAX_STOCK_BMU_BYTES)
    digest = _sha256(stock_path)
    if not _SHA256_RE.fullmatch(digest):  # pragma: no cover - hashlib invariant
        raise ValueError("invalid SHA-256 result")
    actual = _PROFILE_BY_SHA256.get(digest)
    expected = AMLOGIC_SIGNED_HANDLER_PROFILES.get(package_target)
    if actual is None or actual.size != size:
        return _refused(
            status=HandlerEvidenceStatus.REFUSED_UNKNOWN_ARTIFACT,
            package_target=package_target,
            stock_path=stock_path,
            size=size,
            digest=digest,
            blocker="stock BMU size/SHA does not match any exact seven-profile evidence row",
        )
    if expected is None or expected != actual:
        return _refused(
            status=HandlerEvidenceStatus.REFUSED_PROFILE_MISMATCH,
            package_target=package_target,
            stock_path=stock_path,
            size=size,
            digest=digest,
            blocker=(
                f"artifact is pinned to {actual.package_target}, not the requested "
                f"{package_target}; refusing cross-model substitution"
            ),
        )

    pcb = observed_pcb.strip().upper() if observed_pcb else None
    invalid_pcb = pcb is not None and pcb not in _VALID_PCBS

    aml_members: list[str] = []
    internal_model_bound = False
    verifications: list[_InnerVerification] = []
    if actual.container_kind == "merge_bmu":
        container = parse_bmu(stock_path)
        all_models = {
            partition.hw_version.strip()
            for partition in container.partitions
            if partition.hw_version.strip()
        }
        internal_model_bound = all_models == {actual.marketing_name}
        for partition in container.partitions:
            if not partition.variant_name.startswith("AMLCtrl"):
                continue
            aml_members.append(partition.variant_name)
            verifications.append(
                _verify_inner_region(stock_path, partition.bmu_offset, partition.part_size)
            )
    else:
        parse_single_bmu(stock_path)  # bounded structural validation first
        verifications.append(_verify_inner_region(stock_path, 0, size))

    if not verifications:
        raise ValueError("exact stock evidence unexpectedly contains no AMLCtrl payload")
    if any(not item.size_matches or not item.bitmap_matches for item in verifications):
        raise ValueError("inner BMU size/bitmap consistency check failed")
    inner_versions = tuple(item.firmware_version for item in verifications)
    dated_versions = {version for version in inner_versions if version}
    expected_version = actual.firmware_date.strftime("%Y%m%d")
    if dated_versions and dated_versions != {expected_version}:
        raise ValueError("inner BMU firmware version conflicts with its exact artifact catalog row")

    accepted_hashes = tuple(f"{item.subtype_hash:016x}" for item in verifications)
    subtype_match: Optional[bool] = None
    if observed_subtype is not None:
        observed_hash = city_hash64(observed_subtype.encode("utf-8"))
        subtype_match = observed_hash in {item.subtype_hash for item in verifications}

    epoch, exact_status = _lock_epoch(actual.firmware_date)
    parser_evidence, parser_hash = _inspect_fileparser(fileparser_path)
    recovery = _inspect_recovery_bundle(recovery_bundle)

    blockers: list[str] = []
    requirements: list[str] = []
    if not internal_model_bound:
        blockers.append(
            "single-BMU header carries only an irreversible subtype hash; its exact marketing-model binding comes from the pinned held artifact, not an internal model string"
        )
    if observed_subtype is None:
        blockers.append(
            "no exact runtime /etc/subtype observation was supplied for the FileParser hash gate"
        )
        requirements.append(
            "read-only /etc/subtype from the exact unit and a hash match to the package header"
        )
    elif subtype_match is not True:
        blockers.append("observed runtime subtype does not match any AMLCtrl package dispatch hash")
    if invalid_pcb:
        blockers.append(f"unsupported/unrecognized direct PCB observation: {pcb}")
        requirements.append("a direct C76/C81/C83/CBE PCB observation")
    elif pcb is None:
        blockers.append("no direct C76/C81/C83/CBE PCB observation was supplied")
        requirements.append("a direct, non-model-inferred PCB marking/identity observation")
    else:
        blockers.append(
            "the stock BMU does not bind its AMLCtrl payload to a C76/C81/C83/CBE PCB identity"
        )
    if pcb == "CBE":
        blockers.append(
            "CBE is slotless: do not route it through an SD-card handler; exact maskrom/world-mode enumeration and accepted image geometry remain unobserved"
        )
    if not all(item.root_key_ids for item in verifications):
        blockers.append(
            "no held Bitmain generation root authenticates every embedded miner.pem; component/master integrity is not vendor-root authentication"
        )
        requirements.append(
            "the exact stock generation root key and a complete successful root-to-payload verification chain"
        )
    if parser_evidence is None:
        blockers.append("no FileParser binary from the exact running AMLCtrl firmware was supplied")
    elif parser_evidence == "unrecognized_fileparser":
        blockers.append("FileParser hash is not in the held handler evidence catalog")
    else:
        blockers.append(
            "held FileParser proves generic subtype-hash/RSA dispatch only; it is not byte-bound to this late AMLCtrl firmware"
        )
    requirements.append(
        "an exact AMLCtrl handler binary or trace showing this stock epoch accepts and dispatches the candidate package"
    )

    if epoch == "late_lock":
        blockers.append(
            "September-2025+ stock is in the observed card-recovery-disabled epoch; no held handler, OTG, or world-mode asset proves a bypass"
        )
        requirements.append(
            "a same-PCB late-stock maskrom/handler acceptance trace, including anti-rollback result"
        )
    if recovery.status is RecoveryBundleStatus.INCOMPLETE_GIT_LFS_POINTER:
        blockers.append(
            "recovery bundle contains a Git LFS pointer instead of the 818688-byte encrypted U-Boot handler"
        )
    elif recovery.status in {
        RecoveryBundleStatus.EXACT_FAMILY_FULL_ERASE,
        RecoveryBundleStatus.EXACT_FAMILY_IRREVERSIBLE,
    }:
        blockers.append(
            "recovery media is family-only and requests full flash/bootloader erase; it has no backup/readback/rollback transaction or embedded exact model/PCB binding"
        )
    elif recovery.status is RecoveryBundleStatus.UNRECOGNIZED:
        blockers.append("recovery bundle hashes are not recognized")
    if recovery.secure_boot_set_present:
        qualifier = (
            "known held hash"
            if recovery.secure_boot_set_sha256 == _KNOWN_SECURE_BOOT_SET_SHA256
            else "unknown hash"
        )
        blockers.append(
            f"SECURE_BOOT_SET is present ({qualifier}) and is irreversible; execution is forbidden"
        )

    if observed_subtype is not None and subtype_match is False:
        exact_status = HandlerEvidenceStatus.REFUSED_DISPATCH_MISMATCH
    if invalid_pcb:
        exact_status = HandlerEvidenceStatus.REFUSED_PCB_OBSERVATION

    return AmlogicHandlerAssessment(
        status=exact_status,
        package_target=actual.package_target,
        model_id=actual.model_id,
        marketing_name=actual.marketing_name,
        stock_filename=stock_path.name,
        stock_size=size,
        stock_sha256=digest,
        firmware_date=actual.firmware_date.isoformat(),
        lock_epoch=epoch,
        container_kind=actual.container_kind,
        exact_artifact_match=True,
        internal_marketing_model_bound=internal_model_bound,
        amlctrl_members=tuple(aml_members),
        accepted_subtype_hashes=accepted_hashes,
        inner_firmware_versions=inner_versions,
        observed_subtype=observed_subtype,
        observed_subtype_match=subtype_match,
        observed_pcb=pcb,
        pcb_inferred=False,
        vendor_root_authenticated=all(bool(item.root_key_ids) for item in verifications),
        payload_signatures_verified=all(item.payload_signatures_verified for item in verifications),
        master_signatures_verified=all(item.master_signature_verified for item in verifications),
        fileparser_evidence=parser_evidence,
        fileparser_hash=parser_hash,
        fileparser_late_aml_bound=False,
        recovery_bundle_status=recovery.status,
        recovery_family=recovery.family,
        recovery_hashes=recovery.hashes,
        recovery_outer_magic=recovery.outer_magic,
        recovery_legacy_image_magic_at_8=recovery.legacy_image_magic_at_8,
        full_flash_erase_requested=recovery.full_flash_erase_requested,
        secure_boot_set_present=recovery.secure_boot_set_present,
        handler_acceptance_proven=False,
        blockers=tuple(dict.fromkeys(blockers)),
        required_evidence=tuple(dict.fromkeys(requirements)),
    )
