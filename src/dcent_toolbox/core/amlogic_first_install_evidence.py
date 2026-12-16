# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Read-only Amlogic first-install evidence inspection.

The inspector accepts a held Bitmain BMU or an already-extracted vendor
bundle.  It does not extract archives, contact a miner, write media, or turn a
marketing filename into hardware identity.  Its purpose is to give the route
selector independently typed observations and precise refusal reasons.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import struct
from typing import Optional

from dcent_toolbox.bmu.identity import identity_for_header_hash
from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    BmuSingleContainer,
    BmuSingleHeader,
    parse_bmu,
)
from dcent_toolbox.core.amlogic_package_evidence import (
    assess_amlogic_lock_state,
    assess_amlogic_package_model,
)

__all__ = [
    "AmlogicFirstInstallAssessment",
    "AmlogicSourceArtifact",
    "FirstInstallEvidenceStatus",
    "inspect_amlogic_first_install_source",
]

MAX_SOURCE_BYTES = 512 * 1024 * 1024
MAX_TEXT_BYTES = 1024 * 1024
MAX_DIRECTORY_FILES = 50_000
MAX_BMU_PARTITIONS = 64
HASH_CHUNK_BYTES = 1024 * 1024

# The shared BMU identity registry holds the reviewed digests. This join adds
# the exact Toolbox board keys, which must never be inferred from a filename.
_PINNED_STOCK_BOARDS = {
    "AMLCtrl_H6HB83XXX": ("amlogic-s23", "s23hydro", "Antminer S23 Hydro"),
    "AMLCtrl_H1HB83XXX": ("amlogic-u3s23h", "u3s23h", "Antminer U3S23H"),
}
PINNED_STOCK_BOARD_TARGETS = tuple(row[0] for row in _PINNED_STOCK_BOARDS.values())


class FirstInstallEvidenceStatus(str, Enum):
    """Self-contained evidence strength of the inspected source."""

    EXACT_RUNTIME_EVIDENCE = "exact_runtime_evidence"
    EXACT_STOCK_CONTROLLER_EVIDENCE = "exact_stock_controller_evidence"
    FAMILY_ONLY_RECOVERY_BUNDLE = "family_only_recovery_bundle"
    UNBOUND_SINGLE_BMU = "unbound_single_bmu"
    REFUSED_CONFLICTING_IDENTITY = "refused_conflicting_identity"
    REFUSED_NON_AMLOGIC = "refused_non_amlogic"
    REFUSED_UNRECOGNIZED = "refused_unrecognized"


@dataclass(frozen=True)
class AmlogicSourceArtifact:
    """Hash-pinned, read-only observation of a relevant source artifact."""

    relative_path: str
    role: str
    size: int
    sha256: str

    def to_dict(self) -> dict[str, object]:
        return {
            "relative_path": self.relative_path,
            "role": self.role,
            "size": self.size,
            "sha256": self.sha256,
        }


@dataclass(frozen=True)
class AmlogicFirstInstallAssessment:
    """Non-executing assessment of one local vendor source."""

    status: FirstInstallEvidenceStatus
    source_kind: str
    model_id: Optional[str]
    marketing_name: Optional[str]
    platform: Optional[str]
    install_type: Optional[str]
    package_target: Optional[str]
    stock_firmware_date: Optional[str]
    lock_status: Optional[str]
    exact_model_identity: bool
    amlctrl_members: tuple[str, ...]
    signed_encrypted_amlctrl_payload: bool
    full_flash_erase_requested: bool
    backup_command_observed: bool
    write_command_observed: bool
    readback_verification_observed: bool
    rollback_command_observed: bool
    package_integrity_check_observed: bool
    artifacts: tuple[AmlogicSourceArtifact, ...]
    probe_observations: dict[str, object]
    blockers: tuple[str, ...]
    required_evidence: tuple[str, ...]
    first_install_authorized: bool = False
    recovery_authorized: bool = False
    persistent_update_authorized: bool = False
    pcb_inferred: bool = False
    device_contact: str = "none"
    destructive_execution: bool = False
    stock_board_target: Optional[str] = None

    def to_dict(self) -> dict[str, object]:
        report = {
            "status": self.status.value,
            "source_kind": self.source_kind,
            "model_id": self.model_id,
            "marketing_name": self.marketing_name,
            "platform": self.platform,
            "install_type": self.install_type,
            "package_target": self.package_target,
            "stock_firmware_date": self.stock_firmware_date,
            "lock_status": self.lock_status,
            "exact_model_identity": self.exact_model_identity,
            "amlctrl_members": list(self.amlctrl_members),
            "signed_encrypted_amlctrl_payload": (
                self.signed_encrypted_amlctrl_payload
            ),
            "full_flash_erase_requested": self.full_flash_erase_requested,
            "backup_command_observed": self.backup_command_observed,
            "write_command_observed": self.write_command_observed,
            "readback_verification_observed": (
                self.readback_verification_observed
            ),
            "rollback_command_observed": self.rollback_command_observed,
            "package_integrity_check_observed": (
                self.package_integrity_check_observed
            ),
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "probe_observations": self.probe_observations,
            "blockers": list(self.blockers),
            "required_evidence": list(self.required_evidence),
            "first_install_authorized": self.first_install_authorized,
            "recovery_authorized": self.recovery_authorized,
            "persistent_update_authorized": self.persistent_update_authorized,
            "pcb_inferred": self.pcb_inferred,
            "device_contact": self.device_contact,
            "destructive_execution": self.destructive_execution,
        }
        if self.stock_board_target:
            report["stock_board_target"] = self.stock_board_target
            report["stock_artifact_sha256_verified"] = True
            report["stock_signature_chain_verified"] = False
        return report


_ARTIFACT_ROLES = {
    "aml_upgrade_package_enc.img": "encrypted_upgrade_package",
    "aml_sdc_burn.uboot.enc": "encrypted_sd_bootloader",
    "aml_boot_package.enc": "encrypted_boot_package",
    "vmlinux.bin": "plaintext_kernel",
    "devicetree.dtb": "plaintext_device_tree",
    "uramdisk.image.gz": "runtime_ramdisk",
    "fw-info": "runtime_identity",
    "aml_sdc_burn.ini": "sd_burn_recipe",
    "install.sh": "install_script",
    "runme.sh": "update_entrypoint",
    "restore.sh": "restore_script",
    "rollback.sh": "rollback_script",
    "revert.sh": "revert_script",
}

_BACKUP_RE = re.compile(
    r"\bnanddump\b|\bdd\s+[^\n]*\bif=/dev/(?:mtd|mmcblk)", re.IGNORECASE
)
_WRITE_RE = re.compile(
    r"\bnandwrite\b|\bflash_erase\b|\bdd\s+[^\n]*\bof=/dev/(?:mtd|mmcblk)",
    re.IGNORECASE,
)
_INTEGRITY_RE = re.compile(r"\b(?:sha256sum|md5sum|cmp)\b", re.IGNORECASE)
_READBACK_RE = re.compile(
    r"\b(?:sha256sum|md5sum|cmp)\b[^\n]*/dev/(?:mtd|mmcblk)", re.IGNORECASE
)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _read_text(path: Path) -> str:
    size = path.stat().st_size
    if size > MAX_TEXT_BYTES:
        raise ValueError(f"text evidence exceeds {MAX_TEXT_BYTES} bytes: {path.name}")
    return path.read_text(encoding="utf-8", errors="replace")


def _firmware_date(value: str) -> Optional[date]:
    token = value.strip()
    try:
        if re.fullmatch(r"\d{8}", token):
            return date.fromisoformat(f"{token[:4]}-{token[4:6]}-{token[6:8]}")
        return date.fromisoformat(token)
    except ValueError:
        return None


def _base_probe(
    *,
    model_id: Optional[str],
    source_firmware: str,
    vendor_targets: tuple[str, ...] = (),
    firmware_date: Optional[date] = None,
) -> dict[str, object]:
    observations: dict[str, object] = {
        "model_observations": [model_id] if model_id else [],
        "pcb_observations": [],
        "soc_observations": [],
        "source_firmware_observations": [source_firmware],
        "stock_firmware_dates": (
            [firmware_date.isoformat()] if firmware_date is not None else []
        ),
        "lock_epoch_observations": [],
        "dcent_package_target_observations": [],
        "vendor_package_target_observations": list(vendor_targets),
        "storage_observations": [],
        "root_shell_observations": [],
        "rootfs_window_observations": [],
        "sd_slot_observations": [],
        "sd_handler_observations": [],
        "micro_usb_observations": [],
        "usb_world_mode_handler_observations": [],
        "recovery_media_signed_observations": [],
        "recovery_model_observations": [],
        "evidence_refs": [],
    }
    if firmware_date is not None:
        observations["lock_epoch_observations"] = [
            assess_amlogic_lock_state(firmware_date).epoch
        ]
    return observations


def _refusal(
    *,
    status: FirstInstallEvidenceStatus,
    source_kind: str,
    blockers: tuple[str, ...],
    required_evidence: tuple[str, ...],
    model_id: Optional[str] = None,
    marketing_name: Optional[str] = None,
    platform: Optional[str] = None,
    install_type: Optional[str] = None,
    artifacts: tuple[AmlogicSourceArtifact, ...] = (),
    amlctrl_members: tuple[str, ...] = (),
    encrypted: bool = False,
    full_erase: bool = False,
    backup: bool = False,
    write: bool = False,
    readback: bool = False,
    rollback: bool = False,
    integrity: bool = False,
    probe: Optional[dict[str, object]] = None,
) -> AmlogicFirstInstallAssessment:
    return AmlogicFirstInstallAssessment(
        status=status,
        source_kind=source_kind,
        model_id=model_id,
        marketing_name=marketing_name,
        platform=platform,
        install_type=install_type,
        package_target=None,
        stock_firmware_date=None,
        lock_status=None,
        exact_model_identity=False,
        amlctrl_members=amlctrl_members,
        signed_encrypted_amlctrl_payload=encrypted,
        full_flash_erase_requested=full_erase,
        backup_command_observed=backup,
        write_command_observed=write,
        readback_verification_observed=readback,
        rollback_command_observed=rollback,
        package_integrity_check_observed=integrity,
        artifacts=artifacts,
        probe_observations=probe or _base_probe(
            model_id=model_id, source_firmware="unknown"
        ),
        blockers=blockers,
        required_evidence=required_evidence,
    )


def _read_bmu_header_and_digest(path: Path) -> tuple[bytes, AmlogicSourceArtifact]:
    # Hash the header and body from the same open file. A digest from an
    # earlier path read cannot authenticate a header read after replacement.
    with path.open("rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        if size > MAX_SOURCE_BYTES:
            raise ValueError(f"BMU exceeds {MAX_SOURCE_BYTES} bytes")
        header = handle.read(SINGLE_BMU_HEADER_LEN)
        digest = hashlib.sha256(header)
        remaining = size - len(header)
        while remaining > 0:
            chunk = handle.read(min(HASH_CHUNK_BYTES, remaining))
            if not chunk:
                raise ValueError("BMU changed size during inspection")
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining < 0 or handle.read(1):
            raise ValueError("BMU changed size during inspection")
    return header, AmlogicSourceArtifact(path.name, "source_container", size, digest.hexdigest())


def _inspect_bmu(path: Path) -> AmlogicFirstInstallAssessment:
    prefix, artifact = _read_bmu_header_and_digest(path)
    if len(prefix) < 1:
        raise ValueError("source file is empty")

    if len(prefix) >= 4 and struct.unpack("<I", prefix[:4])[0] == BMU_MAGIC:
        if len(prefix) < 16:
            raise ValueError("merge BMU partition count is truncated")
        part_count = struct.unpack("<I", prefix[12:16])[0]
        if part_count > MAX_BMU_PARTITIONS:
            raise ValueError(
                f"BMU partition count {part_count} exceeds {MAX_BMU_PARTITIONS}"
            )
        container = parse_bmu(path)
        aml_parts = tuple(
            part for part in container.partitions if part.variant_name.lower().startswith("amlctrl")
        )
        all_models = {
            part.hw_version.strip() for part in container.partitions if part.hw_version.strip()
        }
        aml_models = {part.hw_version.strip() for part in aml_parts if part.hw_version.strip()}
        aml_members = tuple(part.variant_name for part in aml_parts)
        if not aml_parts:
            model_label = next(iter(all_models)) if len(all_models) == 1 else None
            model_id = (
                assess_amlogic_package_model(model_label).model_id if model_label else None
            )
            return _refusal(
                status=FirstInstallEvidenceStatus.REFUSED_NON_AMLOGIC,
                source_kind="merge_bmu",
                model_id=model_id,
                marketing_name=model_label,
                artifacts=(artifact,),
                blockers=("merge BMU contains no AMLCtrl partition",),
                required_evidence=(
                    "an exact AMLCtrl partition or a self-identifying Amlogic runtime bundle",
                ),
                probe=_base_probe(model_id=model_id, source_firmware="stock"),
            )
        if len(aml_models) != 1 or (all_models and len(all_models) != 1):
            return _refusal(
                status=FirstInstallEvidenceStatus.REFUSED_CONFLICTING_IDENTITY,
                source_kind="merge_bmu",
                artifacts=(artifact,),
                amlctrl_members=aml_members,
                encrypted=True,
                blockers=(
                    "BMU partition records do not bind every member to one exact marketing model",
                ),
                required_evidence=("a merge BMU with one consistent internal HWVersion",),
            )

        marketing_name = next(iter(aml_models))
        package = assess_amlogic_package_model(marketing_name)
        versions = {
            part.signed_header.firmware_version
            for part in aml_parts
            if part.signed_header and part.signed_header.firmware_version
        }
        observed_date = None
        if len(versions) == 1:
            observed_date = _firmware_date(next(iter(versions)))
        lock = assess_amlogic_lock_state(observed_date) if observed_date else None
        probe = _base_probe(
            model_id=package.model_id,
            source_firmware="stock",
            vendor_targets=aml_members,
            firmware_date=observed_date,
        )
        probe["evidence_refs"] = [f"{path.name}#sha256={artifact.sha256}"]
        signed_aml_headers = all(part.is_signed for part in aml_parts)
        blockers = [
            "the AMLCtrl member is signed/encrypted and does not expose a plaintext kernel, DTB, or runtime contract",
            "structural 0x2601 headers do not constitute signing-chain verification",
            "a signed stock BMU is update evidence, not proof of an accepted first-install or recovery handler",
        ]
        if not signed_aml_headers:
            blockers.append(
                "one or more AMLCtrl members lacks the expected 0x2601 structural header"
            )
        blockers.extend(package.blockers)
        if lock is not None:
            blockers.extend(lock.blockers)
        requirements = list(package.required_evidence)
        requirements.extend(
            (
                "a direct PCB observation from the target unit",
                "successful BMU signature verification against the intended trust root",
                "an independently accepted, model-matched handler observation before using recovery media",
            )
        )
        return AmlogicFirstInstallAssessment(
            status=FirstInstallEvidenceStatus.EXACT_STOCK_CONTROLLER_EVIDENCE,
            source_kind="merge_bmu",
            model_id=package.model_id,
            marketing_name=marketing_name,
            platform="aml",
            install_type="signed_stock_update",
            package_target=package.package_target,
            stock_firmware_date=(observed_date.isoformat() if observed_date else None),
            lock_status=(lock.status.value if lock else None),
            exact_model_identity=True,
            amlctrl_members=aml_members,
            signed_encrypted_amlctrl_payload=signed_aml_headers,
            full_flash_erase_requested=False,
            backup_command_observed=False,
            write_command_observed=False,
            readback_verification_observed=False,
            rollback_command_observed=False,
            package_integrity_check_observed=False,
            artifacts=(artifact,),
            probe_observations=probe,
            blockers=tuple(dict.fromkeys(blockers)),
            required_evidence=tuple(dict.fromkeys(requirements)),
        )

    if prefix[0] == SINGLE_BMU_MAGIC:
        header = BmuSingleHeader.from_bytes(prefix)
        container = BmuSingleContainer(path=path, file_size=artifact.size, header=header)
        observed_date = _firmware_date(container.header.firmware_version)
        lock = assess_amlogic_lock_state(observed_date) if observed_date else None
        identity = identity_for_header_hash(header.miner_type_hash)
        board = _PINNED_STOCK_BOARDS.get(identity.identity) if identity else None
        if board and identity and identity.artifact_sha256 == artifact.sha256:
            if not (container.size_matches() and container.file_count_matches() and observed_date):
                raise ValueError("pinned stock BMU has inconsistent header metadata")
            stock_board_target, model_id, marketing_name = board
            probe = _base_probe(
                model_id=model_id, source_firmware="stock",
                vendor_targets=(identity.identity,), firmware_date=observed_date,
            )
            probe["evidence_refs"] = [f"{artifact.relative_path}#sha256={artifact.sha256}"]
            return AmlogicFirstInstallAssessment(
                status=FirstInstallEvidenceStatus.EXACT_STOCK_CONTROLLER_EVIDENCE,
                source_kind="single_bmu",
                model_id=model_id,
                marketing_name=marketing_name,
                platform="aml",
                install_type="single_bmu_update",
                package_target=None,
                stock_firmware_date=observed_date.isoformat(),
                lock_status=lock.status.value if lock else None,
                exact_model_identity=True,
                amlctrl_members=(identity.identity,),
                signed_encrypted_amlctrl_payload=True,
                full_flash_erase_requested=False,
                backup_command_observed=False,
                write_command_observed=False,
                readback_verification_observed=False,
                rollback_command_observed=False,
                package_integrity_check_observed=False,
                artifacts=(artifact,),
                probe_observations=probe,
                blockers=(
                    "the pinned stock artifact has an encrypted payload and its device signing chain remains unverified",
                    "the archive identifies a carrier family while storage geometry and DCENT_OS runtime are unqualified",
                ),
                required_evidence=(
                    "an exact PCB observation and storage map from the target unit",
                    "a first-party runtime and a model-matched recovery and restore witness",
                ),
                stock_board_target=stock_board_target,
            )
        blockers = [
            "single-BMU miner_type_hash is not a reversible marketing-model identity",
            "structural single-BMU parsing does not verify the package signing chain",
            "the source contains no independently decoded PCB identity or accepted recovery handler observation",
        ]
        if board:
            blockers.insert(0, "known stock header identity lacks the matching full-file SHA-256")
        if lock is not None:
            blockers.extend(lock.blockers)
        probe = _base_probe(
            model_id=None, source_firmware="stock", firmware_date=observed_date
        )
        probe["evidence_refs"] = [f"{path.name}#sha256={artifact.sha256}"]
        return AmlogicFirstInstallAssessment(
            status=FirstInstallEvidenceStatus.UNBOUND_SINGLE_BMU,
            source_kind="single_bmu",
            model_id=None,
            marketing_name=None,
            platform=None,
            install_type="single_bmu_update",
            package_target=None,
            stock_firmware_date=(observed_date.isoformat() if observed_date else None),
            lock_status=(lock.status.value if lock else None),
            exact_model_identity=False,
            amlctrl_members=(),
            signed_encrypted_amlctrl_payload=False,
            full_flash_erase_requested=False,
            backup_command_observed=False,
            write_command_observed=False,
            readback_verification_observed=False,
            rollback_command_observed=False,
            package_integrity_check_observed=False,
            artifacts=(artifact,),
            probe_observations=probe,
            blockers=tuple(blockers),
            required_evidence=(
                "an independently verified miner_type_hash-to-model binding",
                "successful signature verification against the intended trust root",
                "a direct PCB observation and model-matched accepted handler observation",
            ),
        )

    return _refusal(
        status=FirstInstallEvidenceStatus.REFUSED_UNRECOGNIZED,
        source_kind="file",
        artifacts=(artifact,),
        blockers=("file is neither a merge BMU nor a single BMU",),
        required_evidence=("a supported raw BMU or extracted Amlogic bundle",),
    )


def _directory_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for current, directories, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        directories[:] = [
            name for name in directories if not (current_path / name).is_symlink()
        ]
        for name in names:
            path = current_path / name
            if path.is_symlink():
                continue
            files.append(path)
            if len(files) > MAX_DIRECTORY_FILES:
                raise ValueError(
                    f"bundle exceeds {MAX_DIRECTORY_FILES} files; narrow the source root"
                )
    return files


def _inspect_directory(root: Path) -> AmlogicFirstInstallAssessment:
    files = _directory_files(root)
    by_name: dict[str, list[Path]] = {}
    for path in files:
        by_name.setdefault(path.name.lower(), []).append(path)

    relevant = [
        path
        for name, paths in by_name.items()
        if name in _ARTIFACT_ROLES
        for path in paths
    ]
    oversized = [path for path in relevant if path.stat().st_size > MAX_SOURCE_BYTES]
    if oversized:
        raise ValueError(
            f"bundle artifact exceeds {MAX_SOURCE_BYTES} bytes: {oversized[0].name}"
        )
    artifacts = tuple(
        AmlogicSourceArtifact(
            path.relative_to(root).as_posix(),
            _ARTIFACT_ROLES[path.name.lower()],
            path.stat().st_size,
            _sha256(path),
        )
        for path in sorted(relevant)
    )

    fw_records: list[dict[str, object]] = []
    for path in by_name.get("fw-info", []):
        try:
            value = json.loads(_read_text(path))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid fw-info JSON at {path.name}: {exc}") from exc
        if not isinstance(value, dict):
            raise ValueError("fw-info must contain one JSON object")
        fw_records.append(value)

    models = {
        str(record.get("model", "")).strip()
        for record in fw_records
        if str(record.get("model", "")).strip()
    }
    marketing_names = {
        str(record.get("miner", "")).strip()
        for record in fw_records
        if str(record.get("miner", "")).strip()
    }
    platforms = {
        str(record.get("platform", "")).strip().lower()
        for record in fw_records
        if str(record.get("platform", "")).strip()
    }
    install_types = {
        str(record.get("install_type", "")).strip().lower()
        for record in fw_records
        if str(record.get("install_type", "")).strip()
    }

    scripts = []
    rollback_scripts = []
    for name in ("install.sh", "runme.sh", "restore.sh", "rollback.sh", "revert.sh"):
        texts = [_read_text(path) for path in by_name.get(name, [])]
        scripts.extend(texts)
        if name in {"restore.sh", "rollback.sh", "revert.sh"}:
            rollback_scripts.extend(texts)
    script_text = "\n".join(scripts)
    backup = bool(_BACKUP_RE.search(script_text))
    write = bool(_WRITE_RE.search(script_text))
    readback = bool(_READBACK_RE.search(script_text))
    rollback = any(_WRITE_RE.search(text) for text in rollback_scripts)
    integrity = bool(_INTEGRITY_RE.search(script_text))

    burn_text = "\n".join(
        _read_text(path) for path in by_name.get("aml_sdc_burn.ini", [])
    )
    erase_bootloader = bool(
        re.search(r"^\s*erase_bootloader\s*=\s*1\s*$", burn_text, re.MULTILINE)
    )
    erase_flash = bool(
        re.search(r"^\s*erase_flash\s*=\s*1\s*$", burn_text, re.MULTILINE)
    )
    full_erase = erase_bootloader and erase_flash
    encrypted = any(
        name in by_name
        for name in (
            "aml_upgrade_package_enc.img",
            "aml_sdc_burn.uboot.enc",
            "aml_boot_package.enc",
        )
    )

    if len(models) > 1 or len(marketing_names) > 1 or len(platforms) > 1:
        return _refusal(
            status=FirstInstallEvidenceStatus.REFUSED_CONFLICTING_IDENTITY,
            source_kind="extracted_bundle",
            artifacts=artifacts,
            encrypted=encrypted,
            full_erase=full_erase,
            backup=backup,
            write=write,
            readback=readback,
            rollback=rollback,
            integrity=integrity,
            blockers=("bundle contains conflicting fw-info identities",),
            required_evidence=("one model-scoped bundle with one exact fw-info",),
        )

    if platforms and platforms != {"aml"}:
        model_id = next(iter(models), None)
        return _refusal(
            status=FirstInstallEvidenceStatus.REFUSED_NON_AMLOGIC,
            source_kind="extracted_bundle",
            model_id=model_id,
            marketing_name=next(iter(marketing_names), None),
            platform=next(iter(platforms), None),
            install_type=next(iter(install_types), None),
            artifacts=artifacts,
            blockers=("fw-info does not identify an Amlogic runtime",),
            required_evidence=("an exact fw-info with platform=aml",),
        )

    if len(models) == 1 and platforms == {"aml"}:
        model_label = next(iter(models))
        package = assess_amlogic_package_model(model_label)
        marketing_name = next(iter(marketing_names), package.marketing_name)
        install_type = next(iter(install_types), None)
        probe = _base_probe(model_id=package.model_id, source_firmware="vnish")
        probe["evidence_refs"] = [
            f"{artifact.relative_path}#sha256={artifact.sha256}"
            for artifact in artifacts
            if artifact.role in {"runtime_identity", "plaintext_kernel", "plaintext_device_tree"}
        ]
        blockers = list(package.blockers)
        if full_erase:
            blockers.append(
                "the held SD-burn recipe requests erase_bootloader=1 and erase_flash=1"
            )
        if write and not backup:
            blockers.append(
                "vendor scripts contain flash/write commands but no source-device backup command"
            )
        requirements = list(package.required_evidence)
        requirements.extend(
            (
                "a direct PCB observation from the target unit",
                "a witnessed lock epoch and accepted handler; bundle presence alone is not handler acceptance",
            )
        )
        return AmlogicFirstInstallAssessment(
            status=FirstInstallEvidenceStatus.EXACT_RUNTIME_EVIDENCE,
            source_kind="extracted_bundle",
            model_id=package.model_id,
            marketing_name=marketing_name,
            platform="aml",
            install_type=install_type,
            package_target=package.package_target,
            stock_firmware_date=None,
            lock_status=None,
            exact_model_identity=True,
            amlctrl_members=(),
            signed_encrypted_amlctrl_payload=encrypted,
            full_flash_erase_requested=full_erase,
            backup_command_observed=backup,
            write_command_observed=write,
            readback_verification_observed=readback,
            rollback_command_observed=rollback,
            package_integrity_check_observed=integrity,
            artifacts=artifacts,
            probe_observations=probe,
            blockers=tuple(dict.fromkeys(blockers)),
            required_evidence=tuple(dict.fromkeys(requirements)),
        )

    if encrypted or by_name.get("aml_sdc_burn.ini"):
        return _refusal(
            status=FirstInstallEvidenceStatus.FAMILY_ONLY_RECOVERY_BUNDLE,
            source_kind="extracted_bundle",
            platform="aml",
            install_type="sd_burn" if by_name.get("aml_sdc_burn.ini") else None,
            artifacts=artifacts,
            encrypted=encrypted,
            full_erase=full_erase,
            backup=backup,
            write=write,
            readback=readback,
            rollback=rollback,
            integrity=integrity,
            blockers=(
                "encrypted burn assets do not carry a self-contained plaintext model identity",
                "bundle directory naming is not hardware identity or proof of handler acceptance",
            ),
            required_evidence=(
                "a signed manifest that binds these exact artifact hashes to one exact model",
                "an accepted-handler observation on the exact firmware/PCB combination",
            ),
            probe=_base_probe(model_id=None, source_firmware="unknown"),
        )

    return _refusal(
        status=FirstInstallEvidenceStatus.REFUSED_UNRECOGNIZED,
        source_kind="extracted_bundle",
        artifacts=artifacts,
        blockers=("directory contains no exact Amlogic fw-info or burn bundle",),
        required_evidence=("an exact Amlogic fw-info or supported encrypted burn tree",),
    )


def inspect_amlogic_first_install_source(
    source: Path | str,
) -> AmlogicFirstInstallAssessment:
    """Inspect one local source without extraction, device contact, or writes."""

    path = Path(source).expanduser()
    if not path.exists():
        raise ValueError(f"source does not exist: {path}")
    if path.is_symlink():
        raise ValueError("source symlinks are refused")
    if path.is_file():
        return _inspect_bmu(path)
    if path.is_dir():
        return _inspect_directory(path)
    raise ValueError("source must be a regular file or directory")
