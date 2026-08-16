# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-only CV1835 recovery workspace and BCB100 bootstrap planner.

The held CV1835 corpus proves two different mechanisms:

* stock ``updateporc.sh`` verifies a signed BMU and then replaces only the
  kernel (p1), minerfs (p3), and trust-root (p4) partitions; and
* Phoenix Scanner detects persisted AnthillOS bytes and remotely invokes
  ``/nvdata/anthillos/scripts/boot`` after a reboot.

Neither mechanism supplies DCENT_OS with a safe recovery executor.  The stock
script has no backup or readback, Phoenix is an external network janitor, and
the held recovery bundles do not specify the ``cvi_burn`` USB transport.  This
module therefore prepares exact, hash-bound component workspaces and a future
transaction contract only.  It never contacts hardware, invokes a vendor
binary, opens a block device, or authorizes GPT/FIP/boot/eMMC writes.

The BCB100 branch is even narrower: held source proves SD selection and names
the generated ``ii1`` artifacts, but the dependency repositories and bootable
outputs are absent.  Its planner remains analysis-only.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import stat
from typing import Final, Optional
import zipfile

from dcent_toolbox.core.bcb100_external_media_evidence import (
    analyze_bcb100_held_corpus,
)
from dcent_toolbox.core.cv1835_bcb100_variant_evidence import (
    Cv1835RecoveryBundleEvidence,
    Cv1835VariantEvidenceError,
    load_verified_cv1835_recovery_components,
)

__all__ = [
    "Cv1835Bcb100RecoveryPlanError",
    "Cv1835RecoveryPreparationResult",
    "plan_bcb100_recovery_bootstrap",
    "plan_cv1835_recovery_transaction",
    "prepare_cv1835_recovery_workspace",
]


MAX_SOURCE_BYTES: Final = 8 * 1024 * 1024
_STOCK_UPDATE_SCRIPT = Path(
    "research/extractions/bitmain-stock-s19jpro-20221226/unpacked/"
    "inner/CVCtrl_extracted/usr/sbin/updateporc.sh"
)
_STOCK_UPDATE_SCRIPT_SHA256: Final = (
    "7d71a77812fec585674b874078a0d79a7c34948c3bdabc27e6f75f93b6e895c1"
)
_PHOENIX_ARCHIVE = Path(
    "research/firmware-archive/vnish-farm-2026-05-01/tools/"
    "phoenix-scanner/phoenix-scanner-mac-m1-v0.5.0.zip"
)
_PHOENIX_ARCHIVE_SHA256: Final = (
    "a87d152ea7786101d30d39c6c9c2d2e0e7e98636ef7e18d97ac18acad608cae5"
)
_PHOENIX_MEMBER_SHA256: Final = {
    "Manual.md": "470e2628004f12602a446b0209747b8765a29d14d2139e37c6c5c97b14643105",
    "phoenix": "1a866e5a081a86d465ef445479f8fb28ea97083f9e26c9b8314dbe145399d492",
    "phoenix.toml": "01d3f35eb896bd997eab14a7110bc86d98b2eed0c5dd94414efbb73850b863cb",
}


class Cv1835Bcb100RecoveryPlanError(ValueError):
    """Raised before output mutation when held recovery evidence is not exact."""


@dataclass(frozen=True)
class HeldBootstrapSource:
    role: str
    path: str
    sha256: str
    proof: str


@dataclass(frozen=True)
class Cv1835ComponentTransaction:
    component: str
    sha256: str
    size: int
    cimg_inner_sha256: Optional[str]
    cimg_destination_lba: Optional[int]
    evidenced_stock_partition: Optional[str]
    disposition: str
    reason: str
    backup_required: bool
    readback_required: bool
    write_authorized: bool = False


@dataclass(frozen=True)
class Cv1835RecoveryTransactionPlan:
    evidence_id: str
    model: str
    model_key: str
    source_archive_path: str
    source_archive_sha256: str
    minerfs_compile_time: str
    minerfs_identity_state: str
    state: str
    proof_scope: str
    proof_ceiling: str
    bootstrap_sources: tuple[HeldBootstrapSource, ...]
    components: tuple[Cv1835ComponentTransaction, ...]
    future_backup_contract: tuple[str, ...]
    future_identity_contract: tuple[str, ...]
    blockers: tuple[str, ...]
    forbidden_actions: tuple[str, ...]
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "not_started"
    install_authorized: bool = False
    recovery_write_authorized: bool = False
    raw_device_reachable: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Cv1835RecoveryPreparationResult:
    output_dir: Path
    manifest_path: Path
    evidence_id: str
    state: str = "local_artifact_only"
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "not_started"
    install_authorized: bool = False
    recovery_write_authorized: bool = False


def _resolve_workspace(workspace_root: Path) -> Path:
    supplied = Path(workspace_root)
    if supplied.is_symlink():
        raise Cv1835Bcb100RecoveryPlanError(
            "workspace_root must not be a symlink"
        )
    try:
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise Cv1835Bcb100RecoveryPlanError(
            f"cannot resolve workspace_root: {exc}"
        ) from exc
    if not root.is_dir():
        raise Cv1835Bcb100RecoveryPlanError(
            "workspace_root must be a directory"
        )
    return root


def _read_regular_source(path: Path, role: str) -> bytes:
    try:
        path_identity = os.stat(path, follow_symlinks=False)
    except OSError as exc:
        raise Cv1835Bcb100RecoveryPlanError(
            f"missing or unreadable {role}: {path}: {exc}"
        ) from exc
    if stat.S_ISLNK(path_identity.st_mode):
        raise Cv1835Bcb100RecoveryPlanError(f"{role} must not be a symlink")
    if not stat.S_ISREG(path_identity.st_mode):
        raise Cv1835Bcb100RecoveryPlanError(f"{role} must be a regular file")
    if path_identity.st_nlink != 1:
        raise Cv1835Bcb100RecoveryPlanError(
            f"{role} must not be multiply linked"
        )
    if not 0 < path_identity.st_size <= MAX_SOURCE_BYTES:
        raise Cv1835Bcb100RecoveryPlanError(
            f"{role} exceeds its bounded inspection size"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags)
    chunks: list[bytes] = []
    try:
        before = os.fstat(descriptor)
        if (before.st_dev, before.st_ino) != (
            path_identity.st_dev,
            path_identity.st_ino,
        ):
            raise Cv1835Bcb100RecoveryPlanError(
                f"{role} path identity changed before inspection"
            )
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mtime_ns,
        ):
            raise Cv1835Bcb100RecoveryPlanError(
                f"{role} changed while it was inspected"
            )
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def _require_hash(payload: bytes, expected: str, role: str) -> str:
    observed = hashlib.sha256(payload).hexdigest()
    if observed != expected:
        raise Cv1835Bcb100RecoveryPlanError(
            f"{role} SHA256 mismatch: expected {expected}, observed {observed}"
        )
    return observed


def _inspect_bootstrap_sources(root: Path) -> tuple[HeldBootstrapSource, ...]:
    update_script = _read_regular_source(
        root / _STOCK_UPDATE_SCRIPT, "stock CV update script"
    )
    update_sha = _require_hash(
        update_script,
        _STOCK_UPDATE_SCRIPT_SHA256,
        "stock CV update script",
    )
    required_update_tokens = (
        b"blkdiscard /dev/mmcblk0p1",
        b"dd if=boot.emmc of=/dev/mmcblk0p1",
        b"blkdiscard /dev/mmcblk0p4",
        b"dd if=sig.bin of=/dev/mmcblk0p4",
        b"blkdiscard /dev/mmcblk0p3",
        b"dd if=minerfs.gz of=/dev/mmcblk0p3",
        b"openssl dgst -sha256 -verify",
        b"sleep 3",
        b"sync",
    )
    if any(token not in update_script for token in required_update_tokens):
        raise Cv1835Bcb100RecoveryPlanError(
            "stock CV update script lost an exact partition/write token"
        )
    if any(
        token in update_script
        for token in (b"dd if=/dev/mmcblk0p", b"cmp ", b"sha256sum")
    ):
        raise Cv1835Bcb100RecoveryPlanError(
            "stock CV update script readback classification changed"
        )

    phoenix_archive = _read_regular_source(
        root / _PHOENIX_ARCHIVE, "Phoenix Scanner archive"
    )
    phoenix_sha = _require_hash(
        phoenix_archive, _PHOENIX_ARCHIVE_SHA256, "Phoenix Scanner archive"
    )
    try:
        with zipfile.ZipFile(io.BytesIO(phoenix_archive)) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(names) != len(set(names)) or set(names) != set(
                _PHOENIX_MEMBER_SHA256
            ):
                raise Cv1835Bcb100RecoveryPlanError(
                    "Phoenix Scanner archive member set changed"
                )
            members = {name: archive.read(name) for name in names}
    except (OSError, zipfile.BadZipFile) as exc:
        raise Cv1835Bcb100RecoveryPlanError(
            f"cannot inspect Phoenix Scanner archive: {exc}"
        ) from exc
    for name, expected in _PHOENIX_MEMBER_SHA256.items():
        _require_hash(members[name], expected, f"Phoenix Scanner {name}")
    required_phoenix_tokens = (
        b"/nvdata/anthillos",
        b"/etc/fw-info",
        b"cat /etc/subtype",
        b"cd /nvdata/anthillos/scripts && ./boot",
    )
    if any(token not in members["phoenix"] for token in required_phoenix_tokens):
        raise Cv1835Bcb100RecoveryPlanError(
            "Phoenix Scanner binary lost an exact reinjection token"
        )
    if (
        b"restores the operation of Vnish firmware after reboot of miners with cvitek control board"
        not in members["Manual.md"]
    ):
        raise Cv1835Bcb100RecoveryPlanError(
            "Phoenix Scanner manual lost its CV reboot scope"
        )

    return (
        HeldBootstrapSource(
            role="stock-signed-update-semantics",
            path=_STOCK_UPDATE_SCRIPT.as_posix(),
            sha256=update_sha,
            proof=(
                "signature checks then discard/write kernel p1, minerfs p3, and "
                "trust roots p4; sync only, with no backup or readback"
            ),
        ),
        HeldBootstrapSource(
            role="external-power-cycle-reinjection",
            path=_PHOENIX_ARCHIVE.as_posix(),
            sha256=phoenix_sha,
            proof=(
                "external SSH scanner checks subtype, persisted /nvdata bytes, and "
                "runtime state before invoking scripts/boot; not a local boot hook"
            ),
        ),
    )


def _component_transactions(
    evidence: Cv1835RecoveryBundleEvidence,
    components: dict[str, bytes],
) -> tuple[Cv1835ComponentTransaction, ...]:
    cimg_by_name = {item.member: item for item in evidence.cimg_members}
    stock_partitions = {
        "boot.emmc": "/dev/mmcblk0p1",
        "minerfs.gz": "/dev/mmcblk0p3",
        "sig.bin": "/dev/mmcblk0p4",
    }
    dispositions = {
        "boot.emmc": (
            "future-backup-first-partition-candidate",
            "stock update mapping and CIMG LBA 8192 agree on kernel p1",
        ),
        "minerfs.gz": (
            "future-backup-first-partition-candidate",
            "stock update mapping and CIMG LBA 43008 agree on minerfs p3",
        ),
        "sig.bin": (
            "future-preserve-or-verified-restore-candidate",
            "stock update maps the Bitmain public trust-root bundle to p4",
        ),
        "gpt.img": (
            "blocked-boot-chain-component",
            "destination LBA 0 is self-described but no safe GPT transaction or rollback is held",
        ),
        "fip.bin": (
            "blocked-boot-chain-component",
            "the exact FIP destination and eMMC boot-partition rollback remain unproven",
        ),
        "ramboot.itb": (
            "blocked-bootstrap-component",
            "the held cvi_burn USB transport and ROM-entry contract are absent",
        ),
        "partition_emmc_miner.xml": (
            "analysis-reference-only",
            "declares topology but is not itself an install transport or rollback contract",
        ),
    }
    ordered = (
        "partition_emmc_miner.xml",
        "gpt.img",
        "fip.bin",
        "ramboot.itb",
        "boot.emmc",
        "minerfs.gz",
        "sig.bin",
    )
    result: list[Cv1835ComponentTransaction] = []
    for name in ordered:
        cimg = cimg_by_name.get(name)
        disposition, reason = dispositions[name]
        is_partition_candidate = name in stock_partitions
        result.append(
            Cv1835ComponentTransaction(
                component=name,
                sha256=hashlib.sha256(components[name]).hexdigest(),
                size=len(components[name]),
                cimg_inner_sha256=(cimg.inner_sha256 if cimg is not None else None),
                cimg_destination_lba=(
                    cimg.destination_lba if cimg is not None else None
                ),
                evidenced_stock_partition=stock_partitions.get(name),
                disposition=disposition,
                reason=reason,
                backup_required=is_partition_candidate,
                readback_required=is_partition_candidate,
            )
        )
    return tuple(result)


def plan_cv1835_recovery_transaction(
    workspace_root: Path,
    *,
    evidence_id: str,
) -> Cv1835RecoveryTransactionPlan:
    """Build a typed, non-executable transaction plan from exact held bytes."""

    root = _resolve_workspace(workspace_root)
    try:
        evidence, components = load_verified_cv1835_recovery_components(
            root, evidence_id=evidence_id
        )
    except Cv1835VariantEvidenceError as exc:
        raise Cv1835Bcb100RecoveryPlanError(str(exc)) from exc
    bootstrap_sources = _inspect_bootstrap_sources(root)
    return Cv1835RecoveryTransactionPlan(
        evidence_id=evidence.evidence_id,
        model=evidence.model,
        model_key=evidence.model_key,
        source_archive_path=evidence.path,
        source_archive_sha256=evidence.archive_sha256,
        minerfs_compile_time=evidence.minerfs_compile_time,
        minerfs_identity_state=evidence.minerfs_identity_state,
        state="exact-components-prepared-transaction-blocked",
        proof_scope="local_artifact_only",
        proof_ceiling=(
            "exact component identity, CIMG destination/length/CRC, stock p1/p3/p4 "
            "mapping, and external reinjection semantics"
        ),
        bootstrap_sources=bootstrap_sources,
        components=_component_transactions(evidence, components),
        future_backup_contract=(
            "serialize one exact controller transaction and reject an existing lock",
            "bind a read-only physical witness to exact CV1835 SoC, model, subtype, eMMC, GPT, and partition sizes",
            "capture p1, p3, and p4 in full before mutation and hash each backup twice",
            "store backups outside the controller and prove sufficient free space before mutation",
            "after each separately authorized partition write, read the full partition back and compare the intended bounded prefix plus erased tail policy",
            "on mismatch, restore only from the just-verified same-controller backup and read it back again",
            "reboot only after all partition readbacks and a separately proven recovery bootstrap are available",
        ),
        future_identity_contract=(
            "exact model-scoped evidence_id selected by the operator",
            "read-only /etc/fw-info model/platform/version evidence",
            "read-only /etc/subtype CVCtrl value and exact hashboard-family witness",
            "read-only device-tree model/compatible and CV1835 SoC witness",
            "read-only 3,700,000 KiB eMMC topology with kernel p1, minerfs p3, sig p4, and nvdata p7",
            "pinned host identity for any future external janitor or recovery transport",
        ),
        blockers=tuple(
            [
                "no held cvi_burn executable/source or exact CV1835 BootROM USB protocol contract",
                "no held source binds ramboot.itb to a safe host transport or recovery-mode entry sequence",
                "fip.bin has no self-described destination and its boot-partition target remains unproven",
                "stock updateporc.sh performs no backup and no post-write readback",
                "no physical controller witness or hardware power-cycle recovery witness exists",
                "Phoenix proves external reinjection only; it does not prove a local boot hook or start a DCENT candidate",
            ]
            + (
                [
                    "the S19 Pro archive is model-scoped by provenance, but its internal compile_time identifies only generic Antminer BHB42XXX"
                ]
                if evidence.minerfs_identity_state
                == "generic-cvctrl-family-string"
                else []
            )
        ),
        forbidden_actions=(
            "contact a miner or network endpoint",
            "invoke Phoenix, Hashcore, cvi_burn, FileParser, or a vendor helper",
            "open or write a block device",
            "apply GPT, FIP, ramboot, boot, minerfs, sig, or raw eMMC bytes",
            "claim the workspace is a bootable SD image or installation package",
        ),
    )


def plan_bcb100_recovery_bootstrap(workspace_root: Path) -> dict:
    """Project the held BCB100 sources into an explicit no-build stop plan."""

    root = _resolve_workspace(workspace_root)
    analysis = analyze_bcb100_held_corpus(root)
    return {
        "schema": 1,
        "board_target": analysis.board_target,
        "state": "held-source-bootstrap-incomplete",
        "proof_scope": "local_artifact_only",
        "proof_ceiling": analysis.proof_ceiling,
        "sd_boot_selection": analysis.sd_boot_selection,
        "expected_bos_artifacts": list(analysis.expected_bos_artifacts),
        "source_evidence": [asdict(item) for item in analysis.source_evidence],
        "history_ceiling": (
            "held BCB100 and bos-build repositories each contain one initial commit; "
            "no older BSP or release-output history is held"
        ),
        "missing_evidence": list(analysis.missing_evidence),
        "blockers": list(analysis.blockers),
        "device_contact": "none",
        "network_contact": "none",
        "execution_state": "not_started",
        "artifact_generation_authorized": False,
        "external_media_write_authorized": False,
        "persistent_storage_write_authorized": False,
        "raw_device_reachable": False,
    }


def _exclusive_write(path: Path, payload: bytes, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, mode)
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            count = os.write(descriptor, view[written:])
            if count <= 0:
                raise Cv1835Bcb100RecoveryPlanError(
                    f"short write while preparing {path.name}"
                )
            written += count
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        path.chmod(mode)
    except OSError:
        pass


def prepare_cv1835_recovery_workspace(
    *,
    workspace_root: Path,
    evidence_id: str,
    output_dir: Path,
) -> Cv1835RecoveryPreparationResult:
    """Materialize exact components and a non-executable plan on the host."""

    root = _resolve_workspace(workspace_root)
    plan = plan_cv1835_recovery_transaction(root, evidence_id=evidence_id)
    try:
        evidence, components = load_verified_cv1835_recovery_components(
            root, evidence_id=evidence_id
        )
    except Cv1835VariantEvidenceError as exc:
        raise Cv1835Bcb100RecoveryPlanError(str(exc)) from exc

    destination = Path(output_dir)
    if destination.is_symlink() or destination.exists():
        raise Cv1835Bcb100RecoveryPlanError(
            "output directory must be absent and must not be a symlink"
        )
    parent = destination.parent
    if parent.is_symlink() or not parent.is_dir():
        raise Cv1835Bcb100RecoveryPlanError(
            "output parent must be an existing regular directory"
        )
    try:
        destination.mkdir(mode=0o700)
    except OSError as exc:
        raise Cv1835Bcb100RecoveryPlanError(
            f"cannot create exclusive output directory: {exc}"
        ) from exc

    component_rows = {item.component: item for item in plan.components}
    files: list[dict] = []
    for name in (
        "partition_emmc_miner.xml",
        "gpt.img",
        "fip.bin",
        "ramboot.itb",
        "boot.emmc",
        "minerfs.gz",
        "sig.bin",
    ):
        payload = components[name]
        output = destination / name
        _exclusive_write(output, payload, 0o400)
        row = component_rows[name]
        files.append(
            {
                "name": name,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "mode": "0400",
                "disposition": row.disposition,
                "write_authorized": False,
            }
        )

    manifest = {
        "schema": 1,
        "operation_kind": "cv1835-host-recovery-component-preparation",
        "bundle_state": "local_artifact_only",
        "evidence_id": evidence.evidence_id,
        "model": evidence.model,
        "source_archive": {
            "path": evidence.path,
            "sha256": evidence.archive_sha256,
        },
        "files": files,
        "transaction_plan": plan.to_dict(),
        "device_contact": "none",
        "network_contact": "none",
        "execution_state": "not_started",
        "standalone_sd_disk_image": False,
        "install_authorized": False,
        "recovery_write_authorized": False,
        "raw_device_reachable": False,
    }
    manifest_payload = (
        json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8") + b"\n"
    )
    manifest_path = destination / "manifest.json"
    _exclusive_write(manifest_path, manifest_payload, 0o400)
    return Cv1835RecoveryPreparationResult(
        output_dir=destination.resolve(strict=True),
        manifest_path=manifest_path.resolve(strict=True),
        evidence_id=evidence.evidence_id,
    )
