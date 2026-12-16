# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-only evidence planner for persistent AM2 firmware transactions.

The held AM2 corpus contains three different storage dialects that must not be
collapsed into one model-family writer:

* the field-probed S19j Pro/Braiins layout uses two UBI firmware slots on
  MTD7/MTD8 and a redundant U-Boot environment on MTD4;
* held S17/T17 vendor capsules write a ramfs to MTD1 and, when present, MTD4;
* the held S19 XIL capsule writes a rootfs to MTD1 and migrates only a stock
  serial number from the MTD2 UBI configuration volume.

DCENT_OS already contains A/B ``sysupgrade`` writers.  This module does not
duplicate or execute them.  It pins their exact reviewed bytes, inventories
the exact held vendor capsules through :mod:`am2_vendor_capsule`, and emits a
typed transaction plan that identifies which safety gates are implemented and
which evidence still prevents promotion.  It never imports a transport,
contacts a miner, starts a subprocess, writes a block device, or authorizes a
persistent write.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
from typing import Optional

from dcent_toolbox.core.am2_vendor_capsule import (
    Am2CapsuleError,
    analyze_am2_vendor_capsule,
)

__all__ = [
    "AM2_SOURCE_LAYOUTS",
    "Am2CapsuleEvidence",
    "Am2PersistentInventory",
    "Am2PersistentPlan",
    "Am2PersistentPlanError",
    "Am2WriterEvidence",
    "inventory_am2_persistence",
    "plan_am2_persistent_transaction",
]


MAX_WRITER_BYTES = 2 * 1024 * 1024

LAYOUT_DCENT_DUAL_UBI = "dcent-dual-ubi-mtd7-mtd8"
LAYOUT_BRAIINS_DUAL_UBI = "braiins-dual-ubi-mtd7-mtd8"
LAYOUT_VNISH_LEGACY_RAMFS = "vnish-legacy-ramfs-mtd1-mtd4"
LAYOUT_VNISH_XIL_ROOTFS = "vnish-xil-rootfs-mtd1"
AM2_SOURCE_LAYOUTS = frozenset(
    {
        LAYOUT_DCENT_DUAL_UBI,
        LAYOUT_BRAIINS_DUAL_UBI,
        LAYOUT_VNISH_LEGACY_RAMFS,
        LAYOUT_VNISH_XIL_ROOTFS,
    }
)


class Am2PersistentPlanError(ValueError):
    """Raised when a requested local plan is ambiguous or unsupported."""


@dataclass(frozen=True)
class _WriterSpec:
    board_target: str
    relative_path: str
    sha256: str
    board_marker: str
    field_evidence: str
    exact_field_layout_proven: bool


_WRITER_SPECS: dict[str, _WriterSpec] = {
    # 2026-09-15 re-pin (05124af24, 2026-09-10 "compose native beta media and
    # guarded recovery producers"): all three writers gained the native AM2
    # OTA integration — they now source board/zynq/rootfs-overlay/usr/libexec/
    # dcentos/am2-native-ota.sh, hard-require it, run am2_ota_validate_package
    # (enforced even in -T test mode) and am2_ota_prepare before slot attach,
    # and program the inactive slot's FPGA fabric via am2_ota_write_fabric
    # after pre-flip readback (a NEW write target the 2026-08-28 pin did not
    # cover — see the fabric rung in _ORDERED_WRITER_CONTRACT). Also
    # safety-positive in the same commit: ubiattach now demands exact
    # -O 2048 --max-beb-per1024=20 and the manual ubiformat recovery hint was
    # removed (fail-closed retain-backup message instead). The guarded
    # transaction contract survived the drift: 23/179/210 LEB template,
    # ubiupdatevol-only volume writes, exact-byte readback before env
    # mutation, single fw_setenv --script flip, board markers intact.
    # 2026-10-06 re-pin: comment-only scrub of internal citations / lab-unit
    # nicknames from the three writers (image-content leak gate); no shell
    # logic, write target or ordering changed.
    "am2-s19j": _WriterSpec(
        board_target="am2-s19j",
        relative_path=(
            "projects/dcentos/br2_external_dcentos/board/zynq/am2-s19jpro/"
            "rootfs-overlay/usr/sbin/sysupgrade"
        ),
        sha256="1d9c60d0d75b7bfa9b976648d97cc1255bad201e20d33faa018ace7d6df6453d",
        board_marker="am2-s19j",
        field_evidence=(
            "exact S19j Pro lab units AM2 MTD map plus inactive-UBI geometry and "
            "offline nandsim/readback evidence"
        ),
        exact_field_layout_proven=True,
    ),
    "am2-s19pro": _WriterSpec(
        board_target="am2-s19pro",
        relative_path=(
            "projects/dcentos/br2_external_dcentos/board/zynq/am2-s19pro/"
            "rootfs-overlay/usr/sbin/sysupgrade"
        ),
        sha256="f05d677437f6c828786b69a8f8d771949bb5a2630b16d49d7dca948e9aefa327",
        board_marker="am2-s19pro",
        field_evidence=(
            "writer inherits the S19j Pro 23/179/210 UBI template; exact S19 Pro "
            "partition and LEB geometry remains unverified"
        ),
        exact_field_layout_proven=False,
    ),
    "am2-s17p": _WriterSpec(
        board_target="am2-s17p",
        relative_path=(
            "projects/dcentos/br2_external_dcentos/board/zynq/am2-s17pro/"
            "rootfs-overlay/usr/sbin/sysupgrade"
        ),
        sha256="9d4c2da1cc15ba260cba74ee800a9bfd975be4e7ba2f7a245fc35e4cb63ebdd1",
        board_marker="am2-s17p",
        field_evidence=(
            "writer inherits the S19j Pro A/B template; held raw S17 vendor runtime "
            "instead proves a six-partition ramfs layout"
        ),
        exact_field_layout_proven=False,
    ),
    # Wave-19 s17-update (2026-10-17): the remaining BM1397 17-series writers
    # join the inventory. They are naming-clones of the am2-s17p writer
    # (board pin + ambiguous-platform override variable differ; shell logic,
    # am2_ota_* integration, 23/179/210 pre-flight and the fw_setenv flip are
    # equivalent), so their safety contract is the shared
    # _ORDERED_WRITER_CONTRACT. Their toolbox routes are registered
    # (InstallSupportFact planner_outcome="supported") but
    # exact_field_layout stays unproven: the 23/179/210 template is
    # INHERITED from the am2-s19j live probe (same Zynq 7007S control
    # board), never probed on these models — the writer's own on-device
    # pre-flight still refuses any mismatch.
    "am2-s17plus": _WriterSpec(
        board_target="am2-s17plus",
        relative_path=(
            "projects/dcentos/br2_external_dcentos/board/zynq/am2-s17plus/"
            "rootfs-overlay/usr/sbin/sysupgrade"
        ),
        sha256="b4e5939ead6aa993125df0233576afc8d6adcbdbcb743fff031c8b7600d6eac2",
        board_marker="am2-s17plus",
        field_evidence=(
            "naming-clone of the am2-s17p writer; 23/179/210 template inherited "
            "from the am2-s19j live probe, unconfirmed on live S17+ hardware"
        ),
        exact_field_layout_proven=False,
    ),
    "am2-t17": _WriterSpec(
        board_target="am2-t17",
        relative_path=(
            "projects/dcentos/br2_external_dcentos/board/zynq/am2-t17/"
            "rootfs-overlay/usr/sbin/sysupgrade"
        ),
        sha256="9ed69333b65caf49bbe452f06934cb912f61716972677a690ae893cc0e922e2f",
        board_marker="am2-t17",
        field_evidence=(
            "naming-clone of the am2-s17p writer; 23/179/210 template inherited "
            "from the am2-s19j live probe, unconfirmed on live T17 hardware"
        ),
        exact_field_layout_proven=False,
    ),
    "am2-t17plus": _WriterSpec(
        board_target="am2-t17plus",
        relative_path=(
            "projects/dcentos/br2_external_dcentos/board/zynq/am2-t17plus/"
            "rootfs-overlay/usr/sbin/sysupgrade"
        ),
        sha256="f01fdb4db90c903243ca3a2fedc81510b9bf6b1652c5bd157690c15293926688",
        board_marker="am2-t17plus",
        field_evidence=(
            "naming-clone of the am2-s17p writer; 23/179/210 template inherited "
            "from the am2-s19j live probe, unconfirmed on live T17+ hardware"
        ),
        exact_field_layout_proven=False,
    ),
}


@dataclass(frozen=True)
class _CapsuleSpec:
    filename: str
    sha256: str
    writer_profile: str
    effective_writes: tuple[str, ...]
    migration_scope: str


_CAPSULE_SPECS = (
    _CapsuleSpec(
        filename="Antminer-S17-awesome-incl-license-2.0.4.tar.gz",
        sha256="50c5e2423429bb62c57cd22164de7094fb14cb026d6ce3850ab6c18952afc124",
        writer_profile="legacy-am2-conditional-mtd0-rootfs-mirror",
        effective_writes=("/dev/mtd1", "/dev/mtd4"),
        migration_scope="none",
    ),
    _CapsuleSpec(
        filename="Antminer-T17-awesome-incl-license-2.0.4.tar.gz",
        sha256="cb58fc88c115078caa5c33e98d9f9c123f989637d0187141cffca5f0649a30f9",
        writer_profile="legacy-am2-conditional-mtd0-rootfs-mirror",
        effective_writes=("/dev/mtd1", "/dev/mtd4"),
        migration_scope="none",
    ),
    _CapsuleSpec(
        filename="awesome-s19-xil-nand-v1.2.6-update.tar.gz",
        sha256="1f2a25d1d1e757582d5639ddaec8ee22dcd531bd818df6b8e885725738cc8507",
        writer_profile="xil-nand-rootfs-mtd1-stock-serial-migration",
        effective_writes=("/dev/mtd1",),
        migration_scope="serial-number-only",
    ),
)

_TRUST_ROOT_RELATIVE = (
    "research/extractions/vnish-s19-xil-1.2.7/"
    "rootfs/etc/keys/master-public.pem"
)

_TARGET_ALIASES = {
    "am2-s19j": "am2-s19j",
    "am2-s19jpro": "am2-s19j",
    "am2-s19jpro-zynq": "am2-s19j",
    "am2-s19pro": "am2-s19pro",
    "am2-s19pro-zynq": "am2-s19pro",
    "am2-s17": "am2-s17p",
    "am2-s17p": "am2-s17p",
    "am2-s17pro": "am2-s17p",
    "am2-s17pro-zynq": "am2-s17p",
    "am2-t17": "am2-t17",
    "am2-s19-xil": "am2-s19-xil",
}


@dataclass(frozen=True)
class Am2WriterEvidence:
    board_target: str
    relative_path: str
    expected_sha256: str
    actual_sha256: str
    integrity_state: str
    board_marker: str
    storage_layout: str
    ubi_leb_template: tuple[int, int, int]
    ordered_safety_contract: tuple[str, ...]
    field_evidence: str
    exact_field_layout_proven: bool
    raw_mtd4_write_authorized: bool = False
    automatic_boot_recovery_proven: bool = False


@dataclass(frozen=True)
class Am2CapsuleEvidence:
    filename: str
    relative_path: str
    expected_sha256: str
    actual_sha256: str
    integrity_state: str
    writer_profile: str
    effective_writes: tuple[str, ...]
    migration_scope: str
    vendor_contract_proven: bool
    dcent_payload_substitution_authorized: bool = False


@dataclass(frozen=True)
class Am2PersistentInventory:
    state: str
    writers: tuple[Am2WriterEvidence, ...]
    capsules: tuple[Am2CapsuleEvidence, ...]
    storage_dialect_conflicts: tuple[str, ...]
    evidence_sources: tuple[str, ...]
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "not_started"
    persistent_write_authorized: bool = False
    proof_scope: str = "local-am2-persistence-evidence-inventory-only"

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Am2PersistentPlan:
    board_target: str
    source_layout: str
    state: str
    route: str
    writer_integrity_state: str
    exact_field_layout_proven: bool
    backup_contract: tuple[str, ...]
    write_contract: tuple[str, ...]
    migration_contract: tuple[str, ...]
    rollback_contract: tuple[str, ...]
    lifecycle: tuple[str, ...]
    blockers: tuple[str, ...]
    remaining_evidence: tuple[str, ...]
    proof_ceiling: str
    host_contract_supported: bool
    live_executor_selected: bool = False
    raw_mtd4_write_authorized: bool = False
    automatic_boot_recovery_proven: bool = False
    persistent_write_authorized: bool = False
    block_device_write_authorized: bool = False
    device_contact: str = "none"
    network_contact: str = "none"
    execution_state: str = "not_started"
    proof_scope: str = "local-am2-persistent-transaction-plan-only"

    def to_dict(self) -> dict:
        return asdict(self)


_ORDERED_WRITER_CONTRACT = (
    "validate signed install package, manifest, board, target, and payload hashes",
    "derive active slot only from ubi.mtd=7 or ubi.mtd=8 and select the other slot",
    "attach only the inactive UBI device and fail closed on an unknown layout",
    "allow zero-volume provisioning only at the exact 412-LEB factory-blank geometry",
    "require kernel/rootfs volumes to match the 23/179 LEB template",
    "write kernel and rootfs with ubiupdatevol, never raw NAND writes",
    "read back the exact payload byte lengths and verify SHA-256 before env mutation",
    "program the inactive slot's FPGA fabric via am2_ota_write_fabric after "
    "pre-flip readback, with its own readback and complete-boot-rollback "
    "custody, before the boot selector changes",
    "detach the inactive UBI device before changing the boot selector",
    "change firmware/upgrade_stage/first_boot in one fw_setenv --script transaction",
    "verify a CRC-valid firmware/upgrade_stage state through fw_printenv",
)

_BACKUP_CONTRACT = (
    "boot a positively identified external SD/recovery root, not either NAND firmware slot",
    "pin exact S19j Pro Zynq identity, recovery boot ID, compatible string, and SSH host key",
    "serialize the hardware session and prove miner/writer processes are quiescent",
    "read MTD4 first, then all exact MTD0-MTD9 partitions at declared sizes",
    "SHA-256 every local dump and independently read back/verify the complete inventory",
    "bind the backup manifest to the exact miner MAC, board target, and recovery proof",
)

_WRITE_CONTRACT = (
    "never write the active slot",
    "never use dd, flash_erase, nandwrite, or a raw transformed image on MTD4",
    "never format an attach-failing UBI automatically",
    "write only inactive kernel/rootfs UBI volumes after exact geometry and fit checks",
    "complete exact-byte SHA-256 readback before any U-Boot environment mutation",
)

_MIGRATION_CONTRACT = (
    "inventory source configuration namespaces before mutation",
    "declare each migrated path and secret class; redact secrets from reports",
    "stage migration only in inactive rootfs_data",
    "hash non-secret migrated state and record presence-only verdicts for secrets",
    "read back the staged migration manifest before changing the boot selector",
    "treat vendor-to-DCENT namespace or schema conversion as unproven until model-bound",
)

_ROLLBACK_CONTRACT = (
    "capture a CRC-valid pre-action firmware/upgrade_stage/first_boot snapshot",
    "stage serial/SD recovery before the first selector change",
    "restore all selector fields in one fw_setenv --script transaction",
    "verify the restored selector through fw_printenv before releasing the transaction lock",
    "do not claim automatic U-Boot rollback; it is field-disproven on this platform",
    "require a witnessed boot and a witnessed manual rollback before Production promotion",
)

_LIFECYCLE = (
    "host artifact and writer integrity",
    "exact target identity and pinned-host admission",
    "external-recovery full-NAND backup and readback",
    "pre-action environment snapshot",
    "inactive-slot attach, geometry, and capacity preflight",
    "inactive-slot payload write and exact-byte readback",
    "inactive rootfs_data migration and readback",
    "single libubootenv selector transaction and verification",
    "witnessed boot health",
    "witnessed manual rollback and restored-state verification",
)


def _read_writer_hash(path: Path) -> tuple[str, str]:
    if path.is_symlink():
        return "", "unsafe-symlink"
    if not path.is_file():
        return "", "missing"
    try:
        size = path.stat().st_size
        if size <= 0:
            return "", "empty"
        if size > MAX_WRITER_BYTES:
            return "", "oversized"
        digest = hashlib.sha256()
        count = 0
        with path.open("rb") as handle:
            while True:
                chunk = handle.read(64 * 1024)
                if not chunk:
                    break
                count += len(chunk)
                if count > MAX_WRITER_BYTES:
                    return "", "oversized"
                digest.update(chunk)
    except OSError:
        return "", "unreadable"
    return digest.hexdigest(), "read"


def _writer_evidence(repo_root: Path, spec: _WriterSpec) -> Am2WriterEvidence:
    actual, read_state = _read_writer_hash(repo_root / spec.relative_path)
    integrity = (
        "exact-hash-verified"
        if read_state == "read" and actual == spec.sha256
        else ("sha256-mismatch" if read_state == "read" else read_state)
    )
    return Am2WriterEvidence(
        board_target=spec.board_target,
        relative_path=spec.relative_path,
        expected_sha256=spec.sha256,
        actual_sha256=actual,
        integrity_state=integrity,
        board_marker=spec.board_marker,
        storage_layout=LAYOUT_DCENT_DUAL_UBI,
        ubi_leb_template=(23, 179, 210),
        ordered_safety_contract=_ORDERED_WRITER_CONTRACT,
        field_evidence=spec.field_evidence,
        exact_field_layout_proven=spec.exact_field_layout_proven,
    )


def _capsule_evidence(
    repo_root: Path,
    spec: _CapsuleSpec,
    trust_root: Optional[Path],
) -> Am2CapsuleEvidence:
    relative = f"knowledge-base/firmware-archive/{spec.filename}"
    capsule = repo_root / relative
    if capsule.is_symlink():
        state = "unsafe-symlink"
        actual = ""
        proven = False
    elif not capsule.is_file():
        state = "missing"
        actual = ""
        proven = False
    elif trust_root is None:
        state = "explicit-trust-root-missing"
        actual = ""
        proven = False
    else:
        try:
            analysis = analyze_am2_vendor_capsule(
                capsule,
                trusted_root_pem=trust_root,
            )
        except Am2CapsuleError:
            state = "analysis-error"
            actual = ""
            proven = False
        else:
            actual = analysis.capsule_sha256
            observed_writes = tuple(
                write.device
                for write in analysis.storage_writes
                if write.effective_for_held_members
            )
            observed_migration = (
                analysis.migrations[0].scope if analysis.migrations else "none"
            )
            proven = bool(
                analysis.vendor_capsule_contract_proven
                and actual == spec.sha256
                and analysis.writer_profile == spec.writer_profile
                and observed_writes == spec.effective_writes
                and observed_migration == spec.migration_scope
            )
            state = "exact-vendor-contract-verified" if proven else "contract-mismatch"
    return Am2CapsuleEvidence(
        filename=spec.filename,
        relative_path=relative,
        expected_sha256=spec.sha256,
        actual_sha256=actual,
        integrity_state=state,
        writer_profile=spec.writer_profile,
        effective_writes=spec.effective_writes,
        migration_scope=spec.migration_scope,
        vendor_contract_proven=proven,
    )


def inventory_am2_persistence(repo_root: Path) -> Am2PersistentInventory:
    """Inventory exact local AM2 writer/capsule evidence without side effects."""

    root = Path(repo_root)
    if not root.is_dir():
        raise Am2PersistentPlanError("repo_root must be an existing directory")
    writers = tuple(_writer_evidence(root, spec) for spec in _WRITER_SPECS.values())
    trust_candidate = root / _TRUST_ROOT_RELATIVE
    trust_root = (
        trust_candidate
        if trust_candidate.is_file() and not trust_candidate.is_symlink()
        else None
    )
    capsules = tuple(
        _capsule_evidence(root, spec, trust_root) for spec in _CAPSULE_SPECS
    )
    all_exact = all(
        writer.integrity_state == "exact-hash-verified" for writer in writers
    ) and all(
        capsule.integrity_state == "exact-vendor-contract-verified"
        for capsule in capsules
    )
    return Am2PersistentInventory(
        state="exact-held-evidence-verified" if all_exact else "partial-or-drifted-evidence",
        writers=writers,
        capsules=capsules,
        storage_dialect_conflicts=(
            "S19j Pro/Braiins dual-slot UBI writes target only inactive MTD7 or MTD8; "
            "the held S17/T17 six-partition ramfs layout instead targets MTD1 and "
            "conditional MTD4.",
            "The held S19 XIL vendor writer targets rootfs MTD1 and migrates only the "
            "stock serial; it proves no dual-slot or general configuration contract.",
            "A vendor capsule signature authenticates vendor bytes only and cannot "
            "authorize a substituted DCENT_OS payload.",
        ),
        evidence_sources=(
            "exact reviewed DCENT_OS AM2 sysupgrade script hashes",
            "held raw S17/T17/S19 XIL capsule signatures and nested writer hashes",
            "S19j Pro lab units MTD and UBI live-probe records",
            "external-recovery full-NAND backup plan/manifest validators",
            "offline nandsim inactive-slot write/readback proof",
            "historical raw-MTD4 incident and libubootenv replacement commits",
        ),
    )


def _canonical_target(board_target: str) -> str:
    value = (board_target or "").strip().lower()
    target = _TARGET_ALIASES.get(value)
    if target is None:
        supported = ", ".join(sorted(_TARGET_ALIASES))
        raise Am2PersistentPlanError(
            f"unsupported AM2 board_target {value!r}; expected one of: {supported}"
        )
    return target


def _writer_for_target(
    inventory: Am2PersistentInventory,
    target: str,
) -> Optional[Am2WriterEvidence]:
    return next(
        (writer for writer in inventory.writers if writer.board_target == target),
        None,
    )


def plan_am2_persistent_transaction(
    repo_root: Path,
    board_target: str,
    source_layout: str,
) -> Am2PersistentPlan:
    """Build a no-contact AM2 persistence plan and expose every open gate.

    A returned plan is evidence, not permission.  ``persistent_write_authorized``
    and ``live_executor_selected`` are intentionally always false.
    """

    target = _canonical_target(board_target)
    layout = (source_layout or "").strip().lower()
    if layout not in AM2_SOURCE_LAYOUTS:
        supported = ", ".join(sorted(AM2_SOURCE_LAYOUTS))
        raise Am2PersistentPlanError(
            f"unsupported source_layout {layout!r}; expected one of: {supported}"
        )
    inventory = inventory_am2_persistence(repo_root)
    writer = _writer_for_target(inventory, target)
    writer_state = writer.integrity_state if writer else "not-implemented"
    exact_layout = bool(writer and writer.exact_field_layout_proven)

    common_remaining = (
        "Capture a fresh exact-unit external-recovery full-NAND backup and verify "
        "all ten partition readbacks before a live transaction.",
        "Witness a successful boot and a manual selector rollback on eligible, "
        "non-degraded hardware; offline proof cannot supply this Production witness.",
    )

    if layout == LAYOUT_VNISH_LEGACY_RAMFS:
        state = "blocked-incompatible-storage-dialect"
        route = "none"
        blockers = (
            "Held S17/T17 vendor bytes write uramdisk.image.gz to MTD1 and "
            "conditionally MTD4, not inactive UBI firmware1/firmware2.",
            "No model-bound DCENT ramfs payload, boot selector, complete configuration "
            "migration, readback, or automatic/manual rollback contract is held.",
            "The DCENT A/B writer must not be used against the six-partition ramfs layout.",
        )
        remaining = (
            "Obtain exact S17/T17 bootloader selection semantics and a model-bound "
            "DCENT uramdisk container with size/ECC/write bounds.",
            "Define backup/readback and rollback for MTD1 plus the real environment "
            "location without writing raw MTD4.",
            "Define and test vendor ramfs configuration/calibration migration.",
        )
        ceiling = (
            "Exact signed vendor replacement semantics are proven; DCENT payload "
            "compatibility and a recoverable persistent writer are not."
        )
        host_supported = False
    elif layout == LAYOUT_VNISH_XIL_ROOTFS:
        state = "blocked-incompatible-storage-dialect"
        route = "none"
        blockers = (
            "Held S19 XIL vendor bytes write only MTD1 and migrate only the stock serial.",
            "The capsule does not prove inactive UBI slots, DCENT boot compatibility, "
            "pool/config/calibration migration, or rollback.",
            "Vendor signature verification does not authorize DCENT payload substitution.",
        )
        remaining = (
            "Capture the exact target MTD/UBI map, boot selector, rootfs container, "
            "payload bounds, and recovery route for each XIL S19 control-board variant.",
            "Define and read back a complete vendor-to-DCENT migration schema beyond serial.",
        )
        ceiling = (
            "Exact signed vendor MTD1 writer and serial-only migration are proven; "
            "a DCENT persistent transaction is not."
        )
        host_supported = False
    elif writer is None:
        state = "blocked-no-dcent-writer"
        route = "none"
        blockers = (
            f"No exact DCENT A/B writer is present for {target}.",
            "A shared AM2 family label is insufficient target identity.",
        )
        remaining = common_remaining + (
            "Implement a target-bound writer only after exact partition, UBI, boot-selector, "
            "payload, migration, and recovery evidence is pinned.",
        )
        ceiling = "Held evidence inventories the family but does not close a target writer."
        host_supported = False
    elif writer_state != "exact-hash-verified":
        state = "blocked-writer-integrity-drift"
        route = "none"
        blockers = (
            f"The reviewed {target} writer hash is {writer_state}; its semantics cannot be reused.",
        )
        remaining = (
            "Review the changed writer bytes, repeat static/nandsim safety proof, and "
            "pin a new hash before planning any persistent transaction.",
        ) + common_remaining
        ceiling = "The local writer has drifted from the reviewed transaction contract."
        host_supported = False
    elif not exact_layout:
        state = "blocked-exact-layout-evidence-gap"
        route = "existing-dcent-a-b-writer-not-promoted"
        blockers = (
            writer.field_evidence,
            "The exact S19j Pro UBI template cannot be promoted to another target from "
            "a shared zynq-bm3-am2 family marker.",
        )
        remaining = common_remaining + (
            f"Capture exact {target} MTD sizes/names, active and inactive UBI geometry, "
            "fw_env.config, and boot-selector behavior from a model-bound unit/image.",
        )
        ceiling = (
            "An implemented target-labelled writer exists, but its platform geometry is "
            "inferred rather than exact and remains barred from promotion."
        )
        host_supported = False
    elif layout == LAYOUT_BRAIINS_DUAL_UBI:
        state = "blocked-vendor-migration-contract-gap"
        route = "existing-dcent-a-b-writer-candidate"
        blockers = (
            "Braiins /etc/bos_platform=zynq-bm3-am2 is ambiguous across multiple miners; "
            "an exact host identity and explicit first-flash admission are required.",
            "The current writer's /data copy is a DCENT-to-DCENT best-effort migration; "
            "it does not prove a Braiins-to-DCENT namespace/schema conversion or readback.",
            "No current-session live action or reboot witness authorizes first install.",
        )
        remaining = common_remaining + (
            "Bind a fresh signed package, exact S19j Pro identity, and full-NAND backup.",
            "Implement and test a declared Braiins-to-DCENT migration manifest with "
            "readback, including pools, credentials, keys, and calibration policy.",
            "Prove the rollback round trip uses one libubootenv script transaction.",
        )
        ceiling = (
            "Exact dual-slot storage compatibility and the existing DCENT writer are "
            "offline-proven; vendor-to-DCENT migration and live first-install remain open."
        )
        host_supported = False
    else:
        state = "experimental-host-contract-ready-live-witness-pending"
        route = "existing-dcent-a-b-self-update"
        blockers = (
            "This module is a no-contact planner and never grants live execution authority.",
            "The writer's rootfs_data copy remains best-effort and lacks a deterministic "
            "migration manifest/readback contract.",
            "Automatic U-Boot recovery is field-disproven; serial/SD rollback is mandatory.",
        )
        remaining = common_remaining + (
            "Add deterministic non-secret migration hashes and secret presence-only "
            "readback before calling the migration contract complete.",
            "Use the existing guarded executor only with its explicit authorization, "
            "identity, signed-package, backup, recovery, and transaction-lock gates.",
        )
        ceiling = (
            "The exact S19j Pro DCENT-to-DCENT inactive-slot writer contract is "
            "Experimental and host-proven; migration completeness and Production hardware "
            "witnesses remain open."
        )
        host_supported = True

    return Am2PersistentPlan(
        board_target=target,
        source_layout=layout,
        state=state,
        route=route,
        writer_integrity_state=writer_state,
        exact_field_layout_proven=exact_layout,
        backup_contract=_BACKUP_CONTRACT,
        write_contract=_WRITE_CONTRACT,
        migration_contract=_MIGRATION_CONTRACT,
        rollback_contract=_ROLLBACK_CONTRACT,
        lifecycle=_LIFECYCLE,
        blockers=blockers,
        remaining_evidence=remaining,
        proof_ceiling=ceiling,
        host_contract_supported=host_supported,
    )
