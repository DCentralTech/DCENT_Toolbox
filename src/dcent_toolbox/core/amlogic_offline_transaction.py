# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Prepare a backup-first Amlogic rootfs-window transaction offline.

The planner consumes only local evidence.  It deliberately emits no SSH,
flash, burn-tool, or bootloader commands and never authorizes execution.  A
``prepared`` result means that an operator has a cryptographically bound
DCENT_OS package, exact route identity, a unit-bound rootfs restore proof, and
a verified pre-write U-Boot environment backup.  A separate live executor must
re-observe every binding and obtain explicit destructive authorization.

The transaction is intentionally narrower than vendor Amlogic recovery media:
only the current DCENT rootfs window and the existing ``firstboot`` selector
are in scope.  Full-flash card-burn recipes, bootloader writes, recovery-flag
writes, and irreversible eFuse payloads are forbidden.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from dcent_toolbox.core.amlogic_install_probe import (
    AM3_ROOTFS_GEOMETRY,
    AmlogicInstallEvidence,
    InstallRouteId,
    normalize_amlogic_model,
    probe_amlogic_install,
)
from dcent_toolbox.core.install_package import InstallPackage, UIMAGE_MAGIC

__all__ = [
    "AMLOGIC_TRANSACTION_EVIDENCE_REFS",
    "AMLOGIC_PERSISTENT_TARGET_CONTRACTS",
    "AmlogicOfflineTransaction",
    "AmlogicPersistentTargetContract",
    "MAX_TRANSACTION_JSON_BYTES",
    "load_amlogic_transaction_spec",
    "plan_amlogic_offline_transaction",
]

MAX_TRANSACTION_JSON_BYTES = 1024 * 1024
AMLOGIC_TRANSACTION_EVIDENCE_REFS: tuple[str, ...] = (
    "projects/dcentos/scripts/install_amlogic_persistent.sh",
    "projects/dcentos/scripts/amlogic_lab_rootfs.sh",
    "projects/dcentos/scripts/lib/am3_geometry.sh",
    "projects/dcent-toolbox/src/dcent_toolbox/unlocks/firmware_backup.py",
    "research/boot-chains/amlogic_amlctrl.md",
    "research/vnish/WAVE3_UNLOCK_TOOLS_RE.md",
    "research/firmware-archive/bitmain-amlogic-downgrade/aml_sdc_burn.ini",
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MAC_RE = re.compile(r"^[0-9a-f]{12}$")


@dataclass(frozen=True)
class AmlogicPersistentTargetContract:
    """Exact product/package boundary for a host-prepared transaction.

    These rows do not authorize the legacy live writer.  They describe the
    strongest offline transaction that can be assembled after a caller has
    supplied an exact unit observation, a signed product-scoped package, and
    a same-unit backup/restore readback.  ``execution_blockers`` records why
    the current shared shell executor must still refuse that product.
    """

    model_id: str
    package_target: str
    asic: str
    compatible_pcbs: tuple[str, ...]
    package_build_state: str
    live_executor_state: str
    execution_blockers: tuple[str, ...]
    evidence_refs: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "package_target": self.package_target,
            "asic": self.asic,
            "compatible_pcbs": list(self.compatible_pcbs),
            "package_build_state": self.package_build_state,
            "live_executor_state": self.live_executor_state,
            "execution_blockers": list(self.execution_blockers),
            "evidence_refs": list(self.evidence_refs),
        }


_COMMON_RUNTIME_REF = (
    "research/extractions/vnish-farm/{model}/"
    "vnishfarm-1.2.6-rc5-aml-nand-install/rootfs/etc/fw-info"
)
_COMMON_KERNEL_REF = (
    "research/extractions/vnish-farm/{model}/vnishfarm-1.2.6-rc5-aml-nand-install/vmlinux.bin"
)
_COMMON_DTB_REF = (
    "research/extractions/vnish-farm/{model}/"
    "vnishfarm-1.2.6-rc5-aml-nand-install/devicetree.dtb"
)
_COMMON_UPDATE_REF = (
    "research/extractions/vnish-farm/{model}/"
    "vnishfarm-1.2.6-rc5-aml-nand-update/fw_extracted/install.sh"
)
_GEOMETRY_CEILING = (
    "the shared 0x05100000/0x02800000 mtd5 geometry is repository-scoped to "
    "S19K/S21; this product requires a fresh exact-unit read-only geometry "
    "observation plus full-window backup/restore readback"
)


def _target_contract(
    model_id: str,
    package_target: str,
    asic: str,
    pcbs: tuple[str, ...],
    *,
    package_build_state: str,
    live_executor_state: str,
    execution_blockers: tuple[str, ...],
) -> AmlogicPersistentTargetContract:
    build_board_dir = {
        "s19jpro": "am3-s19jpro-aml",
        "s19jproplus": "am3-s19jproplus",
    }.get(model_id, f"am3-{model_id}")
    corpus_model = {
        "s19jproplus": "s19jpro-plus",
        "s19jxp": "s19j-xp",
    }.get(model_id, model_id)
    return AmlogicPersistentTargetContract(
        model_id=model_id,
        package_target=package_target,
        asic=asic,
        compatible_pcbs=pcbs,
        package_build_state=package_build_state,
        live_executor_state=live_executor_state,
        execution_blockers=execution_blockers,
        evidence_refs=(
            _COMMON_KERNEL_REF.format(model=corpus_model),
            _COMMON_DTB_REF.format(model=corpus_model),
            _COMMON_RUNTIME_REF.format(model=corpus_model),
            _COMMON_UPDATE_REF.format(model=corpus_model),
            f"projects/dcentos/br2_external_dcentos/board/amlogic/{build_board_dir}/post-image.sh",
            "projects/dcentos/br2_external_dcentos/board/amlogic/require-exact-build-inputs.sh",
            "projects/dcentos/scripts/build_inputs.manifest",
            "projects/dcentos/scripts/lib/am3_geometry.sh",
            "projects/dcentos/scripts/source_closure.py",
        ),
    )


# Exact package targets exist for every row. S19j Pro, S19j Pro+, S19k,
# S21, and S21 Pro have separate guarded lab executors; the offline transaction
# never authorizes them. S19 XP, S19j XP, S21 XP, and T21 are package-only and
# have no executor: their held runtimes do not independently prove a writable
# storage window, safe lifecycle, rollback, or recovery on the exact carrier.
AMLOGIC_PERSISTENT_TARGET_CONTRACTS: dict[str, AmlogicPersistentTargetContract] = {
    "s19jpro": _target_contract(
        "s19jpro",
        "am3-s19jpro-aml",
        "BM1362",
        ("C76", "C81"),
        package_build_state="package_build_closure_ready",
        live_executor_state="guarded_lab_executor_present",
        execution_blockers=(
            "this offline transaction never authorizes the separate guarded lab executor",
            "a fresh exact-unit identity, access, geometry, backup, restore, package, and operator-authorization gate remains mandatory",
            "cold boot, firstboot transition, and restore are not witnessed on an exact C76/C81 S19j Pro AML unit",
        ),
    ),
    "s19jproplus": _target_contract(
        "s19jproplus",
        "am3-s19jproplus",
        "BM1362",
        ("C76", "C81"),
        package_build_state="package_build_closure_ready",
        live_executor_state="guarded_lab_executor_present",
        execution_blockers=(
            "this offline transaction never authorizes the separate guarded lab executor",
            "a fresh exact-unit identity, access, geometry, backup, restore, package, and operator-authorization gate remains mandatory",
            "exact BHB42612 EEPROM identity and C76/C81 PCB capture remain mandatory before live use",
        ),
    ),
    "s19xp": _target_contract(
        "s19xp",
        "am3-s19xp",
        "BM1366",
        ("C76", "C81", "C83"),
        package_build_state="package_build_closure_ready",
        live_executor_state="not_implemented",
        execution_blockers=(
            "the S19 XP target is package-only and has no runtime or persistent executor",
            "deployed hashboard identity and PIC-versus-NoPic/PSU selection are unresolved",
            "safe power/cooling lifecycle and persistent write/readback/boot/rollback/recovery are unwitnessed",
        ),
    ),
    "s19jxp": _target_contract(
        "s19jxp",
        "am3-s19jxp",
        "BM1366",
        ("C83",),
        package_build_state="package_build_closure_ready",
        live_executor_state="not_implemented",
        execution_blockers=(
            "the S19j XP target is package-only and has no runtime or persistent executor",
            "BHB56804 is a software association, not a same-unit deployed-board or voltage-controller witness",
            "safe power/cooling lifecycle and persistent write/readback/boot/rollback/recovery are unwitnessed",
        ),
    ),
    "s19kpro": _target_contract(
        "s19kpro",
        "am3-s19k",
        "BM1366",
        ("C81", "C83"),
        package_build_state="package_build_closure_ready",
        live_executor_state="guarded_lab_executor_present",
        execution_blockers=(
            "this offline transaction never authorizes the separate guarded lab executor",
            "a fresh exact-unit identity, access, geometry, backup, restore, package, and operator-authorization gate remains mandatory",
        ),
    ),
    "s21": _target_contract(
        "s21",
        "am3-s21",
        "BM1368",
        ("C81", "C83"),
        package_build_state="package_build_closure_ready",
        live_executor_state="guarded_lab_executor_present",
        execution_blockers=(
            "this offline transaction never authorizes the separate guarded lab executor",
            "a fresh exact-unit identity, access, geometry, backup, restore, package, and operator-authorization gate remains mandatory",
        ),
    ),
    "s21pro": _target_contract(
        "s21pro",
        "am3-s21pro",
        "BM1370",
        ("CBE",),
        package_build_state="package_build_closure_ready",
        live_executor_state="guarded_lab_executor_present",
        execution_blockers=(
            "this offline transaction never authorizes the separate guarded lab executor",
            "a fresh exact-unit identity, access, geometry, backup, restore, package, and operator-authorization gate remains mandatory",
            "cold boot, firstboot transition, and restore are not witnessed on an exact CBE S21 Pro unit",
        ),
    ),
    "s21xp": _target_contract(
        "s21xp",
        "am3-s21xp",
        "BM1370",
        ("CBE",),
        package_build_state="package_build_closure_ready",
        live_executor_state="not_implemented",
        execution_blockers=(
            "the S21 XP target is package-only and has no runtime or persistent executor",
            "the exact ttyS3/ttyS2/ttyS1 production route is not implemented in the HAL",
            "PIC1704 is topology-declared but the production PIC protocol is unresolved",
            "cold boot, firstboot transition, restore, and mining are not witnessed on an exact CBE S21 XP unit",
        ),
    ),
    "t21": _target_contract(
        "t21",
        "am3-t21",
        "BM1368",
        ("C81", "C83"),
        package_build_state="package_recipe_retained_noninstallable",
        live_executor_state="not_implemented",
        execution_blockers=(
            "no T21 persistent-write executor is registered",
            "controller-specific storage geometry and recovery-flag offsets are unresolved",
            "cold boot, write/readback, rollback, and restore are not witnessed on an exact C81/C83 T21 unit",
        ),
    ),
}


@dataclass(frozen=True)
class AmlogicOfflineTransaction:
    status: str
    prepared: bool
    blockers: tuple[str, ...]
    required_evidence: tuple[str, ...]
    bindings: Mapping[str, Any] | None = None
    target_contract: Mapping[str, Any] | None = None
    execution_blockers: tuple[str, ...] = ()
    phases: tuple[str, ...] = ()
    transaction_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "prepared": self.prepared,
            "admitted": False,
            "execution_authorized": False,
            "persistent_execution_authorized": False,
            "device_contact": "none",
            "destructive_execution": False,
            "proof_ceiling": "offline_host_transaction_contract",
            "transaction_id": self.transaction_id or None,
            "bindings": dict(self.bindings or {}),
            "target_contract": dict(self.target_contract or {}),
            "execution_blockers": list(self.execution_blockers),
            "write_scope": {
                "mtd_device": AM3_ROOTFS_GEOMETRY.mtd_device,
                "rootfs_offset": AM3_ROOTFS_GEOMETRY.rootfs_offset,
                "rootfs_window": AM3_ROOTFS_GEOMETRY.rootfs_window,
                "erase_size": AM3_ROOTFS_GEOMETRY.erase_size,
                "erase_count": AM3_ROOTFS_GEOMETRY.erase_count,
                "boot_environment_key": "firstboot",
                "boot_environment_value": "1",
                "bootloader_write": False,
                "full_flash_erase": False,
                "recovery_flag_write": False,
                "efuse_write": False,
            },
            "forbidden_operations": [
                "aml_sdc_burn full-flash or bootloader erase/write",
                "aml_boot_package.enc /dev/mtd4 replacement",
                "SECURE_BOOT_SET or any eFuse write",
                "unbounded MTD erase/write",
                "execution without fresh exact-identity and geometry re-observation",
            ],
            "evidence_refs": list(AMLOGIC_TRANSACTION_EVIDENCE_REFS),
            "phases": list(self.phases),
            "blockers": list(self.blockers),
            "required_evidence": list(self.required_evidence),
        }


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_json(path: Path, *, label: str) -> Mapping[str, Any]:
    if path.is_symlink():
        raise ValueError(f"{label} must not be a symlink")
    try:
        with path.open("rb") as handle:
            raw = handle.read(MAX_TRANSACTION_JSON_BYTES + 1)
    except OSError as exc:
        raise ValueError(f"cannot read {label}: {exc}") from exc
    if len(raw) > MAX_TRANSACTION_JSON_BYTES:
        raise ValueError(f"{label} exceeds {MAX_TRANSACTION_JSON_BYTES} bytes")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"{label} must contain one JSON object")
    return value


def load_amlogic_transaction_spec(path: Path) -> Mapping[str, Any]:
    """Load a bounded, duplicate-key-safe transaction specification."""

    return _load_json(Path(path), label="Amlogic transaction specification")


def _resolve_path(value: Any, base_dir: Path, *, label: str) -> Path:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"transaction is missing {label}")
    path = Path(text).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path


def _regular_unaliased(path: Path, *, label: str, size: int | None = None) -> None:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must be one regular non-symlink file")
    stat = path.stat()
    if stat.st_nlink != 1:
        raise ValueError(f"{label} must not be a hard-link alias")
    if size is not None and stat.st_size != size:
        raise ValueError(f"{label} size {stat.st_size} != required {size}")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _sha(value: Any, *, label: str) -> str:
    result = str(value or "").strip().lower()
    if not _SHA256_RE.fullmatch(result):
        raise ValueError(f"{label} is not one lowercase SHA256 value")
    return result


def _mac(value: Any) -> str:
    raw = str(value or "").strip().lower()
    if re.search(r"[^0-9a-f:.\-]", raw):
        raise ValueError("unit MAC contains invalid characters")
    result = re.sub(r"[:.\-]", "", raw)
    if not _MAC_RE.fullmatch(result) or result == "000000000000":
        raise ValueError("unit MAC must be one non-zero 48-bit address")
    return result


def _one_mac(values: Any) -> str:
    if not isinstance(values, (list, tuple)):
        values = [values] if values is not None else []
    normalized = {_mac(value) for value in values if str(value or "").strip()}
    if len(normalized) != 1:
        raise ValueError("transaction requires one non-conflicting unit MAC observation")
    return next(iter(normalized))


def _int(value: Any, *, label: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer")
    try:
        return value if isinstance(value, int) else int(str(value), 0)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be an integer") from exc


def _same_unit_manifest(
    manifest: Mapping[str, Any], *, model: str, mac: str, source: str, label: str
) -> None:
    observed_model = normalize_amlogic_model(manifest.get("model"))
    if observed_model != model:
        raise ValueError(f"{label} model {observed_model or 'missing'} != route model {model}")
    if _mac(manifest.get("mac")) != mac:
        raise ValueError(f"{label} MAC does not match the exact transaction unit")
    firmware = re.sub(r"[^a-z0-9]", "", str(manifest.get("firmware") or "").lower())
    aliases = {
        "bitmain": "stock",
        "bitmainstock": "stock",
        "awesome": "vnish",
        "vnishfarm": "vnish",
        "braiinsos": "braiins",
        "bos": "braiins",
    }
    normalized_firmware = aliases.get(firmware, firmware)
    if normalized_firmware != source:
        raise ValueError(
            f"{label} source firmware {normalized_firmware or 'missing'} != route source {source}"
        )
    board = str(manifest.get("board_target") or "").strip().lower()
    legacy_expected = {
        "s19jpro": "amlogic-s19j",
        "s19jproplus": "amlogic-s19jproplus",
        "s19xp": "amlogic-s19xp",
        "s19jxp": "amlogic-s19jxp",
        "s19kpro": "amlogic",
        "s21": "amlogic-s21",
        "s21pro": "amlogic-s21",
        "s21xp": "amlogic-s21xp",
        "t21": "amlogic",
    }.get(model)
    if not board or board != legacy_expected:
        raise ValueError(
            f"{label} legacy board_target {board or 'missing'} is not the expected "
            f"capture classification {legacy_expected or 'none'} for {model}"
        )


def _verify_backup_chain(
    artifact_dir: Path, *, model: str, mac: str, source: str
) -> dict[str, Any]:
    if artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise ValueError("backup_dir must be one real non-symlink directory")
    backup = artifact_dir / "backup.uimage"
    restore_readback = artifact_dir / "restore_readback.uimage"
    env_backup = artifact_dir / "nand_env.bak"
    _regular_unaliased(backup, label="rootfs backup", size=AM3_ROOTFS_GEOMETRY.rootfs_window)
    _regular_unaliased(
        restore_readback,
        label="rootfs restore readback",
        size=AM3_ROOTFS_GEOMETRY.rootfs_window,
    )
    _regular_unaliased(env_backup, label="nand_env backup", size=65536)

    backup_manifest = _load_json(artifact_dir / "manifest.json", label="backup manifest")
    restore_manifest = _load_json(artifact_dir / "restore_manifest.json", label="restore manifest")
    preflight = _load_json(
        artifact_dir / "install_preflight_manifest.json",
        label="install preflight manifest",
    )
    _same_unit_manifest(
        backup_manifest,
        model=model,
        mac=mac,
        source=source,
        label="backup manifest",
    )
    _same_unit_manifest(
        restore_manifest,
        model=model,
        mac=mac,
        source=source,
        label="restore manifest",
    )

    expected_geometry = AM3_ROOTFS_GEOMETRY
    geometry_checks = {
        "mtd": (backup_manifest.get("mtd"), expected_geometry.mtd_device),
        "offset": (
            _int(backup_manifest.get("offset"), label="backup offset"),
            expected_geometry.rootfs_offset,
        ),
        "window": (
            _int(backup_manifest.get("window"), label="backup window"),
            expected_geometry.rootfs_window,
        ),
        "erase_blocks": (
            _int(backup_manifest.get("erase_blocks"), label="backup erase_blocks"),
            expected_geometry.erase_count,
        ),
    }
    for name, (actual, expected) in geometry_checks.items():
        if actual != expected:
            raise ValueError(f"backup {name} {actual!r} != required {expected!r}")

    backup_sha = _sha256_file(backup)
    if _sha(backup_manifest.get("backup_sha256"), label="backup_sha256") != backup_sha:
        raise ValueError("rootfs backup SHA256 does not match backup manifest")
    restore_sha = _sha256_file(restore_readback)
    expected_restore = _sha(
        restore_manifest.get("expected_sha256"), label="restore expected_sha256"
    )
    actual_restore = _sha(restore_manifest.get("actual_sha256"), label="restore actual_sha256")
    if restore_manifest.get("match") is not True:
        raise ValueError("restore manifest does not prove a successful readback match")
    if _int(restore_manifest.get("size"), label="restore size") != expected_geometry.rootfs_window:
        raise ValueError("restore manifest does not cover the full rootfs window")
    if not (expected_restore == actual_restore == backup_sha == restore_sha):
        raise ValueError("restore proof is not bound to the exact rootfs backup bytes")

    if preflight.get("stage") != "payload_verified" or preflight.get("dry_run") is not True:
        raise ValueError("preflight must be a non-destructive payload_verified dry run")
    preflight_geometry = {
        "rootfs_mtd": expected_geometry.mtd_device,
        "rootfs_offset": expected_geometry.rootfs_offset,
        "rootfs_window": expected_geometry.rootfs_window,
        "mtd5_erasesize": expected_geometry.erase_size,
    }
    for key, expected in preflight_geometry.items():
        actual = preflight.get(key)
        if key != "rootfs_mtd":
            actual = _int(actual, label=f"preflight {key}")
        if actual != expected:
            raise ValueError(f"preflight {key} {actual!r} != required {expected!r}")
    mtd5_size = _int(preflight.get("mtd5_size"), label="preflight mtd5_size")
    if mtd5_size < expected_geometry.rootfs_offset + expected_geometry.rootfs_window:
        raise ValueError("preflight mtd5_size does not contain the complete rootfs window")
    env_sha = _sha256_file(env_backup)
    if _int(preflight.get("nand_env_size"), label="nand_env_size") != 65536:
        raise ValueError("preflight nand_env_size is not 65536")
    if _sha(preflight.get("nand_env_sha256"), label="nand_env_sha256") != env_sha:
        raise ValueError("nand_env backup SHA256 does not match preflight manifest")
    return {
        "backup_sha256": backup_sha,
        "restore_readback_sha256": restore_sha,
        "nand_env_sha256": env_sha,
    }


def _refused(
    blockers: list[str],
    required: list[str],
    *,
    target_contract: AmlogicPersistentTargetContract | None = None,
) -> AmlogicOfflineTransaction:
    return AmlogicOfflineTransaction(
        status="refused",
        prepared=False,
        blockers=tuple(dict.fromkeys(blockers)),
        required_evidence=tuple(dict.fromkeys(required)),
        target_contract=target_contract.to_dict() if target_contract else None,
        execution_blockers=target_contract.execution_blockers if target_contract else (),
    )


def plan_amlogic_offline_transaction(
    specification: Mapping[str, Any], *, base_dir: Path
) -> AmlogicOfflineTransaction:
    """Validate and bind an Experimental transaction without contacting hardware."""

    blockers: list[str] = []
    required: list[str] = []
    if specification.get("schema") != 1:
        return _refused(
            ["Amlogic offline transaction schema must be exactly 1"],
            ["schema: 1"],
        )
    route_mapping = specification.get("route_evidence")
    if not isinstance(route_mapping, Mapping):
        return _refused([], ["one route_evidence JSON object"])
    try:
        decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(route_mapping))
    except (TypeError, ValueError) as exc:
        return _refused([f"route evidence is invalid: {exc}"], [])
    if not decision.admitted or decision.identity is None or decision.route is None:
        blockers.extend(f"route: {value}" for value in decision.blockers)
        if decision.route is None:
            blockers.append(
                "offline write transaction requires an already-held exact root shell and a fresh SSH rootfs-window route decision"
            )
        required.extend(decision.required_evidence)
        return _refused(blockers, required)
    if decision.route.route_id is not InstallRouteId.SSH_ROOTFS_WINDOW:
        return _refused(
            [
                "offline write transaction requires an already-held exact root shell; recovery bootstrap routes must be completed and re-probed first"
            ],
            ["a fresh exact SSH rootfs-window route decision after recovery"],
        )

    identity = decision.identity
    target_contract = AMLOGIC_PERSISTENT_TARGET_CONTRACTS.get(identity.model)
    if target_contract is None:
        return _refused(
            [f"no exact persistent rootfs-window transaction contract exists for {identity.model}"],
            ["an exact model/package/runtime/PCB-scoped host transaction contract"],
        )
    if (
        target_contract.package_target != identity.dcent_package_target
        or identity.pcb not in target_contract.compatible_pcbs
    ):
        return _refused(
            ["route identity conflicts with the exact persistent target contract"],
            [],
            target_contract=target_contract,
        )
    if target_contract.live_executor_state != "guarded_lab_executor_present":
        return _refused(
            [f"{identity.model} is package-only; no persistent transaction executor is admitted"],
            list(target_contract.execution_blockers),
            target_contract=target_contract,
        )
    try:
        mac = _one_mac(specification.get("unit_mac_observations"))
        package_path = _resolve_path(
            specification.get("package_path"), Path(base_dir), label="package_path"
        )
        backup_dir = _resolve_path(
            specification.get("backup_dir"), Path(base_dir), label="backup_dir"
        )
        package = InstallPackage.load(package_path)
        validation_errors = package.validate()
        if validation_errors:
            raise ValueError("package validation failed: " + "; ".join(validation_errors))
        if package.signature_status != "signed" or package.board_identity_signed is not True:
            raise ValueError("package must have a valid board-identity-bound Ed25519 signature")
        if package.manifest.board_target != identity.dcent_package_target:
            raise ValueError(
                f"package target {package.manifest.board_target or 'missing'} != exact route target {identity.dcent_package_target}"
            )
        if package.rootfs[:4] != UIMAGE_MAGIC:
            raise ValueError("Amlogic rootfs-window package root payload is not a uImage")
        if len(package.rootfs) > AM3_ROOTFS_GEOMETRY.rootfs_window:
            raise ValueError("package root payload exceeds the exact rootfs window")
        if package.manifest.target_side_sysupgrade is not False:
            raise ValueError("package must explicitly disable target-side sysupgrade")
        if package.manifest.toolbox_install_mode != "host_driven_rootfs_window_lab":
            raise ValueError("package does not declare host_driven_rootfs_window_lab mode")
        if package.manifest.toolbox_target_side_sysupgrade is not False:
            raise ValueError(
                "package toolbox policy must explicitly disable target-side sysupgrade"
            )
        archive_bytes = package.verified_source_archive_bytes()
        archive_sha = hashlib.sha256(archive_bytes).hexdigest()
        proofs = _verify_backup_chain(
            backup_dir,
            model=identity.model,
            mac=mac,
            source=identity.source_firmware.value,
        )

        preflight = _load_json(
            backup_dir / "install_preflight_manifest.json", label="install preflight manifest"
        )
        if _sha(preflight.get("firmware_sha256"), label="firmware_sha256") != archive_sha:
            raise ValueError("preflight firmware SHA256 is not the selected package archive")
        if str(preflight.get("package_board") or "") != identity.dcent_package_target:
            raise ValueError("preflight package_board is not the exact route package target")
        if _int(preflight.get("root_payload_size"), label="root_payload_size") != len(
            package.rootfs
        ):
            raise ValueError("preflight root payload size is not the selected package root")
        if (
            _sha(preflight.get("root_payload_sha256"), label="root_payload_sha256")
            != package.rootfs_sha256
        ):
            raise ValueError("preflight root payload SHA256 is not the selected package root")
        if package.kernel is not None:
            if _int(preflight.get("kernel_payload_size"), label="kernel_payload_size") != len(
                package.kernel
            ):
                raise ValueError("preflight kernel size is not the selected package kernel")
            if (
                _sha(preflight.get("kernel_payload_sha256"), label="kernel_payload_sha256")
                != package.kernel_sha256
            ):
                raise ValueError("preflight kernel SHA256 is not the selected package kernel")
    except (OSError, TypeError, ValueError) as exc:
        return _refused([str(exc)], [], target_contract=target_contract)

    contract_document = target_contract.to_dict()
    contract_sha = hashlib.sha256(
        json.dumps(contract_document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    bindings: dict[str, Any] = {
        "model": identity.model,
        "pcb": identity.pcb,
        "soc": identity.soc,
        "asic": target_contract.asic,
        "source_firmware": identity.source_firmware.value,
        "lock_epoch": identity.lock_epoch.value,
        "root_access": "verified",
        "unit_mac": mac,
        "package_target": identity.dcent_package_target,
        "persistent_target_contract_sha256": contract_sha,
        "package_archive_sha256": archive_sha,
        "rootfs_sha256": package.rootfs_sha256,
        "rootfs_size": len(package.rootfs),
        **proofs,
        "storage": identity.storage.to_dict(),
    }
    transaction_id = hashlib.sha256(
        json.dumps(bindings, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    phases = (
        "re-observe exact model, PCB, A113D SoC, lock epoch, unit MAC, root shell, and complete NAND geometry",
        "re-verify the board-bound package archive, typed payload sizes, and payload SHA256 values",
        "re-verify the same-unit full-window restore proof and 64 KiB nand_env backup",
        "stage the immutable package and independently verify its remote SHA256",
        "after separate explicit operator authorization, stop mining and write only the bounded rootfs window",
        "read back exactly the written root payload and require its SHA256 before changing firstboot",
        "set and read back firstboot=1, then reboot under a bounded health watchdog",
        "on failed health, restore backup.uimage and verify full-window readback; retain nand_env.bak for a separately validated environment-recovery procedure",
    )
    return AmlogicOfflineTransaction(
        status="experimental_prepared",
        prepared=True,
        blockers=(),
        required_evidence=(),
        bindings=bindings,
        target_contract=contract_document,
        execution_blockers=target_contract.execution_blockers,
        phases=phases,
        transaction_id=transaction_id,
    )
