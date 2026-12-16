# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from dcent_toolbox.core.amlogic_install_probe import AM3_ROOTFS_GEOMETRY
from dcent_toolbox.core.amlogic_offline_transaction import (
    AMLOGIC_PERSISTENT_TARGET_CONTRACTS,
    load_amlogic_transaction_spec,
    plan_amlogic_offline_transaction,
)


MAC = "aa:bb:cc:dd:ee:ff"
ROOTFS = b"\x27\x05\x19\x56dcent-amlogic-root"
KERNEL = b"amlogic-kernel"
ARCHIVE = b"immutable-signed-package-archive"
WORKSPACE_ROOT = Path(__file__).resolve().parents[3]


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_persistent_target_contract_evidence_refs_are_held_files() -> None:
    requested = {
        "s19jpro",
        "s19jproplus",
        "s19xp",
        "s19jxp",
        "s19kpro",
        "s21",
        "s21pro",
        "s21xp",
        "t21",
    }

    assert requested == AMLOGIC_PERSISTENT_TARGET_CONTRACTS.keys()
    for model in requested:
        contract = AMLOGIC_PERSISTENT_TARGET_CONTRACTS[model]
        expected_build_state = (
            "package_recipe_retained_noninstallable"
            if model == "t21"
            else "package_build_closure_ready"
        )
        assert contract.package_build_state == expected_build_state
        assert contract.execution_blockers
        assert not any("unpinned" in blocker for blocker in contract.execution_blockers)
        assert contract.evidence_refs
        assert any(ref.endswith("/vmlinux.bin") for ref in contract.evidence_refs)
        assert any(ref.endswith("/devicetree.dtb") for ref in contract.evidence_refs)
        assert any(ref.endswith("/rootfs/etc/fw-info") for ref in contract.evidence_refs)
        assert "projects/dcentos/scripts/build_inputs.manifest" in contract.evidence_refs
        for relative in contract.evidence_refs:
            assert (WORKSPACE_ROOT / relative).is_file(), f"missing held evidence: {relative}"


class _SignedPackage:
    def __init__(
        self, *, target: str = "am3-s21", install_mode: str = "host_driven_rootfs_window_lab"
    ):
        self.rootfs = ROOTFS
        self.kernel = KERNEL
        self.manifest = SimpleNamespace(
            board_target=target,
            target_side_sysupgrade=False,
            toolbox_install_mode=install_mode,
            toolbox_target_side_sysupgrade=False,
        )
        self.signature_status = "signed"
        self.board_identity_signed = True
        self.rootfs_sha256 = _sha(ROOTFS)
        self.kernel_sha256 = _sha(KERNEL)

    def validate(self) -> list[str]:
        return []

    def verified_source_archive_bytes(self) -> bytes:
        return ARCHIVE


def _route_evidence() -> dict:
    return {
        "model_observations": ["Antminer S21"],
        "pcb_observations": ["C81"],
        "soc_observations": ["Amlogic A113D"],
        "source_firmware_observations": ["VNish"],
        "lock_epoch_observations": ["usb_window"],
        "dcent_package_target_observations": ["am3-s21"],
        "storage_observations": [AM3_ROOTFS_GEOMETRY.to_dict()],
        "root_shell_observations": ["verified"],
        "rootfs_window_observations": ["verified"],
    }


@pytest.fixture(scope="module")
def prepared_files(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, dict]:
    root = tmp_path_factory.mktemp("amlogic-offline-transaction")
    artifact = root / "artifacts"
    artifact.mkdir()

    window = AM3_ROOTFS_GEOMETRY.rootfs_window
    for name in ("backup.uimage", "restore_readback.uimage"):
        with (artifact / name).open("wb") as handle:
            handle.truncate(window)
    (artifact / "nand_env.bak").write_bytes(b"E" * 65536)

    window_sha = hashlib.sha256(b"\0" * window).hexdigest()
    identity = {
        "model": "Antminer S21",
        "mac": MAC,
        "firmware": "vnish",
        "board_target": "amlogic-s21",
    }
    (artifact / "manifest.json").write_text(
        json.dumps(
            {
                **identity,
                "mtd": "/dev/mtd5",
                "offset": "0x05100000",
                "window": "0x02800000",
                "erase_blocks": 320,
                "backup_sha256": window_sha,
            }
        ),
        encoding="utf-8",
    )
    (artifact / "restore_manifest.json").write_text(
        json.dumps(
            {
                **identity,
                "expected_sha256": window_sha,
                "actual_sha256": window_sha,
                "match": True,
                "size": window,
            }
        ),
        encoding="utf-8",
    )
    env_sha = _sha(b"E" * 65536)
    (artifact / "install_preflight_manifest.json").write_text(
        json.dumps(
            {
                "stage": "payload_verified",
                "dry_run": True,
                "rootfs_mtd": "/dev/mtd5",
                "rootfs_offset": "0x05100000",
                "rootfs_window": "0x02800000",
                "mtd5_erasesize": 131072,
                "mtd5_size": 0x08000000,
                "nand_env_size": 65536,
                "nand_env_sha256": env_sha,
                "firmware_sha256": _sha(ARCHIVE),
                "package_board": "am3-s21",
                "root_payload_size": len(ROOTFS),
                "root_payload_sha256": _sha(ROOTFS),
                "kernel_payload_size": len(KERNEL),
                "kernel_payload_sha256": _sha(KERNEL),
            }
        ),
        encoding="utf-8",
    )
    specification = {
        "schema": 1,
        "route_evidence": _route_evidence(),
        "unit_mac_observations": [MAC, "aabbccddeeff"],
        "package_path": "dcentos-am3-s21.tar",
        "backup_dir": "artifacts",
    }
    return root, specification


def _materialize_exact_target(
    root: Path,
    *,
    marketing_model: str,
    pcb: str,
    package_target: str,
    legacy_board_target: str,
) -> dict:
    """Create bounded local evidence for one exact host-only contract test."""

    artifact = root / "artifacts"
    artifact.mkdir()
    window = AM3_ROOTFS_GEOMETRY.rootfs_window
    for name in ("backup.uimage", "restore_readback.uimage"):
        with (artifact / name).open("wb") as handle:
            handle.truncate(window)
    env = b"E" * 65536
    (artifact / "nand_env.bak").write_bytes(env)
    window_sha = hashlib.sha256(b"\0" * window).hexdigest()
    identity = {
        "model": marketing_model,
        "mac": MAC,
        "firmware": "vnish",
        "board_target": legacy_board_target,
    }
    (artifact / "manifest.json").write_text(
        json.dumps(
            {
                **identity,
                "mtd": "/dev/mtd5",
                "offset": "0x05100000",
                "window": "0x02800000",
                "erase_blocks": 320,
                "backup_sha256": window_sha,
            }
        ),
        encoding="utf-8",
    )
    (artifact / "restore_manifest.json").write_text(
        json.dumps(
            {
                **identity,
                "expected_sha256": window_sha,
                "actual_sha256": window_sha,
                "match": True,
                "size": window,
            }
        ),
        encoding="utf-8",
    )
    (artifact / "install_preflight_manifest.json").write_text(
        json.dumps(
            {
                "stage": "payload_verified",
                "dry_run": True,
                "rootfs_mtd": "/dev/mtd5",
                "rootfs_offset": "0x05100000",
                "rootfs_window": "0x02800000",
                "mtd5_erasesize": 131072,
                "mtd5_size": 0x08000000,
                "nand_env_size": len(env),
                "nand_env_sha256": _sha(env),
                "firmware_sha256": _sha(ARCHIVE),
                "package_board": package_target,
                "root_payload_size": len(ROOTFS),
                "root_payload_sha256": _sha(ROOTFS),
                "kernel_payload_size": len(KERNEL),
                "kernel_payload_sha256": _sha(KERNEL),
            }
        ),
        encoding="utf-8",
    )
    route = _route_evidence()
    route.update(
        {
            "model_observations": [marketing_model],
            "pcb_observations": [pcb],
            "dcent_package_target_observations": [package_target],
        }
    )
    return {
        "schema": 1,
        "route_evidence": route,
        "unit_mac_observations": [MAC, "aabbccddeeff"],
        "package_path": f"dcentos-{package_target}.tar",
        "backup_dir": "artifacts",
    }


def test_prepares_exact_backup_first_transaction_offline(
    monkeypatch: pytest.MonkeyPatch, prepared_files: tuple[Path, dict]
) -> None:
    root, specification = prepared_files
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(),
    )

    result = plan_amlogic_offline_transaction(specification, base_dir=root)
    payload = result.to_dict()

    assert result.prepared is True
    assert payload["status"] == "experimental_prepared"
    assert payload["admitted"] is False
    assert payload["execution_authorized"] is False
    assert payload["persistent_execution_authorized"] is False
    assert payload["proof_ceiling"] == "offline_host_transaction_contract"
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False
    assert payload["bindings"]["model"] == "s21"
    assert payload["bindings"]["pcb"] == "C81"
    assert payload["bindings"]["asic"] == "BM1368"
    assert payload["bindings"]["root_access"] == "verified"
    assert payload["bindings"]["unit_mac"] == "aabbccddeeff"
    assert payload["write_scope"]["bootloader_write"] is False
    assert payload["write_scope"]["efuse_write"] is False
    assert "SECURE_BOOT_SET or any eFuse write" in payload["forbidden_operations"]
    assert payload["target_contract"]["live_executor_state"] == "guarded_lab_executor_present"
    assert payload["execution_blockers"]
    assert "projects/dcentos/scripts/install_amlogic_persistent.sh" in payload["evidence_refs"]
    assert not any("ssh " in phase or "flash_erase" in phase for phase in payload["phases"])


def test_refuses_recovery_bootstrap_route_until_reprobe(prepared_files: tuple[Path, dict]) -> None:
    root, base = prepared_files
    specification = dict(base)
    evidence = _route_evidence()
    evidence.update(
        {
            "root_shell_observations": ["unavailable"],
            "sd_slot_observations": ["available"],
            "sd_handler_observations": ["available"],
            "recovery_media_signed_observations": ["available"],
            "recovery_model_observations": ["S21"],
        }
    )
    specification["route_evidence"] = evidence

    result = plan_amlogic_offline_transaction(specification, base_dir=root)

    assert result.prepared is False
    assert "already-held exact root shell" in " ".join(result.blockers)


def test_refuses_package_without_host_rootfs_window_contract(
    monkeypatch: pytest.MonkeyPatch, prepared_files: tuple[Path, dict]
) -> None:
    root, specification = prepared_files
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(install_mode="target_sysupgrade"),
    )

    result = plan_amlogic_offline_transaction(specification, base_dir=root)

    assert result.prepared is False
    assert "host_driven_rootfs_window_lab" in " ".join(result.blockers)


def test_refuses_restore_hash_not_bound_to_backup(
    monkeypatch: pytest.MonkeyPatch, prepared_files: tuple[Path, dict]
) -> None:
    root, specification = prepared_files
    restore_path = root / "artifacts" / "restore_manifest.json"
    original = restore_path.read_text(encoding="utf-8")
    restore = json.loads(original)
    restore["actual_sha256"] = "1" * 64
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(),
    )
    try:
        restore_path.write_text(json.dumps(restore), encoding="utf-8")
        result = plan_amlogic_offline_transaction(specification, base_dir=root)
    finally:
        restore_path.write_text(original, encoding="utf-8")

    assert result.prepared is False
    assert "not bound to the exact rootfs backup" in " ".join(result.blockers)


def test_same_capability_prepares_s19k_without_model_to_pcb_inference(
    monkeypatch: pytest.MonkeyPatch, prepared_files: tuple[Path, dict]
) -> None:
    root, base = prepared_files
    specification = dict(base)
    evidence = _route_evidence()
    evidence.update(
        {
            "model_observations": ["Antminer S19k Pro"],
            "pcb_observations": ["C83"],
            "dcent_package_target_observations": ["am3-s19k"],
        }
    )
    specification["route_evidence"] = evidence
    artifact = root / "artifacts"
    paths = [
        artifact / "manifest.json",
        artifact / "restore_manifest.json",
        artifact / "install_preflight_manifest.json",
    ]
    originals = {path: path.read_text(encoding="utf-8") for path in paths}
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(target="am3-s19k"),
    )
    try:
        for path in paths[:2]:
            data = json.loads(originals[path])
            data["model"] = "Antminer S19k Pro"
            data["board_target"] = "amlogic"
            path.write_text(json.dumps(data), encoding="utf-8")
        preflight = json.loads(originals[paths[2]])
        preflight["package_board"] = "am3-s19k"
        paths[2].write_text(json.dumps(preflight), encoding="utf-8")
        result = plan_amlogic_offline_transaction(specification, base_dir=root)
    finally:
        for path, content in originals.items():
            path.write_text(content, encoding="utf-8")

    assert result.prepared is True
    assert result.bindings is not None
    assert result.bindings["model"] == "s19kpro"
    assert result.bindings["pcb"] == "C83"
    assert result.bindings["package_target"] == "am3-s19k"


def test_same_capability_refuses_package_only_s19xp_from_explicit_c81_identity(
    monkeypatch: pytest.MonkeyPatch, prepared_files: tuple[Path, dict]
) -> None:
    root, base = prepared_files
    specification = dict(base)
    evidence = _route_evidence()
    evidence.update(
        {
            "model_observations": ["Antminer S19 XP"],
            "pcb_observations": ["C81"],
            "dcent_package_target_observations": ["am3-s19xp"],
        }
    )
    specification["route_evidence"] = evidence
    artifact = root / "artifacts"
    paths = [
        artifact / "manifest.json",
        artifact / "restore_manifest.json",
        artifact / "install_preflight_manifest.json",
    ]
    originals = {path: path.read_text(encoding="utf-8") for path in paths}
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(target="am3-s19xp"),
    )
    try:
        for path in paths[:2]:
            data = json.loads(originals[path])
            data["model"] = "Antminer S19 XP"
            data["board_target"] = "amlogic-s19xp"
            path.write_text(json.dumps(data), encoding="utf-8")
        preflight = json.loads(originals[paths[2]])
        preflight["package_board"] = "am3-s19xp"
        paths[2].write_text(json.dumps(preflight), encoding="utf-8")
        result = plan_amlogic_offline_transaction(specification, base_dir=root)
    finally:
        for path, content in originals.items():
            path.write_text(content, encoding="utf-8")

    assert result.prepared is False
    assert result.bindings is None
    assert any("policy-denied" in blocker for blocker in result.blockers)


@pytest.mark.parametrize(
    (
        "marketing_model",
        "model_id",
        "pcb",
        "package_target",
        "legacy_board_target",
        "asic",
        "package_build_state",
        "live_executor_state",
    ),
    (
        (
            "Antminer S19j Pro",
            "s19jpro",
            "C76",
            "am3-s19jpro-aml",
            "amlogic-s19j",
            "BM1362",
            "package_build_closure_ready",
            "guarded_lab_executor_present",
        ),
        (
            "Antminer S19j Pro+",
            "s19jproplus",
            "C76",
            "am3-s19jproplus",
            "amlogic-s19jproplus",
            "BM1362",
            "package_build_closure_ready",
            "guarded_lab_executor_present",
        ),
        (
            "Antminer S21 Pro",
            "s21pro",
            "CBE",
            "am3-s21pro",
            "amlogic-s21",
            "BM1370",
            "package_build_closure_ready",
            "guarded_lab_executor_present",
        ),
    ),
)
def test_exact_additional_products_prepare_host_contract_but_never_execution_authority(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    marketing_model: str,
    model_id: str,
    pcb: str,
    package_target: str,
    legacy_board_target: str,
    asic: str,
    package_build_state: str,
    live_executor_state: str,
) -> None:
    specification = _materialize_exact_target(
        tmp_path,
        marketing_model=marketing_model,
        pcb=pcb,
        package_target=package_target,
        legacy_board_target=legacy_board_target,
    )
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(target=package_target),
    )

    result = plan_amlogic_offline_transaction(specification, base_dir=tmp_path)
    payload = result.to_dict()

    assert result.prepared is True
    assert payload["execution_authorized"] is False
    assert payload["persistent_execution_authorized"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False
    assert payload["bindings"]["model"] == model_id
    assert payload["bindings"]["pcb"] == pcb
    assert payload["bindings"]["asic"] == asic
    assert payload["bindings"]["package_target"] == package_target
    assert payload["bindings"]["root_access"] == "verified"
    assert payload["target_contract"]["package_build_state"] == package_build_state
    assert payload["target_contract"]["live_executor_state"] == live_executor_state
    assert payload["execution_blockers"]
    assert model_id in AMLOGIC_PERSISTENT_TARGET_CONTRACTS


@pytest.mark.parametrize(
    ("marketing_model", "pcb", "package_target", "legacy_board_target"),
    (
        ("Antminer S19 XP", "C81", "am3-s19xp", "amlogic-s19xp"),
        ("Antminer S19j XP", "C83", "am3-s19jxp", "amlogic-s19jxp"),
        ("Antminer S21 XP", "CBE", "am3-s21xp", "amlogic-s21xp"),
        ("Antminer T21", "C83", "am3-t21", "amlogic"),
    ),
)
def test_package_only_products_refuse_offline_persistent_transaction(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    marketing_model: str,
    pcb: str,
    package_target: str,
    legacy_board_target: str,
) -> None:
    specification = _materialize_exact_target(
        tmp_path,
        marketing_model=marketing_model,
        pcb=pcb,
        package_target=package_target,
        legacy_board_target=legacy_board_target,
    )
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(target=package_target),
    )

    result = plan_amlogic_offline_transaction(specification, base_dir=tmp_path)

    assert result.prepared is False
    assert result.status == "refused"
    assert result.phases == ()
    assert result.to_dict()["execution_authorized"] is False
    assert result.to_dict()["persistent_execution_authorized"] is False


def test_exact_target_contract_refuses_cross_product_backup_restore_identity(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    specification = _materialize_exact_target(
        tmp_path,
        marketing_model="Antminer S21 Pro",
        pcb="CBE",
        package_target="am3-s21pro",
        legacy_board_target="amlogic-s21",
    )
    restore_path = tmp_path / "artifacts" / "restore_manifest.json"
    restore = json.loads(restore_path.read_text(encoding="utf-8"))
    restore["model"] = "Antminer S21 XP"
    restore_path.write_text(json.dumps(restore), encoding="utf-8")
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(target="am3-s21pro"),
    )

    result = plan_amlogic_offline_transaction(specification, base_dir=tmp_path)

    assert result.prepared is False
    assert "restore manifest model s21xp != route model s21pro" in " ".join(result.blockers)
    assert result.execution_blockers


@pytest.mark.parametrize(
    ("case", "expected"),
    (
        ("pcb", "model/PCB conflict"),
        ("soc", "not the Amlogic A113D/AXG lane"),
        ("lock", "conflicting boot-lock epoch"),
        ("geometry", "storage geometry does not exactly match"),
        ("access", "already-held exact root shell"),
        ("mac", "one non-conflicting unit MAC observation"),
    ),
)
def test_host_contract_fails_closed_on_every_load_bearing_target_binding(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    case: str,
    expected: str,
) -> None:
    specification = _materialize_exact_target(
        tmp_path,
        marketing_model="Antminer S21 Pro",
        pcb="CBE",
        package_target="am3-s21pro",
        legacy_board_target="amlogic-s21",
    )
    evidence = specification["route_evidence"]
    if case == "pcb":
        evidence["pcb_observations"] = ["C81"]
    elif case == "soc":
        evidence["soc_observations"] = ["S905D"]
    elif case == "lock":
        evidence["lock_epoch_observations"] = ["usb_window", "usb_blocked"]
    elif case == "geometry":
        stale = dict(evidence["storage_observations"][0])
        stale["rootfs_offset"] = "0x05700000"
        evidence["storage_observations"] = [stale]
    elif case == "access":
        evidence["root_shell_observations"] = ["unavailable"]
    elif case == "mac":
        specification["unit_mac_observations"] = [MAC, "02:00:00:00:00:01"]
    monkeypatch.setattr(
        "dcent_toolbox.core.amlogic_offline_transaction.InstallPackage.load",
        lambda _path: _SignedPackage(target="am3-s21pro"),
    )

    result = plan_amlogic_offline_transaction(specification, base_dir=tmp_path)

    assert result.prepared is False
    assert result.to_dict()["execution_authorized"] is False
    assert result.to_dict()["device_contact"] == "none"
    assert expected in " ".join(result.blockers)


def test_duplicate_key_transaction_json_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "transaction.json"
    path.write_text('{"route_evidence": {}, "route_evidence": {}}', encoding="utf-8")

    with pytest.raises(ValueError, match="duplicate JSON key"):
        load_amlogic_transaction_spec(path)
