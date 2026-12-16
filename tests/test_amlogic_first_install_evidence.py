"""Offline-only Amlogic first-install source inspection tests."""

from __future__ import annotations

import json
from dataclasses import replace
import hashlib
from pathlib import Path
import struct

from dcent_toolbox.bmu.identity import identity_for_header_hash
from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    PARTITION_TABLE_OFFSET,
    PARTITION_TABLE_STRIDE,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    SIGNED_PARTITION_MAGIC,
)
from dcent_toolbox.core.amlogic_first_install_evidence import (
    FirstInstallEvidenceStatus,
    inspect_amlogic_first_install_source,
)
from dcent_toolbox.core import amlogic_first_install_evidence as source_inspector


def _signed_payload(version: str = "20250831") -> bytes:
    payload = bytearray(512)
    payload[0:2] = struct.pack(">H", SIGNED_PARTITION_MAGIC)
    payload[13:21] = version.encode("ascii")[:8].ljust(8, b"\x00")
    payload[22:24] = struct.pack(">H", 0)
    return bytes(payload)


def _merge_bmu(partitions: list[tuple[str, str, bytes]]) -> bytes:
    data_start = 0x4000
    header = bytearray(PARTITION_TABLE_OFFSET)
    struct.pack_into("<I", header, 0x00, BMU_MAGIC)
    struct.pack_into("<I", header, 0x04, 10)
    struct.pack_into("<I", header, 0x08, 0x24)
    struct.pack_into("<I", header, 0x0C, len(partitions))
    struct.pack_into("<I", header, 0x10, PARTITION_TABLE_STRIDE)
    struct.pack_into("<I", header, 0x14, data_start)

    table = bytearray(len(partitions) * PARTITION_TABLE_STRIDE)
    payloads = bytearray()
    cursor = data_start
    for index, (variant, hardware, payload) in enumerate(partitions):
        record = bytearray(PARTITION_TABLE_STRIDE)
        encoded_variant = variant.encode("ascii")[:32]
        encoded_hardware = hardware.encode("ascii")[:32]
        record[0] = len(b"update.bmu")
        record[0x04:0x0E] = b"update.bmu"
        record[0x64 : 0x64 + len(encoded_variant)] = encoded_variant
        record[0x84 : 0x84 + len(encoded_hardware)] = encoded_hardware
        struct.pack_into("<I", record, 0xA4, cursor)
        struct.pack_into("<I", record, 0xA8, len(payload))
        table[index * PARTITION_TABLE_STRIDE : (index + 1) * PARTITION_TABLE_STRIDE] = record
        payloads.extend(payload)
        cursor += len(payload)

    blob = bytearray(header)
    blob.extend(b"\x00" * (PARTITION_TABLE_OFFSET - len(blob)))
    blob.extend(table)
    blob.extend(b"\x00" * (data_start - len(blob)))
    blob.extend(payloads)
    return bytes(blob)


def _write_fw_info(root: Path, *, model: str, miner: str, platform: str = "aml") -> None:
    path = root / "rootfs" / "etc" / "fw-info"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "build_name": "vnishfarm",
                "miner": miner,
                "model": model,
                "platform": platform,
                "install_type": "nand",
            }
        ),
        encoding="utf-8",
    )


def test_exact_runtime_bundle_reports_target_gap_and_destructive_recipe(
    tmp_path: Path,
) -> None:
    _write_fw_info(tmp_path, model="s19jpro-plus", miner="Antminer S19j Pro+")
    (tmp_path / "vmlinux.bin").write_bytes(b"kernel")
    (tmp_path / "devicetree.dtb").write_bytes(b"dtb")
    (tmp_path / "aml_upgrade_package_enc.img").write_bytes(b"encrypted")
    (tmp_path / "aml_sdc_burn.ini").write_text(
        "[common]\nerase_bootloader=1\nerase_flash=1\n", encoding="utf-8"
    )
    (tmp_path / "install.sh").write_text(
        "flash_erase /dev/mtd5 0 0\nnandwrite /dev/mtd5 rootfs\n",
        encoding="utf-8",
    )

    assessment = inspect_amlogic_first_install_source(tmp_path)

    assert assessment.status is FirstInstallEvidenceStatus.EXACT_RUNTIME_EVIDENCE
    assert assessment.model_id == "s19jproplus"
    assert assessment.exact_model_identity is True
    assert assessment.package_target == "am3-s19jproplus"
    assert assessment.full_flash_erase_requested is True
    assert assessment.write_command_observed is True
    assert assessment.backup_command_observed is False
    assert assessment.readback_verification_observed is False
    assert assessment.rollback_command_observed is False
    assert "no source-device backup" in " ".join(assessment.blockers)
    assert assessment.probe_observations["pcb_observations"] == []
    assert assessment.first_install_authorized is False
    assert assessment.recovery_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False


def test_encrypted_sd_burn_tree_without_fw_info_is_family_only(tmp_path: Path) -> None:
    (tmp_path / "aml_upgrade_package_enc.img").write_bytes(b"encrypted")
    (tmp_path / "aml_sdc_burn.UBOOT.ENC").write_bytes(b"uboot")
    (tmp_path / "aml_sdc_burn.ini").write_text(
        "[common]\nerase_bootloader =1\nerase_flash =1\n", encoding="utf-8"
    )

    assessment = inspect_amlogic_first_install_source(tmp_path)

    assert assessment.status is FirstInstallEvidenceStatus.FAMILY_ONLY_RECOVERY_BUNDLE
    assert assessment.model_id is None
    assert assessment.exact_model_identity is False
    assert assessment.signed_encrypted_amlctrl_payload is True
    assert assessment.full_flash_erase_requested is True
    assert "directory naming is not hardware identity" in " ".join(assessment.blockers)


def test_backup_write_readback_and_named_rollback_are_distinct(tmp_path: Path) -> None:
    _write_fw_info(tmp_path, model="s19xp", miner="Antminer S19 XP")
    (tmp_path / "install.sh").write_text(
        "dd if=/dev/mtd5 of=/tmp/rootfs.backup\n"
        "nandwrite /dev/mtd5 new-rootfs\n"
        "sha256sum /dev/mtd5\n",
        encoding="utf-8",
    )
    (tmp_path / "restore.sh").write_text(
        "nandwrite /dev/mtd5 /tmp/rootfs.backup\n", encoding="utf-8"
    )

    assessment = inspect_amlogic_first_install_source(tmp_path)

    assert assessment.backup_command_observed is True
    assert assessment.write_command_observed is True
    assert assessment.readback_verification_observed is True
    assert assessment.rollback_command_observed is True
    assert assessment.package_integrity_check_observed is True
    assert assessment.first_install_authorized is False


def test_conflicting_fw_info_is_refused_without_model_selection(tmp_path: Path) -> None:
    _write_fw_info(tmp_path / "one", model="s19xp", miner="Antminer S19 XP")
    _write_fw_info(tmp_path / "two", model="s21", miner="Antminer S21")

    assessment = inspect_amlogic_first_install_source(tmp_path)

    assert assessment.status is FirstInstallEvidenceStatus.REFUSED_CONFLICTING_IDENTITY
    assert assessment.model_id is None
    assert assessment.package_target is None
    assert assessment.first_install_authorized is False


def test_non_amlogic_runtime_is_typed_refusal(tmp_path: Path) -> None:
    _write_fw_info(tmp_path, model="s19j", miner="Antminer S19j", platform="bb")

    assessment = inspect_amlogic_first_install_source(tmp_path)

    assert assessment.status is FirstInstallEvidenceStatus.REFUSED_NON_AMLOGIC
    assert assessment.platform == "bb"
    assert "does not identify an Amlogic runtime" in assessment.blockers[0]


def test_merge_bmu_exposes_exact_internal_amlctrl_model_but_not_runtime(
    tmp_path: Path,
) -> None:
    source = tmp_path / "s19j-xp.bmu"
    payload = _signed_payload("20250901")
    source.write_bytes(
        _merge_bmu(
            [
                ("CVCtrl_BHB56XXX", "Antminer S19j XP", payload),
                ("AMLCtrl_BHB56XXX", "Antminer S19j XP", payload),
                ("zynq7007_BHB56XXX", "Antminer S19j XP", payload),
            ]
        )
    )

    assessment = inspect_amlogic_first_install_source(source)

    assert assessment.status is FirstInstallEvidenceStatus.EXACT_STOCK_CONTROLLER_EVIDENCE
    assert assessment.model_id == "s19jxp"
    assert assessment.amlctrl_members == ("AMLCtrl_BHB56XXX",)
    assert assessment.signed_encrypted_amlctrl_payload is True
    assert assessment.stock_firmware_date == "2025-09-01"
    assert assessment.lock_status == "late_lock_refused"
    assert "signed/encrypted" in assessment.blockers[0]
    assert "does not override" in " ".join(assessment.blockers)
    assert assessment.package_target == "am3-s19jxp"
    assert assessment.first_install_authorized is False


def test_plain_s19j_merge_without_amlctrl_is_typed_non_amlogic(
    tmp_path: Path,
) -> None:
    source = tmp_path / "s19j.bmu"
    payload = _signed_payload()
    source.write_bytes(
        _merge_bmu(
            [
                ("BBCtrl_BHB42XXX", "Antminer S19j", payload),
                ("zynq7007_BHB42XXX", "Antminer S19j", payload),
            ]
        )
    )

    assessment = inspect_amlogic_first_install_source(source)

    assert assessment.status is FirstInstallEvidenceStatus.REFUSED_NON_AMLOGIC
    assert assessment.model_id == "s19j"
    assert assessment.amlctrl_members == ()
    assert "no AMLCtrl partition" in assessment.blockers[0]


def test_merge_bmu_conflicting_internal_models_refuses(tmp_path: Path) -> None:
    source = tmp_path / "conflict.bmu"
    payload = _signed_payload()
    source.write_bytes(
        _merge_bmu(
            [
                ("AMLCtrl_BHB42XXX", "Antminer S19 Pro", payload),
                ("CVCtrl_BHB42XXX", "Antminer S19j Pro", payload),
            ]
        )
    )

    assessment = inspect_amlogic_first_install_source(source)

    assert assessment.status is FirstInstallEvidenceStatus.REFUSED_CONFLICTING_IDENTITY
    assert assessment.exact_model_identity is False
    assert assessment.first_install_authorized is False


def test_single_bmu_date_does_not_infer_model_controller_or_encryption(
    tmp_path: Path,
) -> None:
    source = tmp_path / "named-like-s21plus.bmu"
    header = bytearray(SINGLE_BMU_HEADER_LEN)
    header[0] = SINGLE_BMU_MAGIC
    header[2:10] = (0xD8154E422CF62711).to_bytes(8, "little")
    header[13:21] = b"20250422"
    header[22:24] = b"\x00\x00"
    header[1304] = 0
    source.write_bytes(header)

    assessment = inspect_amlogic_first_install_source(source)

    assert assessment.status is FirstInstallEvidenceStatus.UNBOUND_SINGLE_BMU
    assert assessment.model_id is None
    assert assessment.platform is None
    assert assessment.exact_model_identity is False
    assert assessment.signed_encrypted_amlctrl_payload is False
    assert assessment.stock_firmware_date == "2025-04-22"
    assert assessment.lock_status == "usb_window_needs_handler_evidence"
    assert assessment.first_install_authorized is False


def test_known_stock_board_binds_the_full_file_before_model_selection(tmp_path, monkeypatch):
    source = tmp_path / "unrelated-name.bmu"
    miner_type_hash = 0x97605662F4CB290B
    identity = identity_for_header_hash(miner_type_hash)
    assert identity is not None
    candidate = bytearray(SINGLE_BMU_HEADER_LEN + 256)
    candidate[0] = SINGLE_BMU_MAGIC
    candidate[2:10] = miner_type_hash.to_bytes(8, "little")
    candidate[13:21] = b"20260819"
    source.write_bytes(candidate)

    result = inspect_amlogic_first_install_source(source).to_dict()
    assert result["status"] == "unbound_single_bmu"
    assert "stock_board_target" not in result
    assert "matching full-file SHA-256" in result["blockers"][0]

    # Substitute only the reviewed artifact digest to exercise the production
    # match without requiring a proprietary binary in the standalone suite.
    pinned = replace(identity, artifact_sha256=hashlib.sha256(candidate).hexdigest())
    monkeypatch.setattr(source_inspector, "identity_for_header_hash", lambda _hash: pinned)
    result = inspect_amlogic_first_install_source(source).to_dict()
    assert result["status"] == "exact_stock_controller_evidence"
    assert result["stock_board_target"] == "amlogic-s23"
    assert result["stock_artifact_sha256_verified"] is True
    assert result["stock_signature_chain_verified"] is False
    assert result["package_target"] is None
    assert result["probe_observations"]["pcb_observations"] == []
    assert result["probe_observations"]["storage_observations"] == []
    assert result["probe_observations"]["vendor_package_target_observations"] == [identity.identity]
    assert result["first_install_authorized"] is False

    candidate[-1] ^= 1
    source.write_bytes(candidate)
    result = inspect_amlogic_first_install_source(source).to_dict()
    assert result["status"] == "unbound_single_bmu"
    assert "stock_board_target" not in result
