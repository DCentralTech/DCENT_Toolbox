# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
from dataclasses import fields, replace
import hashlib
import importlib.util
from pathlib import Path
import sys

import pytest

import dcent_toolbox.core.s19plus_xilinx_recovery_evidence as subject
from dcent_toolbox.core.s19plus_xilinx_recovery_evidence import (
    S19PlusXilinxRecoveryEvidenceError,
    emulate_s19plus_xilinx_update_interruption,
    inspect_s19plus_xilinx_recovery_evidence,
)


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
INSTALL_ARCHIVE = (
    WORKSPACE_ROOT / "research/firmware-archive/vnish-farm-2026-05-01/"
    "vnish-original-s19plus-xil-sd-v1.2.0-rc4-install.tar.gz"
)
UPDATE_ARCHIVE = (
    WORKSPACE_ROOT / "research/firmware-archive/vnish-farm-2026-05-01/"
    "vnish-original-s19plus-xil-sd-v1.2.0-rc4-update.tar.gz"
)
RESIDENT_BOOT = WORKSPACE_ROOT / "research/extractions/s19j-am2-139/mtd0-boot.bin"
RESIDENT_MODEL = (
    WORKSPACE_ROOT / "research/extractions/s19j-am2-139/bos-configs/bosminer_model.json"
)


@pytest.fixture(scope="module")
def held_bytes():
    if not all(path.is_file() for path in (INSTALL_ARCHIVE, UPDATE_ARCHIVE, RESIDENT_BOOT)):
        pytest.skip("exact held S19+ Xilinx recovery evidence is unavailable")
    return INSTALL_ARCHIVE.read_bytes(), UPDATE_ARCHIVE.read_bytes(), RESIDENT_BOOT.read_bytes()


@pytest.fixture(scope="module")
def held_receipt(held_bytes):
    return inspect_s19plus_xilinx_recovery_evidence(*held_bytes)


def test_exact_s19plus_packages_and_cross_model_s19j_loader_identity(held_receipt) -> None:
    receipt = held_receipt
    assert (receipt.install_archive_size_bytes, receipt.install_archive_sha256) == (
        15_001_178,
        "26ad55b668fd64b825a102636e847a26568de76f58e89249713a528b5b6fd518",
    )
    assert (receipt.install_image_size_bytes, receipt.install_image_sha256) == (
        52_429_312,
        "8876a69c159cddbee624d96dfc0cb73e6f9b6c66450bd2f110ec2d9cb36dd5a8",
    )
    assert (receipt.update_archive_size_bytes, receipt.update_archive_sha256) == (
        10_387_930,
        "8965c8e11d4cc4c484caa1bf751c397d791e657019fd5fe15f5d48a6a74ba606",
    )
    assert (receipt.resident_boot_size_bytes, receipt.resident_boot_sha256) == (
        8_388_608,
        "5dc89d1a853a9c63f5ef12cc02d9bc95173662298f2bb01993e65acbed3900be",
    )
    assert receipt.resident_boot_source_context == "held-s19j-pro-am2-139-cross-model-reference"
    assert (
        receipt.resident_uboot_offset,
        receipt.resident_uboot_size_bytes,
        receipt.resident_uboot_sha256,
    ) == (
        0x21F080,
        562_140,
        "f547e56d1c6b0b7562acec789e797708e1f54b240250871f4544b56c0ca825cd",
    )
    assert receipt.evidence_verified
    assert receipt.exact_install_association_verified
    assert receipt.exact_update_association_verified
    assert receipt.cross_model_resident_loader_byte_compatibility_verified
    assert not receipt.resident_boot_from_s19plus_proven


def test_cross_model_reference_source_is_exactly_s19j_pro() -> None:
    if not RESIDENT_MODEL.is_file():
        pytest.skip("held S19j Pro model receipt is unavailable")
    model = RESIDENT_MODEL.read_bytes()
    assert hashlib.sha256(model).hexdigest() == (
        "9b95753c57d7aa17674da53a8383e8fa02f22cc879b6870ec885692bd7647c8d"
    )
    assert b'"model": "Antminer S19J Pro"' in model


def test_partition_geometry_and_empty_persistent_media_are_exact(held_receipt) -> None:
    rows = held_receipt.partitions
    assert [(row.first_lba, row.sectors, row.filesystem, row.label) for row in rows] == [
        (1, 65_536, "fat16", "ANTHILLOS"),
        (65_537, 4_096, "ext2", "config"),
        (69_633, 32_768, "ext2", "data"),
    ]
    assert [row.size_bytes for row in rows] == [33_554_432, 2_097_152, 16_777_216]
    assert rows[0].bootable and not rows[1].bootable and not rows[2].bootable
    assert rows[1].uuid_hex == "c7a28eaaa0704c75a483814d3caed816"
    assert rows[2].uuid_hex == "444b63532e974c60ae945bcc605c8ba9"


def test_dtb_nand_geometry_is_observed_but_never_written(held_receipt) -> None:
    assert [(row.label, row.offset, row.size_bytes) for row in held_receipt.nand_partitions] == [
        ("BOOT.bin-dts-marker-kernel", 0x00000000, 0x02800000),
        ("ramfs", 0x02800000, 0x02000000),
        ("configs", 0x04800000, 0x00800000),
        ("sig", 0x05000000, 0x00200000),
        ("reserve1", 0x05200000, 0x00E00000),
        ("upgrade-ramfs", 0x06000000, 0x01000000),
        ("upgrade-file", 0x07000000, 0x03800000),
        ("reserve2", 0x0A800000, 0x05800000),
    ]
    assert not held_receipt.flash_write_authorized


def test_exact_fat_topology_and_update_payload_are_byte_identical(held_receipt) -> None:
    files = {row.name: row for row in held_receipt.boot_files}
    assert len(files) == 10
    assert files["BOOT.BIN"].data_offset == 84_480
    assert (files["uImage"].size_bytes, files["uImage"].data_offset) == (
        4_057_312,
        625_152,
    )
    ramdisk = files["uramdisk.image.gz"]
    signature = files["uramdisk.image.gz.sig"]
    assert (ramdisk.size_bytes, ramdisk.sha256, ramdisk.data_offset) == (
        10_403_579,
        "888a79f4d31d8a3cfe319560b0da52aeb88f2326ddb7930e78b2271050319899",
        4_686_336,
    )
    assert signature.sha256 == ("5ab12d17b0f76a50c23ede57c134c08da44e247dd789a6cbf59155c39d847299")
    inner = {row.name: row for row in held_receipt.inner_update_members}
    assert inner["uramdisk.image.gz"].sha256 == ramdisk.sha256
    assert inner["uramdisk.image.gz.sig"].sha256 == signature.sha256


def test_loader_functions_commands_and_patch_windows_are_exact(held_receipt) -> None:
    windows = {row.virtual_address: row for row in held_receipt.loader_windows}
    assert windows[0x010002F4].interpretation == "RC4 KSA"
    assert windows[0x01000368].interpretation == "RC4 PRGA"
    assert windows[0x010003EC].window_sha256 == (
        "20ba9352e7880334397a49bed6a0bdd1c83d9623e80fd9b12116da48191b9c66"
    )
    assert windows[0x01000488].window_sha256 == (
        "4ae27693ed5e8f7c7578bfc9b20c8c2e0bc36c577cc25e50a4597d0cd5cab313"
    )
    assert held_receipt.boot_commands == (
        "dcache on",
        "icache on",
        "fatload mmc 0:1 0x2000000 uImage",
        "fatload mmc 0:1 0x3000000 devicetree.dtb",
        "fatload mmc 0:1 0x4000000 uramdisk.image.gz",
        "bootm 0x2000000 0x4000000 0x3000000",
    )
    patches = held_receipt.loader_patches
    assert [row.target_virtual_address for row in patches] == [
        0x0EF33BB4,
        0x0EF2C274,
        0x0EF346F4,
    ]
    assert [row.expected_instruction for row in patches] == [
        0xEBFFA75E,
        0xEBFFC62B,
        0xEBFFA57E,
    ]
    assert all(row.replacement_instruction == 0xE320F000 for row in patches)
    assert [row.original_call_target_virtual_address for row in patches] == [
        0x0EF1D934,
        0x0EF1DB28,
        0x0EF1DCF4,
    ]
    assert held_receipt.loader_failure_semantics == (
        "fatload command return values are not checked before ramdisk decrypt",
        "ramdisk decrypt or uImage-magic failure enters the resident noreturn failure path",
        "patch rows compare sequentially before each volatile NOP write",
        "patch mismatch enters the same noreturn path; earlier volatile NOPs are not restored",
        "bootm return status is not checked if the command unexpectedly returns",
    )


def test_independent_uboot_patch_bytes_and_windows_match_pins(held_bytes, held_receipt) -> None:
    uboot = held_bytes[2][0x21F080 : 0x21F080 + 562_140]
    assert uboot[:16].hex() == "b80000ea14f09fe514f09fe514f09fe5"
    for patch in held_receipt.loader_patches:
        instruction = int.from_bytes(
            uboot[patch.target_file_offset : patch.target_file_offset + 4], "little"
        )
        assert instruction == patch.expected_instruction
        window = uboot[
            patch.containing_window_file_offset : patch.containing_window_file_offset + 64
        ]
        assert hashlib.sha256(window).hexdigest() == patch.containing_window_sha256


def test_decoded_uimage_crc_and_cpio_receipts_are_observations(held_receipt) -> None:
    assert held_receipt.decoded_ramdisk_sha256 == (
        "68d726b874fe6de23a7160285d2091d828135bdba861005264494be6f547828c"
    )
    assert (
        held_receipt.uimage_header_crc32,
        held_receipt.uimage_data_crc32,
    ) == (0xF50991D4, 0x696F93CF)
    assert (
        held_receipt.decoded_cpio_size_bytes,
        held_receipt.decoded_cpio_sha256,
        held_receipt.decoded_cpio_entries,
    ) == (
        17_050_624,
        "6535c2c05a47b94d26aadf6e93227a9391435447083c8718b7d72486e2936a05",
        564,
    )
    assert held_receipt.uimage_crc_observation_reproduced
    assert (
        held_receipt.kernel_format,
        held_receipt.kernel_name,
        held_receipt.kernel_data_size_bytes,
        held_receipt.kernel_header_crc32,
        held_receipt.kernel_data_crc32,
    ) == (
        "legacy-uImage",
        "Linux-4.6.0-xilinx-g77a5f591",
        4_057_248,
        0xA5DCE139,
        0x677C24F4,
    )
    assert (held_receipt.rootfs_format, held_receipt.rootfs_compression) == (
        "legacy-uImage-ramdisk",
        "gzip-newc-cpio",
    )
    assert not held_receipt.fit_container_observed


def test_signature_chain_math_is_not_vendor_authenticity(held_receipt) -> None:
    edges = held_receipt.signatures
    assert len(edges) == 4
    assert all(edge.offline_math_verified for edge in edges[:3])
    assert all(edge.checked_by_runtime_path for edge in edges[:3])
    assert [edge.key_sha256 for edge in edges[:2]] == [
        "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071"
    ] * 2
    assert edges[2].key_sha256 == (
        "26bcb5e6e8234b46fb0b60dad1754e6efd8a1a16979d2fd4508ee5647e9f66b4"
    )
    assert (
        edges[3].signature_size_bytes,
        edges[3].scheme,
        edges[3].offline_math_verified,
        edges[3].checked_by_runtime_path,
    ) == (256, "unresolved", False, False)
    assert held_receipt.signature_math_observation_reproduced
    assert not held_receipt.vendor_root_authenticity_proven
    assert not held_receipt.fat_signatures_loaded_by_boot_stub


def test_script_order_is_fat_only_non_atomic_and_has_no_rollback(held_receipt) -> None:
    assert held_receipt.update_stage_order[-3:] == (
        "cp -f uramdisk.image.gz to FAT",
        "cp -f uramdisk.image.gz.sig to FAT",
        "sync",
    )
    scripts = {row.path: row for row in held_receipt.scripts}
    install = scripts["update.tar.gz!fw.tar.gz!install.sh"]
    assert "checks platform xil and install_type sd but not model s19plus" in install.effects
    assert "exact package copies ramdisk first and signature second with cp -f" in install.effects
    assert "syncs after both copies; no staging, readback, backup, or rollback" in install.effects
    assert not held_receipt.update_readback_observed
    assert not held_receipt.atomic_update_observed
    assert not held_receipt.backup_or_rollback_observed


def test_first_boot_import_preserves_named_config_and_mac_but_not_serial(held_receipt) -> None:
    assert held_receipt.config_import_files == (
        "system.conf",
        "network.conf",
        "mac",
        "ssh.conf",
        "dashd.conf",
        "password",
        "cgminer.conf",
        "hotelfee.json",
    )
    assert held_receipt.mac_and_config_import_observed
    assert not held_receipt.hardware_serial_preservation_observed
    assert not held_receipt.loader_watchdog_handling_observed


@pytest.mark.parametrize(
    ("point", "payload", "signature", "boot"),
    [
        ("before_payload_copy", "old-exact", "old-exact", "original-payload-attempted"),
        (
            "during_payload_copy",
            "absent-partial-or-new",
            "old-exact",
            "indeterminate-or-loader-failure",
        ),
        (
            "after_payload_before_signature",
            "new-exact",
            "old-exact",
            "new-payload-attempted-signature-ignored",
        ),
        (
            "during_signature_copy",
            "new-exact",
            "absent-partial-or-new",
            "new-payload-attempted-signature-ignored",
        ),
        (
            "after_both_copies_before_sync_power_loss",
            "old-partial-or-new",
            "old-partial-or-new",
            "indeterminate-or-loader-failure",
        ),
        ("after_sync_success", "new-exact", "new-exact", "new-payload-attempted-signature-ignored"),
    ],
)
def test_pure_interruption_emulator_models_non_atomic_mixed_states(
    point: str, payload: str, signature: str, boot: str
) -> None:
    outcome = emulate_s19plus_xilinx_update_interruption(point)
    assert (outcome.payload_state, outcome.signature_state, outcome.next_boot_observation) == (
        payload,
        signature,
        boot,
    )
    assert outcome.rollback == "none-observed"
    assert outcome.evidence_package_sha256 == (
        "8965c8e11d4cc4c484caa1bf751c397d791e657019fd5fe15f5d48a6a74ba606"
    )
    assert outcome.emulation_verified


def test_unknown_emulation_point_fails_closed() -> None:
    with pytest.raises(S19PlusXilinxRecoveryEvidenceError):
        emulate_s19plus_xilinx_update_interruption("invented-stage")


def test_mutable_or_wrong_inputs_fail_before_specialized_receipt(held_bytes) -> None:
    with pytest.raises(S19PlusXilinxRecoveryEvidenceError, match="immutable bytes"):
        inspect_s19plus_xilinx_recovery_evidence(
            bytearray(held_bytes[0]), held_bytes[1], held_bytes[2]
        )
    corrupted = bytes([held_bytes[0][0] ^ 1]) + held_bytes[0][1:]
    with pytest.raises(S19PlusXilinxRecoveryEvidenceError, match="exact held"):
        inspect_s19plus_xilinx_recovery_evidence(corrupted, held_bytes[1], held_bytes[2])
    with pytest.raises(S19PlusXilinxRecoveryEvidenceError, match="exact held"):
        inspect_s19plus_xilinx_recovery_evidence(b"", held_bytes[1], held_bytes[2])


def test_oversized_wrong_length_is_rejected_before_sha256(monkeypatch) -> None:
    calls = []

    def sha256_spy(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("SHA256 must not run for a wrong-size input")

    monkeypatch.setattr(hashlib, "sha256", sha256_spy)
    module_name = "_s19plus_xilinx_recovery_bounds_probe"
    spec = importlib.util.spec_from_file_location(module_name, subject.__file__)
    assert spec is not None and spec.loader is not None
    probe = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = probe
    try:
        spec.loader.exec_module(probe)
        with pytest.raises(probe.S19PlusXilinxRecoveryEvidenceError, match="artifact size"):
            probe.inspect_s19plus_xilinx_recovery_evidence(
                b"x" * 15_001_179,
                b"",
                b"",
            )
    finally:
        sys.modules.pop(module_name, None)
    assert calls == []


def test_direct_construction_and_replace_cannot_mint_trust(held_receipt) -> None:
    direct = type(held_receipt)(
        **{row.name: getattr(held_receipt, row.name) for row in fields(held_receipt) if row.init}
    )
    assert not direct.evidence_verified
    assert not direct.exact_install_association_verified
    assert not direct.cross_model_resident_loader_byte_compatibility_verified
    assert not direct.resident_boot_from_s19plus_proven
    assert not direct.signature_math_observation_reproduced
    assert direct.evidence_method == "unverified-construction"

    changed = replace(held_receipt, model="forged")
    assert not changed.evidence_verified
    assert not changed.exact_install_association_verified
    assert not changed.cross_model_resident_loader_byte_compatibility_verified
    assert not changed.resident_boot_from_s19plus_proven
    assert changed.evidence_method == "unverified-construction"

    outcome = emulate_s19plus_xilinx_update_interruption("before_payload_copy")
    rebuilt = replace(outcome, payload_state="forged")
    assert not rebuilt.emulation_verified
    assert rebuilt.emulation_method == "unverified-construction"


def test_detached_nested_mutation_cannot_poison_future_receipt(held_bytes, held_receipt) -> None:
    old_partition_hash = held_receipt.partitions[0].sha256
    old_window_hash = held_receipt.loader_windows[0].window_sha256
    try:
        object.__setattr__(held_receipt.partitions[0], "sha256", "f" * 64)
        object.__setattr__(held_receipt.loader_windows[0], "window_sha256", "e" * 64)
        future = inspect_s19plus_xilinx_recovery_evidence(*held_bytes)
        assert future.partitions[0].sha256 == old_partition_hash
        assert future.loader_windows[0].window_sha256 == old_window_hash
        assert future.partitions[0] is not held_receipt.partitions[0]
        assert future.loader_windows[0] is not held_receipt.loader_windows[0]
    finally:
        object.__setattr__(held_receipt.partitions[0], "sha256", old_partition_hash)
        object.__setattr__(held_receipt.loader_windows[0], "window_sha256", old_window_hash)


def test_global_shadowing_cannot_change_closed_admission_or_emulation(
    monkeypatch, held_bytes, held_receipt
) -> None:
    baseline_inspector = inspect_s19plus_xilinx_recovery_evidence
    baseline_emulator = emulate_s19plus_xilinx_update_interruption
    for name in (
        "_CANONICAL",
        "PartitionObservation",
        "NandPartitionObservation",
        "MemberObservation",
        "FunctionWindowObservation",
        "PatchObservation",
        "SignatureEdgeObservation",
        "ScriptObservation",
        "S19PlusXilinxRecoveryEvidenceReceipt",
        "UpdateInterruptionObservation",
        "hashlib",
        "gzip",
        "struct",
        "binascii",
        "serialization",
        "padding",
        "hashes",
        "object",
    ):
        monkeypatch.setattr(subject, name, object(), raising=False)
    future = baseline_inspector(*held_bytes)
    assert future.install_archive_sha256 == held_receipt.install_archive_sha256
    assert future.loader_patches == held_receipt.loader_patches
    outcome = baseline_emulator("after_payload_before_signature")
    assert outcome.payload_state == "new-exact"
    assert outcome.signature_state == "old-exact"
    assert outcome.emulation_verified


def test_all_action_authority_is_permanently_false(held_receipt) -> None:
    assert not any(
        (
            held_receipt.archive_extraction_authorized,
            held_receipt.device_contact_authorized,
            held_receipt.external_media_write_authorized,
            held_receipt.flash_write_authorized,
            held_receipt.install_authorized,
            held_receipt.update_authorized,
            held_receipt.recovery_authorized,
            held_receipt.runtime_support_verified,
        )
    )
    for point in (
        "before_payload_copy",
        "during_payload_copy",
        "after_payload_before_signature",
        "during_signature_copy",
        "after_both_copies_before_sync_power_loss",
        "after_sync_success",
    ):
        outcome = emulate_s19plus_xilinx_update_interruption(point)
        assert not any(
            (
                outcome.device_contact_authorized,
                outcome.external_media_write_authorized,
                outcome.flash_write_authorized,
                outcome.install_authorized,
                outcome.update_authorized,
                outcome.recovery_authorized,
            )
        )


def test_source_is_bytes_only_without_path_process_network_write_or_execution_surface() -> None:
    tree = ast.parse(Path(subject.__file__).read_text(encoding="utf-8"))
    allowed_imports = {
        "__future__",
        "binascii",
        "cryptography",
        "dataclasses",
        "gzip",
        "hashlib",
        "struct",
    }
    forbidden_calls = {
        "open",
        "read",
        "read_bytes",
        "read_text",
        "write",
        "write_bytes",
        "write_text",
        "extract",
        "extractall",
        "unlink",
        "remove",
        "rename",
        "system",
        "popen",
        "run",
        "call",
        "exec",
        "eval",
        "connect",
        "send",
        "request",
    }
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".", 1)[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".", 1)[0])
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                name = node.func.attr
            else:
                name = ""
            assert name.lower() not in forbidden_calls
    assert imported <= allowed_imports
