# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import ast
from dataclasses import fields, replace
import inspect
from pathlib import Path

import pytest

import dcent_toolbox.core.s19plus_xilinx_nand_evidence as subject
from dcent_toolbox.core.s19plus_xilinx_nand_evidence import (
    S19PlusXilinxNandEvidenceError,
    inspect_s19plus_xilinx_nand_evidence,
)


WORKSPACE_ROOT = Path(__file__).resolve().parents[3]
HELD_PARENT = (
    WORKSPACE_ROOT / "research/firmware-archive/vnish-farm-2026-05-01/tools/"
    "toolkit_pack/v1.2.6-rc5/toolkit_pack_1_4_0.rar"
)


@pytest.fixture(scope="module")
def held_receipt():
    if not HELD_PARENT.is_file():
        pytest.skip("exact held toolkit RAR is unavailable")
    return inspect_s19plus_xilinx_nand_evidence(
        HELD_PARENT,
        corpus_root=WORKSPACE_ROOT,
    )


def test_exact_parent_and_pack_only_outer_member_receipts(held_receipt) -> None:
    receipt = held_receipt
    assert (receipt.parent_size_bytes, receipt.parent_sha256) == (
        1_690_096_211,
        "072204df89563b5525b8555a0836f736420d0e64cd6d43ca263dea224dbd362e",
    )
    assert receipt.install_member_path.endswith(
        "vnishfarm-s19plus-xil-nand-v1.2.6-rc5-install.tar.gz"
    )
    assert (
        receipt.install_member_size_bytes,
        receipt.install_member_crc32,
        receipt.install_member_sha256,
    ) == (
        13_029_668,
        "1f3be91c",
        "ae1a6498702419e25269b250890d9780ae6e3f688ecdbbd5002ead7efa7fd99b",
    )
    assert receipt.update_member_path.endswith(
        "vnishfarm-s19plus-xil-nand-v1.2.6-rc5-update.tar.gz"
    )
    assert (
        receipt.update_member_size_bytes,
        receipt.update_member_crc32,
        receipt.update_member_sha256,
    ) == (
        13_035_670,
        "ba13c894",
        "12dc7bcfa5b20bdbaa94a4356282dfc22c020a844c25c6128f68d2ac34d9d180",
    )
    assert receipt.receipt_verified
    assert receipt.parent_identity_verified
    assert receipt.package_member_identity_verified


def test_nested_topology_identity_and_shared_fit_are_exact(held_receipt) -> None:
    receipt = held_receipt
    artifacts = {row.container_path: row for row in receipt.artifacts}
    assert len(artifacts) == 21
    install_fit = artifacts["install.tar.gz!uramdisk.image.gz"]
    update_fit = artifacts["update.tar.gz!fw.tar.gz!uramdisk.image.gz"]
    assert install_fit == replace(update_fit, container_path=install_fit.container_path, md5=None)
    assert install_fit.size_bytes == 13_060_205
    assert install_fit.sha256 == (
        "1975c544043a5adf5d715db640ad9c4ab2f6e5c216dd5a2c8c3837066deae71b"
    )
    assert artifacts["update.tar.gz!fw.tar.gz"].sha256 == (
        "93d3fd1031130a8ceee52693ae5029e733e3bad5eff3b36280f35533cac0393c"
    )
    assert artifacts["update.tar.gz!fw.tar.gz!fw.md5"].size_bytes == 97
    assert update_fit.md5 == "dfb505484e24c81e8a92e007ac4c990c"
    assert artifacts["update.tar.gz!fw.tar.gz!install.sh"].md5 == (
        "69deabb9ab05536bd03095db6c5a97f0"
    )

    assert receipt.identity == subject.FirmwareIdentityObservation(
        build_name="vnishfarm",
        build_time="2025-03-28 07:40:02",
        build_uuid="1f585ddc-d2d9-48b1-845e-c6146934915c",
        firmware_name="Vnish",
        firmware_version="1.2.6-rc5",
        install_type="nand",
        miner="Antminer S19+",
        model="s19plus",
        platform="xil",
    )
    assert receipt.package_controller_label == "xil"
    assert not receipt.controller_soc_binding_proven

    fit = receipt.fit_ramdisk
    assert (fit.magic, fit.total_size_bytes, fit.timestamp, fit.description) == (
        0xD00DFEED,
        13_060_205,
        1_743_147_621,
        "AnthillOS Image",
    )
    assert (fit.structure_offset, fit.strings_offset) == (0x38, 0xC74434)
    assert (fit.image_type, fit.architecture, fit.operating_system, fit.compression) == (
        "ramdisk",
        "arm",
        "linux",
        "gzip",
    )
    assert (fit.data_size_bytes, fit.data_sha256) == (
        13_058_783,
        "4faea4a35a4adffb2429b3afbdb0db39ae5b05d569b769f49c83d604d08573dc",
    )
    assert (fit.cpio_size_bytes, fit.cpio_sha256) == (
        24_728_064,
        "e8518955f08747471fc037d3bd0b3c7a8e8f023362917e37785d06feb6c8221e",
    )
    assert (fit.cpio_entries, fit.cpio_files, fit.cpio_directories, fit.cpio_symlinks) == (
        449,
        195,
        54,
        200,
    )
    assert not fit.fit_hash_or_signature_nodes_observed


def test_hashboard_table_is_raw_shared_binary_evidence_not_association(held_receipt) -> None:
    table = held_receipt.hashboard_table
    assert (table.binary_size_bytes, table.binary_sha256) == (
        4_038_796,
        "95ee1211e9e3dd9c992ab7a44b9f576237684f56504de110e966d72aa8394393",
    )
    assert (table.board_id, table.board_id_file_offset, table.board_id_virtual_address) == (
        "BHB28701",
        0x3A875C,
        0x3B875C,
    )
    assert (table.table_row_file_offset, table.table_row_virtual_address) == (
        0x3C805C,
        0x3E805C,
    )
    assert table.table_row_hex == "5c873b005000000000000000000000000000000000000000"
    assert table.row_second_u32 == 80
    assert table.shared_multi_model_binary
    assert not table.package_to_board_id_association_proven


def test_signature_chain_is_exact_math_not_vendor_authenticity(held_receipt) -> None:
    receipt = held_receipt
    assert [(key.pem_size_bytes, key.rsa_bits) for key in receipt.rsa_keys] == [
        (800, 4096),
        (800, 4096),
    ]
    assert [key.pem_sha256 for key in receipt.rsa_keys] == [
        "26bcb5e6e8234b46fb0b60dad1754e6efd8a1a16979d2fd4508ee5647e9f66b4",
        "9d9c7107feab331b3a4da3f3493cf33abbd5991915ce372b2cd70c6a7af80071",
    ]
    assert not any(key.externally_authenticated_vendor_root for key in receipt.rsa_keys)
    assert len(receipt.signature_edges) == 3
    assert all(edge.scheme == "RSA-PKCS1v1.5-SHA256" for edge in receipt.signature_edges)
    assert all(edge.offline_math_verified for edge in receipt.signature_edges)
    runme_edge = next(
        edge for edge in receipt.signature_edges if edge.signed_artifact_path.endswith("runme.sh")
    )
    assert not runme_edge.checked_by_runme_script
    assert receipt.signature_math_observation_reproduced
    assert not receipt.vendor_authenticity_proven


def test_scripts_record_exact_destructive_semantics_without_authority(held_receipt) -> None:
    scripts = {row.container_path: row for row in held_receipt.scripts}
    runme = scripts["update.tar.gz!runme.sh"]
    install = scripts["update.tar.gz!fw.tar.gz!install.sh"]
    board = scripts["uramdisk.image.gz!/etc/init.d/S11board"]
    hwscan = scripts["uramdisk.image.gz!/etc/init.d/S12hwscan"]
    assert "missing sign-public.pem.sig prints 1 but does not exit" in runme.observations
    assert "does not verify its own runme.sh.sig" in runme.observations
    assert "does not check model=s19plus" in install.observations
    assert "runs flash_erase /dev/mtd1 0x0 0x100" in install.observations
    assert "runs nandwrite -p -s 0x0 /dev/mtd1 uramdisk.image.gz" in install.observations
    assert "has no rollback or post-write verification step" in install.observations
    assert "exports GPIO907 psu_en and writes value 1" in board.observations
    assert (
        "runs hwscan --platform xil --gen-model-info s19plus --gen-def-conf s19plus"
        in hwscan.observations
    )


def test_no_direct_duplicate_and_older_sd_relatives_are_not_conflated(held_receipt) -> None:
    assert held_receipt.exact_direct_package_duplicate_count == 0
    assert [(row.size_bytes, row.sha256) for row in held_receipt.related_direct_artifacts] == [
        (
            15_001_178,
            "26ad55b668fd64b825a102636e847a26568de76f58e89249713a528b5b6fd518",
        ),
        (
            10_387_930,
            "8965c8e11d4cc4c484caa1bf751c397d791e657019fd5fe15f5d48a6a74ba606",
        ),
    ]
    assert all(
        "not byte-identical" in row.relationship for row in held_receipt.related_direct_artifacts
    )


def test_direct_replace_and_detached_object_mutation_cannot_mint_or_poison(held_receipt) -> None:
    receipt = held_receipt
    direct = type(receipt)(
        **{row.name: getattr(receipt, row.name) for row in fields(receipt) if row.init}
    )
    assert not direct.receipt_verified
    assert not direct.parent_identity_verified
    assert not direct.package_member_identity_verified
    assert direct.evidence_method == "unverified-construction"

    rebuilt = replace(receipt, parent_sha256="f" * 64)
    assert not rebuilt.receipt_verified
    assert not rebuilt.parent_identity_verified
    assert not rebuilt.package_member_identity_verified
    assert rebuilt.evidence_method == "unverified-construction"

    original_artifact_sha = receipt.artifacts[0].sha256
    original_key_sha = receipt.rsa_keys[0].pem_sha256
    try:
        object.__setattr__(receipt.artifacts[0], "sha256", "f" * 64)
        object.__setattr__(receipt.rsa_keys[0], "pem_sha256", "e" * 64)
        future = inspect_s19plus_xilinx_nand_evidence(
            HELD_PARENT,
            corpus_root=WORKSPACE_ROOT,
        )
        assert future.artifacts[0].sha256 == original_artifact_sha
        assert future.rsa_keys[0].pem_sha256 == original_key_sha
        assert future.artifacts[0] is not receipt.artifacts[0]
        assert future.rsa_keys[0] is not receipt.rsa_keys[0]
    finally:
        object.__setattr__(receipt.artifacts[0], "sha256", original_artifact_sha)
        object.__setattr__(receipt.rsa_keys[0], "pem_sha256", original_key_sha)


def test_global_shadowing_cannot_change_closed_inspector(monkeypatch, held_receipt) -> None:
    baseline = inspect_s19plus_xilinx_nand_evidence
    monkeypatch.setattr(subject, "_CANONICAL_PRIMITIVES", (("forged",),), raising=False)
    monkeypatch.setattr(subject, "_inspect_held_archive", lambda *_a, **_k: None, raising=False)
    monkeypatch.setattr(subject, "ArtifactPin", object)
    monkeypatch.setattr(subject, "S19PlusXilinxNandEvidenceReceipt", object)
    assert tuple(inspect.signature(baseline).parameters) == ("path", "corpus_root")
    future = baseline(HELD_PARENT, corpus_root=WORKSPACE_ROOT)
    assert future.parent_sha256 == held_receipt.parent_sha256
    assert future.receipt_verified


def test_wrong_parent_fails_closed_without_specialized_receipt(tmp_path: Path) -> None:
    source = tmp_path / "unknown.rar"
    source.write_bytes(b"Rar!\x1a\x07\x01\x00")
    with pytest.raises(S19PlusXilinxNandEvidenceError):
        inspect_s19plus_xilinx_nand_evidence(source, corpus_root=tmp_path)


def test_all_operational_and_authenticity_authority_remains_false(held_receipt) -> None:
    assert not any(
        (
            held_receipt.archive_decoder_used,
            held_receipt.extraction_performed,
            held_receipt.member_bytes_exposed,
            held_receipt.vendor_authenticity_proven,
            held_receipt.package_safety_proven,
            held_receipt.device_contact_authorized,
            held_receipt.member_materialization_authorized,
            held_receipt.flash_write_authorized,
            held_receipt.install_authorized,
            held_receipt.update_authorized,
            held_receipt.recovery_authorized,
            held_receipt.runtime_support_verified,
        )
    )


def test_source_has_no_decoder_process_network_write_or_execution_surface() -> None:
    source_path = Path(subject.__file__)
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    allowed_imports = {"__future__", "dataclasses", "pathlib", "typing", "dcent_toolbox"}
    forbidden_calls = {
        "open",
        "read",
        "read_bytes",
        "read_text",
        "write",
        "write_bytes",
        "write_text",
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
