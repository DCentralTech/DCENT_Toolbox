# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
import hashlib
import struct
import zlib
from pathlib import Path

import pytest

from dcent_toolbox.bmu.parser import (
    BMU_MAGIC,
    PARTITION_TABLE_OFFSET,
    PARTITION_TABLE_STRIDE,
    SINGLE_BMU_HEADER_LEN,
    SINGLE_BMU_MAGIC,
    city_hash64,
)
from dcent_toolbox.core.held_bitmain_bmu_corpus_manifest import (
    HeldBitmainBmuManifestError,
    build_held_bitmain_bmu_manifest,
    main,
    render_held_bitmain_bmu_manifest,
)


def _single_bmu_blob(
    components: list[tuple[int, bytes]],
    *,
    model: str = "Antminer S21e Hyd.",
) -> bytes:
    header = bytearray(SINGLE_BMU_HEADER_LEN)
    header[0] = SINGLE_BMU_MAGIC
    header[2:10] = city_hash64(model.encode("utf-8")).to_bytes(8, "little")
    bitmap = 0
    for type_id, _data in components:
        bitmap |= 1 << type_id
    header[11:13] = struct.pack(">H", bitmap)
    header[13:21] = b"20260809"
    header[1304] = len(components)
    for index, (type_id, data) in enumerate(components):
        base = 1309 + index * 5
        header[base] = type_id
        header[base + 1 : base + 5] = struct.pack(">I", len(data))
    comment = b"manifest-test-only"
    header[1360 : 1360 + len(comment)] = comment

    payload = bytearray(header)
    for _type_id, data in components:
        payload.extend(data)
    for index, _component in enumerate(components):
        payload.extend(bytes([0x40 + index]) * 256)
    payload.extend(b"M" * 256)
    return bytes(payload)


def _merge_bmu_blob(
    nested: bytes,
    *,
    variant: str = "zynq7007_HHB70801",
    model: str = "Antminer S21e Hyd.",
) -> bytes:
    data_start = 0x4000
    blob = bytearray(data_start + len(nested))
    struct.pack_into("<I", blob, 0x00, BMU_MAGIC)
    struct.pack_into("<I", blob, 0x04, 0)
    struct.pack_into("<I", blob, 0x08, 0x24)
    struct.pack_into("<I", blob, 0x0C, 1)
    struct.pack_into("<I", blob, 0x10, PARTITION_TABLE_STRIDE)
    struct.pack_into("<I", blob, 0x14, data_start)
    struct.pack_into("<I", blob, 0x18, 0)
    record = PARTITION_TABLE_OFFSET
    variant_bytes = variant.encode("ascii")
    model_bytes = model.encode("ascii")
    blob[record] = len(b"update.bmu")
    blob[record + 0x04 : record + 0x0E] = b"update.bmu"
    blob[record + 0x64 : record + 0x64 + len(variant_bytes)] = variant_bytes
    blob[record + 0x84 : record + 0x84 + len(model_bytes)] = model_bytes
    struct.pack_into("<I", blob, record + 0xA4, data_start)
    struct.pack_into("<I", blob, record + 0xA8, len(nested))
    blob[data_start:] = nested

    checksum = zlib.crc32(blob) & 0xFFFFFFFF
    struct.pack_into("<I", blob, 0x18, checksum)
    return bytes(blob)


def test_standalone_manifest_is_deterministic_and_has_no_authority(tmp_path):
    blob = _single_bmu_blob(
        [
            (0, b"BOOT" * 8),
            (1, b"DTB" * 5),
            (2, b"KERNEL" * 9),
            (3, b"ROOTFS" * 7),
            (4, b"UPDATE" * 6),
            (5, b"CRL" * 4),
            (6, b"BTM" * 3),
        ]
    )
    first = tmp_path / "Antminer-S21e-XP-Hyd.-release-202501061507.bmu"
    duplicate = tmp_path / "copy.bmu"
    first.write_bytes(blob)
    duplicate.write_bytes(blob)

    rendered_a = render_held_bitmain_bmu_manifest(tmp_path)
    rendered_b = render_held_bitmain_bmu_manifest(tmp_path)
    assert rendered_a == rendered_b
    assert rendered_a.endswith("\n")

    manifest = json.loads(rendered_a)
    assert [item["path"] for item in manifest["artifacts"]] == [
        "Antminer-S21e-XP-Hyd.-release-202501061507.bmu",
        "copy.bmu",
    ]
    assert manifest["summary"]["outer_format_counts"] == {"single_bmu": 2}
    assert manifest["summary"]["single_bmu_record_count"] == 2
    assert manifest["summary"]["single_bmu_signature_chain_counts"] == {"failed": 2}
    assert len(manifest["summary"]["duplicate_outer_sha256_groups"]) == 1
    assert manifest["proof_scope"] == {
        "classification": "offline-held-artifact-evidence-only",
        "device_contact": "none",
        "flash_authority": False,
        "filesystem_mutation": False,
        "install_authority": False,
        "mining_runtime_authority": False,
        "network_contact": "none",
        "output_file_writer_provided": False,
        "payload_substitution_authority": False,
        "persistent_write_authority": False,
    }
    artifact = manifest["artifacts"][0]
    assert artifact["tuple"]["model"] == "Antminer S21e XP Hyd."
    assert artifact["tuple"]["controller"] == "zynq7007"
    assert artifact["integrity"]["structural_status"] == "verified"
    assert artifact["integrity"]["signature_chain_status"] == "failed"
    assert artifact["install_authority"] is False
    assert all(child["install_authority"] is False for child in artifact["children"])


def test_merge_manifest_recurses_and_binds_exact_tuple_with_crc32(tmp_path):
    nested = _single_bmu_blob([(0, b"BOOT"), (1, b"DTB"), (2, b"KERNEL")])
    path = tmp_path / "FR-1.42(251016-S21e Hyd.).bmu"
    path.write_bytes(_merge_bmu_blob(nested))

    manifest = build_held_bitmain_bmu_manifest(tmp_path)
    artifact = manifest["artifacts"][0]
    assert artifact["format"] == "merge_bmu"
    assert artifact["integrity"]["crc32"]["status"] == "verified"
    assert artifact["integrity"]["outer_signature_scheme"].startswith("none")
    assert len(artifact["children"]) == 1

    child = artifact["children"][0]
    assert child["format"] == "single_bmu"
    assert child["partition"] == {
        "filename": "update.bmu",
        "hardware_version": "Antminer S21e Hyd.",
        "index": 0,
        "variant_name": "zynq7007_HHB70801",
    }
    assert child["tuple"] == {
        "controller": "zynq7007",
        "evidence_source": "merge-partition-table-crc32-bound",
        "execution_identity_authorized": False,
        "hardware_selector": "HHB70801",
        "hashboard": "HHB70801",
        "model": "Antminer S21e Hyd.",
    }
    assert [component["name"] for component in child["children"]] == [
        "BOOT.bin",
        "devicetree.dtb",
        "uImage",
    ]
    assert manifest["summary"]["nested_format_counts"] == {"single_bmu": 1}
    assert manifest["summary"]["single_bmu_record_count"] == 1
    assert manifest["summary"]["component_count"] == 3


def test_merge_crc_corruption_fails_closed(tmp_path):
    nested = _single_bmu_blob([(9, b"opaque")])
    blob = bytearray(_merge_bmu_blob(nested, variant="AMLCtrl_H6HB70801"))
    blob[-1] ^= 0xFF
    (tmp_path / "corrupt.bmu").write_bytes(blob)

    with pytest.raises(HeldBitmainBmuManifestError, match="CRC32 mismatch"):
        build_held_bitmain_bmu_manifest(tmp_path)


def test_unsupported_bmu_magic_fails_closed(tmp_path):
    (tmp_path / "not-really.bmu").write_bytes(b"NOT-BMU")
    with pytest.raises(HeldBitmainBmuManifestError, match="unsupported BMU magic"):
        build_held_bitmain_bmu_manifest(tmp_path)


def test_module_entrypoint_emits_json_to_stdout_only(tmp_path, capsys):
    (tmp_path / "one.bmu").write_bytes(_single_bmu_blob([(9, b"opaque")]))
    assert main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out)["kind"] == "held_bitmain_bmu_corpus_manifest"
    assert sorted(item.name for item in tmp_path.iterdir()) == ["one.bmu"]


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_CORPUS = _REPO_ROOT / "Latest Bitmain FW"


@pytest.mark.skipif(not _HELD_CORPUS.is_dir(), reason="operator-held BMU corpus not present")
def test_exact_operator_held_bmu_corpus_census_and_s21e_evidence():
    rendered = render_held_bitmain_bmu_manifest(_HELD_CORPUS)
    assert hashlib.sha256(rendered.encode("ascii")).hexdigest() == (
        "f35ee0aca2c67e5daa3f414977926f8c935eda0fdf6c36a38d3062510451331c"
    )
    manifest = json.loads(rendered)
    summary = manifest["summary"]
    assert summary["outer_file_count"] == 33
    assert summary["outer_total_bytes"] == 1_120_104_743
    assert summary["outer_format_counts"] == {"merge_bmu": 13, "single_bmu": 20}
    assert summary["nested_format_counts"] == {"single_bmu": 53}
    assert summary["single_bmu_record_count"] == 73
    assert summary["single_bmu_signature_chain_counts"] == {
        "failed": 32,
        "verified": 41,
    }
    assert summary["component_count"] == 320
    assert summary["unique_outer_sha256_count"] == 31
    assert len(summary["duplicate_outer_sha256_groups"]) == 2

    by_path = {item["path"]: item for item in manifest["artifacts"]}
    s21e_xp = by_path["Antminer-S21e-XP-Hyd.-release-202501061507.bmu"]
    assert s21e_xp["sha256"] == ("e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491")
    assert s21e_xp["integrity"]["signature_chain_status"] == "verified"
    assert s21e_xp["integrity"]["miner_pem"]["root_key_id"] == "s21-hyd"

    s21e_hyd = by_path["FR-1.42(251016-S21e Hyd.).bmu"]
    assert s21e_hyd["sha256"] == (
        "4c8343588ec93ce2395f0ea2fd2cb1d40d2cb88ff222d4d9f91f556a443ba660"
    )
    xilinx = s21e_hyd["children"][0]
    assert xilinx["sha256"] == ("2c63387f2d5980f6f70dfcd7da2c3bb46eddfc05ff2748435a7dfcf9315a693d")
    assert xilinx["tuple"]["controller"] == "zynq7007"
    assert xilinx["tuple"]["hashboard"] == "HHB70801"
    assert xilinx["integrity"]["signature_chain_status"] == "verified"
    t21 = by_path["FR-1.20(251113-T21).bmu"]
    assert [child["partition"]["filename"] for child in t21["children"]] == [
        "update.bmu",
        "update.bmu",
        "update.bmu",
    ]
    s19 = by_path["Antminer-S19-merge-release-20221227070716.bmu"]
    assert [child["partition"]["filename"] for child in s19["children"][-3:]] == [
        "Antminer-BHB42XXX-release-202212261709.bmu",
        "Antminer-BHB42XXX-BB-release-202212261719.bmu",
        "Antminer-BHB42XXX-AML-release-202212261710.bmu",
    ]
    assert manifest["proof_scope"]["install_authority"] is False
    assert manifest["proof_scope"]["device_contact"] == "none"
