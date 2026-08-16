# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import binascii
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import tarfile

import pytest

from dcent_toolbox.core import s21e_xp_hydro_boot_rootfs_evidence as evidence_module
from dcent_toolbox.core.s21e_xp_hydro_boot_rootfs_evidence import (
    S21eXpHydroEvidenceError,
    _Ext2Reader,
    _bounded_gzip,
    _device_tree_evidence,
    _parse_dtb,
    _read_exact_snapshot,
    _signed_miner_btm,
    _validate_uboot,
    _validate_zynq_boot,
    analyze_held_s21e_xp_hydro_boot_rootfs,
    classify_s21e_xp_hydro_offline_tuple,
    main,
    parse_stock_board_selector,
    render_held_s21e_xp_hydro_boot_rootfs,
)


def _uboot_image(
    payload: bytes = b"bounded-test-payload",
    *,
    image_type: int = 2,
    compression: int = 0,
) -> bytes:
    name = b"synthetic".ljust(32, b"\x00")
    data_crc = binascii.crc32(payload) & 0xFFFFFFFF
    fields = (
        0x27051956,
        0,
        1_700_000_000,
        len(payload),
        0x8000,
        0x8000,
        data_crc,
        5,
        2,
        image_type,
        compression,
        name,
    )
    header = bytearray(struct.pack(">7I4B32s", *fields))
    struct.pack_into(">I", header, 4, binascii.crc32(header) & 0xFFFFFFFF)
    return bytes(header) + payload


def _zynq_header() -> bytes:
    words = [0xEAFFFFFE] * 8 + [0xAA995566, 0x584C4E58] + list(range(8)) + [0]
    words[-1] = (~sum(words[8:18])) & 0xFFFFFFFF
    return struct.pack("<19I", *words)


def test_uboot_validator_checks_linux_arm_kind_and_both_crcs() -> None:
    image = _uboot_image()
    evidence, payload = _validate_uboot(
        image,
        expected_type=2,
        expected_compression=0,
        label="synthetic",
    )
    assert payload == b"bounded-test-payload"
    assert evidence["header_crc_state"] == "verified"
    assert evidence["payload_crc_state"] == "verified"
    assert evidence["architecture"] == "arm"
    assert evidence["image_type"] == "kernel"

    bad_header = bytearray(image)
    bad_header[8] ^= 1
    with pytest.raises(S21eXpHydroEvidenceError, match="header CRC mismatch"):
        _validate_uboot(
            bytes(bad_header),
            expected_type=2,
            expected_compression=0,
            label="synthetic",
        )

    bad_payload = bytearray(image)
    bad_payload[-1] ^= 1
    with pytest.raises(S21eXpHydroEvidenceError, match="payload CRC mismatch"):
        _validate_uboot(
            bytes(bad_payload),
            expected_type=2,
            expected_compression=0,
            label="synthetic",
        )

    with pytest.raises(S21eXpHydroEvidenceError, match="Linux/ARM image kind"):
        _validate_uboot(
            _uboot_image(image_type=3),
            expected_type=2,
            expected_compression=0,
            label="synthetic",
        )


def test_zynq_boot_header_checksum_fails_closed() -> None:
    assert _validate_zynq_boot(_zynq_header())["header_checksum_state"] == "verified"
    changed = bytearray(_zynq_header())
    changed[40] ^= 1
    with pytest.raises(S21eXpHydroEvidenceError, match="checksum mismatch"):
        _validate_zynq_boot(bytes(changed))


def test_bounded_gzip_refuses_expansion_truncation_and_trailing_data() -> None:
    compressed = gzip.compress(b"A" * 64)
    assert _bounded_gzip(compressed, limit=64, label="synthetic") == b"A" * 64
    with pytest.raises(S21eXpHydroEvidenceError, match="bounded policy"):
        _bounded_gzip(compressed, limit=63, label="synthetic")
    with pytest.raises(S21eXpHydroEvidenceError, match="truncation"):
        _bounded_gzip(compressed[:-1], limit=64, label="synthetic")
    with pytest.raises(S21eXpHydroEvidenceError, match="trailing"):
        _bounded_gzip(compressed + b"trailing", limit=64, label="synthetic")


def test_dtb_and_ext2_parsers_refuse_unsupported_synthetic_input() -> None:
    with pytest.raises(S21eXpHydroEvidenceError, match="magic/total-size"):
        _parse_dtb(bytes(40))
    with pytest.raises(S21eXpHydroEvidenceError, match="revision-0 ext2"):
        _Ext2Reader(bytes(2048), "synthetic")


def test_device_tree_refuses_wrong_pl353_nand_compatible(monkeypatch) -> None:
    nodes = {
        "/": {
            "compatible": b"xlnx,zynq-7000\x00",
            "model": b"Xilinx Zynq\x00",
        },
        "/amba/ps7-nand@e1000000": {
            "compatible": b"synthetic,wrong-nand\x00",
            "reg": struct.pack(">II", 0xE1000000, 0x01000000),
        },
    }
    monkeypatch.setattr(evidence_module, "_parse_dtb", lambda _data: nodes)
    with pytest.raises(S21eXpHydroEvidenceError, match="NAND compatible drift"):
        _device_tree_evidence(b"synthetic")


def test_ext2_parser_normalizes_hostile_exponent_and_non_ascii_label() -> None:
    huge_exponent = bytearray(2048)
    struct.pack_into("<I", huge_exponent, 1024 + 24, 0xFFFFFFFF)
    with pytest.raises(S21eXpHydroEvidenceError, match="block-size exponent"):
        _Ext2Reader(bytes(huge_exponent), "synthetic")

    non_ascii_label = bytearray(2048)
    non_ascii_label[1024 + 120] = 0xFF
    with pytest.raises(S21eXpHydroEvidenceError, match="volume label is not ASCII"):
        _Ext2Reader(bytes(non_ascii_label), "synthetic")


def test_exact_snapshot_rejects_hash_identity_and_io_drift(tmp_path: Path) -> None:
    path = tmp_path / "held.bmu"
    payload = b"exact immutable snapshot"
    path.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    snapshot, identity = _read_exact_snapshot(
        path,
        expected_size=len(payload),
        expected_sha256=digest,
    )
    assert snapshot == payload

    replacement = tmp_path / "replacement.bmu"
    replacement.write_bytes(payload)
    replacement.replace(path)
    with pytest.raises(S21eXpHydroEvidenceError, match="identity changed between admissions"):
        _read_exact_snapshot(
            path,
            expected_size=len(payload),
            expected_sha256=digest,
            expected_identity=identity,
        )

    path.write_bytes(b"X" + payload[1:])
    with pytest.raises(S21eXpHydroEvidenceError, match="size/SHA-256 drift"):
        _read_exact_snapshot(
            path,
            expected_size=len(payload),
            expected_sha256=digest,
        )

    with pytest.raises(S21eXpHydroEvidenceError, match="source read failed"):
        _read_exact_snapshot(
            tmp_path / "missing.bmu",
            expected_size=len(payload),
            expected_sha256=digest,
        )


def test_miner_btm_container_refuses_unsafe_member_set() -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:") as archive:
        info = tarfile.TarInfo("../miner.btm")
        info.size = 4
        archive.addfile(info, io.BytesIO(b"data"))
    with pytest.raises(S21eXpHydroEvidenceError, match="member-set/order drift"):
        _signed_miner_btm(gzip.compress(raw.getvalue()))


def test_missing_exact_held_artifact_fails_closed(tmp_path: Path, capsys) -> None:
    with pytest.raises(S21eXpHydroEvidenceError, match="held-media admission failed"):
        analyze_held_s21e_xp_hydro_boot_rootfs(tmp_path)
    assert main([str(tmp_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "canonical held-media admission failed" in captured.err


def test_offline_board_tuple_classifier_accepts_only_exact_release_consensus() -> None:
    legacy = classify_s21e_xp_hydro_offline_tuple(
        package_sha256="e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491",
        topol_sha256="d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
        bmminer_sha256="e6ba3ec49df8d1d57dd83e1e698570d1a75187990ba25d803374cf8c939b1209",
        control_board_subtype="zynq7007_HHB70XXX",
        chain_board_names=(b"H6HB70602", b"H6HB70602", b"H6HB70602"),
    )
    assert legacy.marketing_name == "Antminer S21e XP Hyd."
    assert legacy.board_selector == "H6HB70602"
    assert (legacy.asic, legacy.chains, legacy.chips_per_chain) == ("BM1370", 3, 160)
    assert legacy.chain_transport_authorized is False
    assert legacy.voltage_authorized is False
    assert legacy.writer_authorized is False
    assert legacy.install_authorized is False
    assert legacy.recovery_authorized is False
    assert legacy.mining_runtime_authorized is False

    for selector in ("H1HB70601", "H1HB70602", "H1HB70603", "H1HB70604"):
        u3 = classify_s21e_xp_hydro_offline_tuple(
            package_sha256="861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5",
            topol_sha256="0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
            bmminer_sha256="5b4f6390c68bf974152475c853c9f303a2777a9f2d467d85b102d723b27f080c",
            control_board_subtype="zynq7007_HHB70XXX",
            chain_board_names=(selector,) * 3,
        )
        assert u3.release_id == "u3s21exph-20260202-h1"
        assert u3.marketing_name == "Antminer U3S21EXPH"
        assert u3.board_selector == selector


@pytest.mark.parametrize(
    "names,match",
    [
        (("H6HB70602", "H6HB70602"), "exactly three"),
        (("H6HB70602", "H6HB70602", "H6HB70501"), "do not agree"),
        (("H6HB70501",) * 3, "not admitted"),
    ],
)
def test_offline_board_tuple_classifier_refuses_partial_mixed_and_sibling_names(
    names, match
) -> None:
    with pytest.raises(S21eXpHydroEvidenceError, match=match):
        classify_s21e_xp_hydro_offline_tuple(
            package_sha256="e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491",
            topol_sha256="d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
            bmminer_sha256="e6ba3ec49df8d1d57dd83e1e698570d1a75187990ba25d803374cf8c939b1209",
            control_board_subtype="zynq7007_HHB70XXX",
            chain_board_names=names,
        )


def test_stock_board_selector_parser_and_release_tuple_fail_closed() -> None:
    assert parse_stock_board_selector(b"H1HB70602") == "H1HB70602"
    for malformed in (b"H1HB7060", b"H1HB70602\x00", b"h1HB70602", b"H1HB70\xff02"):
        with pytest.raises(S21eXpHydroEvidenceError, match="selector"):
            parse_stock_board_selector(malformed)

    with pytest.raises(S21eXpHydroEvidenceError, match="release identity tuple"):
        classify_s21e_xp_hydro_offline_tuple(
            package_sha256="0" * 64,
            topol_sha256="0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
            bmminer_sha256="5b4f6390c68bf974152475c853c9f303a2777a9f2d467d85b102d723b27f080c",
            control_board_subtype="zynq7007_HHB70XXX",
            chain_board_names=("H1HB70602",) * 3,
        )

    with pytest.raises(S21eXpHydroEvidenceError, match="not admitted"):
        classify_s21e_xp_hydro_offline_tuple(
            package_sha256="861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5",
            topol_sha256="0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
            bmminer_sha256="5b4f6390c68bf974152475c853c9f303a2777a9f2d467d85b102d723b27f080c",
            control_board_subtype="zynq7007_HHB70XXX",
            chain_board_names=("H6HB70602",) * 3,
        )


@pytest.mark.parametrize(
    "package_sha256,topol_sha256,bmminer_sha256",
    [
        (
            "861b0b221638b6218635934f1bdbcfd390ea97dde8436d8c14e626d492d8a7f5",
            "d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
            "e6ba3ec49df8d1d57dd83e1e698570d1a75187990ba25d803374cf8c939b1209",
        ),
        (
            "e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491",
            "0066deda29a6f3d7bedc3b9204474a95a625390d3e891822b535a0f5d137e578",
            "e6ba3ec49df8d1d57dd83e1e698570d1a75187990ba25d803374cf8c939b1209",
        ),
        (
            "e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491",
            "d765e8ef74534ccc5bfb7b1f6a1fc8e38af10ef2b0f8d3327b0d3ef4b6b70a57",
            "5b4f6390c68bf974152475c853c9f303a2777a9f2d467d85b102d723b27f080c",
        ),
    ],
)
def test_offline_board_tuple_classifier_rejects_cross_release_hash_mixes(
    package_sha256: str,
    topol_sha256: str,
    bmminer_sha256: str,
) -> None:
    with pytest.raises(S21eXpHydroEvidenceError, match="release identity tuple"):
        classify_s21e_xp_hydro_offline_tuple(
            package_sha256=package_sha256,
            topol_sha256=topol_sha256,
            bmminer_sha256=bmminer_sha256,
            control_board_subtype="zynq7007_HHB70XXX",
            chain_board_names=("H6HB70602",) * 3,
        )


_REPO_ROOT = Path(__file__).resolve().parents[3]
_HELD_BMU = _REPO_ROOT / "Latest Bitmain FW" / ("Antminer-S21e-XP-Hyd.-release-202501061507.bmu")


@pytest.mark.skipif(not _HELD_BMU.is_file(), reason="operator-held S21e XP Hydro BMU absent")
def test_canonical_parser_and_verifier_errors_are_normalized(monkeypatch) -> None:
    def parse_failure(_path):
        raise OSError("synthetic parser I/O failure")

    monkeypatch.setattr(evidence_module, "parse_single_bmu", parse_failure)
    with pytest.raises(S21eXpHydroEvidenceError, match="canonical single-BMU parse failed"):
        analyze_held_s21e_xp_hydro_boot_rootfs(_REPO_ROOT)

    monkeypatch.undo()

    def verify_failure(*_args, **_kwargs):
        raise ValueError("synthetic verifier failure")

    monkeypatch.setattr(evidence_module, "verify_bmu", verify_failure)
    with pytest.raises(S21eXpHydroEvidenceError, match="canonical single-BMU verify failed"):
        analyze_held_s21e_xp_hydro_boot_rootfs(_REPO_ROOT)


@pytest.mark.skipif(not _HELD_BMU.is_file(), reason="operator-held S21e XP Hydro BMU absent")
def test_exact_held_s21e_boot_rootfs_evidence_is_deterministic_and_unauthorized() -> None:
    rendered = render_held_s21e_xp_hydro_boot_rootfs(_REPO_ROOT)
    assert len(rendered.encode("ascii")) == 11_912
    assert hashlib.sha256(rendered.encode("ascii")).hexdigest() == (
        "556d1b8736d63c086f1ca7d4c8b6957a8f573e4b39a11f7925924dd5c95774fd"
    )
    evidence = json.loads(rendered)
    assert evidence["source"]["sha256"] == (
        "e838420d04922a6295f418c74feb7c2234b2ef9e130a538231a010bf941c9491"
    )
    assert evidence["source"]["size_bytes"] == 18_155_947
    assert evidence["bmu_integrity"]["overall_state"] == "PASS_SINGLE_BMU"
    assert evidence["bmu_integrity"]["root_key_id"] == "s21-hyd"
    assert evidence["device_tree"]["nand"]["partitions"][5] == {
        "label": "upgrade-ramfs",
        "offset": "0x06000000",
        "size_bytes": 16_777_216,
    }
    assert evidence["kernel"]["name"] == "Linux-4.6.0-xilinx-g03c746f7"
    assert evidence["kernel"]["fits_nand_read_allocation"] is True
    assert evidence["rootfs"]["miner"]["filesystem"]["sha256"] == (
        "8d93f9926bff778a1f789aec88be8e646ae1776721ed58145942f34b0830659c"
    )
    assert evidence["rootfs"]["update"]["filesystem"]["sha256"] == (
        "6237d7d42060f6af5c3203ec915e853a4a2a588203635b0a7e874a2ee1d13085"
    )
    config = evidence["rootfs"]["miner"]["configuration_observations"]
    assert config["topol_machine_selectors"] == [
        "H1HB70601",
        "H6HB70501",
        "H6HB70601",
        "H6HB70602",
    ]
    assert config["stock_bmminer_model_map"] == {
        "H6HB70501": "Antminer S21 XP Hyd.",
        "H6HB70601": "Antminer S21 Pro Hyd.",
        "H6HB70602": "Antminer S21e XP Hyd.",
    }
    assert config["exact_s21e_xp_hydro_selector"] == "H6HB70602"
    assert config["exact_s21e_xp_hydro_selector_present"] is True
    assert config["physical_chain_eeprom_observation_present"] is False
    assert evidence["signed_miner_btm"]["signature_state"] == "verified"
    assert evidence["signed_miner_btm"]["runtime_topology_authorized"] is False
    writer = evidence["vendor_writer_observation"]
    assert writer["classification"] == "held-vendor-destructive-writer-observation-only"
    assert len(writer["observed_nand_writes"]) == 9
    assert writer["fileparser_mode_marker_verified"] is True
    assert writer["executed"] is False
    assert writer["dcent_writer_authority"] is False
    assert evidence["proof_scope"] == {
        "analysis_authorized": True,
        "boarddesc_authority": False,
        "classification": "offline-exact-held-vendor-evidence-only",
        "component_materializer_provided": False,
        "device_contact": "none",
        "execution_state": "not_started",
        "filesystem_mutation": False,
        "install_authority": False,
        "network_contact": "none",
        "operator_boot_authority": False,
        "output_file_writer_provided": False,
        "payload_substitution_authority": False,
        "recovery_authority": False,
        "vendor_writer_executed": False,
        "writer_authority": False,
    }
