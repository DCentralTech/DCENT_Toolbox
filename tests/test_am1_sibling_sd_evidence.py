# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import socket
import subprocess

import pytest

from dcent_toolbox.core.am1_sibling_sd_evidence import (
    Am1SiblingEvidenceError,
    analyze_am1_sibling_sd_bundle,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _bundle_files() -> dict[str, bytes]:
    boot = bytearray(b"\xfe\xff\xff\xea" * 16)
    boot[0x20:0x24] = b"\x66\x55\x99\xaa"
    boot[0x24:0x28] = b"XNLX"
    return {
        "BOOT.BIN": bytes(boot),
        "uEnv.txt": b"bootargs=console=ttyPS0\nbootcmd=run sdboot\n",
        "system.bit": b"\x00\x09\x0f\xf0" + b"bitstream" * 10,
        "uImage": b"\x27\x05\x19\x56" + b"kernel" * 12,
        "devicetree.dtb": b"\xd0\x0d\xfe\xed" + b"dtb" * 24,
        "uramdisk.image.gz": b"\x27\x05\x19\x56" + b"rootfs" * 12,
    }


def _write_candidate(
    root: Path,
    *,
    target: str = "am1-s11",
    control_board: str = "xilinx-7010",
    mutate_manifest=None,
) -> dict:
    files = _bundle_files()
    for name, payload in files.items():
        (root / name).write_bytes(payload)
    roles = {
        "boot_container": "BOOT.BIN",
        "boot_environment": "uEnv.txt",
        "fpga_bitstream": "system.bit",
        "kernel": "uImage",
        "device_tree": "devicetree.dtb",
        "rootfs": "uramdisk.image.gz",
    }
    manifest = {
        "schema_version": 1,
        "board_target": target,
        "control_board_id": control_board,
        "soc_model": "xc7z010",
        "layout": "am1-split-fat-v1",
        "boot_container_components": ["fsbl", "fpga_bitstream", "u-boot"],
        "boot_source": {
            "kind": "model_specific_forensic_capture",
            "reference": "synthetic test fixture; not a trust anchor",
            "sha256": "ab" * 32,
        },
        "sd_boot_selector": {
            "mechanism": "fixture boot-mode strap",
            "reference": "synthetic test fixture",
        },
        "artifacts": {
            role: {
                "path": name,
                "sha256": _sha(files[name]),
                "size": len(files[name]),
            }
            for role, name in roles.items()
        },
    }
    if mutate_manifest is not None:
        mutate_manifest(manifest)
    (root / "am1-sd-evidence.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


def test_held_s11_gap_requires_exact_variant_and_never_authorizes_builder() -> None:
    result = analyze_am1_sibling_sd_bundle("am1-s11")

    assert result.state == "held-corpus-evidence-gap"
    assert result.known_control_boards == ("xilinx-7010", "xilinx-7007")
    assert any("both Xilinx 7010 and Xilinx 7007" in item for item in result.missing_evidence)
    assert result.builder_authorized is False
    assert result.block_device_write_authorized is False
    assert result.persistent_storage_write_authorized is False
    assert result.device_contact == "none"
    assert result.network_contact == "none"


def test_s15_first_party_soc_and_load_contract_still_do_not_prove_selector() -> None:
    result = analyze_am1_sibling_sd_bundle("am1-s15", control_board_id="ctrl-c43")

    assert result.known_control_boards == ("ctrl-c43",)
    controller = next(
        item for item in result.evidence_ledger if item.facet == "controller_identity"
    )
    assert "XC7Z007SCLG225" in controller.observation
    assert controller.sha256 == ("4496807c14291da95bdc4ba399097f8a3d5f1c15d0cab882dcd57c10e5e2ab27")
    facets = {item.facet: item.state for item in result.proof_facets}
    assert facets["sd_load_contract"] == "proven"
    assert facets["device_tree"] == "missing"
    assert facets["physical_sd_selector"] == "missing"
    assert result.state == "held-corpus-evidence-gap"


def test_s11_ledger_pins_both_boot_containers_but_refuses_builder() -> None:
    result = analyze_am1_sibling_sd_bundle("am1-s11", control_board_id="xilinx-7007")

    pins = {item.facet: item.sha256 for item in result.evidence_ledger}
    assert pins["boot_container_7007"] == (
        "e7353cb4a4b06434f3fc36b203fb0c794c54dc70491d319c23b0df3bfdaab222"
    )
    assert pins["boot_container_7010"] == (
        "112dce2e35662fb7423f711b216f3ed23d603a5de6bb633d755517c5e072bf38"
    )
    facets = {item.facet: item.state for item in result.proof_facets}
    assert facets["sd_load_contract"] == "proven"
    assert facets["physical_sd_selector"] == "missing"
    assert facets["complete_sd_payload"] == "partial"
    assert result.builder_authorized is False


def test_t15_shared_s15_boot_bytes_do_not_infer_physical_carrier() -> None:
    result = analyze_am1_sibling_sd_bundle("am1-t15")

    boot = next(item for item in result.evidence_ledger if item.facet == "boot_container")
    assert boot.sha256 == ("e6b85d66e226856203588794afb56da458716129852848c2c6069cb0ba84ab32")
    assert "does not prove the T15 PCB" in boot.claim_limit
    facets = {item.facet: item.state for item in result.proof_facets}
    assert facets["control_board_identity"] == "missing"
    assert facets["device_tree"] == "missing"
    assert result.builder_authorized is False


def test_complete_local_bundle_authorizes_only_experimental_host_builder(
    tmp_path: Path,
) -> None:
    _write_candidate(tmp_path)

    result = analyze_am1_sibling_sd_bundle("am1-s11", tmp_path, control_board_id="xilinx-7010")

    assert result.state == "candidate-bundle-complete-untrusted"
    assert result.manifest_state == "verified-local-declarations"
    assert result.bundle_candidate_complete is True
    assert {item.integrity_state for item in result.artifacts} == {"verified"}
    assert (
        next(item for item in result.artifacts if item.role == "boot_container").format_state
        == "valid-zynq-boot-header"
    )
    assert (
        next(item for item in result.artifacts if item.role == "fpga_bitstream").format_state
        == "opaque-nonempty-bitstream"
    )
    assert result.builder_authorized is True
    assert result.block_device_write_authorized is False
    assert result.persistent_storage_write_authorized is False
    assert any("removable-media writing" in item for item in result.blockers)


def test_hash_mismatch_is_typed_and_fail_closed(tmp_path: Path) -> None:
    _write_candidate(tmp_path)
    (tmp_path / "devicetree.dtb").write_bytes(b"\xd0\x0d\xfe\xedchanged")

    result = analyze_am1_sibling_sd_bundle("am1-s11", tmp_path)

    assert result.state == "artifact-invalid"
    dtb = next(item for item in result.artifacts if item.role == "device_tree")
    assert dtb.integrity_state == "size-mismatch"
    assert result.bundle_candidate_complete is False
    assert result.builder_authorized is False


def test_missing_artifact_is_reported_without_execution(tmp_path: Path) -> None:
    _write_candidate(tmp_path)
    (tmp_path / "system.bit").unlink()

    result = analyze_am1_sibling_sd_bundle("am1-s11", tmp_path)

    assert result.state == "artifact-incomplete"
    bitstream = next(item for item in result.artifacts if item.role == "fpga_bitstream")
    assert bitstream.integrity_state == "missing"
    assert bitstream.format_state == "not-inspected"
    assert result.execution_state == "not_started"


def test_manifest_target_and_artifact_paths_are_bound_fail_closed(tmp_path: Path) -> None:
    _write_candidate(tmp_path, mutate_manifest=lambda value: value.update(board_target="am1-s15"))
    with pytest.raises(Am1SiblingEvidenceError, match="does not match requested"):
        analyze_am1_sibling_sd_bundle("am1-s11", tmp_path)

    def _traversal(value: dict) -> None:
        value["board_target"] = "am1-s11"
        value["artifacts"]["boot_container"]["path"] = "../BOOT.BIN"

    _write_candidate(tmp_path, mutate_manifest=_traversal)
    with pytest.raises(Am1SiblingEvidenceError, match="safe relative path"):
        analyze_am1_sibling_sd_bundle("am1-s11", tmp_path)


def test_no_network_subprocess_or_device_contact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_candidate(tmp_path)

    def _contact_forbidden(*args, **kwargs):
        raise AssertionError("evidence preflight attempted external contact")

    monkeypatch.setattr(socket, "socket", _contact_forbidden)
    monkeypatch.setattr(subprocess, "run", _contact_forbidden)
    monkeypatch.setattr(subprocess, "Popen", _contact_forbidden)

    result = analyze_am1_sibling_sd_bundle("am1-s11", tmp_path)

    assert result.device_contact == "none"
    assert result.network_contact == "none"
    assert result.execution_state == "not_started"


def test_bundle_symlink_is_rejected(tmp_path: Path) -> None:
    target = tmp_path / "outside.bin"
    target.write_bytes(b"outside")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    try:
        (bundle / "linked.bin").symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is not permitted on this host")

    with pytest.raises(Am1SiblingEvidenceError, match="non-symlink"):
        analyze_am1_sibling_sd_bundle("am1-s11", bundle)
