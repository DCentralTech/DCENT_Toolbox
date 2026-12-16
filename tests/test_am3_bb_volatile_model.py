# SPDX-License-Identifier: GPL-3.0-only
"""Exercise bounded portable model-media input without private firmware fixtures."""

import argparse
from dataclasses import replace
import gzip
import hashlib
import json
import os

import pytest

from dcent_toolbox.cli.commands import sdcard_bb_model
from dcent_toolbox.cli.commands import controlboard_route
from dcent_toolbox.cli.commands import sdcard_s23_hydro_model
from dcent_toolbox.core.am3_bb_volatile_model import MIB, exact_gzip_chunks
from dcent_toolbox.core import am3_bb_reference_model as reference
from dcent_toolbox.core import am3_bb_volatile_model as media
from dcent_toolbox.core import sdcard_writer
from dcent_toolbox.core.sdcard_devices import DeviceSelectionError
from dcent_toolbox.core import s23_hydro_model_media as amlogic


def test_bb_join_rejects_different_stock_role_or_missing_board_row():
    profile = reference.select_profile(reference.S19J_PRO_NOPIC_TARGET, "BHB42631")
    member = {"variant": "BBCtrl_BHB42XXX", "offset": 100, "bytes": 9, "sha256": "a" * 64}
    outer = {"bytes": 1000, "sha256": "b" * 64}
    roles = {"uImage": {"bytes": 20, "sha256": "c" * 64}}
    rows = {profile.hashboard: {"asic": "BM1362", "asics_per_chain": 126}}
    evidence = json.dumps({"stock": {profile.model: {
        "outer": outer, "selected_member": member, "bundled_root": "fixture",
        "signed_minerfs_sha256": "d" * 64, "signed_topology_sha256": "e" * 64,
        "hashboard_rows": rows, "authenticated_bbctrl_boot_roles": roles,
    }}}).encode()
    topology = {"stock_minerfs_sha256": "d" * 64, "stock_topology_sha256": "e" * 64,
                "stock_hashboard_rows": rows}
    receipt = {"board_target": profile.target, "stock_control_family": "BBCtrl",
               "outer_merge_custody_verified": True, "selected_inner_bmu_and_component_signatures_verified": True,
               "source_bmu": outer, "selected_inner_bmu": member, "stock_subtype": member["variant"],
               "bundled_root": "fixture", "nopic_variant_evidence": topology, "files": roles}
    reference._check_stock_lineage(evidence, profile, receipt)
    for changed in (
        {**receipt, "files": {"uImage": {"bytes": 20, "sha256": "f" * 64}}},
        {**receipt, "nopic_variant_evidence": {**topology, "stock_hashboard_rows": {}}},
        {**receipt, "selected_inner_bmu_and_component_signatures_verified": False},
    ):
        with pytest.raises(ValueError, match="stock member, roles or hashboard topology differ"):
            reference._check_stock_lineage(evidence, profile, changed)


@pytest.mark.parametrize("case", ["prepared", "destination_race", "readback_failure", "changed_stage"])
def test_portable_model_publication_tracks_output_and_preserves_existing_files(tmp_path, monkeypatch, case):
    tmp_path.chmod(0o700)
    payload = b"verified model bytes"
    monkeypatch.setattr(media, "IMAGE_BYTES", len(payload))
    digest = hashlib.sha256(payload).hexdigest()
    output, parents = media._prepare_output_path(tmp_path / "output.img", "Reference model")
    stage = tmp_path / "staged.img"
    stage.write_bytes(payload)
    verified = stage.lstat()
    outcome = {"output_created": False, "full_output_readback": False}

    def publish():
        media._publish_portable_card(stage, output, parents, verified, digest, outcome, "Reference model")

    if case == "destination_race":
        output.write_bytes(b"another writer's image")
        with pytest.raises(FileExistsError):
            publish()
        assert not outcome["output_created"] and not outcome["full_output_readback"]
        assert output.read_bytes() == b"another writer's image"
        assert stage.read_bytes() == payload
    elif case == "readback_failure":
        monkeypatch.setattr(media, "_model_image_digest", lambda stream, label: "0" * 64)
        with pytest.raises(ValueError, match="failed full readback"):
            publish()
        assert outcome["output_created"] and not outcome["full_output_readback"]
    elif case == "changed_stage":
        stage.write_bytes(bytes(len(payload)))
        os.utime(stage, ns=(verified.st_atime_ns, verified.st_mtime_ns + 4_000_000_000))
        with pytest.raises(ValueError, match="changed before publication"):
            publish()
        assert not outcome["output_created"] and not output.exists()
    else:
        publish()
        assert outcome["output_created"] and outcome["full_output_readback"]
        assert output.read_bytes() == payload and output.stat().st_nlink == 1
        assert not stage.exists()


@pytest.mark.parametrize("stock_valid", [True, False])
def test_bb_prepare_joins_authenticated_stock_before_publishing(tmp_path, monkeypatch, capsys, stock_valid):
    result_path = tmp_path / "prepared.img"
    stock_path = tmp_path / "stock.bmu"
    profile = reference.select_profile(reference.S19J_PRO_NOPIC_TARGET, "BHB42631")
    stock_receipt = {"source_bmu": {"sha256": "a" * 64}, "selected_inner_bmu": {"variant": "BBCtrl_BHB42XXX"}}
    calls = []

    def inspect(target, stock, action):
        assert (target, stock, action) == (profile.target, stock_path, "inspect")
        calls.append("stock")
        if not stock_valid:
            raise ValueError("unknown stock source")
        return {"receipt": stock_receipt}

    def prepare(selected, image, observations, key, pin, *, output, stock_receipt):
        assert selected is profile and output == result_path
        assert stock_receipt["selected_inner_bmu"]["variant"] == "BBCtrl_BHB42XXX"
        calls.append("prepare")
        return {"state": "verified", "output_created": True, "full_output_readback": True}

    monkeypatch.setattr(sdcard_bb_model.merged_stock, "process_stock_boot_inputs", inspect)
    monkeypatch.setattr(reference, "verify_local_model", prepare)
    parser = argparse.ArgumentParser()
    sdcard_bb_model.register(parser.add_subparsers())
    args = parser.parse_args([
        "bb-model", "prepare", "--board-target", profile.target, "--hashboard", profile.hashboard,
        "--image", str(tmp_path / "card.img.gz"), "--profile-evidence", str(tmp_path / "profiles.json"),
        "--trusted-key", str(tmp_path / "key.pem"), "--stock-bmu", str(stock_path),
        "--expected-image-sha256", "a" * 64, "--output", str(result_path),
    ])
    args.output_format = "json"
    assert args.func(args) == (0 if stock_valid else 2)
    result = json.loads(capsys.readouterr().out)
    if stock_valid:
        assert calls == ["stock", "prepare"] and result["stock_lineage_verified"] is True
        assert result["full_output_readback"] is True
    else:
        assert calls == ["stock"] and not result["output_created"] and not result["full_output_readback"]


@pytest.mark.parametrize(("case", "state"), [
    ("match", "card_verified"), ("mismatch", "card_mismatch"),
    ("stock_refused", "card_readback_refused"), ("startup_disk", "card_readback_refused"),
])
def test_stock_c78_readback_requires_a_join_before_device_access(tmp_path, monkeypatch, capsys, case, state):
    image = tmp_path / "release.img.gz"
    evidence = tmp_path / "controller.json"
    stock = tmp_path / "stock.bmu"
    profile = tmp_path / "profiles.json"
    key = tmp_path / "model.pub"
    pin = "a" * 64
    size = media.IMAGE_BYTES
    target = reference.S19J_PRO_NOPIC_TARGET
    calls = []

    def review(observations, stock_bmu, release, trusted, expected, *, profile_evidence):
        assert (observations, stock_bmu, release, trusted, expected, profile_evidence) == (
            evidence, stock, image, key, pin, profile,
        )
        calls.append("review")
        if case == "stock_refused":
            raise ValueError("exact stock identity refused")
        return {"board_target": target, "hashboard": "BHB42631", "stock_lineage_verified": True,
                "stock_preflight": {"status": "verified"},
                "report": {"image_bytes": size, "image_sha256": pin}}

    def readback(device, image_bytes, digest):
        assert (device, image_bytes, digest) == ("card-fixture", size, pin)
        calls.append("readback")
        if case == "startup_disk":
            raise DeviceSelectionError("startup_disk", "This device is a startup disk.")
        return {"state": state, "success": case == "match", "bytes_read": size, "sha256_source": pin,
                "sha256_readback": pin if case == "match" else "b" * 64}

    monkeypatch.setattr(controlboard_route, "review_c78_stock_model", review)
    monkeypatch.setattr(sdcard_writer, "readback_sdcard", readback)
    parser = argparse.ArgumentParser()
    sdcard_bb_model.register(parser.add_subparsers())
    args = parser.parse_args([
        "bb-model", "readback", "--image", str(image), "--stock-evidence", str(evidence), "--stock-bmu", str(stock),
        "--trusted-key", str(key), "--profile-evidence", str(profile), "--expected-image-sha256", pin,
        "--device", "card-fixture",
    ])
    args.output_format = "json"
    assert args.func(args) == (0 if case == "match" else 2)
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == state
    assert result["device_write_performed"] is result["physical_boot_verified"] is result["boot_or_install_authority"] is False
    if case == "stock_refused":
        assert calls == ["review"] and "stock_preflight" not in result
    else:
        assert calls == ["review", "readback"] and result["stock_preflight"]["status"] == "verified"
        if case == "startup_disk":
            assert result["device_reason"] == "startup_disk" and "sha256_readback" not in result
        else:
            assert result["bytes_read"] == size
            assert (result["sha256_readback"] == result["sha256_source"]) is (case == "match")


@pytest.mark.parametrize(("case", "state", "stages"), [
    ("match", "card_verified", ["stock", "model", "readback"]),
    ("mismatch", "card_mismatch", ["stock", "model", "readback"]),
    ("stock_refused", "card_readback_refused", ["stock"]),
    ("fit_refused", "card_readback_refused", ["stock", "model"]),
    ("changed_device", "card_readback_refused", ["stock", "model", "readback"]),
])
def test_stock_amlogic_nopic_readback_verifies_both_inputs_before_card(tmp_path, monkeypatch, capsys, case, state, stages):
    profile = next(model for model in amlogic.S19J_PRO_NOPIC_MODELS if model.model_variant == "BHB42631")
    evidence = tmp_path / "controller.json"
    stock = tmp_path / "stock.bmu"
    image = tmp_path / "card.img.gz"
    model_dir = tmp_path / "model"
    model_key = tmp_path / "model.pem"
    fit_key = tmp_path / "FIT.pem"
    pin = "e" * 64
    size = media.IMAGE_BYTES
    calls = []

    def review(saved, stock_bmu, selected):
        assert (saved, stock_bmu, selected) == (evidence, stock, profile)
        calls.append("stock")
        if case == "stock_refused":
            raise ValueError("stock lineage refused")
        return {"status": "verified"}

    def verify(card, trusted_fit, digest, signed_dir, trusted_model, *, output, model):
        assert (card, trusted_fit, digest, signed_dir, trusted_model, output, model) == (
            image, fit_key, pin, model_dir, model_key, None, profile,
        )
        calls.append("model")
        if case == "fit_refused":
            raise ValueError("FIT signature refused")
        return {"board_target": profile.target, "image_bytes": size, "image_sha256": pin}

    def readback(device, image_bytes, digest):
        assert (device, image_bytes, digest) == ("whole-card", size, pin)
        calls.append("readback")
        if case == "changed_device":
            raise DeviceSelectionError("device_changed", "Device changed before readback.")
        return {"state": state, "success": case == "match", "bytes_read": size, "sha256_source": pin,
                "sha256_readback": pin if case == "match" else "f" * 64}

    monkeypatch.setattr(controlboard_route, "review_nopic_stock_source", review)
    monkeypatch.setattr(sdcard_s23_hydro_model, "verify_local_model", verify)
    monkeypatch.setattr(sdcard_writer, "readback_sdcard", readback)
    parser = argparse.ArgumentParser()
    sdcard_s23_hydro_model.register(parser.add_subparsers())
    args = parser.parse_args([
        f"{profile.slug}-model", "readback", "--stock-evidence", str(evidence), "--stock-bmu", str(stock),
        "--image", str(image), "--model-dir", str(model_dir), "--model-public-key", str(model_key),
        "--trusted-key", str(fit_key), "--expected-image-sha256", pin, "--device", "whole-card",
    ])
    args.output_format = "json"
    assert args.func(args) == (0 if case == "match" else 2)
    result = json.loads(capsys.readouterr().out)
    assert calls == stages and result["state"] == state
    assert result["device_write_performed"] is result["physical_boot_verified"] is result["boot_or_install_authority"] is False
    if case in {"stock_refused", "fit_refused"}:
        assert result["device_contact"] == "none" and "model_report" not in result
    else:
        assert result["stock_preflight"]["status"] == "verified" and result["hashboard"] == profile.model_variant
        if case == "changed_device":
            assert result["device_contact"] == "local_sd_card_check_attempted"
            assert result["device_reason"] == "device_changed" and "sha256_readback" not in result
        else:
            assert result["bytes_read"] == size
            assert (result["sha256_readback"] == result["sha256_source"]) is (case == "match")


def test_s19xp_model_requires_exact_hashboard_without_changing_s19kpro_selector():
    with pytest.raises(ValueError, match="explicit --hashboard"):
        reference.select_profile(reference.S19_XP_TARGET, None)
    with pytest.raises(ValueError, match="does not belong"):
        reference.select_profile(reference.S19_XP_TARGET, "BHB56902")
    first = reference.select_profile(reference.S19_XP_TARGET, "BHB56801")
    second = reference.select_profile(reference.S19_XP_TARGET, "BHB56802")
    assert first.marker() == b"am3-bb-s19xp\nBHB56801\nBM1366\n3\n110\n2\n"
    assert second.marker() == b"am3-bb-s19xp\nBHB56802\nBM1366\n3\n110\n2\n"
    assert first.schema != second.schema and first.label != second.label and first.init_sha256 != second.init_sha256
    assert reference.select_profile("am3-bb-s19kpro", None).schema == "dcentos.am3-bb-s19kpro-bhb56902-volatile-cpu-model/v1"


@pytest.mark.parametrize(("target", "key", "chips"), (
    ("am3-bb-s19jxp", "BHB56804", 110),
    ("am3-bb-s19kpro", "BHB56902", 77),
))
def test_dashed_card_has_an_independent_exact_selector(target, key, chips):
    ordinary = reference.select_profile(target, None)
    dashed = reference.select_profile(target, key + "-")
    assert ordinary.hashboard == key
    assert dashed.marker() == f"{target}\n{key}-\nBM1366\n3\n{chips}\n2\n".encode("ascii")
    assert dashed.label != ordinary.label and dashed.evidence_sha256 != ordinary.evidence_sha256
    with pytest.raises(ValueError, match="does not belong"):
        reference.select_profile(target, key + "--")


def test_s19xpplus_air_profile_requires_its_own_carrier_evidence(monkeypatch):
    profile = reference.S19_XP_PLUS
    assert profile.marker() == b"am3-bb-s19xpplus\nBHB68707\nBM1368\n3\n108\n2\n"
    for other in ("BHB68709", "BHB56801", "HHB68701"):
        with pytest.raises(ValueError, match="does not belong"):
            reference.select_profile(profile.target, other)
    evidence = {
        "epic": {"hashboard_rows": {profile.hashboard: {
            "asic_id": "BM1368", "chain_num": 3, "chain_asic_num": 108,
            "asic_address_interval": 2, "psu_type": "APW11A",
        }}, "hardware_compatibility": ["antminer-beagleboard-umcos-bms-nand-r1"],
            "embedded_dtb": {"compatible": ["ti,am335x-bone"]},
            "byte_identical_to_current_xilinx_table": True, "archive_sha256": "a" * 64, "table_sha256": "b" * 64},
        "luxos": {"hashboard_byte_offsets": {profile.hashboard: ["0x10"]}, "sha256": "c" * 64},
    }

    def observe():
        body = json.dumps(evidence).encode()
        monkeypatch.setattr(reference, "EVIDENCE_PIN", hashlib.sha256(body).hexdigest())
        return reference.profile_evidence(body, profile)

    assert observe()["sources"]["epic_shared_model_table_sha256"] == "b" * 64
    evidence["epic"]["hardware_compatibility"] = ["antminer-xilinx-umcos-bms-nand-r1"]
    with pytest.raises(ValueError, match="Exact ePIC BeagleBoard package"):
        observe()


def test_s19jxp_requires_the_carrier_and_the_exact_published_model_observation():
    profile = reference.select_profile("am3-bb-s19jxp", None)
    assert profile.marker() == b"am3-bb-s19jxp\nBHB56804\nBM1366\n3\n110\n2\n"
    assert profile.topology["psu"] == "APW17"
    with pytest.raises(ValueError, match="does not belong"):
        reference.select_profile(profile.target, "BHB56801")

    evidence = {
        "epic": {"hashboard_rows": {profile.hashboard: {
            "asic_id": "BM1366", "chain_num": 3, "chain_asic_num": 110,
            "asic_address_interval": 2, "psu_type": "APW17",
        }}, "hardware_compatibility": ["antminer-beagleboard-umcos-bms-nand-r1"],
            "embedded_dtb": {"compatible": ["ti,am335x-bone"]},
            "byte_identical_to_current_xilinx_table": True, "archive_sha256": "a" * 64, "table_sha256": "b" * 64},
        "luxos": {"hashboard_byte_offsets": {profile.hashboard: ["0x10"]}, "sha256": "c" * 64},
        "braiins": {"model_and_platform_byte_offsets": {profile.hashboard: ["0x42"]}, "image_sha256": "d" * 64},
        "scope": "Braiins exact compatibility and ePIC generic carrier",
        "exact_braiins_public_card": "https://academy.braiins.com/braiins-os/technical-resources",
        "exact_oem_bbctrl_artifact_found": False,
    }

    def observe():
        raw = json.dumps(evidence).encode()
        fixture_profile = replace(profile, evidence_sha256=hashlib.sha256(raw).hexdigest())
        return reference.profile_evidence(raw, fixture_profile)

    with pytest.raises(ValueError, match="Exact independently observed Antminer S19j XP"):
        reference.profile_evidence(json.dumps(evidence).encode(), profile)
    observed = observe()
    assert observed["epic_carrier_provenance"] == "generic-am335x-and-shared-model-table"
    assert observed["exact_oem_bbctrl_artifact_found"] is False
    evidence["braiins"]["model_and_platform_byte_offsets"][profile.hashboard] = []
    with pytest.raises(ValueError, match="Exact Braiins selector evidence"):
        observe()
    evidence["braiins"]["model_and_platform_byte_offsets"][profile.hashboard] = ["0x42"]
    evidence["epic"]["hardware_compatibility"] = ["antminer-xilinx-umcos-bms-nand-r1"]
    with pytest.raises(ValueError, match="Exact ePIC BeagleBoard package"):
        observe()


def test_single_gzip_member_expands_exactly_across_input_and_output_boundaries():
    original = bytes(MIB) + b"ordinary-footprint" + bytes(MIB)
    packed = gzip.compress(original, mtime=0)
    fragmented = (packed[i:i + 11] for i in range(0, len(packed), 11))
    assert b"".join(exact_gzip_chunks(fragmented, len(original))) == original


@pytest.mark.parametrize("mutation,expected", (
    (lambda packed: packed[:-1], "truncated or has the wrong expanded size"),
    (lambda packed: packed + b"tail", "trailing bytes or another member"),
    (lambda packed: packed + gzip.compress(b"second member"), "trailing bytes or another member"),
    (lambda packed: b"not gzip", "gzip is invalid"),
))
def test_model_gzip_rejects_malformed_or_more_than_one_member(mutation, expected):
    packed = gzip.compress(b"payload", mtime=0)
    with pytest.raises(ValueError, match=expected):
        tuple(exact_gzip_chunks([mutation(packed)], len(b"payload")))


def test_model_gzip_rejects_separate_chunk_after_member():
    packed = gzip.compress(b"payload", mtime=0)
    with pytest.raises(ValueError, match="trailing bytes or another member"):
        tuple(exact_gzip_chunks([packed, b"tail"], len(b"payload")))


@pytest.mark.parametrize("size,expected", ((3, "exceeds the exact expanded size"),
                                          (12, "truncated or has the wrong expanded size")))
def test_model_gzip_requires_exact_expanded_size(size, expected):
    with pytest.raises(ValueError, match=expected):
        tuple(exact_gzip_chunks([gzip.compress(b"payload", mtime=0)], size))
