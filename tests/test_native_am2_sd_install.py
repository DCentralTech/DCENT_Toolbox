"""Current AM2 image-to-writer flow, without a checkout or firmware donor."""
from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import struct

import pytest

from dcent_toolbox.core.am2_external_media import AM2_MEDIA_SPECS
from dcent_toolbox.core.am2_native_image import TARGETS, validate_native_am2_image
from dcent_toolbox.core import sd_first_install as flow


def stage(root: Path, target: str) -> Path:
    spec = AM2_MEDIA_SPECS[target]
    image = root / Path(spec.image_relative).name
    payload = bytearray(65536)
    payload[510:512] = bytes.fromhex("55aa")
    payload[446] = 0x80
    payload[450] = 0x0C
    struct.pack_into("<II", payload, 454, 1, 31)
    payload[466] = 0x83
    struct.pack_into("<II", payload, 470, 32, 96)
    payload[32*512:32*512+4] = b"hsqs"
    image.write_bytes(payload)
    record = dict(schema=spec.manifest_schema, target=spec.manifest_target,
        board_target=target, control_board_family="zynq-bm3-am2",
        image=image.name, image_size_bytes=len(payload),
        image_sha256=hashlib.sha256(payload).hexdigest(),
        boot_artifacts_complete=True, allow_incomplete=False,
        install_scope="external_media_boot", requires_sd_present=True,
        persistent_install_authorized=False, nand_mutation_authorized=False,
        artifacts={key: True for key in ("BOOT.bin", "uImage", "devicetree.dtb", "uEnv.txt", "bitstream", "rootfs")})
    Path(str(image)+".manifest.json").write_text(json.dumps(record))
    return image


@pytest.mark.parametrize("target", sorted(TARGETS))
def test_complete_current_image_plans_through_ordinary_sd_install(tmp_path, target):
    image = stage(tmp_path, target)
    result = flow.plan_sd_first_install(target, payload_path=image, device=None, dry_run=True)
    assert result["sd_first_state"] == "dry_run_ready", result
    assert result["build_plan"]["release_authentication_verified"] is False
    assert result["output_image_path"] == str(image)
    assert result["device_contact"] == "none"


def test_matching_image_reaches_hash_bound_guarded_writer(tmp_path, monkeypatch):
    image = stage(tmp_path, "am2-t17plus")
    seen = []
    async def writer(path, device, **kwargs):
        seen.append((path, device, kwargs))
        return SimpleNamespace(success=True, errors=[], to_dict=lambda: {"success": True})
    monkeypatch.setattr(flow, "write_sdcard", writer)
    result = flow.plan_sd_first_install("am2-t17plus", payload_path=image, device="test-sd", dry_run=False)
    assert result["sd_first_state"] == "media_written", result
    assert seen[0][0] == image and seen[0][1] == "test-sd"
    assert seen[0][2]["verify"] is True
    assert seen[0][2]["expected_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()


EXACT_NATIVE_ALIASES = [
    ("am2-s17", "am2-s17p"),
    ("am2-s17pro", "am2-s17p"),
    ("am2-s17pro-zynq", "am2-s17p"),
    ("am2-xil-s17", "am2-s17p"),
    ("am2-xil-t17", "am2-t17"),
    ("am2-s19pro-zynq", "am2-s19pro"),
    ("am2-xil-s19pro", "am2-s19pro"),
]


@pytest.mark.parametrize("alias,target", EXACT_NATIVE_ALIASES)
def test_existing_detector_alias_reaches_exact_native_reader_and_guarded_writer(
    tmp_path, monkeypatch, alias, target,
):
    image = stage(tmp_path, target)
    seen = []

    async def writer(path, device, **kwargs):
        seen.append((path, device, kwargs))
        return SimpleNamespace(success=True, errors=[], to_dict=lambda: {"success": True})

    monkeypatch.setattr(flow, "write_sdcard", writer)
    plan = flow.plan_sd_first_install(alias, image, device="fixture-sd", dry_run=True)
    assert plan["sd_first_state"] == "dry_run_ready", plan
    assert plan["board_target"] == target
    assert plan["requested_board_target"] == alias
    assert seen == []
    result = flow.plan_sd_first_install(alias, image, device="fixture-sd", dry_run=False)
    assert result["sd_first_state"] == "media_written", result
    assert result["board_target"] == target
    assert result["requested_board_target"] == alias
    assert len(seen) == 1
    assert seen[0][2]["expected_sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
    assert seen[0][2]["verify"] is True
    assert result["device_contact"] == "none"


@pytest.mark.parametrize("defect", ["wrong_target", "policy_denied", "signed_without_version"])
def test_native_alias_never_bypasses_exact_image_policy_or_release_checks(tmp_path, monkeypatch, defect):
    image = stage(tmp_path, "am2-s17plus" if defect == "wrong_target" else "am2-s17p")
    if defect == "policy_denied":
        monkeypatch.setattr(flow, "policy_for", lambda _: None)
    elif defect == "signed_without_version":
        sidecar = Path(str(image) + ".manifest.json")
        record = json.loads(sidecar.read_text())
        record["schema"] = "dcentos.native-release-media/v1"
        sidecar.write_text(json.dumps(record))

    async def forbidden(*args, **kwargs):
        raise AssertionError("invalid alias image/policy must fail before writer")

    monkeypatch.setattr(flow, "write_sdcard", forbidden)
    result = flow.plan_sd_first_install("am2-s17", image, device="never-open", dry_run=False)
    assert result["sd_first_state"] == "payload_invalid", result
    assert result["write_outcome"] == "not_attempted"
    assert result["board_target"] == "am2-s17p"


@pytest.mark.parametrize(
    ("target", "state", "write_outcome"),
    [
        ("am2-s17e-hydro", "structural_refusal", "not_attempted"),
        ("am2-s17pro-future", "structural_refusal", "not_attempted"),
        ("am2-s19pro-hydro", "device_write_not_authorized", "not_authorized"),
    ],
)
def test_native_alias_join_preserves_unknown_and_different_product_suffixes(
    tmp_path, monkeypatch, target, state, write_outcome,
):
    image = stage(tmp_path, "am2-s17p")

    async def forbidden(*args, **kwargs):
        raise AssertionError("a different product cannot borrow the native writer")

    monkeypatch.setattr(flow, "write_sdcard", forbidden)
    result = flow.plan_sd_first_install(target, image, device="never-open", dry_run=False)
    assert result["supported"] is False
    assert result["sd_first_state"] == state
    assert result["write_outcome"] == write_outcome
    assert result["device_contact"] == "none"


def test_actual_sd_cli_accepts_detector_alias_and_emits_resolved_identity(tmp_path, capsys):
    import argparse
    from dcent_toolbox.cli.commands import sdcard

    image = stage(tmp_path, "am2-s17p")
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args([
        "sdcard", "install", "--board-target", "am2-s17", "--payload", str(image), "--dry-run",
    ])
    args.output_format = "json"
    args.func(args)
    result = json.loads(capsys.readouterr().out)["result"]
    assert result["sd_first_state"] == "dry_run_ready", result
    assert result["board_target"] == "am2-s17p"
    assert result["requested_board_target"] == "am2-s17"


@pytest.mark.parametrize("defect", ["wrong_target", "duplicate", "root_magic", "overlap", "out_of_bounds", "nand_claim"])
def test_mismatched_or_incomplete_card_never_reaches_writer(tmp_path, monkeypatch, defect):
    image = stage(tmp_path, "am2-s17plus")
    sidecar = Path(str(image)+".manifest.json")
    record = json.loads(sidecar.read_text())
    if defect == "wrong_target":
        record["board_target"] = "am2-s19pro"
    elif defect == "duplicate":
        sidecar.write_text(sidecar.read_text().replace('"board_target":', '"board_target": "am2-s19pro", "board_target":', 1))
    elif defect == "nand_claim":
        record["nand_mutation_authorized"] = True
    else:
        data = bytearray(image.read_bytes())
        if defect == "root_magic": data[32*512:32*512+4] = b"FAT!"
        if defect == "overlap": struct.pack_into("<I", data, 470, 2)
        if defect == "out_of_bounds": struct.pack_into("<I", data, 474, 1000)
        image.write_bytes(data)
        record["image_sha256"] = hashlib.sha256(data).hexdigest()
    if defect != "duplicate": sidecar.write_text(json.dumps(record))
    async def forbidden(*args, **kwargs):
        raise AssertionError("bad image must fail before writer")
    monkeypatch.setattr(flow, "write_sdcard", forbidden)
    result = flow.plan_sd_first_install("am2-s17plus", payload_path=image, device="test-sd", dry_run=False)
    assert result["sd_first_state"] == "payload_invalid"
    with pytest.raises(ValueError): validate_native_am2_image(image, "am2-s17plus")
