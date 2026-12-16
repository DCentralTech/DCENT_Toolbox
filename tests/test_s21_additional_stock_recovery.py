# SPDX-License-Identifier: GPL-3.0-only
"""Exercise the two exact added S21-family custody routes with held BMUs."""

import argparse
import json
from pathlib import Path
import shutil
import sys

import pytest

from dcent_toolbox.bmu import BmuSingleHeader
from dcent_toolbox.bmu.parser import SINGLE_BMU_HEADER_LEN
from dcent_toolbox.cli.commands import amlogic_route
from dcent_toolbox.core.s21_additional_stock import S21_PLUS_PROFILE, S21_XP_IMM_PROFILE
from dcent_toolbox.core.s23_stock_recovery import (
    RECEIPT,
    inspect_amlogic_stock_recovery_source,
    prepare_amlogic_stock_recovery,
    verify_amlogic_stock_recovery,
)


ROOT = Path(__file__).resolve().parents[3]
FIRMWARE = ROOT / "Latest Bitmain FW"
PROFILES = (S21_PLUS_PROFILE, S21_XP_IMM_PROFILE)
SHARED_HEADER_PRO = (
    ROOT / "research/firmware-archive/asicminingsupplies-backup/Bitmain/Antminer/SHA-256/Antminer-S21-Pro"
    / "Antminer-S21-Pro-AML-release-202408281552.bmu"
)
pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="anchored-file backend is Linux")


@pytest.fixture(params=PROFILES, ids=lambda profile: profile.target)
def held(request):
    profile = request.param
    stock = FIRMWARE / profile.release_filename
    if not stock.is_file():
        pytest.skip(f"exact held {profile.pin.marketing_model_label} release unavailable")
    return profile, stock


def test_exact_stage_and_independent_readback(tmp_path, held):
    profile, stock = held
    tmp_path.chmod(0o700)
    output = tmp_path / "kit"
    inspection = inspect_amlogic_stock_recovery_source(stock, profile.target, profile.release)
    plan = prepare_amlogic_stock_recovery(stock, profile.target, output, dry_run=True, expected_release=profile.release)
    assert inspection["status"] == plan["status"] == "stock_recovery_artifact_verified"
    assert plan["schema"] == profile.receipt_schema and plan["stock_subtype"] == profile.subtype
    assert plan["stock_artifact"] == {
        "name": profile.release_filename, "bytes": profile.pin.size_bytes, "sha256": profile.pin.sha256,
    }
    assert plan["embedded_master_signature_verified"] and plan["embedded_component_signature_verified"]
    assert plan["stock_issuer_signature_verified"] is True
    assert plan["matched_issuer_key_id"] == "bitmain-bbctrl-20210622" and plan["device_contact"] == "none"
    for flag in ("device_admission_verified", "sd_boot_verified",
                 "first_install_authorized", "recovery_authorized", "persistent_update_authorized", "transfer_performed"):
        assert plan[flag] is False
    assert not output.exists()

    staged = prepare_amlogic_stock_recovery(stock, profile.target, output, expected_release=profile.release)
    assert staged["status"] == "stock_recovery_artifact_prepared"
    assert {path.name for path in output.iterdir()} == {profile.release_filename, RECEIPT}
    assert (output / profile.release_filename).read_bytes() == stock.read_bytes()
    result = verify_amlogic_stock_recovery(output, profile.target, expected_release=profile.release)
    assert result["status"] == "stock_recovery_kit_verified" and result["full_output_readback"]


def test_partial_resume_keeps_the_artifact_inode(tmp_path, held):
    profile, stock = held
    tmp_path.chmod(0o700)
    output = tmp_path / "kit"
    output.mkdir(mode=0o700)
    artifact = output / profile.release_filename
    with stock.open("rb") as source:
        original = source.read(8197)
    artifact.write_bytes(original)
    artifact.chmod(0o600)
    before = artifact.stat().st_ino
    result = prepare_amlogic_stock_recovery(stock, profile.target, output, resume=True, expected_release=profile.release)
    assert result["retained_prefix_bytes"] == {artifact.name: len(original)}
    assert artifact.stat().st_ino == before and artifact.read_bytes() == stock.read_bytes()
    assert verify_amlogic_stock_recovery(output, profile.target, expected_release=profile.release)["full_output_readback"]


@pytest.mark.parametrize("profile,sibling", [
    (S21_PLUS_PROFILE, FIRMWARE / S21_XP_IMM_PROFILE.release_filename),
    (S21_XP_IMM_PROFILE, FIRMWARE / S21_PLUS_PROFILE.release_filename),
    (S21_PLUS_PROFILE, SHARED_HEADER_PRO),
    (S21_XP_IMM_PROFILE, FIRMWARE / "Antminer-S21Imm-AML-release-202408061155.bmu"),
    (S21_XP_IMM_PROFILE, FIRMWARE / "FR-1.149(260702-S21-XP).bmu"),
])
def test_genuine_renamed_sibling_does_not_create_a_kit(tmp_path, profile, sibling):
    if not sibling.is_file():
        pytest.skip("held sibling unavailable")
    if sibling == SHARED_HEADER_PRO:
        with sibling.open("rb") as source:
            assert BmuSingleHeader.from_bytes(source.read(SINGLE_BMU_HEADER_LEN)).miner_type_hash == (
                profile.pin.header_miner_type_hash
            )
    renamed = tmp_path / profile.release_filename
    shutil.copyfile(sibling, renamed)
    output = tmp_path / "kit"
    with pytest.raises(ValueError, match="Exact held .* stock release bytes required"):
        prepare_amlogic_stock_recovery(renamed, profile.target, output, expected_release=profile.release)
    assert not output.exists()


def test_cli_inspection_uses_the_pinned_board_release(capsys, held):
    profile, stock = held
    parser = argparse.ArgumentParser()
    amlogic_route.register(parser.add_subparsers())
    args = parser.parse_args(["amlogic-route", "--inspect-source", str(stock), "--expect-stock-board", profile.target])
    args.output_format = "json"
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "stock_recovery_artifact_verified"
    assert result["stock_board_target"] == profile.target and result["stock_firmware_date"] == profile.release
