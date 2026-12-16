# SPDX-License-Identifier: GPL-3.0-only
"""Exercise base S21 Immersion custody with the genuine held release."""

import argparse
import json
from pathlib import Path
import shutil
import sys

import pytest

from dcent_toolbox.cli.commands import amlogic_route
from dcent_toolbox.core import s21_imm_stock as product
from dcent_toolbox.core.s23_stock_recovery import (
    RECEIPT,
    inspect_amlogic_stock_recovery_source,
    prepare_amlogic_stock_recovery,
    verify_amlogic_stock_recovery,
)


FIRMWARE = Path(__file__).resolve().parents[3] / "Latest Bitmain FW"
NAME = "Antminer-S21Imm-AML-release-202408061155.bmu"
STOCK = FIRMWARE / NAME

pytestmark = [
    pytest.mark.skipif(not STOCK.is_file(), reason="exact held S21 Immersion file is unavailable"),
    pytest.mark.skipif(not sys.platform.startswith("linux"), reason="anchored-file backend is Linux"),
]


def test_inspect_prepare_and_read_back_the_exact_release(tmp_path):
    tmp_path.chmod(0o700)
    output = tmp_path / "kit"
    inspected = inspect_amlogic_stock_recovery_source(STOCK, product.TARGET, product.RELEASE)
    planned = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, dry_run=True, expected_release=product.RELEASE,
    )
    assert inspected["status"] == planned["status"] == "stock_recovery_artifact_verified"
    assert planned["schema"] == "dcentos.s21-immersion-amlogic-stock-recovery-artifact/v1"
    assert planned["stock_board_target"] == "amlogic-s21imm"
    assert planned["stock_subtype"] == "AMLCtrl_IHB68601"
    assert planned["stock_firmware_date"] == "20240806"
    assert planned["stock_artifact"] == {
        "name": NAME,
        "bytes": 15_115_264,
        "sha256": "ed69008ff01c5668374e38f0f607ca5e04a16fa8eb61bc840b04fbf1e35117ce",
    }
    for key in ("embedded_master_signature_verified", "embedded_component_signature_verified"):
        assert planned[key] is True
    for key in ("device_admission_verified", "sd_boot_verified",
                "first_install_authorized", "recovery_authorized", "persistent_update_authorized", "transfer_performed"):
        assert planned[key] is False
    assert planned["stock_issuer_signature_verified"] is True
    assert planned["matched_issuer_key_id"] == "bitmain-bbctrl-20210622" and planned["device_contact"] == "none"
    assert not output.exists()

    staged = prepare_amlogic_stock_recovery(STOCK, product.TARGET, output, expected_release=product.RELEASE)
    assert staged["status"] == "stock_recovery_artifact_prepared"
    assert {file.name for file in output.iterdir()} == {NAME, RECEIPT}
    assert (output / NAME).read_bytes() == STOCK.read_bytes()
    confirmed = verify_amlogic_stock_recovery(output, product.TARGET, expected_release=product.RELEASE)
    assert confirmed["status"] == "stock_recovery_kit_verified"
    assert confirmed["full_output_readback"] and not confirmed["recovery_authorized"]


def test_resume_keeps_the_verified_prefix_inode(tmp_path):
    tmp_path.chmod(0o700)
    output = tmp_path / "kit"
    output.mkdir(mode=0o700)
    artifact = output / NAME
    with STOCK.open("rb") as source:
        prefix = source.read(8197)
    artifact.write_bytes(prefix)
    artifact.chmod(0o600)
    inode = artifact.stat().st_ino

    planned = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, dry_run=True, resume=True, expected_release=product.RELEASE,
    )
    assert planned["retained_prefix_bytes"] == {NAME: len(prefix)}
    assert artifact.read_bytes() == prefix and not (output / RECEIPT).exists()
    resumed = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, resume=True, expected_release=product.RELEASE,
    )
    assert resumed["retained_prefix_bytes"] == {NAME: len(prefix)}
    assert artifact.stat().st_ino == inode and artifact.read_bytes() == STOCK.read_bytes()
    before = {item.name: (item.stat().st_ino, item.stat().st_mtime_ns) for item in output.iterdir()}
    repeated = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, resume=True, expected_release=product.RELEASE,
    )
    assert repeated["already_complete"]
    assert before == {item.name: (item.stat().st_ino, item.stat().st_mtime_ns) for item in output.iterdir()}


@pytest.mark.parametrize("other", ["FR-1.12(251009-S21).bmu", "FR-1.38(251031-S21XP-Imm).bmu"])
def test_genuine_sibling_with_expected_filename_is_rejected(tmp_path, other):
    sibling = FIRMWARE / other
    if not sibling.is_file():
        pytest.skip("genuine sibling control unavailable")
    renamed = tmp_path / NAME
    shutil.copyfile(sibling, renamed)
    output = tmp_path / "kit"
    with pytest.raises(ValueError, match="Exact catalog-matched S21 Immersion"):
        prepare_amlogic_stock_recovery(renamed, product.TARGET, output, expected_release=product.RELEASE)
    assert not output.exists()


@pytest.mark.parametrize("release", [None, "20260630"])
def test_exact_release_is_required_for_preparation(tmp_path, release):
    output = tmp_path / "kit"
    with pytest.raises(ValueError, match="S21 Immersion requires --expect-stock-release 20240806"):
        prepare_amlogic_stock_recovery(STOCK, product.TARGET, output, expected_release=release)
    assert not output.exists()


def test_tampered_readback_leaves_the_file_and_receipt_in_place(tmp_path):
    tmp_path.chmod(0o700)
    output = tmp_path / "kit"
    prepare_amlogic_stock_recovery(STOCK, product.TARGET, output, expected_release=product.RELEASE)
    receipt = (output / RECEIPT).read_bytes()
    artifact = output / NAME
    with artifact.open("r+b") as target:
        target.seek(8197)
        modified = bytes([target.read(1)[0] ^ 1])
        target.seek(8197)
        target.write(modified)
    with pytest.raises(ValueError, match="Exact catalog-matched S21 Immersion"):
        verify_amlogic_stock_recovery(output, product.TARGET, expected_release=product.RELEASE)
    assert (output / RECEIPT).read_bytes() == receipt
    with artifact.open("rb") as target:
        target.seek(8197)
        assert target.read(1) == modified


def test_cli_inspection_uses_the_registered_board_and_release(capsys):
    parser = argparse.ArgumentParser()
    amlogic_route.register(parser.add_subparsers())
    args = parser.parse_args(["amlogic-route", "--inspect-source", str(STOCK), "--expect-stock-board", product.TARGET])
    args.output_format = "json"
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["stock_board_target"] == product.TARGET
    assert result["stock_firmware_date"] == product.RELEASE
    assert result["status"] == "stock_recovery_artifact_verified"
