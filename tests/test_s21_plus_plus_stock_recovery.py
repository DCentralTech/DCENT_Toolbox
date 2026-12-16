# SPDX-License-Identifier: GPL-3.0-only
"""Exercise exact S21++ recovery custody with the genuine held manufacturer file."""
from pathlib import Path
import shutil
import sys

import pytest

from dcent_toolbox.core import s21_plus_plus_stock as product
from dcent_toolbox.core.s23_stock_recovery import (
    RECEIPT,
    inspect_amlogic_stock_recovery_source,
    prepare_amlogic_stock_recovery,
    verify_amlogic_stock_recovery,
)

ROOT = Path(__file__).resolve().parents[3]
NAME = "FR-1.6(260630-S21++).bmu"
STOCK = ROOT / "research/firmware-archive/acquisition-20260915/s21pp" / NAME
SIBLINGS = ROOT / "Latest Bitmain FW"

pytestmark = [
    pytest.mark.skipif(not STOCK.is_file(), reason="exact held S21++ file is unavailable"),
    pytest.mark.skipif(not sys.platform.startswith("linux"), reason="anchored-file backend is Linux"),
]


def test_readonly_and_fresh_stage_bind_exact_bytes(tmp_path):
    output = tmp_path / "kit"
    inspection = inspect_amlogic_stock_recovery_source(STOCK, product.TARGET, product.RELEASE)
    planning = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, dry_run=True, expected_release=product.RELEASE,
    )
    assert inspection["status"] == planning["status"] == "stock_recovery_artifact_verified"
    assert planning["stock_subtype"] == "AMLCtrl_A3HB707XX"
    assert planning["stock_firmware_date"] == "20260630"
    assert planning["stock_artifact"] == {
        "name": NAME,
        "bytes": 17071104,
        "sha256": "c0ab12a69d15de5cc4f1743d6aca946806f0a209e88ca660954e0440d02abfeb",
    }
    assert planning["embedded_master_signature_verified"]
    assert planning["embedded_component_signature_verified"]
    assert planning["stock_issuer_signature_verified"] is True
    assert planning["matched_issuer_key_id"] == "bitmain-bbctrl-20210622"
    for capability in ("device_admission_verified", "sd_boot_verified",
                       "first_install_authorized", "recovery_authorized", "persistent_update_authorized"):
        assert planning[capability] is False
    assert not output.exists()
    staged = prepare_amlogic_stock_recovery(STOCK, product.TARGET, output, expected_release=product.RELEASE)
    assert staged["status"] == "stock_recovery_artifact_prepared"
    assert (output / NAME).read_bytes() == STOCK.read_bytes()
    confirmed = verify_amlogic_stock_recovery(output, product.TARGET, expected_release=product.RELEASE)
    assert confirmed["status"] == "stock_recovery_kit_verified"
    assert confirmed["full_output_readback"]


def test_resume_keeps_the_prefix_inode_and_completed_kit(tmp_path):
    output = tmp_path / "kit"
    output.mkdir(mode=0o700)
    artifact = output / NAME
    with STOCK.open("rb") as original:
        prefix = original.read(8197)
    artifact.write_bytes(prefix)
    artifact.chmod(0o600)
    original_inode = artifact.stat().st_ino
    stage = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, resume=True, expected_release=product.RELEASE,
    )
    assert stage["retained_prefix_bytes"] == {NAME: len(prefix)}
    assert artifact.stat().st_ino == original_inode
    before = {item.name: (item.stat().st_ino, item.stat().st_mtime_ns) for item in output.iterdir()}
    repeat = prepare_amlogic_stock_recovery(
        STOCK, product.TARGET, output, resume=True, expected_release=product.RELEASE,
    )
    assert repeat["already_complete"]
    assert before == {item.name: (item.stat().st_ino, item.stat().st_mtime_ns) for item in output.iterdir()}


@pytest.mark.parametrize("release", [None, "20260814"])
def test_other_release_never_creates_output(tmp_path, release):
    output = tmp_path / "uncreated"
    with pytest.raises(ValueError, match="S21\\+\\+ requires --expect-stock-release 20260630"):
        prepare_amlogic_stock_recovery(STOCK, product.TARGET, output, expected_release=release)
    assert not output.exists()


@pytest.mark.parametrize("other", ["FR-1.15(250422-S21+).bmu", "FR-1.79(260630-S21-Pro+).bmu"])
def test_genuine_sibling_named_as_plus_plus_cannot_stage(tmp_path, other):
    actual = SIBLINGS / other
    if not actual.is_file():
        pytest.skip("genuine sibling control unavailable")
    candidate = tmp_path / NAME
    shutil.copyfile(actual, candidate)
    output = tmp_path / "uncreated"
    with pytest.raises(ValueError, match="Exact catalog-matched S21"):
        prepare_amlogic_stock_recovery(candidate, product.TARGET, output, expected_release=product.RELEASE)
    assert not output.exists()


def test_readback_preserves_modified_artifact_without_restoring_it(tmp_path):
    output = tmp_path / "kit"
    prepare_amlogic_stock_recovery(STOCK, product.TARGET, output, expected_release=product.RELEASE)
    receipt = (output / RECEIPT).read_bytes()
    artifact = output / NAME
    with artifact.open("r+b") as handle:
        handle.seek(8197)
        old = handle.read(1)
        changed = bytes([old[0] ^ 1])
        handle.seek(8197)
        handle.write(changed)
    with pytest.raises(ValueError, match="Exact catalog-matched S21"):
        verify_amlogic_stock_recovery(output, product.TARGET, expected_release=product.RELEASE)
    assert (output / RECEIPT).read_bytes() == receipt
    with artifact.open("rb") as handle:
        handle.seek(8197)
        assert handle.read(1) == changed
