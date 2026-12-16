# SPDX-License-Identifier: GPL-3.0-only

from pathlib import Path
import os

import pytest

from dcent_toolbox.core import cv1835_bcb100_variant_evidence as held
from dcent_toolbox.core import cv1835_emmc_recovery_inputs as inputs


REPO_ROOT = Path(os.environ.get("DCENT_TEST_HELD_ROOT", Path(__file__).resolve().parents[3]))


def stock_source(target):
    profile, = (row for row in held._RECOVERY_PROFILES if row.evidence_id == inputs._STOCK_TARGET_IDS[target])
    return REPO_ROOT / profile.relative_path


@pytest.mark.parametrize("target", inputs.SUPPORTED_TARGETS)
def test_exact_stock_archive_maps_only_the_three_partition_roles(target):
    report = inputs.process_stock_emmc_inputs(target, stock_source(target), "inspect")
    assert report["receipt"]["board_target"] == target
    assert not report["install_authorized"] and report["device_contact"] == "none"
    assert not report["output_readback_matches"] and report["directory"] is None
    assert [(row["partition"], row["start_lba"]) for row in report["receipt"]["partitions"]] == [
        ("p1", 8192), ("p3", 43008), ("p4", 108544),
    ]
    assert all(row["container"]["bytes"] == row["payload"]["bytes"] + 128 for row in report["receipt"]["partitions"])


def test_stock_emmc_prepare_resume_and_verify_exact_prefix(tmp_path):
    tmp_path.chmod(0o700)
    target = "cv1835-s19kpro"
    source = stock_source(target)
    directory = tmp_path / "stock"
    report = inputs.process_stock_emmc_inputs(target, source, "prepare", directory)
    receipt = directory / inputs.RECEIPT
    original = receipt.read_bytes()
    assert report["output_readback_matches"]
    assert {part.name for part in directory.iterdir()} == {
        inputs.RECEIPT, "p1-kernel.bin", "p3-minerfs.bin", "p4-sig.bin", "boot.emmc", "minerfs.gz", "sig.bin",
    }
    for part in report["receipt"]["partitions"]:
        wrapper = directory / part["container"]["filename"]
        decoded = directory / part["payload"]["filename"]
        assert decoded.read_bytes() == wrapper.read_bytes()[128:]
    keep = directory / "p1-kernel.bin"
    inode = keep.stat().st_ino
    with keep.open("r+b") as stream:
        stream.truncate(4097)
    with pytest.raises(ValueError, match="differ"):
        inputs.process_stock_emmc_inputs(target, source, "verify", directory)
    resumed = inputs.process_stock_emmc_inputs(target, source, "resume", directory)
    assert resumed["retained_prefix_bytes"][keep.name] == 4097
    assert keep.stat().st_ino == inode and receipt.read_bytes() == original
    assert inputs.process_stock_emmc_inputs(target, source, "verify", directory)["output_readback_matches"]


def test_stock_emmc_refuses_crossed_archive_and_altered_verified_bytes(tmp_path):
    tmp_path.chmod(0o700)
    target = "cv1835-s19kpro"
    directory = tmp_path / "stock"
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        inputs.process_stock_emmc_inputs(target, stock_source("cv1835-s19xp"), "prepare", directory)
    assert not directory.exists()
    source = stock_source(target)
    inputs.process_stock_emmc_inputs(target, source, "prepare", directory)
    part = directory / "p4-sig.bin"
    with part.open("r+b") as stream:
        original = stream.read(1)[0]
        stream.seek(0)
        stream.write(bytes([original ^ 1]))
    changed = part.read_bytes()
    for action in ("verify", "resume"):
        with pytest.raises(ValueError, match="differ"):
            inputs.process_stock_emmc_inputs(target, source, action, directory)
        assert part.read_bytes() == changed
