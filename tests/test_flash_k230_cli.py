# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CLI tests for the K230 flash path (``dcent flash --k230``).

Offline: dry-run / confirmation / rejection paths never touch a device; the
device paths monkeypatch ``_k230_open_first`` with a KBurnMockDevice-backed
transport. Pins the proof-ladder rows and the probe-only safety boundary.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import flash as flash_cmd
from dcent_toolbox.core.kdimg import KdimgPartSpec, build_kdimg
from dcent_toolbox.transport.k230_kburn import K230Kburn, KBurnMockDevice


def _kdimg_file(tmp_path: Path) -> Path:
    parts = [
        KdimgPartSpec(
            name="boot_ubi",
            data=b"BOOT" * 512,
            nand_offset=0x00100000,
            part_size=0x00400000,
            erase_size=0x00400000,
        ),
        KdimgPartSpec(
            name="rootfs_ubi",
            data=b"ROOT" * 2048,
            nand_offset=0x00800000,
            part_size=0x04000000,
            erase_size=0x04000000,
        ),
    ]
    path = tmp_path / "DCENT_Nano3s.kdimg"
    path.write_bytes(build_kdimg(parts).data)
    return path


def _k230_args(firmware: Path | None, **overrides) -> argparse.Namespace:
    base = dict(
        firmware=str(firmware) if firmware else None,
        output_format="json",
        yes=False,
        dry_run=True,
        serial=None,
        list_ports=False,
        k230="nano3s",
        k230_list=False,
        k230_probe_only=False,
        k230_loader=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _run_rows(args: argparse.Namespace, dry_run: bool) -> dict:
    flash_cmd._k230_flash(flash_cmd.Console(), args, args.k230, fmt="json", dry_run=dry_run)
    return None  # rows parsed by the caller via capsys


def _last_row(capsys) -> dict:
    return json.loads(capsys.readouterr().out)["results"][0]


# --------------------------------------------------------------- local-only


def test_dry_run_verifies_and_reports_local_artifact_only(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    args = _k230_args(fw, dry_run=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is True
    assert row["operation"] == "k230_usb"
    assert row["image_type"] == "kdimg"
    assert row["flash_state"] == flash_cmd.FLASH_STATE_DRY_RUN_READY
    assert row["proof_ladder_state"] == flash_cmd.FLASH_STATE_DRY_RUN_READY
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_LOCAL_ARTIFACT_ONLY
    assert row["transfer_state"] == flash_cmd.TRANSFER_STATE_NOT_STARTED
    assert "no device contacted" in row["detail"]


def test_missing_firmware_fails_without_device(tmp_path, capsys):
    args = _k230_args(None)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "--firmware/-f" in row["detail"]


def test_missing_file_fails(tmp_path, capsys):
    args = _k230_args(tmp_path / "nope.kdimg")
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "not found" in row["detail"]


def test_tampered_kdimg_is_rejected_before_device_contact(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    blob = bytearray(fw.read_bytes())
    blob[0x40] ^= 0xFF  # corrupt inside the header (CRC-guarded region)
    fw.write_bytes(bytes(blob))
    args = _k230_args(fw)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "kdimg rejected" in row["detail"]
    assert row["flash_state"] == flash_cmd.FLASH_STATE_FAILED


def test_no_yes_stops_at_confirmation_required(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    args = _k230_args(fw, dry_run=False, yes=False)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert row["flash_state"] == flash_cmd.FLASH_STATE_CONFIRMATION_REQUIRED
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_NOT_TARGET_CONTACTED
    assert row["confirmation_state"] == flash_cmd.CONFIRMATION_STATE_REQUIRED


def test_unknown_model_rejected(tmp_path, capsys):
    fw = _kdimg_file(tmp_path)
    args = _k230_args(fw)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "s9", fmt="json", dry_run=True)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "unknown K230 model" in row["detail"]


# ------------------------------------------------------------- device paths


def _mock_transport(monkeypatch, mode: str = "loader", **kwargs):
    dev = KBurnMockDevice(mode=mode, **kwargs)
    tp = K230Kburn(dev=dev)
    tp.open()
    monkeypatch.setattr(flash_cmd, "_k230_open_first", lambda: tp)
    return tp, dev


def test_probe_only_is_read_only(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    tp, dev = _mock_transport(monkeypatch)
    args = _k230_args(fw, dry_run=False, k230_probe_only=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is True
    assert "mode=loader" in row["detail"]
    assert "capacity=0x10000000" in row["detail"]  # mock 256 MiB
    # Read-only: nothing was erased or written.
    assert dev.erases == []
    assert dev.nand_writes == []


def test_probe_only_never_flashes_even_with_yes(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    tp, dev = _mock_transport(monkeypatch)
    args = _k230_args(fw, dry_run=False, k230_probe_only=True, yes=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert "read-only probe" in row["detail"]
    assert dev.erases == []
    assert dev.nand_writes == []


def test_full_flash_with_yes_earns_upload_accepted(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    tp, dev = _mock_transport(monkeypatch)
    args = _k230_args(fw, dry_run=False, yes=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is True
    assert row["flash_state"] == flash_cmd.FLASH_STATE_COMPLETED
    assert row["transfer_state"] == flash_cmd.TRANSFER_STATE_UPLOADED
    assert row["proof_ladder_state"] == flash_cmd.PROOF_LADDER_UPLOAD_ACCEPTED
    assert row["proof_scope"] == flash_cmd.PROOF_SCOPE_IMAGE_WRITTEN_ONLY
    assert row["confirmation_state"] == flash_cmd.CONFIRMATION_STATE_ACKNOWLEDGED_YES
    # The device got the full erase + write + reboot sequence.
    assert len(dev.erases) == 3  # boot_ubi + rootfs_ubi + data fallback
    assert len(dev.nand_writes) == 2
    assert dev.reboot_mark == 0x52626F74
    assert "boot proof pending" in row["detail"]


def test_brom_device_requires_loader_file(tmp_path, capsys, monkeypatch):
    fw = _kdimg_file(tmp_path)
    _mock_transport(monkeypatch, mode="brom")
    # No --k230-loader and no bundled loader on disk.
    monkeypatch.setattr(flash_cmd, "find_loader_file", lambda *a, **k: None)
    args = _k230_args(fw, dry_run=False, yes=True)
    flash_cmd._k230_flash(flash_cmd.Console(), args, "nano3s", fmt="json", dry_run=False)
    row = _last_row(capsys)
    assert row["success"] is False
    assert "loader" in row["detail"]


def test_k230_list_without_pyusb_prints_guidance(capsys, monkeypatch):
    if flash_cmd.k230_kburn.HAVE_PYUSB:
        pytest.skip("pyusb installed in this environment")
    monkeypatch.setattr(
        flash_cmd.k230_kburn, "list_devices", lambda: []
    )
    flash_cmd._k230_list(flash_cmd.Console(), fmt="table")
    out = capsys.readouterr().out
    assert "pip install 'dcent-toolbox[k230]'" in out
