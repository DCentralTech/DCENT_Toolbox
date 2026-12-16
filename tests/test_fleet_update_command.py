"""Tests for `dcent fleet update` CLI structured output and confirmation gate.

Same shape as the loop-5/6/7/8 fixes for reboot/execute/unlock/pools:
- helper-level proof scope mapping for ota_upload_accepted vs ota_upload_failed
  vs not_target_contacted, with verification_state always not_attempted,
- empty/missing-firmware top-level error in structured form,
- dry-run no-contact guarantee,
- no-blocking-input regression in JSON mode,
- success/failure paths,
- table-mode legacy preservation,
- CSV emission.

Honest contract: ota_update returning True is `ota_upload_accepted` — the image
landed on the device, but post-OTA reboot / expected version / rollback /
accepted-share proof remain unproven.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from types import SimpleNamespace
from typing import Any

import pytest

from dcent_toolbox.cli.commands import fleet


@pytest.fixture(autouse=True)
def _verified_esp_artifact(monkeypatch):
    """Keep command-state tests focused; signature failures have own test."""

    monkeypatch.setattr(
        fleet,
        "validate_dcentaxe_esp_flash",
        lambda *args, **kwargs: SimpleNamespace(
            ok=True,
            detail="verified signed update artifact",
            manifest_verified=True,
            manifest=SimpleNamespace(
                board_target="bitaxe-gamma",
                update_payload={"sha256": "0" * 64},
            ),
        ),
    )


# ---------------------------------------------------------------------------
# Helper-level coverage
# ---------------------------------------------------------------------------


def test_fleet_update_row_ota_accepted_uses_upload_accepted_proof_scope():
    row = fleet._fleet_update_row(
        ip="192.168.1.10",
        hostname="bitaxe-1",
        success=True,
        fleet_update_state=fleet.FLEET_UPDATE_STATE_OTA_UPLOAD_ACCEPTED,
        proof_scope=fleet.FLEET_UPDATE_PROOF_OTA_UPLOAD_ACCEPTED,
        confirmation_state=fleet.FLEET_UPDATE_CONFIRMATION_ACKNOWLEDGED_YES,
        old_version="2.3.0",
        detail="OTA upload accepted. Image landed; reboot/version/rollback require follow-up verification.",
    )

    assert row["success"] is True
    assert row["fleet_update_state"] == "ota_upload_accepted"
    assert row["proof_ladder_state"] == "ota_upload_accepted"
    assert row["proof_scope"] == "ota_upload_accepted"
    # Always not_attempted — fleet update never probes post-OTA reboot.
    assert row["verification_state"] == "not_attempted"
    assert row["old_version"] == "2.3.0"


def test_fleet_update_row_failure_uses_upload_failed_proof_scope():
    row = fleet._fleet_update_row(
        ip="192.168.1.11",
        hostname="bitaxe-2",
        success=False,
        fleet_update_state=fleet.FLEET_UPDATE_STATE_OTA_FAILED,
        proof_scope=fleet.FLEET_UPDATE_PROOF_OTA_UPLOAD_FAILED,
        confirmation_state=fleet.FLEET_UPDATE_CONFIRMATION_ACKNOWLEDGED_YES,
        old_version="2.3.0",
        detail="HTTP 502",
    )

    assert row["success"] is False
    assert row["fleet_update_state"] == "ota_failed"
    assert row["proof_scope"] == "ota_upload_failed"


# ---------------------------------------------------------------------------
# run_update() coverage
# ---------------------------------------------------------------------------


def _update_args(*, firmware: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        firmware=firmware,
        range="192.168.1.0/24",
        max_concurrent=5,
        filter=None,
        timeout=2.0,
        ota_timeout=120,
        yes=False,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _FakeFleetDevice(ip: str, hostname: str = "", fw_version: str = "1.0.0", model: str = "BitAxe Gamma"):
    """Build a real `FleetDevice` so `build_fleet_table` (table mode) works.

    Tests need the full FleetDevice dataclass shape so the table-mode legacy
    test exercises the existing rich `build_fleet_table` path without crashing
    on missing attributes.
    """
    return fleet.FleetDevice(
        ip=ip,
        hostname=hostname or f"bitaxe-{ip.split('.')[-1]}",
        model=model,
        fw_version=fw_version,
    )


def test_run_update_missing_firmware_emits_structured_top_level_error(capsys, tmp_path, monkeypatch):
    args = _update_args(firmware=str(tmp_path / "missing.bin"))

    fleet.run_update(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert "Firmware file not found" in row["detail"]


def test_run_update_no_devices_found_emits_empty_envelope(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    async def fake_discover(*args, **kwargs):
        return []

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)

    args = _update_args(firmware=str(firmware), yes=True)
    fleet.run_update(args)

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_update_dry_run_emits_dry_run_ready_rows_without_otas(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [
        _FakeFleetDevice("192.168.1.10", "bitaxe-1", fw_version="2.0.0"),
        _FakeFleetDevice("192.168.1.11", "bitaxe-2", fw_version="2.0.0"),
    ]

    async def fake_discover(*args, **kwargs):
        raise AssertionError("dry-run must not discover or contact miners")

    async def fail_ota(*args, **kwargs):
        raise AssertionError("ota_update must not run during --dry-run")

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)
    monkeypatch.setattr(
        "dcent_toolbox.transport.ota.ota_update",
        fail_ota,
    )

    args = _update_args(firmware=str(firmware), dry_run=True)
    fleet.run_update(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    for row in payload["results"]:
        assert row["ip"] == "192.168.1.0/24"
        assert row["fleet_update_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["confirmation_state"] == "not_required_dry_run"
        assert row["verification_state"] == "not_attempted"
        assert row["old_version"] == ""
        assert row["success"] is True


def test_run_update_missing_yes_in_json_mode_does_not_block_on_input(capsys, tmp_path, monkeypatch):
    """The previous code called blocking `input()` even in JSON/CSV mode."""
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [_FakeFleetDevice("192.168.1.10")]

    async def fake_discover(*args, **kwargs):
        raise AssertionError("confirmation refusal must happen before discovery")

    def fail_input(*args, **kwargs):
        raise AssertionError("input() must not block in structured output modes")

    async def fail_ota(*args, **kwargs):
        raise AssertionError("ota_update must not run before confirmation")

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)
    monkeypatch.setattr("builtins.input", fail_input)
    monkeypatch.setattr("dcent_toolbox.transport.ota.ota_update", fail_ota)

    args = _update_args(firmware=str(firmware), yes=False)
    fleet.run_update(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["ip"] == "192.168.1.0/24"
    assert row["fleet_update_state"] == "confirmation_required"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["confirmation_state"] == "required"
    assert row["success"] is False
    assert "--yes" in row["detail"]


def test_run_update_refuses_unverified_artifact_before_discovery(
    capsys, tmp_path, monkeypatch
):
    firmware = tmp_path / "offline-analysis-renamed.bin"
    firmware.write_bytes(b"not a signed ESP update")

    monkeypatch.setattr(
        fleet,
        "validate_dcentaxe_esp_flash",
        lambda *args, **kwargs: SimpleNamespace(
            ok=False,
            detail="companion signed manifest missing",
            manifest_verified=False,
        ),
    )

    async def forbidden_discover(*args, **kwargs):
        raise AssertionError("invalid artifact must be refused before discovery")

    monkeypatch.setattr(fleet, "discover_fleet", forbidden_discover)

    fleet.run_update(_update_args(firmware=str(firmware), yes=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["proof_scope"] == "not_target_contacted"
    assert "refused before discovery" in row["detail"]


def test_run_update_success_path_emits_ota_upload_accepted_rows(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [_FakeFleetDevice("192.168.1.10", fw_version="2.3.0")]

    async def fake_discover(*args, **kwargs):
        return devices

    ota_calls: list[str] = []

    async def fake_ota(ip, fw_path, timeout=120):
        ota_calls.append(ip)
        return True, "Upload accepted"

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)
    monkeypatch.setattr("dcent_toolbox.transport.ota.ota_update", fake_ota)

    args = _update_args(firmware=str(firmware), yes=True)
    fleet.run_update(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert ota_calls == ["192.168.1.10"]
    row = payload["results"][0]
    assert row["success"] is True
    assert row["fleet_update_state"] == "ota_upload_accepted"
    assert row["proof_scope"] == "ota_upload_accepted"
    assert row["confirmation_state"] == "acknowledged_yes"
    assert row["old_version"] == "2.3.0"
    # Honest detail — image landed, post-OTA verification unproven.
    assert "Image landed" in row["detail"]
    assert "follow-up verification" in row["detail"]


def test_run_update_failure_paths_distinguish_exception_from_false_return(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [
        _FakeFleetDevice("192.168.1.10"),
        _FakeFleetDevice("192.168.1.11"),
    ]

    async def fake_discover(*args, **kwargs):
        return devices

    async def fake_ota(ip, fw_path, timeout=120):
        if ip == "192.168.1.10":
            raise RuntimeError("HTTP 502 Bad Gateway")
        return False, "OTA rejected"

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)
    monkeypatch.setattr("dcent_toolbox.transport.ota.ota_update", fake_ota)

    args = _update_args(firmware=str(firmware), yes=True)
    fleet.run_update(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    by_ip = {row["ip"]: row for row in payload["results"]}

    raised = by_ip["192.168.1.10"]
    assert raised["success"] is False
    assert raised["fleet_update_state"] == "ota_failed"
    assert raised["proof_scope"] == "ota_upload_failed"
    assert "502" in raised["detail"]

    rejected = by_ip["192.168.1.11"]
    assert rejected["success"] is False
    assert rejected["fleet_update_state"] == "ota_failed"
    assert rejected["proof_scope"] == "ota_upload_failed"


def test_run_update_filter_no_matches_emits_empty_envelope(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [_FakeFleetDevice("192.168.1.10", "bitaxe-gamma")]

    async def fake_discover(*args, **kwargs):
        return devices

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)

    args = _update_args(firmware=str(firmware), filter="nonexistent_pattern", yes=True)
    fleet.run_update(args)

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_update_csv_mode_emits_csv_with_header_and_data_row(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [_FakeFleetDevice("192.168.1.10", "bitaxe-1", fw_version="2.0.0")]

    async def fake_discover(*args, **kwargs):
        return devices

    async def fake_ota(ip, fw_path, timeout=120):
        return True, "Upload accepted"

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)
    monkeypatch.setattr("dcent_toolbox.transport.ota.ota_update", fake_ota)

    args = _update_args(firmware=str(firmware), yes=True, output_format="csv")
    fleet.run_update(args)

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["hostname"] == "bitaxe-1"
    assert row["fleet_update_state"] == "ota_upload_accepted"
    assert row["proof_scope"] == "ota_upload_accepted"
    assert row["old_version"] == "2.0.0"


def test_run_update_table_mode_keeps_legacy_console_input(capsys, tmp_path, monkeypatch):
    firmware = tmp_path / "fw.bin"
    firmware.write_bytes(b"\xE9" + b"\x00" * 4095)

    devices = [_FakeFleetDevice("192.168.1.10")]

    async def fake_discover(*args, **kwargs):
        return devices

    async def fail_ota(*args, **kwargs):
        raise AssertionError("declined confirmation must abort before ota_update")

    captured: list[str] = []

    def fake_input(prompt=""):
        captured.append(prompt)
        return "n"

    monkeypatch.setattr(fleet, "discover_fleet", fake_discover)
    monkeypatch.setattr("dcent_toolbox.transport.ota.ota_update", fail_ota)
    monkeypatch.setattr("builtins.input", fake_input)

    args = _update_args(firmware=str(firmware), yes=False, output_format="table")
    fleet.run_update(args)

    assert captured  # input() WAS called for human user
    out = capsys.readouterr().out
    assert "Cancelled" in out
