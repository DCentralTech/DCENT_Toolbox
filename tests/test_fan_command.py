"""Tests for `dcent fan` CLI structured output and proof scope.

Three subcommands:
- `fan get` — read-only; proof scopes target_observed_fan_status /
  target_unreachable / not_target_contacted.
- `fan set` / `fan auto` — write; proof scopes
  fan_command_acknowledged / fan_command_failed / target_unreachable /
  not_target_contacted.

verification_state is always not_attempted: the live fan RPM is never
read back here, so the command can't promote backend ACK to "fan is
spinning at the requested speed".
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import fan
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.unlocks import fan_controller


class _FakeFanStatus:
    def __init__(
        self,
        ip: str,
        mode: str = "auto",
        fan_speeds_rpm=None,
        fan_percent: int = 0,
        temps=None,
        chip_temps=None,
    ):
        self.ip = ip
        self.mode = mode
        self.fan_speeds_rpm = fan_speeds_rpm or []
        self.fan_percent = fan_percent
        self.temps = temps or []
        self.chip_temps = chip_temps or []

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "mode": self.mode,
            "fan_speeds_rpm": self.fan_speeds_rpm,
            "fan_percent": self.fan_percent,
            "temps_c": self.temps,
            "chip_temps_c": self.chip_temps,
        }


class _FakeFanResult:
    def __init__(self, ip: str, success: bool, message: str):
        self.ip = ip
        self.success = success
        self.message = message
        self.previous = None
        self.current = None

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "success": self.success,
            "message": self.message,
            "previous": None,
            "current": None,
        }


def _get_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _set_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        percent=50,
        force=False,
        dry_run=False,
        # Write-path tests authorise by default; the confirmation gate
        # (added 2026-05-22) is exercised explicitly with yes=False below.
        yes=True,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _auto_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        target_temp=None,
        dry_run=False,
        yes=True,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# fan get
# ---------------------------------------------------------------------------


def test_run_get_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(fan, "get_targets", lambda args: [])

    fan.run_get(_get_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_get_dry_run_does_not_contact_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(fan, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_get(*args, **kwargs):
        raise AssertionError("get_fan_status must not run during --dry-run")

    monkeypatch.setattr(fan, "detect_firmware", fail_detect)
    monkeypatch.setattr(fan, "get_fan_status", fail_get)

    fan.run_get(_get_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["fan_get_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["success"] is True
    assert "stateful" in row["detail"]


def test_run_get_status_read_emits_fan_status_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_get(miner, password=None):
        return _FakeFanStatus(
            "192.168.1.10",
            mode="auto",
            fan_speeds_rpm=[3500, 3600],
            fan_percent=70,
            temps=[55.0, 60.0],
        )

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "get_fan_status", fake_get)

    fan.run_get(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["fan_get_state"] == "status_read"
    assert row["proof_scope"] == "target_observed_fan_status"
    assert row["mode"] == "auto"
    assert row["fan_percent"] == 70
    assert row["fan_count"] == 2
    assert row["max_temp_c"] == 60.0
    assert "status" in row
    assert row["status"]["mode"] == "auto"


def test_run_get_target_unreachable_emits_failure_row(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_get(miner, password=None):
        raise RuntimeError("SSH timeout")

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "get_fan_status", fake_get)

    fan.run_get(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["fan_get_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "SSH timeout" in row["detail"]
    assert "status" not in row


def test_run_get_csv_mode(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_get(miner, password=None):
        return _FakeFanStatus("192.168.1.10", mode="manual", fan_percent=80, temps=[65.0])

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "get_fan_status", fake_get)

    fan.run_get(_get_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["proof_scope"] == "target_observed_fan_status"
    assert row["mode"] == "manual"
    assert row["fan_percent"] == "80"


# ---------------------------------------------------------------------------
# fan set
# ---------------------------------------------------------------------------


def test_run_set_dry_run_does_not_contact_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(fan, "get_targets", lambda args: miners)

    async def fail_set(*args, **kwargs):
        raise AssertionError("set_fan_speed must not run during --dry-run")

    monkeypatch.setattr(fan, "set_fan_speed", fail_set)

    fan.run_set(_set_args(dry_run=True, percent=80, force=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["fan_write_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["operation"] == "set"
    assert row["requested_percent"] == 80
    assert "with --force" in row["detail"]
    assert "live fan RPM is not read back" in row["detail"]


def test_run_set_acknowledged_emits_command_acknowledged_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_set(miner, percent, password=None, force=False):
        return _FakeFanResult("192.168.1.10", True, "fan set ok")

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "set_fan_speed", fake_set)

    fan.run_set(_set_args(percent=70))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["fan_write_state"] == "command_acknowledged"
    assert row["proof_scope"] == "fan_command_acknowledged"
    assert row["operation"] == "set"
    assert row["requested_percent"] == 70
    # verification_state always not_attempted — fan RPM not read back.
    assert row["verification_state"] == "not_attempted"
    # Honest detail.
    assert "Backend acknowledged" in row["detail"]


def test_run_set_rejected_emits_command_failed_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_set(miner, percent, password=None, force=False):
        return _FakeFanResult("192.168.1.10", False, "percent below safety floor")

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "set_fan_speed", fake_set)

    fan.run_set(_set_args(percent=10))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["fan_write_state"] == "command_failed"
    assert row["proof_scope"] == "fan_command_failed"


def test_run_set_target_unreachable_emits_target_unreachable(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        raise RuntimeError("conn refused")

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)

    fan.run_set(_set_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["fan_write_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "conn refused" in row["detail"]


def test_dcentos_fan_set_refuses_before_ssh(monkeypatch):
    miner = Miner(ip="203.0.113.25", firmware=FirmwareType.DCENTOS)

    async def fail_ssh(*args, **kwargs):
        raise AssertionError("DCENT_OS fan set must refuse before SSH")

    monkeypatch.setattr(fan_controller, "ssh_command", fail_ssh)

    result = asyncio.run(fan_controller.set_fan_speed(miner, 50))

    assert result.success is False
    assert "Generic fan writes are refused" in result.message
    assert "fan-only diagnostic" in result.message


def test_dcentos_fan_auto_refuses_before_ssh(monkeypatch):
    miner = Miner(ip="203.0.113.25", firmware=FirmwareType.DCENTOS)

    async def fail_ssh(*args, **kwargs):
        raise AssertionError("DCENT_OS fan auto must refuse before SSH")

    monkeypatch.setattr(fan_controller, "ssh_command", fail_ssh)

    result = asyncio.run(fan_controller.set_fan_auto(miner))

    assert result.success is False
    assert "Generic fan writes are refused" in result.message
    assert "fan-control UIO" in result.message


# ---------------------------------------------------------------------------
# fan auto
# ---------------------------------------------------------------------------


def test_run_auto_dry_run_with_target_temp(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(fan, "get_targets", lambda args: miners)

    async def fail_auto(*args, **kwargs):
        raise AssertionError("set_fan_auto must not run during --dry-run")

    monkeypatch.setattr(fan, "set_fan_auto", fail_auto)

    fan.run_auto(_auto_args(dry_run=True, target_temp=70))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["fan_write_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["operation"] == "auto"
    assert row["target_temp_c"] == 70
    assert "target_temp=70C" in row["detail"]


def test_run_auto_acknowledged_emits_command_acknowledged_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_auto(miner, password=None, target_temp=None):
        return _FakeFanResult("192.168.1.10", True, "auto restored")

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "set_fan_auto", fake_auto)

    fan.run_auto(_auto_args(target_temp=65))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["fan_write_state"] == "command_acknowledged"
    assert row["proof_scope"] == "fan_command_acknowledged"
    assert row["operation"] == "auto"
    assert row["target_temp_c"] == 65
    assert row["verification_state"] == "not_attempted"


def test_run_auto_csv_mode(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fan, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_auto(miner, password=None, target_temp=None):
        return _FakeFanResult("192.168.1.10", True, "auto ok")

    monkeypatch.setattr(fan, "detect_firmware", fake_detect)
    monkeypatch.setattr(fan, "set_fan_auto", fake_auto)

    fan.run_auto(_auto_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["fan_write_state"] == "command_acknowledged"
    assert row["proof_scope"] == "fan_command_acknowledged"
    assert row["operation"] == "auto"
    assert row["verification_state"] == "not_attempted"


# ── confirmation-gate regression pins (2026-05-22) ──────────────────────────
# `fan set` / `fan auto` write a live fan PWM. The gate must fail closed:
# without --yes a JSON/CSV caller gets `confirmation_required` and NO write,
# mirroring the canonical flash/install gate.

def test_run_set_without_yes_json_emits_confirmation_required_no_write(
    capsys, monkeypatch
):
    called = {"set": False}

    async def _should_not_run(*a, **k):
        called["set"] = True
        raise AssertionError("set_fan_speed must not be called without --yes")

    monkeypatch.setattr(fan_controller, "set_fan_speed", _should_not_run)
    monkeypatch.setattr(fan, "set_fan_speed", _should_not_run, raising=False)

    fan.run_set(_set_args(yes=False, output_format="json", percent=70))

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["fan_write_state"] == "confirmation_required"
    assert row["proof_scope"] == "confirmation_required"
    assert row["proof_ladder_state"] == "confirmation_required"
    assert called["set"] is False


def test_run_auto_without_yes_csv_emits_confirmation_required_no_write(
    capsys, monkeypatch
):
    async def _should_not_run(*a, **k):
        raise AssertionError("set_fan_auto must not be called without --yes")

    monkeypatch.setattr(fan_controller, "set_fan_auto", _should_not_run)
    monkeypatch.setattr(fan, "set_fan_auto", _should_not_run, raising=False)

    fan.run_auto(_auto_args(yes=False, output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    assert parsed[0]["fan_write_state"] == "confirmation_required"
    assert parsed[0]["operation"] == "auto"
