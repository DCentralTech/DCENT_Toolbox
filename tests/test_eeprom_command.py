"""Tests for `dcent eeprom` CLI structured output and proof scope.

Read-only EEPROM probe with multiple observable outcomes:
- target_observed_eeproms_decoded — at least one EEPROM decoded.
- target_observed_no_eeproms — SSH ok but scan empty.
- target_unreachable_ssh_auth_failed — credentials cycle exhausted.
- target_unreachable_ssh_unavailable — SSH transport not available.
- target_unreachable — exception during op.
- not_target_contacted — `--dry-run/--plan` only.

Honest contract: a high `score` indicates the decoded record looks
plausible, but does NOT guarantee the factory data is current. Old
EEPROMs may decrypt with stale keys to plausible-but-stale values.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import eeprom
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


class _FakeBoard:
    def __init__(self, name: str = "BHB42071", serial: str = "ABC123"):
        self.board_name = name
        self.board_serial = serial
        self.chip_die = "BM1397"
        self.chip_marking = "BM1397AB"
        self.chip_tech = "12nm"
        self.chip_bin = 1
        self.pcb_version = 4
        self.bom_version = 2
        self.factory_job = "FJ-2024-001"
        self.pt1_result = "PASS"
        self.pt1_count = 76


class _FakeFactory:
    def __init__(self):
        self.voltage_v = 13.2
        self.voltage_cv = 1320
        self.frequency_mhz = 525
        self.nonce_rate = 100
        self.pcb_temp_in = 25
        self.pcb_temp_out = 28
        self.pt2_result = "PASS"
        self.pt2_count = 152


class _FakeEEPROMData:
    """Minimal EEPROMData-shaped object for unit tests."""

    def __init__(self, score: int = 95, method: str = "xxtea_v1"):
        self.board = _FakeBoard()
        self.factory = _FakeFactory()
        self.method = method
        self.score = score

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "score": self.score,
            "board": {
                "name": self.board.board_name,
                "serial": self.board.board_serial,
                "chip_die": self.board.chip_die,
            },
            "factory": {
                "voltage_v": self.factory.voltage_v,
                "frequency_mhz": self.factory.frequency_mhz,
            },
        }


def _eeprom_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        all_keys=False,
        bus=None,
        save=None,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper-level coverage
# ---------------------------------------------------------------------------


def test_eeprom_row_decoded_uses_eeproms_decoded_proof_scope():
    row = eeprom._eeprom_row(
        ip="192.168.1.10",
        success=True,
        eeprom_state=eeprom.EEPROM_STATE_DECODED,
        proof_scope=eeprom.EEPROM_PROOF_TARGET_OBSERVED_EEPROMS_DECODED,
        eeproms_count=3,
        ssh_status="ok",
        detail="Decoded 3 EEPROM(s).",
    )
    assert row["eeprom_state"] == "eeproms_decoded"
    assert row["proof_ladder_state"] == "eeproms_decoded"
    assert row["proof_scope"] == "target_observed_eeproms_decoded"
    assert row["eeproms_count"] == 3
    assert row["ssh_status"] == "ok"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [])

    eeprom.run(_eeprom_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(eeprom, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_ssh(*args, **kwargs):
        raise AssertionError("ssh_command must not run during --dry-run")

    monkeypatch.setattr(eeprom, "detect_firmware", fail_detect)
    monkeypatch.setattr(eeprom, "ssh_command", fail_ssh)

    eeprom.run(_eeprom_args(dry_run=True, all_keys=True, bus=2))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["eeprom_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["eeproms_count"] == 0
    assert row["ssh_status"] == "not_attempted"
    assert row["success"] is True
    assert "bus 2" in row["detail"]
    assert "all 4 keys" in row["detail"]
    assert "does not guarantee" in row["detail"]


def test_run_dry_run_with_default_bus_says_buses_0_to_9(capsys, monkeypatch):
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [Miner(ip="192.168.1.10")])

    eeprom.run(_eeprom_args(dry_run=True))

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert "buses 0-9" in row["detail"]
    assert "fast key set" in row["detail"]


def test_run_ssh_unavailable_emits_target_unreachable_ssh_unavailable(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.ports_open = []  # SSH closed
        return None

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)

    eeprom.run(_eeprom_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["eeprom_state"] == "ssh_unavailable"
    assert row["proof_scope"] == "target_unreachable_ssh_unavailable"
    assert row["ssh_status"] == "unavailable"
    assert "SSH not available" in row["detail"]


def test_run_auth_failed_emits_target_unreachable_ssh_auth_failed(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.ports_open = [22]
        return None

    async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
        return ""  # no auth succeeds

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)
    monkeypatch.setattr(eeprom, "ssh_command", fake_ssh)
    monkeypatch.setattr(eeprom, "get_credentials", lambda firmware, password=None: [
        ("root", "wrong1"), ("admin", "wrong2"),
    ])

    eeprom.run(_eeprom_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["eeprom_state"] == "auth_failed"
    assert row["proof_scope"] == "target_unreachable_ssh_auth_failed"
    assert row["ssh_status"] == "auth_failed"


def test_run_no_eeproms_emits_target_observed_no_eeproms_proof_scope(capsys, monkeypatch):
    """SSH succeeded; auth succeeded; but no EEPROMs decoded on any bus.

    This must be distinct from auth_failed — the target IS reachable, the
    boards are simply not exposing readable EEPROMs to i2cdump.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.ports_open = [22]
        return None

    async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
        # Auth probe succeeds; later i2cdump returns nothing.
        if cmd == "echo OK":
            return "OK"
        return ""  # no EEPROM data

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)
    monkeypatch.setattr(eeprom, "ssh_command", fake_ssh)
    monkeypatch.setattr(eeprom, "get_credentials", lambda firmware, password=None: [("root", "root")])

    eeprom.run(_eeprom_args(bus=0))  # restrict to bus 0 to keep test fast

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["eeprom_state"] == "no_eeproms_found"
    assert row["proof_scope"] == "target_observed_no_eeproms"
    assert row["ssh_status"] == "ok"
    assert "No EEPROM data found" in row["detail"]


def test_run_decoded_emits_target_observed_eeproms_decoded_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.ports_open = [22]
        return None

    async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
        if cmd == "echo OK":
            return "OK"
        # Bus/addr probe — return enough hex to pass the 20-char minimum.
        return (
            "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff "
            "00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff"
        )

    def fake_parse(output: str) -> bytes:
        return bytes(range(64))

    decoded = _FakeEEPROMData(score=95)

    def fake_decrypt(raw: bytes, try_all_keys: bool = False):
        return decoded

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)
    monkeypatch.setattr(eeprom, "ssh_command", fake_ssh)
    monkeypatch.setattr(eeprom, "get_credentials", lambda firmware, password=None: [("root", "root")])
    monkeypatch.setattr(eeprom, "parse_hex_dump", fake_parse)
    monkeypatch.setattr(eeprom, "decrypt_eeprom", fake_decrypt)

    eeprom.run(_eeprom_args(bus=0))  # bus=0 keeps the scan to one bus, three addrs

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["eeprom_state"] == "eeproms_decoded"
    assert row["proof_scope"] == "target_observed_eeproms_decoded"
    # Three addresses scanned on bus 0 — each returns the same fake EEPROM.
    assert row["eeproms_count"] == 3
    assert row["ssh_status"] == "ok"
    # Honest caveat in detail.
    assert "does not guarantee" in row["detail"]
    # Full eeproms list is in the envelope.
    assert "eeproms" in row
    assert len(row["eeproms"]) == 3
    assert row["eeproms"][0]["bus"] == 0
    assert row["eeproms"][0]["addr"] == "0x50"
    assert row["eeproms"][0]["score"] == 95


def test_run_exception_emits_target_unreachable_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        raise RuntimeError("network teardown")

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)

    eeprom.run(_eeprom_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["eeprom_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "network teardown" in row["detail"]
    assert "eeproms" not in row


def test_run_csv_mode_emits_csv_with_first_class_columns(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.ports_open = []
        return None

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)

    eeprom.run(_eeprom_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["eeprom_state"] == "ssh_unavailable"
    assert row["proof_scope"] == "target_unreachable_ssh_unavailable"
    assert row["ssh_status"] == "unavailable"
    assert row["eeproms_count"] == "0"
