"""Tests for `dcent eeprom` CLI structured output and proof scope.

The live command reports the scope of each observation:
- target_observed_eeprom_headers — at least one complete header from a qualified slot.
- target_header_checks_omitted — no complete header available.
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


def test_saved_page_verifies_without_resolving_targets(tmp_path, monkeypatch, capsys):
    page = tmp_path / "format1.bin"
    page.write_bytes(b"\x01A3HB70501".ljust(256, b"\0"))
    monkeypatch.setattr(eeprom, "get_targets", lambda _: pytest.fail("target discovery"))
    parser = argparse.ArgumentParser()
    eeprom.register(parser.add_subparsers(required=True))
    args = parser.parse_args(["eeprom", "--file", str(page)])
    args.output_format = "json"

    args.func(args)

    report = json.loads(capsys.readouterr().out)
    assert report["board_name"] == "A3HB70501"
    assert report["device_io"] is False
    assert report["authenticated"] is False
    assert report["admission_authority"] is False


def test_saved_page_with_live_target_is_rejected(tmp_path):
    parser = argparse.ArgumentParser()
    eeprom.register(parser.add_subparsers(required=True))
    with pytest.raises(SystemExit) as error:
        parser.parse_args(["eeprom", "192.0.2.10", "--file", str(tmp_path / "page.bin")])
    assert error.value.code == 2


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
    assert "qualified bus" in row["detail"] and "32 bytes" in row["detail"]
    assert "No SSH commands" in row["detail"] and "all 4 keys" not in row["detail"]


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
        return "\n "  # no topology receipt

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)
    monkeypatch.setattr(eeprom, "ssh_command", fake_ssh)
    monkeypatch.setattr(eeprom, "get_credentials", lambda firmware, password=None: [("root", "root")])

    eeprom.run(_eeprom_args(bus=0))  # restrict to bus 0 to keep test fast

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["eeprom_state"] == "headers_unavailable"
    assert row["proof_scope"] == "target_header_checks_omitted"
    assert row["ssh_status"] == "ok"
    assert "no topology receipt" in row["detail"] and row["eeproms"] == []


def test_run_decoded_emits_target_observed_eeproms_decoded_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(eeprom, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.ports_open = [22]
        return None

    async def fake_ssh(ip, user, pwd, cmd, timeout=5.0):
        if cmd == "echo OK":
            return "OK"
        header = " ".join(f"{n:02x}" for n in range(32))
        return "HARDWARE_PROFILE=s19j-zynq\n" + "\n".join(
            f"EEPROM_PROBE={addr}={header}\nEEPROM_BUS={addr}=0\nEEPROM_STATUS={addr}=complete"
            for addr in ("0x50", "0x51", "0x52")
        ) + "\nHEADER_DONE"

    monkeypatch.setattr(eeprom, "detect_firmware", fake_detect)
    monkeypatch.setattr(eeprom, "ssh_command", fake_ssh)
    monkeypatch.setattr(eeprom, "get_credentials", lambda firmware, password=None: [("root", "root")])

    eeprom.run(_eeprom_args(bus=0))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["eeprom_state"] == "headers_observed"
    assert row["proof_scope"] == "target_observed_eeprom_headers"
    # All three qualified slots supplied a complete header on bus 0.
    assert row["eeproms_count"] == 3
    assert row["ssh_status"] == "ok"
    # Honest caveat in detail.
    assert "does not guarantee" in row["detail"]
    # Full eeproms list is in the envelope.
    assert "eeproms" in row
    assert len(row["eeproms"]) == 3
    assert row["eeproms"][0]["bus"] == 0
    assert row["eeproms"][0]["addr"] == "0x50"
    assert [h["addr"] for h in row["eeproms"]] == ["0x50", "0x51", "0x52"]
    assert all(bytes.fromhex(h["header"]) == bytes(range(32)) for h in row["eeproms"])
    assert all("score" not in h and "factory" not in h for h in row["eeproms"])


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
