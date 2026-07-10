"""Tests for `dcent fingerprint` CLI structured output and proof scope.

Read-only command — same shape as audit. Distinguishes:
- target_observed_identified — board recognized.
- target_observed_unidentified — completed but board_type=unknown.
- target_unreachable — exception.
- not_target_contacted — dry-run.

The applicable exploit list is REFERENCE data for the board type — not
proof any exploit will succeed on this specific unit. The detail strings
include this caveat so automation cannot promote `target_observed_identified`
to "this miner can be exploited via X".
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import fingerprint
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


class _FakeBoardType:
    def __init__(self, value: str):
        self.value = value


class _FakeFeasibility:
    def __init__(self, value: str):
        self.value = value


class _FakeExploit:
    def __init__(self, name: str, method: str, feasibility: str):
        self.name = name
        self.method = method
        self.feasibility = _FakeFeasibility(feasibility)
        self.notes = ""


class _FakeFingerprint:
    def __init__(
        self,
        ip: str,
        board_type: str = "zynq",
        board_variant: str = "C55",
        soc: str = "Zynq-7010",
        architecture: str = "armv7l",
        miner_model: str = "S9",
        kernel: str = "3.14.0-xilinx",
        memory_mb: int = 256,
        storage_type: str = "nand",
        boot_source: str = "nand",
        efuse_status: str = "unprogrammed",
        exploits: list[_FakeExploit] | None = None,
        feasibility: str = "easy",
    ):
        self.ip = ip
        self.board_type = _FakeBoardType(board_type)
        self.board_variant = board_variant
        self.soc = soc
        self.cpu_info = ""
        self.architecture = architecture
        self.kernel = kernel
        self.boot_source = boot_source
        self.efuse_status = efuse_status
        self.memory_mb = memory_mb
        self.storage_type = storage_type
        self.miner_model = miner_model
        self.exploits = exploits or []
        self._feasibility = _FakeFeasibility(feasibility)

    @property
    def feasibility(self):
        return self._feasibility

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "board_type": self.board_type.value,
            "board_variant": self.board_variant,
            "soc": self.soc,
            "architecture": self.architecture,
            "kernel": self.kernel,
            "miner_model": self.miner_model,
            "exploits": [
                {"name": e.name, "method": e.method, "feasibility": e.feasibility.value, "notes": ""}
                for e in self.exploits
            ],
            "overall_feasibility": self.feasibility.value,
        }


def _fp_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_proof_scope_target_observed_identified_for_known_board():
    fp = _FakeFingerprint("192.168.1.10", board_type="zynq")
    assert fingerprint._proof_scope_from_report(fp) == "target_observed_identified"
    assert fingerprint._fingerprint_state_from_report(fp) == "identified"


def test_proof_scope_target_observed_unidentified_for_unknown_board():
    fp = _FakeFingerprint("192.168.1.10", board_type="unknown", board_variant="")
    assert fingerprint._proof_scope_from_report(fp) == "target_observed_unidentified"
    assert fingerprint._fingerprint_state_from_report(fp) == "unidentified"


def test_proof_scope_target_unreachable_for_none_report():
    assert fingerprint._proof_scope_from_report(None) == "target_unreachable"
    assert fingerprint._fingerprint_state_from_report(None) == "failed"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [])

    fingerprint.run(_fp_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_fp(*args, **kwargs):
        raise AssertionError("fingerprint_board must not run during --dry-run")

    monkeypatch.setattr(fingerprint, "detect_firmware", fail_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fail_fp)

    fingerprint.run(_fp_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["fingerprint_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["board_type"] == ""
        assert row["board_variant"] == ""
        assert row["exploits_count"] == 0
        assert row["success"] is True
        # Caveat that exploit list is reference data, not proof.
        assert "applicable exploit list is reference data" in row["detail"]


def test_run_identified_board_emits_target_observed_identified_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_fp(miner, password=None):
        return _FakeFingerprint(
            miner.ip,
            board_type="zynq",
            board_variant="C55",
            soc="Zynq-7010",
            miner_model="S9",
            exploits=[
                _FakeExploit("CGI overwrite", "POST upload", "easy"),
                _FakeExploit("ping injection", "POST CGI", "moderate"),
            ],
            feasibility="easy",
        )

    monkeypatch.setattr(fingerprint, "detect_firmware", fake_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fake_fp)

    fingerprint.run(_fp_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["fingerprint_state"] == "identified"
    assert row["proof_scope"] == "target_observed_identified"
    assert row["board_type"] == "zynq"
    assert row["board_variant"] == "C55"
    assert row["soc"] == "Zynq-7010"
    assert row["miner_model"] == "S9"
    assert row["overall_feasibility"] == "easy"
    assert row["exploits_count"] == 2
    # Detail must call out that exploit list is reference data, not proof.
    assert "reference data" in row["detail"] or "Caveat" in row["detail"]
    assert "report" in row
    assert len(row["report"]["exploits"]) == 2


def test_run_unknown_board_emits_target_observed_unidentified_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_fp(miner, password=None):
        return _FakeFingerprint(
            miner.ip,
            board_type="unknown",
            board_variant="",
            soc="",
            miner_model="",
            exploits=[],
            feasibility="blocked",
        )

    monkeypatch.setattr(fingerprint, "detect_firmware", fake_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fake_fp)

    fingerprint.run(_fp_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True  # the op completed
    assert row["fingerprint_state"] == "unidentified"
    assert row["proof_scope"] == "target_observed_unidentified"
    assert row["board_type"] == "unknown"
    assert row["board_variant"] == ""
    assert row["exploits_count"] == 0
    assert "not recognized" in row["detail"]


def test_run_target_unreachable_emits_failure_row(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_fp(miner, password=None):
        raise RuntimeError("SSH timeout")

    monkeypatch.setattr(fingerprint, "detect_firmware", fake_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fake_fp)

    fingerprint.run(_fp_args())

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["fingerprint_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "SSH timeout" in row["detail"]
    assert row["board_type"] == ""
    assert "report" not in row


def test_run_csv_mode_emits_csv_with_first_class_columns(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_fp(miner, password=None):
        return _FakeFingerprint(
            miner.ip,
            board_type="amlogic",
            board_variant="C76",
            soc="A113D",
            architecture="aarch64",
            miner_model="S19j Pro",
            exploits=[_FakeExploit("rootfs window write", "NAND mtd5", "moderate")],
            feasibility="moderate",
        )

    monkeypatch.setattr(fingerprint, "detect_firmware", fake_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fake_fp)

    fingerprint.run(_fp_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["fingerprint_state"] == "identified"
    assert row["proof_scope"] == "target_observed_identified"
    assert row["board_type"] == "amlogic"
    assert row["board_variant"] == "C76"
    assert row["soc"] == "A113D"
    assert row["architecture"] == "aarch64"
    assert row["miner_model"] == "S19j Pro"
    assert row["overall_feasibility"] == "moderate"
    assert row["exploits_count"] == "1"


def test_run_table_mode_keeps_legacy_panel_output(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(fingerprint, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_fp(miner, password=None):
        return _FakeFingerprint(
            miner.ip,
            board_type="zynq",
            board_variant="C55",
            soc="Zynq-7010",
            miner_model="S9",
            exploits=[_FakeExploit("CGI overwrite", "POST upload", "easy")],
            feasibility="easy",
        )

    monkeypatch.setattr(fingerprint, "detect_firmware", fake_detect)
    monkeypatch.setattr(fingerprint, "fingerprint_board", fake_fp)

    fingerprint.run(_fp_args(output_format="table"))

    out = capsys.readouterr().out
    assert "Control Board Fingerprint" in out
    assert "C55" in out
    assert "EASY" in out
    # Table output also surfaces the proof scope summary.
    assert "target_observed_identified" in out
