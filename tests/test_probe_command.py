"""Tests for `dcent probe` CLI structured output and proof scope.

Read-only deep probe over VNish + optional deep-diag. Honest distinctions:
- target_observed_vnish_data — VNish target probed (eeprom + config data
  collected; optionally with deep_diag).
- target_observed_deep_diag_only — `--deep-diag` ran but the target is
  not VNish (no VNish payload, just deep_diag results).
- target_observed_non_vnish — target firmware identified, not VNish, and
  --deep-diag not requested (only firmware noted).
- target_unreachable — exception during the probe.
- not_target_contacted — `--dry-run`.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import probe
from dcent_toolbox.core.miner import FirmwareType, Miner


class _FakeVnishResult:
    def __init__(self, eeproms: int, configs: int):
        self._eeproms = eeproms
        self._configs = configs

    def to_dict(self) -> dict:
        return {
            "eeprom_data": [{"slot": i} for i in range(self._eeproms)],
            "config_files": [f"cfg-{i}.toml" for i in range(self._configs)],
        }


class _FakeDeepDiag:
    def __init__(self, health: int):
        self._health = health

    def to_dict(self) -> dict:
        return {"health_score": self._health}


def _probe_args(tmp_path, **overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        output_dir=str(tmp_path / "probes"),
        deep_diag=False,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(probe, "get_targets", lambda args: [])

    probe.run(_probe_args(tmp_path))

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, tmp_path, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(probe, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_probe(*args, **kwargs):
        raise AssertionError("probe_vnish must not run during --dry-run")

    async def fail_diag(*args, **kwargs):
        raise AssertionError("deep_diag must not run during --dry-run")

    monkeypatch.setattr(probe, "detect_firmware", fail_detect)
    monkeypatch.setattr(probe, "probe_vnish", fail_probe)
    monkeypatch.setattr(probe, "run_deep_diagnostics", fail_diag)

    probe.run(_probe_args(tmp_path, dry_run=True, deep_diag=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["probe_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["success"] is True
    assert row["vnish_eeprom_count"] == 0
    assert row["output_file"] == ""
    # Detail mentions deep_diag (since --deep-diag was passed) and the caveat.
    assert "deep_diag" in row["detail"]
    assert "moment of read" in row["detail"]
    # Dry-run row must NOT carry a probe_data payload.
    assert "probe_data" not in row
    # Output dir must NOT be created during dry-run.
    assert not (tmp_path / "probes").exists()


def test_run_vnish_target_collects_vnish_data_only_without_deep_diag(capsys, tmp_path, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.VNISH

    async def fake_probe(miner, password=None):
        return _FakeVnishResult(eeproms=3, configs=4)

    async def fail_diag(*args, **kwargs):
        raise AssertionError("deep_diag must not run without --deep-diag")

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)
    monkeypatch.setattr(probe, "probe_vnish", fake_probe)
    monkeypatch.setattr(probe, "run_deep_diagnostics", fail_diag)

    probe.run(_probe_args(tmp_path))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["probe_state"] == "vnish_data_collected"
    assert row["proof_scope"] == "target_observed_vnish_data"
    assert row["firmware"] == "vnish"
    assert row["vnish_eeprom_count"] == 3
    assert row["vnish_config_count"] == 4
    assert row["deep_diag_health_score"] == ""  # not run
    assert row["output_file"].endswith("probe_192_168_1_10.json")
    assert "probe_data" in row
    assert "vnish" in row["probe_data"]
    # File was actually written.
    assert (tmp_path / "probes" / "probe_192_168_1_10.json").exists()


def test_run_vnish_target_with_deep_diag_collects_both(capsys, tmp_path, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.VNISH

    async def fake_probe(miner, password=None):
        return _FakeVnishResult(eeproms=3, configs=2)

    async def fake_diag(miner, password=None):
        return _FakeDeepDiag(health=87)

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)
    monkeypatch.setattr(probe, "probe_vnish", fake_probe)
    monkeypatch.setattr(probe, "run_deep_diagnostics", fake_diag)

    probe.run(_probe_args(tmp_path, deep_diag=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["probe_state"] == "vnish_data_collected"
    assert row["proof_scope"] == "target_observed_vnish_data"
    assert row["vnish_eeprom_count"] == 3
    assert row["vnish_config_count"] == 2
    assert row["deep_diag_health_score"] == 87
    assert "deep_diag" in row["probe_data"]


def test_run_non_vnish_without_deep_diag_emits_non_vnish_proof_scope(capsys, tmp_path, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.STOCK_BITMAIN

    async def fail_probe(*args, **kwargs):
        raise AssertionError("probe_vnish must not run for non-VNish targets")

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)
    monkeypatch.setattr(probe, "probe_vnish", fail_probe)

    probe.run(_probe_args(tmp_path))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["probe_state"] == "non_vnish_firmware"
    assert row["proof_scope"] == "target_observed_non_vnish"
    assert row["firmware"] == "stock"
    assert row["vnish_eeprom_count"] == 0
    assert row["vnish_config_count"] == 0
    assert row["deep_diag_health_score"] == ""
    # Empty probe file is still written so the path under output_file is real.
    assert (tmp_path / "probes" / "probe_192_168_1_10.json").exists()


def test_run_non_vnish_with_deep_diag_emits_deep_diag_only_proof_scope(capsys, tmp_path, monkeypatch):
    """A non-VNish target with --deep-diag must NOT be promoted to
    `target_observed_vnish_data`. Distinct proof_scope keeps automation
    honest about what data was actually collected.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS

    async def fail_probe(*args, **kwargs):
        raise AssertionError("probe_vnish must not run for non-VNish targets")

    async def fake_diag(miner, password=None):
        return _FakeDeepDiag(health=92)

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)
    monkeypatch.setattr(probe, "probe_vnish", fail_probe)
    monkeypatch.setattr(probe, "run_deep_diagnostics", fake_diag)

    probe.run(_probe_args(tmp_path, deep_diag=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["probe_state"] == "deep_diag_only"
    assert row["proof_scope"] == "target_observed_deep_diag_only"
    assert row["firmware"] == "braiinsos"
    assert row["vnish_eeprom_count"] == 0
    assert row["deep_diag_health_score"] == 92
    assert "deep_diag" in row["probe_data"]
    assert "vnish" not in row["probe_data"]


def test_run_target_unreachable_emits_failure_row_without_probe_data(capsys, tmp_path, monkeypatch):
    """Probe exception must NOT silently drop the target. Failed rows
    must NOT carry a `probe_data` payload — partial / stale data isn't
    surfaced as if it were real.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        raise RuntimeError("HTTP timeout")

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)

    probe.run(_probe_args(tmp_path))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["probe_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "HTTP timeout" in row["detail"]
    assert "probe_data" not in row
    assert row["output_file"] == ""


def test_run_csv_mode_emits_csv_with_first_class_columns(capsys, tmp_path, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(probe, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.VNISH

    async def fake_probe(miner, password=None):
        return _FakeVnishResult(eeproms=2, configs=1)

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)
    monkeypatch.setattr(probe, "probe_vnish", fake_probe)

    probe.run(_probe_args(tmp_path, output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["probe_state"] == "vnish_data_collected"
    assert row["proof_scope"] == "target_observed_vnish_data"
    assert row["firmware"] == "vnish"
    assert row["vnish_eeprom_count"] == "2"
    assert row["vnish_config_count"] == "1"
    assert row["output_file"].endswith("probe_192_168_1_10.json")


def test_run_mixed_results_emit_distinct_proof_scopes_in_csv(capsys, tmp_path, monkeypatch):
    """One VNish target, one non-VNish, one failed — three distinct
    proof_scope values in a single CSV emission.
    """
    miners = [
        Miner(ip="192.168.1.10"),
        Miner(ip="192.168.1.11"),
        Miner(ip="192.168.1.12"),
    ]
    monkeypatch.setattr(probe, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        if miner.ip == "192.168.1.10":
            miner.firmware = FirmwareType.VNISH
        elif miner.ip == "192.168.1.11":
            miner.firmware = FirmwareType.STOCK_BITMAIN
        else:
            raise RuntimeError("conn refused")

    async def fake_probe(miner, password=None):
        return _FakeVnishResult(eeproms=1, configs=1)

    monkeypatch.setattr(probe, "detect_firmware", fake_detect)
    monkeypatch.setattr(probe, "probe_vnish", fake_probe)

    probe.run(_probe_args(tmp_path, output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 3
    by_ip = {row["ip"]: row for row in parsed}
    assert by_ip["192.168.1.10"]["proof_scope"] == "target_observed_vnish_data"
    assert by_ip["192.168.1.11"]["proof_scope"] == "target_observed_non_vnish"
    assert by_ip["192.168.1.12"]["proof_scope"] == "target_unreachable"
