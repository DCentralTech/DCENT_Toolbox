"""Tests for `dcent detect` CLI structured output and proof scope.

Read-only firmware fingerprinting. Honest distinctions:
- target_observed_firmware_detected — fingerprinting matched (firmware
  != UNKNOWN).
- target_observed_firmware_unknown — fingerprinting completed but no
  signature matched (target reachable, firmware not in the documented
  list).
- target_unreachable — exception during the probe.
- not_target_contacted — `--dry-run`.

The previous JSON output emitted a bare array with no per-row success
field — automation could not distinguish "detected stock" from "detected
nothing because the probe failed". The fix wraps results in a
`{"results": [...]}` envelope and only attaches the full miner payload
when the probe actually completed.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import detect
from dcent_toolbox.core.miner import FirmwareType, Miner


def _detect_args(**overrides: Any) -> argparse.Namespace:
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


def test_detect_row_firmware_detected_uses_firmware_detected_proof_scope():
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.STOCK_BITMAIN
    miner.model = "Antminer S19"
    row = detect._detect_row(
        miner=miner,
        success=True,
        detect_state=detect.DETECT_STATE_FIRMWARE_DETECTED,
        proof_scope=detect.DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_DETECTED,
        detail="Firmware identified as stock.",
    )
    assert row["detect_state"] == "firmware_detected"
    assert row["proof_ladder_state"] == "firmware_detected"
    assert row["proof_scope"] == "target_observed_firmware_detected"
    assert row["firmware"] == "stock"
    assert row["model"] == "Antminer S19"


def test_detect_row_firmware_unknown_uses_firmware_unknown_proof_scope():
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.UNKNOWN
    row = detect._detect_row(
        miner=miner,
        success=False,
        detect_state=detect.DETECT_STATE_FIRMWARE_UNKNOWN,
        proof_scope=detect.DETECT_PROOF_TARGET_OBSERVED_FIRMWARE_UNKNOWN,
        detail="No signature matched.",
    )
    assert row["detect_state"] == "firmware_unknown"
    assert row["proof_scope"] == "target_observed_firmware_unknown"
    assert row["firmware"] == "unknown"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(detect, "get_targets", lambda args: [])

    detect.run(_detect_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(detect, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(detect, "detect_firmware", fail_detect)

    detect.run(_detect_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["detect_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["success"] is True
        # Caveat about install/unlock/revert changing the answer.
        assert "re-detect" in row["detail"]
        # Dry-run row must NOT carry a `miner` payload — nothing was probed.
        assert "miner" not in row


def test_run_dry_run_capabilities_attaches_incomplete_profile(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(detect, "get_targets", lambda args: miners)

    detect.run(_detect_args(dry_run=True, capabilities=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["detect_state"] == "dry_run_ready"
    assert "capability" in row
    assert row["capability"]["status"] == "incomplete"
    assert row["capability"]["identity"]["board_target"] == ""


def test_run_firmware_detected_emits_detected_proof_scope_with_full_miner(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(detect, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.BRAIINSOS
        miner.model = "Antminer S19"
        miner.firmware_version = "22.08.1"

    monkeypatch.setattr(detect, "detect_firmware", fake_detect)

    detect.run(_detect_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["detect_state"] == "firmware_detected"
    assert row["proof_scope"] == "target_observed_firmware_detected"
    assert row["firmware"] == "braiinsos"
    assert row["firmware_version"] == "22.08.1"
    assert row["model"] == "Antminer S19"
    assert "Caveat" in row["detail"]
    # Full miner payload attached because detection completed.
    assert "miner" in row
    assert row["miner"]["ip"] == "192.168.1.10"


def test_run_firmware_unknown_emits_firmware_unknown_proof_scope(capsys, monkeypatch):
    """Probe completed but no signature matched — DISTINCT from a probe
    that raised an exception. Automation must be able to tell the
    difference between "we looked and saw nothing recognizable" and "we
    couldn't look at all".
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(detect, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.UNKNOWN

    monkeypatch.setattr(detect, "detect_firmware", fake_detect)

    detect.run(_detect_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    # Not "success" in the strict sense — but distinct from a probe failure.
    assert row["success"] is False
    assert row["detect_state"] == "firmware_unknown"
    assert row["proof_scope"] == "target_observed_firmware_unknown"
    assert row["firmware"] == "unknown"
    # Even the unknown path attaches the miner payload — platform metadata
    # (ports_open, board hints) is still meaningful.
    assert "miner" in row
    assert "no firmware signature matched" in row["detail"]


def test_run_target_unreachable_emits_failure_row_without_miner_payload(capsys, monkeypatch):
    """Probe exception must NOT silently drop the target. Same regression
    class as the audit / clean / harden / fingerprint / eeprom /
    password / info fixes from previous waves.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(detect, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        raise RuntimeError("network teardown")

    monkeypatch.setattr(detect, "detect_firmware", fake_detect)

    detect.run(_detect_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["detect_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "network teardown" in row["detail"]
    # No `miner` field on a probe failure — partial / stale data isn't
    # surfaced as if it were live.
    assert "miner" not in row


def test_run_csv_mode_emits_csv_with_proof_scope_column(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(detect, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.VNISH
        miner.model = "Antminer S19j Pro"

    monkeypatch.setattr(detect, "detect_firmware", fake_detect)

    detect.run(_detect_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["detect_state"] == "firmware_detected"
    assert row["proof_scope"] == "target_observed_firmware_detected"
    assert row["firmware"] == "vnish"
    assert row["model"] == "Antminer S19j Pro"


def test_run_table_mode_keeps_legacy_table_output(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(detect, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        miner.firmware = FirmwareType.STOCK_BITMAIN
        miner.model = "Antminer S19"

    monkeypatch.setattr(detect, "detect_firmware", fake_detect)

    detect.run(_detect_args(output_format="table"))

    out = capsys.readouterr().out
    assert "192.168.1.10" in out
    # Existing format_detect_table output preserved.
    assert "Detected Miners" in out


def test_run_mixed_results_csv_distinguishes_three_outcomes(capsys, monkeypatch):
    """Mixed batch covering all three observable outcomes:
    detected / unknown / failed. CSV must emit one row per target with
    distinct proof_scope values so automation can filter by outcome.
    """
    miners = [
        Miner(ip="192.168.1.10"),
        Miner(ip="192.168.1.11"),
        Miner(ip="192.168.1.12"),
    ]
    monkeypatch.setattr(detect, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        if miner.ip == "192.168.1.10":
            miner.firmware = FirmwareType.STOCK_BITMAIN
        elif miner.ip == "192.168.1.11":
            miner.firmware = FirmwareType.UNKNOWN
        else:
            raise RuntimeError("HTTP 502")

    monkeypatch.setattr(detect, "detect_firmware", fake_detect)

    detect.run(_detect_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 3
    by_ip = {row["ip"]: row for row in parsed}
    assert by_ip["192.168.1.10"]["detect_state"] == "firmware_detected"
    assert by_ip["192.168.1.10"]["proof_scope"] == "target_observed_firmware_detected"
    assert by_ip["192.168.1.11"]["detect_state"] == "firmware_unknown"
    assert by_ip["192.168.1.11"]["proof_scope"] == "target_observed_firmware_unknown"
    assert by_ip["192.168.1.12"]["detect_state"] == "failed"
    assert by_ip["192.168.1.12"]["proof_scope"] == "target_unreachable"
