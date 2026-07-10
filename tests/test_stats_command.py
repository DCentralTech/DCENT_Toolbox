"""Tests for `dcent stats` one-shot CLI structured output and proof scope.

`stats` has TWO modes:
- One-shot (default) — single read; structured output supported.
- `--live` — interactive dashboard; structured output not applicable.

These tests cover the one-shot mode only.

Honest distinctions:
- target_observed_stats — backend returned data; metrics extracted.
- target_unreachable — HTTP fetch failed (data is None).

The previous code printed `console.print(f"[red]Could not connect...")`
even in JSON / CSV mode — the rewrite emits a structured row with
target_unreachable so automation gets a parseable signal.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import stats


def _stats_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        ip="192.168.1.10",
        live=False,
        interval=1.0,
        no_sats=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


_FAKE_BITAXE_DATA = {
    "hashRate": 4500.0,  # MH/s
    "temp": 58.5,
    "vrTemp": 60.0,
    "sharesAccepted": 100,
    "sharesRejected": 2,
    "bestDiff": 12345.0,
    "power": 12.5,
    "fanrpm": 6500,
    "fanspeed": 80,
    "frequency": 575,
    "coreVoltageActual": 1100,
    "ASICModel": "BM1366",
    "version": "v2.4.0",
    "hostname": "axe-living-room",
    "uptimeSeconds": 3600,
    "_pool_url": "stratum+tcp://public-pool.io",
    "_pool_port": "21496",
    "_pool_worker": "bc1qworker",
}


def test_run_target_unreachable_emits_structured_row(capsys, monkeypatch):
    async def fake_fetch_bitaxe(ip):
        return None  # connection failed

    async def fake_fetch_net(*args, **kwargs):
        return 0.0

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fake_fetch_net)

    stats.run(_stats_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["stats_state"] == "target_unreachable"
    assert result["proof_scope"] == "target_unreachable"
    assert "Could not connect" in result["detail"]
    # No raw payload on unreachable.
    assert "raw" not in result


def test_run_stats_observed_emits_first_class_metrics(capsys, monkeypatch):
    async def fake_fetch_bitaxe(ip):
        return dict(_FAKE_BITAXE_DATA)

    async def fake_fetch_net(*args, **kwargs):
        return 700.0  # EH/s

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fake_fetch_net)

    stats.run(_stats_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["stats_state"] == "stats_observed"
    assert result["proof_scope"] == "target_observed"
    # First-class metrics extracted from the raw payload.
    assert result["hashrate_mhs"] == 4500.0
    assert result["hashrate_ghs"] == 4.5
    assert result["temp_c"] == 58.5
    assert result["vr_temp_c"] == 60.0
    assert result["shares_accepted"] == 100
    assert result["shares_rejected"] == 2
    assert pytest.approx(result["accept_rate_pct"], rel=1e-3) == 100 / 102 * 100
    assert result["power_w"] == 12.5
    assert result["fan_rpm"] == 6500
    assert result["fan_pct"] == 80
    assert result["frequency_mhz"] == 575
    assert result["voltage_mv"] == 1100
    assert result["asic_model"] == "BM1366"
    assert result["firmware_version"] == "v2.4.0"
    assert result["hostname"] == "axe-living-room"
    assert result["pool_url"] == "stratum+tcp://public-pool.io"
    assert result["pool_worker"] == "bc1qworker"
    assert result["uptime_seconds"] == 3600
    # Sats estimate present (network_hr > 0).
    assert result["sats_per_day"] > 0
    assert result["network_hashrate_ehs"] == 700.0
    # Caveat in detail.
    assert "moment of read" in result["detail"]
    # Raw payload preserved under nested `raw`.
    assert "raw" in result
    assert result["raw"]["ASICModel"] == "BM1366"


def test_run_no_sats_skips_sats_estimate(capsys, monkeypatch):
    async def fake_fetch_bitaxe(ip):
        return dict(_FAKE_BITAXE_DATA)

    async def fail_fetch_net(*args, **kwargs):
        raise AssertionError("network fetch must not run with --no-sats")

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fail_fetch_net)

    stats.run(_stats_args(no_sats=True))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    # No sats estimate when --no-sats — the field is 0.0.
    assert result["sats_per_day"] == 0.0
    assert result["network_hashrate_ehs"] == 0.0


def test_run_csv_mode_emits_csv_with_first_class_metrics(capsys, monkeypatch):
    async def fake_fetch_bitaxe(ip):
        return dict(_FAKE_BITAXE_DATA)

    async def fake_fetch_net(*args, **kwargs):
        return 700.0

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fake_fetch_net)

    stats.run(_stats_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["stats_state"] == "stats_observed"
    assert row["proof_scope"] == "target_observed"
    assert row["asic_model"] == "BM1366"
    assert row["firmware_version"] == "v2.4.0"
    assert row["pool_url"] == "stratum+tcp://public-pool.io"
    assert row["pool_worker"] == "bc1qworker"


def test_run_csv_unreachable_still_emits_csv_row(capsys, monkeypatch):
    """Even when target unreachable, CSV must produce a header + one
    row so automation can iterate cleanly. Empty fields, not silence.
    """
    async def fake_fetch_bitaxe(ip):
        return None

    async def fake_fetch_net(*args, **kwargs):
        return 0.0

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fake_fetch_net)

    stats.run(_stats_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["stats_state"] == "target_unreachable"
    assert row["proof_scope"] == "target_unreachable"
    assert row["hashrate_ghs"] == ""  # not faked


def test_run_table_mode_keeps_legacy_table(capsys, monkeypatch):
    async def fake_fetch_bitaxe(ip):
        return dict(_FAKE_BITAXE_DATA)

    async def fake_fetch_net(*args, **kwargs):
        return 700.0

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fake_fetch_net)

    stats.run(_stats_args(output_format="table"))

    out = capsys.readouterr().out
    assert "BitAxe Stats" in out
    assert "192.168.1.10" in out


def test_run_table_mode_unreachable_says_could_not_connect(capsys, monkeypatch):
    async def fake_fetch_bitaxe(ip):
        return None

    async def fake_fetch_net(*args, **kwargs):
        return 0.0

    monkeypatch.setattr(stats, "_fetch_bitaxe_data", fake_fetch_bitaxe)
    monkeypatch.setattr(stats, "_fetch_network_hashrate", fake_fetch_net)

    stats.run(_stats_args(output_format="table"))

    out = capsys.readouterr().out
    assert "Could not connect" in out
