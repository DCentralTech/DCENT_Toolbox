# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for `dcent fleet status` structured output + the shared roll-up.

Covers the fleet-operator/observability hardening:

* C1 — ``fleet status --json/--csv`` emits a valid empty envelope on an
  empty network (was: human Rich text, breaking scripted pollers).
* C2 — :func:`fleet_aggregate` is the single roll-up source; the JSON
  top-level exposes power / rejected / reject-rate / J-TH so a machine
  consumer needn't re-sum the device array.
* C3 — fleet Avg Temperature excludes ``temp == 0`` (non-reporting) units
  so the aggregate can't contradict the table's ``-`` cells.
"""

from __future__ import annotations

import argparse
import csv
import io
import json

import pytest
from rich.console import Console

from dcent_toolbox.cli.commands import fleet
from dcent_toolbox.cli.commands.fleet import (
    FleetDevice,
    build_summary_panel,
    fleet_aggregate,
    format_fleet_json,
    run_status,
)


def _args(**kw) -> argparse.Namespace:
    ns = argparse.Namespace()
    defaults = dict(
        range="192.168.1.0/24",
        sort="hashrate",
        watch=False,
        interval=10,
        timeout=2.0,
        concurrency=50,
        output_format="table",
    )
    defaults.update(kw)
    for k, v in defaults.items():
        setattr(ns, k, v)
    return ns


def _patch_empty_network(monkeypatch) -> None:
    async def _empty(*_a, **_k):
        return []

    monkeypatch.setattr(fleet, "discover_fleet", _empty)


# ---------------------------------------------------------------------------
# C1 — empty-network structured envelope
# ---------------------------------------------------------------------------


class TestC1EmptyEnvelope:
    def test_json_empty_network_is_parseable(self, monkeypatch, capsys) -> None:
        _patch_empty_network(monkeypatch)
        run_status(_args(output_format="json"))
        out = capsys.readouterr().out
        data = json.loads(out)  # must not raise
        assert data["device_count"] == 0
        assert data["devices"] == []
        assert data["total_hashrate_ghs"] == 0

    def test_csv_empty_network_is_header_only(self, monkeypatch, capsys) -> None:
        _patch_empty_network(monkeypatch)
        run_status(_args(output_format="csv"))
        out = capsys.readouterr().out
        reader = csv.DictReader(io.StringIO(out))
        rows = list(reader)
        assert rows == []  # zero data rows
        assert reader.fieldnames  # header present
        assert "hashrate_ghs" in reader.fieldnames

    def test_table_empty_network_still_prints_human_hint(
        self, monkeypatch, capsys
    ) -> None:
        _patch_empty_network(monkeypatch)
        run_status(_args(output_format="table"))
        out = capsys.readouterr().out
        assert "devices found" in out


# ---------------------------------------------------------------------------
# C2 — fleet_aggregate roll-up + JSON exposure
# ---------------------------------------------------------------------------


class TestC2FleetAggregate:
    def test_aggregate_matches_hand_computed(self) -> None:
        devs = [
            FleetDevice(ip="1", hashrate_ghs=1000.0, power_w=100.0,
                        shares_accepted=90, shares_rejected=10, temp=60.0),
            FleetDevice(ip="2", hashrate_ghs=2000.0, power_w=200.0,
                        shares_accepted=80, shares_rejected=20, temp=70.0),
            FleetDevice(ip="3", hashrate_ghs=1000.0, power_w=100.0,
                        shares_accepted=50, shares_rejected=0, temp=65.0),
        ]
        agg = fleet_aggregate(devs)
        assert agg["device_count"] == 3
        assert agg["total_hashrate_ghs"] == 4000.0
        assert agg["total_power_w"] == 400.0
        assert agg["total_shares_accepted"] == 220
        assert agg["total_shares_rejected"] == 30
        # reject rate = 30 / 250 * 100 = 12.0
        assert agg["reject_rate_pct"] == pytest.approx(12.0)
        # efficiency = total_power / (total_hr / 1000) = 400 / 4 = 100 J/TH
        assert agg["efficiency_jth"] == pytest.approx(100.0)

    def test_aggregate_zero_inputs_never_divide(self) -> None:
        agg = fleet_aggregate([])
        assert agg["device_count"] == 0
        assert agg["reject_rate_pct"] == 0.0
        assert agg["efficiency_jth"] == 0.0
        assert agg["avg_temp"] == 0.0
        assert agg["temp_reporting_count"] == 0

    def test_efficiency_zero_when_no_power(self) -> None:
        devs = [FleetDevice(ip="1", hashrate_ghs=1000.0, power_w=0.0)]
        agg = fleet_aggregate(devs)
        assert agg["efficiency_jth"] == 0.0

    def test_json_exposes_rollup_fields(self) -> None:
        devs = [
            FleetDevice(ip="1", hashrate_ghs=1000.0, power_w=100.0,
                        shares_accepted=90, shares_rejected=10, temp=60.0),
            FleetDevice(ip="2", hashrate_ghs=3000.0, power_w=300.0,
                        shares_accepted=80, shares_rejected=20, temp=70.0),
        ]
        data = json.loads(format_fleet_json(devs))
        assert data["total_power_w"] == 400.0
        assert data["total_shares_rejected"] == 30
        # 30 / 200 * 100 = 15.0
        assert data["reject_rate_pct"] == pytest.approx(15.0)
        # 400 / (4000 / 1000) = 100 J/TH
        assert data["efficiency_jth"] == pytest.approx(100.0)
        # Backward-compatible keys still present.
        assert data["total_hashrate_ghs"] == 4000.0
        assert data["total_shares_accepted"] == 170


# ---------------------------------------------------------------------------
# C3 — Avg Temperature excludes non-reporting (temp == 0) units
# ---------------------------------------------------------------------------


class TestC3AvgTempExcludesZero:
    def test_avg_temp_excludes_zero(self) -> None:
        devs = [
            FleetDevice(ip="1", temp=60.0),
            FleetDevice(ip="2", temp=70.0),
            FleetDevice(ip="3", temp=0.0),
            FleetDevice(ip="4", temp=0.0),
        ]
        agg = fleet_aggregate(devs)
        # NOT 32.5 (which is sum/len over ALL four).
        assert agg["avg_temp"] == 65.0
        assert agg["temp_reporting_count"] == 2
        assert agg["device_count"] == 4

    def test_summary_panel_labels_reporting_count(self) -> None:
        devs = [
            FleetDevice(ip="1", temp=60.0),
            FleetDevice(ip="2", temp=70.0),
            FleetDevice(ip="3", temp=0.0),
            FleetDevice(ip="4", temp=0.0),
        ]
        panel = build_summary_panel(devs)
        con = Console(width=100, no_color=True)
        with con.capture() as cap:
            con.print(panel)
        text = cap.get()
        assert "65.0C" in text
        assert "2/4 reporting" in text

    def test_summary_panel_empty_fleet_is_safe(self) -> None:
        panel = build_summary_panel([])
        con = Console(width=100, no_color=True)
        with con.capture() as cap:
            con.print(panel)
        text = cap.get()
        assert "0/0 reporting" in text
