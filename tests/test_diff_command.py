"""Tests for `dcent diff` CLI structured output and dual proof scope.

Single-target firmware comparator. Two distinct proof dimensions:
- target_proof_scope (target_observed / target_unreachable / not_target_contacted)
- latest_source / latest_proof_scope (manual+manifest -> local_artifact_only,
  github -> network_observed, unavailable -> local_reference_missing)

States: dry_run_ready / up_to_date / update_available / ahead /
unreachable / comparison_unavailable / unknown.

Critical correctness:
- target_unreachable doesn't lose the latest_source data (still reported).
- Local-source latest carries a "may be stale" caveat in detail.
- comparison_unavailable (got running but no latest) is DISTINCT from
  unreachable (couldn't get running).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import diff


def _diff_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        ip="192.168.1.10",
        latest=None,
        firmware_dir=None,
        changelog_path=None,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_classify_latest_source_manual_is_local_artifact_only():
    assert diff._classify_latest_source("manual", "v0.3.0") == (
        "manual", "local_artifact_only",
    )


def test_classify_latest_source_manifest_is_local_artifact_only():
    assert diff._classify_latest_source("manifest (/some/path)", "v0.3.0") == (
        "manifest", "local_artifact_only",
    )


def test_classify_latest_source_github_is_network_observed():
    assert diff._classify_latest_source("GitHub", "v0.3.0") == (
        "github", "network_observed",
    )


def test_classify_latest_source_unavailable_when_no_value():
    assert diff._classify_latest_source("manual", None) == (
        "unavailable", "local_reference_missing",
    )


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_dry_run_does_not_contact_device_or_network(capsys, monkeypatch):
    async def fail_async(*args, **kwargs):
        raise AssertionError("_diff_async must not run during --dry-run")

    monkeypatch.setattr(diff, "_diff_async", fail_async)

    diff.run(_diff_args(dry_run=True, ip="192.168.1.55"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["diff_state"] == "dry_run_ready"
    assert result["proof_scope"] == "not_target_contacted"
    assert result["ip"] == "192.168.1.55"
    assert result["latest_source"] == "unavailable"
    assert "moment of read" in result["detail"]


def test_run_unreachable_device_emits_target_unreachable(capsys, monkeypatch):
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": None,
            "latest": "v0.3.0",
            "latest_source": "GitHub",
            "status": "unreachable",
            "error": "Could not connect to device at 192.168.1.10",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["diff_state"] == "unreachable"
    assert result["proof_scope"] == "target_unreachable"
    # Even when device is unreachable, latest_source data is preserved.
    assert result["latest"] == "v0.3.0"
    assert result["latest_source"] == "github"
    assert result["latest_proof_scope"] == "network_observed"


def test_run_up_to_date_with_github_emits_target_observed_network_observed(capsys, monkeypatch):
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.3.0",
            "latest": "v0.3.0",
            "latest_source": "GitHub",
            "status": "up_to_date",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["diff_state"] == "up_to_date"
    assert result["proof_scope"] == "target_observed"
    assert result["latest_source"] == "github"
    assert result["latest_proof_scope"] == "network_observed"
    assert result["running"] == "v0.3.0"
    assert result["latest"] == "v0.3.0"


def test_run_update_available_with_manual_latest_carries_stale_caveat(capsys, monkeypatch):
    """Manual / manifest sources carry a 'may be stale' caveat in
    detail because the upstream may have moved past them.
    """
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.2.0",
            "latest": "v0.3.0",
            "latest_source": "manual",
            "status": "update_available",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args(latest="v0.3.0"))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["diff_state"] == "update_available"
    assert result["proof_scope"] == "target_observed"
    assert result["latest_source"] == "manual"
    assert result["latest_proof_scope"] == "local_artifact_only"
    # Caveat about local-source staleness is in detail.
    assert "may have moved past" in result["detail"]


def test_run_ahead_emits_ahead_state(capsys, monkeypatch):
    """Running version is newer than latest (dev / custom build)."""
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.4.0-dev",
            "latest": "v0.3.0",
            "latest_source": "GitHub",
            "status": "ahead",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["diff_state"] == "ahead"
    assert result["proof_scope"] == "target_observed"


def test_run_comparison_unavailable_distinct_from_unreachable(capsys, monkeypatch):
    """Got running version, but couldn't determine latest — DISTINCT
    from `unreachable` (where running itself failed). Automation must
    handle the two cases differently.
    """
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.3.0",
            "latest": None,
            "latest_source": "could not determine latest version",
            "status": "unknown",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True  # we got the device-side data
    assert result["diff_state"] == "comparison_unavailable"
    assert result["proof_scope"] == "target_observed"
    assert result["latest_source"] == "unavailable"
    assert result["latest_proof_scope"] == "local_reference_missing"
    assert result["running"] == "v0.3.0"
    assert result["latest"] == ""


def test_run_with_changelog_attaches_relevant_entries(capsys, monkeypatch):
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.2.0",
            "latest": "v0.3.0",
            "latest_source": "GitHub",
            "status": "update_available",
            "firmware_files": [],
            "changelog": [
                {"version": "v0.3.0", "date": "2026-04-01", "changes": {"Added": ["new feature"]}},
            ],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args())

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["changelog_entries_count"] == 1
    assert len(result["changelog"]) == 1
    assert result["changelog"][0]["version"] == "v0.3.0"


def test_run_csv_mode_emits_csv_with_dual_proof_scopes(capsys, monkeypatch):
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.3.0",
            "latest": "v0.3.0",
            "latest_source": "manifest (/etc/dcent/versions.json)",
            "status": "up_to_date",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["diff_state"] == "up_to_date"
    assert row["proof_scope"] == "target_observed"
    assert row["latest_source"] == "manifest"
    assert row["latest_proof_scope"] == "local_artifact_only"


def test_run_table_mode_keeps_legacy_panel(capsys, monkeypatch):
    async def fake_async(**kwargs):
        return {
            "ip": kwargs["ip"],
            "running": "v0.2.0",
            "latest": "v0.3.0",
            "latest_source": "GitHub",
            "status": "update_available",
            "firmware_files": [],
            "changelog": [],
        }

    monkeypatch.setattr(diff, "_diff_async", fake_async)

    diff.run(_diff_args(output_format="table"))

    out = capsys.readouterr().out
    assert "Firmware Version Check" in out
    assert "UPDATE AVAILABLE" in out
    # Both proof_scope columns are surfaced in table mode.
    assert "target_observed" in out
    assert "network_observed" in out
