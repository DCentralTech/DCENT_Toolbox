"""Tests for `dcent changelog` CLI structured output and proof scope.

Local-or-network command. Honest distinctions in source + proof_scope:
- source=local_file -> proof_scope=local_artifact_only.
- source=github -> proof_scope=network_observed.
- source=bundled -> proof_scope=local_reference_only (the toolbox shipped
  with this data; may be stale relative to actual firmware).
- source=none -> proof_scope=local_reference_missing.

States:
- entries_loaded — at least one matching entry returned.
- no_entries_match_filter — source loaded but --version / --since
  filter excluded everything.
- no_source_available — no source returned data at all.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import changelog
from dcent_toolbox.core.versions import VersionEntry


def _changelog_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        version=None,
        show_all=False,
        since=None,
        changelog_path=None,
        brief=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _make_entry(version: str, date: str = "2026-01-01", changes=None) -> VersionEntry:
    return VersionEntry(
        version=version,
        date=date,
        changes=changes or {"Added": ["Test entry"]},
    )


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_proof_scope_for_source_maps_each_source_correctly():
    assert changelog._proof_scope_for_source(changelog.SOURCE_LOCAL_FILE) == "local_artifact_only"
    assert changelog._proof_scope_for_source(changelog.SOURCE_GITHUB) == "network_observed"
    assert changelog._proof_scope_for_source(changelog.SOURCE_BUNDLED) == "local_reference_only"
    assert changelog._proof_scope_for_source(changelog.SOURCE_NONE) == "local_reference_missing"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_local_file_emits_local_artifact_only_proof_scope(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return ([_make_entry("v0.3.0")], changelog.SOURCE_LOCAL_FILE)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args(changelog_path="/tmp/CHANGELOG.md"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["changelog_state"] == "entries_loaded"
    assert payload["source"] == "local_file"
    assert payload["proof_scope"] == "local_artifact_only"
    assert payload["entry_count"] == 1
    assert payload["entries"][0]["version"] == "v0.3.0"


def test_run_github_emits_network_observed_proof_scope(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return ([_make_entry("v0.3.0"), _make_entry("v0.2.0")], changelog.SOURCE_GITHUB)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args(show_all=True))

    payload = json.loads(capsys.readouterr().out)
    assert payload["source"] == "github"
    assert payload["proof_scope"] == "network_observed"
    assert payload["entry_count"] == 2


def test_run_bundled_emits_local_reference_only_with_stale_caveat(capsys, monkeypatch):
    """Bundled source must flag automation that the data may be stale."""
    async def fake_load(changelog_path=None, target_version=None):
        return ([_make_entry("v0.2.1")], changelog.SOURCE_BUNDLED)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args())

    payload = json.loads(capsys.readouterr().out)
    assert payload["source"] == "bundled"
    assert payload["proof_scope"] == "local_reference_only"
    # Caveat is in the detail.
    assert "may have moved past it" in payload["detail"]


def test_run_no_source_emits_local_reference_missing(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return ([], changelog.SOURCE_NONE)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args())

    payload = json.loads(capsys.readouterr().out)
    assert payload["changelog_state"] == "no_source_available"
    assert payload["source"] == "none"
    assert payload["proof_scope"] == "local_reference_missing"
    assert payload["entry_count"] == 0
    assert payload["entries"] == []


def test_run_filter_no_match_emits_no_entries_match_filter(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return ([_make_entry("v0.3.0")], changelog.SOURCE_BUNDLED)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args(version="v9.9.9"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["changelog_state"] == "no_entries_match_filter"
    # Source remains visible — the filter, not the source, is the issue.
    assert payload["source"] == "bundled"
    assert payload["proof_scope"] == "local_reference_only"
    assert payload["entry_count"] == 0
    assert "No changelog entry found for v9.9.9" in payload["detail"]


def test_run_since_filter_excludes_older_entries(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return (
            [_make_entry("v0.3.0"), _make_entry("v0.2.0"), _make_entry("v0.1.0")],
            changelog.SOURCE_GITHUB,
        )

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args(since="v0.2.0"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["changelog_state"] == "entries_loaded"
    assert payload["entry_count"] == 1
    assert payload["entries"][0]["version"] == "v0.3.0"


def test_run_default_returns_only_latest_entry(capsys, monkeypatch):
    """No --version, --since, or --all => only the latest entry."""
    async def fake_load(changelog_path=None, target_version=None):
        return (
            [_make_entry("v0.3.0"), _make_entry("v0.2.0"), _make_entry("v0.1.0")],
            changelog.SOURCE_GITHUB,
        )

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args())

    payload = json.loads(capsys.readouterr().out)
    assert payload["entry_count"] == 1
    assert payload["entries"][0]["version"] == "v0.3.0"


def test_run_csv_mode_emits_csv_with_proof_scope_column(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return ([_make_entry("v0.3.0", date="2026-04-01")], changelog.SOURCE_GITHUB)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["version"] == "v0.3.0"
    assert row["date"] == "2026-04-01"
    assert row["source"] == "github"
    assert row["proof_scope"] == "network_observed"


def test_run_table_mode_no_source_says_no_data_available(capsys, monkeypatch):
    async def fake_load(changelog_path=None, target_version=None):
        return ([], changelog.SOURCE_NONE)

    monkeypatch.setattr(changelog, "_load_changelog", fake_load)

    changelog.run(_changelog_args(output_format="table"))

    out = capsys.readouterr().out
    assert "No changelog data available" in out
