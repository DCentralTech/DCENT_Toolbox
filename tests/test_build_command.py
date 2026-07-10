"""Tests for `dcent build` CLI structured output and proof scope.

Local-only command. Honest distinctions:
- packages_built — every builder succeeded.
- packages_partial — at least one succeeded, at least one raised.
- packages_failed — every builder raised (no usable output).
- dry_run_ready — plan only; no files written.

Proof scope:
- local_artifact_only — clean local processing, no network.
- local_artifact_partial — at least one builder succeeded.
- local_artifact_unreadable — every builder raised.
- not_target_contacted — `--dry-run`.

Critical correctness: the rewrite catches builder exceptions per-package
so a single bad builder doesn't crash the whole command and silently
skip the remaining packages.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import build


def _build_args(tmp_path, **overrides: Any) -> argparse.Namespace:
    base = dict(
        output_dir=str(tmp_path / "packages"),
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _patch_packages(monkeypatch, packages):
    monkeypatch.setattr(build, "DEFAULT_PACKAGES", packages)


# ---------------------------------------------------------------------------
# run()
# ---------------------------------------------------------------------------


def test_run_dry_run_writes_no_files_to_disk(capsys, tmp_path, monkeypatch):
    builder_calls: list[str] = []

    def fail_builder():
        builder_calls.append("called")
        return b"data"

    _patch_packages(monkeypatch, [
        ("p1.tar.gz", fail_builder),
        ("p2.tar.gz", fail_builder),
    ])

    build.run(_build_args(tmp_path, dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    assert payload["build_state"] == "dry_run_ready"
    assert payload["proof_scope"] == "not_target_contacted"
    assert payload["packages_attempted"] == 2
    assert payload["packages_built"] == 0
    assert payload["packages_failed"] == 0
    assert len(payload["results"]) == 2
    for row in payload["results"]:
        assert row["package_state"] == "dry_run_ready"
        assert row["size_bytes"] == 0
    # No builders called during dry-run.
    assert builder_calls == []
    # No output dir created during dry-run.
    assert not (tmp_path / "packages").exists()


def test_run_all_built_emits_local_artifact_only(capsys, tmp_path, monkeypatch):
    _patch_packages(monkeypatch, [
        ("a.tar.gz", lambda: b"AAAA"),
        ("b.tar.gz", lambda: b"BBBBB"),
    ])

    build.run(_build_args(tmp_path))

    payload = json.loads(capsys.readouterr().out)
    assert payload["build_state"] == "packages_built"
    assert payload["proof_scope"] == "local_artifact_only"
    assert payload["packages_built"] == 2
    assert payload["packages_failed"] == 0
    sizes = {row["name"]: row["size_bytes"] for row in payload["results"]}
    assert sizes == {"a.tar.gz": 4, "b.tar.gz": 5}
    # Files actually written.
    assert (tmp_path / "packages" / "a.tar.gz").exists()
    assert (tmp_path / "packages" / "b.tar.gz").exists()


def test_run_partial_failure_emits_packages_partial(capsys, tmp_path, monkeypatch):
    """Critical: a single bad builder must NOT crash the whole command.
    The fix catches per-builder exceptions so other builders still run.
    """
    def good():
        return b"OK"

    def bad():
        raise RuntimeError("missing dependency")

    _patch_packages(monkeypatch, [
        ("good.tar.gz", good),
        ("bad.tar.gz", bad),
        ("good2.tar.gz", good),
    ])

    build.run(_build_args(tmp_path))

    payload = json.loads(capsys.readouterr().out)
    assert payload["build_state"] == "packages_partial"
    assert payload["proof_scope"] == "local_artifact_partial"
    assert payload["packages_built"] == 2
    assert payload["packages_failed"] == 1
    by_name = {row["name"]: row for row in payload["results"]}
    assert by_name["good.tar.gz"]["package_state"] == "built"
    assert by_name["bad.tar.gz"]["package_state"] == "failed"
    assert "missing dependency" in by_name["bad.tar.gz"]["detail"]
    assert by_name["good2.tar.gz"]["package_state"] == "built"
    # Successful builds wrote their files; failed builder did not.
    assert (tmp_path / "packages" / "good.tar.gz").exists()
    assert (tmp_path / "packages" / "good2.tar.gz").exists()
    assert not (tmp_path / "packages" / "bad.tar.gz").exists()


def test_run_all_failed_emits_packages_failed(capsys, tmp_path, monkeypatch):
    def bad():
        raise RuntimeError("broken")

    _patch_packages(monkeypatch, [
        ("a.tar.gz", bad),
        ("b.tar.gz", bad),
    ])

    build.run(_build_args(tmp_path))

    payload = json.loads(capsys.readouterr().out)
    assert payload["build_state"] == "packages_failed"
    assert payload["proof_scope"] == "local_artifact_unreadable"
    assert payload["packages_built"] == 0
    assert payload["packages_failed"] == 2
    for row in payload["results"]:
        assert row["package_state"] == "failed"
        assert "broken" in row["detail"]


def test_run_csv_mode(capsys, tmp_path, monkeypatch):
    _patch_packages(monkeypatch, [("a.tar.gz", lambda: b"data")])

    build.run(_build_args(tmp_path, output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["name"] == "a.tar.gz"
    assert row["package_state"] == "built"
    assert row["size_bytes"] == "4"


def test_run_table_mode_keeps_legacy_output(capsys, tmp_path, monkeypatch):
    _patch_packages(monkeypatch, [("a.tar.gz", lambda: b"data")])

    build.run(_build_args(tmp_path, output_format="table"))

    out = capsys.readouterr().out
    assert "Building DCENTos Web Packages" in out
    assert "a.tar.gz" in out
    assert "Built" in out


def test_run_dry_run_table_mode_says_would_build(capsys, tmp_path, monkeypatch):
    _patch_packages(monkeypatch, [("a.tar.gz", lambda: pytest.fail("must not run"))])

    build.run(_build_args(tmp_path, dry_run=True, output_format="table"))

    out = capsys.readouterr().out
    assert "Build plan" in out
    assert "Would build:" in out
    assert "a.tar.gz" in out
