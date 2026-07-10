"""Tests for `dcent unpack` CLI structured output and proof scope.

Local-only command. Two subcommands. Honest distinctions:
- analysis_complete / extract_complete — local artifact processed.
- file_not_found — input path doesn't exist (DISTINCT from runtime
  failures of the unpacker).
- failed — analyze/extract raised an exception.

Proof scopes:
- local_artifact_only — successful local processing, no network.
- local_artifact_unreadable — file missing or analyzer raised.

The previous code printed `console.print` banners ABOVE the JSON output
in `unpack analyze`, which corrupted any consumer redirecting stdout to
a JSON parser. The fix keeps human banners table-mode-only.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import unpack


class _FakeFile:
    def __init__(self, path: str, size: int, file_type: str):
        self.path = path
        self.size = size
        self.file_type = file_type
        self.is_executable = False
        self.is_upx_packed = False
        self.sha256 = "0" * 64

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "size": self.size,
            "file_type": self.file_type,
            "sha256": self.sha256,
        }


class _FakeAnalysis:
    def __init__(
        self,
        filename: str = "fw.tar.gz",
        firmware_type: str = "stock",
        model: str = "Antminer S19",
        version: str = "1.0",
        file_count: int = 2,
        total_size: int = 1024,
        has_signature: bool = False,
        has_runme: bool = True,
        has_ubi_info: bool = False,
        warnings=None,
    ):
        self.filename = filename
        self.firmware_type = firmware_type
        self.model = model
        self.version = version
        self.file_count = file_count
        self.total_size = total_size
        self.has_signature = has_signature
        self.has_runme = has_runme
        self.has_ubi_info = has_ubi_info
        self.files = [
            _FakeFile("upgrade.cgi", 512, "binary"),
            _FakeFile("runme.sh", 256, "script"),
        ]
        self.partition_layout = []
        self.warnings = warnings or []
        self.scripts = {}

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "firmware_type": self.firmware_type,
            "model": self.model,
            "version": self.version,
            "file_count": self.file_count,
            "total_size": self.total_size,
            "has_signature": self.has_signature,
            "has_runme": self.has_runme,
            "has_ubi_info": self.has_ubi_info,
            "files": [f.to_dict() for f in self.files],
            "warnings": self.warnings,
        }


def _analyze_args(firmware: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        unpack_action="analyze",
        firmware=firmware,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _extract_args(firmware: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        unpack_action="extract",
        firmware=firmware,
        output=None,
        filter_type=None,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# unpack analyze
# ---------------------------------------------------------------------------


def test_run_analyze_file_not_found_emits_local_artifact_unreadable_in_json(capsys, tmp_path):
    missing = tmp_path / "missing.tar.gz"

    unpack.run_analyze(_analyze_args(str(missing)))

    out = capsys.readouterr().out
    payload = json.loads(out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "file_not_found"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "File not found" in result["detail"]
    # No `analysis` payload on file_not_found.
    assert "analysis" not in result


def test_run_analyze_file_not_found_table_mode_no_json_corruption(capsys, tmp_path):
    """Table mode prints to console but JSON mode must not be corrupted by
    leaked banner text. This test verifies table mode still works.
    """
    missing = tmp_path / "missing.tar.gz"

    unpack.run_analyze(_analyze_args(str(missing), output_format="table"))

    out = capsys.readouterr().out
    assert "File not found" in out


def test_run_analyze_complete_emits_envelope_with_first_class_fields(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    fake = _FakeAnalysis(
        filename="fw.tar.gz",
        firmware_type="stock",
        model="S19",
        version="1.0",
        file_count=2,
        total_size=1024,
        has_signature=True,
        has_runme=True,
        has_ubi_info=False,
        warnings=["unsafe runme.sh"],
    )

    monkeypatch.setattr(unpack, "analyze_firmware", lambda path: fake)

    unpack.run_analyze(_analyze_args(str(fw)))

    out = capsys.readouterr().out
    payload = json.loads(out)
    result = payload["result"]
    assert result["success"] is True
    assert result["unpack_state"] == "analysis_complete"
    assert result["proof_scope"] == "local_artifact_only"
    # First-class summary fields for filtering without parsing the full payload.
    assert result["filename"] == "fw.tar.gz"
    assert result["firmware_type"] == "stock"
    assert result["model"] == "S19"
    assert result["version"] == "1.0"
    assert result["file_count"] == 2
    assert result["total_size"] == 1024
    assert result["has_signature"] is True
    assert result["has_runme"] is True
    assert result["has_ubi_info"] is False
    assert result["warnings_count"] == 1
    # Full analysis payload still present under `analysis`.
    assert "analysis" in result
    assert len(result["analysis"]["files"]) == 2


def test_run_analyze_json_does_not_leak_banner_to_stdout(capsys, tmp_path, monkeypatch):
    """REGRESSION: the previous code printed `[bold]Analyzing: ...[/bold]`
    via console.print() BEFORE the JSON output, which corrupted any
    consumer redirecting stdout to a JSON parser. The fix keeps human
    banners table-mode-only.
    """
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    monkeypatch.setattr(unpack, "analyze_firmware", lambda path: _FakeAnalysis())

    unpack.run_analyze(_analyze_args(str(fw)))

    out = capsys.readouterr().out
    # Output must be a single valid JSON document — no trailing or leading text.
    payload = json.loads(out)
    assert "result" in payload
    assert "Analyzing:" not in out


def test_run_analyze_failure_emits_failed_state(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    def boom(path):
        raise RuntimeError("corrupt tar")

    monkeypatch.setattr(unpack, "analyze_firmware", boom)

    unpack.run_analyze(_analyze_args(str(fw)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "failed"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "corrupt tar" in result["detail"]


def test_run_analyze_csv_mode_emits_csv_row(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    monkeypatch.setattr(unpack, "analyze_firmware", lambda path: _FakeAnalysis(
        filename="fw.tar.gz", firmware_type="vnish", file_count=5,
    ))

    unpack.run_analyze(_analyze_args(str(fw), output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["unpack_state"] == "analysis_complete"
    assert row["proof_scope"] == "local_artifact_only"
    assert row["firmware_type"] == "vnish"
    assert row["file_count"] == "5"


# ---------------------------------------------------------------------------
# unpack extract
# ---------------------------------------------------------------------------


def test_run_extract_file_not_found_emits_local_artifact_unreadable(capsys, tmp_path):
    missing = tmp_path / "missing.tar.gz"

    unpack.run_extract(_extract_args(str(missing)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "file_not_found"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert result["files_extracted"] == 0
    assert "extracted_files" not in result


def test_run_extract_complete_emits_envelope_with_extracted_files(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")
    output_dir = tmp_path / "extracted"

    extracted = [output_dir / "a.bin", output_dir / "b.sh"]

    monkeypatch.setattr(unpack, "extract_firmware", lambda fw_path, out_dir, filt: extracted)

    unpack.run_extract(_extract_args(str(fw), output=str(output_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["unpack_state"] == "extract_complete"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["output_dir"] == str(output_dir)
    assert result["files_extracted"] == 2
    assert result["filter_types"] == ""
    # Full extracted-paths list.
    assert result["extracted_files"] == [str(p) for p in extracted]


def test_run_extract_with_filter_types_propagates_filter_into_row(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    captured_filter: list = []

    def fake_extract(fw_path, out_dir, filt):
        captured_filter.append(filt)
        return []

    monkeypatch.setattr(unpack, "extract_firmware", fake_extract)

    unpack.run_extract(_extract_args(str(fw), filter_type=["elf", "script"]))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["filter_types"] == "elf;script"
    assert captured_filter == [["elf", "script"]]


def test_run_extract_failure_emits_failed_state(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    def boom(fw_path, out_dir, filt):
        raise RuntimeError("write permission denied")

    monkeypatch.setattr(unpack, "extract_firmware", boom)

    unpack.run_extract(_extract_args(str(fw)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "failed"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "permission denied" in result["detail"]


def test_run_extract_csv_mode(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "fw.tar.gz"
    fw.write_bytes(b"fake")

    monkeypatch.setattr(unpack, "extract_firmware", lambda fw_path, out_dir, filt: [Path("a.bin")])

    unpack.run_extract(_extract_args(str(fw), output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["unpack_state"] == "extract_complete"
    assert row["proof_scope"] == "local_artifact_only"
    assert row["files_extracted"] == "1"
