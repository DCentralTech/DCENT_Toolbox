"""Tests for `dcent unpack whatsminer` CLI surface.

Wraps the 1,070-LOC CHIPSENIMA 3-generation parser at
``dcent_toolbox.parsers.microbt_container`` as a CLI subcommand.

States exercised:

- whatsminer_identified — magic recognised, header parsed (no extract).
- whatsminer_extracted — sub-payloads written to disk.
- whatsminer_unknown — magic doesn't match any known generation.
- file_not_found — input path doesn't exist.
- failed — parser raised an exception.

Fixtures intentionally synthesise the minimum bytes the parser cares
about (4-byte magic + 0x18-byte outer header + N×0x68 entry slots) so
the tests run without the ~43 MiB real CHIPSENIMA bundles.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import struct
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import unpack
from dcent_toolbox.parsers import microbt_container as mb


# ---------------------------------------------------------------------------
# Fixtures: synthetic CHIPSENIMA containers
# ---------------------------------------------------------------------------


def _make_gen1_file(path: Path, build_unix: int = 1_700_000_000) -> None:
    """Write a minimal Gen-1 container (32-byte header + tiny XOR payload)."""
    header = bytearray(mb.GEN1_HEADER_SIZE)
    header[0:4] = mb.MAGIC_GEN1
    struct.pack_into("<I", header, 0x04, build_unix)
    struct.pack_into("<I", header, 0x08, 16)  # payload_len
    body = b"\x00" * 16  # XOR-by-0x78 over this is some bytes; identify() only reads magic.
    path.write_bytes(bytes(header) + body)


def _make_gen2_fat_file(path: Path, build_unix: int = 1_650_000_000) -> None:
    """Write a minimal Gen-2 fat-bundle container.

    Only the outer plaintext header + 3-entry table is real; the entries
    point past the head buffer the identify/parse path inspects, so the
    identify+parse_header round-trip succeeds. We don't exercise the
    extraction streaming here — that has a dedicated test using monkey-
    patched ``mb.extract_payloads``.
    """
    head = bytearray(mb.ENTRY_TABLE_OFFSET + 3 * mb.ENTRY_STRIDE)
    head[0:4] = mb.MAGIC_GEN2
    struct.pack_into("<I", head, 0x08, build_unix)
    struct.pack_into("<I", head, 0x10, 0)        # total_payload_size
    struct.pack_into("<I", head, 0x14, 3)        # entry_count = 3 (gen2_fat)
    # three minimal entry slots — zero fields are valid for identify+parse.
    path.write_bytes(bytes(head))


def _make_gen3_single_soc_file(path: Path, build_unix: int = 1_750_000_000) -> None:
    """Minimal Gen-3 single-SoC dual-A/B container."""
    head = bytearray(mb.ENTRY_TABLE_OFFSET + 4 * mb.ENTRY_STRIDE)
    head[0:4] = mb.MAGIC_GEN2
    struct.pack_into("<I", head, 0x08, build_unix)
    struct.pack_into("<I", head, 0x10, 0)
    struct.pack_into("<I", head, 0x14, 4)        # entry_count = 4 (gen3)
    struct.pack_into("<I", head, 0x18, 0x30)     # struct_version
    path.write_bytes(bytes(head))


def _make_unknown_file(path: Path) -> None:
    """Write a file with non-CHIPSENIMA magic (e.g. ELF)."""
    path.write_bytes(b"\x7fELF" + b"\x00" * 64)


# ---------------------------------------------------------------------------
# argparse Namespace helpers
# ---------------------------------------------------------------------------


def _whatsminer_args(firmware: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        unpack_action="whatsminer",
        firmware=firmware,
        extract_to=None,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# argparse registration smoke
# ---------------------------------------------------------------------------


def test_register_exposes_whatsminer_subaction():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    unpack.register(subparsers)

    ns = parser.parse_args(["unpack", "whatsminer", "/tmp/fw.bin"])
    assert ns.unpack_action == "whatsminer"
    assert ns.firmware == "/tmp/fw.bin"
    assert ns.extract_to is None


def test_register_accepts_extract_to_flag():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="cmd")
    unpack.register(subparsers)

    ns = parser.parse_args([
        "unpack", "whatsminer", "/tmp/fw.bin", "--extract-to", "/tmp/out"
    ])
    assert ns.extract_to == "/tmp/out"


# ---------------------------------------------------------------------------
# file_not_found
# ---------------------------------------------------------------------------


def test_run_whatsminer_file_not_found_emits_local_artifact_unreadable(capsys, tmp_path):
    missing = tmp_path / "missing.bin"

    unpack.run_whatsminer(_whatsminer_args(str(missing)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "file_not_found"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "File not found" in result["detail"]


# ---------------------------------------------------------------------------
# Identify-only path (no --extract-to)
# ---------------------------------------------------------------------------


def test_run_whatsminer_identifies_gen1_container(capsys, tmp_path):
    fw = tmp_path / "gen1.bin"
    _make_gen1_file(fw, build_unix=1_700_000_000)

    unpack.run_whatsminer(_whatsminer_args(str(fw)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["unpack_state"] == "whatsminer_identified"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["generation"] == "gen1"
    assert result["magic_hex"] == mb.MAGIC_GEN1.hex()
    assert result["build_unix"] == 1_700_000_000
    # Gen-1 has no entry table.
    assert result["entry_count"] == 0
    assert result["files_extracted"] == 0
    # Header round-tripped into the envelope.
    assert "header" in result
    assert result["header"]["magic"] == mb.MAGIC_GEN1.hex()


def test_run_whatsminer_identifies_gen2_fat_container(capsys, tmp_path):
    fw = tmp_path / "gen2.bin"
    _make_gen2_fat_file(fw, build_unix=1_650_000_000)

    unpack.run_whatsminer(_whatsminer_args(str(fw)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["unpack_state"] == "whatsminer_identified"
    assert result["generation"] == "gen2_fat"
    assert result["entry_count"] == 3
    assert result["build_unix"] == 1_650_000_000


def test_run_whatsminer_identifies_gen3_single_soc_container(capsys, tmp_path):
    fw = tmp_path / "gen3.bin"
    _make_gen3_single_soc_file(fw, build_unix=1_750_000_000)

    unpack.run_whatsminer(_whatsminer_args(str(fw)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["unpack_state"] == "whatsminer_identified"
    assert result["generation"] == "gen3_single_soc"
    assert result["entry_count"] == 4


# ---------------------------------------------------------------------------
# Unknown magic
# ---------------------------------------------------------------------------


def test_run_whatsminer_unknown_magic_emits_whatsminer_unknown(capsys, tmp_path):
    fw = tmp_path / "elf.bin"
    _make_unknown_file(fw)

    unpack.run_whatsminer(_whatsminer_args(str(fw)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "whatsminer_unknown"
    # Local artifact was read — proof scope reflects honest read.
    assert result["proof_scope"] == "local_artifact_only"
    assert result["generation"] == "unknown"
    assert result["magic_hex"] == "7f454c46"
    assert result["files_extracted"] == 0
    # IMAGEWTY hint surfaces in the detail to nudge operators inspecting
    # an Allwinner LiveSuite SD card image rather than a stock .bin.
    assert "CHIPSENIMA" in result["detail"]


# ---------------------------------------------------------------------------
# Extraction path (monkey-patched extract_payloads)
# ---------------------------------------------------------------------------


def test_run_whatsminer_extract_writes_envelope_with_records(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "gen2.bin"
    _make_gen2_fat_file(fw)

    out_dir = tmp_path / "out"

    # Build 3 fake ExtractedSoc records — that's what gen2_fat returns.
    fake_records = [
        mb.ExtractedSoc(
            soc_tag="h3",
            family_code="1920",
            file_offset=0x1A9C,
            payload_size=4096,
            output_path=out_dir / "h3.bin",
            inner_header=None,
            encrypted=True,
            build_unix=1_650_000_000,
        ),
        mb.ExtractedSoc(
            soc_tag="h6os",
            family_code="1920",
            file_offset=0x10000,
            payload_size=4096,
            output_path=out_dir / "h6os.bin",
            inner_header=None,
            encrypted=True,
            build_unix=1_650_000_000,
        ),
        mb.ExtractedSoc(
            soc_tag="h616",
            family_code="1920",
            file_offset=0x20000,
            payload_size=4096,
            output_path=out_dir / "h616.bin",
            inner_header=None,
            encrypted=True,
            build_unix=1_650_000_000,
        ),
    ]

    def fake_extract(file_path, output_dir):
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        return list(fake_records)

    monkeypatch.setattr(mb, "extract_payloads", fake_extract)

    unpack.run_whatsminer(_whatsminer_args(str(fw), extract_to=str(out_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is True
    assert result["unpack_state"] == "whatsminer_extracted"
    assert result["proof_scope"] == "local_artifact_only"
    assert result["generation"] == "gen2_fat"
    assert result["entry_count"] == 3
    assert result["files_extracted"] == 3
    assert result["output_dir"] == str(out_dir)
    # Per-record metadata round-tripped.
    extracted = result["extracted"]
    assert [r["soc_tag"] for r in extracted] == ["h3", "h6os", "h616"]
    # Encrypted bit is preserved — operator must know they got
    # ciphertext, not plaintext kernel/rootfs.
    assert all(r["encrypted"] is True for r in extracted)


def test_run_whatsminer_extract_failure_emits_failed_state(capsys, tmp_path, monkeypatch):
    fw = tmp_path / "gen2.bin"
    _make_gen2_fat_file(fw)

    out_dir = tmp_path / "out"

    def boom(file_path, output_dir):
        raise mb.TruncatedContainerError("subimage past EOF")

    monkeypatch.setattr(mb, "extract_payloads", boom)

    unpack.run_whatsminer(_whatsminer_args(str(fw), extract_to=str(out_dir)))

    payload = json.loads(capsys.readouterr().out)
    result = payload["result"]
    assert result["success"] is False
    assert result["unpack_state"] == "failed"
    assert result["proof_scope"] == "local_artifact_unreadable"
    assert "subimage past EOF" in result["detail"]
    # Header still surfaced even though extraction failed.
    assert result["generation"] == "gen2_fat"


# ---------------------------------------------------------------------------
# CSV mode
# ---------------------------------------------------------------------------


def test_run_whatsminer_csv_mode_emits_csv_row(capsys, tmp_path):
    fw = tmp_path / "gen1.bin"
    _make_gen1_file(fw, build_unix=1_701_000_000)

    unpack.run_whatsminer(_whatsminer_args(str(fw), output_format="csv"))

    out = capsys.readouterr().out
    rows = list(csv.DictReader(io.StringIO(out)))
    assert len(rows) == 1
    row = rows[0]
    assert row["unpack_state"] == "whatsminer_identified"
    assert row["proof_scope"] == "local_artifact_only"
    assert row["generation"] == "gen1"
    assert row["magic_hex"] == mb.MAGIC_GEN1.hex()
    assert row["build_unix"] == "1701000000"


# ---------------------------------------------------------------------------
# Table mode regression — no banner leak into stdout JSON
# ---------------------------------------------------------------------------


def test_run_whatsminer_json_does_not_leak_banner_to_stdout(capsys, tmp_path):
    """The other unpack subcommands had a regression where rich console
    banners leaked into stdout above the JSON envelope. The whatsminer
    surface must not regress that — stdout in JSON mode is a single
    valid JSON document.
    """
    fw = tmp_path / "gen1.bin"
    _make_gen1_file(fw)

    unpack.run_whatsminer(_whatsminer_args(str(fw)))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "result" in payload
    # No human banner above the JSON.
    assert "WhatsMiner CHIPSENIMA" not in out
