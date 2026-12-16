# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Single-BMU extraction: exact component spans, independent of trust/decryption."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

import pytest

from dcent_toolbox.bmu import extract_bmu
from dcent_toolbox.cli.commands.bmu import run_extract


def _single(tmp_path, components=None):
    # Structurally valid, deliberately unsigned: extraction grants no trust.
    components = components or [(9, b"ANDROID!" + bytes(range(256)) * 20)]
    header = bytearray(2048)
    header[:2] = b"\x26\x01"
    header[2:10] = (0x0102030405060708).to_bytes(8, "little")
    struct.pack_into(">H", header, 11, sum(1 << kind for kind, _ in components))
    header[13:21] = b"20260819"
    header[1304] = len(components)
    for index, (kind, data) in enumerate(components):
        struct.pack_into(">BI", header, 1309 + index * 5, kind, len(data))
    path = tmp_path / "single.bmu"
    path.write_bytes(
        header + b"".join(data for _, data in components)
        + b"\xa5" * (256 * len(components)) + b"\x5a" * 256
    )
    return path


def test_single_components_keep_exact_spans_and_fixed_names(tmp_path):
    components = [(0, b"boot"), (2, b"kernel"), (9, b"ANDROID!\x00\x01")]
    source = _single(tmp_path, components)
    original = source.read_bytes()
    written = extract_bmu(source, tmp_path / "out")
    assert [p.name for p in written] == ["BOOT.bin", "uImage", "datafile.bin"]
    assert [p.read_bytes() for p in written] == [data for _, data in components]
    assert source.read_bytes() == original


def test_single_unknown_component_is_preserved(tmp_path):
    source = _single(tmp_path, [(8, b"unknown-component")])
    written = extract_bmu(source, tmp_path / "out")
    assert written[0].name == "component_8.bin"
    assert written[0].read_bytes() == b"unknown-component"


@pytest.mark.parametrize("mutation", ["truncated", "trailing", "count"])
def test_single_invalid_structure_writes_nothing(tmp_path, mutation):
    source = _single(tmp_path)
    data = bytearray(source.read_bytes())
    if mutation == "truncated":
        data.pop()
    elif mutation == "trailing":
        data += b"extra"
    else:
        data[11:13] = b"\x00\x00"
    source.write_bytes(data)
    out = tmp_path / "out"
    with pytest.raises(ValueError, match="(size|count)"):
        extract_bmu(source, out)
    assert not out.exists()


def test_single_existing_component_prevents_all_new_outputs(tmp_path):
    source = _single(tmp_path, [(0, b"boot"), (9, b"ANDROID!")])
    out = tmp_path / "out"
    out.mkdir()
    (out / "datafile.bin").write_bytes(b"existing evidence")
    with pytest.raises(FileExistsError, match="overwrite"):
        extract_bmu(source, out)
    assert sorted(p.name for p in out.iterdir()) == ["datafile.bin"]
    assert (out / "datafile.bin").read_bytes() == b"existing evidence"


def test_single_cli_reports_unknown_identity_and_preserved_encryption(tmp_path, capsys):
    source = _single(tmp_path)
    run_extract(argparse.Namespace(
        bmu_path=str(source), output_dir=str(tmp_path / "out"), output_format="json"
    ))
    result = json.loads(capsys.readouterr().out)
    assert result["container_format"] == "single_bmu"
    assert result["identity"] == {"status": "unknown"}
    assert result["header"]["miner_type_hash"] == "0x0102030405060708"
    assert result["header"]["size_matches"] is True
    assert result["header"]["file_count_matches"] is True
    assert result["device_contact"] == "none"
    assert result["components"][0]["name"] == "datafile"
    assert Path(result["extracted_files"][0]).read_bytes().startswith(b"ANDROID!")
    assert "remain encrypted" in result["payload_transform"]
    assert result["signature_verification"].startswith("not attempted")


def test_single_cli_table_reports_component_and_identity(tmp_path, capsys):
    source = _single(tmp_path)
    run_extract(argparse.Namespace(
        bmu_path=str(source), output_dir=str(tmp_path / "out"), output_format="table"
    ))
    text = capsys.readouterr().out
    assert "datafile" in text
    assert "identity: unknown" in text
    assert "Encrypted bytes remain encrypted" in text


_ARCHIVE = Path(__file__).resolve().parents[3] / "research/firmware-archive/acquisition-20261018"
_HELD = [
    ("s23-hydro/FR-1.29(260819-S23 Hyd.).bmu",
     "68423441fc33b5b21e74aa190c64d5d5d5b93be134e9a1b7495c071bcf37fdea", 17_216_000),
    ("u3s23h/FR-1.38(260817-U3S23H).bmu",
     "96167bab69098e80d942be1a8e3d9d336b2156bdb0a2eae26407219e5eb1326f", 17_418_752),
]


@pytest.mark.parametrize("relative,digest,size", _HELD)
def test_held_s23_extract_is_exact_original_component(tmp_path, relative, digest, size):
    source = _ARCHIVE / relative
    if not source.is_file():
        pytest.skip("optional held official S23 corpus is not present")
    raw = source.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == digest
    written = extract_bmu(source, tmp_path / "out")
    assert len(written) == 1
    assert written[0].name == "datafile.bin"
    assert written[0].read_bytes() == raw[2048:2048 + size]
    assert written[0].stat().st_size == size
    assert written[0].read_bytes()[:8] == b"ANDROID!"
