# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Boot-region joins and exact research splits, never storage/boot authority."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

import pytest

from dcent_toolbox.bmu.amlsecu_boot import (
    AmlsecuBootParseError,
    FLEET_KEY_DIGEST_SHA256,
    extract_amlsecu_boot_regions,
    inspect_amlsecu_boot_layout,
    parse_amlsecu_boot,
)
from dcent_toolbox.bmu.parser import parse_single_bmu
from dcent_toolbox.bmu.s23_admission import admit, contract_target_for, render_registration_diff_draft, resolve_identity
from dcent_toolbox.cli.commands.bmu import register, run_describe_amlsecu_boot


def _image():
    """Independent compact fixture with explicit fixed source ranges."""
    blob = bytearray(0x2C00)
    blob[:8] = b"ANDROID!"
    struct.pack_into("<10I", blob, 8,
                     0x800, 0x01080000, 0x1000, 0x01000000,
                     0x800, 0x00F00000, 0x100, 0x800, 0, 0)
    blob[0x400:0x408] = b"AMLSECU!"
    struct.pack_into("<II", blob, 0x408, 0x905, 3)
    blob[0x410:0x420] = b"2026081915341711"
    for index, (offset, size) in enumerate([(0x800, 0x800), (0x1000, 0x1000), (0x2000, 0x800)]):
        table = 0x420 + index * 0x60
        struct.pack_into("<5I", blob, table, offset, size - 0x100, size, 0x800, size)
        blob[table + 0x40:table + 0x60] = bytes.fromhex(FLEET_KEY_DIGEST_SHA256)
        blob[offset:offset + size] = bytes([index + 1]) * size
    blob[0x600:0x800] = b"S" * 0x200
    blob[0x2800:] = b"T" * 0x400
    return bytes(blob)


def test_layout_joins_records_to_android_and_hashes_literal_spans():
    blob = _image()
    result = inspect_amlsecu_boot_layout(blob)
    assert result["android_mapping"]["complete"] is True
    assert result["android_mapping"]["issues"] == []
    assert [s["name"] for s in result["android_mapping"]["segments"]] == ["kernel", "ramdisk", "second"]
    assert [r["region"]["offset"] for r in result["region_spans"]] == [0x800, 0x1000, 0x2000]
    assert [r["region"]["bytes"] for r in result["region_spans"]] == [0x800, 0x1000, 0x800]
    for item, expected in zip(result["region_spans"], [b"\x01" * 0x800, b"\x02" * 0x1000, b"\x03" * 0x800]):
        assert item["region"]["sha256"] == hashlib.sha256(expected).hexdigest()
        assert item["first_0x200_bytes"]["sha256"] == hashlib.sha256(expected[:512]).hexdigest()
    assert result["trailer_span"] == {
        "offset": 0x2800, "bytes": 0x400, "sha256": hashlib.sha256(b"T" * 0x400).hexdigest()
    }
    assert result["signature_verification"] == "not attempted"


def test_research_split_reconstructs_source_and_preserves_all_bytes(tmp_path):
    blob = _image()
    out = tmp_path / "split"
    result = extract_amlsecu_boot_regions(blob, out)
    stored = json.loads((out / "manifest.json").read_text())
    assert stored == result
    assert [p["name"] for p in stored["files"]] == stored["reconstruct_in_order"]
    rebuilt = b"".join((out / name).read_bytes() for name in stored["reconstruct_in_order"])
    assert rebuilt == blob
    assert hashlib.sha256(rebuilt).hexdigest() == stored["source"]["sha256"]
    for record in stored["files"]:
        data = (out / record["name"]).read_bytes()
        assert data == blob[record["offset"]:record["offset"] + record["bytes"]]
        assert hashlib.sha256(data).hexdigest() == record["sha256"]


@pytest.mark.parametrize("offset,value,issue", [
    (36, 512, "page size"),
    (0x408, 0x906, "version"),
    (0x40C, 2, "kernel/ramdisk/second"),
    (8, 0x7FF, "kernel span"),
    (0x480, 0x1100, "contiguous chain"),
    (0x480, 0x0F00, "contiguous chain"),
    (0x430, 0x700, "repeated region size"),
    (0x42C, 0x1000, "granularity"),
])
def test_inconsistent_mapping_is_visible_and_cannot_be_split(tmp_path, offset, value, issue):
    blob = bytearray(_image())
    struct.pack_into("<I", blob, offset, value)
    result = inspect_amlsecu_boot_layout(blob)
    assert result["android_mapping"]["complete"] is False
    assert issue in "; ".join(result["android_mapping"]["issues"])
    out = tmp_path / "split"
    with pytest.raises(AmlsecuBootParseError, match="inconsistent"):
        extract_amlsecu_boot_regions(blob, out)
    assert not out.exists()


def test_body_change_or_foreign_key_selector_does_not_claim_authentication(tmp_path):
    blob = bytearray(_image())
    blob[0x460:0x480] = b"\x99" * 32
    blob[0x900] ^= 1
    result = inspect_amlsecu_boot_layout(blob)
    assert result["android_mapping"]["complete"] is True
    assert result["all_records_fleet_digest"] is False
    assert result["signature_verification"] == "not attempted"
    manifest = extract_amlsecu_boot_regions(blob, tmp_path / "split")
    assert manifest["signature_verification"] == "not attempted"
    assert manifest["source"]["sha256"] != hashlib.sha256(_image()).hexdigest()


def test_split_refuses_existing_output_directory(tmp_path):
    out = tmp_path / "split"
    out.mkdir()
    (out / "header.bin").write_bytes(b"old evidence")
    with pytest.raises(FileExistsError):
        extract_amlsecu_boot_regions(_image(), out)
    assert sorted(p.name for p in out.iterdir()) == ["header.bin"]
    assert (out / "header.bin").read_bytes() == b"old evidence"


@pytest.mark.parametrize("offset,value,message", [
    (0x40C, 0, "record count"), (0x424, 0x900, "exceeds region"),
])
def test_base_bounds_protect_layout_from_empty_records_or_oversized_prefix(offset, value, message):
    blob = bytearray(_image())
    struct.pack_into("<I", blob, offset, value)
    with pytest.raises(AmlsecuBootParseError, match=message):
        inspect_amlsecu_boot_layout(blob)


def test_registered_cli_can_inspect_and_split_without_changing_input(tmp_path, capsys):
    source = tmp_path / "boot.bin"
    source.write_bytes(_image())
    parser = argparse.ArgumentParser()
    register(parser.add_subparsers())
    args = parser.parse_args([
        "describe-amlsecu-boot", str(source), "--extract-regions", str(tmp_path / "split"), "--json"
    ])
    args.func(args)
    result = json.loads(capsys.readouterr().out)
    assert result["overall"] == "DESCRIBED_METADATA_ONLY"
    assert result["device_contact"] == "none"
    assert result["describe"]["android_mapping"]["complete"] is True
    assert source.read_bytes() == _image()
    assert (tmp_path / "split/region-00.wrapped.bin").read_bytes() == b"\x01" * 0x800


def test_split_option_rejects_standalone_enc_prefix(tmp_path, capsys):
    source = tmp_path / "prefix.bin"
    source.write_bytes(bytes.fromhex(FLEET_KEY_DIGEST_SHA256) + b"ciphertext")
    args = argparse.Namespace(image_path=str(source), output_format="json",
                              enc_prefix=True, extract_regions=str(tmp_path / "split"))
    with pytest.raises(SystemExit) as error:
        run_describe_amlsecu_boot(args)
    assert error.value.code == 3
    assert json.loads(capsys.readouterr().out)["overall"] == "FAIL_PARSE"
    assert not (tmp_path / "split").exists()


_ARCHIVE = Path(__file__).resolve().parents[3] / "research/firmware-archive/acquisition-20261018"


@pytest.mark.parametrize("relative", [
    "s23-hydro/FR-1.29(260819-S23 Hyd.).bmu", "u3s23h/FR-1.38(260817-U3S23H).bmu"
])
def test_real_s23_admission_joins_secure_boot_without_inventing_identity(tmp_path, relative):
    path = _ARCHIVE / relative
    if not path.is_file():
        pytest.skip("optional held official S23 corpus is not present")
    verdict = admit([(path, contract_target_for(path))], workdir=tmp_path / "walk")
    result = verdict.to_dict()
    file = result["files"][0]
    identity = "AMLCtrl_H6HB83XXX" if relative.startswith("s23-hydro/") else "AMLCtrl_H1HB83XXX"
    assert result["carriers_observed"] == ["amlogic"]
    assert result["registration_authority"] is False
    assert file["identity"]["table_status"] == "resolved"
    assert file["identity"]["table_identity"] == identity
    assert file["identity"]["candidate_matches"] == [identity]
    unknown = resolve_identity(0x0102030405060708)
    assert unknown.table_status == "unknown" and unknown.candidate_matches == ()
    assert file["body"]["amlsecu"]["status"] == "parsed"
    layout = file["body"]["amlsecu"]["layout"]
    assert layout["android_mapping"]["complete"] is True
    component = parse_single_bmu(path).header.files[0]
    raw = path.read_bytes()[component.data_offset:component.data_offset + component.size]
    assert layout["source"]["sha256"] == hashlib.sha256(raw).hexdigest()
    for item in layout["region_spans"]:
        span = item["region"]
        assert span["sha256"] == hashlib.sha256(raw[span["offset"]:span["offset"] + span["bytes"]]).hexdigest()
    assert file["signature_chain"]["chain_ok"] is False
    assert "nested AMLSECU metadata: 0x905" in render_registration_diff_draft(verdict)


def test_source_words_keep_exact_packed_offsets_and_legacy_names():
    blob = bytearray(_image())
    struct.pack_into("<I", blob, 0x424, 0x6E7)
    record = parse_amlsecu_boot(blob).records[0]
    expected = {
        "offset": 0x800, "rawLength": 0x6E7, "sigLength": 0x800,
        "alignment": 0x800, "totalLength": 0x800,
    }
    assert tuple(expected.values()) == struct.unpack_from("<5I", blob, 0x420)
    assert record.source_words == expected
    assert (record.src_offset, record.data_length, record.region_size,
            record.granularity, record.region_size_repeat) == tuple(expected.values())
    mapping = record.source_words
    mapping["rawLength"] = 0
    assert record.source_words == expected
    result = inspect_amlsecu_boot_layout(blob)
    assert result["records"][0]["source_words"] == {
        key: f"0x{value:x}" for key, value in expected.items()
    }


def test_raw_length_compatibility_prefix_is_only_a_wrapped_source_slice():
    blob = bytearray(_image())
    struct.pack_into("<I", blob, 0x424, 0x6E7)
    result = inspect_amlsecu_boot_layout(blob)
    assert result["span_qualifications"] == {
        "declared_data_prefix": (
            "Legacy source-file slice of rawLength bytes from region start; "
            "not decoded output and not an established ciphertext extent."
        ),
        "ciphertext_extent": "unknown without verified inner AMLC metadata",
        "decoded_body_available": False,
    }
    assert result["region_spans"][0]["declared_data_prefix"] == {
        "offset": 0x800, "bytes": 0x6E7,
        "sha256": hashlib.sha256(blob[0x800:0xEE7]).hexdigest(),
    }
    assert result["region_spans"][0]["region"]["bytes"] == 0x800
    assert result["signature_verification"] == "not attempted"


def test_source_pad_and_image_hash_fields_preserve_existing_skip_behavior():
    blob = bytearray(_image())
    # Public source fields at +0x14/+0x20; the parser has never validated them.
    blob[0x434:0x440] = b"P" * 12
    blob[0x440:0x460] = b"H" * 32
    struct.pack_into("<I", blob, 0x430, 0x700)
    result = inspect_amlsecu_boot_layout(blob)
    assert result["records"][0]["source_words"]["sigLength"] == "0x800"
    assert result["records"][0]["source_words"]["totalLength"] == "0x700"
    assert result["records"][0]["key_digest"] == FLEET_KEY_DIGEST_SHA256
    assert result["android_mapping"]["complete"] is False
    assert any("repeated region size" in issue for issue in result["android_mapping"]["issues"])
    assert result["signature_verification"] == "not attempted"
