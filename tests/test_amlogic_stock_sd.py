# SPDX-License-Identifier: GPL-3.0-only
import hashlib
import os
from pathlib import Path
import struct
import zipfile
import zlib

import pytest

from dcent_toolbox.core import amlogic_stock_sd as sd
from dcent_toolbox.core.am3aml_install import prepare_vendor_sd_recovery


@pytest.fixture(scope="module")
def held_source():
    # Optional local held-asset proof, never a downloader or fabricated donor.
    candidates = [Path(__file__).resolve().parents[3]]
    if os.environ.get("DCENT_WORKSPACE_ROOT"):
        candidates.append(Path(os.environ["DCENT_WORKSPACE_ROOT"]))
    relative = "research/firmware-archive/bitmain-amlogic-downgrade/bitmain-amlogic-downgrade.zip"
    for root in candidates:
        if (root / relative).is_file():
            return root / relative
    pytest.skip("exact proprietary Bitmain archive not present in this offline checkout")


def test_real_held_archive_has_complete_bootloader_pack_and_bounded_authority(held_source, tmp_path):
    result = prepare_vendor_sd_recovery(held_source)
    assert result["bundle_complete"] and len(result["items"]) == 19
    assert not result["exact_physical_model_proven"]
    assert not result["bootable_card_produced"]
    assert not result["external_media_write_authorized"]
    output = tmp_path / "vendor"
    planned = prepare_vendor_sd_recovery(held_source, output)
    assert not planned["output_created"] and not output.exists()
    result = prepare_vendor_sd_recovery(held_source, output, confirmed=True)
    assert result["output_created"]
    for name, size, digest in sd.BITMAIN_AXG_RECOVERY.members:
        data = (output / name).read_bytes()
        assert len(data) == size and hashlib.sha256(data).hexdigest() == digest
    with pytest.raises(FileExistsError):
        prepare_vendor_sd_recovery(held_source, output, confirmed=True)


@pytest.mark.parametrize("fault", ["empty", "lfs", "truncated", "altered", "renamed-sibling"])
def test_wrong_incomplete_and_sibling_archives_refuse_before_output(held_source, tmp_path, fault):
    raw = held_source.read_bytes()
    data = {"empty": b"", "lfs": b"version https://git-lfs.github.com/spec/v1\n",
            "truncated": raw[:-1], "altered": bytes([raw[0] ^ 1]) + raw[1:],
            "renamed-sibling": b"PK\x03\x04different signed sibling firmware"}[fault]
    source = tmp_path / "bitmain-amlogic-downgrade.zip"
    source.write_bytes(data)
    output = tmp_path / "output"
    with pytest.raises(sd.AmlogicStockSdError):
        sd.materialize_amlogic_stock_sd(source, output, confirmed=True)
    assert not output.exists()


@pytest.mark.parametrize("fault", ["crc", "version", "count", "out-of-bounds", "overlap", "wrong-type"])
def test_image_table_parser_checks_semantics_after_crc(held_source, fault):
    with zipfile.ZipFile(held_source) as archive:
        image = bytearray(archive.read("downgrade/aml_upgrade_package_enc.img"))
    if fault == "crc": image[-1] ^= 1
    if fault == "version": struct.pack_into("<I", image, 4, 3)
    if fault == "count": struct.pack_into("<I", image, 24, 20)
    if fault == "out-of-bounds": struct.pack_into("<Q", image, 64 + 16, len(image) + 8)
    if fault == "overlap": struct.pack_into("<Q", image, 64 + 576 + 16, 11008)
    if fault == "wrong-type": image[64 + 32:64 + 35] = b"BAD"
    if fault != "crc": struct.pack_into("<I", image, 0, zlib.crc32(image[4:]) ^ 0xFFFFFFFF)
    with pytest.raises(sd.AmlogicStockSdError):
        sd.inspect_image_pack(bytes(image))


def test_unknown_bytes_never_reach_zip_parser(tmp_path, monkeypatch):
    source = tmp_path / "wrong.zip"
    source.write_bytes(b"PK\x03\x04fake")
    monkeypatch.setattr(sd.zipfile, "ZipFile", lambda *_a, **_k: pytest.fail("untrusted archive parser reached"))
    with pytest.raises(sd.AmlogicStockSdError):
        sd.analyze_amlogic_stock_sd(source)


def test_synthetic_v2_image_table_round_trip_and_overlap_refusal():
    # This pure parser test runs even where the proprietary donor is absent.
    data = bytearray(64 + 19 * 576 + 19 * 8)
    for index, names in enumerate(sd._KINDS):
        offset = 64 + 19 * 576 + index * 8
        record = 64 + index * 576
        struct.pack_into("<IIQQQ", data, record, index, 0, 0, offset, 8)
        for start, name in zip((32, 288), names):
            data[record + start:record + start + len(name)] = name.encode()
        data[offset:offset + 8] = bytes([index]) * 8
    struct.pack_into("<IIIQII", data, 0, 0, 2, 0x27B51956, len(data), 8, 19)
    struct.pack_into("<I", data, 0, zlib.crc32(data[4:]) ^ 0xFFFFFFFF)
    result = sd.inspect_image_pack(bytes(data))
    assert len(result["items"]) == 19
    assert result["payloads"][("PARTITION", "recovery")] == bytes([17]) * 8
    struct.pack_into("<Q", data, 64 + 576 + 16, 64 + 19 * 576)
    struct.pack_into("<I", data, 0, zlib.crc32(data[4:]) ^ 0xFFFFFFFF)
    with pytest.raises(sd.AmlogicStockSdError, match="overlap"):
        sd.inspect_image_pack(bytes(data))
