"""Original synthetic CIMG components and genuine gzip/GNU newc fixtures.

No held firmware, device, stock script or framework facade is used. Root may
execute this module later; this Source packet never executes these tests.
"""
from __future__ import annotations

import gzip
import hashlib
import io
from pathlib import Path
import shutil
import struct
import subprocess
import zlib

import pytest

from dcent_toolbox.core import cv_overlay_package as cop
from dcent_toolbox.core import cv1835_bcb100_variant_evidence as evidence

def _cpio_root(tmp_path, *, archive_format="newc"):
    if shutil.which("cpio") is None:
        pytest.skip("GNU cpio is required for independent archive-format fixtures")
    root = tmp_path / ("root-" + archive_format)
    (root / "etc/init.d").mkdir(parents=True)
    (root / "etc/init.d/S10fixture").write_bytes(b"#!/bin/sh\n# synthetic stock fixture\n")
    (root / "etc/identity").write_bytes(b"synthetic CV root\n")
    result = subprocess.run(
        ["cpio", "--create", "--format=" + archive_format, "--owner=0:0", "--reproducible", "--quiet"],
        input=b"etc\netc/init.d\netc/init.d/S10fixture\netc/identity\n", cwd=root,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=10,
    )
    return result.stdout


def _first_member(archive):
    output = io.BytesIO()
    # Optional filename, nonzero time and OS details must survive unchanged.
    with gzip.GzipFile(filename="factory-root.cpio", fileobj=output, mode="wb", mtime=1700000000) as stream:
        stream.write(archive)
    return output.getvalue()


def _stock_component(raw):
    # Original synthetic fixture using the existing parser's declared format.
    header = bytearray(128)
    header[:4] = b"CIMG"
    struct.pack_into("<IIII", header, 4, 1, 64, 1, len(raw) + 64)
    header[20:27] = b"minerfs"
    struct.pack_into("<IIII", header, 64, 1, len(raw), 43008, zlib.crc32(raw))
    return bytes(header) + raw


def _raw(tmp_path):
    return _first_member(_cpio_root(tmp_path))


def test_valid_cimg_uses_existing_parser_and_preserves_exact_raw_first_member(tmp_path):
    raw = _raw(tmp_path)
    stock = _stock_component(raw)
    expected = cop.build_cv_minerfs_startup_payload(raw, capacity_bytes=1024 * 1024)
    actual = cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=1024 * 1024)
    parsed = evidence._parse_cimg("minerfs.gz", stock, hashlib.sha256(stock).hexdigest())
    assert actual.image == expected.image
    assert actual.image[:len(raw)] == raw
    assert actual.image.startswith(b"\x1f\x8b")
    assert not actual.image.startswith(b"CIMG")
    assert actual.manifest["input_sha256"] == hashlib.sha256(raw).hexdigest()
    source = actual.manifest["source_container"]
    assert source["sha256"] == hashlib.sha256(stock).hexdigest() == parsed.sha256
    assert source["raw_payload_sha256"] == parsed.inner_sha256
    assert source["header_sha256"] == hashlib.sha256(stock[:128]).hexdigest()
    assert source["header_bytes"] == 128
    assert source["declared_destination_lba"] == parsed.destination_lba == 43008
    assert source["payload_crc32"] == f"{zlib.crc32(raw):08x}"
    assert source["crc32_verified"] is True
    assert source["authenticated"] is source["rebuilt"] is False
    assert actual.manifest["output_format"] == "raw-gzip-members-not-cimg"


def test_raw_partition_capacity_excludes_the_source_wrapper(tmp_path):
    raw = _raw(tmp_path)
    expected = cop.build_cv_minerfs_startup_payload(raw, capacity_bytes=1024 * 1024)
    capacity = len(expected.image)
    padded_raw = raw + b"\xff" * (capacity - len(raw))
    stock = _stock_component(padded_raw)
    assert len(stock) > capacity
    actual = cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=capacity)
    assert actual.image == expected.image
    assert actual.manifest["output_bytes"] == capacity
    assert actual.manifest["capacity_scope"] == "raw-minerfs-partition-payload-bytes"
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=capacity - 1)


def test_raw_gzip_api_does_not_implicitly_strip_a_container(tmp_path):
    raw = _raw(tmp_path)
    stock = _stock_component(raw)
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload(stock, capacity_bytes=1024 * 1024)
    assert cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=1024 * 1024).image.startswith(raw)


@pytest.mark.parametrize("offset", [0, 4, 8, 12, 16, 20, 64, 68, 72, 76, 80])
def test_existing_cimg_header_contract_is_fully_enforced(tmp_path, offset):
    malformed = bytearray(_stock_component(_raw(tmp_path)))
    malformed[offset] ^= 1
    with pytest.raises(cop.PayloadContractError, match="CIMG"):
        cop.build_cv_minerfs_startup_payload_from_cimg(bytes(malformed), capacity_bytes=1024 * 1024)


@pytest.mark.parametrize("kind", ["truncated", "bad-gzip-crc", "not-newc"])
def test_valid_cimg_crc_does_not_replace_gzip_and_newc_validation(tmp_path, kind):
    raw = _raw(tmp_path)
    if kind == "truncated":
        raw = raw[:-5]
    elif kind == "bad-gzip-crc":
        bad = bytearray(raw)
        bad[-8] ^= 1
        raw = bytes(bad)
    else:
        raw = gzip.compress(b"gzip containing arbitrary data", mtime=0)
    stock = _stock_component(raw)
    assert evidence._parse_cimg("minerfs.gz", stock, hashlib.sha256(stock).hexdigest()).crc32_verified
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=1024 * 1024)


def test_cimg_adapter_retains_explicit_nonpadding_tail_replacement(tmp_path):
    raw = _raw(tmp_path)
    stock = _stock_component(raw + gzip.compress(b"existing extension", mtime=0))
    with pytest.raises(cop.PayloadContractError, match="explicit"):
        cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=1024 * 1024)
    actual = cop.build_cv_minerfs_startup_payload_from_cimg(
        stock, capacity_bytes=1024 * 1024, replace_existing_tail=True, board_target="cv-fixture")
    assert actual.image.startswith(raw)
    assert actual.manifest["board_target"] == "cv-fixture"
    assert actual.manifest["nonpadding_suffix_replaced_explicitly"] is True
    for name in ("authorizes_execution", "authorizes_native_installation", "device_write_performed",
                 "persistent_hook_installed_on_device", "stock_startup_unpacking_qualified",
                 "hardware_boot_or_mining_qualified"):
        assert actual.manifest[name] is False


def test_cimg_adapter_retains_decoded_bound(tmp_path):
    stock = _stock_component(_raw(tmp_path))
    with pytest.raises(cop.PayloadContractError, match="bound"):
        cop.build_cv_minerfs_startup_payload_from_cimg(stock, capacity_bytes=1024 * 1024, max_unpacked_bytes=1)


@pytest.mark.parametrize("value", [b"", b"CIMG" + b"\0" * 124, bytearray(b"CIMG" + b"\0" * 128)])
def test_cimg_adapter_requires_bounded_immutable_component_bytes(value):
    with pytest.raises(cop.PayloadContractError):
        cop.build_cv_minerfs_startup_payload_from_cimg(value, capacity_bytes=1024 * 1024)
