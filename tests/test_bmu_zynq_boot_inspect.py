"""Bounded boot-loader observations and exact published S23e artifact controls."""
from __future__ import annotations

import binascii
import csv
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import struct
import subprocess
import sys

import pytest

from dcent_toolbox.bmu.parser import BmuSingleHeader
from dcent_toolbox.bmu import zynq_boot_inspect as inspect
from dcent_toolbox.core.zynq_boot_image import analyze_zynq_boot_image
from dcent_toolbox.core.zynq_boot_signatures import ZynqBootSignatureError, verify_zynq_boot_signatures


def test_adjacent_environment_entries_and_unterminated_tail_are_distinct():
    result = inspect._environment(b"first=one\0second=two\0preboot=\0preboot=final\0tail=not-terminated", 123)
    assert result["first"] == [{"value": "one", "boot_file_offset": 123}]
    assert result["second"] == [{"value": "two", "boot_file_offset": 133}]
    assert [row["value"] for row in result["preboot"]] == ["", "final"]
    assert "tail" not in result


@pytest.mark.parametrize("kind", ("gzip", "xz"))
def test_optional_ikconfig_validates_complete_markers_and_stream(kind):
    config = b"# TEST embedded configuration\nCONFIG_EXT2_FS=y\n# CONFIG_SQUASHFS is not set\n"
    decoded = b"TEST prefix" + b"IKCFG_ST" + gzip.compress(config, mtime=0) + b"IKCFG_ED"
    compressed = gzip.compress(decoded, mtime=0) if kind == "gzip" else lzma.compress(decoded)
    payload = bytearray(128)
    payload.extend(compressed + b"TESTTAIL")
    struct.pack_into("<III", payload, 36, 0x016f2818, 0, len(payload))
    result = inspect._kernel_config(bytes(payload))
    assert result["config"] == inspect._pin(config)
    assert result["flags"]["CONFIG_EXT2_FS"] == "y" and result["flags"]["CONFIG_SQUASHFS"] == "not_set"
    assert result["zimage_compression"] == kind and result["stream_trailing_bytes"] == 8
    assert result["stream_offset_in_kernel_payload"] == 128 and not result["runtime_behavior_verified"]


def test_absent_ikconfig_does_not_guess_kernel_capabilities():
    assert inspect._kernel_config(b"TEST opaque kernel")["flags"] == {}
    assert inspect._kernel_config(b"TEST opaque kernel")["status"] == "not_observed"


@pytest.mark.parametrize("cause", ("truncated", "tail", "second", "crc", "budget"))
def test_ramdisk_decoder_has_no_partial_or_multiple_stream_fallback(cause):
    compressed = gzip.compress(b"TEST ordinary filesystem bytes", mtime=0)
    bad = {"truncated": compressed[:-1], "tail": compressed + b"X", "second": compressed + compressed,
           "crc": compressed[:-8] + b"X" * 8, "budget": compressed}[cause]
    with pytest.raises(ValueError):
        inspect._gunzip(bad, 4 if cause == "budget" else 4096)


@pytest.fixture(scope="module")
def held():
    path = os.environ.get("DCENT_S23E_TEST_BMU")
    if not path:
        pytest.skip("explicit retained published S23e BMU path required for actual artifact controls")
    path = Path(path)
    raw = path.read_bytes()
    assert len(raw) == 19625854
    assert hashlib.sha256(raw).hexdigest() == "ae5c7ba7ad9fc676ed3440ce1e10db314fa9627c1d917e7d4fd3f229652458d1"
    return path, raw


def descriptor(raw, name):
    return next(row for row in BmuSingleHeader.from_bytes(raw[:2048]).files if row.name == name)


def test_actual_s23e_bootgen_checks_all_four_certificates(held):
    _, raw = held
    result = inspect.inspect_zynq_bmu_boot(raw, check_bootgen_signatures=True)
    check = result["bootgen_signature_check"]
    assert check["image_sha256"] == result["bootgen"]["image_sha256"]
    assert check["embedded_primary_key_block_sha256"] == (
        "3545b6de1ff44ee4295270cc6d0ff730f861db9ce32f70f2980619faf0f34dc1"
    )
    assert result["bootgen"]["signature_cryptographically_verified_count"] == 4
    assert [cert["role"] for cert in check["certificates"]] == [
        "header_tables", "fsbl", "partition_1", "partition_2",
    ]
    assert check["certificates"][1]["signed_ranges"] == [
        {"offset": 0, "bytes": 2208}, {"offset": 5888, "bytes": 132608},
    ]
    assert not check["trust_anchor_admitted"] and not result["bootgen"]["authenticated"]
    assert not result["proof_scope"]["install_authority"]


@pytest.mark.parametrize(("role", "offset", "message"), (
    ("header certificate data", 0x1048, "header_tables signature"),
    ("boot register initialization data", 0x100, "fsbl signature"),
    ("FSBL payload", 0x1800, "fsbl signature"),
    ("programmable logic payload", 0x22000, "partition_1 signature"),
    ("U-Boot payload", 0x220100, "partition_2 signature"),
    ("secondary-key signature", 0x1040 + 0x4C0, "header_tables secondary key signature"),
))
def test_actual_s23e_bootgen_rejects_changed_signed_bytes(held, role, offset, message):
    _, raw = held
    boot = descriptor(raw, "BOOT.bin")
    mutation = bytearray(raw[boot.data_offset:boot.data_offset + boot.size])
    mutation[offset] ^= 1
    changed = bytes(mutation)
    assert analyze_zynq_boot_image(changed).authentication_certificate_present_count == 4, role
    with pytest.raises(ZynqBootSignatureError, match=message):
        verify_zynq_boot_signatures(changed)


def test_normal_cli_reports_bootgen_signature_before_other_artifact_evidence(held, tmp_path):
    path, raw = held
    command = [sys.executable, "-m", "dcent_toolbox", "--json", "describe-zynq-boot"]
    flag = "--verify-bootgen-signatures"
    valid = subprocess.run([*command, str(path), flag], capture_output=True, check=True, timeout=60)
    assert json.loads(valid.stdout)["describe"]["bootgen"]["signature_cryptographically_verified_count"] == 4

    corrupted_path = tmp_path / "BOOT-BODY-CORRUPTION.bmu"
    body = bytearray(raw)
    body[descriptor(raw, "BOOT.bin").data_offset + 0x1800] ^= 1
    corrupted_path.write_bytes(body)
    invalid = subprocess.run([*command, str(corrupted_path), flag], capture_output=True, timeout=60)
    assert invalid.returncode == 3
    verdict = json.loads(invalid.stdout)
    assert verdict["overall"] == "FAIL_BOOTGEN_SIGNATURE" and verdict["detail"].endswith("fsbl signature")
    assert path.read_bytes() == raw


def test_actual_s23e_boot_nand_loader_and_kernel_capabilities(held):
    _path, raw = held
    result = inspect.inspect_zynq_bmu_boot(raw)
    assert result["schema"] == inspect.SCHEMA and result["input"] == inspect._pin(raw)
    assert result["bootgen"]["partition_count"] == 3
    assert result["bootgen"]["authentication_certificate_present_count"] == 4
    assert not result["bootgen"]["authenticated"]
    for row in result["components"]:
        assert row["signature_sha256"] == hashlib.sha256(raw[row["signature_offset"]:row["signature_offset"] + 256]).hexdigest()
        assert row["signature_cryptographically_verified"] is False
    tree = result["device_tree"]
    assert tree["memory_declarations"] == [{"address": 0, "bytes": 256 * 1024**2}]
    nand = tree["nand_controllers"][0]
    assert nand["controller_register_cells"] == [0xe1000000, 16 * 1024**2]
    assert nand["declared_partition_span_bytes"] == 256 * 1024**2
    assert [row["offset"] for row in nand["partitions"]] == [value * 1024**2 for value in (0, 40, 72, 80, 82, 96, 112, 168)]
    assert [row["bytes"] for row in nand["partitions"]] == [value * 1024**2 for value in (40, 32, 8, 2, 14, 16, 56, 88)]
    plan = result["loader_plan"]
    assert plan["supported_standard_contract"] and plan["component_staging_within_declared_RAM_and_nonoverlapping"]
    assert [(row["filename"], row["address"]) for row in plan["files"]] == [
        ("uImage", 0x02000000), ("devicetree.dtb", 0x03000000), ("update.image.gz", 0x03800000)]
    assert plan["selected_modeboot_unknown"] and not plan["automatic_boot_authority"]
    config = result["kernel"]["embedded_config"]
    assert config["config"]["sha256"] == "73fabf0110cb0717e135312965b828b629ac7d965219ebbcd03ef75c5330dbe5"
    for name in ("CONFIG_EXT2_FS", "CONFIG_EXT4_FS", "CONFIG_RD_GZIP", "CONFIG_MMC_SDHCI_OF_ARASAN",
                 "CONFIG_MTD_OF_PARTS", "CONFIG_MTD_NAND_PL35X", "CONFIG_I2C_CADENCE"):
        assert config["flags"][name] == "y"
    assert config["flags"]["CONFIG_SQUASHFS"] == "not_set"
    assert result["update_ramdisk"]["decoded"] == {"bytes": 32 * 1024**2,
        "sha256": "cd4a8075415beab11dae65255f2199226ada03176acf8cabbd8a127583b16ae9"}
    assert all(value is False for key, value in result["proof_scope"].items() if key not in ("device_contact", "network_contact"))


@pytest.mark.parametrize("cause", ("short", "tail", "kernel-header-crc", "kernel-data-crc", "wrong-arch", "nand-overlap"))
def test_actual_s23e_corruption_and_architecture_controls(held, cause):
    _path, source = held
    raw = bytearray(source)
    if cause == "short":
        raw.pop()
    elif cause == "tail":
        raw.append(0)
    elif cause.startswith("kernel") or cause == "wrong-arch":
        row = descriptor(source, "uImage")
        if cause == "kernel-header-crc":
            raw[row.data_offset + 8] ^= 1
        elif cause == "kernel-data-crc":
            raw[row.data_offset + 64 + 100] ^= 1
        else:
            raw[row.data_offset + 29] = 3
            raw[row.data_offset + 4:row.data_offset + 8] = b"\0" * 4
            struct.pack_into(">I", raw, row.data_offset + 4,
                binascii.crc32(raw[row.data_offset:row.data_offset + 64]) & 0xffffffff)
    else:
        row = descriptor(source, "devicetree.dtb")
        old = struct.pack(">II", 0x02800000, 0x02000000)
        tree = bytes(raw[row.data_offset:row.data_offset + row.size])
        assert tree.count(old) == 1
        changed = tree.replace(old, struct.pack(">II", 0x01000000, 0x02000000))
        raw[row.data_offset:row.data_offset + row.size] = changed
    with pytest.raises(ValueError):
        inspect.inspect_zynq_bmu_boot(bytes(raw))


def test_actual_staging_collision_is_reported_without_boot_or_authentication_claim(held):
    _path, raw = held
    old, new = b"kernel_load_address=0x2000000", b"kernel_load_address=0x3000000"
    assert raw.count(old) == 1
    result = inspect.inspect_zynq_bmu_boot(raw.replace(old, new))
    plan = result["loader_plan"]
    assert plan["supported_standard_contract"]
    assert not plan["component_staging_within_declared_RAM_and_nonoverlapping"]
    assert "kernel overlaps devicetree" in plan["staging_issues"]
    assert not result["proof_scope"]["signature_authentication_verified"]


def test_unknown_default_loader_has_no_guessed_plan(held):
    _path, raw = held
    old = b"sdboot=if mmcinfo; then echo Copying Linux from SD to RAM... && load mmc 0"
    assert raw.count(old) == 1
    result = inspect.inspect_zynq_bmu_boot(raw.replace(old, old.replace(b"load mmc 0", b"load xyz 0")))
    assert not result["loader_plan"]["supported_standard_contract"]
    assert "outside the observed standard" in result["loader_plan"]["unresolved"]


@pytest.mark.parametrize("format_name", ("json", "csv"))
@pytest.mark.parametrize("before", (True, False))
def test_normal_cli_exact_artifact_and_machine_formats(held, before, format_name):
    path, raw = held
    arguments = ["describe-zynq-boot", str(path)]
    arguments = ["--" + format_name, *arguments] if before else [*arguments, "--" + format_name]
    process = subprocess.run([sys.executable, "-m", "dcent_toolbox", *arguments],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    assert process.returncode == 0, process.stdout.decode(errors="replace") + process.stderr.decode(errors="replace")
    if format_name == "json":
        result = json.loads(process.stdout)
        described = result["describe"]
    else:
        rows = list(csv.DictReader(io.StringIO(process.stdout.decode())))
        assert len(rows) == 1
        result = rows[0]
        described = json.loads(result["describe"])
    assert result["overall"] == "DESCRIBED_BOOT_COMPONENTS" and result["device_contact"] == "none"
    assert described["input"] == inspect._pin(raw) and described["loader_plan"]["supported_standard_contract"]
    assert path.read_bytes() == raw
