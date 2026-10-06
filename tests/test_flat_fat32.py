"""Actual retained FAT bytes and adversarial allocation/name controls."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct

import pytest

from dcent_toolbox.core.flat_fat32 import read_flat_fat32

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "internal development notes"


@pytest.fixture(scope="module")
def actual():
    name = "/root/dcent-beta-am2-20260907/intermediate-sd-images/dcentos-s17pro-sd.img"
    path = (
        Path(r"\\wsl.localhost\Ubuntu-22.04" + name.replace("/", "\\"))
        if os.name == "nt"
        else Path(name)
    )
    if not path.is_file():
        pytest.skip("retained intermediate FAT fixture unavailable")
    image = path.read_bytes()
    record = json.loads((EVIDENCE / "seven-fat32-probe-v1.json").read_text())
    assert hashlib.sha256(image).hexdigest() == record["image"]["sha256"]
    return image[1048576 : 97 * 1048576], record["files"]


def decode(raw, expected):
    return read_flat_fat32(raw, label="DCENTOS", limits={name: 8 * 1048576 for name in expected})


def layout(raw):
    reserved = struct.unpack_from("<H", raw, 14)[0]
    fat_sectors = struct.unpack_from("<I", raw, 36)[0]
    data = (reserved + 2 * fat_sectors) * 512
    size = raw[13] * 512
    root = struct.unpack_from("<I", raw, 44)[0]
    directory = data + (root - 2) * size
    entries = []
    cluster = root
    while cluster < 0x0FFFFFF8:
        offset = data + (cluster - 2) * size
        entries.extend(range(offset, offset + size, 32))
        cluster = struct.unpack_from("<I", raw, reserved * 512 + cluster * 4)[0] & 0x0FFFFFFF
    return reserved * 512, fat_sectors * 512, data, size, root, directory, entries


def mutate_fat(raw, cluster, value):
    start, size, *_ = layout(raw)
    for offset in (start + cluster * 4, start + size + cluster * 4):
        struct.pack_into("<I", raw, offset, value)


def file_entry(raw):
    return next(p for p in layout(raw)[-1] if raw[p] not in (0, 0xE5) and raw[p + 11] == 0x20)


def first_cluster(raw, entry):
    return (
        struct.unpack_from("<H", raw, entry + 20)[0] * 65536
        + struct.unpack_from("<H", raw, entry + 26)[0]
    )


def test_complete_actual_boot_contents(actual):
    raw, expected = actual
    files = decode(raw, expected)
    assert {
        name: {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        for name, body in files.items()
    } == expected


@pytest.mark.parametrize(
    "field,offset,fmt,value",
    [
        ("sector_size", 11, "H", 1024),
        ("cluster_size", 13, "B", 4),
        ("reserved", 14, "H", 1),
        ("single_fat", 16, "B", 1),
        ("fat16_root", 17, "H", 32),
        ("short_size", 19, "H", 10),
        ("fat16_size", 22, "H", 2),
        ("partition_size", 32, "I", 196607),
        ("fat_size_zero", 36, "I", 0),
        ("active_fat", 40, "H", 128),
        ("version", 42, "H", 1),
        ("root_zero", 44, "I", 0),
        ("root_outside", 44, "I", 0x123456),
        ("fsinfo_sector", 48, "H", 2),
        ("backup_sector", 50, "H", 8),
        ("boot_signature", 510, "H", 0),
    ],
)
def test_boot_geometry_refusals(actual, field, offset, fmt, value):
    raw, expected = actual
    changed = bytearray(raw)
    for base in (0, 6 * 512):
        struct.pack_into("<" + fmt, changed, base + offset, value)
    with pytest.raises(ValueError):
        decode(bytes(changed), expected)


@pytest.mark.parametrize(
    "kind",
    [
        "backup_disagreement",
        "boot_label",
        "fat_type",
        "fsinfo_lead",
        "fsinfo_structure",
        "fsinfo_trailer",
        "free_count",
        "next_hint",
        "fat_copies",
        "reserved_fat",
        "root_loop",
        "file_loop",
        "file_truncate",
        "file_overlong",
        "file_crosslink",
        "orphan_allocation",
        "deleted_entry",
        "volume_label",
        "directory_file",
        "unknown_short_name",
        "lfn_checksum",
        "lfn_order",
        "lfn_reserved",
        "file_size",
        "nonzero_file_tail",
        "hidden_entry_after_end",
    ],
)
def test_allocation_and_name_faults(actual, kind):
    raw, expected = actual
    changed = bytearray(raw)
    fat, fat_size, data, cluster_size, root, directory, entries = layout(raw)
    entry = file_entry(raw)
    first = first_cluster(raw, entry)
    lfn = next(p for p in entries if raw[p + 11] == 0x0F)
    if kind == "backup_disagreement":
        changed[6 * 512 + 3] ^= 1
    elif kind == "boot_label":
        changed[71] ^= 1
        changed[6 * 512 + 71] ^= 1
    elif kind == "fat_type":
        changed[82] ^= 1
        changed[6 * 512 + 82] ^= 1
    elif kind.startswith("fsinfo_"):
        offset = {"fsinfo_lead": 0, "fsinfo_structure": 484, "fsinfo_trailer": 508}[kind]
        changed[512 + offset] ^= 1
    elif kind == "free_count":
        struct.pack_into("<I", changed, 512 + 488, 0)
    elif kind == "next_hint":
        struct.pack_into("<I", changed, 512 + 492, 1)
    elif kind == "fat_copies":
        changed[fat + first * 4] ^= 1
    elif kind == "reserved_fat":
        mutate_fat(changed, 0, 0)
    elif kind == "root_loop":
        mutate_fat(changed, root, root)
    elif kind == "file_loop":
        mutate_fat(changed, first, first)
    elif kind == "file_truncate":
        mutate_fat(changed, first, 0x0FFFFFFF)
    elif kind == "file_overlong":
        struct.pack_into("<I", changed, entry + 28, 1)
    elif kind == "file_crosslink":
        struct.pack_into("<H", changed, entry + 20, root >> 16)
        struct.pack_into("<H", changed, entry + 26, root & 65535)
    elif kind == "orphan_allocation":
        free = next(
            c for c in range(2, 100000) if struct.unpack_from("<I", raw, fat + c * 4)[0] == 0
        )
        mutate_fat(changed, free, 0x0FFFFFFF)
        struct.pack_into("<I", changed, 512 + 488, 0xFFFFFFFF)
    elif kind == "deleted_entry":
        changed[entry] = 0xE5
    elif kind == "volume_label":
        changed[directory] ^= 1
    elif kind == "directory_file":
        changed[entry + 11] |= 0x10
    elif kind == "unknown_short_name":
        changed[entry] ^= 1
    elif kind == "lfn_checksum":
        changed[lfn + 13] ^= 1
    elif kind == "lfn_order":
        changed[lfn] ^= 1
    elif kind == "lfn_reserved":
        changed[lfn + 12] = 1
    elif kind == "file_size":
        struct.pack_into("<I", changed, entry + 28, 9 * 1048576)
    elif kind == "nonzero_file_tail":
        size = struct.unpack_from("<I", raw, entry + 28)[0]
        assert size % cluster_size
        last = first
        while True:
            following = struct.unpack_from("<I", raw, fat + last * 4)[0] & 0x0FFFFFFF
            if following >= 0x0FFFFFF8:
                break
            last = following
        changed[data + (last - 2) * cluster_size + size % cluster_size] = 1
    elif kind == "hidden_entry_after_end":
        end = next(p for p in entries if raw[p] == 0)
        changed[end + 1] = 1
    with pytest.raises(ValueError):
        decode(bytes(changed), expected)


def test_valid_content_change_is_visible_not_misclassified_as_structure(actual):
    raw, expected = actual
    changed = bytearray(raw)
    entry = file_entry(raw)
    _, _, data, size, *_ = layout(raw)
    changed[data + (first_cluster(raw, entry) - 2) * size] ^= 1
    files = decode(bytes(changed), expected)
    assert (
        sum(
            hashlib.sha256(body).hexdigest() != expected[name]["sha256"]
            for name, body in files.items()
        )
        == 1
    )


@pytest.mark.parametrize(
    "contract",
    [
        {"../boot.bin": 10},
        {"boot.bin": 0},
        {"boot.bin": 49 * 1048576},
        {"boot.bin": 8 * 1048576, "BOOT.BIN": 8 * 1048576},
    ],
)
def test_invalid_caller_contract(actual, contract):
    with pytest.raises(ValueError):
        read_flat_fat32(actual[0], label="DCENTOS", limits=contract)


def test_missing_expected_file_and_wrong_target_label(actual):
    raw, expected = actual
    with pytest.raises(ValueError):
        decode(raw, dict(expected, unknown={}))
    with pytest.raises(ValueError):
        read_flat_fat32(raw, label="OTHER", limits={name: 8 * 1048576 for name in expected})


@pytest.mark.parametrize("delta", [-1, 1])
def test_exact_partition_extent(actual, delta):
    raw, expected = actual
    with pytest.raises(ValueError):
        decode(raw[:-1] if delta < 0 else raw + b"\0", expected)
