# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the K230 Udisk FAT32 + AUP package parser (core/k230_aup.py).

Offline: the builder emits format-compatible packages the parser must accept
(round-trip), tampering fails closed on the exact guard, and the item/NAND-map
semantics are pinned to the values decoded from the real 2026-04-02 stock
Nano 3S release (recorded in
research/avalon/K230_UDISK_AUP_FORMAT.md; the 33 MB artifact
itself lives in the firmware archive, not the test tree).
"""

from __future__ import annotations

import struct

import pytest

from dcent_toolbox.core.k230_aup import (
    K230AupError,
    K230AupItemSpec,
    build_k230_aup,
    parse_k230_aup,
)


def _specs() -> list[K230AupItemSpec]:
    return [
        K230AupItemSpec(
            name="uboot",
            data=b"U-BOOT" * 1000,
            nand_a=(0x100000, 0x200000),
            nand_b=(0x300000, 0x200000),
        ),
        K230AupItemSpec(
            name="uboot_env",
            data=b"bootcmd=test\0",
            nand_a=(0x500000, 0x80000),
            nand_b=(0x580000, 0x80000),
        ),
        K230AupItemSpec(
            name="rtt",
            data=b"\x00" * 4096,
            nand_a=(0x600000, 0x400000),
            nand_b=(0x600000, 0x400000),
        ),
        K230AupItemSpec(
            name="linux",
            data=b"KERNEL" * 8192,
            nand_a=(0xA00000, 0x800000),
            nand_b=(0xA00000, 0x800000),
        ),
        K230AupItemSpec(
            name="rootfs",
            data=b"ROOTFS" * 65536,
            nand_a=(0x1200000, 0x3000000),
            nand_b=(0x1200000, 0x3000000),
        ),
        K230AupItemSpec(
            name="app",
            data=b"APP" * 16384,
            nand_a=(0x4200000, 0xC00000),
            nand_b=(0x4200000, 0xC00000),
        ),
    ]


def test_build_parse_roundtrip():
    blob = build_k230_aup(_specs(), product="Nano3s", hardware_tag="N_MM1v1_X1")
    aup = parse_k230_aup(blob)
    assert aup.vendor == "canaan"
    assert aup.product == "Nano3s"
    assert aup.soc == "k230"
    assert aup.hardware_tag == "N_MM1v1_X1"
    assert [i.name for i in aup.items] == [s.name for s in _specs()]
    payloads = aup.payloads(blob)
    for spec in _specs():
        assert payloads[spec.name] == spec.data


def test_payloads_sequential_from_0x800():
    blob = build_k230_aup(_specs())
    aup = parse_k230_aup(blob)
    offsets = [i.data_offset for i in aup.items]
    assert offsets[0] == 0x800
    for a, b in zip(aup.items, aup.items[1:]):
        assert a.data_offset + a.data_size == b.data_offset
    assert aup.items[-1].data_offset + aup.items[-1].data_size == len(blob)


def test_tampered_payload_fails_sha256():
    blob = bytearray(build_k230_aup(_specs()))
    blob[0x900] ^= 0xFF  # inside the first item's payload
    aup = parse_k230_aup(bytes(blob))  # structure still parses
    with pytest.raises(K230AupError, match="SHA-256 mismatch"):
        aup.payloads(bytes(blob))


def test_nonsequential_payloads_rejected():
    blob = bytearray(build_k230_aup(_specs()))
    # corrupt the second item's data_offset by +1
    base = 0xB8 + 1 * 0x48
    off = struct.unpack_from(">I", blob, base + 0x10)[0]
    struct.pack_into(">I", blob, base + 0x10, off + 1)
    with pytest.raises(K230AupError, match="not sequential"):
        parse_k230_aup(bytes(blob))


def test_bad_leading_magic_rejected():
    with pytest.raises(K230AupError, match="leading u32"):
        parse_k230_aup(b"\x00" * 0x800)


def test_rejects_duplicate_and_truncated_item_records():
    item = _specs()[0]
    with pytest.raises(K230AupError, match="duplicate AUP item"):
        parse_k230_aup(build_k230_aup([item, item]))
    with pytest.raises(K230AupError, match="truncated AUP item record"):
        parse_k230_aup(build_k230_aup([item])[:0xD0])


def test_nand_map_sorted_by_offset():
    aup = parse_k230_aup(build_k230_aup(list(reversed(_specs()))))
    rows = aup.nand_map()
    offsets = [int(r["nand_offset"], 16) for r in rows]
    assert offsets == sorted(offsets)
    by_name = {r["name"]: r for r in rows}
    assert by_name["uboot"]["nand_offset"] == "0x00100000"
    assert by_name["uboot"]["nand_offset_a"] == "0x00100000"
    assert by_name["uboot"]["nand_offset_b"] == "0x00300000"
    assert by_name["uboot_env"]["nand_offset_b"] == "0x00580000"
    assert by_name["app"]["nand_size"] == 0xC00000


def test_field_semantics_match_stock_decode():
    """The record layout pinned to the real 2026-04-02 stock Nano 3S package:
    BE (data_offset, data_size, nand_a, nand_b) + SHA-256 at +0x28."""
    blob = build_k230_aup(_specs())
    aup = parse_k230_aup(blob)
    uboot = aup.items[0]
    assert uboot.nand_a == (0x100000, 0x200000)
    assert uboot.nand_b == (0x300000, 0x200000)
    env = aup.items[1]
    assert env.name == "uboot_env"
    assert env.nand_a == (0x500000, 0x80000)  # env slot A
    assert env.nand_b == (0x580000, 0x80000)  # env slot B (redundant copy)
    # Raw bytes: big-endian fields at +0x10.
    base = 0xB8 + 1 * 0x48
    raw = struct.unpack_from(">6I", blob, base + 0x10)
    assert raw == (env.data_offset, env.data_size, 0x500000, 0x80000, 0x580000, 0x80000)
