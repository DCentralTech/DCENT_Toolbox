# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import struct
import zlib

import pytest

from dcent_toolbox.core.flattened_device_tree import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_MAGIC,
    FDT_PROP,
)
from dcent_toolbox.core.k230_nano3_gate import (
    NANO3_MEMORY_REG,
    NANO3_MTD_PARTITIONS,
    Nano3GateError,
    build_nano3_linux_rootfs_gate,
    validate_nano3_linux,
    validate_nano3_rootfs_ubi,
)


def _align4(data: bytes) -> bytes:
    return data + b"\x00" * ((-len(data)) % 4)


def _build_dtb(*, memory=NANO3_MEMORY_REG, rootfs_a="rootfs_ubi_a") -> bytes:
    names = (
        "compatible", "model", "device_type", "reg", "status", "dr_mode",
        "serial0", "stdout-path", "label",
    )
    strings = b""
    offsets = {}
    for name in names:
        offsets[name] = len(strings)
        strings += name.encode() + b"\x00"

    def begin(name: str) -> bytes:
        return struct.pack(">I", FDT_BEGIN_NODE) + _align4(name.encode() + b"\x00")

    def prop(name: str, value: bytes) -> bytes:
        return (
            struct.pack(">III", FDT_PROP, len(value), offsets[name])
            + _align4(value)
        )

    def text(name: str, value: str) -> bytes:
        return prop(name, value.encode() + b"\x00")

    def node(name: str, properties=(), children=()) -> bytes:
        return (
            begin(name)
            + b"".join(properties)
            + b"".join(children)
            + struct.pack(">I", FDT_END_NODE)
        )

    partition_nodes = []
    for child, label, offset, size in NANO3_MTD_PARTITIONS:
        if child == "partition@1400000":
            label = rootfs_a
        partition_nodes.append(
            node(
                child,
                (
                    text("label", label),
                    prop("reg", struct.pack(">II", offset, size)),
                ),
            )
        )
    partitions = node("partitions", children=partition_nodes)
    nand = node("spi-nand@0", (text("status", "okay"),), (partitions,))
    spi = node("spi@91584000", (text("status", "okay"),), (nand,))
    soc = node(
        "soc",
        children=(
            node("serial@91400000", (text("status", "okay"),)),
            node(
                "usb@91500000",
                (text("status", "okay"), text("dr_mode", "peripheral")),
            ),
            node("usb@91540000", (text("status", "disabled"),)),
            spi,
        ),
    )
    structure = begin("") + prop(
        "compatible", b"canaan,k230-nano3\x00canaan,kendryte-k230\x00"
    )
    structure += text("model", "Canaan Avalon Nano 3 (DCENT)")
    structure += node(
        "aliases", (text("serial0", "/soc/serial@91400000"),)
    )
    structure += node("chosen", (text("stdout-path", "serial0:115200n8"),))
    structure += node(
        "memory@0",
        (
            text("device_type", "memory"),
            prop("reg", struct.pack(">4I", *memory)),
        ),
    )
    structure += soc + struct.pack(">II", FDT_END_NODE, FDT_END)

    reserve_offset = 40
    reserve = bytes(16)
    structure_offset = reserve_offset + len(reserve)
    strings_offset = structure_offset + len(structure)
    total_size = strings_offset + len(strings)
    header = struct.pack(
        ">10I",
        FDT_MAGIC,
        total_size,
        structure_offset,
        strings_offset,
        reserve_offset,
        17,
        16,
        0,
        len(strings),
        len(structure),
    )
    return header + reserve + structure + strings


def _build_linux(*, memory=NANO3_MEMORY_REG, rootfs_a="rootfs_ubi_a") -> bytes:
    components = (b"\x1f\x8b\x09fake-kernel", b"a\n", _build_dtb(
        memory=memory, rootfs_a=rootfs_a
    ))
    multi = struct.pack(">4I", *(len(item) for item in components), 0)
    for item in components:
        multi += _align4(item)
    # mkimage does not require the final alignment bytes to be omitted. The
    # gate accepts zero padding, matching real dumpimage output.
    header = bytearray(64)
    struct.pack_into(
        ">7I4B32s",
        header,
        0,
        0x27051956,
        0,
        0,
        len(multi),
        0,
        0,
        zlib.crc32(multi) & 0xFFFFFFFF,
        5,
        26,
        4,
        1,
        b"linux".ljust(32, b"\x00"),
    )
    struct.pack_into(">I", header, 4, zlib.crc32(header) & 0xFFFFFFFF)
    payload = struct.pack("<I", 0) + bytes(header) + multi
    outer = bytearray(0x210)
    outer[:4] = b"K230"
    struct.pack_into("<ii", outer, 4, len(payload), 0)
    outer[0x0C:0x2C] = hashlib.sha256(payload).digest()
    return bytes(outer) + payload


def _build_rootfs() -> bytes:
    def ubi_crc(data: bytes) -> int:
        return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF

    record = bytearray(172)
    struct.pack_into(">III", record, 0, 2, 1, 0)
    record[12] = 1
    struct.pack_into(">H", record, 14, len(b"rootfs"))
    record[16:22] = b"rootfs"
    struct.pack_into(">I", record, 168, ubi_crc(record[:168]))

    pebs = []
    for volume_id, logical_number in (
        (0x7FFFEFFF, 0),
        (0x7FFFEFFF, 1),
        (0, 0),
        (0, 1),
    ):
        peb = bytearray(b"\xff" * 0x20000)
        peb[:64] = bytes(64)
        peb[:4] = b"UBI#"
        peb[4] = 1
        struct.pack_into(">II", peb, 16, 0x800, 0x1000)
        struct.pack_into(">I", peb, 24, 1)
        struct.pack_into(">I", peb, 60, ubi_crc(peb[:60]))

        vid = bytearray(64)
        vid[:4] = b"UBI!"
        vid[4] = 1
        vid[5] = 1
        struct.pack_into(">II", vid, 8, volume_id, logical_number)
        struct.pack_into(">I", vid, 60, ubi_crc(vid[:60]))
        peb[0x800 : 0x800 + len(vid)] = vid
        if volume_id == 0x7FFFEFFF:
            peb[0x1000 : 0x1000 + len(record)] = record
        pebs.append(peb)
    return b"".join(pebs)


def test_valid_packaged_linux_and_rootfs_pass() -> None:
    linux = validate_nano3_linux(_build_linux())
    rootfs = validate_nano3_rootfs_ubi(_build_rootfs())

    assert linux.memory_reg == NANO3_MEMORY_REG
    assert linux.rootfs_mtd_indices == (8, 9)
    assert linux.usb_udc == "91500000.usb"
    assert rootfs.volume_id == 0
    assert rootfs.volume_name == "rootfs"


def test_missing_factory_memory_window_is_refused() -> None:
    with pytest.raises(Nano3GateError, match="memory@0"):
        validate_nano3_linux(_build_linux(memory=(0, 0, 0, 0x08000000)))


def test_rootfs_mtd_order_or_label_drift_is_refused() -> None:
    with pytest.raises(Nano3GateError, match="fixed-partition order"):
        validate_nano3_linux(_build_linux(rootfs_a="rootfs"))


def test_four_slot_gate_plan_cannot_write_bootloaders_or_data() -> None:
    result, evidence = build_nano3_linux_rootfs_gate(
        _build_linux(), _build_rootfs()
    )
    result.image.verify_all()
    plan = evidence["flash_plan_no_data_erase"]
    assert [item["name"] for item in plan["write_set"]] == [
        "linux_1", "linux_2", "rootfs_1", "rootfs_2",
    ]
    assert plan["erase_set"] == [
        {"offset": "0x01400000", "size": 0x01800000},
        {"offset": "0x02C00000", "size": 0x01800000},
    ]
    assert all(
        not item["name"].startswith(("spl", "uboot", "app", "data"))
        for item in plan["write_set"]
    )


def test_rootfs_geometry_and_identity_fail_closed() -> None:
    with pytest.raises(Nano3GateError, match="whole 128-KiB"):
        validate_nano3_rootfs_ubi(_build_rootfs()[:-1])
    wrong_name = bytearray(_build_rootfs())
    for peb_offset in (0, 0x20000):
        record_offset = peb_offset + 0x1000
        wrong_name[record_offset + 16 : record_offset + 22] = b"other!"
        record = wrong_name[record_offset : record_offset + 168]
        struct.pack_into(
            ">I",
            wrong_name,
            record_offset + 168,
            (zlib.crc32(record) ^ 0xFFFFFFFF) & 0xFFFFFFFF,
        )
    with pytest.raises(Nano3GateError, match="named 'rootfs'"):
        validate_nano3_rootfs_ubi(bytes(wrong_name))

    bad_crc = bytearray(_build_rootfs())
    bad_crc[50] ^= 1
    with pytest.raises(Nano3GateError, match="EC header CRC"):
        validate_nano3_rootfs_ubi(bytes(bad_crc))
