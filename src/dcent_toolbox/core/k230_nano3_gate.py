# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed offline gate for the Nano 3 custom Linux transition.

The first live Nano 3 experiments replaced too many layers at once and the
packaged Linux DTB omitted both usable RAM and the stock MTD enumeration.
This module validates the *packaged* K230/uImage bytes (not only the source
DTS) and builds the deliberately narrow follow-up artifact: Linux A/B plus
rootfs A/B, with the proven factory SPL, proper U-Boot, and environment left
untouched on NAND.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import struct
from typing import Dict, List, Sequence, Tuple
import zlib

from dcent_toolbox.core.flattened_device_tree import FdtDocument, parse_fdt
from dcent_toolbox.core.k230_flasher import plan_flash
from dcent_toolbox.core.k230_image_build import (
    K230ImageBuildError,
    image_map_for,
)
from dcent_toolbox.core.k230_secure_image import (
    K230_ENC_HASH,
    K230SecureImageError,
    parse_k230_secure_image,
)
from dcent_toolbox.core.kdimg import (
    KdimgBuildResult,
    KdimgError,
    KdimgPartSpec,
    build_kdimg,
)


NANO3_LINUX_SLOT_SIZE = 0x00800000
NANO3_ROOTFS_SLOT_SIZE = 0x01800000
NANO3_MEMORY_REG = (0x0, 0x00200000, 0x0, 0x07DFE000)
NANO3_USB_UDC = "91500000.usb"
NANO3_PEB_SIZE = 0x20000
NANO3_UBI_VID_OFFSET = 0x800
NANO3_UBI_DATA_OFFSET = 0x1000
UBI_LAYOUT_VOLUME_ID = 0x7FFFEFFF

# Child order is significant: factory U-Boot selects rootfs through the
# numeric mtd8/mtd9 bootargs. Keep the stock enumeration through data.
NANO3_MTD_PARTITIONS: Tuple[Tuple[str, str, int, int], ...] = (
    ("partition@0", "uboot_spl_a", 0x0000000, 0x0080000),
    ("partition@80000", "uboot_spl_b", 0x0080000, 0x0080000),
    ("partition@100000", "uboot_a", 0x0100000, 0x0100000),
    ("partition@200000", "uboot_b", 0x0200000, 0x0100000),
    ("partition@300000", "uboot_env_a", 0x0300000, 0x0080000),
    ("partition@380000", "uboot_env_b", 0x0380000, 0x0080000),
    ("partition@400000", "linux_a", 0x0400000, 0x0800000),
    ("partition@c00000", "linux_b", 0x0C00000, 0x0800000),
    ("partition@1400000", "rootfs_ubi_a", 0x1400000, 0x1800000),
    ("partition@2c00000", "rootfs_ubi_b", 0x2C00000, 0x1800000),
    ("partition@4400000", "app_ubi_a", 0x4400000, 0x1000000),
    ("partition@5400000", "app_ubi_b", 0x5400000, 0x1000000),
    ("partition@6400000", "data", 0x6400000, 0x1C00000),
)


class Nano3GateError(ValueError):
    """A Nano 3 custom-kernel artifact failed an offline safety gate."""


@dataclass(frozen=True)
class Nano3LinuxReport:
    linux_size: int
    linux_slot_headroom: int
    outer_sha256: str
    outer_data_length: int
    kernel_component_size: int
    ramdisk_component_size: int
    dtb_size: int
    dtb_sha256: str
    dtb_nodes: int
    dtb_properties: int
    memory_reg: Tuple[int, ...]
    rootfs_mtd_indices: Tuple[int, int]
    usb_udc: str

    def describe(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class Nano3RootfsReport:
    image_size: int
    erase_blocks: int
    volume_id: int
    volume_name: str
    reserved_pebs: int

    def describe(self) -> Dict[str, object]:
        return asdict(self)


def _ascii(document: FdtDocument, path: str, name: str) -> str:
    try:
        return document.ascii_string(path, name)
    except ValueError as exc:
        raise Nano3GateError(str(exc)) from exc


def _cells(document: FdtDocument, path: str, name: str) -> Tuple[int, ...]:
    try:
        return document.u32_cells(path, name)
    except ValueError as exc:
        raise Nano3GateError(str(exc)) from exc


def _legacy_multi_components(data: bytes) -> Tuple[bytes, ...]:
    """Parse the bounded legacy multi-image data field."""
    lengths: List[int] = []
    cursor = 0
    for _index in range(16):
        if cursor + 4 > len(data):
            raise Nano3GateError("legacy multi-image length table is truncated")
        length = struct.unpack_from(">I", data, cursor)[0]
        cursor += 4
        if length == 0:
            break
        lengths.append(length)
    else:
        raise Nano3GateError("legacy multi-image has more than 16 components")
    if not lengths:
        raise Nano3GateError("legacy multi-image has no components")

    components: List[bytes] = []
    for length in lengths:
        end = cursor + length
        if end > len(data):
            raise Nano3GateError("legacy multi-image component overruns data")
        components.append(data[cursor:end])
        cursor = (end + 3) & ~3
    if cursor > len(data):
        # The final component need not carry alignment bytes in the uImage.
        cursor = len(data)
    if any(data[cursor:]):
        raise Nano3GateError("legacy multi-image has nonzero trailing bytes")
    return tuple(components)


def _validate_nano3_dtb(dtb: bytes) -> Tuple[FdtDocument, Tuple[int, ...]]:
    try:
        document = parse_fdt(dtb)
        compatible = document.string_list("/", "compatible")
    except ValueError as exc:
        raise Nano3GateError(f"Nano 3 DTB is invalid: {exc}") from exc
    if compatible != ("canaan,k230-nano3", "canaan,kendryte-k230"):
        raise Nano3GateError(f"unexpected Nano 3 compatible list: {compatible!r}")

    memory_reg = _cells(document, "/memory@0", "reg")
    if memory_reg != NANO3_MEMORY_REG:
        raise Nano3GateError(
            f"bad Nano 3 /memory@0 reg: {memory_reg!r}; "
            f"expected {NANO3_MEMORY_REG!r}"
        )
    if _ascii(document, "/memory@0", "device_type") != "memory":
        raise Nano3GateError("Nano 3 /memory@0 device_type is not 'memory'")

    if _ascii(document, "/aliases", "serial0") != "/soc/serial@91400000":
        raise Nano3GateError("Nano 3 serial0 alias does not select UART0")
    if _ascii(document, "/chosen", "stdout-path") != "serial0:115200n8":
        raise Nano3GateError("Nano 3 chosen stdout-path is not serial0:115200n8")
    if _ascii(document, "/soc/serial@91400000", "status") != "okay":
        raise Nano3GateError("Nano 3 UART0 is not enabled")

    usb0 = "/soc/usb@91500000"
    usb1 = "/soc/usb@91540000"
    if _ascii(document, usb0, "status") != "okay":
        raise Nano3GateError("Nano 3 USB0 is not enabled")
    if _ascii(document, usb0, "dr_mode") != "peripheral":
        raise Nano3GateError("Nano 3 USB0 is not fixed to peripheral mode")
    if _ascii(document, usb1, "status") != "disabled":
        raise Nano3GateError("Nano 3 USB1 must remain disabled for first light")

    spi = "/soc/spi@91584000"
    nand = f"{spi}/spi-nand@0"
    partition_root = f"{nand}/partitions"
    if _ascii(document, spi, "status") != "okay":
        raise Nano3GateError("Nano 3 SPI0 is not enabled")
    if _ascii(document, nand, "status") != "okay":
        raise Nano3GateError("Nano 3 SPI-NAND is not enabled")

    prefix = partition_root + "/"
    actual = []
    for node in document.nodes:
        if not node.path.startswith(prefix):
            continue
        child = node.path[len(prefix) :]
        if "/" in child:
            continue
        actual.append(
            (
                child,
                _ascii(document, node.path, "label"),
                *_cells(document, node.path, "reg"),
            )
        )
    if tuple(actual) != NANO3_MTD_PARTITIONS:
        raise Nano3GateError(
            "Nano 3 fixed-partition order/map differs from the factory "
            f"mtd0-mtd12 contract: {actual!r}"
        )
    return document, memory_reg


def validate_nano3_linux(linux: bytes) -> Nano3LinuxReport:
    """Validate the exact packaged Linux bytes intended for both NAND slots."""
    if len(linux) > NANO3_LINUX_SLOT_SIZE:
        raise Nano3GateError(
            f"Nano 3 Linux image is {len(linux):#x} bytes, larger than its "
            f"{NANO3_LINUX_SLOT_SIZE:#x}-byte slot"
        )
    try:
        image = parse_k230_secure_image(linux)
        image.verify()
    except K230SecureImageError as exc:
        raise Nano3GateError(f"invalid K230 Linux container: {exc}") from exc
    if image.enc_type != K230_ENC_HASH:
        raise Nano3GateError("Nano 3 Linux is not a type-0 SHA-256 container")
    if len(linux) != 0x210 + image.data_len:
        raise Nano3GateError("Nano 3 Linux has bytes outside its K230 payload")
    header = image.uimage
    if header is None:
        raise Nano3GateError("Nano 3 Linux lacks a standard legacy uImage")
    expected = ("linux", 5, 26, 4, 1, 0, 0)
    actual_header = (
        header.name,
        header.os,
        header.architecture,
        header.image_type,
        header.compression,
        header.load_address,
        header.entry_point,
    )
    if actual_header != expected:
        raise Nano3GateError(
            f"unexpected Nano 3 legacy uImage fields: {actual_header!r}; "
            f"expected {expected!r}"
        )

    uimage_data = image.payload[
        header.data_offset : header.data_offset + header.data_size
    ]
    components = _legacy_multi_components(uimage_data)
    if len(components) != 3:
        raise Nano3GateError(
            f"Nano 3 Linux must have kernel/ramdisk/DTB components, got "
            f"{len(components)}"
        )
    kernel, ramdisk, dtb = components
    if not kernel.startswith(b"\x1f\x8b\x09"):
        raise Nano3GateError("Nano 3 kernel does not use the vendor gzip method byte")
    if ramdisk != b"a\n":
        raise Nano3GateError(f"unexpected Nano 3 placeholder ramdisk: {ramdisk!r}")
    document, memory_reg = _validate_nano3_dtb(dtb)

    return Nano3LinuxReport(
        linux_size=len(linux),
        linux_slot_headroom=NANO3_LINUX_SLOT_SIZE - len(linux),
        outer_sha256=hashlib.sha256(linux).hexdigest(),
        outer_data_length=image.data_len,
        kernel_component_size=len(kernel),
        ramdisk_component_size=len(ramdisk),
        dtb_size=len(dtb),
        dtb_sha256=hashlib.sha256(dtb).hexdigest(),
        dtb_nodes=len(document.nodes),
        dtb_properties=document.property_count,
        memory_reg=memory_reg,
        rootfs_mtd_indices=(8, 9),
        usb_udc=NANO3_USB_UDC,
    )


def validate_nano3_rootfs_ubi(rootfs: bytes) -> Nano3RootfsReport:
    """Check geometry and volume-table identity of the DCENT rootfs UBI."""
    if not rootfs or len(rootfs) > NANO3_ROOTFS_SLOT_SIZE:
        raise Nano3GateError(
            f"Nano 3 rootfs size {len(rootfs):#x} is outside its "
            f"{NANO3_ROOTFS_SLOT_SIZE:#x}-byte slot"
        )
    if len(rootfs) % NANO3_PEB_SIZE:
        raise Nano3GateError("Nano 3 rootfs UBI is not whole 128-KiB PEBs")
    def ubi_crc(data: bytes) -> int:
        return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF

    volume_ids: List[int] = []
    logical_numbers: List[int] = []
    layout_records: List[bytes] = []
    for peb_index, peb_offset in enumerate(
        range(0, len(rootfs), NANO3_PEB_SIZE)
    ):
        peb = rootfs[peb_offset : peb_offset + NANO3_PEB_SIZE]
        if peb[:4] != b"UBI#" or peb[4] != 1:
            raise Nano3GateError(
                f"Nano 3 rootfs PEB {peb_index} has no UBI v1 EC header"
            )
        ec_crc = struct.unpack_from(">I", peb, 60)[0]
        if ec_crc != ubi_crc(peb[:60]):
            raise Nano3GateError(
                f"Nano 3 rootfs PEB {peb_index} EC header CRC mismatch"
            )
        vid_offset = struct.unpack_from(">I", peb, 16)[0]
        data_offset = struct.unpack_from(">I", peb, 20)[0]
        if (
            vid_offset != NANO3_UBI_VID_OFFSET
            or data_offset != NANO3_UBI_DATA_OFFSET
        ):
            raise Nano3GateError(
                f"Nano 3 rootfs PEB {peb_index} has unexpected UBI geometry: "
                f"VID {vid_offset:#x}, data {data_offset:#x}"
            )
        vid = peb[vid_offset : vid_offset + 64]
        if vid[:4] != b"UBI!" or vid[4] != 1:
            raise Nano3GateError(
                f"Nano 3 rootfs PEB {peb_index} has no UBI v1 VID header"
            )
        vid_crc = struct.unpack_from(">I", vid, 60)[0]
        if vid_crc != ubi_crc(vid[:60]):
            raise Nano3GateError(
                f"Nano 3 rootfs PEB {peb_index} VID header CRC mismatch"
            )
        volume_id, logical_number = struct.unpack_from(">II", vid, 8)
        volume_ids.append(volume_id)
        logical_numbers.append(logical_number)
        if volume_id == UBI_LAYOUT_VOLUME_ID:
            layout_records.append(peb[data_offset : data_offset + 172])

    if volume_ids[:2] != [UBI_LAYOUT_VOLUME_ID, UBI_LAYOUT_VOLUME_ID]:
        raise Nano3GateError("Nano 3 rootfs lacks two leading UBI layout PEBs")
    if logical_numbers[:2] != [0, 1]:
        raise Nano3GateError("Nano 3 rootfs layout volume LEB order is invalid")
    if len(layout_records) != 2 or layout_records[0] != layout_records[1]:
        raise Nano3GateError("Nano 3 rootfs UBI layout records are inconsistent")

    # Record zero in each layout copy describes user volume ID zero.
    record = layout_records[0]
    record_crc = struct.unpack_from(">I", record, 168)[0]
    if record_crc != ubi_crc(record[:168]):
        raise Nano3GateError("Nano 3 rootfs UBI volume-table CRC mismatch")
    reserved_pebs = struct.unpack_from(">I", record, 0)[0]
    volume_type = record[12]
    name_length = struct.unpack_from(">H", record, 14)[0]
    if name_length > 128:
        raise Nano3GateError("Nano 3 rootfs UBI volume name is oversized")
    try:
        name = record[16 : 16 + name_length].decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3GateError("Nano 3 rootfs UBI volume name is not ASCII") from exc
    if volume_type != 1 or name != "rootfs" or reserved_pebs <= 0:
        raise Nano3GateError(
            "Nano 3 rootfs must be dynamic volume ID 0 named 'rootfs': "
            f"type={volume_type} name={name!r} reserved_pebs={reserved_pebs}"
        )
    if len(rootfs) // NANO3_PEB_SIZE != reserved_pebs + 2:
        raise Nano3GateError(
            "Nano 3 rootfs PEB count does not match its volume table: "
            f"{len(rootfs) // NANO3_PEB_SIZE} != {reserved_pebs} + 2"
        )
    if volume_ids[2:] != [0] * reserved_pebs:
        raise Nano3GateError("Nano 3 rootfs contains an unexpected user volume ID")
    if logical_numbers[2:] != list(range(reserved_pebs)):
        raise Nano3GateError("Nano 3 rootfs volume-zero LEB order is invalid")
    return Nano3RootfsReport(
        image_size=len(rootfs),
        erase_blocks=len(rootfs) // NANO3_PEB_SIZE,
        volume_id=0,
        volume_name=name,
        reserved_pebs=reserved_pebs,
    )


def build_nano3_linux_rootfs_gate(
    linux: bytes, rootfs: bytes
) -> Tuple[KdimgBuildResult, Dict[str, object]]:
    """Build and re-plan the four-slot custom-kernel live-gate artifact."""
    linux_report = validate_nano3_linux(linux)
    rootfs_report = validate_nano3_rootfs_ubi(rootfs)
    by_name = {part.name: part for part in image_map_for("nano3")}
    specs: List[KdimgPartSpec] = []
    for logical_name, data in (("linux", linux), ("rootfs", rootfs)):
        part = by_name[logical_name]
        for index, slot in enumerate(part.slots, start=1):
            try:
                specs.append(
                    KdimgPartSpec(
                        name=f"{logical_name}_{index}",
                        data=data,
                        nand_offset=slot.offset,
                        part_size=slot.size,
                        erase_size=part.erase_size(),
                    )
                )
            except KdimgError as exc:
                raise K230ImageBuildError(str(exc)) from exc
    result = build_kdimg(
        specs,
        image_info="DCENT Nano 3 custom-Linux gate (stock bootloaders)",
        chip_info="k230",
        board_info="Canaan k230_heater bootloaders + DCENT Linux/userspace",
    )
    result.image.verify_all()
    plan = plan_flash(result.image, "nano3", include_data_fallback=False)
    expected_writes = ["linux_1", "linux_2", "rootfs_1", "rootfs_2"]
    if [item["name"] for item in plan["write_set"]] != expected_writes:
        raise Nano3GateError(f"unexpected custom-kernel write set: {plan!r}")
    expected_erases = [
        {"offset": "0x01400000", "size": NANO3_ROOTFS_SLOT_SIZE},
        {"offset": "0x02C00000", "size": NANO3_ROOTFS_SLOT_SIZE},
    ]
    if plan["erase_set"] != expected_erases:
        raise Nano3GateError(f"unexpected custom-kernel erase set: {plan!r}")
    return result, {
        "linux": linux_report.describe(),
        "rootfs": rootfs_report.describe(),
        "flash_plan_no_data_erase": plan,
    }


__all__ = [
    "NANO3_LINUX_SLOT_SIZE",
    "NANO3_MEMORY_REG",
    "NANO3_MTD_PARTITIONS",
    "NANO3_ROOTFS_SLOT_SIZE",
    "NANO3_USB_UDC",
    "Nano3GateError",
    "Nano3LinuxReport",
    "Nano3RootfsReport",
    "build_nano3_linux_rootfs_gate",
    "validate_nano3_linux",
    "validate_nano3_rootfs_ubi",
]
