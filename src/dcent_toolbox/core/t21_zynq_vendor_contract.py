# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure evidence model for the held Antminer T21 Zynq vendor payload.

This module records facts recovered from the exact signed
``zynq7007_BHB6870X`` member of ``FR-1.20(251113-T21).bmu``.  It has no I/O
entry point and grants no install, update, recovery, or runtime authority.
In particular, the serial0/stdout properties and vendor NAND writer are
evidence, not safe DCENT_OS transports.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class NandPartition:
    index: int
    label: str
    offset: int
    size: int

    @property
    def end(self) -> int:
        return self.offset + self.size


@dataclass(frozen=True)
class UbiBinding:
    mtd_index: int
    ubi_index: int
    volume_name: str
    mount_point: str
    attach_args: tuple[str, ...]
    destructive_reformat_on_attach_failure: bool


@dataclass(frozen=True)
class GpioSignal:
    gpio: int
    role: str
    direction: str
    direction_write_contract: tuple[str, ...]
    value_write_contract: str | None


@dataclass(frozen=True)
class UImageEvidence:
    image_name: str
    signed_payload_header_offset: int
    bmu_header_offset: int
    data_size: int
    header_crc32: int
    data_crc32: int
    data_sha256: str


@dataclass(frozen=True)
class T21ZynqVendorContract:
    bmu_path: str
    bmu_size: int
    bmu_sha256: str
    signed_target: str
    signed_payload_offset: int
    signed_payload_size: int
    signed_payload_sha256: str
    runtime_dtb_signed_offset: int
    runtime_dtb_bmu_offset: int
    runtime_dtb_size: int
    runtime_dtb_sha256: str
    kernel: UImageEvidence
    runtime_ramdisk: UImageEvidence
    recovery_ramdisk: UImageEvidence
    nand_size: int
    nand_partitions: tuple[NandPartition, ...]
    runtime_ubi_bindings: tuple[UbiBinding, ...]
    gpios: tuple[GpioSignal, ...]
    serial0_uart_base: int
    serial0_uart_speed: int
    chosen_stdout_path: str
    i2c_base: int
    i2c_clock_hz: int
    s70_pre_module_and_miner_start_delay_seconds: int
    runtime_dispatch_authorized: bool
    persistent_write_authorized: bool
    recovery_execution_authorized: bool
    hashchain_uart_contract: None
    pic_contract: None
    psu_contract: None
    live_validation_required: bool


T21_ZYNQ_NAND_PARTITIONS = (
    NandPartition(0, "BOOT.bin-dts-marker-kernel", 0x0000000, 0x2800000),
    NandPartition(1, "ramfs", 0x2800000, 0x2000000),
    NandPartition(2, "configs", 0x4800000, 0x0800000),
    NandPartition(3, "sig", 0x5000000, 0x0200000),
    NandPartition(4, "reserve1", 0x5200000, 0x0E00000),
    NandPartition(5, "upgrade-ramfs", 0x6000000, 0x1000000),
    NandPartition(6, "upgrade-file", 0x7000000, 0x3800000),
    NandPartition(7, "reserve2", 0xA800000, 0x5800000),
)


T21_ZYNQ_VENDOR_CONTRACT = T21ZynqVendorContract(
    bmu_path="Latest Bitmain FW/FR-1.20(251113-T21).bmu",
    bmu_size=0x2CAF8BC,
    bmu_sha256="d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd",
    signed_target="zynq7007_BHB6870X",
    signed_payload_offset=0xF37400,
    signed_payload_size=0x1151B42,
    signed_payload_sha256=("19bb2be829d0f18c53e1d821b9f7d4dc996bbe833b36dd4fa6e074452b012f25"),
    runtime_dtb_signed_offset=0x2A9480,
    runtime_dtb_bmu_offset=0x11E0880,
    runtime_dtb_size=0x1F4E,
    runtime_dtb_sha256=("47e56969ce80ae9b1374aea555bf49d3c47637c6207ee33d70a20e7f214e45c0"),
    kernel=UImageEvidence(
        image_name="Linux-4.6.0-xilinx-g03c746f7",
        signed_payload_header_offset=0x2AB3CE,
        bmu_header_offset=0x11E27CE,
        data_size=0x3DE8A0,
        header_crc32=0xA53CC871,
        data_crc32=0x73F174CC,
        data_sha256=("8f1290e1d54566ad15e1b449cbebe1db8310fd91b0c507ce80fbb44320d483b8"),
    ),
    runtime_ramdisk=UImageEvidence(
        image_name="ramdisk",
        signed_payload_header_offset=0x689CAE,
        bmu_header_offset=0x15C10AE,
        data_size=0x6B1517,
        header_crc32=0x7C086F72,
        data_crc32=0x974F23CD,
        data_sha256=("64ea97f3e031b0ade320c1d4f1ca1898ec4aa58f463cfe04371b987ef30d7d29"),
    ),
    recovery_ramdisk=UImageEvidence(
        image_name="ramdisk",
        signed_payload_header_offset=0xD3B205,
        bmu_header_offset=0x1C72605,
        data_size=0x415AE8,
        header_crc32=0x04C62B70,
        data_crc32=0xF2688CEF,
        data_sha256=("82c75e11046fdbb014f52ea72d01a12bcae66c674eead94c75732294ebcc045a"),
    ),
    nand_size=0x10000000,
    nand_partitions=T21_ZYNQ_NAND_PARTITIONS,
    runtime_ubi_bindings=(
        UbiBinding(2, 0, "config_data", "/config", ("-b", "2"), True),
        UbiBinding(4, 2, "misc", "/var/log/miner", ("-b", "2"), True),
        # ``nvdada_log`` is the spelling in the held vendor script.
        UbiBinding(7, 3, "nvdada_log", "/nvdata", ("-b", "2"), True),
    ),
    gpios=(
        GpioSignal(921, "recovery_button", "in", ("S37:if_unexported",), None),
        GpioSignal(
            941,
            "red_led",
            "out",
            ("S37:unconditional", "S70:if_unexported"),
            "S70:write_0_if_unexported",
        ),
        GpioSignal(
            942,
            "green_led",
            "out",
            ("S37:unconditional", "S70:if_unexported"),
            "S70:write_0_if_unexported",
        ),
        GpioSignal(943, "ip_signal", "in", ("S37:if_unexported",), None),
        GpioSignal(
            954,
            "lcd_chip_select",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
        GpioSignal(
            955,
            "lcd_serial_data",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
        GpioSignal(
            958,
            "lcd_serial_clock",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
        GpioSignal(
            959,
            "lcd_reset",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
    ),
    serial0_uart_base=0xE0000000,
    serial0_uart_speed=115200,
    chosen_stdout_path="/amba@0/serial@e0001000",
    i2c_base=0xE0005000,
    i2c_clock_hz=100000,
    s70_pre_module_and_miner_start_delay_seconds=5,
    runtime_dispatch_authorized=False,
    persistent_write_authorized=False,
    recovery_execution_authorized=False,
    hashchain_uart_contract=None,
    pic_contract=None,
    psu_contract=None,
    live_validation_required=True,
)


def fpga_memory_offset_for_kib(mem_total_kib: int) -> int:
    """Reproduce the held ``S70cgminer`` strict boundary selection.

    The vendor shell uses ``> 1000000`` and ``< 1000000 && > 400000``.
    Consequently both exact boundary values fall through to ``0x0f000000``.
    This function only describes that calculation; it never loads a module.
    """

    if type(mem_total_kib) is not int or mem_total_kib < 0:
        raise ValueError("mem_total_kib must be a non-negative integer")
    if mem_total_kib > 1_000_000:
        return 0x3F000000
    if 400_000 < mem_total_kib < 1_000_000:
        return 0x1F000000
    return 0x0F000000


def partition_map_is_exact(
    partitions: tuple[NandPartition, ...] = T21_ZYNQ_NAND_PARTITIONS,
    *,
    nand_size: int = 0x10000000,
) -> bool:
    """Return whether a partition tuple is ordered, contiguous, and complete."""

    cursor = 0
    for expected_index, partition in enumerate(partitions):
        if partition.index != expected_index or partition.offset != cursor or partition.size <= 0:
            return False
        cursor = partition.end
    return cursor == nand_size
