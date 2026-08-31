"""Known-answer tests for the held T21 Zynq vendor contract."""

from __future__ import annotations

import pytest

from dcent_toolbox.core.t21_zynq_vendor_contract import (
    NandPartition,
    T21_ZYNQ_VENDOR_CONTRACT,
    fpga_memory_offset_for_kib,
    partition_map_is_exact,
)


def test_exact_artifact_and_nested_payload_provenance() -> None:
    contract = T21_ZYNQ_VENDOR_CONTRACT

    assert contract.bmu_path == "Latest Bitmain FW/FR-1.20(251113-T21).bmu"
    assert contract.bmu_size == 0x2CAF8BC
    assert contract.bmu_sha256 == (
        "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd"
    )
    assert contract.signed_target == "zynq7007_BHB6870X"
    assert contract.signed_payload_offset == 0xF37400
    assert contract.signed_payload_size == 0x1151B42
    assert contract.signed_payload_sha256 == (
        "19bb2be829d0f18c53e1d821b9f7d4dc996bbe833b36dd4fa6e074452b012f25"
    )
    assert contract.runtime_dtb_signed_offset == 0x2A9480
    assert contract.runtime_dtb_bmu_offset == 0x11E0880
    assert contract.runtime_dtb_bmu_offset == (
        contract.signed_payload_offset + contract.runtime_dtb_signed_offset
    )
    assert contract.runtime_dtb_size == 0x1F4E
    assert contract.runtime_dtb_sha256 == (
        "47e56969ce80ae9b1374aea555bf49d3c47637c6207ee33d70a20e7f214e45c0"
    )


def test_kernel_and_ramdisk_uimage_records_pin_every_checksum_field() -> None:
    contract = T21_ZYNQ_VENDOR_CONTRACT

    assert (
        contract.kernel.image_name,
        contract.kernel.signed_payload_header_offset,
        contract.kernel.bmu_header_offset,
        contract.kernel.data_size,
        contract.kernel.header_crc32,
        contract.kernel.data_crc32,
        contract.kernel.data_sha256,
    ) == (
        "Linux-4.6.0-xilinx-g03c746f7",
        0x2AB3CE,
        0x11E27CE,
        0x3DE8A0,
        0xA53CC871,
        0x73F174CC,
        "8f1290e1d54566ad15e1b449cbebe1db8310fd91b0c507ce80fbb44320d483b8",
    )
    assert (
        contract.runtime_ramdisk.image_name,
        contract.runtime_ramdisk.signed_payload_header_offset,
        contract.runtime_ramdisk.bmu_header_offset,
        contract.runtime_ramdisk.data_size,
        contract.runtime_ramdisk.header_crc32,
        contract.runtime_ramdisk.data_crc32,
        contract.runtime_ramdisk.data_sha256,
    ) == (
        "ramdisk",
        0x689CAE,
        0x15C10AE,
        0x6B1517,
        0x7C086F72,
        0x974F23CD,
        "64ea97f3e031b0ade320c1d4f1ca1898ec4aa58f463cfe04371b987ef30d7d29",
    )
    assert (
        contract.recovery_ramdisk.image_name,
        contract.recovery_ramdisk.signed_payload_header_offset,
        contract.recovery_ramdisk.bmu_header_offset,
        contract.recovery_ramdisk.data_size,
        contract.recovery_ramdisk.header_crc32,
        contract.recovery_ramdisk.data_crc32,
        contract.recovery_ramdisk.data_sha256,
    ) == (
        "ramdisk",
        0xD3B205,
        0x1C72605,
        0x415AE8,
        0x04C62B70,
        0xF2688CEF,
        "82c75e11046fdbb014f52ea72d01a12bcae66c674eead94c75732294ebcc045a",
    )
    for image in (contract.kernel, contract.runtime_ramdisk, contract.recovery_ramdisk):
        assert image.bmu_header_offset == (
            contract.signed_payload_offset + image.signed_payload_header_offset
        )


def test_nand_map_is_the_exact_contiguous_256_mib_dtb_map() -> None:
    contract = T21_ZYNQ_VENDOR_CONTRACT

    assert contract.nand_size == 0x10000000
    assert partition_map_is_exact(contract.nand_partitions, nand_size=contract.nand_size)
    assert [
        (partition.index, partition.label, partition.offset, partition.size)
        for partition in contract.nand_partitions
    ] == [
        (0, "BOOT.bin-dts-marker-kernel", 0x0000000, 0x2800000),
        (1, "ramfs", 0x2800000, 0x2000000),
        (2, "configs", 0x4800000, 0x0800000),
        (3, "sig", 0x5000000, 0x0200000),
        (4, "reserve1", 0x5200000, 0x0E00000),
        (5, "upgrade-ramfs", 0x6000000, 0x1000000),
        (6, "upgrade-file", 0x7000000, 0x3800000),
        (7, "reserve2", 0xA800000, 0x5800000),
    ]
    assert contract.nand_partitions[-1].end == 0x10000000
    assert not partition_map_is_exact(
        (NandPartition(0, "gap", 1, 0x10000000),), nand_size=0x10000000
    )


def test_every_runtime_ubi_binding_field_is_pinned() -> None:
    assert [
        (
            binding.mtd_index,
            binding.ubi_index,
            binding.volume_name,
            binding.mount_point,
            binding.attach_args,
            binding.destructive_reformat_on_attach_failure,
        )
        for binding in T21_ZYNQ_VENDOR_CONTRACT.runtime_ubi_bindings
    ] == [
        (2, 0, "config_data", "/config", ("-b", "2"), True),
        (4, 2, "misc", "/var/log/miner", ("-b", "2"), True),
        (7, 3, "nvdada_log", "/nvdata", ("-b", "2"), True),
    ]


def test_every_gpio_role_direction_and_conditional_initial_value_is_pinned() -> None:
    assert [
        (
            signal.gpio,
            signal.role,
            signal.direction,
            signal.direction_write_contract,
            signal.value_write_contract,
        )
        for signal in T21_ZYNQ_VENDOR_CONTRACT.gpios
    ] == [
        (921, "recovery_button", "in", ("S37:if_unexported",), None),
        (
            941,
            "red_led",
            "out",
            ("S37:unconditional", "S70:if_unexported"),
            "S70:write_0_if_unexported",
        ),
        (
            942,
            "green_led",
            "out",
            ("S37:unconditional", "S70:if_unexported"),
            "S70:write_0_if_unexported",
        ),
        (943, "ip_signal", "in", ("S37:if_unexported",), None),
        (
            954,
            "lcd_chip_select",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
        (
            955,
            "lcd_serial_data",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
        (
            958,
            "lcd_serial_clock",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
        (
            959,
            "lcd_reset",
            "out",
            ("S70:if_unexported",),
            "S70:write_0_if_unexported",
        ),
    ]


def test_bus_stdout_and_s70_service_start_delay_semantics_are_exact() -> None:
    contract = T21_ZYNQ_VENDOR_CONTRACT

    assert contract.serial0_uart_base == 0xE0000000
    assert contract.serial0_uart_speed == 115200
    assert contract.chosen_stdout_path == "/amba@0/serial@e0001000"
    assert contract.i2c_base == 0xE0005000
    assert contract.i2c_clock_hz == 100000
    assert contract.s70_pre_module_and_miner_start_delay_seconds == 5


@pytest.mark.parametrize(
    ("mem_total_kib", "expected"),
    (
        (1_000_001, 0x3F000000),
        (1_000_000, 0x0F000000),
        (999_999, 0x1F000000),
        (400_001, 0x1F000000),
        (400_000, 0x0F000000),
    ),
)
def test_fpga_memory_offset_preserves_vendor_strict_boundaries(
    mem_total_kib: int, expected: int
) -> None:
    assert fpga_memory_offset_for_kib(mem_total_kib) == expected


@pytest.mark.parametrize("invalid", (-1, 1.5, True, "1000000"))
def test_fpga_memory_offset_rejects_untyped_or_negative_input(invalid: object) -> None:
    with pytest.raises(ValueError):
        fpga_memory_offset_for_kib(invalid)  # type: ignore[arg-type]


def test_description_is_fail_closed_and_does_not_invent_peripheral_contracts() -> None:
    contract = T21_ZYNQ_VENDOR_CONTRACT

    assert contract.runtime_dispatch_authorized is False
    assert contract.persistent_write_authorized is False
    assert contract.recovery_execution_authorized is False
    assert contract.live_validation_required is True
    assert contract.hashchain_uart_contract is None
    assert contract.pic_contract is None
    assert contract.psu_contract is None
