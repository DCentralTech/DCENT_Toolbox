# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure evidence contracts for the held Antminer T21 Cvitek payload.

The constants in this module describe one exact stock Bitmain artifact.  They
are an immutable reverse-engineering receipt, not a hardware implementation.
No function opens a file, device, socket, GPIO, I2C adapter, or UART.  The UART
helpers only encode and validate byte strings reconstructed from the held
``uart_trans.ko`` and its held ``bmminer`` consumer.

Most importantly, modeled vendor behavior does not grant DCENT_OS authority to
repeat it.  Every runtime, install, recovery, write, voltage, GPIO, and live
dispatch capability remains false.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


BMU_PATH = "Latest Bitmain FW/FR-1.20(251113-T21).bmu"
BMU_SIZE = 0x2CAF8BC
BMU_SHA256 = "d08a617223c8916c717f1aa1474e116782726d5c4f9667bfd2c28a170dca9edd"

T21_CV_INNER_FRAME_SIZE = 86
T21_CV_OUTER_FRAME_SIZE = 88
T21_CV_FRAME_PREAMBLE = b"\x55\xaa"
T21_CV_INNER_COMMAND = 0x21
T21_CV_INNER_LENGTH = 0x36
T21_CV_INNER_DISCRIMINATOR = 0x01
T21_CV_RESULT_FRAME_SIZE = 11
T21_CV_RESULT_PREAMBLE = b"\xaa\x55"
T21_CV_RESULT_CRC_BITS = 67
T21_CV_WORK_HISTORY_BASE = 0x1F80C
T21_CV_WORK_HISTORY_ENTRY_SIZE = 0xA8

# Explicit negative capability flag for callers and inventory tooling.  The
# pure codec below must never be mistaken for a runtime transport.
LIVE_DISPATCH_AVAILABLE = False


@dataclass(frozen=True)
class ArtifactRegion:
    name: str
    coordinate_space: str
    offset: int
    size: int
    sha256: str

    @property
    def end(self) -> int:
        return self.offset + self.size


@dataclass(frozen=True)
class ExpandedArtifact:
    name: str
    source_region_name: str
    size: int
    sha256: str
    format: str


@dataclass(frozen=True)
class FitPayload:
    name: str
    fit_offset: int
    cv_member_offset: int
    bmu_offset: int
    size: int
    sha256: str
    format: str
    storage_kind: str


@dataclass(frozen=True)
class CpioMember:
    path: str
    header_offset: int
    data_offset: int
    size: int
    sha256: str
    architecture: Optional[str] = None
    build_id: Optional[str] = None
    loaded_by_vendor_init: bool = False


@dataclass(frozen=True)
class SerialNode:
    alias: str
    path: str
    base: int
    size: int
    clock_hz: int
    status: str


@dataclass(frozen=True)
class GpioController:
    base: int
    size: int
    width: int


@dataclass(frozen=True)
class I2cController:
    base: int
    size: int
    raw_clock_frequency_cell: int
    status: str


@dataclass(frozen=True)
class GpioSignal:
    gpio: int
    role: str
    direction: str
    setup_line: int
    initial_value_write: None = field(default=None, init=False)
    polarity: None = field(default=None, init=False)
    mutation_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class PinmuxWrite:
    register: int
    value: int
    role: str
    setup_line: int
    mutation_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class PwmChannel:
    controller: str
    channel: int
    period_ns: int
    role: str
    vendor_init_enables: bool
    vendor_init_sets_duty: bool
    mutation_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class StorageMount:
    partition: str
    mount_point: str
    filesystem: str
    sync_mount: bool
    vendor_formats_on_mount_failure: bool


@dataclass(frozen=True)
class VendorUpdateWrite:
    source_name: str
    partition: str
    vendor_discards_first: bool
    vendor_readback: bool
    vendor_rollback: bool
    execution_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class TopologyProfile:
    machine: str
    path: str
    cpio_header_offset: int
    cpio_data_offset: int
    size: int
    sha256: str


@dataclass(frozen=True)
class I2cAddressEvidence:
    component: str
    source: str
    seven_bit_addresses: tuple[int, ...]
    raw_config_value: Optional[int]
    consumer_va: Optional[int]
    observed_in_consumer: bool
    authorizes_io: bool = field(default=False, init=False)


@dataclass(frozen=True)
class QuarantinedFact:
    field: str
    raw_value: str
    reason: str
    authorizes_hardware_identity: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class IoctlEvidence:
    name: str
    request: int
    argument_semantics: str
    consumer_wrapper_va: Optional[int]
    module_dispatch_text_offset: int


@dataclass(frozen=True)
class ModuleFunction:
    name: str
    text_offset: int
    size: int


@dataclass(frozen=True)
class WorkSlotTagEvidence:
    timer_slot_load_text_offset: int
    timer_shift_text_offset: int
    parse_builder_call_text_offset: int
    one_shot_slot_load_text_offset: int
    one_shot_shift_text_offset: int
    one_shot_builder_call_text_offset: int
    one_shot_uart_send_text_offset: int
    shift_bits: int
    maximum_slot_index: int
    chain_is_frame_field: bool = field(default=False, init=False)


@dataclass(frozen=True)
class T21CvResultEvidence:
    module_read_forwarder_text_offset: int
    module_vfs_read_call_text_offset: int
    bmminer_rx_init_va: int
    bmminer_rx_thread_va: int
    bmminer_rx_read_helper_va: int
    bmminer_poll_thread_va: int
    bmminer_ring_parser_va: int
    bmminer_ring_nonempty_predicate_va: int
    bmminer_result_dispatch_va: int
    bmminer_nonce_consumer_va: int
    bmminer_register_consumer_va: int
    maximum_read_size: int
    chain_ring_size: int
    poll_interval_us: int
    nonce_backlog_limit: int
    nonce_backlog_entry_size: int
    work_history_base: int
    work_history_entry_size: int
    work_history_slots: int
    frame_size: int
    crc_covered_bits: int
    frame_layout: tuple[str, ...]
    unresolved_fields: tuple[str, ...]
    chain_selected_outside_frame: bool = field(default=True, init=False)
    authentic_t21_nonce_capture_held: bool = field(default=False, init=False)
    live_validated: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class T21CvUartTransEvidence:
    module: CpioMember
    unused_duplicate_module: CpioMember
    bmminer: CpioMember
    module_vermagic: str
    module_text_file_offset: int
    module_text_size: int
    crc_table_section: str
    crc_table_file_offset: int
    crc_table_size: int
    crc_table_sha256: str
    crc_table_first_words: tuple[int, ...]
    misc_device_path: str
    tty_paths: tuple[str, ...]
    bmminer_init_va: int
    bmminer_init_call_va: int
    mmap_length: int
    ioctls: tuple[IoctlEvidence, ...]
    functions: tuple[ModuleFunction, ...]
    baud_termios_map: tuple[tuple[int, int], ...]
    inner_frame_size: int
    outer_frame_size: int
    frame_layout: tuple[str, ...]
    work_slot_tag: WorkSlotTagEvidence
    device_io_authorized: bool
    live_dispatch_available: bool


@dataclass(frozen=True)
class AuthorityBoundary:
    runtime_dispatch_authorized: bool = field(default=False, init=False)
    live_dispatch_available: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)
    persistent_write_authorized: bool = field(default=False, init=False)
    firmware_update_authorized: bool = field(default=False, init=False)
    install_execution_authorized: bool = field(default=False, init=False)
    recovery_execution_authorized: bool = field(default=False, init=False)
    voltage_control_authorized: bool = field(default=False, init=False)
    gpio_mutation_authorized: bool = field(default=False, init=False)
    live_validation_required: bool = field(default=True, init=False)


@dataclass(frozen=True)
class T21CvVendorContract:
    bmu_path: str
    bmu_size: int
    bmu_sha256: str
    cryptographic_signature_verified: bool
    signed_target: str
    signed_member: ArtifactRegion
    signed_member_header: ArtifactRegion
    signed_member_signature_trailer: ArtifactRegion
    rootfs_gzip: ArtifactRegion
    rootfs_cpio: ExpandedArtifact
    signature_component: ArtifactRegion
    signature_component_classification: str
    signature_public_key_offsets: tuple[int, ...]
    fit: ArtifactRegion
    fit_timestamp: int
    fit_mkimage_version: str
    fit_key_hint: str
    fit_payloads: tuple[FitPayload, ...]
    selected_fit_configuration: None
    rootfs_implied_fit_candidate: str
    rootfs_implied_fit_candidate_is_inference: bool
    root_compatible: str
    memory_base: int
    memory_size: int
    chosen_stdout_alias: str
    serial_nodes: tuple[SerialNode, ...]
    gpio_controllers: tuple[GpioController, ...]
    i2c_controllers: tuple[I2cController, ...]
    emmc_base: int
    emmc_bus_width: int
    emmc_non_removable: bool
    sd_base: int
    watchdog_base: int
    saradc_base: int
    thermal_base: int
    thermal_trip_millicelsius: tuple[int, ...]
    rootfs_members: tuple[CpioMember, ...]
    gpio_signals: tuple[GpioSignal, ...]
    pinmux_writes: tuple[PinmuxWrite, ...]
    pwm_channels: tuple[PwmChannel, ...]
    storage_mounts: tuple[StorageMount, ...]
    vendor_update_writes: tuple[VendorUpdateWrite, ...]
    topology_profiles: tuple[TopologyProfile, ...]
    topology_machine_names: tuple[str, ...]
    asic: str
    asic_address_identity: int
    chain_count: int
    chips_per_chain: int
    chain_rows: int
    chain_columns: int
    domains_per_chain: int
    chips_per_domain: int
    address_interval: int
    serpentine_topology: tuple[tuple[int, ...], ...]
    fan_topology: tuple[tuple[int, str, str], ...]
    power_type: str
    power_version_allowlist: tuple[int, ...]
    pic_type: str
    eeprom_type: str
    i2c_addresses: tuple[I2cAddressEvidence, ...]
    quarantined_facts: tuple[QuarantinedFact, ...]
    uart_trans: T21CvUartTransEvidence
    result_path: T21CvResultEvidence
    authority: AuthorityBoundary


CV_SIGNED_MEMBER = ArtifactRegion(
    name="CVCtrl_BHB6870X",
    coordinate_space="BMU",
    offset=0x2088F42,
    size=0xC2697A,
    sha256="0798c01c102f594c1d58060f80adf285f37c726a8bf1522bfcb1a4bf0a92bbc5",
)

CV_SIGNED_MEMBER_HEADER = ArtifactRegion(
    name="CVCtrl_BHB6870X header",
    coordinate_space="CVCtrl_BHB6870X",
    offset=0,
    size=0x800,
    sha256="4e48757b7eedf0a08730de37d5a26e68b01acb2d7366f7dde299a1b1aca4b58a",
)

CV_SIGNED_MEMBER_SIGNATURE_TRAILER = ArtifactRegion(
    name="CVCtrl_BHB6870X signature trailer",
    coordinate_space="CVCtrl_BHB6870X",
    offset=0xC2657A,
    size=0x400,
    sha256="adc1f0708b5f29a3ca484623f30f1d1d5d702f5a4f2b453bcd136d9cfd11c473",
)

CV_ROOTFS_GZIP = ArtifactRegion(
    name="BOOT.bin",
    coordinate_space="CVCtrl_BHB6870X",
    offset=0x800,
    size=0x7B1F3F,
    sha256="5ebeb62559e18e53e3fa97d66d598238aadfc52615d8900508ac50f4b6a5a69e",
)

CV_SIGNATURE_COMPONENT = ArtifactRegion(
    name="devicetree.dtb",
    coordinate_space="CVCtrl_BHB6870X",
    offset=0x7B273F,
    size=0xB75,
    sha256="085e13dd443fac071bcf0a78a05b5823a08ba9be8835a87e2fa2e32fb3f59dd3",
)

CV_FIT = ArtifactRegion(
    name="uImage",
    coordinate_space="CVCtrl_BHB6870X",
    offset=0x7B32B4,
    size=0x4732C6,
    sha256="0a4d7dc9905593f1835740b90be2be089847ec9b0cbf3f716b3f487dcf2f7996",
)

CV_FIT_PAYLOADS = (
    FitPayload(
        "kernel-gzip",
        0xD8,
        0x7B338C,
        0x283C2CE,
        0x45F8BD,
        "7473313f148f680dd16cf61a277e8606841c2d67470279a10e723dd47ffbf41c",
        "gzip ARM64 Linux Image",
        "common",
    ),
    FitPayload(
        "minimal-ramdisk-gzip",
        0x45FA9C,
        0xC12D50,
        0x2C9BC92,
        0x3C,
        "4646ea23b8a47c6f0bf2844fe12b899c7ba2a3ee17f9fe3622d75e555fb8417b",
        "gzip empty newc",
        "common",
    ),
    FitPayload(
        "cv1832_wevb_0004a_spinand",
        0x45FC08,
        0xC12EBC,
        0x2C9BDFE,
        0x4577,
        "5a111346300cf5e2b68a63136ed791f83b76288166117ca8a791e1b47fa6773c",
        "FDT",
        "spinand",
    ),
    FitPayload(
        "cv1835_miner_emmc",
        0x46426C,
        0xC17520,
        0x2CA0462,
        0x45E7,
        "5b62a37db90b81a6d6cfac00d9ae515e5024b54d82330cb5b264b54f020659d2",
        "FDT",
        "emmc",
    ),
    FitPayload(
        "cv1835_miner_spinand",
        0x468948,
        0xC1BBFC,
        0x2CA4B3E,
        0x45E3,
        "be2fcfae65e62ee2d978cd64d13d0dd4142e035f0279fc05971c432cc2f2a9ad",
        "FDT",
        "spinand",
    ),
    FitPayload(
        "cv1835_wevb_0002a_spinand",
        0x46D028,
        0xC202DC,
        0x2CA921E,
        0x45E3,
        "8af3a7783bdb566dc982f77e9d2b38be514e34c157f8a54979cabcd954fbf460",
        "FDT",
        "spinand",
    ),
)

CV_ROOTFS_MEMBERS = (
    CpioMember(
        "init",
        0x508,
        0x57C,
        0xB2,
        "6c0a917351073f379ecba0e3739c09d0186488a8b47c0486651c19f47b52584c",
    ),
    CpioMember(
        "lib/modules/cv183x_base.ko",
        0x31C14,
        0x31CA0,
        0xAAD0,
        "be9bec653d3c9f6b29717d766ef82a32e346ef8d992b288fee4ece38cd1cb8ef",
        "AArch64 ET_REL",
        loaded_by_vendor_init=True,
    ),
    CpioMember(
        "lib/modules/uart_trans.ko",
        0x3C770,
        0x3C7F8,
        0x4DC0,
        "6d03edb5bde5663dd1177b559e8639ccbfabf6305edf70a2c6efcc51a5125020",
        "AArch64 ET_REL",
        "a147891626429627b4a4fcdd05573bc421966a3a",
        True,
    ),
    CpioMember(
        "lib/modules/cv183x_pwm.ko",
        0x415B8,
        0x41640,
        0x39F8,
        "d3bc15991b53e8646cb667c26c7736e3bd785b3f6059b0eafc2e5cfb343f7136",
        "AArch64 ET_REL",
        loaded_by_vendor_init=True,
    ),
    CpioMember(
        "etc/topol.conf",
        0x558D4C,
        0x558DCC,
        0x1049,
        "ca6ac847691d29aa4c68a473002f8d7f5f9111873d81eeb53b6a1ed6ab78c1bd",
    ),
    CpioMember(
        "etc/init.d/S37bitmainer_setup",
        0x55FBBC,
        0x55FC48,
        0x1E1E,
        "11ed29eaefdf5a89fc5b85b65edb5fef15ef917064325fe4a591967fdf52d8bd",
    ),
    CpioMember(
        "etc/init.d/S00partition",
        0x562A58,
        0x562AE0,
        0x71D,
        "7a80c4b0d517759770b72e7e910c82cd0fbfa931a0b94206e35854977bcd877f",
    ),
    CpioMember(
        "etc/init.d/S70cgminer",
        0x56370C,
        0x563790,
        0xC6F,
        "86a307345c9636f871c7ed01ede50521ea34c76e727c26087519d65853dcbd23",
    ),
    CpioMember(
        "etc/init.d/S52miner_act",
        0x5668A0,
        0x566928,
        0x1125,
        "8c3f11b1ccfb53d0a1d9c8757916b3a4a9a4af60dfa648ec3f582a10b077be6f",
    ),
    CpioMember(
        "usr/bin/bmminer",
        0xC27CE0,
        0xC27D60,
        0xA7988,
        "665788099fba0be417ad0a66d53eba53e7444ac237cc715f78f2506d4bdf10c2",
        "ARM32 ET_EXEC",
        "8882928edb2cee36267d50fb1617c3a8de09e934",
        True,
    ),
    CpioMember(
        "usr/bin/cgminer",
        0xDF2830,
        0xDF28B0,
        0x68CAC,
        "2a4a1a306b49ef93875b7273aebc45f06f058308c22ca58b5ccda1ba11f7ff80",
        "ARM32 ET_EXEC",
        loaded_by_vendor_init=True,
    ),
    CpioMember(
        "usr/sbin/updateporc.sh",
        0xFE163C,
        0xFE16C4,
        0x2AD2,
        "cb37c1fa52f110885dbf8b19667c402337e7384e2af92ce2cea765b933185b57",
    ),
    CpioMember(
        "mnt/system/ko/uart_trans.ko",
        0x10933B4,
        0x1093440,
        0x4DC0,
        "3e9f2cba3208183237f983e17d64fbbd3fc194dc95b222f7f9060a6140d3bee8",
        "AArch64 ET_REL",
        "263dbe2c67b8a87e8468be80365aa582d9ef544a",
        False,
    ),
)


def _cpio_member(path: str) -> CpioMember:
    return next(member for member in CV_ROOTFS_MEMBERS if member.path == path)


CV_TOPOLOGY_PROFILES = (
    TopologyProfile(
        "BHB68709",
        "etc/topol_BHB68709.conf",
        0x551798,
        0x551820,
        0x1048,
        "d2008bfc3aabe7456c3a7566bfdcf1f9d98795588b6daf2e57d8a0ba4ad63d79",
    ),
    TopologyProfile(
        "BHB68701",
        "etc/topol_BHB68701.conf",
        0x552868,
        0x5528F0,
        0x1048,
        "4d2b37890f4cad2e15fdae557e7cdfb864f7ee7d8e69526902f4f71088286a3d",
    ),
    TopologyProfile(
        "BHB68701",
        "etc/topol.conf",
        0x558D4C,
        0x558DCC,
        0x1049,
        "ca6ac847691d29aa4c68a473002f8d7f5f9111873d81eeb53b6a1ed6ab78c1bd",
    ),
    TopologyProfile(
        "BHB68703",
        "etc/topol_BHB68703.conf",
        0x55E4C8,
        0x55E550,
        0x1049,
        "056a9bd58ac9974c3551b4c7e83f6f3e414237ab6774cfe7d882564480dde12f",
    ),
    TopologyProfile(
        "BHB68705",
        "etc/topol_BHB68705.conf",
        0x56F3D4,
        0x56F45C,
        0x1049,
        "608a15db9ccea4f75c83b3e47665a7d42aa17d0c2ec16890b0d8db127a2165a3",
    ),
    TopologyProfile(
        "BHB68707",
        "etc/topol_BHB68707.conf",
        0x57133C,
        0x5713C4,
        0x1049,
        "70c38245339aebc41c0c94d1929a7a5dedb19a2939707c0a07e58589922ac89b",
    ),
)

CV_GPIO_SIGNALS = (
    GpioSignal(447, "recovery_button", "in", 15),
    GpioSignal(406, "ip_get_button", "in", 16),
    GpioSignal(412, "pwr_en", "out", 19),
    GpioSignal(427, "hashboard_reset_lane_1", "out", 27),
    GpioSignal(429, "hashboard_reset_lane_2", "out", 30),
    GpioSignal(431, "hashboard_reset_lane_3", "out", 33),
    GpioSignal(433, "hashboard_reset_lane_4", "out", 36),
    GpioSignal(435, "green_led", "out", 40),
    GpioSignal(434, "red_led", "out", 43),
    GpioSignal(459, "software_i2c_clock", "out", 52),
    GpioSignal(461, "software_i2c_data", "out", 53),
)

CV_PINMUX_WRITES = (
    PinmuxWrite(0x0300118C, 0x03, "recovery_gpio447", 15),
    PinmuxWrite(0x03001198, 0x03, "ip_get_gpio406", 16),
    PinmuxWrite(0x030011B0, 0x03, "pwr_en_gpio412", 17),
    PinmuxWrite(0x030011B8, 0x00, "iic0_scl", 55),
    PinmuxWrite(0x0300119C, 0x00, "iic0_sda", 56),
    PinmuxWrite(0x030011A4, 0x00, "iic3_scl_mfg", 57),
    PinmuxWrite(0x030011B4, 0x00, "iic3_sda_mfg", 58),
    PinmuxWrite(0x030010D8, 0x00, "uart1_tx", 63),
    PinmuxWrite(0x030010EC, 0x00, "uart1_rx", 64),
    PinmuxWrite(0x030010C4, 0x00, "uart2_tx", 66),
    PinmuxWrite(0x030010D4, 0x00, "uart2_rx", 67),
    PinmuxWrite(0x03001188, 0x05, "uart3_tx", 69),
    PinmuxWrite(0x03001190, 0x05, "uart3_rx", 70),
    PinmuxWrite(0x030010CC, 0x07, "uart4_tx", 72),
    PinmuxWrite(0x030010DC, 0x07, "uart4_rx", 73),
    PinmuxWrite(0x030010E4, 0x01, "pwm9_fan_1_and_3", 79),
    PinmuxWrite(0x030010D0, 0x01, "pwm8_fan_2_and_4", 80),
    PinmuxWrite(0x030010A8, 0x02, "pwm15_tach_fan_2", 81),
    PinmuxWrite(0x030010AC, 0x02, "pwm14_tach_fan_4", 82),
    PinmuxWrite(0x030010B0, 0x02, "pwm12_tach_fan_3", 83),
    PinmuxWrite(0x030010B4, 0x02, "pwm13_tach_fan_1", 84),
    PinmuxWrite(0x03001910, 0x320, "schmitt_input_0", 121),
    PinmuxWrite(0x03001914, 0x320, "schmitt_input_1", 122),
    PinmuxWrite(0x03001918, 0x320, "schmitt_input_2", 123),
    PinmuxWrite(0x0300191C, 0x320, "schmitt_input_3", 124),
)

CV_PWM_CHANNELS = (
    PwmChannel("pwmchip8", 0, 1_000_000, "fan_output_2_and_4", True, False),
    PwmChannel("pwmchip8", 1, 1_000_000, "fan_output_1_and_3", True, False),
    PwmChannel("pwmchip12", 0, 1_000_000, "fan_tach_capture", True, False),
    PwmChannel("pwmchip12", 1, 1_000_000, "fan_tach_capture", True, False),
    PwmChannel("pwmchip12", 2, 1_000_000, "fan_tach_capture", True, False),
    PwmChannel("pwmchip12", 3, 1_000_000, "fan_tach_capture", True, False),
)

CV_UART_TRANS_EVIDENCE = T21CvUartTransEvidence(
    module=_cpio_member("lib/modules/uart_trans.ko"),
    unused_duplicate_module=_cpio_member("mnt/system/ko/uart_trans.ko"),
    bmminer=_cpio_member("usr/bin/bmminer"),
    module_vermagic="4.9.38-tag- SMP preempt mod_unload aarch64",
    module_text_file_offset=0x68,
    module_text_size=0x1448,
    crc_table_section=".rodata",
    crc_table_file_offset=0x1510,
    crc_table_size=0x200,
    crc_table_sha256="ea5f177f22d32b7e80c132b498ee4b92882484f891f43f1897075f28bb3da4d9",
    crc_table_first_words=(0x0000, 0x1021, 0x2042, 0x3063, 0x4084, 0x50A5, 0x60C6, 0x70E7),
    misc_device_path="/dev/uart_trans",
    tty_paths=("/dev/ttyS1", "/dev/ttyS2", "/dev/ttyS3", "/dev/ttyS4"),
    bmminer_init_va=0x48528,
    bmminer_init_call_va=0x4FBD0,
    mmap_length=0x20D0C,
    ioctls=(
        IoctlEvidence("SET_CHAIN_EXIST_BITS", 0x40047501, "bit mask", 0x48600, 0x10C0),
        IoctlEvidence("SET_WORK_QUEUE_COUNT", 0x40047502, "count <= 0x300", 0x48624, 0x10C0),
        IoctlEvidence("SET_TIMER_NANOSECONDS", 0x40047503, "nanoseconds", 0x48020, 0x10C0),
        IoctlEvidence("OBSERVED_NO_OP", 0x40047504, "returns zero", None, 0x10C0),
        IoctlEvidence("START_SEND_TIMER", 0x00007505, "no argument", 0x47F34, 0x10C0),
        IoctlEvidence("STOP_SEND_TIMER", 0x00007506, "no argument", 0x481F4, 0x10C0),
        IoctlEvidence("CLEAN_WORK", 0x00007507, "no argument", 0x47F50, 0x10C0),
        IoctlEvidence("SET_BAUD_TERMIOS_CODE", 0x40047508, "termios code", 0x48058, 0x10C0),
        IoctlEvidence("SET_CHAIN_INDEX", 0x40047509, "chain index", 0x4803C, 0x10C0),
        IoctlEvidence("SEND_WORK_ONCE", 0x4004750A, "no argument", 0x47F0C, 0x10C0),
    ),
    functions=(
        ModuleFunction("uart_trans_open", 0x0000, 0x24),
        ModuleFunction("build_work_inner_frame", 0x0440, 0x138),
        ModuleFunction("crc_itu_t_byte", 0x0578, 0x38),
        ModuleFunction("crc_itu_t", 0x05B8, 0x68),
        ModuleFunction("uart_send", 0x0628, 0xE8),
        ModuleFunction("uart_trans_clean_work", 0x0758, 0x58),
        ModuleFunction("parse_add_work", 0x0B68, 0xF4),
        ModuleFunction("send_timer_callback", 0x0C80, 0x168),
        ModuleFunction("add_work", 0x0DE8, 0xDC),
        ModuleFunction("uart_trans_send_work_once", 0x0EE8, 0x1CC),
        ModuleFunction("uart_trans_ioctl", 0x10C0, 0x2A8),
        ModuleFunction("uart_trans_write", 0x1368, 0xE0),
    ),
    baud_termios_map=(
        (115_200, 0x1002),
        (1_000_000, 0x1008),
        (3_125_000, 0x100A),
        (3_000_000, 0x100D),
        (6_000_000, 0x1007),
    ),
    inner_frame_size=T21_CV_INNER_FRAME_SIZE,
    outer_frame_size=T21_CV_OUTER_FRAME_SIZE,
    frame_layout=(
        "inner[0]=0x21",
        "inner[1]=0x36",
        "inner[2]=work_slot_index<<3 (slot 0..31)",
        "chain is selected outside the frame by UART transport state",
        "inner[3]=0x01",
        "inner[4:8]=zero",
        "inner[8:20]=12-byte header",
        "inner[20:84]=64-byte payload",
        "inner[84:86]=CRC16-CCITT-FALSE big-endian",
        "outer[0:2]=55 aa",
        "outer[2:88]=inner",
    ),
    work_slot_tag=WorkSlotTagEvidence(
        timer_slot_load_text_offset=0x0D60,
        timer_shift_text_offset=0x0D6C,
        parse_builder_call_text_offset=0x0C08,
        one_shot_slot_load_text_offset=0x0FC8,
        one_shot_shift_text_offset=0x0FD4,
        one_shot_builder_call_text_offset=0x100C,
        one_shot_uart_send_text_offset=0x1028,
        shift_bits=3,
        maximum_slot_index=31,
    ),
    device_io_authorized=False,
    live_dispatch_available=LIVE_DISPATCH_AVAILABLE,
)

CV_RESULT_EVIDENCE = T21CvResultEvidence(
    module_read_forwarder_text_offset=0x0198,
    module_vfs_read_call_text_offset=0x0240,
    bmminer_rx_init_va=0x48528,
    bmminer_rx_thread_va=0x48368,
    bmminer_rx_read_helper_va=0x48308,
    bmminer_poll_thread_va=0x36F98,
    bmminer_ring_parser_va=0x48A34,
    bmminer_ring_nonempty_predicate_va=0x48B88,
    bmminer_result_dispatch_va=0x47758,
    bmminer_nonce_consumer_va=0x40630,
    bmminer_register_consumer_va=0x409F0,
    maximum_read_size=0x100,
    chain_ring_size=0x800,
    poll_interval_us=10_000,
    nonce_backlog_limit=4095,
    nonce_backlog_entry_size=0x3C,
    work_history_base=T21_CV_WORK_HISTORY_BASE,
    work_history_entry_size=T21_CV_WORK_HISTORY_ENTRY_SIZE,
    work_history_slots=32,
    frame_size=T21_CV_RESULT_FRAME_SIZE,
    crc_covered_bits=T21_CV_RESULT_CRC_BITS,
    frame_layout=(
        "frame[0:2]=aa 55 preamble",
        "frame[10].bit7=job/nonce result when set, register result when clear",
        "job frame[2:6]=nonce big-endian",
        "job frame[6].bit0=work-slot bit4; bits7:1 unresolved and preserved",
        "job frame[7].bits7:4=work-slot bits3:0; bits3:0 unresolved and preserved",
        "job frame[8:10]=version raw big-endian; semantic version bits are value<<13",
        "job frame[10].bits6:5=unresolved and CRC-covered",
        "register frame[2:6]=register value big-endian",
        "register frame[6]=raw chip address; frame[7]=register address",
        "register frame[8:10]=opaque and unconsumed by the held static register path",
        "register frame[10].bits6:5=register type bits; nonzero is consumer-rejected",
        "frame[10].bits4:0=CRC5 over 67 bits beginning at frame[2]",
        "chain is selected outside the frame by the per-chain RX thread/ioctl state",
    ),
    unresolved_fields=(
        "job frame[6].bits7:1 semantics",
        "job frame[7].bits3:0 semantics",
        "job frame[10].bits6:5 semantics",
        "register frame[8:10] semantics",
        "physical UART/reset lane mapping",
        "authentic held T21 nonce capture",
        "authentic held T21 register capture",
    ),
)


def _serpentine_topology() -> tuple[tuple[int, ...], ...]:
    rows = []
    for row in range(12):
        values = tuple(range(row * 9 + 1, row * 9 + 10))
        rows.append(values if row % 2 == 0 else tuple(reversed(values)))
    return tuple(rows)


T21_CV_VENDOR_CONTRACT = T21CvVendorContract(
    bmu_path=BMU_PATH,
    bmu_size=BMU_SIZE,
    bmu_sha256=BMU_SHA256,
    cryptographic_signature_verified=False,
    signed_target="CVCtrl_BHB6870X",
    signed_member=CV_SIGNED_MEMBER,
    signed_member_header=CV_SIGNED_MEMBER_HEADER,
    signed_member_signature_trailer=CV_SIGNED_MEMBER_SIGNATURE_TRAILER,
    rootfs_gzip=CV_ROOTFS_GZIP,
    rootfs_cpio=ExpandedArtifact(
        "rootfs-newc",
        "BOOT.bin",
        0x1098600,
        "9d7237dd108906855848ca253a9cb520c7caa7a0292a00568d02c17dece1fc15",
        "newc",
    ),
    signature_component=CV_SIGNATURE_COMPONENT,
    signature_component_classification="three PEM public keys plus binary metadata; not FDT",
    signature_public_key_offsets=(0, 483, 966),
    fit=CV_FIT,
    fit_timestamp=0x691563F8,
    fit_mkimage_version="2021.01-rc5-dirty",
    fit_key_hint="test_reeos",
    fit_payloads=CV_FIT_PAYLOADS,
    selected_fit_configuration=None,
    rootfs_implied_fit_candidate="cv1835_miner_emmc",
    rootfs_implied_fit_candidate_is_inference=True,
    root_compatible="linux,dummy-virt",
    memory_base=0x100000000,
    memory_size=0x10000000,
    chosen_stdout_alias="serial0",
    serial_nodes=(
        SerialNode("serial0", "/serial@04140000", 0x04140000, 0x1000, 25_000_000, "okay"),
        SerialNode("serial1", "/serial@04150000", 0x04150000, 0x1000, 200_000_000, "okay"),
        SerialNode("serial2", "/serial@04160000", 0x04160000, 0x1000, 200_000_000, "okay"),
        SerialNode("serial3", "/serial@04170000", 0x04170000, 0x1000, 200_000_000, "okay"),
        SerialNode("serial4", "/serial@041C0000", 0x041C0000, 0x1000, 200_000_000, "okay"),
    ),
    gpio_controllers=(
        GpioController(0x03020000, 0x1000, 32),
        GpioController(0x03021000, 0x1000, 32),
        GpioController(0x03022000, 0x1000, 32),
        GpioController(0x03023000, 0x1000, 12),
    ),
    i2c_controllers=(
        I2cController(0x04000000, 0x1000, 11_000, "implicit enabled; no status property"),
        I2cController(0x04020000, 0x1000, 333, "implicit enabled; no status property"),
        I2cController(0x04030000, 0x1000, 33_000, "implicit enabled; no status property"),
        I2cController(0x04040000, 0x1000, 100_000, "implicit enabled; no status property"),
    ),
    emmc_base=0x04300000,
    emmc_bus_width=4,
    emmc_non_removable=True,
    sd_base=0x04310000,
    watchdog_base=0x03010000,
    saradc_base=0x030F0000,
    thermal_base=0x030E0000,
    thermal_trip_millicelsius=(90_000, 100_000, 120_000),
    rootfs_members=CV_ROOTFS_MEMBERS,
    gpio_signals=CV_GPIO_SIGNALS,
    pinmux_writes=CV_PINMUX_WRITES,
    pwm_channels=CV_PWM_CHANNELS,
    storage_mounts=(
        StorageMount("/dev/mmcblk0p5", "/config", "ext4", True, True),
        StorageMount("/dev/mmcblk0p6", "/tmp/miner", "ext4", True, True),
        StorageMount("/dev/mmcblk0p7", "/nvdata", "ext4", True, True),
    ),
    vendor_update_writes=(
        VendorUpdateWrite("boot.emmc", "/dev/mmcblk0p1", True, False, False),
        VendorUpdateWrite("sig.bin", "/dev/mmcblk0p4", True, False, False),
        VendorUpdateWrite("minerfs.gz", "/dev/mmcblk0p3", True, False, False),
    ),
    topology_profiles=CV_TOPOLOGY_PROFILES,
    topology_machine_names=("BHB68701", "BHB68703", "BHB68705", "BHB68707", "BHB68709"),
    asic="BM1368",
    asic_address_identity=0x1368,
    chain_count=3,
    chips_per_chain=108,
    chain_rows=12,
    chain_columns=9,
    domains_per_chain=12,
    chips_per_domain=9,
    address_interval=2,
    serpentine_topology=_serpentine_topology(),
    fan_topology=(
        (0, "right", "in"),
        (1, "right", "in"),
        (2, "left", "out"),
        (3, "left", "out"),
    ),
    power_type="APW11A",
    power_version_allowlist=(66, 67, 106, 113, 114, 115, 117, 118, 119, 120, 193),
    pic_type="PIC1704",
    eeprom_type="AT24C02D",
    i2c_addresses=(
        I2cAddressEvidence("APW11A", "topol + bmminer 0x70edc", (0x10,), 0x10, 0x70EDC, True),
        I2cAddressEvidence(
            "PIC1704 topol field",
            "topol config only",
            (0x20,),
            0x20,
            None,
            False,
        ),
        I2cAddressEvidence(
            "PIC chain endpoints",
            "bmminer open_pic 0x64a1c/0x64b10",
            (0x40, 0x41, 0x42),
            None,
            0x64B10,
            True,
        ),
        I2cAddressEvidence(
            "AT24C02D chain EEPROM",
            "topol + bmminer 0x630ac",
            (0x50, 0x51, 0x52),
            0x50,
            0x630AC,
            True,
        ),
        I2cAddressEvidence(
            "PIC LM75A map", "topol config only", (0x48, 0x49, 0x4A, 0x4B), None, None, False
        ),
        I2cAddressEvidence(
            "control-board LM75A map", "topol config only", (0x48, 0x4C), None, None, False
        ),
    ),
    quarantined_facts=(
        QuarantinedFact(
            "topol.processor.type",
            "ZYNQ7007",
            "shared/stale field in a Cvitek rootfs; contradicts the CV1835 FIT and DT evidence",
        ),
        QuarantinedFact(
            "topol.power.gpio",
            "907",
            "does not match S37 Cvitek PWR_EN GPIO412; translation or stale sharing is unresolved",
        ),
        QuarantinedFact(
            "gpio412.polarity",
            "unknown",
            "vendor init sets direction only and performs no value/readback operation",
        ),
        QuarantinedFact(
            "reset_lane_mapping",
            "GPIO427/429/431/433 versus three configured chains",
            "four reset outputs cannot be mapped to three chains from offline evidence alone",
        ),
        QuarantinedFact(
            "uart_chain_mapping",
            "/dev/ttyS1 through /dev/ttyS4 versus three configured chains",
            "four transport UARTs cannot be mapped to three chains from offline evidence alone",
        ),
        QuarantinedFact(
            "pic_i2c_address_semantics",
            "topol raw 0x20 versus bmminer seven-bit 0x40 + chain",
            "the configuration and consumer address forms are not equivalent without more evidence",
        ),
        QuarantinedFact(
            "selected_fit_configuration",
            "unknown",
            "eMMC rootfs behavior identifies a candidate but not the bootloader-selected FIT config",
        ),
        QuarantinedFact(
            "devicetree.dtb component",
            "three PEM public keys plus metadata",
            "the signed type-1 component has no FDT magic and must not be parsed as a runtime DTB",
        ),
        QuarantinedFact(
            "vendor init consistency",
            "missing /usr/sbin/testpool and /usr/bin/fw_version",
            "S70 and updateporc.sh reference paths absent from the held rootfs",
        ),
    ),
    uart_trans=CV_UART_TRANS_EVIDENCE,
    result_path=CV_RESULT_EVIDENCE,
    authority=AuthorityBoundary(),
)


@dataclass(frozen=True)
class DecodedT21CvWorkFrame:
    work_slot_index: int
    work_slot_tag: int
    header: bytes
    payload: bytes
    crc16: int


class T21CvResultKind(Enum):
    JOB_NONCE = "job_nonce"
    REGISTER = "register"


class T21CvRegisterAddressClass(Enum):
    """Offline frame-only classification of a register address.

    The held consumer selects a callback from external per-chain state.  A
    frame therefore cannot determine whether a special callback or the default
    queue path actually runs.  These values only identify address classes seen
    in the held callback implementations.  They do not invoke a callback,
    publish a queue item, bind a transport chain, or authorize hardware access.
    """

    TYPE_REJECTED = "type_rejected"
    RAW_SNAPSHOT_CANDIDATE = "raw_snapshot_candidate"
    TEMPERATURE_B4_CANDIDATE = "temperature_b4_candidate"
    REGISTER_40_EXTERNAL_STATE_REQUIRED = "register_40_external_state_required"
    UNSPECIALIZED = "unspecialized"


@dataclass(frozen=True)
class ValidatedT21CvResultFrame:
    kind: T21CvResultKind
    raw_body: bytes
    raw_trailer_reserved_bits: int
    crc5: int


@dataclass(frozen=True)
class DecodedT21CvNonceFrame:
    nonce: int
    raw_slot_midstate: int
    raw_slot_auxiliary_bits: int
    raw_result: int
    raw_result_low_nibble: int
    work_slot_index: int
    work_slot_tag: int
    version_raw: int
    version_bits: int
    work_history_offset: int
    raw_trailer_reserved_bits: int
    crc5: int


@dataclass(frozen=True)
class DecodedT21CvRegisterFrame:
    register_value: int
    chip_address_raw: int
    register_address: int
    raw_auxiliary: bytes
    register_type_bits: int
    raw_trailer_reserved_bits: int
    crc5: int
    address_class: T21CvRegisterAddressClass


def bitmain_crc5_bits(data: bytes, bit_len: int) -> int:
    """Return held bmminer's Bitmain CRC5 over a bit-length prefix, MSB-first."""

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if type(bit_len) is not int or not 0 <= bit_len <= len(data) * 8:
        raise ValueError("bit_len must be an exact integer within the supplied data")
    register = 0x1F
    for bit_index in range(bit_len):
        byte = data[bit_index // 8]
        input_bit = (byte >> (7 - (bit_index % 8))) & 1
        feedback = ((register >> 4) & 1) ^ input_bit
        register = (((register << 1) & 0x1F) ^ feedback ^ (feedback << 2)) & 0x1F
    return register


def classify_t21_cv_result_frame(frame: bytes) -> ValidatedT21CvResultFrame:
    """Validate and classify one exact held-bmminer result frame without I/O."""

    if not isinstance(frame, bytes):
        raise TypeError("frame must be bytes")
    if len(frame) != T21_CV_RESULT_FRAME_SIZE:
        raise ValueError("result frame must be exactly 11 bytes")
    if frame[:2] != T21_CV_RESULT_PREAMBLE:
        raise ValueError("invalid result preamble")
    body = frame[2:]
    expected_crc = bitmain_crc5_bits(body, T21_CV_RESULT_CRC_BITS)
    observed_crc = frame[10] & 0x1F
    if observed_crc != expected_crc:
        raise ValueError("Bitmain CRC5 mismatch")
    kind = T21CvResultKind.JOB_NONCE if frame[10] & 0x80 else T21CvResultKind.REGISTER
    return ValidatedT21CvResultFrame(
        kind=kind,
        raw_body=body,
        raw_trailer_reserved_bits=frame[10] & 0x60,
        crc5=observed_crc,
    )


def decode_t21_cv_nonce_frame(frame: bytes) -> DecodedT21CvNonceFrame:
    """Decode one CRC-valid job/nonce record from the held T21 Cvitek consumer."""

    validated = classify_t21_cv_result_frame(frame)
    if validated.kind is not T21CvResultKind.JOB_NONCE:
        raise ValueError("result frame is not classified as a job/nonce record")
    raw_slot_midstate = frame[6]
    raw_result = frame[7]
    work_slot_index = ((raw_slot_midstate & 0x01) << 4) | (raw_result >> 4)
    version_raw = int.from_bytes(frame[8:10], "big")
    return DecodedT21CvNonceFrame(
        nonce=int.from_bytes(frame[2:6], "big"),
        raw_slot_midstate=raw_slot_midstate,
        raw_slot_auxiliary_bits=raw_slot_midstate & 0xFE,
        raw_result=raw_result,
        raw_result_low_nibble=raw_result & 0x0F,
        work_slot_index=work_slot_index,
        work_slot_tag=work_slot_index << 3,
        version_raw=version_raw,
        version_bits=version_raw << 13,
        work_history_offset=(
            T21_CV_WORK_HISTORY_BASE + work_slot_index * T21_CV_WORK_HISTORY_ENTRY_SIZE
        ),
        raw_trailer_reserved_bits=validated.raw_trailer_reserved_bits,
        crc5=validated.crc5,
    )


def decode_t21_cv_register_frame(frame: bytes) -> DecodedT21CvRegisterFrame:
    """Decode one CRC-valid register record without executing vendor behavior.

    The held static consumer instruction site ``0x47948`` within dispatcher
    ``0x47758`` treated ``frame[2:6]`` as a big-endian value, ``frame[6]`` as
    the raw chip address, and ``frame[7]`` as the register address.  It did not
    consume ``frame[8:10]`` on the register path, so those bytes remain
    deliberately opaque.  ``address_class`` is frame-only metadata correlated
    with held callback implementations.  The actual callback is selected from
    external per-chain state, so this is not evidence that a handler ran, a
    queue item was published, or any callback is safe to invoke.
    """

    validated = classify_t21_cv_result_frame(frame)
    if validated.kind is not T21CvResultKind.REGISTER:
        raise ValueError("result frame is not classified as a register record")

    register_address = frame[7]
    register_type_bits = (frame[10] >> 5) & 0x03
    if register_type_bits != 0:
        address_class = T21CvRegisterAddressClass.TYPE_REJECTED
    elif register_address in (0x88, 0x89, 0x8A, 0x8B, 0x90):
        address_class = T21CvRegisterAddressClass.RAW_SNAPSHOT_CANDIDATE
    elif register_address == 0xB4:
        address_class = T21CvRegisterAddressClass.TEMPERATURE_B4_CANDIDATE
    elif register_address == 0x40:
        address_class = T21CvRegisterAddressClass.REGISTER_40_EXTERNAL_STATE_REQUIRED
    else:
        address_class = T21CvRegisterAddressClass.UNSPECIALIZED

    return DecodedT21CvRegisterFrame(
        register_value=int.from_bytes(frame[2:6], "big"),
        chip_address_raw=frame[6],
        register_address=register_address,
        raw_auxiliary=frame[8:10],
        register_type_bits=register_type_bits,
        raw_trailer_reserved_bits=validated.raw_trailer_reserved_bits,
        crc5=validated.crc5,
        address_class=address_class,
    )


def crc16_ccitt_false(data: bytes) -> int:
    """Return the pure CRC used by the held module (poly 0x1021, init 0xffff)."""

    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    crc = 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def termios_code_for_baud(baud: int) -> int:
    """Return the held bmminer termios code without performing an ioctl."""

    if type(baud) is not int:
        raise ValueError("baud must be an exact integer")
    for candidate, code in CV_UART_TRANS_EVIDENCE.baud_termios_map:
        if baud == candidate:
            return code
    raise ValueError("baud is not admitted by the held bmminer mapping")


def encode_t21_cv_uart_trans_inner(work_slot_index: int, header: bytes, payload: bytes) -> bytes:
    """Encode the exact 86-byte held-module work record, with no I/O side effect."""

    if type(work_slot_index) is not int or not 0 <= work_slot_index <= 31:
        raise ValueError("work slot index must be an exact integer from 0 through 31")
    if not isinstance(header, bytes) or len(header) != 12:
        raise ValueError("header must be exactly 12 bytes")
    if not isinstance(payload, bytes) or len(payload) != 64:
        raise ValueError("payload must be exactly 64 bytes")
    prefix = bytes(
        (
            T21_CV_INNER_COMMAND,
            T21_CV_INNER_LENGTH,
            work_slot_index << 3,
            T21_CV_INNER_DISCRIMINATOR,
            0,
            0,
            0,
            0,
        )
    )
    body = prefix + header + payload
    return body + crc16_ccitt_false(body).to_bytes(2, "big")


def encode_t21_cv_uart_trans_work_frame(
    work_slot_index: int, header: bytes, payload: bytes
) -> bytes:
    """Wrap the exact 86-byte record with the held parser's ``55 aa`` preamble."""

    return T21_CV_FRAME_PREAMBLE + encode_t21_cv_uart_trans_inner(work_slot_index, header, payload)


def decode_t21_cv_uart_trans_work_frame(frame: bytes) -> DecodedT21CvWorkFrame:
    """Validate and decode one exact 88-byte synthetic/evidence frame."""

    if not isinstance(frame, bytes):
        raise TypeError("frame must be bytes")
    if len(frame) != T21_CV_OUTER_FRAME_SIZE:
        raise ValueError("frame must be exactly 88 bytes")
    if frame[:2] != T21_CV_FRAME_PREAMBLE:
        raise ValueError("invalid outer preamble")
    inner = frame[2:]
    if inner[0] != T21_CV_INNER_COMMAND or inner[1] != T21_CV_INNER_LENGTH:
        raise ValueError("invalid inner command or length")
    if inner[3] != T21_CV_INNER_DISCRIMINATOR or inner[4:8] != b"\0\0\0\0":
        raise ValueError("invalid discriminator or reserved bytes")
    if inner[2] & 0x07:
        raise ValueError("invalid work-slot tag: low three bits must be zero")
    expected_crc = crc16_ccitt_false(inner[:84])
    observed_crc = int.from_bytes(inner[84:86], "big")
    if observed_crc != expected_crc:
        raise ValueError("CRC16-CCITT-FALSE mismatch")
    return DecodedT21CvWorkFrame(
        work_slot_index=inner[2] >> 3,
        work_slot_tag=inner[2],
        header=inner[8:20],
        payload=inner[20:84],
        crc16=observed_crc,
    )
