# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure static evidence for four exact held T2Tz stock support ELFs.

The exact executables are extracted from the stock root filesystem identified
by :mod:`innosilicon_t2tz_stock_job`.  This module intentionally accepts only
caller-supplied in-memory bytes: it does not parse TAR/UBI, open paths or
devices, execute the observed commands, or authorize any hardware operation.

Static strings and code windows establish capabilities compiled into this
binary set.  They do not prove that a physical T2Tz, G9, or G19 board executed
them, nor do they establish live policy, transport, update safety, or vendor
authenticity.
"""

from __future__ import annotations

import builtins
import hashlib
import struct
from dataclasses import dataclass, field
from types import FunctionType
from typing import Tuple

__all__ = [
    "T2tzStockSupportBinaryObservation",
    "T2tzStockSupportElfLayoutObservation",
    "T2tzStockSupportElfSectionObservation",
    "T2tzStockSupportElfSegmentObservation",
    "T2tzStockSupportEvidenceError",
    "T2tzStockSupportEvidenceReceipt",
    "T2tzStockSupportStringXrefObservation",
    "T2tzStockSupportWindowObservation",
    "decode_t2tz_stock_support_elf32_layout",
    "inspect_t2tz_stock_support_evidence",
]


class T2tzStockSupportEvidenceError(ValueError):
    """Raised when bytes miss the bounded ELF or exact held-set contract."""


@dataclass(frozen=True)
class T2tzStockSupportElfSegmentObservation:
    """One bounded ELF32 program-header observation."""

    segment_type: int
    file_offset: int
    virtual_address: int
    physical_address: int
    file_size_bytes: int
    memory_size_bytes: int
    flags: int
    alignment_bytes: int


@dataclass(frozen=True)
class T2tzStockSupportElfSectionObservation:
    """One bounded ELF32 section observation."""

    name: str
    section_type: int
    flags: int
    virtual_address: int
    file_offset: int
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class T2tzStockSupportElfLayoutObservation:
    """Structural decode only; it carries no held-corpus or hardware trust."""

    size_bytes: int
    sha256: str
    entry_virtual_address: int
    program_header_offset: int
    program_header_count: int
    section_header_offset: int
    section_header_count: int
    section_name_table_index: int
    load_segments: Tuple[T2tzStockSupportElfSegmentObservation, ...]
    sections: Tuple[T2tzStockSupportElfSectionObservation, ...]
    structure_decoded: bool = field(default=False, init=False)
    held_binary_verified: bool = field(default=False, init=False)
    hardware_association_verified: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    runtime_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class T2tzStockSupportWindowObservation:
    """One exact code/data window in an admitted held ELF."""

    binary_name: str
    purpose: str
    file_offset: int
    virtual_address: int
    size_bytes: int
    sha256: str
    first_bytes_hex: str
    last_bytes_hex: str


@dataclass(frozen=True)
class T2tzStockSupportStringXrefObservation:
    """One exact literal and representative ARM xref window."""

    binary_name: str
    purpose: str
    string_file_offset: int
    string_virtual_address: int
    string_text: str
    xref_file_offset: int
    xref_virtual_address: int
    xref_window_sha256: str
    xref_window_hex: str
    containing_function_name: str
    containing_function_virtual_address: int


@dataclass(frozen=True)
class T2tzStockSupportBinaryObservation:
    """Detached exact identity and static evidence for one support ELF."""

    name: str
    rootfs_locator: str
    size_bytes: int
    sha256: str
    elf_type: str
    elf_machine: str
    elf_class: str
    elf_endianness: str
    entry_virtual_address: int
    main_virtual_address: int
    main_literal_file_offset: int
    program_header_count: int
    section_header_count: int
    load_segments: Tuple[T2tzStockSupportElfSegmentObservation, ...]
    sections: Tuple[T2tzStockSupportElfSectionObservation, ...]
    windows: Tuple[T2tzStockSupportWindowObservation, ...]
    strings: Tuple[T2tzStockSupportStringXrefObservation, ...]
    static_role_observation: str


@dataclass(frozen=True)
class T2tzStockSupportEvidenceReceipt:
    """Exact four-ELF receipt with every operational authority denied."""

    profile_id: str
    expected_outer_locator: str
    outer_size_bytes: int
    outer_sha256: str
    nested_firmware_member: str
    nested_firmware_size_bytes: int
    nested_firmware_sha256: str
    rootfs_member: str
    rootfs_size_bytes: int
    rootfs_sha256: str
    binaries: Tuple[T2tzStockSupportBinaryObservation, ...]
    shared_fan_duty_window_sha256: str
    shared_fan_duty_window_size_bytes: int
    shared_fan_duty_locations: Tuple[Tuple[str, int, int], ...]
    evidence_limits: Tuple[str, ...]
    caller_supplied_bytes: bool = field(default=True, init=False)
    receipt_verified: bool = field(default=False, init=False)
    exact_binary_set_verified: bool = field(default=False, init=False)
    elf_layout_verified: bool = field(default=False, init=False)
    static_window_receipts_verified: bool = field(default=False, init=False)
    shared_code_identity_verified: bool = field(default=False, init=False)
    held_container_chain_verified: bool = field(default=False, init=False)
    first_party_vendor_signature_verified: bool = field(default=False, init=False)
    stock_runtime_capture_verified: bool = field(default=False, init=False)
    t2tz_physical_model_association_verified: bool = field(default=False, init=False)
    g9_board_association_verified: bool = field(default=False, init=False)
    g19_board_association_verified: bool = field(default=False, init=False)
    fan_thermal_policy_verified: bool = field(default=False, init=False)
    psu_protocol_verified: bool = field(default=False, init=False)
    watchdog_policy_verified: bool = field(default=False, init=False)
    asic_result_protocol_verified: bool = field(default=False, init=False)
    power_upgrade_protocol_verified: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    fan_control_authorized: bool = field(default=False, init=False)
    psu_access_authorized: bool = field(default=False, init=False)
    watchdog_access_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)
    update_authorized: bool = field(default=False, init=False)
    writer_authorized: bool = field(default=False, init=False)
    transport_authorized: bool = field(default=False, init=False)
    runtime_routing_authorized: bool = field(default=False, init=False)


def _parse_elf32_primitive(
    data,
    *,
    _bytes_type=bytes,
    _type=type,
    _len=len,
    _tuple=tuple,
    _sha256=hashlib.sha256,
    _unpack_from=struct.unpack_from,
    _error_type=T2tzStockSupportEvidenceError,
    _max_bytes=2 * 1024 * 1024,
):
    if _type(data) is not _bytes_type:
        raise _error_type("ELF input must be exact bytes")
    size = _len(data)
    if size < 52 or size > _max_bytes:
        raise _error_type("ELF input is outside the 52-byte to 2-MiB bound")
    if data[:16] != b"\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00":
        raise _error_type("ELF identity is not 32-bit little-endian current-version")
    (
        elf_type,
        machine,
        version,
        entry,
        program_offset,
        section_offset,
        _flags,
        header_size,
        program_entry_size,
        program_count,
        section_entry_size,
        section_count,
        section_name_index,
    ) = _unpack_from("<HHIIIIIHHHHHH", data, 16)
    if (elf_type, machine, version, header_size) != (2, 40, 1, 52):
        raise _error_type("ELF must be ARM32 ET_EXEC with a 52-byte header")
    if program_entry_size != 32 or not 1 <= program_count <= 32:
        raise _error_type("ELF program-header geometry is invalid")
    if section_entry_size != 40 or not 1 <= section_count <= 128:
        raise _error_type("ELF section-header geometry is invalid")
    if section_name_index >= section_count:
        raise _error_type("ELF section-name table index is invalid")
    program_end = program_offset + program_count * program_entry_size
    section_end = section_offset + section_count * section_entry_size
    if program_offset < header_size or program_end > size:
        raise _error_type("ELF program-header table exceeds input")
    if section_offset < header_size or section_end > size:
        raise _error_type("ELF section-header table exceeds input")

    program_rows = []
    load_ranges = []
    for index in range(program_count):
        row = _unpack_from("<IIIIIIII", data, program_offset + index * 32)
        segment_type, file_offset, virtual, physical, file_size, memory_size, flags, align = row
        if file_size > memory_size or file_offset + file_size > size:
            raise _error_type("ELF segment exceeds input or memory geometry")
        if align and align & (align - 1):
            raise _error_type("ELF segment alignment is not a power of two")
        if segment_type == 1:
            load_ranges.append((file_offset, file_offset + file_size))
            program_rows.append(row)
    if not program_rows:
        raise _error_type("ELF has no PT_LOAD segment")
    for index, left in enumerate(load_ranges):
        for right in load_ranges[index + 1 :]:
            if max(left[0], right[0]) < min(left[1], right[1]):
                raise _error_type("ELF PT_LOAD file ranges overlap")

    section_headers = _tuple(
        _unpack_from("<IIIIIIIIII", data, section_offset + index * 40)
        for index in range(section_count)
    )
    name_header = section_headers[section_name_index]
    if name_header[1] != 3 or name_header[4] + name_header[5] > size:
        raise _error_type("ELF section-name table is not bounded STRTAB data")
    names = data[name_header[4] : name_header[4] + name_header[5]]
    section_rows = []
    seen_names = []
    for row in section_headers:
        name_offset, section_type, flags, virtual, file_offset, section_size = row[:6]
        if name_offset >= _len(names):
            raise _error_type("ELF section name offset exceeds STRTAB")
        terminator = names.find(b"\x00", name_offset)
        if terminator < 0 or terminator - name_offset > 127:
            raise _error_type("ELF section name is unterminated or overlong")
        raw_name = names[name_offset:terminator]
        try:
            name = raw_name.decode("ascii")
        except UnicodeDecodeError as exc:
            raise _error_type("ELF section name is not ASCII") from exc
        if any(ord(character) < 0x21 or ord(character) > 0x7E for character in name):
            if name:
                raise _error_type("ELF section name contains control characters")
        if name and name in seen_names:
            raise _error_type("ELF contains duplicate named sections")
        if name:
            seen_names.append(name)
        if section_type != 8 and file_offset + section_size > size:
            raise _error_type("ELF section exceeds input")
        digest = (
            ""
            if section_type == 8
            else _sha256(data[file_offset : file_offset + section_size]).hexdigest()
        )
        section_rows.append((name, section_type, flags, virtual, file_offset, section_size, digest))
    return (
        size,
        _sha256(data).hexdigest(),
        entry,
        program_offset,
        program_count,
        section_offset,
        section_count,
        section_name_index,
        _tuple(program_rows),
        _tuple(section_rows),
    )


def _clone_function(function, *, _function_type=FunctionType, _builtins=None):
    builtins_mapping = dict(vars(builtins)) if _builtins is None else _builtins
    clone = _function_type(
        function.__code__,
        {"__builtins__": builtins_mapping},
        function.__name__,
        function.__defaults__,
        function.__closure__,
    )
    clone.__kwdefaults__ = dict(function.__kwdefaults__ or {})
    return clone


def _make_layout_decoder(
    parser,
    segment_type,
    section_type,
    layout_type,
    *,
    clone_function,
    object_new,
    set_frozen,
    tuple_type,
    zip_type,
):
    parser = clone_function(parser)

    def frozen_instance(instance_type, values):
        instance = object_new(instance_type)
        for name, value in values:
            set_frozen(instance, name, value)
        return instance

    def decode(data):
        primitive = parser(data)
        segments = tuple_type(
            frozen_instance(
                segment_type,
                tuple_type(
                    zip_type(
                        (
                            "segment_type",
                            "file_offset",
                            "virtual_address",
                            "physical_address",
                            "file_size_bytes",
                            "memory_size_bytes",
                            "flags",
                            "alignment_bytes",
                        ),
                        row,
                    )
                ),
            )
            for row in primitive[8]
        )
        sections = tuple_type(
            frozen_instance(
                section_type,
                tuple_type(
                    zip_type(
                        (
                            "name",
                            "section_type",
                            "flags",
                            "virtual_address",
                            "file_offset",
                            "size_bytes",
                            "sha256",
                        ),
                        row,
                    )
                ),
            )
            for row in primitive[9]
        )
        layout = frozen_instance(
            layout_type,
            (
                ("size_bytes", primitive[0]),
                ("sha256", primitive[1]),
                ("entry_virtual_address", primitive[2]),
                ("program_header_offset", primitive[3]),
                ("program_header_count", primitive[4]),
                ("section_header_offset", primitive[5]),
                ("section_header_count", primitive[6]),
                ("section_name_table_index", primitive[7]),
                ("load_segments", segments),
                ("sections", sections),
                ("structure_decoded", True),
                ("held_binary_verified", False),
                ("hardware_association_verified", False),
                ("device_contact_authorized", False),
                ("runtime_authorized", False),
            ),
        )
        return layout

    decode.__name__ = "decode_t2tz_stock_support_elf32_layout"
    return decode


_CANONICAL = (
    (
        "innosilicon-t2tz-stock-v3.1.9-support-elf-set",
        "research/firmware-archive/vnish-farm-2026-05-01/inno-t2tz-stock.tar.gz",
        30_940_159,
        "ca88925bf064a81172c901c165651384270557a4056fde0bbed6dfa7c6d0e052",
        "fw.tar.gz",
        30_947_125,
        "ece4dd4b400bc5f8fc8788e4632509dad669d8d6d10ae89123e83fc8a2cb8934",
        "rootfs.ubi",
        42_205_184,
        "81a59f0d4e4bed3efbc401d67d711f83d2dce2003227aff3958f6ae3f6eef199",
    ),
    (
        (
            "dm-monitor",
            "rootfs.ubi:/usr/bin/dm-monitor",
            1_060_596,
            "9f04bf498fb96fec3ba4e776c0c20efc50e28a053ab91c420fa9acd8e9cc8947",
            0x122F4,
            0x11D60,
            0x2328,
            9,
            37,
            (
                (1, 0, 0x10000, 0x10000, 0x345B0, 0x345B0, 5, 0x10000),
                (1, 0x34EFC, 0x54EFC, 0x54EFC, 0xF98, 0x301C, 6, 0x10000),
            ),
            (
                (
                    ".text",
                    0x11D60,
                    0x1D60,
                    184_872,
                    "4b1ab983db058884ce62fe44b1fc32bf690066f56e7a132db2c330be80836b9e",
                ),
                (
                    ".rodata",
                    0x3EF90,
                    0x2EF90,
                    22_033,
                    "3d1d3a3bc0d5047619138006f7a327661982ffa0618fbc5a3de806574bcb6799",
                ),
                (
                    ".data",
                    0x551FC,
                    0x351FC,
                    3_224,
                    "6ba28d78e4ddd82b840e79dc98ea84cd72ec3f045b34971f5993f5b5c2219c73",
                ),
                (
                    ".debug_info",
                    0,
                    0x36530,
                    369_694,
                    "caa84c29c0b4d3d684d941fba53a2cc83d7d6f4b49ad89b56e36507ed544178e",
                ),
                (
                    ".debug_line",
                    0,
                    0x985CF,
                    84_156,
                    "ba4357b651b8e49fcd81d0fbc0df58bb10268e16652be27042430c60e9b85cbe",
                ),
                (
                    ".symtab",
                    0,
                    0xF4A28,
                    35_984,
                    "6f278ab0c410c961a97488fbd5fe45105322c5b95766482412b0e8814174fdc9",
                ),
            ),
            (
                (
                    "main",
                    0x1D60,
                    0x11D60,
                    1_428,
                    "9def828501fe0c693badbf9808b1ba251033c77e454033355a4e8c20b0ef8b55",
                ),
                (
                    "watchdog-thread",
                    0x3B64,
                    0x13B64,
                    460,
                    "d62e565ec836b3521115bb5410773ccf02d448145c921d5095364650a0997ed5",
                ),
                (
                    "fan-controller",
                    0x1D77C,
                    0x2D77C,
                    776,
                    "ded0fdddbcc69092f0456d80ada97b2958a1119146cc5d2b8c8459978b5285f2",
                ),
                (
                    "thermal-update",
                    0x1EFF8,
                    0x2EFF8,
                    1_268,
                    "6ca5b2cc5e6b2653837ecbb88c5025e09ca65b87c01ed6849d2b045b34f52585",
                ),
                (
                    "psu-voltage",
                    0x29298,
                    0x39298,
                    660,
                    "0258f45ee6fd932446d765cc77a43e21889637032d962020ff6faa0257d6723c",
                ),
                (
                    "psu-power",
                    0x2952C,
                    0x3952C,
                    452,
                    "e78dfc9958cf1cca532c703827aa9e51577145ec698ba6f542092e8767d1679f",
                ),
                (
                    "psu-current",
                    0x296F0,
                    0x396F0,
                    664,
                    "9b90f79c9f497b5a72fd334e414e87fd2373a917eb5e4dcadf17168e40c57c88",
                ),
                (
                    "asic-result-dispatch",
                    0x1D3A0,
                    0x2D3A0,
                    96,
                    "b83226e33d57cdbf31546a338837312787d1a103d54710a693d9384bded7742f",
                ),
                (
                    "asic-nonce-dispatch",
                    0x1D460,
                    0x2D460,
                    96,
                    "c6671258986ea45b1f849da8b48fe690d4453890d9da0123bde88509020dcf0f",
                ),
                (
                    "hub-result-reader",
                    0x25798,
                    0x35798,
                    772,
                    "3d865e0ea06795dd90e71f98e53a4d92c645e8ad8c8839d8cf4989ffe3e47e36",
                ),
                (
                    "spi-result-reader",
                    0x28E40,
                    0x38E40,
                    648,
                    "5d84953e6e3f980bf277c01d3bd23976cdebdef2caaa0c5e6a1bc4b90fcd8a30",
                ),
            ),
            (
                (
                    "power-upgrade-invocation",
                    0x2F6D0,
                    b"/bin/power_upgrade\x00",
                    0x1E10,
                    "7acdf8ed3e9e0f2ca639943d597a75f95ed0f064f6f47a010c53bb17e62abb1a",
                    "main",
                    0x11D60,
                ),
                (
                    "linux-watchdog-device",
                    0x2FAA8,
                    b"/dev/watchdog\x00",
                    0x3B84,
                    "c933193ed9fd455056827ee59c66795a163fc05149bc38fc43d380a33180ed5f",
                    "thread_feed_watchdog",
                    0x13B64,
                ),
                (
                    "fan-duty-stat-label",
                    0x2FC19,
                    b"Fan duty\x00",
                    0x4454,
                    "81f7e22c26aa1de954d83a0346d11bdd78afa17f5d273aa4f2efd10f8f30118d",
                    "thread_send_stats",
                    0x141A4,
                ),
                (
                    "max-temperature-stat-label",
                    0x2FC22,
                    b"Temp max\x00",
                    0x4494,
                    "2f3d64377bf8e2c53d372b432ebea73e8cb26f09eebeaee41960b4100068c91e",
                    "thread_send_stats",
                    0x141A4,
                ),
                (
                    "generic-g9-branch-string",
                    0x3098F,
                    b"hardware version is G9 \n\x00",
                    0x1387C,
                    "ba3b2ef778a9ed89229a9abee558e29c4922b2354fef064a283ab8edb2f3a731",
                    "misc_get_board_version",
                    0x237B4,
                ),
                (
                    "generic-g19-branch-string",
                    0x309AC,
                    b"hardware version is G19 \n\x00",
                    0x138C8,
                    "10eace01b23e756edd40fa1351f8cad62620a0736b13a1b5b36abdd509717239",
                    "misc_get_board_version",
                    0x237B4,
                ),
                (
                    "zynq-pwm-device",
                    0x32AF5,
                    b"/dev/pwmgen0.0\x00",
                    0x20B20,
                    "e8ef107d966d266b6c42e4c6b967cc11486442ffb354f3e5e07db7f5eb860c20",
                    "zynq_set_pwm",
                    0x30B18,
                ),
                (
                    "soc-hub-pwm-device",
                    0x32E6C,
                    b"/dev/pwm_fan_devnode\x00",
                    0x22840,
                    "beda9ed2ca84928fdff709c11cddf072e0e1bb8fc27026d50f27f00213ad9386",
                    "soc_hub_set_pwm",
                    0x32838,
                ),
                (
                    "psu-i2c-device",
                    0x34059,
                    b"/dev/i2c-0\x00",
                    0x292D4,
                    "000e3cd0a178292497b6edaa10757f2709c7512c7ce85bbcbb9cd25015f1915b",
                    "get_vol_on_i2c",
                    0x39298,
                ),
            ),
            "unstripped monitor with static watchdog, fan/thermal telemetry, PSU helpers, and ASIC result/nonce reader code",
        ),
        (
            "dm_fanset",
            "rootfs.ubi:/usr/bin/dm_fanset",
            193_192,
            "dcc5810dc70a34a371d5483d89aa5dc30e92667b6aeca9c26d6b98178d7be837",
            0x11BC4,
            0x119D0,
            0x1BF8,
            9,
            26,
            (
                (1, 0, 0x10000, 0x10000, 0x2DB8C, 0x2DB8C, 5, 0x10000),
                (1, 0x2DEFC, 0x4DEFC, 0x4DEFC, 0xE80, 0x2AD0, 6, 0x10000),
            ),
            (
                (
                    ".text",
                    0x119D0,
                    0x19D0,
                    163_888,
                    "e448dffc4fc24b105c61b63d7d0e308d0285661a50ffa951b86211c46165e8cf",
                ),
                (
                    ".rodata",
                    0x39A08,
                    0x29A08,
                    16_760,
                    "ba9d8dc00275cf6804dae3630700075b5a39f7852dc1e53c826f0c84de72cb61",
                ),
                (
                    ".data",
                    0x4E1B8,
                    0x2E1B8,
                    3_012,
                    "2fcac3a014351596ce0d97a56c7a0bfba1dee2bcc5ba14e24d92fa0808af39d5",
                ),
            ),
            (
                (
                    "main-entry",
                    0x19D0,
                    0x119D0,
                    64,
                    "bb838c8cff5518b7a301b4abf0d07c5607b4070b194c059057ed4e5284cf3703",
                ),
            ),
            (
                (
                    "debug-source-path",
                    0x29A0C,
                    b"/home/Users/sunjw/Share/20190426/miner_firmware/firmware/inno_t2tzsoc/output/build/mcompat-local/src/app/dm_fan.c\x00",
                    0x1A44,
                    "7c83283dc96a49a2111389facf7e51640be774e1253ee9c0644f00af297aae75",
                    "main-literal-target",
                    0x119D0,
                ),
            ),
            "stripped command-line fan-duty utility with an exact dm_fan.c build-path observation",
        ),
        (
            "dm_test",
            "rootfs.ubi:/usr/bin/dm_test",
            193_196,
            "b6c55f52b089c61d4324cf67b866cb1de2157343d0ded140dc93fa3a832dafe9",
            0x11D6C,
            0x11A00,
            0x1DA0,
            9,
            26,
            (
                (1, 0, 0x10000, 0x10000, 0x2DDC4, 0x2DDC4, 5, 0x10000),
                (1, 0x2DEFC, 0x4DEFC, 0x4DEFC, 0xE84, 0x2ACC, 6, 0x10000),
            ),
            (
                (
                    ".text",
                    0x11A00,
                    0x1A00,
                    164_256,
                    "2d68edafda4822b661cd781d8d07f58a49c7069c905c3a0a4cf73fdc7060b47b",
                ),
                (
                    ".rodata",
                    0x39BA8,
                    0x29BA8,
                    16_909,
                    "071f8cc81beb693c8883309312eece2b07dc2ad92ee715dcd0305a52d2765188",
                ),
                (
                    ".data",
                    0x4E1BC,
                    0x2E1BC,
                    3_012,
                    "0e4bb26a22e7c9c15aa127426c1947626b28827da7ed04b143fc54846202f8cb",
                ),
            ),
            (
                (
                    "main",
                    0x1A00,
                    0x11A00,
                    828,
                    "51f1ba54cd329bd3b72519da80d9c484dfa9188fcbe1a0d4834cf840140af278",
                ),
            ),
            (
                (
                    "debug-source-path",
                    0x29BF0,
                    b"/home/Users/sunjw/Share/20190426/miner_firmware/firmware/inno_t2tzsoc/output/build/mcompat-local/src/app/dm_test.c\x00",
                    0x1A44,
                    "e661429cf6530b62f68468921797ef8993d2b5bd2aa144513c5a88f6f58b531c",
                    "main",
                    0x11A00,
                ),
            ),
            "stripped factory/test executable with an exact dm_test.c build-path and main window observation",
        ),
        (
            "power_upgrade",
            "rootfs.ubi:/usr/bin/power_upgrade",
            197_292,
            "c169576fbaf50ae84f63ce0e39c2e15dcbf35ee7275139d160059f8440849ad0",
            0x12190,
            0x11BD8,
            0x21C4,
            9,
            26,
            (
                (1, 0, 0x10000, 0x10000, 0x2EAA4, 0x2EAA4, 5, 0x10000),
                (1, 0x2EEFC, 0x4EEFC, 0x4EEFC, 0xE84, 0x2AE0, 6, 0x10000),
            ),
            (
                (
                    ".text",
                    0x11A00,
                    0x1A00,
                    166_720,
                    "62e9dce88ba1a9e9ff9a5e47965d27dd50fc7f0bddb19c4dd775bc731a4ab914",
                ),
                (
                    ".rodata",
                    0x3A548,
                    0x2A548,
                    17_741,
                    "9070ee2fec2c237f7ce629fe8e607ac54626b7a48dd6c891915066bd7ed3819f",
                ),
                (
                    ".data",
                    0x4F1BC,
                    0x2F1BC,
                    3_012,
                    "8c6ce0637e57cf1ab18faceba0eabf06b4cfa0a257900a6f32b5fb02c827accd",
                ),
            ),
            (
                (
                    "hex-loader",
                    0x1A00,
                    0x11A00,
                    424,
                    "be4fd6c9bd371bf32290f42ce75eea3c02281cd1144ac7c7d80c0f66c7c3ff83",
                ),
                (
                    "main-upgrade",
                    0x1BD8,
                    0x11BD8,
                    1_348,
                    "e2279e21f399056dc4e67e65a5244cf2153fee9e2d05b9ae11b4f97f9d272cae",
                ),
                (
                    "psu-i2c-version-query",
                    0x2C88,
                    0x12C88,
                    632,
                    "002ee1f7b6ac8e6a8dc1d504508f890b5d15fddaa6350be90d2c5ac64658b191",
                ),
            ),
            (
                (
                    "debug-source-path",
                    0x2A557,
                    b"/home/Users/sunjw/Share/20190426/miner_firmware/firmware/inno_t2tzsoc/output/build/power_upgrade-local/power_upgrade.c\x00",
                    0x1A50,
                    "a278bcc54c16e0b254507ac7538741dfdfc751fae74c68a6edce54e39c5f3daf",
                    "hex-loader",
                    0x11A00,
                ),
                (
                    "firmware-hex-path",
                    0x2A603,
                    b"/opt/psu-upgrade/i2c_app.hex\x00",
                    0x1A20,
                    "d4108c4016c65c38e21ede352a7457843c72e57ef7ba9721654ecda7cf3f65a4",
                    "hex-loader",
                    0x11A00,
                ),
                (
                    "upgrade-start-log",
                    0x2A6E2,
                    b"%s,%d:start to upgrade power!\n\x00",
                    0x1BF0,
                    "878b85e58379d123eea1fae904215095b5725ab3225e77747f82ac27d208e416",
                    "main-upgrade",
                    0x11BD8,
                ),
                (
                    "stop-miner-command",
                    0x2A770,
                    b"systemctl stop cgminer\n\x00",
                    0x1D18,
                    "10d5f16898edc7996d5887bacd2328a8fec779b2aa7846e22cdc5f90853bd3b8",
                    "main-upgrade",
                    0x11BD8,
                ),
                (
                    "progress-one-command",
                    0x2A7BA,
                    b"echo 1 > /tmp/power_upgrade.txt\x00",
                    0x1D6C,
                    "f808ee1bde61b76bf859cf4d525e1b0a411a28aa86d0c91b4677ee88cc44bd34",
                    "main-upgrade",
                    0x11BD8,
                ),
                (
                    "send-upgrade-command-log",
                    0x2A971,
                    b"%s,%d:start to send upgrade cmd!\n\x00",
                    0x1F98,
                    "8be8f98ecd685cc1ebec6de28253361d7e4dd182e65f599fdf96b58ba8ed0ed2",
                    "main-upgrade",
                    0x11BD8,
                ),
                (
                    "restart-miner-command",
                    0x2AA09,
                    b"systemctl restart cgminer\n\x00",
                    0x20D0,
                    "ac20db67c3cef83c0a7eaad2938fb6c0f920a6221929b0f5a64e4fc4b909a856",
                    "main-upgrade",
                    0x11BD8,
                ),
            ),
            "stripped PSU firmware utility with exact Intel-HEX path, progress-command, miner-stop/restart, and I2C-query windows",
        ),
    ),
    (
        "aa6f1bb56a69893914c205746b5ef1bcc34b5c5b7e3c5b862e432133c49897e9",
        96,
        (
            ("dm-monitor", 0x17688, 0x27688),
            ("dm_fanset", 0xD5B8, 0x1D5B8),
            ("dm_test", 0x63EC, 0x163EC),
            ("power_upgrade", 0x9158, 0x19158),
        ),
    ),
)


def _make_inspector(
    canonical,
    parser,
    binary_type,
    segment_type,
    section_type,
    window_type,
    string_type,
    receipt_type,
    error_type,
    *,
    clone_function,
    object_new,
    set_frozen,
    sha256,
    unpack_from,
    any_fn,
    bytes_type,
    len_fn,
    sum_fn,
    tuple_type,
    type_fn,
    zip_type,
):
    provenance, binary_rows, shared = canonical
    parser = clone_function(parser)
    max_total = 2 * 1024 * 1024

    def frozen_instance(instance_type, values):
        instance = object_new(instance_type)
        for name, value in values:
            set_frozen(instance, name, value)
        return instance

    def fresh_segment(row):
        return frozen_instance(
            segment_type,
            tuple_type(
                zip_type(
                    (
                        "segment_type",
                        "file_offset",
                        "virtual_address",
                        "physical_address",
                        "file_size_bytes",
                        "memory_size_bytes",
                        "flags",
                        "alignment_bytes",
                    ),
                    row,
                )
            ),
        )

    def inspect(dm_monitor, dm_fanset, dm_test, power_upgrade):
        supplied = (dm_monitor, dm_fanset, dm_test, power_upgrade)
        if sum_fn(len_fn(item) for item in supplied if type_fn(item) is bytes_type) > max_total:
            raise error_type("combined support-ELF input exceeds 2 MiB")
        observations = []
        by_name = {}
        for row, data in zip_type(binary_rows, supplied):
            (
                name,
                locator,
                expected_size,
                expected_sha,
                entry,
                main,
                main_literal,
                ph_count,
                sh_count,
                load_pins,
                section_pins,
                window_pins,
                string_pins,
                role,
            ) = row
            if type_fn(data) is not bytes_type:
                raise error_type(f"{name} input must be exact bytes")
            if len_fn(data) != expected_size or sha256(data).hexdigest() != expected_sha:
                raise error_type(f"{name} misses exact size/SHA admission")
            primitive = parser(data)
            if primitive[2] != entry or primitive[4] != ph_count or primitive[6] != sh_count:
                raise error_type(f"{name} ELF header geometry mismatches")
            if primitive[8] != load_pins:
                raise error_type(f"{name} PT_LOAD geometry mismatches")
            if unpack_from("<I", data, main_literal)[0] != main:
                raise error_type(f"{name} startup main-address literal mismatches")
            parsed_sections = {item[0]: item for item in primitive[9]}
            sections = []
            for section_name, virtual, offset, section_size, digest in section_pins:
                parsed = parsed_sections.get(section_name)
                if parsed is None or (parsed[3], parsed[4], parsed[5], parsed[6]) != (
                    virtual,
                    offset,
                    section_size,
                    digest,
                ):
                    raise error_type(f"{name} section receipt mismatches: {section_name}")
                sections.append(
                    frozen_instance(
                        section_type,
                        tuple_type(
                            zip_type(
                                (
                                    "name",
                                    "section_type",
                                    "flags",
                                    "virtual_address",
                                    "file_offset",
                                    "size_bytes",
                                    "sha256",
                                ),
                                parsed,
                            )
                        ),
                    )
                )
            windows = []
            for purpose, offset, virtual, window_size, digest in window_pins:
                window = data[offset : offset + window_size]
                if len_fn(window) != window_size or sha256(window).hexdigest() != digest:
                    raise error_type(f"{name} static window mismatches: {purpose}")
                windows.append(
                    frozen_instance(
                        window_type,
                        (
                            ("binary_name", name),
                            ("purpose", purpose),
                            ("file_offset", offset),
                            ("virtual_address", virtual),
                            ("size_bytes", window_size),
                            ("sha256", digest),
                            ("first_bytes_hex", window[:16].hex()),
                            ("last_bytes_hex", window[-16:].hex()),
                        ),
                    )
                )
            strings = []
            for purpose, offset, expected, xref_offset, xref_sha, owner, owner_va in string_pins:
                if data[offset : offset + len_fn(expected)] != expected:
                    raise error_type(f"{name} static string mismatches: {purpose}")
                xref = data[xref_offset : xref_offset + 16]
                if len_fn(xref) != 16 or sha256(xref).hexdigest() != xref_sha:
                    raise error_type(f"{name} xref window mismatches: {purpose}")
                strings.append(
                    frozen_instance(
                        string_type,
                        (
                            ("binary_name", name),
                            ("purpose", purpose),
                            ("string_file_offset", offset),
                            ("string_virtual_address", offset + 0x10000),
                            ("string_text", expected[:-1].decode("ascii")),
                            ("xref_file_offset", xref_offset),
                            ("xref_virtual_address", xref_offset + 0x10000),
                            ("xref_window_sha256", xref_sha),
                            ("xref_window_hex", xref.hex()),
                            ("containing_function_name", owner),
                            ("containing_function_virtual_address", owner_va),
                        ),
                    )
                )
            loads = tuple_type(fresh_segment(item) for item in primitive[8])
            observation = frozen_instance(
                binary_type,
                (
                    ("name", name),
                    ("rootfs_locator", locator),
                    ("size_bytes", expected_size),
                    ("sha256", expected_sha),
                    ("elf_type", "ET_EXEC"),
                    ("elf_machine", "ARM"),
                    ("elf_class", "ELF32"),
                    ("elf_endianness", "little"),
                    ("entry_virtual_address", entry),
                    ("main_virtual_address", main),
                    ("main_literal_file_offset", main_literal),
                    ("program_header_count", ph_count),
                    ("section_header_count", sh_count),
                    ("load_segments", loads),
                    ("sections", tuple_type(sections)),
                    ("windows", tuple_type(windows)),
                    ("strings", tuple_type(strings)),
                    ("static_role_observation", role),
                ),
            )
            observations.append(observation)
            by_name[name] = data
        shared_sha, shared_size, shared_locations = shared
        shared_bytes = []
        for name, offset, _virtual in shared_locations:
            value = by_name[name][offset : offset + shared_size]
            if len_fn(value) != shared_size or sha256(value).hexdigest() != shared_sha:
                raise error_type("shared fan-duty window receipt mismatches")
            shared_bytes.append(value)
        if any_fn(value != shared_bytes[0] for value in shared_bytes[1:]):
            raise error_type("shared fan-duty windows are not byte-identical")
        receipt = frozen_instance(
            receipt_type,
            (
                ("profile_id", provenance[0]),
                ("expected_outer_locator", provenance[1]),
                ("outer_size_bytes", provenance[2]),
                ("outer_sha256", provenance[3]),
                ("nested_firmware_member", provenance[4]),
                ("nested_firmware_size_bytes", provenance[5]),
                ("nested_firmware_sha256", provenance[6]),
                ("rootfs_member", provenance[7]),
                ("rootfs_size_bytes", provenance[8]),
                ("rootfs_sha256", provenance[9]),
                ("binaries", tuple_type(observations)),
                ("shared_fan_duty_window_sha256", shared_sha),
                ("shared_fan_duty_window_size_bytes", shared_size),
                ("shared_fan_duty_locations", tuple_type(shared_locations)),
                (
                    "evidence_limits",
                    (
                        "outer TAR, nested TAR, and UBI hashes are provenance observations; this bytes-only inspector does not verify their chain",
                        "static capabilities do not prove live execution, policy, timing, retry behavior, target safety, or transport",
                        "G9/G19 literals are generic linked-code observations and do not bind either board revision to these extracted files",
                        "no stock-vs-VNish equivalence or GN-series association is inferred",
                    ),
                ),
            ),
        )
        for name in (
            "caller_supplied_bytes",
            "held_container_chain_verified",
            "first_party_vendor_signature_verified",
            "stock_runtime_capture_verified",
            "t2tz_physical_model_association_verified",
            "g9_board_association_verified",
            "g19_board_association_verified",
            "fan_thermal_policy_verified",
            "psu_protocol_verified",
            "watchdog_policy_verified",
            "asic_result_protocol_verified",
            "power_upgrade_protocol_verified",
            "device_contact_authorized",
            "fan_control_authorized",
            "psu_access_authorized",
            "watchdog_access_authorized",
            "mining_authorized",
            "update_authorized",
            "writer_authorized",
            "transport_authorized",
            "runtime_routing_authorized",
        ):
            set_frozen(receipt, name, name == "caller_supplied_bytes")
        for name in (
            "receipt_verified",
            "exact_binary_set_verified",
            "elf_layout_verified",
            "static_window_receipts_verified",
            "shared_code_identity_verified",
        ):
            set_frozen(receipt, name, True)
        return receipt

    inspect.__name__ = "inspect_t2tz_stock_support_evidence"
    return inspect


decode_t2tz_stock_support_elf32_layout = _make_layout_decoder(
    _parse_elf32_primitive,
    T2tzStockSupportElfSegmentObservation,
    T2tzStockSupportElfSectionObservation,
    T2tzStockSupportElfLayoutObservation,
    clone_function=_clone_function,
    object_new=object.__new__,
    set_frozen=object.__setattr__,
    tuple_type=tuple,
    zip_type=zip,
)

inspect_t2tz_stock_support_evidence = _make_inspector(
    _CANONICAL,
    _parse_elf32_primitive,
    T2tzStockSupportBinaryObservation,
    T2tzStockSupportElfSegmentObservation,
    T2tzStockSupportElfSectionObservation,
    T2tzStockSupportWindowObservation,
    T2tzStockSupportStringXrefObservation,
    T2tzStockSupportEvidenceReceipt,
    T2tzStockSupportEvidenceError,
    clone_function=_clone_function,
    object_new=object.__new__,
    set_frozen=object.__setattr__,
    sha256=hashlib.sha256,
    unpack_from=struct.unpack_from,
    any_fn=any,
    bytes_type=bytes,
    len_fn=len,
    sum_fn=sum,
    tuple_type=tuple,
    type_fn=type,
    zip_type=zip,
)

_CANONICAL = None
_parse_elf32_primitive = None
_clone_function = None
_make_layout_decoder = None
_make_inspector = None
