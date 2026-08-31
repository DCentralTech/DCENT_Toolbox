# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure evidence and job-frame codec for the exact held T2Tz stock daemon.

The evidence inspector admits only the exact unstripped stock ``cgminer`` ELF
extracted from the held 3.1.9 root filesystem.  It proves exact ELF layout,
symbols, debug identity, function/data windows, and the 160-byte ``create_job``
grammar.  The outer TAR, nested rootfs, and executable hashes are recorded as
provenance observations, but this small inspector does not parse TAR or UBI and
therefore does not mint a container-chain receipt.

The codec is bytes-only and in-memory.  It does not expose filesystem, network,
serial, SPI, GPIO, mining, update, recovery, or other device actions.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from typing import Tuple

__all__ = [
    "T2tzStockCgminerEvidenceError",
    "T2tzStockCgminerEvidenceReceipt",
    "T2tzStockDebugIdentityObservation",
    "T2tzStockElfSymbolObservation",
    "T2tzStockElfWindowObservation",
    "T2tzStockJobFrameError",
    "T2tzStockJobFrameObservation",
    "compute_t2tz_stock_job_crc",
    "decode_t2tz_stock_job_frame",
    "encode_t2tz_stock_job_frame",
    "inspect_t2tz_stock_cgminer_evidence",
    "select_t2tz_stock_compact_word",
]


class T2tzStockCgminerEvidenceError(ValueError):
    """Raised when caller-supplied bytes miss the exact held ELF contract."""


class T2tzStockJobFrameError(ValueError):
    """Raised when a job-frame input is outside the exact recovered grammar."""


@dataclass(frozen=True)
class T2tzStockElfWindowObservation:
    """One exact executable or data window in the admitted ELF."""

    purpose: str
    file_offset: int
    virtual_address: int
    size_bytes: int
    sha256: str
    first_bytes_hex: str
    last_bytes_hex: str


@dataclass(frozen=True)
class T2tzStockElfSymbolObservation:
    """One exact ELF32 symbol-table entry used by the recovered grammar."""

    name: str
    symbol_index: int
    entry_file_offset: int
    name_file_offset: int
    virtual_address: int
    size_bytes: int
    binding: str
    symbol_type: str


@dataclass(frozen=True)
class T2tzStockDebugIdentityObservation:
    """Exact source/build literals and debug-section receipts."""

    source_name: str
    source_name_file_offsets: Tuple[int, ...]
    backend_source_name: str
    backend_source_name_file_offsets: Tuple[int, ...]
    build_directory: str
    build_directory_file_offsets: Tuple[int, ...]
    symtab_sha256: str
    debug_info_sha256: str
    debug_line_sha256: str


@dataclass(frozen=True)
class T2tzStockCgminerEvidenceReceipt:
    """Detached exact-ELF receipt; every hardware/action authority stays false."""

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
    executable_locator: str
    executable_size_bytes: int
    executable_sha256: str
    elf_class: str
    elf_endianness: str
    elf_machine: str
    elf_type: str
    windows: Tuple[T2tzStockElfWindowObservation, ...]
    symbols: Tuple[T2tzStockElfSymbolObservation, ...]
    debug_identity: T2tzStockDebugIdentityObservation
    job_frame_size_bytes: int
    crc_coverage_bytes: int
    crc_algorithm_observation: str
    compact_thresholds: Tuple[float, ...]
    compact_words_for_thresholds: Tuple[int, ...]
    opt_diff_compact_words: Tuple[int, ...]
    caller_supplied_bytes: bool = field(default=True, init=False)
    receipt_verified: bool = field(default=False, init=False)
    executable_identity_verified: bool = field(default=False, init=False)
    elf_layout_verified: bool = field(default=False, init=False)
    function_windows_verified: bool = field(default=False, init=False)
    symbol_debug_identity_verified: bool = field(default=False, init=False)
    job_grammar_verified: bool = field(default=False, init=False)
    held_container_chain_verified: bool = field(default=False, init=False)
    vendor_signature_verified: bool = field(default=False, init=False)
    vendor_authenticity_verified: bool = field(default=False, init=False)
    stock_runtime_capture_verified: bool = field(default=False, init=False)
    gn_series_association_verified: bool = field(default=False, init=False)
    asic_model_identity_verified: bool = field(default=False, init=False)
    topology_verified: bool = field(default=False, init=False)
    transport_verified: bool = field(default=False, init=False)
    result_frame_verified: bool = field(default=False, init=False)
    pll_init_verified: bool = field(default=False, init=False)
    psu_behavior_verified: bool = field(default=False, init=False)
    fan_thermal_behavior_verified: bool = field(default=False, init=False)
    watchdog_behavior_verified: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)
    work_dispatch_authorized: bool = field(default=False, init=False)
    serial_access_authorized: bool = field(default=False, init=False)
    spi_access_authorized: bool = field(default=False, init=False)
    gpio_access_authorized: bool = field(default=False, init=False)
    psu_access_authorized: bool = field(default=False, init=False)
    fan_control_authorized: bool = field(default=False, init=False)
    update_authorized: bool = field(default=False, init=False)
    recovery_authorized: bool = field(default=False, init=False)
    runtime_routing_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class T2tzStockJobFrameObservation:
    """Strict structural decode of one 160-byte frame, without provenance."""

    frame_sha256: str
    job_id: int
    header_low_nibble: int
    chip_id: int
    midstate0: bytes
    midstate1: bytes
    midstate2: bytes
    midstate3: bytes
    work_data_words_16_to_18: Tuple[int, int, int]
    compact_word: int
    stored_crc16: int
    computed_crc16: int
    frame_grammar_verified: bool = field(default=False, init=False)
    crc_verified: bool = field(default=False, init=False)
    stock_cgminer_origin_verified: bool = field(default=False, init=False)
    live_work_verified: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)
    work_dispatch_authorized: bool = field(default=False, init=False)
    serial_access_authorized: bool = field(default=False, init=False)
    spi_access_authorized: bool = field(default=False, init=False)
    runtime_routing_authorized: bool = field(default=False, init=False)


_CANONICAL = (
    (
        "innosilicon-t2tz-stock-v3.1.9-cgminer-job",
        "research/firmware-archive/vnish-farm-2026-05-01/inno-t2tz-stock.tar.gz",
        30_940_159,
        "ca88925bf064a81172c901c165651384270557a4056fde0bbed6dfa7c6d0e052",
        "fw.tar.gz",
        30_947_125,
        "ece4dd4b400bc5f8fc8788e4632509dad669d8d6d10ae89123e83fc8a2cb8934",
        "rootfs.ubi",
        42_205_184,
        "81a59f0d4e4bed3efbc401d67d711f83d2dce2003227aff3958f6ae3f6eef199",
        "rootfs.ubi:/usr/bin/cgminer",
        2_366_896,
        "1720540ebff59e847a34bac4d6faa341047b49ab577c8a8780a7386436d0ea72",
    ),
    (
        (
            "swab256",
            0x383F0,
            0x483F0,
            100,
            "69e1f2d8a466375c4d5030a835a9aee52101e8d025dbe1f06289ba192acdd21f",
            "1c3091e5333fbfe6003080e5183091e5",
            "003091e5333fbfe61c3080e51eff2fe1",
        ),
        (
            "create_job",
            0x38C14,
            0x48C14,
            612,
            "f000ed824ac81cbc6754daaa5ea9d10ff670adb24297df145722900796e30477",
            "f0402de90160a0e11c129fe50240a0e1",
            "ffff001c50940a00cce30800ff01001d",
        ),
        (
            "set_work",
            0x38FC4,
            0x48FC4,
            456,
            "cc3e631e187a85770bb6d7a6f3cd6e172981fe674dfeeedbb25f2b1dfa5d7c9a",
            "f0432de96ddf4de2009090e55840a0e3",
            "ebef080014ef080007f0080017f00800",
        ),
        (
            "CRC16_2",
            0x3DF54,
            0x4DF54,
            124,
            "633548e59f011a5724a5c4b7213137675619d769d1ae348c9985564f8fd099c2",
            "13402de900c0a0e168e09fe50030e0e3",
            "223223e0b630cde1e6ffffeaa6f80800",
        ),
        (
            "mcompat_cmd_write_job",
            0x5FA88,
            0x6FA88,
            96,
            "f44a320f48f28cf88d3309ff74a0544063174038a7b29a18b3f24c3b32c27403",
            "4cc09fe510402de901dc4de200c09ce5",
            "1080bde854730a0072230900731b0900",
        ),
        (
            "s_jobinit",
            0x7EE14,
            0x8EE14,
            160,
            "9dcf57cafbd135f9ecf4cfa9335fdc04aa36bfff8c1774c4071be0e1c2f4a098",
            "00000000000000000000000000000000",
            "0000ffff001dffffffff000000000000",
        ),
        (
            "difficulty-compact-table",
            0x7EEB4,
            0x8EEB4,
            68,
            "ea4141315cdb5c22123ccf8d9c9ee5ab08f604ac2c0d2b844e13abaa58130813",
            "ffff001dff7f001dff5f001dff3f001d",
            "ff01001dffff001cff7f001cffff3f1b",
        ),
        (
            "CRC16_2-nibble-table",
            0x7F8A6,
            0x8F8A6,
            32,
            "9651c2f91adff94e5d3e60c6782d9db7dacdc955e2867b34b248e9fd456ff457",
            "000001cc01d8001401f0003c002801e4",
            "01a0006c007801b40050019c01880044",
        ),
    ),
    (
        ("swab256", 1511, 0x22C068, 0x237E17, 0x483F0, 100, 0x02, 0x0C),
        ("s_jobinit", 1547, 0x22C2A8, 0x23A0F7, 0x8EE14, 160, 0x01, 0x0E),
        ("set_work", 3004, 0x231DB8, 0x23B766, 0x48FC4, 456, 0x12, 0x0C),
        ("CRC16_2", 3360, 0x2333F8, 0x23CE57, 0x4DF54, 124, 0x12, 0x0C),
        ("create_job", 3854, 0x2352D8, 0x23ED8D, 0x48C14, 612, 0x12, 0x0C),
        ("mcompat_cmd_write_job", 4295, 0x236E68, 0x240965, 0x6FA88, 96, 0x12, 0x0C),
        ("opt_diff", 4373, 0x237348, 0x240EBE, 0xA9658, 4, 0x11, 0x17),
    ),
    (
        "dragonmint_t1.c",
        (0x7F007, 0x17C205, 0x1AAAD4, 0x23A0B3),
        "driver-SPI-dragonmint-t1.c",
        (0x7B71E, 0x17A663, 0x1AA2C6, 0x239D50),
        "/home/Users/sunjw/Share/20190426/miner_firmware/firmware/"
        "inno_t2tzsoc/output/build/cgminer-custom",
        (0x1A46EA, 0x1AAB49, 0x1AADDB),
        "c336d97b14fb62fa1ca07ebc4f29a7c5ea0c719d50ed2334353e83e63f4b8ccc",
        "ebded23fd0ccab8442e8cc1af596f52369db8f73468b5975c6a064f9811490d3",
        "31f1b7bde64d90ef4b45c89b253ed3c85048b3b983097fbec9e66651b6daa2a9",
    ),
    (131_072.0, 65_536.0, 32_767.0, 16_383.0, 8_191.0, 4_095.0, 2_047.0, 1_023.0, 511.0, 255.0),
    (
        0x1B007FFF,
        0x1B00FFFF,
        0x1B01FFFF,
        0x1B03FFFF,
        0x1B07FFFF,
        0x1B0FFFFF,
        0x1B1FFFFF,
        0x1B3FFFFF,
        0x1C007FFF,
        0x1C00FFFF,
    ),
    (
        0x1D00FFFF,
        0x1D007FFF,
        0x1D005FFF,
        0x1D003FFF,
        0x1D001FFF,
        0x1D000FFF,
        0x1D0007FF,
        0x1D0006FF,
        0x1D0005FF,
        0x1D0004FF,
        0x1D0003FF,
        0x1D0002FF,
        0x1D00027F,
        0x1D0001FF,
        0x1C00FFFF,
        0x1C007FFF,
        0x1B3FFFFF,
    ),
    (
        0x0000,
        0xCC01,
        0xD801,
        0x1400,
        0xF001,
        0x3C00,
        0x2800,
        0xE401,
        0xA001,
        0x6C00,
        0x7800,
        0xB401,
        0x5000,
        0x9C01,
        0x8801,
        0x4400,
    ),
)


def _make_contract(
    canonical,
    evidence_error_type,
    frame_error_type,
    window_type,
    symbol_type,
    debug_type,
    receipt_type,
    frame_type,
    *,
    sha256,
    unpack_from,
    bytes_type,
    bytearray_type,
    int_type,
    float_type,
    tuple_type,
    len_fn,
    type_fn,
    range_fn,
    zip_fn,
    enumerate_fn,
    reversed_fn,
    set_frozen,
):
    (
        provenance_row,
        window_rows,
        symbol_rows,
        debug_row,
        threshold_rows,
        threshold_word_rows,
        opt_diff_rows,
        crc_table_rows,
    ) = canonical
    exact_size = provenance_row[11]
    exact_sha = provenance_row[12]
    allowed_compact_words = tuple_type(value for value in threshold_word_rows + opt_diff_rows)
    template = bytes_type(146) + bytes_type.fromhex("ffff001dffffffff000000000000")

    def require_exact_bytes(value, size, label, error_type):
        if type_fn(value) is not bytes_type:
            raise error_type(f"{label} must be exact bytes")
        if len_fn(value) != size:
            raise error_type(f"{label} size mismatch")

    def make_crc():
        def crc_prefix(prefix):
            if type_fn(prefix) is not bytes_type:
                raise frame_error_type("job frame prefix must be exact bytes")
            if len_fn(prefix) != 158:
                raise frame_error_type("job frame prefix size mismatch")
            crc = 0xFFFF
            for index in range_fn(0, 158, 2):
                for value in (prefix[index + 1], prefix[index]):
                    crc = crc_table_rows[(crc ^ value) & 0x0F] ^ (crc >> 4)
                    crc = crc_table_rows[(crc ^ (value >> 4)) & 0x0F] ^ (crc >> 4)
            return crc & 0xFFFF

        return crc_prefix

    codec_crc = make_crc()
    public_crc = make_crc()

    # The public helper is intentionally a distinct wrapper.  Encoder and
    # decoder retain the private primitive, so mutating the exported function
    # object's code/defaults cannot redefine frame verification.
    def compute_crc(prefix):
        return public_crc(prefix)

    def select_compact(device_diff, opt_diff):
        if type_fn(device_diff) not in (int_type, float_type):
            raise frame_error_type("device_diff must be int or float")
        if type_fn(opt_diff) is not int_type:
            raise frame_error_type("opt_diff must be int")
        for threshold, word in zip_fn(threshold_rows, threshold_word_rows):
            if device_diff > threshold:
                return word
        if 1 <= opt_diff <= len_fn(opt_diff_rows):
            return opt_diff_rows[opt_diff - 1]
        return 0x1D0001FF

    def encode_frame(
        *,
        job_id,
        chip_id,
        midstate0,
        midstate1,
        midstate2,
        midstate3,
        work_data_words_16_to_18,
        compact_word,
    ):
        if type_fn(job_id) is not int_type or not 0 <= job_id <= 0x0F:
            raise frame_error_type("job_id must be an integer in 0..15")
        if type_fn(chip_id) is not int_type or not 0 <= chip_id <= 0xFF:
            raise frame_error_type("chip_id must be an integer in 0..255")
        midstates = (midstate0, midstate1, midstate2, midstate3)
        for index, value in enumerate_fn(midstates):
            require_exact_bytes(value, 32, f"midstate{index}", frame_error_type)
        if (
            type_fn(work_data_words_16_to_18) is not tuple_type
            or len_fn(work_data_words_16_to_18) != 3
        ):
            raise frame_error_type("work_data_words_16_to_18 must be an exact 3-tuple")
        for value in work_data_words_16_to_18:
            if type_fn(value) is not int_type or not 0 <= value <= 0xFFFFFFFF:
                raise frame_error_type("work data words must be u32 integers")
        if type_fn(compact_word) is not int_type or compact_word not in allowed_compact_words:
            raise frame_error_type("compact word is outside exact create_job outputs")

        frame = bytearray_type(template)
        frame[0] = (job_id << 4) | 0x0C
        frame[1] = chip_id
        for offset, value in zip_fn((0x02, 0x22, 0x42, 0x62), reversed_fn(midstates)):
            frame[offset : offset + 32] = value[::-1]
        for offset, value in zip_fn((0x82, 0x86, 0x8A), work_data_words_16_to_18):
            frame[offset : offset + 4] = int_type.to_bytes(value, 4, "big")
        frame[0x92:0x96] = int_type.to_bytes(compact_word, 4, "little")
        prefix = bytes_type(frame[:158])
        crc = codec_crc(prefix)
        frame[0x9E:0xA0] = int_type.to_bytes(crc, 2, "big")
        return bytes_type(frame)

    def decode_frame(frame):
        require_exact_bytes(frame, 160, "job frame", frame_error_type)
        if frame[0] & 0x0F != 0x0C:
            raise frame_error_type("job frame header low nibble mismatch")
        if frame[0x8E:0x92] != bytes_type(4):
            raise frame_error_type("job frame pre-compact reserved bytes mismatch")
        if frame[0x96:0x9A] != bytes_type((0xFF, 0xFF, 0xFF, 0xFF)):
            raise frame_error_type("job frame post-compact fixed bytes mismatch")
        if frame[0x9A:0x9E] != bytes_type(4):
            raise frame_error_type("job frame CRC-prefix tail mismatch")
        compact_word = int_type.from_bytes(frame[0x92:0x96], "little")
        if compact_word not in allowed_compact_words:
            raise frame_error_type("compact word is outside exact create_job outputs")
        computed_crc = codec_crc(frame[:158])
        stored_crc = int_type.from_bytes(frame[158:160], "big")
        if stored_crc != computed_crc:
            raise frame_error_type("job frame CRC16 mismatch")
        observation = frame_type(
            sha256(frame).hexdigest(),
            frame[0] >> 4,
            frame[0] & 0x0F,
            frame[1],
            frame[0x62:0x82][::-1],
            frame[0x42:0x62][::-1],
            frame[0x22:0x42][::-1],
            frame[0x02:0x22][::-1],
            tuple_type(
                int_type.from_bytes(frame[offset : offset + 4], "big")
                for offset in (0x82, 0x86, 0x8A)
            ),
            compact_word,
            stored_crc,
            computed_crc,
        )
        set_frozen(observation, "frame_grammar_verified", True)
        set_frozen(observation, "crc_verified", True)
        return observation

    def inspect(executable_bytes):
        require_exact_bytes(executable_bytes, exact_size, "stock cgminer ELF", evidence_error_type)
        if sha256(executable_bytes).hexdigest() != exact_sha:
            raise evidence_error_type("stock cgminer ELF SHA-256 mismatch")
        header = unpack_from("<16sHHIIIIIHHHHHH", executable_bytes, 0)
        if header != (
            b"\x7fELF\x01\x01\x01" + bytes_type(9),
            2,
            40,
            1,
            0x17320,
            0x34,
            0x2417E8,
            0x05000400,
            52,
            32,
            9,
            40,
            37,
            36,
        ):
            raise evidence_error_type("stock cgminer ELF32 header mismatch")
        rx_load = unpack_from("<IIIIIIII", executable_bytes, 0x34 + 3 * 32)
        rw_load = unpack_from("<IIIIIIII", executable_bytes, 0x34 + 4 * 32)
        if rx_load != (1, 0, 0x10000, 0x10000, 0x836B0, 0x836B0, 5, 0x10000):
            raise evidence_error_type("stock cgminer RX PT_LOAD mismatch")
        if rw_load != (
            1,
            0x83EBC,
            0xA3EBC,
            0xA3EBC,
            0x350C,
            0xAD74,
            6,
            0x10000,
        ):
            raise evidence_error_type("stock cgminer RW PT_LOAD mismatch")

        windows = []
        for row in window_rows:
            purpose, offset, address, size, expected_hash, first_hex, last_hex = row
            if offset != address - 0x10000 or offset + size > rx_load[4]:
                raise evidence_error_type("ELF window/PT_LOAD mapping mismatch")
            blob = executable_bytes[offset : offset + size]
            if (
                sha256(blob).hexdigest(),
                blob[:16].hex(),
                blob[-16:].hex(),
            ) != (expected_hash, first_hex, last_hex):
                raise evidence_error_type(f"{purpose} ELF window mismatch")
            windows.append(
                window_type(purpose, offset, address, size, expected_hash, first_hex, last_hex)
            )

        symbols = []
        for row in symbol_rows:
            name, index, entry_offset, name_offset, address, size, info, section = row
            entry = unpack_from("<IIIBBH", executable_bytes, entry_offset)
            if entry[1:] != (address, size, info, 0, section):
                raise evidence_error_type(f"{name} symbol entry mismatch")
            encoded_name = name.encode("ascii") + b"\0"
            if executable_bytes[name_offset : name_offset + len_fn(encoded_name)] != encoded_name:
                raise evidence_error_type(f"{name} symbol name mismatch")
            expected_name_offset = 0x237AC8 + entry[0]
            if name_offset != expected_name_offset or entry_offset != 0x2261F8 + index * 16:
                raise evidence_error_type(f"{name} symbol-table geometry mismatch")
            symbols.append(
                symbol_type(
                    name,
                    index,
                    entry_offset,
                    name_offset,
                    address,
                    size,
                    "global" if info >> 4 else "local",
                    "function" if (info & 0x0F) == 2 else "object",
                )
            )

        (
            source_name,
            source_offsets,
            backend_name,
            backend_offsets,
            build_directory,
            build_offsets,
            symtab_hash,
            debug_info_hash,
            debug_line_hash,
        ) = debug_row
        debug_regions = (
            (0x2261F8, 71_888, symtab_hash),
            (0x87C68, 902_585, debug_info_hash),
            (0x16FBA2, 142_891, debug_line_hash),
        )
        for offset, size, expected_hash in debug_regions:
            if sha256(executable_bytes[offset : offset + size]).hexdigest() != expected_hash:
                raise evidence_error_type("stock cgminer debug-section identity mismatch")
        for literal, offsets in (
            (source_name.encode("ascii"), source_offsets),
            (backend_name.encode("ascii"), backend_offsets),
            (build_directory.encode("ascii"), build_offsets),
        ):
            actual = tuple_type(
                index
                for index in range_fn(len_fn(executable_bytes) - len_fn(literal) + 1)
                if executable_bytes.startswith(literal, index)
            )
            if actual != offsets:
                raise evidence_error_type("stock cgminer debug literal identity mismatch")
        debug_identity = debug_type(
            source_name,
            tuple_type(source_offsets),
            backend_name,
            tuple_type(backend_offsets),
            build_directory,
            tuple_type(build_offsets),
            symtab_hash,
            debug_info_hash,
            debug_line_hash,
        )
        receipt = receipt_type(
            *provenance_row,
            "ELF32",
            "little-endian",
            "ARM",
            "ET_EXEC",
            tuple_type(windows),
            tuple_type(symbols),
            debug_identity,
            160,
            158,
            "CRC-16/MODBUS nibble table, init 0xffff, adjacent-byte-swapped input",
            tuple_type(threshold_rows),
            tuple_type(threshold_word_rows),
            tuple_type(opt_diff_rows),
        )
        for name in (
            "receipt_verified",
            "executable_identity_verified",
            "elf_layout_verified",
            "function_windows_verified",
            "symbol_debug_identity_verified",
            "job_grammar_verified",
        ):
            set_frozen(receipt, name, True)
        return receipt

    return inspect, encode_frame, decode_frame, compute_crc, select_compact


(
    inspect_t2tz_stock_cgminer_evidence,
    encode_t2tz_stock_job_frame,
    decode_t2tz_stock_job_frame,
    compute_t2tz_stock_job_crc,
    select_t2tz_stock_compact_word,
) = _make_contract(
    _CANONICAL,
    T2tzStockCgminerEvidenceError,
    T2tzStockJobFrameError,
    T2tzStockElfWindowObservation,
    T2tzStockElfSymbolObservation,
    T2tzStockDebugIdentityObservation,
    T2tzStockCgminerEvidenceReceipt,
    T2tzStockJobFrameObservation,
    sha256=hashlib.sha256,
    unpack_from=struct.unpack_from,
    bytes_type=bytes,
    bytearray_type=bytearray,
    int_type=int,
    float_type=float,
    tuple_type=tuple,
    len_fn=len,
    type_fn=type,
    range_fn=range,
    zip_fn=zip,
    enumerate_fn=enumerate,
    reversed_fn=reversed,
    set_frozen=object.__setattr__,
)
_CANONICAL = None
_make_contract = None
