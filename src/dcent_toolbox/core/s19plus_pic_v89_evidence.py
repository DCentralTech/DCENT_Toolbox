# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure, exact-byte evidence for the held PIC16F1704 V89 image.

The held AMTC archive is labelled for S19, while the independently held S19+
maintenance-guide text names the same ``20200101-PIC1704-BM1398-V89.hex``
file and PIC16F1704 programming target.  This module proves that narrow
cross-artifact filename and byte-identity boundary.  It deliberately does not
claim that these bytes were captured from, executed by, or safely flashable to
an S19+ hashboard.

The inspector accepts bytes only, performs no filesystem or device I/O, and
does not expose a programming, I2C, GPIO, PSU, FPGA, serial, or runtime actor.
"""

from __future__ import annotations

import binascii
import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from typing import Tuple

__all__ = [
    "GuideAssociationObservation",
    "IntelHexObservation",
    "IntelHexRangeObservation",
    "PicCodeWindowObservation",
    "PicStaticDispatchObservation",
    "S19PlusPicV89EvidenceError",
    "S19PlusPicV89EvidenceReceipt",
    "ZipMemberObservation",
    "inspect_s19plus_pic_v89_evidence",
]


class S19PlusPicV89EvidenceError(ValueError):
    """Raised when caller-supplied bytes do not match the exact held evidence."""


@dataclass(frozen=True)
class ZipMemberObservation:
    """One exact ZIP member admitted by local and central-directory metadata."""

    container: str
    path: str
    local_header_offset: int
    central_header_offset: int
    data_offset: int
    compression_method: str
    compressed_size_bytes: int
    size_bytes: int
    crc32: str
    sha256: str


@dataclass(frozen=True)
class IntelHexRangeObservation:
    """One contiguous addressed byte range in the Intel HEX payload."""

    start_address: int
    end_address_exclusive: int
    size_bytes: int
    sha256: str
    first_bytes_hex: str
    last_bytes_hex: str


@dataclass(frozen=True)
class IntelHexObservation:
    """Strictly parsed structural properties; no protocol behavior is inferred."""

    format: str
    line_ending: str
    record_count: int
    data_record_count: int
    extended_linear_address_record_count: int
    eof_record_count: int
    addressed_data_bytes: int
    addressed_program_bytes: int
    addressed_configuration_bytes: int
    ranges: Tuple[IntelHexRangeObservation, ...]
    version_label: str
    version_label_source: str
    runtime_version_byte_observed: bool
    pic_protocol_observed: bool
    pic_i2c_address_observed: bool


@dataclass(frozen=True)
class PicCodeWindowObservation:
    """Exact addressed bytes anchoring a narrow static-code observation."""

    purpose: str
    pic_word_address: int
    intel_hex_byte_address: int
    size_bytes: int
    sha256: str
    first_bytes_hex: str
    last_bytes_hex: str


@dataclass(frozen=True)
class PicStaticDispatchObservation:
    """Statically decoded framing/dispatch literals, without action semantics."""

    architecture: str
    instruction_storage: str
    ingress_prefix_bytes: Tuple[int, ...]
    ingress_compare_word_addresses: Tuple[int, ...]
    response_prefix_bytes: Tuple[int, ...]
    response_literal_word_addresses: Tuple[int, ...]
    dispatcher_word_address: int
    recognized_command_bytes: Tuple[int, ...]
    handler_word_addresses: Tuple[int, ...]
    version_response_command_byte: int
    version_response_literal_byte: int
    version_handler_word_address: int
    windows: Tuple[PicCodeWindowObservation, ...]
    command_side_effects_resolved: bool
    bus_transport_resolved: bool
    bus_address_resolved: bool
    request_length_or_checksum_resolved: bool
    timeout_or_retry_behavior_resolved: bool


@dataclass(frozen=True)
class GuideAssociationObservation:
    """Exact literals in the held S19+ OCR text, without operational inference."""

    model_label: str
    model_label_occurrences: int
    program_literal: str
    program_literal_byte_offset: int
    program_literal_line: int
    device_literal: str
    device_literal_byte_offset: int
    device_literal_line: int
    association_basis: str


@dataclass(frozen=True)
class S19PlusPicV89EvidenceReceipt:
    """Detached evidence receipt; every hardware/action authority remains false."""

    expected_archive_locator: str
    archive_size_bytes: int
    archive_sha256: str
    expected_guide_locator: str
    guide_size_bytes: int
    guide_sha256: str
    members: Tuple[ZipMemberObservation, ...]
    payload_sha256: str
    payload_md5_observation: str
    nested_payload_byte_identical: bool
    intel_hex: IntelHexObservation
    static_dispatch: PicStaticDispatchObservation
    guide: GuideAssociationObservation
    caller_supplied_bytes: bool = field(default=True, init=False)
    receipt_verified: bool = field(default=False, init=False)
    archive_identity_verified: bool = field(default=False, init=False)
    member_identity_verified: bool = field(default=False, init=False)
    nested_duplicate_verified: bool = field(default=False, init=False)
    intel_hex_structure_verified: bool = field(default=False, init=False)
    static_pic_dispatch_verified: bool = field(default=False, init=False)
    guide_identity_verified: bool = field(default=False, init=False)
    filename_correlation_verified: bool = field(default=False, init=False)
    s19plus_guide_filename_association_verified: bool = field(default=False, init=False)
    filesystem_path_verified: bool = field(default=False, init=False)
    s19plus_package_provenance_verified: bool = field(default=False, init=False)
    s19plus_execution_association_verified: bool = field(default=False, init=False)
    vendor_authenticity_verified: bool = field(default=False, init=False)
    production_safety_verified: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    pic_programming_authorized: bool = field(default=False, init=False)
    flash_write_authorized: bool = field(default=False, init=False)
    i2c_access_authorized: bool = field(default=False, init=False)
    gpio_access_authorized: bool = field(default=False, init=False)
    psu_access_authorized: bool = field(default=False, init=False)
    fpga_access_authorized: bool = field(default=False, init=False)
    serial_access_authorized: bool = field(default=False, init=False)
    eeprom_write_authorized: bool = field(default=False, init=False)
    fan_control_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)
    runtime_routing_authorized: bool = field(default=False, init=False)


_CANONICAL = (
    (
        "Downloads/AMTC Testing Files-20230123T153653Z-001/AMTC Testing Files/"
        "S19 Testing Files/S19 PIC.zip",
        13_756,
        "1daec42a97a7ce02d5a0ccd197dc7b3a74785684501484831fef4c28a15427ae",
    ),
    (
        "research/extractions/maintenance-guides/_text/s19__S19plus_Maintenance_Guide_1.txt",
        33_449,
        "bdf578faa16e4aee40d830bd3ad21d5d01904876559869dcebdd5b6ad8dfbbe8",
    ),
    (
        (
            "outer:S19 PIC.zip",
            "PIC程序/20200101-PIC1704-BM1398-V89.hex",
            0x28,
            0x3465,
            0x6F,
            0x0800,
            8,
            6_443,
            18_842,
            0x173DBCD9,
            "aff1b543d0721401163f775cd972e56f0cc65904137644305b0870855f1815d8",
        ),
        (
            "outer:S19 PIC.zip",
            "PIC程序/MD5.txt",
            0x199A,
            0x34E0,
            0x19C9,
            0x0800,
            8,
            34,
            32,
            0xC2488088,
            "a03f8eac9e864af39d727a6ba35c7cbaaac74868fec9b98d822178e7a80d7b44",
        ),
        (
            "outer:S19 PIC.zip",
            "PIC程序/S19.zip",
            0x19EB,
            0x3543,
            0x1A1A,
            0x0800,
            0,
            6_639,
            6_639,
            0x16D1428A,
            "b72fd4e5f9dcfc29cc2f213908cce31400647ec01501522998816522a2735695",
        ),
        (
            "nested:PIC程序/S19.zip",
            "20200101-PIC1704-BM1398-V89.hex",
            0,
            0x1968,
            0x3D,
            0,
            8,
            6_443,
            18_842,
            0x173DBCD9,
            "aff1b543d0721401163f775cd972e56f0cc65904137644305b0870855f1815d8",
        ),
    ),
    (
        (
            0x00000,
            0x00004,
            4,
            "91cd549f0408bbecb5d1c7f546d15cf40d6df3c405d3dbee6b4c4dbd9873144a",
            "80310f28",
            "80310f28",
        ),
        (
            0x00008,
            0x00ADA,
            2_770,
            "faf2a66106912cf5bacf20d4955af4f02581eae20bcd33771b3f9569a969d359",
            "7e14803120007f08f000042e70082000",
            "9a000800640080010131890b682d0034",
        ),
        (
            0x00C00,
            0x01000,
            1_024,
            "b66ade3932beaefaf38fdd92fb960843d66d27ae0d4306223207839d28f24c8e",
            "8631022e8731d22f783020009c040330",
            "0130850040308931e821200086316f2e",
        ),
        (
            0x013C6,
            0x01F00,
            2_874,
            "270c478fed147804aec7b763939d83b23fdee37b61199479de7cd236268b23e5",
            "f43401343d340034ff34640080010131",
            "d72e7a2f08008b31952b8a31b72affff",
        ),
        (
            0x1000E,
            0x10012,
            4,
            "e05d7ddcec645e91c53e3f28e874bd2ae7a44c7fa132f52d85845b2f3a1bff93",
            "943ffe1f",
            "943ffe1f",
        ),
    ),
    (
        b"S19+ Maintenance Guide",
        16,
        b"Program: 20200101-PIC1704-BM1398-V89.hex",
        13_124,
        642,
        b"Open MPLABIPE and select device: PIC16F1704",
        13_426,
        666,
    ),
    (
        (
            "ingress-prefix-parser",
            0x036F,
            0x006DE,
            64,
            "96da8a4b5844c586e9e09fb6cbb743f42b08e149d8b02fa0d92ac725566f3a9c",
            "24001108f1007108f3007c08031d7b2b",
            "b32b7c08031d8e2b20009a011c157308",
        ),
        (
            "response-prefix-writer",
            0x073C,
            0x00E78,
            48,
            "cc409a1fd87a89d1c0e68c71e915f6e0deb3014f7d0f1cb6ac3f7586abb62924",
            "2200a001a10155308931ee218631aa30",
            "031d502f630865020318602f6508413e",
        ),
        (
            "command-dispatcher",
            0x0F60,
            0x01EC0,
            64,
            "aa9d44bfd38202f5ae621301c5e9f3277af9777ee0c5468574cbabf66bdf374a",
            "3c0a860087010108073a03197b2f123a",
            "d72e7a2f08008b31952b8a31b72affff",
        ),
        (
            "version-response-literal-handler",
            0x0DEB,
            0x01BD6,
            64,
            "0701adc3101ec1af3ef55ba8828f81f41f0072f27168788fe925f85ca6452ce2",
            "0530a00020082100ba0017302000a000",
            "2000a200a301a30d20082207a4002108",
        ),
    ),
    (
        (0x55, 0xAA),
        (0x0377, 0x037E),
        (0x55, 0xAA),
        (0x073F, 0x0743),
        0x0F60,
        (0x07, 0x15, 0x16, 0x17, 0x3A, 0x3B, 0x3C),
        (0x0B95, 0x0AB7, 0x0D98, 0x0DEB, 0x0E27, 0x0E87, 0x0ED7),
        0x17,
        0x89,
        0x0DEB,
    ),
)


def _make_inspector(
    canonical,
    error_type,
    member_type,
    range_type,
    hex_type,
    code_window_type,
    static_dispatch_type,
    guide_type,
    receipt_type,
    *,
    sha256,
    md5,
    crc32,
    unpack_from,
    decompress,
    bytes_fromhex,
    set_frozen,
):
    archive_row = tuple(canonical[0])
    guide_row = tuple(canonical[1])
    member_rows = tuple(tuple(row) for row in canonical[2])
    range_rows = tuple(tuple(row) for row in canonical[3])
    guide_literals = tuple(canonical[4])
    code_window_rows = tuple(tuple(row) for row in canonical[5])
    static_dispatch_row = tuple(canonical[6])
    uppercase_hex = frozenset(b"0123456789ABCDEF")

    def digest(data):
        return sha256(data).hexdigest()

    def require_exact(data, expected_size, expected_sha256, label):
        if type(data) is not bytes:
            raise error_type(f"{label} must be exact bytes")
        if len(data) != expected_size:
            raise error_type(f"{label} size mismatch")
        if digest(data) != expected_sha256:
            raise error_type(f"{label} SHA-256 mismatch")

    def check_eocd(data, offset, entries, directory_size, directory_offset):
        if offset + 22 > len(data):
            raise error_type("ZIP end-of-central-directory exceeds EOF")
        values = unpack_from("<IHHHHIIH", data, offset)
        expected = (0x06054B50, 0, 0, entries, entries, directory_size, directory_offset, 0)
        if values != expected or offset + 22 != len(data):
            raise error_type("ZIP end-of-central-directory mismatch")

    def extract_member(container, row):
        (
            container_name,
            path,
            local_offset,
            central_offset,
            expected_data_offset,
            flags,
            method,
            compressed_size,
            size,
            expected_crc,
            expected_sha,
        ) = row
        if local_offset + 30 > len(container):
            raise error_type("ZIP local header exceeds EOF")
        local = unpack_from("<IHHHHHIIIHH", container, local_offset)
        if local[0] != 0x04034B50:
            raise error_type("ZIP local signature mismatch")
        name_size, extra_size = local[9], local[10]
        name_start = local_offset + 30
        name_end = name_start + name_size
        data_offset = name_end + extra_size
        encoded_path = path.encode("utf-8")
        if (
            local[2],
            local[3],
            local[6],
            local[7],
            local[8],
            container[name_start:name_end],
            data_offset,
        ) != (
            flags,
            method,
            expected_crc,
            compressed_size,
            size,
            encoded_path,
            expected_data_offset,
        ):
            raise error_type("ZIP local member metadata mismatch")
        data_end = data_offset + compressed_size
        if data_end > len(container):
            raise error_type("ZIP compressed member exceeds EOF")

        if central_offset + 46 > len(container):
            raise error_type("ZIP central header exceeds EOF")
        central = unpack_from("<IHHHHHHIIIHHHHHII", container, central_offset)
        central_name_start = central_offset + 46
        central_name_end = central_name_start + central[10]
        if (
            central[0],
            central[3],
            central[4],
            central[7],
            central[8],
            central[9],
            central[12],
            central[13],
            central[16],
            container[central_name_start:central_name_end],
        ) != (
            0x02014B50,
            flags,
            method,
            expected_crc,
            compressed_size,
            size,
            0,
            0,
            local_offset,
            encoded_path,
        ):
            raise error_type("ZIP central member metadata mismatch")

        compressed = container[data_offset:data_end]
        if method == 0:
            payload = compressed
            method_name = "store"
        elif method == 8:
            try:
                payload = decompress(compressed, -15)
            except Exception as exc:
                raise error_type("ZIP raw-DEFLATE member rejected") from exc
            method_name = "deflate"
        else:
            raise error_type("ZIP compression method is outside the exact contract")
        if (
            len(payload),
            crc32(payload) & 0xFFFFFFFF,
            digest(payload),
        ) != (size, expected_crc, expected_sha):
            raise error_type("ZIP member payload identity mismatch")
        observation = member_type(
            container_name,
            path,
            local_offset,
            central_offset,
            data_offset,
            method_name,
            compressed_size,
            size,
            f"{expected_crc:08x}",
            expected_sha,
        )
        return payload, observation

    def parse_ihex(payload):
        if payload.count(b"\r\n") != 422 or payload.count(b"\n") != 422:
            raise error_type("Intel HEX line-ending/count mismatch")
        lines = payload.split(b"\r\n")
        if len(lines) != 423 or lines[-1] != b"":
            raise error_type("Intel HEX terminal line mismatch")
        records = lines[:-1]
        memory = {}
        base = 0
        data_records = 0
        extended_records = 0
        eof_records = 0
        for index, line in enumerate(records):
            if len(line) < 11 or line[0] != 0x3A or any(ch not in uppercase_hex for ch in line[1:]):
                raise error_type("Intel HEX record alphabet mismatch")
            try:
                record = bytes_fromhex(line[1:].decode("ascii"))
            except ValueError as exc:
                raise error_type("Intel HEX record decoding failed") from exc
            if len(record) != record[0] + 5 or sum(record) & 0xFF:
                raise error_type("Intel HEX record length/checksum mismatch")
            count = record[0]
            address = int.from_bytes(record[1:3], "big")
            record_type = record[3]
            data = record[4 : 4 + count]
            if record_type == 0:
                data_records += 1
                for delta, value in enumerate(data):
                    absolute = base + address + delta
                    if absolute in memory:
                        raise error_type("Intel HEX overlapping data record")
                    memory[absolute] = value
            elif record_type == 4:
                if count != 2 or address != 0:
                    raise error_type("Intel HEX extended-linear-address record mismatch")
                extended_records += 1
                base = int.from_bytes(data, "big") << 16
            elif record_type == 1:
                if count != 0 or address != 0 or index != len(records) - 1:
                    raise error_type("Intel HEX EOF record mismatch")
                eof_records += 1
            else:
                raise error_type("Intel HEX record type is outside the exact contract")

        if (data_records, extended_records, eof_records, len(memory)) != (420, 1, 1, 6_676):
            raise error_type("Intel HEX record topology mismatch")
        addresses = sorted(memory)
        actual_ranges = []
        start = previous = addresses[0]
        for address in addresses[1:]:
            if address != previous + 1:
                actual_ranges.append((start, previous + 1))
                start = address
            previous = address
        actual_ranges.append((start, previous + 1))
        if tuple(actual_ranges) != tuple((row[0], row[1]) for row in range_rows):
            raise error_type("Intel HEX addressed ranges mismatch")

        observations = []
        for row in range_rows:
            start_address, end_address, size, expected_sha, first_hex, last_hex = row
            blob = bytes(memory[address] for address in range(start_address, end_address))
            if (
                len(blob),
                digest(blob),
                blob[:16].hex(),
                blob[-16:].hex(),
            ) != (size, expected_sha, first_hex, last_hex):
                raise error_type("Intel HEX addressed-range identity mismatch")
            observations.append(
                range_type(start_address, end_address, size, expected_sha, first_hex, last_hex)
            )
        code_windows = []
        for row in code_window_rows:
            purpose, word_address, byte_address, size, expected_sha, first_hex, last_hex = row
            if byte_address != word_address * 2:
                raise error_type("PIC word/Intel-HEX byte address mapping mismatch")
            try:
                blob = bytes(
                    memory[address] for address in range(byte_address, byte_address + size)
                )
            except KeyError as exc:
                raise error_type("static PIC code window crosses an absent address") from exc
            if (
                len(blob),
                digest(blob),
                blob[:16].hex(),
                blob[-16:].hex(),
            ) != (size, expected_sha, first_hex, last_hex):
                raise error_type("static PIC code window identity mismatch")
            code_windows.append(
                code_window_type(
                    purpose,
                    word_address,
                    byte_address,
                    size,
                    expected_sha,
                    first_hex,
                    last_hex,
                )
            )
        (
            ingress_prefix,
            ingress_addresses,
            response_prefix,
            response_addresses,
            dispatcher_address,
            command_bytes,
            handler_addresses,
            version_command,
            version_literal,
            version_handler,
        ) = static_dispatch_row
        intel_hex = hex_type(
            "Intel HEX",
            "CRLF",
            422,
            data_records,
            extended_records,
            eof_records,
            len(memory),
            len(memory) - 4,
            4,
            tuple(observations),
            "V89",
            "exact-filename-only",
            False,
            False,
            False,
        )
        static_dispatch = static_dispatch_type(
            "PIC16F1704 enhanced mid-range instruction set",
            "14-bit instruction words stored as little-endian byte pairs",
            tuple(ingress_prefix),
            tuple(ingress_addresses),
            tuple(response_prefix),
            tuple(response_addresses),
            dispatcher_address,
            tuple(command_bytes),
            tuple(handler_addresses),
            version_command,
            version_literal,
            version_handler,
            tuple(code_windows),
            False,
            False,
            False,
            False,
            False,
        )
        return intel_hex, static_dispatch

    def inspect(archive_bytes, guide_text_bytes):
        """Inspect only the exact held archive and exact held S19+ OCR text."""

        archive_locator, archive_size, archive_sha = archive_row
        guide_locator, guide_size, guide_sha = guide_row
        require_exact(archive_bytes, archive_size, archive_sha, "AMTC S19 PIC ZIP")
        require_exact(guide_text_bytes, guide_size, guide_sha, "S19+ guide OCR")
        check_eocd(archive_bytes, 0x35A6, 4, 413, 0x3409)

        outer_payload, outer_observation = extract_member(archive_bytes, member_rows[0])
        md5_payload, md5_observation = extract_member(archive_bytes, member_rows[1])
        nested_zip, nested_zip_observation = extract_member(archive_bytes, member_rows[2])
        check_eocd(nested_zip, 0x19D9, 1, 113, 0x1968)
        nested_payload, nested_observation = extract_member(nested_zip, member_rows[3])
        if outer_payload != nested_payload:
            raise error_type("outer and nested V89 payloads are not byte-identical")
        expected_md5 = b"7307BAFEB807581048951025C71ADDC9"
        if (
            md5_payload != expected_md5
            or md5(outer_payload).hexdigest().upper().encode() != expected_md5
        ):
            raise error_type("held MD5 observation does not match the V89 payload")

        intel_hex, static_dispatch = parse_ihex(outer_payload)
        (
            model_literal,
            model_count,
            program_literal,
            program_offset,
            program_line,
            device_literal,
            device_offset,
            device_line,
        ) = guide_literals
        if (
            guide_text_bytes.count(model_literal),
            guide_text_bytes.count(program_literal),
            guide_text_bytes.find(program_literal),
            guide_text_bytes[:program_offset].count(b"\n") + 1,
            guide_text_bytes.count(device_literal),
            guide_text_bytes.find(device_literal),
            guide_text_bytes[:device_offset].count(b"\n") + 1,
        ) != (model_count, 1, program_offset, program_line, 1, device_offset, device_line):
            raise error_type("S19+ guide association literal mismatch")
        guide = guide_type(
            "S19+",
            model_count,
            program_literal.decode("ascii"),
            program_offset,
            program_line,
            device_literal.decode("ascii"),
            device_offset,
            device_line,
            "exact-held-guide filename/device literal matched to exact held archive member",
        )
        receipt = receipt_type(
            archive_locator,
            archive_size,
            archive_sha,
            guide_locator,
            guide_size,
            guide_sha,
            (
                outer_observation,
                md5_observation,
                nested_zip_observation,
                nested_observation,
            ),
            digest(outer_payload),
            expected_md5.decode("ascii").lower(),
            True,
            intel_hex,
            static_dispatch,
            guide,
        )
        for name in (
            "receipt_verified",
            "archive_identity_verified",
            "member_identity_verified",
            "nested_duplicate_verified",
            "intel_hex_structure_verified",
            "static_pic_dispatch_verified",
            "guide_identity_verified",
            "filename_correlation_verified",
            "s19plus_guide_filename_association_verified",
        ):
            set_frozen(receipt, name, True)
        return receipt

    inspect.__name__ = "inspect_s19plus_pic_v89_evidence"
    return inspect


inspect_s19plus_pic_v89_evidence = _make_inspector(
    _CANONICAL,
    S19PlusPicV89EvidenceError,
    ZipMemberObservation,
    IntelHexRangeObservation,
    IntelHexObservation,
    PicCodeWindowObservation,
    PicStaticDispatchObservation,
    GuideAssociationObservation,
    S19PlusPicV89EvidenceReceipt,
    sha256=hashlib.sha256,
    md5=hashlib.md5,
    crc32=binascii.crc32,
    unpack_from=struct.unpack_from,
    decompress=zlib.decompress,
    bytes_fromhex=bytes.fromhex,
    set_frozen=object.__setattr__,
)
_CANONICAL = None
_make_inspector = None
