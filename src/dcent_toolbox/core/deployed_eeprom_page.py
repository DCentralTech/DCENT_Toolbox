# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, read-only verifier for deployed Bitmain hashboard EEPROM pages.

The deployed format is one immutable 256-byte page.  Formats 4 and 5 contain
two or three independently enciphered XXTEA regions selected by byte 1.  Format
1 exposes only its plaintext board name; its body key is not held and this
module never guesses it.

This is an offline byte decoder.  It accepts no path or device handle, exposes
no encoder, and confers no model, admission, tuning, install, or write
authority.  CRC5 matches detect stored-page drift but are not authentication.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from typing import Any, Optional

from dcent_toolbox.core.eeprom_decoder import xxtea_decrypt_bytes


PAGE_SIZE = 256
REGION_1 = (2, 98)
REGION_2 = (98, 114)
REGION_3 = (114, 250)
TRAILER = (250, 255)
SENTINEL_OFFSET = 255
SENTINEL_VALUE = 0x5A

_FORMAT_1 = 1
_XXTEA_FORMATS = (4, 5)
_XXTEA_ALGORITHM = 1
_XXTEA_KEYS = (
    b"ilijnaiaayuxnixo",
    bytes.fromhex("7451ed7c7b5cd872174fe0790a15e4f5"),
    b"uohzoahzuhidkgna",
    b"uileynimdpfnangr",
)
_FORMAT_1_BOARD_RE = re.compile(r"A3HB[A-Z0-9]{5}\Z")
_XXTEA_BOARD_RE = re.compile(r"(?:BHB|BHL)[A-Z0-9]{1,6}\Z")
# Exact documented selector spellings. Keep in sync with the daemon EEPROM
# catalog. A family prefix or a similar suffix is insufficient.
_DASHED_BOARDS = frozenset(
    ("BHB56804-", "BHB56902-", "BHB56903-", "BHB68603-", "BHB68701-")
)


class DeployedEepromPageError(ValueError):
    """A page cannot support a bounded deployed-EEPROM evidence result."""


@dataclass(frozen=True)
class Crc5Evidence:
    """Stored and recomputed Bitmain CRC5 evidence for one plaintext region."""

    stored: int
    computed: int
    matched: bool
    coverage: str
    authenticated: bool = False


@dataclass(frozen=True)
class BoardInformation:
    """Fields decoded from format-4/5 region 1."""

    board_serial_no: str
    chip_die: str
    chip_marking: str
    chip_bin: int
    ft_version: str
    pcb_version: int
    bom_version: int
    asic_sensor_type: int
    asic_sensor_addr: int
    pic_sensor_type: int
    pic_sensor_addr: int
    chip_tech: str
    board_name: str
    factory_job: str
    pt1_result: int
    pt1_count: int
    crc5: Crc5Evidence


@dataclass(frozen=True)
class FactoryParameters:
    """Fields decoded from format-4/5 region 2.

    Values are vendor EEPROM observations, not safe operating setpoints.
    """

    default_voltage_centivolts: int
    default_voltage_millivolts: int
    default_frequency_mhz: int
    nonce_rate: int
    pcb_warmup_temp_c: int
    pcb_cooldown_temp_c: int
    test_version: int
    test_standard: int
    pt2_result: int
    pt2_count: int
    crc5: Crc5Evidence


@dataclass(frozen=True)
class SweepInformation:
    """Fields decoded from format-5 region 3."""

    sweep_hashrate: int
    sweep_frequency_base_mhz: int
    sweep_frequency_step_mhz: int
    sweep_level: tuple[int, ...]
    sweep_result: int
    reserved: int
    crc5: Crc5Evidence


@dataclass(frozen=True)
class DeployedEepromPageEvidence:
    """Deterministic evidence produced from one exact EEPROM byte snapshot."""

    page_size: int
    page_sha256: str
    format_version: int
    header_hex: str
    algorithm: Optional[str]
    key_index: Optional[int]
    key_provenance: str
    board_name: str
    provenance: str
    integrity_status: str
    board_information: Optional[BoardInformation]
    factory_parameters: Optional[FactoryParameters]
    sweep_information: Optional[SweepInformation]
    format4_region3_erased: Optional[bool]
    trailer_hex: str
    end_sentinel_present: bool
    authenticated: bool = False
    model_identity_authority: bool = False
    admission_authority: bool = False
    tuning_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


def _bitmain_crc5(data: bytes) -> int:
    """Bitmain CRC5: init 0x1f, MSB first, feedback taps 0 and 2."""
    register = 0x1F
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            feedback = ((register >> 4) & 1) ^ bit
            register = (((register << 1) & 0x1F) ^ feedback ^ (feedback << 2)) & 0x1F
    return register


def _ascii_field(data: bytes, start: int, length: int, *, name: str) -> str:
    field = data[start : start + length]
    if len(field) != length:
        raise DeployedEepromPageError(f"{name} field is truncated")
    nul = field.find(b"\x00")
    text_bytes = field if nul < 0 else field[:nul]
    suffix = b"" if nul < 0 else field[nul:]
    if suffix and any(byte != 0 for byte in suffix):
        raise DeployedEepromPageError(f"{name} has non-zero bytes after its NUL terminator")
    if any(byte < 0x20 or byte >= 0x7F for byte in text_bytes):
        raise DeployedEepromPageError(f"{name} is not printable ASCII")
    return text_bytes.decode("ascii").rstrip()


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "little")


def _i8(value: int) -> int:
    return value - 256 if value >= 128 else value


def _crc5_evidence(*, stored: int, covered: bytes, coverage: str) -> Crc5Evidence:
    computed = _bitmain_crc5(covered)
    return Crc5Evidence(
        stored=stored,
        computed=computed,
        matched=stored == computed,
        coverage=coverage,
    )


def _require_crc5_match(evidence: Crc5Evidence, *, region: str) -> None:
    if not evidence.matched:
        raise DeployedEepromPageError(
            f"{region} CRC5 mismatch: stored=0x{evidence.stored:02x}, "
            f"computed=0x{evidence.computed:02x}"
        )


def _verify_format1(raw: bytes) -> DeployedEepromPageEvidence:
    board_name = _ascii_field(raw, 1, 15, name="format-1 board_name")
    if _FORMAT_1_BOARD_RE.fullmatch(board_name) is None:
        raise DeployedEepromPageError(f"implausible format-1 plaintext board_name {board_name!r}")
    return DeployedEepromPageEvidence(
        page_size=len(raw),
        page_sha256=hashlib.sha256(raw).hexdigest(),
        format_version=_FORMAT_1,
        header_hex=raw[:2].hex(),
        algorithm=None,
        key_index=None,
        key_provenance="not_applicable_format1",
        board_name=board_name,
        provenance="format1_plaintext_board_name_only",
        integrity_status="body_not_verifiable_key_not_held",
        board_information=None,
        factory_parameters=None,
        sweep_information=None,
        format4_region3_erased=None,
        trailer_hex=raw[TRAILER[0] : TRAILER[1]].hex(),
        end_sentinel_present=raw[SENTINEL_OFFSET] == SENTINEL_VALUE,
    )


def _verify_xxtea(raw: bytes, format_version: int) -> DeployedEepromPageEvidence:
    selector = raw[1]
    algorithm = selector >> 4
    key_index = selector & 0x0F
    if algorithm != _XXTEA_ALGORITHM:
        raise DeployedEepromPageError(
            f"unsupported algorithm nibble 0x{algorithm:x}; expected XXTEA 0x1"
        )
    if key_index >= len(_XXTEA_KEYS):
        raise DeployedEepromPageError(
            f"unsupported key index {key_index}; held table has indices 0..{len(_XXTEA_KEYS) - 1}"
        )

    key = _XXTEA_KEYS[key_index]
    region1 = xxtea_decrypt_bytes(raw[REGION_1[0] : REGION_1[1]], key)
    region2 = xxtea_decrypt_bytes(raw[REGION_2[0] : REGION_2[1]], key)

    board_name = _ascii_field(region1, 60, 9, name="board_name")
    if _XXTEA_BOARD_RE.fullmatch(board_name) is None and board_name not in _DASHED_BOARDS:
        raise DeployedEepromPageError(f"implausible decrypted board_name {board_name!r}")

    board_crc = _crc5_evidence(
        stored=region1[95],
        covered=raw[:2] + region1[:95],
        coverage="raw[0:2] + decrypted_region1[0:95] (776 bits)",
    )
    parameter_crc = _crc5_evidence(
        stored=region2[15],
        covered=region2[:15],
        coverage="decrypted_region2[0:15] (120 bits)",
    )
    _require_crc5_match(board_crc, region="board-information")
    _require_crc5_match(parameter_crc, region="factory-parameter")

    board_information = BoardInformation(
        board_serial_no=_ascii_field(region1, 0, 18, name="board_serial_no"),
        chip_die=_ascii_field(region1, 18, 3, name="chip_die"),
        chip_marking=_ascii_field(region1, 21, 14, name="chip_marking"),
        chip_bin=region1[35],
        ft_version=_ascii_field(region1, 36, 10, name="ft_version"),
        pcb_version=_u16(region1, 46),
        bom_version=_u16(region1, 48),
        asic_sensor_type=region1[50],
        asic_sensor_addr=region1[51],
        pic_sensor_type=region1[55],
        pic_sensor_addr=region1[56],
        chip_tech=_ascii_field(region1, 57, 3, name="chip_tech"),
        board_name=board_name,
        factory_job=_ascii_field(region1, 69, 24, name="factory_job"),
        pt1_result=region1[93],
        pt1_count=region1[94],
        crc5=board_crc,
    )
    default_voltage_centivolts = _u16(region2, 0)
    factory_parameters = FactoryParameters(
        default_voltage_centivolts=default_voltage_centivolts,
        default_voltage_millivolts=default_voltage_centivolts * 10,
        default_frequency_mhz=_u16(region2, 2),
        nonce_rate=_u16(region2, 4),
        pcb_warmup_temp_c=_i8(region2[6]),
        pcb_cooldown_temp_c=_i8(region2[7]),
        test_version=region2[8],
        test_standard=region2[9],
        pt2_result=region2[10],
        pt2_count=region2[11],
        crc5=parameter_crc,
    )

    sweep_information: Optional[SweepInformation] = None
    format4_region3_erased: Optional[bool] = None
    integrity_status = "region1_region2_crc5_verified_not_authenticated"
    if format_version == 4:
        format4_region3_erased = raw[REGION_3[0] : REGION_3[1]] == b"\xff" * (
            REGION_3[1] - REGION_3[0]
        )
        if not format4_region3_erased:
            raise DeployedEepromPageError("format-4 region 3 is not the required erased 0xff span")
    else:
        region3 = xxtea_decrypt_bytes(raw[REGION_3[0] : REGION_3[1]], key)
        sweep_crc = _crc5_evidence(
            stored=region3[135],
            covered=region3[:135],
            coverage="decrypted_region3[0:135] (1080 bits)",
        )
        _require_crc5_match(sweep_crc, region="sweep")
        sweep_information = SweepInformation(
            sweep_hashrate=_u16(region3, 0),
            sweep_frequency_base_mhz=_u16(region3, 2),
            sweep_frequency_step_mhz=region3[4],
            sweep_level=tuple(region3[5:133]),
            sweep_result=region3[133],
            reserved=region3[134],
            crc5=sweep_crc,
        )
        integrity_status = "region1_region2_region3_crc5_verified_not_authenticated"

    return DeployedEepromPageEvidence(
        page_size=len(raw),
        page_sha256=hashlib.sha256(raw).hexdigest(),
        format_version=format_version,
        header_hex=raw[:2].hex(),
        algorithm="xxtea",
        key_index=key_index,
        key_provenance=(
            "held_corpus_17_of_17" if key_index == 1 else "public_table_not_held_corpus_verified"
        ),
        board_name=board_name,
        provenance="header_selected_xxtea_decryption_and_crc5",
        integrity_status=integrity_status,
        board_information=board_information,
        factory_parameters=factory_parameters,
        sweep_information=sweep_information,
        format4_region3_erased=format4_region3_erased,
        trailer_hex=raw[TRAILER[0] : TRAILER[1]].hex(),
        end_sentinel_present=raw[SENTINEL_OFFSET] == SENTINEL_VALUE,
    )


def verify_deployed_eeprom_page(raw: bytes) -> DeployedEepromPageEvidence:
    """Verify and decode exactly one immutable, already-held 256-byte page.

    The function is deliberately bytes-only: it cannot open a path, contact a
    device, or write a page.  Format-4/5 CRC mismatches refuse.  Format 1 emits
    only the plaintext board name and explicitly marks its body unverifiable.
    """
    if type(raw) is not bytes:
        raise DeployedEepromPageError("page must be supplied as immutable bytes")
    if len(raw) != PAGE_SIZE:
        raise DeployedEepromPageError(f"page must be exactly {PAGE_SIZE} bytes, got {len(raw)}")
    format_version = raw[0]
    if format_version == _FORMAT_1:
        return _verify_format1(raw)
    if format_version in _XXTEA_FORMATS:
        return _verify_xxtea(raw, format_version)
    raise DeployedEepromPageError(
        f"unsupported format version 0x{format_version:02x}; expected 1, 4, or 5"
    )


__all__ = [
    "BoardInformation",
    "Crc5Evidence",
    "DeployedEepromPageError",
    "DeployedEepromPageEvidence",
    "FactoryParameters",
    "PAGE_SIZE",
    "SweepInformation",
    "verify_deployed_eeprom_page",
]
