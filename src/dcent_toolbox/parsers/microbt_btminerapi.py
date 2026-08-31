# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure, bounded parsing for held WhatsMiner ``btminerapi`` snapshots.

The stock LuCI page embeds a text diagnostic stream in the ``syslog``
``textarea``.  This module accepts caller-supplied bytes only.  It does not
open a path, authenticate, contact a miner, select a profile, grade hardware,
or perform any hardware action.

Field names deliberately use ``observation`` where the held page does not
prove a physical unit or control meaning. In particular, each board-position
row's ``vol``, ``x``, and two percentages are retained without turning them
into voltage, core-health, tuning, or pass/fail authority.
"""

from __future__ import annotations

import hashlib
import html
import re
import unicodedata
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from html.parser import HTMLParser
from typing import Optional, Tuple


MAX_HTML_BYTES = 1024 * 1024
MAX_TEXTAREA_BYTES = 768 * 1024
MAX_LINES = 16_384
MAX_LINE_BYTES = 4 * 1024
MAX_SLOTS = 64
MAX_CHIPS_PER_SLOT = 2_048
MAX_TOTAL_CHIPS = 32_768
MAX_IDENTITY_VALUE_BYTES = 512
_SUPPRESSED_HTML_CONTAINERS = {
    "head",
    "iframe",
    "noembed",
    "noframes",
    "noscript",
    "plaintext",
    "script",
    "style",
    "template",
    "textarea",
    "title",
    "xmp",
}

_DECIMAL = r"[+-]?[0-9]+(?:\.[0-9]+)?"
_SLOT_RE = re.compile(rf"^slot:\s*(\d+),\s*freq:\s*(\d+),\s*temp:\s*({_DECIMAL}),\s*step:\s*(\d+)$")
_DIFF_RE = re.compile(
    rf"^diff:\s*(\d+),\s*interval:\s*(\d+)/(\d+)/(\d+),\s*"
    rf"delay:\s*({_DECIMAL})/({_DECIMAL})%%$"
)
_NONCE_RE = re.compile(
    rf"^nonce valid:\s*(\d+)\((\d+)/s\),\s*before:\s*(\d+),\s*"
    rf"submit:\s*({_DECIMAL}),\s*err:\s*(\d+),\s*crc:\s*(\d+),\s*repeat:\s*(\d+)$"
)
_CHIP_RE = re.compile(
    rf"^C(\d+)\s+freq:(\d+)\s+vol:(\d+)\s+temp:([+-]?\d+)\s+"
    rf"nonce:(\d+)\s+err:(\d+)\s+crc:(\d+)\s+x:(\d+)\s*/\s*(\d+)\s+"
    rf"repeat:(\d+)\s+pct:\s*({_DECIMAL})%/\s*({_DECIMAL})%$"
)


class BtminerApiParseError(ValueError):
    """The supplied page is malformed, ambiguous, or outside fixed bounds."""


@dataclass(frozen=True)
class BtminerApiAuthority:
    network_fetch_authorized: bool = field(default=False, init=False)
    authentication_authorized: bool = field(default=False, init=False)
    device_contact_authorized: bool = field(default=False, init=False)
    runtime_profile_selection_authorized: bool = field(default=False, init=False)
    uart_transmit_authorized: bool = field(default=False, init=False)
    gpio_mutation_authorized: bool = field(default=False, init=False)
    psu_protocol_authorized: bool = field(default=False, init=False)
    power_control_authorized: bool = field(default=False, init=False)
    voltage_control_authorized: bool = field(default=False, init=False)
    fan_control_authorized: bool = field(default=False, init=False)
    thermal_control_authorized: bool = field(default=False, init=False)
    factory_execution_authorized: bool = field(default=False, init=False)
    eeprom_device_access_authorized: bool = field(default=False, init=False)
    firmware_update_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)
    health_verdict_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class MicrobtChipObservation:
    board_position: int
    frequency_observation: int
    raw_vol_observation: int
    temperature_observation: int
    nonce_count: int
    error_count: int
    crc_error_count: int
    raw_x_numerator: int
    raw_x_denominator: int
    repeat_count: int
    raw_percentage_1: Decimal
    raw_percentage_2: Decimal


@dataclass(frozen=True)
class MicrobtSlotObservation:
    slot_id: int
    frequency_observation: int
    temperature_observation: Decimal
    step_observation: int
    difficulty_observation: int
    interval_observations: Tuple[int, int, int]
    delay_observations: Tuple[Decimal, Decimal]
    nonce_valid_count: int
    nonce_rate_per_second: int
    nonce_before_count: int
    submit_observation: Decimal
    error_count: int
    crc_error_count: int
    repeat_count: int
    chips: Tuple[MicrobtChipObservation, ...]

    def chip_at_exact_position(self, position: int) -> Optional[MicrobtChipObservation]:
        """Return one exact board position; do not wrap, clamp, or guess."""

        if type(position) is not int:
            return None
        return next((chip for chip in self.chips if chip.board_position == position), None)


@dataclass(frozen=True)
class MicrobtBtminerApiSnapshot:
    source_size_bytes: int
    source_sha256: str
    textarea_size_bytes: int
    textarea_sha256: str
    slots: Tuple[MicrobtSlotObservation, ...]
    authority: BtminerApiAuthority = field(default_factory=BtminerApiAuthority)

    @property
    def total_chip_count(self) -> int:
        return sum(len(slot.chips) for slot in self.slots)

    @property
    def chip_counts_by_slot(self) -> Tuple[int, ...]:
        return tuple(len(slot.chips) for slot in self.slots)

    def slot_for_exact_id(self, slot_id: int) -> Optional[MicrobtSlotObservation]:
        """Return an exact ID match; never normalize a physical slot."""

        if type(slot_id) is not int:
            return None
        return next((slot for slot in self.slots if slot.slot_id == slot_id), None)


@dataclass(frozen=True)
class MicrobtOverviewIdentity:
    source_size_bytes: int
    source_sha256: str
    model: str
    hardware_info: str
    hardware_info_segments: Tuple[str, ...]
    firmware_version: str
    authority: BtminerApiAuthority = field(default_factory=BtminerApiAuthority)


@dataclass
class _SlotBuilder:
    slot_id: int
    frequency: int
    temperature: Decimal
    step: int
    difficulty: Optional[int] = None
    intervals: Optional[Tuple[int, int, int]] = None
    delays: Optional[Tuple[Decimal, Decimal]] = None
    nonce_values: Optional[Tuple[int, int, int, Decimal, int, int, int]] = None
    chips: list[MicrobtChipObservation] = field(default_factory=list)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _decode_bounded_html(data: bytes) -> str:
    if type(data) is not bytes:
        raise TypeError("btminerapi input must be exact bytes")
    if not data:
        raise BtminerApiParseError("btminerapi page is empty")
    if len(data) > MAX_HTML_BYTES:
        raise BtminerApiParseError("btminerapi page exceeds fixed byte bound")
    if b"\x00" in data:
        raise BtminerApiParseError("btminerapi page contains a NUL byte")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BtminerApiParseError("btminerapi page must be valid UTF-8") from exc


def _bounded_int(raw: str, field_name: str, maximum: int) -> int:
    if not raw.isascii() or not raw.isdigit():
        raise BtminerApiParseError(f"{field_name} must be an unsigned decimal")
    normalized = raw.lstrip("0") or "0"
    ceiling = str(maximum)
    if len(normalized) > len(ceiling) or (len(normalized) == len(ceiling) and normalized > ceiling):
        raise BtminerApiParseError(f"{field_name} exceeds fixed numeric bound")
    return int(normalized, 10)


def _bounded_signed_int(raw: str, field_name: str, maximum_magnitude: int) -> int:
    sign = -1 if raw.startswith("-") else 1
    magnitude = raw[1:] if raw[:1] in {"-", "+"} else raw
    return sign * _bounded_int(magnitude, field_name, maximum_magnitude)


def _bounded_decimal(raw: str, field_name: str) -> Decimal:
    if len(raw) > 64 or re.fullmatch(_DECIMAL, raw) is None:
        raise BtminerApiParseError(f"{field_name} must be a bounded plain decimal")
    try:
        value = Decimal(raw)
    except InvalidOperation as exc:
        raise BtminerApiParseError(f"{field_name} is not a valid decimal") from exc
    if not value.is_finite() or value.copy_abs() > Decimal("1000000000"):
        raise BtminerApiParseError(f"{field_name} exceeds fixed numeric bound")
    return value


class _PageScanner(HTMLParser):
    def __init__(self, page: str) -> None:
        super().__init__(convert_charrefs=False)
        self.page = page
        self.line_offsets = [0]
        self.line_offsets.extend(match.end() for match in re.finditer("\n", page))

    def absolute_offset(self) -> int:
        line, column = self.getpos()
        return self.line_offsets[line - 1] + column


class _SyslogTextareaScanner(_PageScanner):
    def __init__(self, page: str) -> None:
        super().__init__(page)
        self.suppressed_stack: list[str] = []
        self.active_start: Optional[int] = None
        self.captures: list[str] = []
        self.invalid = False

    @staticmethod
    def _ids(attrs: list[tuple[str, Optional[str]]]) -> list[Optional[str]]:
        return [value for name, value in attrs if name.casefold() == "id"]

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag = tag.casefold()
        if self.active_start is not None:
            return
        if self.suppressed_stack:
            if tag in _SUPPRESSED_HTML_CONTAINERS:
                self.suppressed_stack.append(tag)
            return
        if tag != "textarea":
            if tag in _SUPPRESSED_HTML_CONTAINERS:
                self.suppressed_stack.append(tag)
            return
        ids = self._ids(attrs)
        is_syslog = ids == ["syslog"]
        if "syslog" in ids and not is_syslog:
            self.invalid = True
        if is_syslog:
            start_tag = self.get_starttag_text()
            if start_tag is None:
                self.invalid = True
            else:
                self.active_start = self.absolute_offset() + len(start_tag)
        else:
            self.suppressed_stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        tag = tag.casefold()
        if self.active_start is not None:
            return
        if tag == "textarea" and "syslog" in self._ids(attrs):
            self.invalid = True
        if tag in _SUPPRESSED_HTML_CONTAINERS:
            self.suppressed_stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.casefold()
        if self.active_start is not None:
            if tag == "textarea":
                self.captures.append(self.page[self.active_start : self.absolute_offset()])
                self.active_start = None
            return
        if not self.suppressed_stack or self.suppressed_stack[-1] == "plaintext":
            return
        if tag == self.suppressed_stack[-1]:
            self.suppressed_stack.pop()


def _extract_textarea(page: str) -> str:
    scanner = _SyslogTextareaScanner(page)
    scanner.feed(page)
    scanner.close()
    if scanner.invalid or scanner.active_start is not None or len(scanner.captures) != 1:
        raise BtminerApiParseError("expected exactly one syslog textarea element")
    text = scanner.captures[0]
    if len(text.encode("utf-8")) > MAX_TEXTAREA_BYTES:
        raise BtminerApiParseError("syslog textarea exceeds fixed byte bound")
    return text


def _finalize_slot(builder: _SlotBuilder) -> MicrobtSlotObservation:
    if builder.difficulty is None or builder.intervals is None or builder.delays is None:
        raise BtminerApiParseError(f"slot {builder.slot_id} is missing its diff line")
    if builder.nonce_values is None:
        raise BtminerApiParseError(f"slot {builder.slot_id} is missing its nonce line")
    if not builder.chips:
        raise BtminerApiParseError(f"slot {builder.slot_id} has no chip rows")
    if len(builder.chips) > MAX_CHIPS_PER_SLOT:
        raise BtminerApiParseError(f"slot {builder.slot_id} exceeds fixed chip-count bound")
    positions = [chip.board_position for chip in builder.chips]
    if positions != list(range(len(positions))):
        raise BtminerApiParseError(
            f"slot {builder.slot_id} board positions must be contiguous and ordered from zero"
        )
    nonce_valid, nonce_rate, before, submit, errors, crc_errors, repeats = builder.nonce_values
    return MicrobtSlotObservation(
        slot_id=builder.slot_id,
        frequency_observation=builder.frequency,
        temperature_observation=builder.temperature,
        step_observation=builder.step,
        difficulty_observation=builder.difficulty,
        interval_observations=builder.intervals,
        delay_observations=builder.delays,
        nonce_valid_count=nonce_valid,
        nonce_rate_per_second=nonce_rate,
        nonce_before_count=before,
        submit_observation=submit,
        error_count=errors,
        crc_error_count=crc_errors,
        repeat_count=repeats,
        chips=tuple(builder.chips),
    )


def parse_btminerapi_html(data: bytes) -> MicrobtBtminerApiSnapshot:
    """Parse one strict stock LuCI ``btminerapi`` HTML snapshot.

    Unknown non-empty diagnostic lines are refused instead of silently lost.
    Slot IDs and board positions must be unique, ordered, and contiguous as
    observed in the held stock pages. This function has no I/O.
    """

    page = _decode_bounded_html(data)
    textarea = _extract_textarea(page)
    lines = textarea.splitlines()
    if len(lines) > MAX_LINES:
        raise BtminerApiParseError("syslog textarea exceeds fixed line-count bound")

    slots = []
    current = None
    seen_slot_ids = set()
    total_chips = 0
    for line_number, raw_line in enumerate(lines, start=1):
        if len(raw_line.encode("utf-8")) > MAX_LINE_BYTES:
            raise BtminerApiParseError(f"line {line_number} exceeds fixed byte bound")
        line = raw_line.strip()
        if not line:
            continue

        match = _SLOT_RE.fullmatch(line)
        if match is not None:
            if current is not None:
                slots.append(_finalize_slot(current))
            if len(slots) >= MAX_SLOTS:
                raise BtminerApiParseError("snapshot exceeds fixed slot-count bound")
            slot_id = _bounded_int(match.group(1), "slot ID", 255)
            if slot_id in seen_slot_ids:
                raise BtminerApiParseError(f"duplicate slot ID {slot_id}")
            seen_slot_ids.add(slot_id)
            current = _SlotBuilder(
                slot_id=slot_id,
                frequency=_bounded_int(match.group(2), "slot frequency", 100_000),
                temperature=_bounded_decimal(match.group(3), "slot temperature"),
                step=_bounded_int(match.group(4), "slot step", 1_000_000),
            )
            continue

        if current is None:
            raise BtminerApiParseError(f"line {line_number} appears before a slot header")

        match = _DIFF_RE.fullmatch(line)
        if match is not None:
            if current.difficulty is not None or current.chips:
                raise BtminerApiParseError(f"slot {current.slot_id} has a duplicate/late diff line")
            current.difficulty = _bounded_int(match.group(1), "difficulty", 1_000_000)
            current.intervals = tuple(
                _bounded_int(match.group(index), "interval", 1_000_000_000) for index in (2, 3, 4)
            )
            current.delays = (
                _bounded_decimal(match.group(5), "delay 1"),
                _bounded_decimal(match.group(6), "delay 2"),
            )
            continue

        match = _NONCE_RE.fullmatch(line)
        if match is not None:
            if current.difficulty is None:
                raise BtminerApiParseError(f"slot {current.slot_id} nonce line precedes diff")
            if current.nonce_values is not None or current.chips:
                raise BtminerApiParseError(
                    f"slot {current.slot_id} has a duplicate/late nonce line"
                )
            current.nonce_values = (
                _bounded_int(match.group(1), "nonce valid", 10**18),
                _bounded_int(match.group(2), "nonce rate", 10**12),
                _bounded_int(match.group(3), "nonce before", 10**18),
                _bounded_decimal(match.group(4), "submit observation"),
                _bounded_int(match.group(5), "slot errors", 10**18),
                _bounded_int(match.group(6), "slot CRC errors", 10**18),
                _bounded_int(match.group(7), "slot repeats", 10**18),
            )
            continue

        match = _CHIP_RE.fullmatch(line)
        if match is not None:
            if current.nonce_values is None:
                raise BtminerApiParseError(f"slot {current.slot_id} chip row precedes nonce")
            if len(current.chips) >= MAX_CHIPS_PER_SLOT:
                raise BtminerApiParseError(f"slot {current.slot_id} exceeds fixed chip-count bound")
            if total_chips >= MAX_TOTAL_CHIPS:
                raise BtminerApiParseError("snapshot exceeds fixed total-chip bound")
            chip = MicrobtChipObservation(
                board_position=_bounded_int(
                    match.group(1), "board position", MAX_CHIPS_PER_SLOT - 1
                ),
                frequency_observation=_bounded_int(match.group(2), "chip frequency", 100_000),
                raw_vol_observation=_bounded_int(match.group(3), "chip vol", 1_000_000),
                temperature_observation=_bounded_signed_int(
                    match.group(4), "chip temperature", 1_000_000
                ),
                nonce_count=_bounded_int(match.group(5), "chip nonce", 10**18),
                error_count=_bounded_int(match.group(6), "chip errors", 10**18),
                crc_error_count=_bounded_int(match.group(7), "chip CRC errors", 10**18),
                raw_x_numerator=_bounded_int(match.group(8), "chip x numerator", 10**12),
                raw_x_denominator=_bounded_int(match.group(9), "chip x denominator", 10**12),
                repeat_count=_bounded_int(match.group(10), "chip repeats", 10**18),
                raw_percentage_1=_bounded_decimal(match.group(11), "chip percentage 1"),
                raw_percentage_2=_bounded_decimal(match.group(12), "chip percentage 2"),
            )
            current.chips.append(chip)
            total_chips += 1
            continue

        raise BtminerApiParseError(f"unrecognized diagnostic line {line_number}: {line!r}")

    if current is not None:
        slots.append(_finalize_slot(current))
    if not slots:
        raise BtminerApiParseError("snapshot contains no slots")
    if [slot.slot_id for slot in slots] != list(range(len(slots))):
        raise BtminerApiParseError("slot IDs must be contiguous and ordered from zero")

    textarea_bytes = textarea.encode("utf-8")
    return MicrobtBtminerApiSnapshot(
        source_size_bytes=len(data),
        source_sha256=_sha256(data),
        textarea_size_bytes=len(textarea_bytes),
        textarea_sha256=_sha256(textarea_bytes),
        slots=tuple(slots),
    )


class _OverviewTableScanner(_PageScanner):
    def __init__(self, page: str) -> None:
        super().__init__(page)
        self.suppressed_stack: list[str] = []
        self.table_depth = 0
        self.row: Optional[list[tuple[str, bool]]] = None
        self.row_table_depth: Optional[int] = None
        self.cell_parts: Optional[list[str]] = None
        self.cell_nested = False
        self.rows: list[tuple[tuple[str, bool], ...]] = []

    def handle_starttag(self, tag: str, _attrs: list[tuple[str, Optional[str]]]) -> None:
        tag = tag.casefold()
        if self.cell_parts is not None:
            self.cell_nested = True
        if self.suppressed_stack:
            if tag in _SUPPRESSED_HTML_CONTAINERS:
                self.suppressed_stack.append(tag)
            return
        if tag in _SUPPRESSED_HTML_CONTAINERS:
            self.suppressed_stack.append(tag)
            return
        if tag == "table":
            self.table_depth += 1
        elif tag == "tr" and self.table_depth > 0 and self.row is None:
            self.row = []
            self.row_table_depth = self.table_depth
        elif tag == "td" and self.row is not None and self.cell_parts is None:
            self.cell_parts = []
            self.cell_nested = False

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        if tag.casefold() in _SUPPRESSED_HTML_CONTAINERS:
            self.suppressed_stack.append(tag.casefold())
            return
        super().handle_startendtag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.casefold()
        if self.suppressed_stack:
            if self.suppressed_stack[-1] != "plaintext" and tag == self.suppressed_stack[-1]:
                self.suppressed_stack.pop()
            return
        if tag == "td" and self.row is not None and self.cell_parts is not None:
            self.row.append(("".join(self.cell_parts), self.cell_nested))
            self.cell_parts = None
            self.cell_nested = False
        elif tag == "tr" and self.row is not None:
            if self.row_table_depth == self.table_depth:
                self.rows.append(tuple(self.row))
            self.row = None
            self.row_table_depth = None
            self.cell_parts = None
            self.cell_nested = False
        elif tag == "table" and self.table_depth > 0:
            self.table_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self.suppressed_stack and self.cell_parts is not None:
            self.cell_parts.append(data)

    def handle_entityref(self, name: str) -> None:
        if not self.suppressed_stack and self.cell_parts is not None:
            self.cell_parts.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if not self.suppressed_stack and self.cell_parts is not None:
            self.cell_parts.append(f"&#{name};")

    def handle_comment(self, _data: str) -> None:
        if self.cell_parts is not None:
            self.cell_nested = True


def _normalize_identity_value(raw: str, label: str, nested: bool) -> str:
    if nested:
        raise BtminerApiParseError(f"overview {label!r} contains nested markup")
    value = html.unescape(raw).strip()
    if (
        "<" in value
        or ">" in value
        or any(unicodedata.category(character) in {"Cc", "Cf"} for character in value)
    ):
        raise BtminerApiParseError(f"overview {label!r} contains markup or control characters")
    if not value:
        raise BtminerApiParseError(f"overview {label!r} is empty")
    if len(value.encode("utf-8")) > MAX_IDENTITY_VALUE_BYTES:
        raise BtminerApiParseError(f"overview {label!r} exceeds fixed byte bound")
    return value


def _extract_overview_values(page: str) -> tuple[str, str, str]:
    scanner = _OverviewTableScanner(page)
    scanner.feed(page)
    scanner.close()
    labels = ("Model", "Hardware Info", "Firmware Version")
    observed: dict[str, list[tuple[str, bool]]] = {label: [] for label in labels}
    for row in scanner.rows:
        if not row:
            continue
        row_label = html.unescape(row[0][0]).strip()
        for label in labels:
            if row_label.casefold() == label.casefold():
                if len(row) != 2 or row[0][1]:
                    raise BtminerApiParseError(f"overview {label!r} row is malformed")
                observed[label].append(row[1])
    values = []
    for label in labels:
        if len(observed[label]) != 1:
            raise BtminerApiParseError(f"expected exactly one overview {label!r} value")
        raw, nested = observed[label][0]
        values.append(_normalize_identity_value(raw, label, nested))
    return values[0], values[1], values[2]


def parse_overview_identity_html(data: bytes) -> MicrobtOverviewIdentity:
    """Parse the three exact identity labels from a caller-supplied page."""

    page = _decode_bounded_html(data)
    model, hardware_info, firmware_version = _extract_overview_values(page)
    segments = tuple(hardware_info.split("."))
    if not segments or any(not segment for segment in segments):
        raise BtminerApiParseError("hardware info contains an empty dot-separated segment")
    return MicrobtOverviewIdentity(
        source_size_bytes=len(data),
        source_sha256=_sha256(data),
        model=model,
        hardware_info=hardware_info,
        hardware_info_segments=segments,
        firmware_version=firmware_version,
    )


__all__ = [
    "BtminerApiAuthority",
    "BtminerApiParseError",
    "MAX_CHIPS_PER_SLOT",
    "MAX_HTML_BYTES",
    "MAX_LINES",
    "MAX_LINE_BYTES",
    "MAX_SLOTS",
    "MAX_TEXTAREA_BYTES",
    "MAX_TOTAL_CHIPS",
    "MicrobtBtminerApiSnapshot",
    "MicrobtChipObservation",
    "MicrobtOverviewIdentity",
    "MicrobtSlotObservation",
    "parse_btminerapi_html",
    "parse_overview_identity_html",
]
