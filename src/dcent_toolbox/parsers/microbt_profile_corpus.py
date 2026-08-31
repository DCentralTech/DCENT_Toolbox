# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Lossless, bounded parsing for a caller-supplied MicroBT config tree.

This module does not open a partition, file, device, socket, or process.  It
accepts an already-extracted ``/etc/config`` mapping of POSIX member paths to
immutable bytes or explicit symlink records.  All members receive provenance;
only the four recognized profile families are parsed.  Parsed values are
evidence observations only:
they never select a miner profile or authorize UART, GPIO, PSU, voltage,
thermal, factory, EEPROM, update, or mining behavior.

Corpus-specific counts and values intentionally do not live here.  The held
H616/KF facts remain owned by :mod:`dcent_toolbox.core.microbt_kf_profile_evidence`
and are reconciled by tests against this generic parser.
"""

from __future__ import annotations

import hashlib
import posixpath
import shlex
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional, Tuple, Union


MAX_MEMBERS = 1_024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024
MAX_PATH_BYTES = 512
MAX_ARTIFACT_PATH_BYTES = 4 * 1024
MAX_ARTIFACT_CONTAINER_BYTES = 128
MAX_ARTIFACT_VERSION_BYTES = 256
MAX_LINE_BYTES = 4 * 1024
MAX_LINES = 1_024
MAX_SECTIONS = 64
MAX_FIELDS = 768
MAX_LINK_DEPTH = 8
MAX_BOARD_SLOTS = 256
MAX_CHIPS_PER_BOARD = 65_536
MAX_CHIP_COLUMNS = 4_096


class ProfileCorpusError(ValueError):
    """Raised when an input is malformed, ambiguous, or outside fixed bounds."""


class ProfileFamily(str, Enum):
    MINER = "miner"
    POWER = "power"
    PSU = "psu"
    PLATFORM = "platform"
    OPAQUE = "opaque"


class ProfileGrammar(str, Enum):
    UCI = "uci"
    INI = "ini"


class MemberKind(str, Enum):
    FILE = "file"
    SYMLINK = "symlink"


@dataclass(frozen=True)
class ArtifactReceipt:
    """Caller-supplied parent identity; this pure parser does not verify it."""

    path: str
    size: int
    sha256: str
    container_format: str
    firmware_version: str
    caller_supplied: bool = field(default=True, init=False)
    verified_by_parser: bool = field(default=False, init=False)


@dataclass(frozen=True)
class SymlinkMember:
    """An exact relative link target recovered by the caller's extractor."""

    target: str


MemberInput = Union[bytes, SymlinkMember]


@dataclass(frozen=True)
class ProfileCorpusAuthority:
    runtime_profile_selection_authorized: bool = field(default=False, init=False)
    uart_transmit_authorized: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)
    filesystem_io_authorized: bool = field(default=False, init=False)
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


@dataclass(frozen=True)
class MemberReceipt:
    inner_path: str
    family: ProfileFamily
    kind: MemberKind
    member_size: int
    member_sha256: str
    link_target: Optional[str]
    link_chain: Tuple[str, ...]
    resolved_path: str
    resolved_size: int
    resolved_sha256: str


@dataclass(frozen=True)
class ParsedOption:
    key: str
    value: str
    raw_value: str
    raw_line: str
    line_number: int


@dataclass(frozen=True)
class ParsedSection:
    name: str
    section_type: Optional[str]
    occurrence: int
    line_number: int
    raw_header: str
    options: Tuple[ParsedOption, ...]


@dataclass(frozen=True)
class MinerTopology:
    board_count: Optional[int]
    uniform_chip_count: Optional[int]
    per_slot_chip_counts: Tuple[int, ...]
    chip_column_count: Optional[int]

    @property
    def shape(self) -> str:
        if self.per_slot_chip_counts:
            return "per_slot"
        if self.uniform_chip_count is not None:
            return "uniform"
        return "unobserved"


@dataclass(frozen=True)
class ParsedProfile:
    receipt: MemberReceipt
    grammar: ProfileGrammar
    raw_bytes: bytes
    sections: Tuple[ParsedSection, ...]
    miner_type: Optional[str]
    topology: Optional[MinerTopology]

    @property
    def inner_path(self) -> str:
        return self.receipt.inner_path

    @property
    def family(self) -> ProfileFamily:
        return self.receipt.family

    def option_values(
        self,
        key: str,
        *,
        section_name: Optional[str] = None,
        section_type: Optional[str] = None,
    ) -> Tuple[str, ...]:
        """Return every matching value in original section/field order."""

        if type(key) is not str:
            return ()
        values = []
        for section in self.sections:
            if section_name is not None and section.name != section_name:
                continue
            if section_type is not None and section.section_type != section_type:
                continue
            values.extend(option.value for option in section.options if option.key == key)
        return tuple(values)


@dataclass(frozen=True)
class ProfileCorpusCensus:
    member_count: int
    opaque_member_count: int
    profile_count: int
    regular_file_count: int
    symlink_count: int
    profile_regular_file_count: int
    profile_symlink_count: int
    miner_profile_count: int
    power_profile_count: int
    psu_profile_count: int
    platform_profile_count: int


@dataclass(frozen=True)
class MicrobtProfileCorpus:
    artifact: ArtifactReceipt
    members: Tuple[MemberReceipt, ...]
    profiles: Tuple[ParsedProfile, ...]
    census: ProfileCorpusCensus
    config_manifest_sha256: str
    profile_manifest_sha256: str
    authority: ProfileCorpusAuthority = field(default_factory=ProfileCorpusAuthority)

    def profile_for_exact_path(self, inner_path: str) -> Optional[ParsedProfile]:
        """Return an exact member-path match; never normalize or guess an alias."""

        if type(inner_path) is not str:
            return None
        return next((item for item in self.profiles if item.inner_path == inner_path), None)

    def profiles_for_miner_type(self, miner_type: str) -> Tuple[ParsedProfile, ...]:
        """Return zero, one, or many exact miner-type matches without collapsing them."""

        if type(miner_type) is not str:
            return ()
        return tuple(item for item in self.profiles if item.miner_type == miner_type)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validate_bounded_receipt_text(
    value: object,
    *,
    field_name: str,
    max_bytes: int,
    allow_empty: bool,
) -> None:
    if type(value) is not str:
        raise ProfileCorpusError(f"{field_name} must be an exact string")
    if not allow_empty and not value:
        raise ProfileCorpusError(f"{field_name} must be non-empty")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ProfileCorpusError(f"{field_name} must be valid UTF-8 text") from exc
    if len(encoded) > max_bytes:
        raise ProfileCorpusError(f"{field_name} exceeds fixed byte bound")


def _validate_artifact(artifact: ArtifactReceipt) -> None:
    if not isinstance(artifact, ArtifactReceipt):
        raise TypeError("artifact must be an ArtifactReceipt")
    _validate_bounded_receipt_text(
        artifact.path,
        field_name="artifact path",
        max_bytes=MAX_ARTIFACT_PATH_BYTES,
        allow_empty=False,
    )
    if type(artifact.size) is not int or artifact.size < 0:
        raise ProfileCorpusError("artifact size must be a non-negative exact integer")
    if (
        type(artifact.sha256) is not str
        or len(artifact.sha256) != 64
        or any(character not in "0123456789abcdef" for character in artifact.sha256)
    ):
        raise ProfileCorpusError("artifact SHA-256 must be 64 lowercase hexadecimal characters")
    _validate_bounded_receipt_text(
        artifact.container_format,
        field_name="artifact container format",
        max_bytes=MAX_ARTIFACT_CONTAINER_BYTES,
        allow_empty=False,
    )
    _validate_bounded_receipt_text(
        artifact.firmware_version,
        field_name="artifact firmware version",
        max_bytes=MAX_ARTIFACT_VERSION_BYTES,
        allow_empty=True,
    )


def _validate_member_path(path: str) -> str:
    if type(path) is not str or not path:
        raise ProfileCorpusError("member path must be a non-empty exact string")
    try:
        encoded = path.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ProfileCorpusError("member path must be ASCII") from exc
    if len(encoded) > MAX_PATH_BYTES:
        raise ProfileCorpusError("member path exceeds fixed length bound")
    if path.startswith("/") or "\\" in path or "\x00" in path:
        raise ProfileCorpusError("member path must be a relative POSIX path")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise ProfileCorpusError("member path contains an unsafe component")
    if posixpath.normpath(path) != path:
        raise ProfileCorpusError("member path is not canonical")
    return path


def _classify_profile_path(path: str) -> Tuple[ProfileFamily, ProfileGrammar]:
    if path.startswith("etc/config/btminer.default.") and "/" not in path[11:]:
        return ProfileFamily.MINER, ProfileGrammar.UCI
    if path.startswith("etc/config/powers.default.") and "/" not in path[11:]:
        return ProfileFamily.POWER, ProfileGrammar.INI
    if path.startswith("etc/config/psu/") and "/" not in path[len("etc/config/psu/") :]:
        return ProfileFamily.PSU, ProfileGrammar.INI
    if path.startswith("etc/config/platform/") and "/" not in path[len("etc/config/platform/") :]:
        return ProfileFamily.PLATFORM, ProfileGrammar.INI
    raise ProfileCorpusError(f"member is outside the four admitted profile families: {path}")


def _classify_config_member_path(
    path: str,
) -> Tuple[ProfileFamily, Optional[ProfileGrammar]]:
    if not path.startswith("etc/config/") or path == "etc/config/":
        raise ProfileCorpusError(f"member is outside the admitted /etc/config tree: {path}")
    try:
        family, grammar = _classify_profile_path(path)
    except ProfileCorpusError:
        return ProfileFamily.OPAQUE, None
    return family, grammar


def is_profile_member_path(path: object) -> bool:
    """Return whether *path* belongs to one of the four supported profile families."""

    if type(path) is not str:
        return False
    try:
        _validate_member_path(path)
        _classify_profile_path(path)
    except ProfileCorpusError:
        return False
    return True


def _resolve_link_target(link_path: str, target: str) -> str:
    if type(target) is not str or not target:
        raise ProfileCorpusError(f"{link_path}: link target must be a non-empty exact string")
    try:
        target_bytes = target.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ProfileCorpusError(f"{link_path}: link target must be ASCII") from exc
    if len(target_bytes) > MAX_PATH_BYTES:
        raise ProfileCorpusError(f"{link_path}: link target exceeds fixed length bound")
    if target.startswith("/") or "\\" in target or "\x00" in target:
        raise ProfileCorpusError(f"{link_path}: link target must be relative POSIX text")
    target_parts = target.split("/")
    if any(part in {"", ".", ".."} for part in target_parts):
        raise ProfileCorpusError(f"{link_path}: link target contains an unsafe component")
    parent = posixpath.dirname(link_path)
    resolved = posixpath.join(parent, target) if parent else target
    return _validate_member_path(resolved)


def _bounded_lines(data: bytes, path: str) -> Tuple[str, ...]:
    if len(data) > MAX_MEMBER_BYTES:
        raise ProfileCorpusError(f"{path}: member exceeds fixed byte bound")
    if b"\x00" in data:
        raise ProfileCorpusError(f"{path}: NUL byte is not valid profile text")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProfileCorpusError(f"{path}: profile text must be ASCII") from exc
    lines = tuple(text.splitlines())
    if len(lines) > MAX_LINES:
        raise ProfileCorpusError(f"{path}: member exceeds fixed line-count bound")
    for line_number, line in enumerate(lines, start=1):
        if len(line.encode("ascii")) > MAX_LINE_BYTES:
            raise ProfileCorpusError(f"{path}:{line_number}: line exceeds fixed byte bound")
    return lines


def _unquote_ini_value(raw_value: str) -> str:
    if len(raw_value) >= 2 and raw_value[0] == raw_value[-1] and raw_value[0] in {"'", '"'}:
        return raw_value[1:-1]
    return raw_value


def _build_sections(
    raw_sections: list,
    path: str,
) -> Tuple[ParsedSection, ...]:
    if len(raw_sections) > MAX_SECTIONS:
        raise ProfileCorpusError(f"{path}: member exceeds fixed section-count bound")
    total_fields = sum(len(section[5]) for section in raw_sections)
    if total_fields > MAX_FIELDS:
        raise ProfileCorpusError(f"{path}: member exceeds fixed field-count bound")
    return tuple(
        ParsedSection(
            name=section[0],
            section_type=section[1],
            occurrence=section[2],
            line_number=section[3],
            raw_header=section[4],
            options=tuple(section[5]),
        )
        for section in raw_sections
    )


def _parse_uci(data: bytes, path: str) -> Tuple[ParsedSection, ...]:
    raw_sections = []
    section_occurrences = {}
    current = None
    for line_number, raw_line in enumerate(_bounded_lines(data, path), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            tokens = shlex.split(stripped, comments=True, posix=True)
        except ValueError as exc:
            raise ProfileCorpusError(f"{path}:{line_number}: malformed UCI quoting") from exc
        if not tokens:
            continue
        if tokens[0] == "config":
            if len(tokens) not in {2, 3}:
                raise ProfileCorpusError(f"{path}:{line_number}: malformed UCI config directive")
            section_type = tokens[1]
            name = tokens[2] if len(tokens) == 3 else ""
            identity = (section_type, name)
            occurrence = section_occurrences.get(identity, 0)
            section_occurrences[identity] = occurrence + 1
            current = [name, section_type, occurrence, line_number, raw_line, []]
            raw_sections.append(current)
            if len(raw_sections) > MAX_SECTIONS:
                raise ProfileCorpusError(f"{path}: member exceeds fixed section-count bound")
            continue
        if tokens[0] != "option" or len(tokens) != 3 or current is None:
            raise ProfileCorpusError(f"{path}:{line_number}: malformed UCI option directive")
        current[5].append(
            ParsedOption(
                key=tokens[1],
                value=tokens[2],
                raw_value=stripped.split(None, 2)[2],
                raw_line=raw_line,
                line_number=line_number,
            )
        )
        if sum(len(section[5]) for section in raw_sections) > MAX_FIELDS:
            raise ProfileCorpusError(f"{path}: member exceeds fixed field-count bound")
    if not raw_sections:
        raise ProfileCorpusError(f"{path}: profile contains no UCI section")
    return _build_sections(raw_sections, path)


def _parse_ini(data: bytes, path: str) -> Tuple[ParsedSection, ...]:
    raw_sections = []
    section_occurrences = {}
    current = None
    for line_number, raw_line in enumerate(_bounded_lines(data, path), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("["):
            if not stripped.endswith("]") or stripped.count("[") != 1 or stripped.count("]") != 1:
                raise ProfileCorpusError(f"{path}:{line_number}: malformed INI section")
            name = stripped[1:-1].strip()
            if not name:
                raise ProfileCorpusError(f"{path}:{line_number}: empty INI section")
            occurrence = section_occurrences.get(name, 0)
            section_occurrences[name] = occurrence + 1
            current = [name, None, occurrence, line_number, raw_line, []]
            raw_sections.append(current)
            if len(raw_sections) > MAX_SECTIONS:
                raise ProfileCorpusError(f"{path}: member exceeds fixed section-count bound")
            continue
        if current is None or "=" not in stripped:
            raise ProfileCorpusError(f"{path}:{line_number}: option appears outside an INI section")
        key, raw_value = stripped.split("=", 1)
        key = key.strip()
        raw_value = raw_value.strip()
        if not key:
            raise ProfileCorpusError(f"{path}:{line_number}: empty INI option key")
        current[5].append(
            ParsedOption(
                key=key,
                value=_unquote_ini_value(raw_value),
                raw_value=raw_value,
                raw_line=raw_line,
                line_number=line_number,
            )
        )
        if sum(len(section[5]) for section in raw_sections) > MAX_FIELDS:
            raise ProfileCorpusError(f"{path}: member exceeds fixed field-count bound")
    if not raw_sections:
        raise ProfileCorpusError(f"{path}: profile contains no INI section")
    return _build_sections(raw_sections, path)


def _single_option(
    sections: Tuple[ParsedSection, ...],
    key: str,
    *,
    section_type: Optional[str] = None,
) -> Optional[str]:
    values = [
        option.value
        for section in sections
        if section_type is None or section.section_type == section_type
        for option in section.options
        if option.key == key
    ]
    if not values:
        return None
    if len(set(values)) != 1:
        raise ProfileCorpusError(f"conflicting {key} observations within one miner profile")
    return values[0]


def _optional_bounded_nonnegative_int(
    value: Optional[str],
    field_name: str,
    maximum: int,
) -> Optional[int]:
    if value is None:
        return None
    if not value.isascii() or not value.isdigit():
        raise ProfileCorpusError(f"{field_name} must be an unsigned decimal observation")
    normalized = value.lstrip("0") or "0"
    maximum_text = str(maximum)
    if len(normalized) > len(maximum_text) or (
        len(normalized) == len(maximum_text) and normalized > maximum_text
    ):
        raise ProfileCorpusError(f"{field_name} exceeds fixed numeric bound {maximum}")
    return int(normalized, 10)


def _miner_identity_and_topology(
    sections: Tuple[ParsedSection, ...],
) -> Tuple[Optional[str], MinerTopology]:
    miner_type = _single_option(sections, "miner_type", section_type="btminer")
    board_count = _optional_bounded_nonnegative_int(
        _single_option(sections, "board_num", section_type="btminer"),
        "board_num",
        MAX_BOARD_SLOTS,
    )
    chip_count = _optional_bounded_nonnegative_int(
        _single_option(sections, "chip_num", section_type="btminer"),
        "chip_num",
        MAX_CHIPS_PER_BOARD,
    )
    chip_columns = _optional_bounded_nonnegative_int(
        _single_option(sections, "chip_column_num", section_type="btminer"),
        "chip_column_num",
        MAX_CHIP_COLUMNS,
    )
    slot_values = {}
    for section in sections:
        if section.section_type != "btminer":
            continue
        for option in section.options:
            if not option.key.startswith("chip_num") or option.key == "chip_num":
                continue
            suffix = option.key[len("chip_num") :]
            if not suffix.isdigit():
                continue
            slot = _optional_bounded_nonnegative_int(
                suffix,
                f"{option.key} slot index",
                MAX_BOARD_SLOTS - 1,
            )
            if slot is None:
                raise ProfileCorpusError(f"{option.key}: missing slot index")
            value = _optional_bounded_nonnegative_int(
                option.value,
                option.key,
                MAX_CHIPS_PER_BOARD,
            )
            if slot in slot_values and slot_values[slot] != value:
                raise ProfileCorpusError(f"conflicting {option.key} observations")
            slot_values[slot] = value
    if chip_count is not None and slot_values:
        raise ProfileCorpusError("miner profile mixes uniform and per-slot chip counts")
    per_slot = ()
    if slot_values:
        expected_slots = list(range(max(slot_values) + 1))
        if sorted(slot_values) != expected_slots:
            raise ProfileCorpusError("per-slot chip counts are not contiguous from slot zero")
        per_slot = tuple(slot_values[index] for index in expected_slots)
        if board_count is not None and len(per_slot) != board_count:
            raise ProfileCorpusError("per-slot chip-count cardinality disagrees with board_num")
    return miner_type, MinerTopology(
        board_count=board_count,
        uniform_chip_count=chip_count,
        per_slot_chip_counts=per_slot,
        chip_column_count=chip_columns,
    )


def _manifest_sha256(receipts: Tuple[MemberReceipt, ...]) -> str:
    digest = hashlib.sha256()
    for receipt in receipts:
        fields = (
            receipt.inner_path,
            receipt.family.value,
            receipt.kind.value,
            str(receipt.member_size),
            receipt.member_sha256,
            receipt.link_target or "",
            "\x1f".join(receipt.link_chain),
            receipt.resolved_path,
            str(receipt.resolved_size),
            receipt.resolved_sha256,
        )
        digest.update("\x1e".join(fields).encode("ascii"))
        digest.update(b"\x00")
    return digest.hexdigest()


def parse_profile_corpus(
    members: Mapping[str, MemberInput],
    *,
    artifact: ArtifactReceipt,
) -> MicrobtProfileCorpus:
    """Receipt a bounded config-member map and parse profiles without I/O."""

    _validate_artifact(artifact)
    if not isinstance(members, Mapping):
        raise TypeError("members must be a mapping")
    raw_items = []
    for item in members.items():
        raw_items.append(item)
        if len(raw_items) > MAX_MEMBERS:
            raise ProfileCorpusError("profile corpus exceeds fixed member-count bound")
    if not raw_items:
        raise ProfileCorpusError("profile corpus must contain at least one member")

    normalized = {}
    families = {}
    grammars = {}
    total_bytes = 0
    for path, member in raw_items:
        canonical = _validate_member_path(path)
        family, grammar = _classify_config_member_path(canonical)
        if canonical in normalized:
            raise ProfileCorpusError(f"duplicate canonical member path: {canonical}")
        if type(member) is bytes:
            payload_size = len(member)
            if payload_size > MAX_MEMBER_BYTES:
                raise ProfileCorpusError(f"{canonical}: member exceeds fixed byte bound")
        elif isinstance(member, SymlinkMember):
            if type(member.target) is not str:
                raise ProfileCorpusError(f"{canonical}: link target must be an exact string")
            try:
                payload_size = len(member.target.encode("ascii"))
            except UnicodeEncodeError as exc:
                raise ProfileCorpusError(f"{canonical}: link target must be ASCII") from exc
            if payload_size > MAX_PATH_BYTES:
                raise ProfileCorpusError(f"{canonical}: link target exceeds fixed length bound")
        else:
            raise TypeError(f"{canonical}: member must be exact bytes or SymlinkMember")
        total_bytes += payload_size
        if total_bytes > MAX_TOTAL_BYTES:
            raise ProfileCorpusError("profile corpus exceeds fixed total-byte bound")
        normalized[canonical] = member
        families[canonical] = family
        grammars[canonical] = grammar

    def resolve(path: str) -> Tuple[str, bytes, Tuple[str, ...]]:
        current = path
        chain = []
        seen = set()
        while isinstance(normalized[current], SymlinkMember):
            if current in seen:
                raise ProfileCorpusError(f"{path}: symlink cycle detected")
            seen.add(current)
            if len(chain) >= MAX_LINK_DEPTH:
                raise ProfileCorpusError(f"{path}: symlink depth exceeds fixed bound")
            chain.append(current)
            link = normalized[current]
            target_path = _resolve_link_target(current, link.target)
            if target_path not in normalized:
                raise ProfileCorpusError(f"{current}: symlink target is absent from member map")
            if (
                families[path] is not ProfileFamily.OPAQUE
                and families[target_path] is not families[path]
            ):
                raise ProfileCorpusError(f"{current}: symlink crosses profile-family boundary")
            current = target_path
        payload = normalized[current]
        if type(payload) is not bytes:
            raise ProfileCorpusError(f"{path}: symlink did not resolve to regular bytes")
        return current, payload, tuple(chain)

    receipts = []
    profiles = []
    for path in sorted(normalized):
        member = normalized[path]
        resolved_path, payload, link_chain = resolve(path)
        if type(member) is bytes:
            kind = MemberKind.FILE
            member_bytes = member
            link_target = None
        else:
            kind = MemberKind.SYMLINK
            member_bytes = member.target.encode("ascii")
            link_target = member.target
        receipt = MemberReceipt(
            inner_path=path,
            family=families[path],
            kind=kind,
            member_size=len(member_bytes),
            member_sha256=_sha256(member_bytes),
            link_target=link_target,
            link_chain=link_chain,
            resolved_path=resolved_path,
            resolved_size=len(payload),
            resolved_sha256=_sha256(payload),
        )
        receipts.append(receipt)
        if families[path] is ProfileFamily.OPAQUE:
            continue
        grammar = grammars[path]
        if grammar is None:
            raise ProfileCorpusError(f"{path}: recognized profile has no grammar")
        sections = (
            _parse_uci(payload, path)
            if grammar is ProfileGrammar.UCI
            else _parse_ini(payload, path)
        )
        miner_type = None
        topology = None
        if families[path] is ProfileFamily.MINER:
            miner_type, topology = _miner_identity_and_topology(sections)
        profiles.append(
            ParsedProfile(
                receipt=receipt,
                grammar=grammar,
                raw_bytes=payload,
                sections=sections,
                miner_type=miner_type,
                topology=topology,
            )
        )

    frozen_receipts = tuple(receipts)
    frozen_profiles = tuple(profiles)
    family_counts = {
        family: sum(profile.family is family for profile in frozen_profiles)
        for family in ProfileFamily
        if family is not ProfileFamily.OPAQUE
    }
    census = ProfileCorpusCensus(
        member_count=len(frozen_receipts),
        opaque_member_count=sum(
            receipt.family is ProfileFamily.OPAQUE for receipt in frozen_receipts
        ),
        profile_count=len(frozen_profiles),
        regular_file_count=sum(receipt.kind is MemberKind.FILE for receipt in frozen_receipts),
        symlink_count=sum(receipt.kind is MemberKind.SYMLINK for receipt in frozen_receipts),
        profile_regular_file_count=sum(
            profile.receipt.kind is MemberKind.FILE for profile in frozen_profiles
        ),
        profile_symlink_count=sum(
            profile.receipt.kind is MemberKind.SYMLINK for profile in frozen_profiles
        ),
        miner_profile_count=family_counts[ProfileFamily.MINER],
        power_profile_count=family_counts[ProfileFamily.POWER],
        psu_profile_count=family_counts[ProfileFamily.PSU],
        platform_profile_count=family_counts[ProfileFamily.PLATFORM],
    )
    return MicrobtProfileCorpus(
        artifact=artifact,
        members=frozen_receipts,
        profiles=frozen_profiles,
        census=census,
        config_manifest_sha256=_manifest_sha256(frozen_receipts),
        profile_manifest_sha256=_manifest_sha256(
            tuple(profile.receipt for profile in frozen_profiles)
        ),
    )
