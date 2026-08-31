# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Denied-action inspection of literal MicroBT factory-profile metadata.

The caller must first select one exact :class:`ParsedProfile` by its member
path.  This module preserves active, commented, and absent UCI option states
from ``factory_test`` sections without assigning units, defaults, pass/fail
meaning, or executable behavior to any value.

No file, device, process, or network I/O exists here.  The fixed input bounds
and UCI grammar are re-verified through ``microbt_profile_corpus`` before any
inspection result is returned.
"""

from __future__ import annotations

import hashlib
import shlex
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Tuple

from dcent_toolbox.parsers.microbt_profile_corpus import (
    ArtifactReceipt,
    MemberKind,
    MicrobtProfileCorpus,
    ParsedProfile,
    ProfileFamily,
    ProfileGrammar,
    is_profile_member_path,
    parse_profile_corpus,
)


class FactoryProfileInspectionError(ValueError):
    """Raised when source identity or preserved parser provenance is invalid."""


class FactoryOptionState(str, Enum):
    ACTIVE = "active"
    COMMENTED = "commented"


class FactoryFieldPresence(str, Enum):
    ACTIVE = "active"
    COMMENTED = "commented"
    ACTIVE_AND_COMMENTED = "active_and_commented"
    ABSENT = "absent"


@dataclass(frozen=True)
class FactoryInspectionAuthority:
    runtime_profile_selection_authorized: bool = field(default=False, init=False)
    factory_execution_authorized: bool = field(default=False, init=False)
    diagnostic_execution_authorized: bool = field(default=False, init=False)
    pass_fail_authorized: bool = field(default=False, init=False)
    health_scoring_authorized: bool = field(default=False, init=False)
    uart_receive_authorized: bool = field(default=False, init=False)
    uart_transmit_authorized: bool = field(default=False, init=False)
    device_io_authorized: bool = field(default=False, init=False)
    filesystem_io_authorized: bool = field(default=False, init=False)
    gpio_read_authorized: bool = field(default=False, init=False)
    gpio_mutation_authorized: bool = field(default=False, init=False)
    psu_protocol_authorized: bool = field(default=False, init=False)
    power_control_authorized: bool = field(default=False, init=False)
    voltage_control_authorized: bool = field(default=False, init=False)
    fan_control_authorized: bool = field(default=False, init=False)
    thermal_control_authorized: bool = field(default=False, init=False)
    eeprom_device_access_authorized: bool = field(default=False, init=False)
    firmware_update_authorized: bool = field(default=False, init=False)
    mining_authorized: bool = field(default=False, init=False)


@dataclass(frozen=True)
class FactoryRawLine:
    line_number: int
    raw_line: str


@dataclass(frozen=True)
class FactoryOptionObservation:
    key: str
    value: str
    raw_value: str
    raw_line: str
    line_number: int
    state: FactoryOptionState


@dataclass(frozen=True)
class FactorySectionInspection:
    name: str
    occurrence: int
    line_number: int
    raw_header: str
    raw_lines: Tuple[FactoryRawLine, ...]
    active_options: Tuple[FactoryOptionObservation, ...]
    commented_options: Tuple[FactoryOptionObservation, ...]


@dataclass(frozen=True)
class FactoryFieldObservation:
    key: str
    presence: FactoryFieldPresence
    active_options: Tuple[FactoryOptionObservation, ...]
    commented_options: Tuple[FactoryOptionObservation, ...]
    units_inferred: bool = field(default=False, init=False)
    default_inferred: bool = field(default=False, init=False)
    pass_fail_semantics_inferred: bool = field(default=False, init=False)


@dataclass(frozen=True)
class FactoryProfileInspection:
    parent_artifact_receipt: ArtifactReceipt
    source_config_manifest_sha256: str
    source_profile_manifest_sha256: str
    source_inner_path: str
    source_member_kind: MemberKind
    source_member_size: int
    source_member_sha256: str
    source_resolved_path: str
    source_resolved_size: int
    source_resolved_sha256: str
    source_raw_bytes: bytes
    source_raw_bytes_sha256: str
    source_miner_type_observation: Optional[str]
    factory_sections: Tuple[FactorySectionInspection, ...]
    authority: FactoryInspectionAuthority = field(
        default_factory=FactoryInspectionAuthority,
        init=False,
    )
    units_inferred: bool = field(default=False, init=False)
    defaults_inferred: bool = field(default=False, init=False)
    pass_fail_semantics_inferred: bool = field(default=False, init=False)
    executable_steps_recovered: bool = field(default=False, init=False)

    @property
    def has_factory_section(self) -> bool:
        return bool(self.factory_sections)

    @property
    def observed_fields(self) -> Tuple[FactoryFieldObservation, ...]:
        """Return observed keys in first source-line order without collapsing duplicates."""

        ordered = sorted(
            (
                option
                for section in self.factory_sections
                for option in section.active_options + section.commented_options
            ),
            key=lambda option: option.line_number,
        )
        seen = set()
        fields = []
        for option in ordered:
            if option.key in seen:
                continue
            seen.add(option.key)
            fields.append(self.field(option.key))
        return tuple(fields)

    def field(self, key: str) -> FactoryFieldObservation:
        """Inspect one literal key; an unobserved exact key is explicitly absent."""

        _validate_query_key(key)
        active = tuple(
            option
            for section in self.factory_sections
            for option in section.active_options
            if option.key == key
        )
        commented = tuple(
            option
            for section in self.factory_sections
            for option in section.commented_options
            if option.key == key
        )
        if active and commented:
            presence = FactoryFieldPresence.ACTIVE_AND_COMMENTED
        elif active:
            presence = FactoryFieldPresence.ACTIVE
        elif commented:
            presence = FactoryFieldPresence.COMMENTED
        else:
            presence = FactoryFieldPresence.ABSENT
        return FactoryFieldObservation(
            key=key,
            presence=presence,
            active_options=active,
            commented_options=commented,
        )


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _receipt_manifest_sha256(receipts: tuple) -> str:
    digest = hashlib.sha256()
    for receipt in receipts:
        values = (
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
        digest.update("\x1e".join(values).encode("ascii"))
        digest.update(b"\x00")
    return digest.hexdigest()


def _validate_query_key(key: object) -> None:
    if type(key) is not str or not key:
        raise FactoryProfileInspectionError("factory field key must be a non-empty exact string")
    try:
        encoded = key.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FactoryProfileInspectionError("factory field key must be ASCII") from exc
    if len(encoded) > 4_096:
        raise FactoryProfileInspectionError("factory field key exceeds inherited line bound")


def _reparse_and_verify(
    source_corpus: MicrobtProfileCorpus,
    profile: ParsedProfile,
) -> None:
    raw_sha256 = _sha256(profile.raw_bytes)
    receipt = profile.receipt
    if _receipt_manifest_sha256(source_corpus.members) != source_corpus.config_manifest_sha256:
        raise FactoryProfileInspectionError("source_corpus config receipt manifest is inconsistent")
    if (
        _receipt_manifest_sha256(tuple(item.receipt for item in source_corpus.profiles))
        != source_corpus.profile_manifest_sha256
    ):
        raise FactoryProfileInspectionError(
            "source_corpus profile receipt manifest is inconsistent"
        )
    selected = source_corpus.profile_for_exact_path(profile.inner_path)
    if selected is not profile:
        raise FactoryProfileInspectionError(
            "profile must be the exact object selected from source_corpus by exact path"
        )
    if not any(member is receipt for member in source_corpus.members):
        raise FactoryProfileInspectionError(
            "profile receipt is not the exact member receipt held by source_corpus"
        )
    if receipt.kind is not MemberKind.FILE:
        raise FactoryProfileInspectionError(
            "factory inspection accepts only exact regular-file profile members"
        )
    if receipt.resolved_size != len(profile.raw_bytes):
        raise FactoryProfileInspectionError("resolved byte size disagrees with source raw bytes")
    if receipt.resolved_sha256 != raw_sha256:
        raise FactoryProfileInspectionError("resolved SHA-256 disagrees with source raw bytes")
    if (
        receipt.member_size != len(profile.raw_bytes)
        or receipt.member_sha256 != raw_sha256
        or receipt.link_target is not None
        or receipt.link_chain
        or receipt.resolved_path != profile.inner_path
    ):
        raise FactoryProfileInspectionError(
            "regular-file member provenance disagrees with source raw bytes or exact path"
        )
    reparsed = parse_profile_corpus(
        {profile.inner_path: profile.raw_bytes},
        artifact=source_corpus.artifact,
    ).profile_for_exact_path(profile.inner_path)
    if reparsed is None:
        raise FactoryProfileInspectionError("exact source path did not reparse as a profile")
    if (
        reparsed.sections != profile.sections
        or reparsed.miner_type != profile.miner_type
        or reparsed.topology != profile.topology
    ):
        raise FactoryProfileInspectionError("ParsedProfile provenance disagrees with raw UCI bytes")


def _commented_option(raw_line: str, line_number: int) -> Optional[FactoryOptionObservation]:
    stripped = raw_line.lstrip()
    if not stripped.startswith("#"):
        return None
    body = stripped[1:].lstrip()
    if not (body == "option" or body.startswith(("option ", "option\t"))):
        return None
    try:
        tokens = shlex.split(body, comments=True, posix=True)
    except ValueError as exc:
        raise FactoryProfileInspectionError(
            f"factory comment at line {line_number} has malformed UCI quoting"
        ) from exc
    if len(tokens) != 3 or tokens[0] != "option":
        raise FactoryProfileInspectionError(
            f"factory comment at line {line_number} is not one exact UCI option"
        )
    return FactoryOptionObservation(
        key=tokens[1],
        value=tokens[2],
        raw_value=body.split(None, 2)[2],
        raw_line=raw_line,
        line_number=line_number,
        state=FactoryOptionState.COMMENTED,
    )


def inspect_factory_profile(
    source_corpus: MicrobtProfileCorpus,
    profile: ParsedProfile,
    *,
    exact_inner_path: str,
) -> FactoryProfileInspection:
    """Inspect one caller-selected exact miner profile without action authority."""

    if type(source_corpus) is not MicrobtProfileCorpus:
        raise TypeError("source_corpus must be an exact MicrobtProfileCorpus")
    if type(profile) is not ParsedProfile:
        raise TypeError("profile must be an exact ParsedProfile")
    if type(exact_inner_path) is not str or exact_inner_path != profile.inner_path:
        raise FactoryProfileInspectionError(
            "exact_inner_path must exactly equal the caller-selected profile path"
        )
    if not is_profile_member_path(exact_inner_path):
        raise FactoryProfileInspectionError("exact_inner_path is not a recognized profile path")
    if profile.family is not ProfileFamily.MINER or profile.grammar is not ProfileGrammar.UCI:
        raise FactoryProfileInspectionError("factory inspection accepts only UCI miner profiles")

    _reparse_and_verify(source_corpus, profile)
    raw_lines = tuple(profile.raw_bytes.decode("ascii").splitlines())
    sections = []
    for index, section in enumerate(profile.sections):
        if section.section_type != "factory_test":
            continue
        next_line = (
            profile.sections[index + 1].line_number
            if index + 1 < len(profile.sections)
            else len(raw_lines) + 1
        )
        section_lines = tuple(
            FactoryRawLine(line_number=line_number, raw_line=raw_lines[line_number - 1])
            for line_number in range(section.line_number, next_line)
        )
        active = tuple(
            FactoryOptionObservation(
                key=option.key,
                value=option.value,
                raw_value=option.raw_value,
                raw_line=option.raw_line,
                line_number=option.line_number,
                state=FactoryOptionState.ACTIVE,
            )
            for option in section.options
        )
        commented = tuple(
            observation
            for raw_line in section_lines[1:]
            if (observation := _commented_option(raw_line.raw_line, raw_line.line_number))
            is not None
        )
        sections.append(
            FactorySectionInspection(
                name=section.name,
                occurrence=section.occurrence,
                line_number=section.line_number,
                raw_header=section.raw_header,
                raw_lines=section_lines,
                active_options=active,
                commented_options=commented,
            )
        )

    receipt = profile.receipt
    raw_sha256 = _sha256(profile.raw_bytes)
    return FactoryProfileInspection(
        parent_artifact_receipt=source_corpus.artifact,
        source_config_manifest_sha256=source_corpus.config_manifest_sha256,
        source_profile_manifest_sha256=source_corpus.profile_manifest_sha256,
        source_inner_path=profile.inner_path,
        source_member_kind=receipt.kind,
        source_member_size=receipt.member_size,
        source_member_sha256=receipt.member_sha256,
        source_resolved_path=receipt.resolved_path,
        source_resolved_size=receipt.resolved_size,
        source_resolved_sha256=receipt.resolved_sha256,
        source_raw_bytes=profile.raw_bytes,
        source_raw_bytes_sha256=raw_sha256,
        source_miner_type_observation=profile.miner_type,
        factory_sections=tuple(sections),
    )
