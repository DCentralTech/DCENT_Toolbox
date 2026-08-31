# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical, separately approved Nano 3 production-safety qualifications.

This module is deliberately independent of K230 release manifests.  It parses
one closed qualification-record format, verifies a detached Ed25519 safety
approval against an explicitly supplied raw public key, and re-hashes every
typed evidence file.  It never discovers a key, accepts a private key, opens a
USB device, or treats a caller-provided boolean as physical proof.

Only :func:`verify_nano3_production_qualification` creates the verification
record intended for a future release-admission gate.  The dataclasses are
plain decoded facts, not authorization tokens by themselves.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Mapping, Sequence, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_PRODUCTION_QUALIFICATION_SCHEMA = "dcent.nano3.production-safety-qualification.v1"
NANO3_PROTECTED_COEXISTENCE_SCOPE = "nano3-protected-coexistence"
NANO3_NATIVE_PRODUCTION_SCOPE = "nano3-native-production"
NANO3_SAFETY_APPROVAL_SCOPES = frozenset(
    {NANO3_PROTECTED_COEXISTENCE_SCOPE, NANO3_NATIVE_PRODUCTION_SCOPE}
)

NANO3_COMMON_REQUIRED_EVIDENCE_TYPES = frozenset(
    {
        "calibrated-temperature",
        "contactor-edm",
        "connector-thermal",
        "electrical-functional-safety-review",
        "fan-tach-pwm",
        "fault-injection-matrix",
        "hash-stop",
        "heartbeat",
        "input-current",
        "post-cut-coast-down",
        "rail-collapse",
        "usb-pd-negotiation",
    }
)
NANO3_NATIVE_ONLY_REQUIRED_EVIDENCE_TYPES = frozenset({"factory-restore", "thermal-soak"})
NANO3_REQUIRED_EVIDENCE_TYPES_BY_SCOPE = {
    NANO3_PROTECTED_COEXISTENCE_SCOPE: NANO3_COMMON_REQUIRED_EVIDENCE_TYPES,
    NANO3_NATIVE_PRODUCTION_SCOPE: (
        NANO3_COMMON_REQUIRED_EVIDENCE_TYPES | NANO3_NATIVE_ONLY_REQUIRED_EVIDENCE_TYPES
    ),
}
NANO3_REQUIRED_EVIDENCE_TYPES = frozenset(
    NANO3_COMMON_REQUIRED_EVIDENCE_TYPES | NANO3_NATIVE_ONLY_REQUIRED_EVIDENCE_TYPES
)

MAX_NANO3_QUALIFICATION_RECORD_BYTES = 256 * 1024
MAX_NANO3_QUALIFICATION_EVIDENCE_FILES = 64
MAX_NANO3_QUALIFICATION_EVIDENCE_FILE_BYTES = 128 * 1024 * 1024
MAX_NANO3_QUALIFICATION_EVIDENCE_TOTAL_BYTES = 512 * 1024 * 1024
NANO3_MAX_HEARTBEAT_TIMEOUT_MS = 1_500
NANO3_MAX_STRUCTURAL_FAN_RPM = 100_000
NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC = 250_000
NANO3_MAX_STRUCTURAL_CUTOFF_MS = 60_000

_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "example",
    "not approved",
    "not-approved",
    "not_approved",
    "pending",
    "placeholder",
    "tbd",
    "to-be-determined",
    "to_be_determined",
    "unapproved",
    "unknown",
    "unverified",
)


class Nano3ProductionQualificationError(RuntimeError):
    """A Nano 3 safety qualification failed closed."""


@dataclass(frozen=True)
class Nano3QualificationTarget:
    model: str
    model_profile_revision: str
    hardware_revision: str


@dataclass(frozen=True)
class Nano3FixtureIdentity:
    asset_id: str
    serial_number: str
    hardware_revision: str
    controller_firmware_sha256: str


@dataclass(frozen=True)
class Nano3ChargerIdentity:
    asset_id: str
    manufacturer: str
    model: str
    serial_number: str
    input_nameplate: str
    qualified_output_voltage_mv: int
    qualified_output_current_ma: int


@dataclass(frozen=True)
class Nano3OutputCableIdentity:
    asset_id: str
    manufacturer: str
    model: str
    serial_number: str
    e_marker_identity: str
    rated_voltage_mv: int
    rated_current_ma: int
    length_mm: int


@dataclass(frozen=True)
class Nano3PowerChainIdentity:
    fixture: Nano3FixtureIdentity
    charger: Nano3ChargerIdentity
    output_cable: Nano3OutputCableIdentity


@dataclass(frozen=True)
class Nano3OperatingEnvelope:
    minimum_fan_rpm: int
    maximum_inlet_temperature_millic: int
    maximum_outlet_temperature_millic: int
    heartbeat_timeout_ms: int


@dataclass(frozen=True)
class Nano3CutEnvelope:
    topology: str
    maximum_safe_cutoff_ms: int
    worst_case_contactor_release_ms: int
    worst_case_hash_stop_ms: int
    worst_case_rail_collapse_ms: int
    worst_case_watchdog_expiry_to_cut_ms: int
    maximum_post_cut_temperature_rise_millic: int
    worst_case_post_cut_temperature_rise_millic: int
    maximum_post_cut_peak_temperature_millic: int
    worst_case_post_cut_peak_temperature_millic: int


@dataclass(frozen=True)
class Nano3QualificationEvidence:
    evidence_type: str
    evidence_id: str
    filename: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class Nano3SafetyApproval:
    algorithm: str
    trust_anchor_id: str
    detached: bool
    scope: str
    destructive_flash_under_interlock_authorized: bool
    valid_from_utc: int
    valid_until_utc: int


@dataclass(frozen=True)
class Nano3ProductionQualification:
    schema: str
    record_id: str
    record_generation: int
    target: Nano3QualificationTarget
    power_chain: Nano3PowerChainIdentity
    operating_envelope: Nano3OperatingEnvelope
    cut_envelope: Nano3CutEnvelope
    evidence: Tuple[Nano3QualificationEvidence, ...]
    safety_approval: Nano3SafetyApproval


@dataclass(frozen=True)
class Nano3ProductionQualificationVerification:
    qualification: Nano3ProductionQualification
    scope: str
    record_sha256: str
    safety_public_key_sha256: str
    evidence_total_bytes: int
    evidence_files_verified: Tuple[str, ...]
    signature_verified: bool = True
    device_contact: str = "none"


def _reject_duplicate_json_keys(
    pairs: Iterable[Tuple[str, object]],
) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3ProductionQualificationError(
                f"qualification record repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer_json_number(value: str) -> object:
    raise Nano3ProductionQualificationError(
        f"qualification record uses non-integer JSON number {value!r}"
    )


def canonical_nano3_production_qualification_bytes(
    record: Mapping[str, object],
) -> bytes:
    """Return strict ASCII canonical JSON terminated by one newline."""

    try:
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3ProductionQualificationError(
            f"qualification record cannot be serialized canonically: {exc}"
        ) from exc
    try:
        return f"{encoded}\n".encode("ascii")
    except UnicodeEncodeError as exc:  # pragma: no cover - ensure_ascii is defensive
        raise Nano3ProductionQualificationError(
            "qualification record canonical form is not ASCII"
        ) from exc


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3ProductionQualificationError(f"qualification {context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], required: Sequence[str], context: str) -> None:
    required_set = set(required)
    observed = set(value)
    if observed != required_set:
        missing = sorted(required_set - observed)
        unknown = sorted(observed - required_set)
        raise Nano3ProductionQualificationError(
            f"qualification {context} keys mismatch: missing={missing}, unknown={unknown}"
        )


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise Nano3ProductionQualificationError(
            f"qualification {context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3ProductionQualificationError(
            f"qualification {context} must be lowercase SHA-256"
        )
    return value


def _contains_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def _require_text(
    value: object,
    context: str,
    *,
    maximum_length: int = 256,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum_length
        or value != value.strip()
        or any(ord(character) < 0x20 or ord(character) > 0x7E for character in value)
        or _contains_placeholder(value)
    ):
        raise Nano3ProductionQualificationError(
            f"qualification {context} must be bounded printable non-placeholder ASCII"
        )
    return value


def _require_filename(value: object, context: str) -> str:
    filename = _require_text(value, context, maximum_length=255)
    if (
        filename in {".", ".."}
        or filename[-1] in {".", " "}
        or filename[0] in {".", " "}
        or any(character in '<>:"/\\|?*' for character in filename)
        or Path(filename).name != filename
    ):
        raise Nano3ProductionQualificationError(
            f"qualification {context} must be a portable evidence basename"
        )
    return filename


def _parse_target(value: object) -> Nano3QualificationTarget:
    item = _require_object(value, "target")
    _require_exact_keys(
        item,
        ("model", "model_profile_revision", "hardware_revision"),
        "target",
    )
    model = _require_text(item["model"], "target.model")
    if model != "nano3":
        raise Nano3ProductionQualificationError(
            "qualification target.model must be exactly 'nano3'"
        )
    return Nano3QualificationTarget(
        model=model,
        model_profile_revision=_require_text(
            item["model_profile_revision"], "target.model_profile_revision"
        ),
        hardware_revision=_require_text(item["hardware_revision"], "target.hardware_revision"),
    )


def _parse_power_chain(value: object) -> Nano3PowerChainIdentity:
    power = _require_object(value, "power_chain")
    _require_exact_keys(power, ("fixture", "charger", "output_cable"), "power_chain")

    fixture = _require_object(power["fixture"], "power_chain.fixture")
    _require_exact_keys(
        fixture,
        (
            "asset_id",
            "serial_number",
            "hardware_revision",
            "controller_firmware_sha256",
        ),
        "power_chain.fixture",
    )
    parsed_fixture = Nano3FixtureIdentity(
        asset_id=_require_text(fixture["asset_id"], "power_chain.fixture.asset_id"),
        serial_number=_require_text(fixture["serial_number"], "power_chain.fixture.serial_number"),
        hardware_revision=_require_text(
            fixture["hardware_revision"], "power_chain.fixture.hardware_revision"
        ),
        controller_firmware_sha256=_require_sha256(
            fixture["controller_firmware_sha256"],
            "power_chain.fixture.controller_firmware_sha256",
        ),
    )

    charger = _require_object(power["charger"], "power_chain.charger")
    _require_exact_keys(
        charger,
        (
            "asset_id",
            "manufacturer",
            "model",
            "serial_number",
            "input_nameplate",
            "qualified_output_voltage_mv",
            "qualified_output_current_ma",
        ),
        "power_chain.charger",
    )
    output_voltage_mv = _require_integer(
        charger["qualified_output_voltage_mv"],
        "power_chain.charger.qualified_output_voltage_mv",
        minimum=1,
        maximum=48_000,
    )
    if output_voltage_mv != 28_000:
        raise Nano3ProductionQualificationError(
            "qualification Nano 3 charger output must be exactly 28000 mV"
        )
    output_current_ma = _require_integer(
        charger["qualified_output_current_ma"],
        "power_chain.charger.qualified_output_current_ma",
        minimum=1,
        maximum=5_000,
    )
    if output_current_ma != 5_000:
        raise Nano3ProductionQualificationError(
            "qualification Nano 3 charger capability must be exactly 5000 mA"
        )
    parsed_charger = Nano3ChargerIdentity(
        asset_id=_require_text(charger["asset_id"], "power_chain.charger.asset_id"),
        manufacturer=_require_text(charger["manufacturer"], "power_chain.charger.manufacturer"),
        model=_require_text(charger["model"], "power_chain.charger.model"),
        serial_number=_require_text(charger["serial_number"], "power_chain.charger.serial_number"),
        input_nameplate=_require_text(
            charger["input_nameplate"], "power_chain.charger.input_nameplate"
        ),
        qualified_output_voltage_mv=output_voltage_mv,
        qualified_output_current_ma=output_current_ma,
    )

    cable = _require_object(power["output_cable"], "power_chain.output_cable")
    _require_exact_keys(
        cable,
        (
            "asset_id",
            "manufacturer",
            "model",
            "serial_number",
            "e_marker_identity",
            "rated_voltage_mv",
            "rated_current_ma",
            "length_mm",
        ),
        "power_chain.output_cable",
    )
    rated_voltage_mv = _require_integer(
        cable["rated_voltage_mv"],
        "power_chain.output_cable.rated_voltage_mv",
        minimum=1,
        maximum=50_000,
    )
    rated_current_ma = _require_integer(
        cable["rated_current_ma"],
        "power_chain.output_cable.rated_current_ma",
        minimum=1,
        maximum=5_000,
    )
    if rated_voltage_mv < output_voltage_mv or rated_current_ma < output_current_ma:
        raise Nano3ProductionQualificationError(
            "qualification output-cable ratings are below the qualified charger output"
        )
    parsed_cable = Nano3OutputCableIdentity(
        asset_id=_require_text(cable["asset_id"], "power_chain.output_cable.asset_id"),
        manufacturer=_require_text(cable["manufacturer"], "power_chain.output_cable.manufacturer"),
        model=_require_text(cable["model"], "power_chain.output_cable.model"),
        serial_number=_require_text(
            cable["serial_number"], "power_chain.output_cable.serial_number"
        ),
        e_marker_identity=_require_text(
            cable["e_marker_identity"], "power_chain.output_cable.e_marker_identity"
        ),
        rated_voltage_mv=rated_voltage_mv,
        rated_current_ma=rated_current_ma,
        length_mm=_require_integer(
            cable["length_mm"],
            "power_chain.output_cable.length_mm",
            minimum=1,
            maximum=10_000,
        ),
    )
    return Nano3PowerChainIdentity(
        fixture=parsed_fixture,
        charger=parsed_charger,
        output_cable=parsed_cable,
    )


def _parse_operating_envelope(value: object) -> Nano3OperatingEnvelope:
    item = _require_object(value, "operating_envelope")
    _require_exact_keys(
        item,
        (
            "minimum_fan_rpm",
            "maximum_inlet_temperature_millic",
            "maximum_outlet_temperature_millic",
            "heartbeat_timeout_ms",
        ),
        "operating_envelope",
    )
    inlet = _require_integer(
        item["maximum_inlet_temperature_millic"],
        "operating_envelope.maximum_inlet_temperature_millic",
        minimum=1,
        maximum=NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC,
    )
    outlet = _require_integer(
        item["maximum_outlet_temperature_millic"],
        "operating_envelope.maximum_outlet_temperature_millic",
        minimum=1,
        maximum=NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC,
    )
    if inlet > outlet:
        raise Nano3ProductionQualificationError(
            "qualification maximum inlet temperature exceeds maximum outlet temperature"
        )
    return Nano3OperatingEnvelope(
        minimum_fan_rpm=_require_integer(
            item["minimum_fan_rpm"],
            "operating_envelope.minimum_fan_rpm",
            minimum=1,
            maximum=NANO3_MAX_STRUCTURAL_FAN_RPM,
        ),
        maximum_inlet_temperature_millic=inlet,
        maximum_outlet_temperature_millic=outlet,
        heartbeat_timeout_ms=_require_integer(
            item["heartbeat_timeout_ms"],
            "operating_envelope.heartbeat_timeout_ms",
            minimum=1,
            maximum=NANO3_MAX_HEARTBEAT_TIMEOUT_MS,
        ),
    )


def _parse_cut_envelope(value: object) -> Nano3CutEnvelope:
    item = _require_object(value, "cut_envelope")
    keys = (
        "topology",
        "maximum_safe_cutoff_ms",
        "worst_case_contactor_release_ms",
        "worst_case_hash_stop_ms",
        "worst_case_rail_collapse_ms",
        "worst_case_watchdog_expiry_to_cut_ms",
        "maximum_post_cut_temperature_rise_millic",
        "worst_case_post_cut_temperature_rise_millic",
        "maximum_post_cut_peak_temperature_millic",
        "worst_case_post_cut_peak_temperature_millic",
    )
    _require_exact_keys(item, keys, "cut_envelope")
    topology = _require_text(item["topology"], "cut_envelope.topology")
    if topology not in {"whole-device", "hash-domain-cooling-retained"}:
        raise Nano3ProductionQualificationError(
            "qualification cut_envelope.topology is not admitted"
        )

    maximum_safe_cutoff_ms = _require_integer(
        item["maximum_safe_cutoff_ms"],
        "cut_envelope.maximum_safe_cutoff_ms",
        minimum=1,
        maximum=NANO3_MAX_STRUCTURAL_CUTOFF_MS,
    )
    timings = {
        name: _require_integer(
            item[name],
            f"cut_envelope.{name}",
            minimum=1,
            maximum=NANO3_MAX_STRUCTURAL_CUTOFF_MS,
        )
        for name in (
            "worst_case_contactor_release_ms",
            "worst_case_hash_stop_ms",
            "worst_case_rail_collapse_ms",
            "worst_case_watchdog_expiry_to_cut_ms",
        )
    }
    if any(value > maximum_safe_cutoff_ms for value in timings.values()):
        raise Nano3ProductionQualificationError(
            "qualification measured cutoff timing exceeds the safe cutoff limit"
        )

    maximum_rise = _require_integer(
        item["maximum_post_cut_temperature_rise_millic"],
        "cut_envelope.maximum_post_cut_temperature_rise_millic",
        minimum=0,
        maximum=NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC,
    )
    worst_rise = _require_integer(
        item["worst_case_post_cut_temperature_rise_millic"],
        "cut_envelope.worst_case_post_cut_temperature_rise_millic",
        minimum=0,
        maximum=NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC,
    )
    maximum_peak = _require_integer(
        item["maximum_post_cut_peak_temperature_millic"],
        "cut_envelope.maximum_post_cut_peak_temperature_millic",
        minimum=1,
        maximum=NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC,
    )
    worst_peak = _require_integer(
        item["worst_case_post_cut_peak_temperature_millic"],
        "cut_envelope.worst_case_post_cut_peak_temperature_millic",
        minimum=1,
        maximum=NANO3_MAX_STRUCTURAL_TEMPERATURE_MILLIC,
    )
    if worst_rise > maximum_rise or worst_peak > maximum_peak:
        raise Nano3ProductionQualificationError(
            "qualification post-cut measurement exceeds its qualified limit"
        )
    return Nano3CutEnvelope(
        topology=topology,
        maximum_safe_cutoff_ms=maximum_safe_cutoff_ms,
        worst_case_contactor_release_ms=timings["worst_case_contactor_release_ms"],
        worst_case_hash_stop_ms=timings["worst_case_hash_stop_ms"],
        worst_case_rail_collapse_ms=timings["worst_case_rail_collapse_ms"],
        worst_case_watchdog_expiry_to_cut_ms=timings["worst_case_watchdog_expiry_to_cut_ms"],
        maximum_post_cut_temperature_rise_millic=maximum_rise,
        worst_case_post_cut_temperature_rise_millic=worst_rise,
        maximum_post_cut_peak_temperature_millic=maximum_peak,
        worst_case_post_cut_peak_temperature_millic=worst_peak,
    )


def _parse_safety_approval(value: object) -> Nano3SafetyApproval:
    item = _require_object(value, "safety_approval")
    _require_exact_keys(
        item,
        (
            "algorithm",
            "trust_anchor_id",
            "detached",
            "scope",
            "destructive_flash_under_interlock_authorized",
            "valid_from_utc",
            "valid_until_utc",
        ),
        "safety_approval",
    )
    if item["algorithm"] != "ed25519":
        raise Nano3ProductionQualificationError(
            "qualification safety_approval.algorithm must be 'ed25519'"
        )
    if item["detached"] is not True:
        raise Nano3ProductionQualificationError(
            "qualification safety approval must use a detached signature"
        )
    if item["destructive_flash_under_interlock_authorized"] is not True:
        raise Nano3ProductionQualificationError(
            "qualification does not authorize destructive flash under interlock"
        )
    scope = _require_text(item["scope"], "safety_approval.scope")
    if scope not in NANO3_SAFETY_APPROVAL_SCOPES:
        raise Nano3ProductionQualificationError(
            "qualification safety approval scope is not admitted"
        )
    valid_from = _require_integer(
        item["valid_from_utc"],
        "safety_approval.valid_from_utc",
        minimum=1,
        maximum=0x7FFF_FFFF_FFFF_FFFF,
    )
    valid_until = _require_integer(
        item["valid_until_utc"],
        "safety_approval.valid_until_utc",
        minimum=1,
        maximum=0x7FFF_FFFF_FFFF_FFFF,
    )
    if valid_from >= valid_until:
        raise Nano3ProductionQualificationError(
            "qualification safety approval validity window is empty or reversed"
        )
    return Nano3SafetyApproval(
        algorithm="ed25519",
        trust_anchor_id=_require_text(item["trust_anchor_id"], "safety_approval.trust_anchor_id"),
        detached=True,
        scope=scope,
        destructive_flash_under_interlock_authorized=True,
        valid_from_utc=valid_from,
        valid_until_utc=valid_until,
    )


def _parse_evidence(value: object, scope: str) -> Tuple[Nano3QualificationEvidence, ...]:
    if not isinstance(value, list):
        raise Nano3ProductionQualificationError("qualification evidence must be an array")
    if not value or len(value) > MAX_NANO3_QUALIFICATION_EVIDENCE_FILES:
        raise Nano3ProductionQualificationError(
            "qualification evidence count is outside the admitted bound"
        )
    parsed = []
    ids = set()
    filenames = set()
    for index, raw in enumerate(value):
        item = _require_object(raw, f"evidence[{index}]")
        _require_exact_keys(
            item,
            ("evidence_type", "evidence_id", "filename", "sha256", "size_bytes"),
            f"evidence[{index}]",
        )
        evidence_type = _require_text(item["evidence_type"], f"evidence[{index}].evidence_type")
        if evidence_type not in NANO3_REQUIRED_EVIDENCE_TYPES:
            raise Nano3ProductionQualificationError(
                f"qualification evidence type {evidence_type!r} is not admitted"
            )
        evidence_id = _require_text(
            item["evidence_id"], f"evidence[{index}].evidence_id", maximum_length=128
        )
        filename = _require_filename(item["filename"], f"evidence[{index}].filename")
        if evidence_id in ids or filename in filenames:
            raise Nano3ProductionQualificationError(
                "qualification evidence IDs and filenames must be unique"
            )
        ids.add(evidence_id)
        filenames.add(filename)
        parsed.append(
            Nano3QualificationEvidence(
                evidence_type=evidence_type,
                evidence_id=evidence_id,
                filename=filename,
                sha256=_require_sha256(item["sha256"], f"evidence[{index}].sha256"),
                size_bytes=_require_integer(
                    item["size_bytes"],
                    f"evidence[{index}].size_bytes",
                    minimum=1,
                    maximum=MAX_NANO3_QUALIFICATION_EVIDENCE_FILE_BYTES,
                ),
            )
        )
    sort_key = lambda item: (item.evidence_type, item.evidence_id, item.filename)
    if parsed != sorted(parsed, key=sort_key):
        raise Nano3ProductionQualificationError(
            "qualification evidence index is not in canonical type/id/filename order"
        )
    present = {item.evidence_type for item in parsed}
    missing = sorted(NANO3_REQUIRED_EVIDENCE_TYPES_BY_SCOPE[scope] - present)
    if missing:
        raise Nano3ProductionQualificationError(
            f"qualification evidence is missing required types for {scope}: {missing}"
        )
    if sum(item.size_bytes for item in parsed) > MAX_NANO3_QUALIFICATION_EVIDENCE_TOTAL_BYTES:
        raise Nano3ProductionQualificationError(
            "qualification evidence declared total exceeds the admitted bound"
        )
    return tuple(parsed)


def parse_nano3_production_qualification(
    record_bytes: bytes,
) -> Nano3ProductionQualification:
    """Parse strict canonical bytes into typed, non-authorizing facts."""

    if not isinstance(record_bytes, bytes):
        raise Nano3ProductionQualificationError("qualification record must be supplied as bytes")
    if not 0 < len(record_bytes) <= MAX_NANO3_QUALIFICATION_RECORD_BYTES:
        raise Nano3ProductionQualificationError(
            "qualification record size is outside the admitted bound"
        )
    try:
        text = record_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3ProductionQualificationError(
            "qualification record must be canonical ASCII JSON"
        ) from exc
    try:
        decoded = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_json_number,
            parse_constant=_reject_non_integer_json_number,
        )
    except Nano3ProductionQualificationError:
        raise
    except (json.JSONDecodeError, ValueError, TypeError) as exc:
        raise Nano3ProductionQualificationError(
            f"qualification record is invalid JSON: {exc}"
        ) from exc
    root = _require_object(decoded, "root")
    if canonical_nano3_production_qualification_bytes(root) != record_bytes:
        raise Nano3ProductionQualificationError(
            "qualification record bytes are not in canonical JSON form"
        )
    _require_exact_keys(
        root,
        (
            "schema",
            "record_id",
            "record_generation",
            "target",
            "power_chain",
            "operating_envelope",
            "cut_envelope",
            "evidence",
            "safety_approval",
        ),
        "root",
    )
    if root["schema"] != NANO3_PRODUCTION_QUALIFICATION_SCHEMA:
        raise Nano3ProductionQualificationError("qualification record schema is not admitted")
    approval = _parse_safety_approval(root["safety_approval"])
    return Nano3ProductionQualification(
        schema=NANO3_PRODUCTION_QUALIFICATION_SCHEMA,
        record_id=_require_text(root["record_id"], "record_id"),
        record_generation=_require_integer(
            root["record_generation"],
            "record_generation",
            minimum=1,
            maximum=0x7FFF_FFFF_FFFF_FFFF,
        ),
        target=_parse_target(root["target"]),
        power_chain=_parse_power_chain(root["power_chain"]),
        operating_envelope=_parse_operating_envelope(root["operating_envelope"]),
        cut_envelope=_parse_cut_envelope(root["cut_envelope"]),
        evidence=_parse_evidence(root["evidence"], approval.scope),
        safety_approval=approval,
    )


def _verify_safety_signature(
    record_bytes: bytes, signature: bytes, safety_public_key: bytes
) -> None:
    if not isinstance(safety_public_key, bytes) or len(safety_public_key) != 32:
        raise Nano3ProductionQualificationError(
            "safety approval public key must be exactly 32 raw Ed25519 bytes"
        )
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise Nano3ProductionQualificationError(
            "safety approval signature must be exactly 64 raw Ed25519 bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(safety_public_key).verify(signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3ProductionQualificationError(
            "Nano 3 safety approval signature is invalid"
        ) from exc


def _hash_evidence_files(
    evidence: Sequence[Nano3QualificationEvidence], evidence_root: Path
) -> Tuple[int, Tuple[str, ...]]:
    try:
        resolved_root = evidence_root.resolve(strict=True)
    except OSError as exc:
        raise Nano3ProductionQualificationError(
            f"qualification evidence root cannot be resolved: {exc}"
        ) from exc
    if not resolved_root.is_dir():
        raise Nano3ProductionQualificationError("qualification evidence root is not a directory")

    total = 0
    verified = []
    for item in evidence:
        try:
            path = (resolved_root / item.filename).resolve(strict=True)
            path.relative_to(resolved_root)
        except (OSError, ValueError) as exc:
            raise Nano3ProductionQualificationError(
                f"qualification evidence {item.filename!r} escapes or is absent: {exc}"
            ) from exc
        digest = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                opened = os.fstat(handle.fileno())
                if not stat.S_ISREG(opened.st_mode):
                    raise Nano3ProductionQualificationError(
                        f"qualification evidence {item.filename!r} is not a regular file"
                    )
                size = opened.st_size
                if size != item.size_bytes:
                    raise Nano3ProductionQualificationError(
                        f"qualification evidence {item.filename!r} size mismatch"
                    )
                total += size
                if total > MAX_NANO3_QUALIFICATION_EVIDENCE_TOTAL_BYTES:
                    raise Nano3ProductionQualificationError(
                        "qualification evidence total exceeds the admitted bound"
                    )
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
        except Nano3ProductionQualificationError:
            raise
        except OSError as exc:
            raise Nano3ProductionQualificationError(
                f"cannot read qualification evidence {item.filename!r}: {exc}"
            ) from exc
        if digest.hexdigest() != item.sha256:
            raise Nano3ProductionQualificationError(
                f"qualification evidence {item.filename!r} SHA-256 mismatch"
            )
        verified.append(item.filename)
    return total, tuple(verified)


def verify_nano3_production_qualification(
    *,
    record_bytes: bytes,
    signature: bytes,
    safety_public_key: bytes,
    expected_trust_anchor_id: str,
    expected_scope: str,
    verification_time_utc: int,
    evidence_root: Union[str, Path],
) -> Nano3ProductionQualificationVerification:
    """Verify one approved record and all evidence without device contact."""

    if not isinstance(expected_scope, str) or expected_scope not in NANO3_SAFETY_APPROVAL_SCOPES:
        raise Nano3ProductionQualificationError(
            "expected Nano 3 safety approval scope is not admitted"
        )
    expected_anchor = _require_text(expected_trust_anchor_id, "expected_trust_anchor_id")
    verification_time = _require_integer(
        verification_time_utc,
        "verification_time_utc",
        minimum=1,
        maximum=0x7FFF_FFFF_FFFF_FFFF,
    )
    if not isinstance(evidence_root, (str, Path)):
        raise Nano3ProductionQualificationError(
            "qualification evidence root must be a filesystem path"
        )
    qualification = parse_nano3_production_qualification(record_bytes)
    approval = qualification.safety_approval
    if approval.trust_anchor_id != expected_anchor:
        raise Nano3ProductionQualificationError(
            "qualification safety trust-anchor identity mismatch"
        )
    if approval.scope != expected_scope:
        raise Nano3ProductionQualificationError("qualification safety approval scope mismatch")
    if not approval.valid_from_utc <= verification_time <= approval.valid_until_utc:
        raise Nano3ProductionQualificationError(
            "qualification safety approval is not valid at verification_time_utc"
        )
    _verify_safety_signature(record_bytes, signature, safety_public_key)
    total, verified = _hash_evidence_files(qualification.evidence, Path(evidence_root))
    return Nano3ProductionQualificationVerification(
        qualification=qualification,
        scope=approval.scope,
        record_sha256=hashlib.sha256(record_bytes).hexdigest(),
        safety_public_key_sha256=hashlib.sha256(safety_public_key).hexdigest(),
        evidence_total_bytes=total,
        evidence_files_verified=verified,
    )


__all__ = [
    "NANO3_PRODUCTION_QUALIFICATION_SCHEMA",
    "NANO3_PROTECTED_COEXISTENCE_SCOPE",
    "NANO3_NATIVE_PRODUCTION_SCOPE",
    "NANO3_SAFETY_APPROVAL_SCOPES",
    "NANO3_COMMON_REQUIRED_EVIDENCE_TYPES",
    "NANO3_NATIVE_ONLY_REQUIRED_EVIDENCE_TYPES",
    "NANO3_REQUIRED_EVIDENCE_TYPES_BY_SCOPE",
    "NANO3_REQUIRED_EVIDENCE_TYPES",
    "MAX_NANO3_QUALIFICATION_RECORD_BYTES",
    "MAX_NANO3_QUALIFICATION_EVIDENCE_FILES",
    "MAX_NANO3_QUALIFICATION_EVIDENCE_FILE_BYTES",
    "MAX_NANO3_QUALIFICATION_EVIDENCE_TOTAL_BYTES",
    "NANO3_MAX_HEARTBEAT_TIMEOUT_MS",
    "Nano3ProductionQualificationError",
    "Nano3QualificationTarget",
    "Nano3FixtureIdentity",
    "Nano3ChargerIdentity",
    "Nano3OutputCableIdentity",
    "Nano3PowerChainIdentity",
    "Nano3OperatingEnvelope",
    "Nano3CutEnvelope",
    "Nano3QualificationEvidence",
    "Nano3SafetyApproval",
    "Nano3ProductionQualification",
    "Nano3ProductionQualificationVerification",
    "canonical_nano3_production_qualification_bytes",
    "parse_nano3_production_qualification",
    "verify_nano3_production_qualification",
]
