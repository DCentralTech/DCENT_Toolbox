# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification for Nano 3 production-safety qualification v2.

One measurement role signs the exact cutoff-campaign evidence summary and
derived worst-case metrics.  A distinct safety authority signs the complete
qualification, including target, power-chain identity, operating envelope,
measurement proof, and validity.  The record can be joined by release and
pre-erase verifiers without opening evidence files or contacting hardware.

This verifier proves signed bytes and conservative arithmetic only.  It does
not observe instruments, calibration, a fixture, charger, cable, miner, relay,
or remote clock.  Physical qualification and every runtime authority remain
false until the bound evidence is independently reproduced on the exact rig.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA = (
    "dcent.nano3.production-safety-qualification.v2"
)
NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_SCHEMA = (
    "dcent.nano3.production-safety-measurement-summary.v2"
)
NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE = "nano3-protected-coexistence-v2"
NANO3_PRODUCTION_QUALIFICATION_V2_TOPOLOGY = (
    "fixture-dual-series-contactors-usbc-pd-nano3-v1"
)
NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_ROLE = "production-safety-authority"
NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_PURPOSE = (
    "approve-exact-protected-coexistence-envelope"
)
NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_ROLE = (
    "production-safety-measurement-authority"
)
NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_PURPOSE = (
    "approve-exact-cutoff-campaign-summary"
)
NANO3_PRODUCTION_QUALIFICATION_V2_VERIFICATION_SCOPE = (
    "signed-qualification-and-measurement-summary-only"
)
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_BYTES = 96 * 1024
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_DEPTH = 14
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_VALIDITY_SECONDS = 90 * 24 * 60 * 60
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_HEARTBEAT_MS = 1_500
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_CUTOFF_MS = 1_500
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_FAN_RPM = 100_000
NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC = 250_000
NANO3_PRODUCTION_QUALIFICATION_V2_SIGNATURE_BYTES = 64
NANO3_PRODUCTION_QUALIFICATION_V2_PUBLIC_KEY_BYTES = 32

_ED25519_FIELD = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
_PLACEHOLDERS = frozenset(
    {
        "candidate",
        "changeme",
        "dummy",
        "example",
        "pending",
        "placeholder",
        "sample",
        "tbd",
        "unknown",
        "unverified",
    }
)


class Nano3ProductionQualificationV2Error(RuntimeError):
    """A v2 production qualification failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3QualificationV2Trust:
    admitted_erase_trust_profile_sha256: str
    safety_authority_key_id: str
    measurement_authority_key_id: str


@dataclass(frozen=True)
class Nano3QualificationV2Target:
    manufacturer: str
    model: str
    model_profile_revision: str
    hardware_revision: str


@dataclass(frozen=True)
class Nano3QualificationV2PowerChain:
    fixture_id: str
    station_id: str
    controller_id: str
    controller_firmware_sha256: str
    charger_asset_id: str
    charger_identity_sha256: str
    cable_asset_id: str
    cable_identity_sha256: str


@dataclass(frozen=True)
class Nano3QualificationV2OperatingEnvelope:
    minimum_fan_rpm: int
    maximum_inlet_temperature_millic: int
    maximum_outlet_temperature_millic: int
    heartbeat_timeout_ms: int


@dataclass(frozen=True)
class Nano3QualificationV2MeasurementSummary:
    schema: str
    measurement_record_sha256: str
    acquisition_envelope_sha256: str
    cutoff_trace_set_sha256: str
    fault_matrix_sha256: str
    calibration_manifest_sha256: str
    charger_qualification_sha256: str
    cable_qualification_sha256: str
    thermal_soak_sha256: str
    factory_restore_sha256: str
    evidence_manifest_sha256: str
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
    campaign_completed_at_utc: int


@dataclass(frozen=True)
class Nano3QualificationV2MeasurementProof:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str
    public_key_hex: str
    signature_hex: str


@dataclass(frozen=True)
class Nano3QualificationV2Approval:
    scope: str
    destructive_flash_under_interlock_authorized: bool
    valid_from_utc: int
    valid_until_utc: int


@dataclass(frozen=True)
class Nano3QualificationV2Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3ProductionQualificationV2:
    schema: str
    qualification_id: str
    record_generation: int
    trust: Nano3QualificationV2Trust
    target: Nano3QualificationV2Target
    power_chain: Nano3QualificationV2PowerChain
    operating_envelope: Nano3QualificationV2OperatingEnvelope
    measurement: Nano3QualificationV2MeasurementSummary
    measurement_proof: Nano3QualificationV2MeasurementProof
    approval: Nano3QualificationV2Approval
    signer: Nano3QualificationV2Signer


@dataclass(frozen=True)
class Nano3ProductionQualificationV2ExpectedBindings:
    qualification_id: str
    record_generation: int
    trust: Nano3QualificationV2Trust
    target: Nano3QualificationV2Target
    power_chain: Nano3QualificationV2PowerChain
    operating_envelope: Nano3QualificationV2OperatingEnvelope
    measurement: Nano3QualificationV2MeasurementSummary
    approval: Nano3QualificationV2Approval


@dataclass(frozen=True)
class Nano3ProductionQualificationV2Verification:
    qualification: Nano3ProductionQualificationV2
    qualification_sha256: str
    measurement_summary_sha256: str
    safety_public_key_sha256: str
    measurement_public_key_sha256: str
    verification_time_utc: int
    safety_signature_verified: bool = field(default=True, init=False)
    measurement_signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    independent_roles_verified: bool = field(default=True, init=False)
    conservative_envelope_verified: bool = field(default=True, init=False)
    physical_qualification_proven: bool = field(default=False, init=False)
    evidence_files_reverified: bool = field(default=False, init=False)
    calibration_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(
        default=NANO3_PRODUCTION_QUALIFICATION_V2_VERIFICATION_SCOPE,
        init=False,
    )


def _canonical(value: Mapping[str, object], context: str) -> bytes:
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3ProductionQualificationV2Error(
            f"{context} cannot be canonically serialized: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_production_qualification_v2_bytes(
    value: Mapping[str, object],
) -> bytes:
    return _canonical(value, "production qualification v2")


def canonical_nano3_production_qualification_v2_measurement_bytes(
    measurement: Nano3QualificationV2MeasurementSummary,
) -> bytes:
    if type(measurement) is not Nano3QualificationV2MeasurementSummary:
        raise Nano3ProductionQualificationV2Error(
            "measurement summary must use its exact typed class"
        )
    return _canonical(asdict(measurement), "production qualification measurement summary")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3ProductionQualificationV2Error(
                f"production qualification v2 repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3ProductionQualificationV2Error(
        f"production qualification v2 contains non-integer number {value!r}"
    )


def _depth_guard(raw: bytes) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > NANO3_PRODUCTION_QUALIFICATION_V2_MAX_DEPTH:
                raise Nano3ProductionQualificationV2Error(
                    "production qualification v2 nesting is excessive"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise Nano3ProductionQualificationV2Error(
                    "production qualification v2 delimiters are unbalanced"
                )
    if depth != 0 or in_string:
        raise Nano3ProductionQualificationV2Error(
            "production qualification v2 delimiters are unbalanced"
        )


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3ProductionQualificationV2Error(f"{context} must be an exact object")
    return value


def _keys(value: Mapping[str, object], expected: Tuple[str, ...], context: str) -> None:
    if set(value) != set(expected):
        raise Nano3ProductionQualificationV2Error(
            f"{context} keys differ from the exact schema"
        )


def _text(value: object, context: str, maximum: int = 128) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or not value.isascii()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or value.lower() in _PLACEHOLDERS
    ):
        raise Nano3ProductionQualificationV2Error(
            f"{context} must be bounded non-placeholder ASCII"
        )
    return value


def _uuid(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except (AttributeError, ValueError) as exc:
        raise Nano3ProductionQualificationV2Error(
            f"{context} must be a canonical UUID"
        ) from exc
    if str(parsed) != text or parsed.version != 4:
        raise Nano3ProductionQualificationV2Error(f"{context} must be a canonical UUIDv4")
    return text


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise Nano3ProductionQualificationV2Error(f"{context} must be lowercase SHA-256 hex")
    if text == "0" * 64:
        raise Nano3ProductionQualificationV2Error(f"{context} cannot be the zero digest")
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    prefix = "ed25519-sha256:"
    if not text.startswith(prefix):
        raise Nano3ProductionQualificationV2Error(f"{context} must use ed25519-sha256")
    _sha(text[len(prefix) :], context)
    return text


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3ProductionQualificationV2Error(
            f"{context} must be an integer in [{minimum}, {maximum}]"
        )
    return value


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3ProductionQualificationV2Error(f"{context} must be exactly true")
    return True


def _parse_trust(value: object) -> Nano3QualificationV2Trust:
    item = _object(value, "trust")
    names = tuple(Nano3QualificationV2Trust.__dataclass_fields__)
    _keys(item, names, "trust")
    trust = Nano3QualificationV2Trust(
        _sha(
            item["admitted_erase_trust_profile_sha256"],
            "trust.admitted_erase_trust_profile_sha256",
        ),
        _key_id(item["safety_authority_key_id"], "trust.safety_authority_key_id"),
        _key_id(
            item["measurement_authority_key_id"],
            "trust.measurement_authority_key_id",
        ),
    )
    if trust.safety_authority_key_id == trust.measurement_authority_key_id:
        raise Nano3ProductionQualificationV2Error(
            "safety and measurement authority keys must be distinct"
        )
    return trust


def _parse_target(value: object) -> Nano3QualificationV2Target:
    item = _object(value, "target")
    names = tuple(Nano3QualificationV2Target.__dataclass_fields__)
    _keys(item, names, "target")
    return Nano3QualificationV2Target(
        *(_text(item[name], f"target.{name}", 96) for name in names)
    )


def _parse_power_chain(value: object) -> Nano3QualificationV2PowerChain:
    item = _object(value, "power_chain")
    names = tuple(Nano3QualificationV2PowerChain.__dataclass_fields__)
    _keys(item, names, "power_chain")
    return Nano3QualificationV2PowerChain(
        _text(item["fixture_id"], "power_chain.fixture_id"),
        _text(item["station_id"], "power_chain.station_id"),
        _text(item["controller_id"], "power_chain.controller_id"),
        _sha(
            item["controller_firmware_sha256"],
            "power_chain.controller_firmware_sha256",
        ),
        _text(item["charger_asset_id"], "power_chain.charger_asset_id"),
        _sha(item["charger_identity_sha256"], "power_chain.charger_identity_sha256"),
        _text(item["cable_asset_id"], "power_chain.cable_asset_id"),
        _sha(item["cable_identity_sha256"], "power_chain.cable_identity_sha256"),
    )


def _parse_operating(value: object) -> Nano3QualificationV2OperatingEnvelope:
    item = _object(value, "operating_envelope")
    names = tuple(Nano3QualificationV2OperatingEnvelope.__dataclass_fields__)
    _keys(item, names, "operating_envelope")
    envelope = Nano3QualificationV2OperatingEnvelope(
        _integer(
            item["minimum_fan_rpm"],
            "operating_envelope.minimum_fan_rpm",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_FAN_RPM,
        ),
        _integer(
            item["maximum_inlet_temperature_millic"],
            "operating_envelope.maximum_inlet_temperature_millic",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC,
        ),
        _integer(
            item["maximum_outlet_temperature_millic"],
            "operating_envelope.maximum_outlet_temperature_millic",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC,
        ),
        _integer(
            item["heartbeat_timeout_ms"],
            "operating_envelope.heartbeat_timeout_ms",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_HEARTBEAT_MS,
        ),
    )
    if envelope.maximum_inlet_temperature_millic > (
        envelope.maximum_outlet_temperature_millic
    ):
        raise Nano3ProductionQualificationV2Error(
            "inlet temperature limit cannot exceed outlet limit"
        )
    return envelope


def _parse_measurement(value: object) -> Nano3QualificationV2MeasurementSummary:
    item = _object(value, "measurement")
    names = tuple(Nano3QualificationV2MeasurementSummary.__dataclass_fields__)
    _keys(item, names, "measurement")
    if item["schema"] != NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_SCHEMA:
        raise Nano3ProductionQualificationV2Error("unsupported measurement-summary schema")
    measurement = Nano3QualificationV2MeasurementSummary(
        schema=NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_SCHEMA,
        measurement_record_sha256=_sha(
            item["measurement_record_sha256"], "measurement.measurement_record_sha256"
        ),
        acquisition_envelope_sha256=_sha(
            item["acquisition_envelope_sha256"],
            "measurement.acquisition_envelope_sha256",
        ),
        cutoff_trace_set_sha256=_sha(
            item["cutoff_trace_set_sha256"], "measurement.cutoff_trace_set_sha256"
        ),
        fault_matrix_sha256=_sha(
            item["fault_matrix_sha256"], "measurement.fault_matrix_sha256"
        ),
        calibration_manifest_sha256=_sha(
            item["calibration_manifest_sha256"],
            "measurement.calibration_manifest_sha256",
        ),
        charger_qualification_sha256=_sha(
            item["charger_qualification_sha256"],
            "measurement.charger_qualification_sha256",
        ),
        cable_qualification_sha256=_sha(
            item["cable_qualification_sha256"],
            "measurement.cable_qualification_sha256",
        ),
        thermal_soak_sha256=_sha(
            item["thermal_soak_sha256"], "measurement.thermal_soak_sha256"
        ),
        factory_restore_sha256=_sha(
            item["factory_restore_sha256"], "measurement.factory_restore_sha256"
        ),
        evidence_manifest_sha256=_sha(
            item["evidence_manifest_sha256"], "measurement.evidence_manifest_sha256"
        ),
        topology=_text(item["topology"], "measurement.topology"),
        maximum_safe_cutoff_ms=_integer(
            item["maximum_safe_cutoff_ms"],
            "measurement.maximum_safe_cutoff_ms",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_CUTOFF_MS,
        ),
        worst_case_contactor_release_ms=_integer(
            item["worst_case_contactor_release_ms"],
            "measurement.worst_case_contactor_release_ms",
            0,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_CUTOFF_MS,
        ),
        worst_case_hash_stop_ms=_integer(
            item["worst_case_hash_stop_ms"],
            "measurement.worst_case_hash_stop_ms",
            0,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_CUTOFF_MS,
        ),
        worst_case_rail_collapse_ms=_integer(
            item["worst_case_rail_collapse_ms"],
            "measurement.worst_case_rail_collapse_ms",
            0,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_CUTOFF_MS,
        ),
        worst_case_watchdog_expiry_to_cut_ms=_integer(
            item["worst_case_watchdog_expiry_to_cut_ms"],
            "measurement.worst_case_watchdog_expiry_to_cut_ms",
            0,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_CUTOFF_MS,
        ),
        maximum_post_cut_temperature_rise_millic=_integer(
            item["maximum_post_cut_temperature_rise_millic"],
            "measurement.maximum_post_cut_temperature_rise_millic",
            0,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC,
        ),
        worst_case_post_cut_temperature_rise_millic=_integer(
            item["worst_case_post_cut_temperature_rise_millic"],
            "measurement.worst_case_post_cut_temperature_rise_millic",
            0,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC,
        ),
        maximum_post_cut_peak_temperature_millic=_integer(
            item["maximum_post_cut_peak_temperature_millic"],
            "measurement.maximum_post_cut_peak_temperature_millic",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC,
        ),
        worst_case_post_cut_peak_temperature_millic=_integer(
            item["worst_case_post_cut_peak_temperature_millic"],
            "measurement.worst_case_post_cut_peak_temperature_millic",
            1,
            NANO3_PRODUCTION_QUALIFICATION_V2_MAX_TEMP_MILLIC,
        ),
        campaign_completed_at_utc=_integer(
            item["campaign_completed_at_utc"],
            "measurement.campaign_completed_at_utc",
            1,
            2**63 - 1,
        ),
    )
    if measurement.topology != NANO3_PRODUCTION_QUALIFICATION_V2_TOPOLOGY:
        raise Nano3ProductionQualificationV2Error("qualification topology differs from policy")
    cutoff_values = (
        measurement.worst_case_contactor_release_ms,
        measurement.worst_case_hash_stop_ms,
        measurement.worst_case_rail_collapse_ms,
        measurement.worst_case_watchdog_expiry_to_cut_ms,
    )
    if any(value > measurement.maximum_safe_cutoff_ms for value in cutoff_values):
        raise Nano3ProductionQualificationV2Error(
            "measured cutoff bound exceeds maximum safe cutoff"
        )
    if measurement.worst_case_post_cut_temperature_rise_millic > (
        measurement.maximum_post_cut_temperature_rise_millic
    ):
        raise Nano3ProductionQualificationV2Error(
            "measured post-cut rise exceeds qualified maximum"
        )
    if measurement.worst_case_post_cut_peak_temperature_millic > (
        measurement.maximum_post_cut_peak_temperature_millic
    ):
        raise Nano3ProductionQualificationV2Error(
            "measured post-cut peak exceeds qualified maximum"
        )
    return measurement


def _parse_proof(value: object) -> Nano3QualificationV2MeasurementProof:
    item = _object(value, "measurement_proof")
    names = tuple(Nano3QualificationV2MeasurementProof.__dataclass_fields__)
    _keys(item, names, "measurement_proof")
    if (
        item["algorithm"] != "ed25519"
        or item["detached"] is not True
        or item["role"] != NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_ROLE
        or item["purpose"] != NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_PURPOSE
    ):
        raise Nano3ProductionQualificationV2Error("measurement proof policy differs")
    public_key_hex = _text(item["public_key_hex"], "measurement_proof.public_key_hex", 64)
    signature_hex = _text(item["signature_hex"], "measurement_proof.signature_hex", 128)
    if len(public_key_hex) != 64 or any(c not in "0123456789abcdef" for c in public_key_hex):
        raise Nano3ProductionQualificationV2Error("measurement public key hex is invalid")
    if len(signature_hex) != 128 or any(c not in "0123456789abcdef" for c in signature_hex):
        raise Nano3ProductionQualificationV2Error("measurement signature hex is invalid")
    return Nano3QualificationV2MeasurementProof(
        "ed25519",
        _key_id(item["key_id"], "measurement_proof.key_id"),
        True,
        NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_ROLE,
        NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_PURPOSE,
        public_key_hex,
        signature_hex,
    )


def _parse_approval(
    value: object, measurement: Nano3QualificationV2MeasurementSummary
) -> Nano3QualificationV2Approval:
    item = _object(value, "approval")
    names = tuple(Nano3QualificationV2Approval.__dataclass_fields__)
    _keys(item, names, "approval")
    if item["scope"] != NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE:
        raise Nano3ProductionQualificationV2Error("qualification approval scope differs")
    approval = Nano3QualificationV2Approval(
        NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE,
        _true(
            item["destructive_flash_under_interlock_authorized"],
            "approval.destructive_flash_under_interlock_authorized",
        ),
        _integer(item["valid_from_utc"], "approval.valid_from_utc", 1, 2**63 - 1),
        _integer(item["valid_until_utc"], "approval.valid_until_utc", 1, 2**63 - 1),
    )
    if not (
        measurement.campaign_completed_at_utc
        <= approval.valid_from_utc
        < approval.valid_until_utc
    ):
        raise Nano3ProductionQualificationV2Error("qualification validity chronology is invalid")
    if (
        approval.valid_until_utc - approval.valid_from_utc
        > NANO3_PRODUCTION_QUALIFICATION_V2_MAX_VALIDITY_SECONDS
    ):
        raise Nano3ProductionQualificationV2Error("qualification validity exceeds 90 days")
    return approval


def _parse_signer(value: object) -> Nano3QualificationV2Signer:
    item = _object(value, "signer")
    names = tuple(Nano3QualificationV2Signer.__dataclass_fields__)
    _keys(item, names, "signer")
    if (
        item["algorithm"] != "ed25519"
        or item["detached"] is not True
        or item["role"] != NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_ROLE
        or item["purpose"] != NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_PURPOSE
    ):
        raise Nano3ProductionQualificationV2Error("safety signer policy differs")
    return Nano3QualificationV2Signer(
        "ed25519",
        _key_id(item["key_id"], "signer.key_id"),
        True,
        NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_ROLE,
        NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_PURPOSE,
    )


def parse_nano3_production_qualification_v2(
    record_bytes: bytes,
) -> Nano3ProductionQualificationV2:
    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_PRODUCTION_QUALIFICATION_V2_MAX_BYTES
    ):
        raise Nano3ProductionQualificationV2Error(
            "production qualification v2 must be bounded immutable bytes"
        )
    _depth_guard(record_bytes)
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3ProductionQualificationV2Error:
        raise
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3ProductionQualificationV2Error(
            f"cannot parse production qualification v2: {exc}"
        ) from exc
    root = _object(root, "root")
    names = tuple(Nano3ProductionQualificationV2.__dataclass_fields__)
    _keys(root, names, "root")
    if canonical_nano3_production_qualification_v2_bytes(root) != record_bytes:
        raise Nano3ProductionQualificationV2Error(
            "production qualification v2 is not canonical deterministic ASCII JSON"
        )
    if root["schema"] != NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA:
        raise Nano3ProductionQualificationV2Error("unsupported production qualification schema")
    if root["record_generation"] != 2:
        raise Nano3ProductionQualificationV2Error("qualification generation must be exactly 2")
    trust = _parse_trust(root["trust"])
    measurement = _parse_measurement(root["measurement"])
    proof = _parse_proof(root["measurement_proof"])
    approval = _parse_approval(root["approval"], measurement)
    signer = _parse_signer(root["signer"])
    if proof.key_id != trust.measurement_authority_key_id:
        raise Nano3ProductionQualificationV2Error("measurement proof key differs from trust")
    if signer.key_id != trust.safety_authority_key_id:
        raise Nano3ProductionQualificationV2Error("safety signer key differs from trust")
    return Nano3ProductionQualificationV2(
        NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA,
        _uuid(root["qualification_id"], "qualification_id"),
        2,
        trust,
        _parse_target(root["target"]),
        _parse_power_chain(root["power_chain"]),
        _parse_operating(root["operating_envelope"]),
        measurement,
        proof,
        approval,
        signer,
    )


def build_nano3_production_qualification_v2(
    *,
    expected_bindings: Nano3ProductionQualificationV2ExpectedBindings,
    measurement_signature: bytes,
    measurement_public_key: bytes,
) -> bytes:
    if type(expected_bindings) is not Nano3ProductionQualificationV2ExpectedBindings:
        raise Nano3ProductionQualificationV2Error(
            "expected bindings must use the exact qualification v2 class"
        )
    if type(measurement_signature) is not bytes or len(measurement_signature) != 64:
        raise Nano3ProductionQualificationV2Error(
            "measurement signature must be exactly 64 immutable bytes"
        )
    if type(measurement_public_key) is not bytes or len(measurement_public_key) != 32:
        raise Nano3ProductionQualificationV2Error(
            "measurement public key must be exactly 32 immutable bytes"
        )
    qualification = Nano3ProductionQualificationV2(
        NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA,
        expected_bindings.qualification_id,
        expected_bindings.record_generation,
        expected_bindings.trust,
        expected_bindings.target,
        expected_bindings.power_chain,
        expected_bindings.operating_envelope,
        expected_bindings.measurement,
        Nano3QualificationV2MeasurementProof(
            "ed25519",
            expected_bindings.trust.measurement_authority_key_id,
            True,
            NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_ROLE,
            NANO3_PRODUCTION_QUALIFICATION_V2_MEASUREMENT_PURPOSE,
            measurement_public_key.hex(),
            measurement_signature.hex(),
        ),
        expected_bindings.approval,
        Nano3QualificationV2Signer(
            "ed25519",
            expected_bindings.trust.safety_authority_key_id,
            True,
            NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_ROLE,
            NANO3_PRODUCTION_QUALIFICATION_V2_SAFETY_PURPOSE,
        ),
    )
    raw = canonical_nano3_production_qualification_v2_bytes(asdict(qualification))
    parse_nano3_production_qualification_v2(raw)
    return raw


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    return (
        (x1 * y2 + y1 * x2)
        * pow((1 + product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD)
        % _ED25519_FIELD,
        (y1 * y2 + x1 * x2)
        * pow((1 - product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD)
        % _ED25519_FIELD,
    )


def _ed25519_multiply(scalar: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_public_key(public_key: object, context: str) -> bytes:
    if type(public_key) is not bytes or len(public_key) != 32:
        raise Nano3ProductionQualificationV2Error(
            f"{context} public key must be exactly 32 immutable bytes"
        )
    encoded = int.from_bytes(public_key, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3ProductionQualificationV2Error(f"{context} key is non-canonical")
    y2 = y * y % _ED25519_FIELD
    denominator = (_ED25519_D * y2 + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3ProductionQualificationV2Error(f"{context} key is off-curve")
    x2 = (y2 - 1) * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x2, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x2:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x2:
        raise Nano3ProductionQualificationV2Error(f"{context} key is off-curve")
    if x & 1 != sign:
        x = (-x) % _ED25519_FIELD
    if x == 0 and sign:
        raise Nano3ProductionQualificationV2Error(f"{context} sign bit is non-canonical")
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3ProductionQualificationV2Error(f"{context} key is small-order")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3ProductionQualificationV2Error(f"{context} key is not prime-order")
    return public_key


def _validate_signature(signature: object, context: str) -> bytes:
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3ProductionQualificationV2Error(
            f"{context} signature must be exactly 64 immutable bytes"
        )
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3ProductionQualificationV2Error(
            f"{context} signature scalar is non-canonical"
        )
    return signature


def _verify_signature(
    record: bytes,
    signature: bytes,
    public_key: bytes,
    key_id: str,
    context: str,
) -> str:
    key = _validate_public_key(public_key, context)
    admitted_signature = _validate_signature(signature, context)
    key_sha256 = hashlib.sha256(key).hexdigest()
    if key_id != "ed25519-sha256:" + key_sha256:
        raise Nano3ProductionQualificationV2Error(
            f"{context} key ID differs from supplied public key"
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(admitted_signature, record)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3ProductionQualificationV2Error(
            f"{context} detached signature is invalid"
        ) from exc
    return key_sha256


def verify_nano3_production_qualification_v2(
    *,
    record_bytes: bytes,
    signature: bytes,
    safety_public_key: bytes,
    expected_bindings: Nano3ProductionQualificationV2ExpectedBindings,
    verification_time_utc: int,
) -> Nano3ProductionQualificationV2Verification:
    qualification = parse_nano3_production_qualification_v2(record_bytes)
    measurement_public_key = bytes.fromhex(qualification.measurement_proof.public_key_hex)
    measurement_signature = bytes.fromhex(qualification.measurement_proof.signature_hex)
    expected_raw = build_nano3_production_qualification_v2(
        expected_bindings=expected_bindings,
        measurement_signature=measurement_signature,
        measurement_public_key=measurement_public_key,
    )
    if record_bytes != expected_raw:
        raise Nano3ProductionQualificationV2Error(
            "qualification differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if not qualification.approval.valid_from_utc <= now < qualification.approval.valid_until_utc:
        raise Nano3ProductionQualificationV2Error(
            "qualification is not valid at the verification time"
        )
    measurement_bytes = canonical_nano3_production_qualification_v2_measurement_bytes(
        qualification.measurement
    )
    measurement_key_sha256 = _verify_signature(
        measurement_bytes,
        measurement_signature,
        measurement_public_key,
        qualification.trust.measurement_authority_key_id,
        "measurement authority",
    )
    safety_key_sha256 = _verify_signature(
        record_bytes,
        signature,
        safety_public_key,
        qualification.trust.safety_authority_key_id,
        "safety authority",
    )
    if measurement_key_sha256 == safety_key_sha256:
        raise Nano3ProductionQualificationV2Error(
            "measurement and safety public keys are not distinct"
        )
    return Nano3ProductionQualificationV2Verification(
        qualification=qualification,
        qualification_sha256=hashlib.sha256(record_bytes).hexdigest(),
        measurement_summary_sha256=hashlib.sha256(measurement_bytes).hexdigest(),
        safety_public_key_sha256=safety_key_sha256,
        measurement_public_key_sha256=measurement_key_sha256,
        verification_time_utc=now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("canonical_nano3_")
    or name.startswith("build_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("verify_nano3_")
]
