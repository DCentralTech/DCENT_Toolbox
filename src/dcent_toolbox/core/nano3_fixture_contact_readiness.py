# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure, fail-closed Nano 3 fixture pre-contact evidence verification.

Every positive-looking physical statement is explicitly a fixture claim.  The
verifier authenticates canonical bytes and checks independently pinned values,
but performs no clock, fixture, persistence, USB, network, signing, or control
I/O.  Returning normally never grants device-contact or mutation authority.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_recovery_set_binding import (
    Nano3RecoverySetBindingError,
    Nano3RecoverySetExpectedBindings,
    build_nano3_recovery_set_binding,
    nano3_recovery_set_binding_sha256,
    parse_nano3_recovery_set_binding,
)


NANO3_FIXTURE_CONTACT_READINESS_SCHEMA = "dcent.nano3.fixture-contact-readiness.v2"
NANO3_FIXTURE_CONTACT_READINESS_HISTORICAL_SCHEMA = (
    "dcent.nano3.fixture-contact-readiness.v1"
)
NANO3_FIXTURE_CONTACT_READINESS_DOMAIN = NANO3_FIXTURE_CONTACT_READINESS_SCHEMA
NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA = "dcent.nano3.fixture-contact-evidence.v1"
NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA = "dcent.nano3.fixture-contact-durable-predecessor.v1"
NANO3_FIXTURE_CONTACT_PROFILE_DOMAIN = (
    "dcent.nano3.fixture-contact-threshold-acquisition-profile.v1"
)
NANO3_FIXTURE_CONTACT_LABEL_DOMAIN = "dcent.nano3.fixture-contact-label-correlation.v1"
NANO3_FIXTURE_CONTACT_ANTI_SWAP_DOMAIN = "dcent.nano3.fixture-contact-anti-swap.v1"
NANO3_FIXTURE_CONTACT_COUNTER_DOMAIN = "dcent.nano3.fixture-contact-counter-domain.v1"
NANO3_FIXTURE_CONTACT_PAYLOAD_DOMAIN = "dcent.nano3.fixture-contact-evidence-payload.v1"
NANO3_FIXTURE_CONTACT_MEDIUM_IDENTITY_DOMAIN = (
    "dcent.nano3.fixture-contact-recovery-medium-identity.v1"
)
NANO3_FIXTURE_CONTACT_READINESS_MAX_BYTES = 64 * 1024
NANO3_FIXTURE_CONTACT_EVIDENCE_MAX_BYTES = 64 * 1024
NANO3_FIXTURE_CONTACT_SIGNATURE_BYTES = 64
NANO3_FIXTURE_CONTACT_MAX_TTL_SECONDS = 30
NANO3_FIXTURE_CONTACT_MAX_AGE_SECONDS = 30
NANO3_FIXTURE_CONTACT_FUTURE_SKEW_SECONDS = 5
NANO3_FIXTURE_CONTACT_MAX_FINAL_SNAPSHOT_SPAN_SECONDS = 5
NANO3_FIXTURE_CONTACT_MAX_JSON_DEPTH = 10
NANO3_FIXTURE_CONTACT_TARGET_PROFILE = "canaan-avalon-nano3"
NANO3_FIXTURE_CONTACT_IDENTITY_SCOPE = "fixture-label-correlation-only"
NANO3_FIXTURE_CONTACT_TOPOLOGY = "fixture-dual-series-contactors-usbc-pd-nano3-v1"
NANO3_FIXTURE_CONTACT_MEDIA_IDENTITY_METHOD = "fixture-claimed-controller-readback-sha256"
NANO3_FIXTURE_CONTACT_THRESHOLD_PROFILE = "nano3-precontact-zero-energy-thresholds-v1"
NANO3_FIXTURE_CONTACT_OBSERVER_ROLE = "contact-readiness-observer"
NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE = "pre-contact-observation"
NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE = "durable-counter-checkpoint-authority"
NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE = "pre-contact-predecessor-checkpoint"
NANO3_FIXTURE_CONTACT_SAFETY_ROLE = "pre-contact-safety-observer"
NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE = "pre-contact-safety-acquisition"
NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE = "pre-contact-recovery-readback-attestation"
NANO3_FIXTURE_CONTACT_RECEIPT_REFERENCE_SEMANTICS = (
    "historical-recovery-receipt-sha256-structural-reference-only-v1"
)

_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF
_MIN_TEMPERATURE = -100_000
_MAX_TEMPERATURE = 200_000
_ED25519_FIELD = (1 << 255) - 19
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)
_PLACEHOLDERS = frozenset(
    {"placeholder", "changeme", "todo", "tbd", "unknown", "unset", "none", "null"}
)


class Nano3FixtureContactReadinessError(RuntimeError):
    """A contact-readiness record or its raw evidence failed closed."""


@dataclass(frozen=True)
class Nano3FixtureContactSession:
    session_id: str
    campaign_id: str
    host_challenge: str


@dataclass(frozen=True)
class Nano3FixtureContactIdentity:
    fixture_asset_id: str
    fixture_firmware_revision: str
    fixture_firmware_sha256: str
    station_asset_id: str
    station_firmware_revision: str
    station_firmware_sha256: str
    controller_asset_id: str
    controller_firmware_revision: str
    controller_firmware_sha256: str
    fixture_key_id: str


@dataclass(frozen=True)
class Nano3FixtureContactTarget:
    target_profile: str
    fixture_label_id: str
    fixture_label_correlation_sha256: str
    identity_scope: str


@dataclass(frozen=True)
class Nano3FixtureContactReleaseBindings:
    release_manifest_sha256: str
    image_sha256: str
    rollback_sha256: str
    loader_sha256: str
    qualification_record_sha256: str
    protected_evidence_sha256: str
    fixture_run_receipt_sha256: str
    protected_proof_sha256: str
    permit_sha256: str
    permit_nonce: str


@dataclass(frozen=True)
class Nano3FixtureContactRecoveryBindings:
    recovery_capsule_sha256: str
    recovery_set_binding_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactPowerChain:
    power_fixture_asset_id: str
    power_fixture_serial: str
    charger_asset_id: str
    charger_serial: str
    cable_asset_id: str
    cable_serial: str
    topology: str


@dataclass(frozen=True)
class Nano3FixtureContactRecoveryMedium:
    role: str
    asset_id: str
    serial: str
    hardware_identity_digest: str
    identity_method: str
    presence_latch_state: str
    immutable_prefix_offset: int
    immutable_prefix_size_bytes: int
    immutable_prefix_sha256: str
    opaque_journal_offset: int
    opaque_journal_size_bytes: int
    opaque_journal_status: str
    predecessor_checkpoint_id: str
    predecessor_checkpoint_sha256: str
    current_checkpoint_id: str
    current_checkpoint_sha256: str
    fixture_counter: int
    receipt_session_id: str
    receipt_reference_semantics: str
    historical_recovery_receipt_sha256: str
    historical_receipt_issued_at_utc: int
    historical_receipt_verified_at_utc: int
    historical_receipt_expires_at_utc: int
    acquisition_id: str
    acquired_at_utc: int
    acquisition_digest: str
    hardware_attestation_id: str
    hardware_attestation_digest: str


@dataclass(frozen=True)
class Nano3FixtureContactMeasurement:
    channel_id: str
    unit: str
    calibration_id: str
    calibration_sha256: str
    sample_id: str
    acquisition_id: str
    sampled_at_utc: int
    sample_sha256: str
    measured_value: int
    uncertainty: int


@dataclass(frozen=True)
class Nano3FixtureContactContactorChannel:
    channel_id: str
    command_state: str
    command_acquisition_id: str
    command_sampled_at_utc: int
    command_sample_sha256: str
    edm_state: str
    edm_acquisition_id: str
    edm_sampled_at_utc: int
    edm_sample_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactWatchdog:
    source_id: str
    state: str
    heartbeat_id: str
    heartbeat_at_utc: int
    heartbeat_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactEstopLoop:
    source_id: str
    state: str
    acquisition_id: str
    sampled_at_utc: int
    sample_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactUsbLatch:
    source_id: str
    state: str
    acquisition_id: str
    sampled_at_utc: int
    sample_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactSafetyState:
    contactor_a: Nano3FixtureContactContactorChannel
    contactor_b: Nano3FixtureContactContactorChannel
    estop: Nano3FixtureContactEstopLoop
    watchdog_a: Nano3FixtureContactWatchdog
    watchdog_b: Nano3FixtureContactWatchdog
    rail_state: str
    rail: Nano3FixtureContactMeasurement
    current_state: str
    current: Nano3FixtureContactMeasurement
    sensor_plausibility_state: str
    thermal_inputs_state: str
    fixture_temperature: Nano3FixtureContactMeasurement
    charger_temperature: Nano3FixtureContactMeasurement
    cable_temperature: Nano3FixtureContactMeasurement
    anti_swap_continuity_state: str
    anti_swap_source_id: str
    anti_swap_acquisition_id: str
    anti_swap_sampled_at_utc: int
    anti_swap_sample_sha256: str
    anti_swap_binding_sha256: str
    target_hash_power_state: str
    usb_latch: Nano3FixtureContactUsbLatch
    threshold_profile: str
    threshold_acquisition_profile_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactCounterState:
    counter_domain: str
    predecessor_checkpoint_id: str
    predecessor_checkpoint_sha256: str
    predecessor_counter: int
    current_counter: int


@dataclass(frozen=True)
class Nano3FixtureContactValidity:
    issued_at_utc: int
    observed_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3FixtureContactSigner:
    algorithm: str
    fixture_key_id: str
    role: str
    purpose: str
    signature_format: str


@dataclass(frozen=True)
class Nano3FixtureContactReadiness:
    schema: str
    domain: str
    session: Nano3FixtureContactSession
    fixture: Nano3FixtureContactIdentity
    target: Nano3FixtureContactTarget
    release: Nano3FixtureContactReleaseBindings
    recovery: Nano3FixtureContactRecoveryBindings
    power_chain: Nano3FixtureContactPowerChain
    recovery_media: Tuple[Nano3FixtureContactRecoveryMedium, ...]
    safety: Nano3FixtureContactSafetyState
    counter: Nano3FixtureContactCounterState
    validity: Nano3FixtureContactValidity
    signer: Nano3FixtureContactSigner


@dataclass(frozen=True)
class Nano3FixtureContactChannelThreshold:
    unit: str
    minimum_with_uncertainty: int
    maximum_with_uncertainty: int
    maximum_uncertainty: int


@dataclass(frozen=True)
class Nano3FixtureContactThresholds:
    rail: Nano3FixtureContactChannelThreshold
    current: Nano3FixtureContactChannelThreshold
    fixture_temperature: Nano3FixtureContactChannelThreshold
    charger_temperature: Nano3FixtureContactChannelThreshold
    cable_temperature: Nano3FixtureContactChannelThreshold


@dataclass(frozen=True)
class Nano3FixtureContactRoleAuthorization:
    role: str
    purpose: str
    key_id: str
    public_key_sha256: str


@dataclass(frozen=True)
class Nano3FixtureContactReadinessExpectedBindings:
    session: Nano3FixtureContactSession
    fixture: Nano3FixtureContactIdentity
    target: Nano3FixtureContactTarget
    release: Nano3FixtureContactReleaseBindings
    recovery: Nano3FixtureContactRecoveryBindings
    power_chain: Nano3FixtureContactPowerChain
    recovery_media: Tuple[Nano3FixtureContactRecoveryMedium, ...]
    safety: Nano3FixtureContactSafetyState
    thresholds: Nano3FixtureContactThresholds
    counter: Nano3FixtureContactCounterState
    validity: Nano3FixtureContactValidity
    signer: Nano3FixtureContactSigner
    readiness_key_authorization: Nano3FixtureContactRoleAuthorization
    checkpoint_key_authorization: Nano3FixtureContactRoleAuthorization
    safety_key_authorization: Nano3FixtureContactRoleAuthorization
    recovery_medium_key_authorizations: Tuple[Nano3FixtureContactRoleAuthorization, ...]
    recovery_set_expected_bindings: Nano3RecoverySetExpectedBindings


@dataclass(frozen=True)
class Nano3FixtureContactEvidenceEnvelope:
    schema: str
    domain: str
    role: str
    purpose: str
    session: Nano3FixtureContactSession
    fixture_asset_id: str
    station_asset_id: str
    controller_asset_id: str
    fixture_key_id: str
    target_label_correlation_sha256: str
    anti_swap_binding_sha256: str
    payload_type: str
    payload_sha256: str
    validity: Nano3FixtureContactValidity
    signer: Nano3FixtureContactSigner


@dataclass(frozen=True)
class Nano3FixtureContactDurableCheckpoint:
    schema: str
    domain: str
    role: str
    purpose: str
    checkpoint_id: str
    session: Nano3FixtureContactSession
    fixture_asset_id: str
    controller_asset_id: str
    fixture_key_id: str
    counter_domain: str
    predecessor_counter: int
    committed_at_utc: int
    outcome: str
    signer: Nano3FixtureContactSigner


@dataclass(frozen=True)
class Nano3FixtureContactReadinessVerification:
    record: Nano3FixtureContactReadiness
    record_sha256: str
    fixture_key_id: str
    verification_time_utc: int
    trusted_time_proven: bool = field(default=False, init=False)
    physical_state_proven: bool = field(default=False, init=False)
    recovery_media_identity_proven: bool = field(default=False, init=False)
    recovery_media_durability_proven: bool = field(default=False, init=False)
    recovery_structural_verification_proven: bool = field(default=False, init=False)
    historical_recovery_receipt_signatures_verified: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    target_fixture_label_identity_proven: bool = field(default=False, init=False)
    fixture_key_trusted: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical(value: Mapping[str, object], context: str) -> bytes:
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3FixtureContactReadinessError(
            f"{context} cannot be serialized canonically: {exc}"
        ) from exc
    return (text + "\n").encode("ascii")


def canonical_nano3_fixture_contact_readiness_bytes(
    record: Mapping[str, object],
) -> bytes:
    return _canonical(record, "contact-readiness record")


def canonical_nano3_fixture_contact_evidence_bytes(
    envelope: Mapping[str, object],
) -> bytes:
    return _canonical(envelope, "contact evidence envelope")


def canonical_nano3_fixture_contact_checkpoint_bytes(
    checkpoint: Mapping[str, object],
) -> bytes:
    return _canonical(checkpoint, "durable predecessor checkpoint")


def _domain_sha256(domain: str, value: Mapping[str, object]) -> str:
    return hashlib.sha256((domain + "\x00").encode("ascii") + _canonical(value, domain)).hexdigest()


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureContactReadinessError(f"record repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3FixtureContactReadinessError(f"record contains non-integer number {value!r}")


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
            if depth > NANO3_FIXTURE_CONTACT_MAX_JSON_DEPTH:
                raise Nano3FixtureContactReadinessError("record nesting is excessive")
        elif byte in (0x7D, 0x5D):
            depth -= 1


def _load_canonical(raw: bytes, maximum: int, context: str) -> Dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureContactReadinessError(f"{context} must be bounded immutable bytes")
    _depth_guard(raw)
    try:
        decoded = raw.decode("ascii")
        value = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3FixtureContactReadinessError:
        raise
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3FixtureContactReadinessError(
            f"{context} is invalid canonical JSON: {exc}"
        ) from exc
    if not isinstance(value, dict):
        raise Nano3FixtureContactReadinessError(f"{context} must be an object")
    if _canonical(value, context) != raw:
        raise Nano3FixtureContactReadinessError(f"{context} is not canonical ASCII JSON")
    return value


def _keys(value: Mapping[str, object], expected: Sequence[str], context: str) -> None:
    actual = set(value)
    wanted = set(expected)
    if actual != wanted:
        raise Nano3FixtureContactReadinessError(
            f"{context} keys mismatch: missing={sorted(wanted - actual)}, "
            f"unknown={sorted(actual - wanted)}"
        )


def _object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3FixtureContactReadinessError(f"{context} must be an object")
    return value


def _array(value: object, context: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise Nano3FixtureContactReadinessError(f"{context} must be an array")
    return value


def _token(value: object, context: str, maximum: int = 160) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(char) < 0x21 or ord(char) > 0x7E for char in value)
        or value.lower().strip("-_.") in _PLACEHOLDERS
    ):
        raise Nano3FixtureContactReadinessError(
            f"{context} must be bounded printable non-placeholder ASCII without whitespace"
        )
    return value


def _sha(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or value == "0" * 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise Nano3FixtureContactReadinessError(f"{context} must be nonzero lowercase SHA-256")
    return value


def _key_id(value: object, context: str) -> str:
    result = _token(value, context, 80)
    if not result.startswith("ed25519-sha256:"):
        raise Nano3FixtureContactReadinessError(f"{context} must be an Ed25519 key ID")
    _sha(result.removeprefix("ed25519-sha256:"), context)
    return result


def _uuid(value: object, context: str) -> str:
    text = _token(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3FixtureContactReadinessError(f"{context} must be a canonical UUID") from exc
    if not parsed.int or str(parsed) != text:
        raise Nano3FixtureContactReadinessError(f"{context} must be a nonzero canonical UUID")
    return text


def _integer(value: object, context: str, minimum: int = 0, maximum: int = _MAX_INTEGER) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3FixtureContactReadinessError(
            f"{context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _claim(value: object, expected: str, context: str) -> str:
    result = _token(value, context)
    if result != expected:
        raise Nano3FixtureContactReadinessError(
            f"{context} must be exactly fixture claim {expected!r}"
        )
    return result


def _unique(values: Sequence[object], context: str) -> None:
    if len(values) != len(set(values)):
        raise Nano3FixtureContactReadinessError(f"{context} must be unique")


def _session_mapping(value: Nano3FixtureContactSession) -> Dict[str, object]:
    return {
        "session_id": value.session_id,
        "campaign_id": value.campaign_id,
        "host_challenge": value.host_challenge,
    }


def _parse_session(value: object, context: str = "session") -> Nano3FixtureContactSession:
    item = _object(value, context)
    _keys(item, ("session_id", "campaign_id", "host_challenge"), context)
    return Nano3FixtureContactSession(
        session_id=_uuid(item["session_id"], f"{context}.session_id"),
        campaign_id=_uuid(item["campaign_id"], f"{context}.campaign_id"),
        host_challenge=_sha(item["host_challenge"], f"{context}.host_challenge"),
    )


def _signer_mapping(value: Nano3FixtureContactSigner) -> Dict[str, object]:
    return {
        "algorithm": value.algorithm,
        "fixture_key_id": value.fixture_key_id,
        "role": value.role,
        "purpose": value.purpose,
        "signature_format": value.signature_format,
    }


def _parse_signer(value: object, context: str) -> Nano3FixtureContactSigner:
    item = _object(value, context)
    _keys(
        item,
        ("algorithm", "fixture_key_id", "role", "purpose", "signature_format"),
        context,
    )
    result = Nano3FixtureContactSigner(
        algorithm=_token(item["algorithm"], f"{context}.algorithm"),
        fixture_key_id=_key_id(item["fixture_key_id"], f"{context}.fixture_key_id"),
        role=_token(item["role"], f"{context}.role"),
        purpose=_token(item["purpose"], f"{context}.purpose"),
        signature_format=_token(item["signature_format"], f"{context}.signature_format"),
    )
    if result.algorithm != "ed25519" or result.signature_format != "detached-raw-64":
        raise Nano3FixtureContactReadinessError(f"{context} must use detached raw Ed25519")
    return result


def _validity_mapping(value: Nano3FixtureContactValidity) -> Dict[str, object]:
    return {
        "issued_at_utc": value.issued_at_utc,
        "observed_at_utc": value.observed_at_utc,
        "expires_at_utc": value.expires_at_utc,
    }


def _parse_validity(value: object, context: str) -> Nano3FixtureContactValidity:
    item = _object(value, context)
    _keys(item, ("issued_at_utc", "observed_at_utc", "expires_at_utc"), context)
    result = Nano3FixtureContactValidity(
        issued_at_utc=_integer(item["issued_at_utc"], f"{context}.issued_at_utc", 1),
        observed_at_utc=_integer(item["observed_at_utc"], f"{context}.observed_at_utc", 1),
        expires_at_utc=_integer(item["expires_at_utc"], f"{context}.expires_at_utc", 1),
    )
    if not result.issued_at_utc <= result.observed_at_utc < result.expires_at_utc:
        raise Nano3FixtureContactReadinessError(
            f"{context} chronology must be issued <= observed < expires"
        )
    if result.expires_at_utc - result.issued_at_utc > NANO3_FIXTURE_CONTACT_MAX_TTL_SECONDS:
        raise Nano3FixtureContactReadinessError(f"{context} TTL exceeds 30 seconds")
    return result


def _measurement_mapping(value: Nano3FixtureContactMeasurement) -> Dict[str, object]:
    return {
        "channel_id": value.channel_id,
        "unit": value.unit,
        "calibration_id": value.calibration_id,
        "calibration_sha256": value.calibration_sha256,
        "sample_id": value.sample_id,
        "acquisition_id": value.acquisition_id,
        "sampled_at_utc": value.sampled_at_utc,
        "sample_sha256": value.sample_sha256,
        "measured_value": value.measured_value,
        "uncertainty": value.uncertainty,
    }


def _parse_measurement(value: object, context: str) -> Nano3FixtureContactMeasurement:
    item = _object(value, context)
    _keys(
        item,
        (
            "channel_id",
            "unit",
            "calibration_id",
            "calibration_sha256",
            "sample_id",
            "acquisition_id",
            "sampled_at_utc",
            "sample_sha256",
            "measured_value",
            "uncertainty",
        ),
        context,
    )
    return Nano3FixtureContactMeasurement(
        channel_id=_token(item["channel_id"], f"{context}.channel_id"),
        unit=_token(item["unit"], f"{context}.unit"),
        calibration_id=_token(item["calibration_id"], f"{context}.calibration_id"),
        calibration_sha256=_sha(item["calibration_sha256"], f"{context}.calibration_sha256"),
        sample_id=_uuid(item["sample_id"], f"{context}.sample_id"),
        acquisition_id=_uuid(item["acquisition_id"], f"{context}.acquisition_id"),
        sampled_at_utc=_integer(item["sampled_at_utc"], f"{context}.sampled_at_utc", 1),
        sample_sha256=_sha(item["sample_sha256"], f"{context}.sample_sha256"),
        measured_value=_integer(
            item["measured_value"], f"{context}.measured_value", _MIN_TEMPERATURE, _MAX_TEMPERATURE
        ),
        uncertainty=_integer(item["uncertainty"], f"{context}.uncertainty", 1, 100_000),
    )


def _contactor_mapping(value: Nano3FixtureContactContactorChannel) -> Dict[str, object]:
    return {
        "channel_id": value.channel_id,
        "command_state": value.command_state,
        "command_acquisition_id": value.command_acquisition_id,
        "command_sampled_at_utc": value.command_sampled_at_utc,
        "command_sample_sha256": value.command_sample_sha256,
        "edm_state": value.edm_state,
        "edm_acquisition_id": value.edm_acquisition_id,
        "edm_sampled_at_utc": value.edm_sampled_at_utc,
        "edm_sample_sha256": value.edm_sample_sha256,
    }


def _parse_contactor(value: object, context: str) -> Nano3FixtureContactContactorChannel:
    item = _object(value, context)
    _keys(
        item,
        (
            "channel_id",
            "command_state",
            "command_acquisition_id",
            "command_sampled_at_utc",
            "command_sample_sha256",
            "edm_state",
            "edm_acquisition_id",
            "edm_sampled_at_utc",
            "edm_sample_sha256",
        ),
        context,
    )
    result = Nano3FixtureContactContactorChannel(
        channel_id=_token(item["channel_id"], f"{context}.channel_id"),
        command_state=_claim(
            item["command_state"], "fixture-claimed-open", f"{context}.command_state"
        ),
        command_acquisition_id=_uuid(
            item["command_acquisition_id"], f"{context}.command_acquisition_id"
        ),
        command_sampled_at_utc=_integer(
            item["command_sampled_at_utc"], f"{context}.command_sampled_at_utc", 1
        ),
        command_sample_sha256=_sha(
            item["command_sample_sha256"], f"{context}.command_sample_sha256"
        ),
        edm_state=_claim(item["edm_state"], "fixture-claimed-open", f"{context}.edm_state"),
        edm_acquisition_id=_uuid(item["edm_acquisition_id"], f"{context}.edm_acquisition_id"),
        edm_sampled_at_utc=_integer(item["edm_sampled_at_utc"], f"{context}.edm_sampled_at_utc", 1),
        edm_sample_sha256=_sha(item["edm_sample_sha256"], f"{context}.edm_sample_sha256"),
    )
    if result.command_sampled_at_utc > result.edm_sampled_at_utc:
        raise Nano3FixtureContactReadinessError(
            f"{context} command must not be sampled after its EDM confirmation"
        )
    return result


def _watchdog_mapping(value: Nano3FixtureContactWatchdog) -> Dict[str, object]:
    return {
        "source_id": value.source_id,
        "state": value.state,
        "heartbeat_id": value.heartbeat_id,
        "heartbeat_at_utc": value.heartbeat_at_utc,
        "heartbeat_sha256": value.heartbeat_sha256,
    }


def _parse_watchdog(value: object, context: str) -> Nano3FixtureContactWatchdog:
    item = _object(value, context)
    _keys(
        item,
        ("source_id", "state", "heartbeat_id", "heartbeat_at_utc", "heartbeat_sha256"),
        context,
    )
    return Nano3FixtureContactWatchdog(
        source_id=_token(item["source_id"], f"{context}.source_id"),
        state=_claim(item["state"], "fixture-claimed-healthy", f"{context}.state"),
        heartbeat_id=_uuid(item["heartbeat_id"], f"{context}.heartbeat_id"),
        heartbeat_at_utc=_integer(item["heartbeat_at_utc"], f"{context}.heartbeat_at_utc", 1),
        heartbeat_sha256=_sha(item["heartbeat_sha256"], f"{context}.heartbeat_sha256"),
    )


def _estop_mapping(value: Nano3FixtureContactEstopLoop) -> Dict[str, object]:
    return {
        "source_id": value.source_id,
        "state": value.state,
        "acquisition_id": value.acquisition_id,
        "sampled_at_utc": value.sampled_at_utc,
        "sample_sha256": value.sample_sha256,
    }


def _parse_estop(value: object, context: str) -> Nano3FixtureContactEstopLoop:
    item = _object(value, context)
    _keys(
        item, ("source_id", "state", "acquisition_id", "sampled_at_utc", "sample_sha256"), context
    )
    return Nano3FixtureContactEstopLoop(
        source_id=_token(item["source_id"], f"{context}.source_id"),
        state=_claim(item["state"], "fixture-claimed-healthy", f"{context}.state"),
        acquisition_id=_uuid(item["acquisition_id"], f"{context}.acquisition_id"),
        sampled_at_utc=_integer(item["sampled_at_utc"], f"{context}.sampled_at_utc", 1),
        sample_sha256=_sha(item["sample_sha256"], f"{context}.sample_sha256"),
    )


def _usb_mapping(value: Nano3FixtureContactUsbLatch) -> Dict[str, object]:
    return {
        "source_id": value.source_id,
        "state": value.state,
        "acquisition_id": value.acquisition_id,
        "sampled_at_utc": value.sampled_at_utc,
        "sample_sha256": value.sample_sha256,
    }


def _parse_usb(value: object, context: str) -> Nano3FixtureContactUsbLatch:
    item = _object(value, context)
    _keys(
        item, ("source_id", "state", "acquisition_id", "sampled_at_utc", "sample_sha256"), context
    )
    return Nano3FixtureContactUsbLatch(
        source_id=_token(item["source_id"], f"{context}.source_id"),
        state=_claim(item["state"], "fixture-claimed-not-contacted", f"{context}.state"),
        acquisition_id=_uuid(item["acquisition_id"], f"{context}.acquisition_id"),
        sampled_at_utc=_integer(item["sampled_at_utc"], f"{context}.sampled_at_utc", 1),
        sample_sha256=_sha(item["sample_sha256"], f"{context}.sample_sha256"),
    )


def _medium_mapping(value: Nano3FixtureContactRecoveryMedium) -> Dict[str, object]:
    return {
        "role": value.role,
        "asset_id": value.asset_id,
        "serial": value.serial,
        "hardware_identity_digest": value.hardware_identity_digest,
        "identity_method": value.identity_method,
        "presence_latch_state": value.presence_latch_state,
        "immutable_prefix_offset": value.immutable_prefix_offset,
        "immutable_prefix_size_bytes": value.immutable_prefix_size_bytes,
        "immutable_prefix_sha256": value.immutable_prefix_sha256,
        "opaque_journal_offset": value.opaque_journal_offset,
        "opaque_journal_size_bytes": value.opaque_journal_size_bytes,
        "opaque_journal_status": value.opaque_journal_status,
        "predecessor_checkpoint_id": value.predecessor_checkpoint_id,
        "predecessor_checkpoint_sha256": value.predecessor_checkpoint_sha256,
        "current_checkpoint_id": value.current_checkpoint_id,
        "current_checkpoint_sha256": value.current_checkpoint_sha256,
        "fixture_counter": value.fixture_counter,
        "receipt_session_id": value.receipt_session_id,
        "receipt_reference_semantics": value.receipt_reference_semantics,
        "historical_recovery_receipt_sha256": value.historical_recovery_receipt_sha256,
        "historical_receipt_issued_at_utc": value.historical_receipt_issued_at_utc,
        "historical_receipt_verified_at_utc": value.historical_receipt_verified_at_utc,
        "historical_receipt_expires_at_utc": value.historical_receipt_expires_at_utc,
        "acquisition_id": value.acquisition_id,
        "acquired_at_utc": value.acquired_at_utc,
        "acquisition_digest": value.acquisition_digest,
        "hardware_attestation_id": value.hardware_attestation_id,
        "hardware_attestation_digest": value.hardware_attestation_digest,
    }


def _parse_medium(value: object, context: str) -> Nano3FixtureContactRecoveryMedium:
    item = _object(value, context)
    _keys(
        item,
        (
            "role",
            "asset_id",
            "serial",
            "hardware_identity_digest",
            "identity_method",
            "presence_latch_state",
            "immutable_prefix_offset",
            "immutable_prefix_size_bytes",
            "immutable_prefix_sha256",
            "opaque_journal_offset",
            "opaque_journal_size_bytes",
            "opaque_journal_status",
            "predecessor_checkpoint_id",
            "predecessor_checkpoint_sha256",
            "current_checkpoint_id",
            "current_checkpoint_sha256",
            "fixture_counter",
            "receipt_session_id",
            "receipt_reference_semantics",
            "historical_recovery_receipt_sha256",
            "historical_receipt_issued_at_utc",
            "historical_receipt_verified_at_utc",
            "historical_receipt_expires_at_utc",
            "acquisition_id",
            "acquired_at_utc",
            "acquisition_digest",
            "hardware_attestation_id",
            "hardware_attestation_digest",
        ),
        context,
    )
    result = Nano3FixtureContactRecoveryMedium(
        role=_token(item["role"], f"{context}.role"),
        asset_id=_token(item["asset_id"], f"{context}.asset_id"),
        serial=_token(item["serial"], f"{context}.serial"),
        hardware_identity_digest=_sha(
            item["hardware_identity_digest"], f"{context}.hardware_identity_digest"
        ),
        identity_method=_claim(
            item["identity_method"],
            NANO3_FIXTURE_CONTACT_MEDIA_IDENTITY_METHOD,
            f"{context}.identity_method",
        ),
        presence_latch_state=_claim(
            item["presence_latch_state"],
            "fixture-claimed-present-latched",
            f"{context}.presence_latch_state",
        ),
        immutable_prefix_offset=_integer(
            item["immutable_prefix_offset"], f"{context}.immutable_prefix_offset", 0, 0
        ),
        immutable_prefix_size_bytes=_integer(
            item["immutable_prefix_size_bytes"], f"{context}.immutable_prefix_size_bytes", 1
        ),
        immutable_prefix_sha256=_sha(
            item["immutable_prefix_sha256"], f"{context}.immutable_prefix_sha256"
        ),
        opaque_journal_offset=_integer(
            item["opaque_journal_offset"], f"{context}.opaque_journal_offset", 1
        ),
        opaque_journal_size_bytes=_integer(
            item["opaque_journal_size_bytes"], f"{context}.opaque_journal_size_bytes", 1
        ),
        opaque_journal_status=_claim(
            item["opaque_journal_status"],
            "fixture-claimed-opaque-excluded-from-prefix",
            f"{context}.opaque_journal_status",
        ),
        predecessor_checkpoint_id=_uuid(
            item["predecessor_checkpoint_id"], f"{context}.predecessor_checkpoint_id"
        ),
        predecessor_checkpoint_sha256=_sha(
            item["predecessor_checkpoint_sha256"], f"{context}.predecessor_checkpoint_sha256"
        ),
        current_checkpoint_id=_uuid(
            item["current_checkpoint_id"], f"{context}.current_checkpoint_id"
        ),
        current_checkpoint_sha256=_sha(
            item["current_checkpoint_sha256"], f"{context}.current_checkpoint_sha256"
        ),
        fixture_counter=_integer(item["fixture_counter"], f"{context}.fixture_counter", 1),
        receipt_session_id=_uuid(item["receipt_session_id"], f"{context}.receipt_session_id"),
        receipt_reference_semantics=_claim(
            item["receipt_reference_semantics"],
            NANO3_FIXTURE_CONTACT_RECEIPT_REFERENCE_SEMANTICS,
            f"{context}.receipt_reference_semantics",
        ),
        historical_recovery_receipt_sha256=_sha(
            item["historical_recovery_receipt_sha256"],
            f"{context}.historical_recovery_receipt_sha256",
        ),
        historical_receipt_issued_at_utc=_integer(
            item["historical_receipt_issued_at_utc"],
            f"{context}.historical_receipt_issued_at_utc",
            1,
        ),
        historical_receipt_verified_at_utc=_integer(
            item["historical_receipt_verified_at_utc"],
            f"{context}.historical_receipt_verified_at_utc",
            1,
        ),
        historical_receipt_expires_at_utc=_integer(
            item["historical_receipt_expires_at_utc"],
            f"{context}.historical_receipt_expires_at_utc",
            1,
        ),
        acquisition_id=_uuid(item["acquisition_id"], f"{context}.acquisition_id"),
        acquired_at_utc=_integer(item["acquired_at_utc"], f"{context}.acquired_at_utc", 1),
        acquisition_digest=_sha(item["acquisition_digest"], f"{context}.acquisition_digest"),
        hardware_attestation_id=_uuid(
            item["hardware_attestation_id"], f"{context}.hardware_attestation_id"
        ),
        hardware_attestation_digest=_sha(
            item["hardware_attestation_digest"], f"{context}.hardware_attestation_digest"
        ),
    )
    if not (
        result.historical_receipt_issued_at_utc
        <= result.historical_receipt_verified_at_utc
        < result.historical_receipt_expires_at_utc
    ):
        raise Nano3FixtureContactReadinessError(
            f"{context} historical receipt chronology must be issued <= verified < expires"
        )
    return result


def _safety_mapping(value: Nano3FixtureContactSafetyState) -> Dict[str, object]:
    return {
        "contactor_a": _contactor_mapping(value.contactor_a),
        "contactor_b": _contactor_mapping(value.contactor_b),
        "estop": _estop_mapping(value.estop),
        "watchdog_a": _watchdog_mapping(value.watchdog_a),
        "watchdog_b": _watchdog_mapping(value.watchdog_b),
        "rail_state": value.rail_state,
        "rail": _measurement_mapping(value.rail),
        "current_state": value.current_state,
        "current": _measurement_mapping(value.current),
        "sensor_plausibility_state": value.sensor_plausibility_state,
        "thermal_inputs_state": value.thermal_inputs_state,
        "fixture_temperature": _measurement_mapping(value.fixture_temperature),
        "charger_temperature": _measurement_mapping(value.charger_temperature),
        "cable_temperature": _measurement_mapping(value.cable_temperature),
        "anti_swap_continuity_state": value.anti_swap_continuity_state,
        "anti_swap_source_id": value.anti_swap_source_id,
        "anti_swap_acquisition_id": value.anti_swap_acquisition_id,
        "anti_swap_sampled_at_utc": value.anti_swap_sampled_at_utc,
        "anti_swap_sample_sha256": value.anti_swap_sample_sha256,
        "anti_swap_binding_sha256": value.anti_swap_binding_sha256,
        "target_hash_power_state": value.target_hash_power_state,
        "usb_latch": _usb_mapping(value.usb_latch),
        "threshold_profile": value.threshold_profile,
        "threshold_acquisition_profile_sha256": value.threshold_acquisition_profile_sha256,
    }


def _parse_safety(value: object) -> Nano3FixtureContactSafetyState:
    item = _object(value, "safety")
    keys = (
        "contactor_a",
        "contactor_b",
        "estop",
        "watchdog_a",
        "watchdog_b",
        "rail_state",
        "rail",
        "current_state",
        "current",
        "sensor_plausibility_state",
        "thermal_inputs_state",
        "fixture_temperature",
        "charger_temperature",
        "cable_temperature",
        "anti_swap_continuity_state",
        "anti_swap_source_id",
        "anti_swap_acquisition_id",
        "anti_swap_sampled_at_utc",
        "anti_swap_sample_sha256",
        "anti_swap_binding_sha256",
        "target_hash_power_state",
        "usb_latch",
        "threshold_profile",
        "threshold_acquisition_profile_sha256",
    )
    _keys(item, keys, "safety")
    result = Nano3FixtureContactSafetyState(
        contactor_a=_parse_contactor(item["contactor_a"], "safety.contactor_a"),
        contactor_b=_parse_contactor(item["contactor_b"], "safety.contactor_b"),
        estop=_parse_estop(item["estop"], "safety.estop"),
        watchdog_a=_parse_watchdog(item["watchdog_a"], "safety.watchdog_a"),
        watchdog_b=_parse_watchdog(item["watchdog_b"], "safety.watchdog_b"),
        rail_state=_claim(item["rail_state"], "fixture-claimed-off", "safety.rail_state"),
        rail=_parse_measurement(item["rail"], "safety.rail"),
        current_state=_claim(item["current_state"], "fixture-claimed-off", "safety.current_state"),
        current=_parse_measurement(item["current"], "safety.current"),
        sensor_plausibility_state=_claim(
            item["sensor_plausibility_state"],
            "fixture-claimed-plausible",
            "safety.sensor_plausibility_state",
        ),
        thermal_inputs_state=_claim(
            item["thermal_inputs_state"], "fixture-claimed-present", "safety.thermal_inputs_state"
        ),
        fixture_temperature=_parse_measurement(
            item["fixture_temperature"], "safety.fixture_temperature"
        ),
        charger_temperature=_parse_measurement(
            item["charger_temperature"], "safety.charger_temperature"
        ),
        cable_temperature=_parse_measurement(item["cable_temperature"], "safety.cable_temperature"),
        anti_swap_continuity_state=_claim(
            item["anti_swap_continuity_state"],
            "fixture-claimed-continuity-ok",
            "safety.anti_swap_continuity_state",
        ),
        anti_swap_source_id=_token(item["anti_swap_source_id"], "safety.anti_swap_source_id"),
        anti_swap_acquisition_id=_uuid(
            item["anti_swap_acquisition_id"], "safety.anti_swap_acquisition_id"
        ),
        anti_swap_sampled_at_utc=_integer(
            item["anti_swap_sampled_at_utc"],
            "safety.anti_swap_sampled_at_utc",
            1,
        ),
        anti_swap_sample_sha256=_sha(
            item["anti_swap_sample_sha256"], "safety.anti_swap_sample_sha256"
        ),
        anti_swap_binding_sha256=_sha(
            item["anti_swap_binding_sha256"], "safety.anti_swap_binding_sha256"
        ),
        target_hash_power_state=_claim(
            item["target_hash_power_state"],
            "fixture-claimed-isolated",
            "safety.target_hash_power_state",
        ),
        usb_latch=_parse_usb(item["usb_latch"], "safety.usb_latch"),
        threshold_profile=_claim(
            item["threshold_profile"],
            NANO3_FIXTURE_CONTACT_THRESHOLD_PROFILE,
            "safety.threshold_profile",
        ),
        threshold_acquisition_profile_sha256=_sha(
            item["threshold_acquisition_profile_sha256"],
            "safety.threshold_acquisition_profile_sha256",
        ),
    )
    _unique((result.contactor_a.channel_id, result.contactor_b.channel_id), "contactor channel IDs")
    _unique((result.watchdog_a.source_id, result.watchdog_b.source_id), "watchdog source IDs")
    measurements = (
        result.rail,
        result.current,
        result.fixture_temperature,
        result.charger_temperature,
        result.cable_temperature,
    )
    _unique(tuple(sample.channel_id for sample in measurements), "measurement channel IDs")
    _unique(tuple(sample.calibration_id for sample in measurements), "calibration IDs")
    _unique(tuple(sample.sample_id for sample in measurements), "measurement sample IDs")
    _unique(tuple(sample.acquisition_id for sample in measurements), "measurement acquisition IDs")
    _unique(tuple(sample.sample_sha256 for sample in measurements), "measurement sample digests")
    _unique(
        (
            result.contactor_a.channel_id,
            result.contactor_b.channel_id,
            result.watchdog_a.source_id,
            result.watchdog_b.source_id,
            result.estop.source_id,
            result.usb_latch.source_id,
            result.anti_swap_source_id,
            *(sample.channel_id for sample in measurements),
        ),
        "independent safety source/channel IDs",
    )
    _unique(
        (
            result.contactor_a.command_acquisition_id,
            result.contactor_a.edm_acquisition_id,
            result.contactor_b.command_acquisition_id,
            result.contactor_b.edm_acquisition_id,
            result.watchdog_a.heartbeat_id,
            result.watchdog_b.heartbeat_id,
            result.estop.acquisition_id,
            result.usb_latch.acquisition_id,
            result.anti_swap_acquisition_id,
            *(sample.sample_id for sample in measurements),
            *(sample.acquisition_id for sample in measurements),
        ),
        "safety sample/acquisition IDs",
    )
    _unique(
        (
            result.contactor_a.command_sample_sha256,
            result.contactor_a.edm_sample_sha256,
            result.contactor_b.command_sample_sha256,
            result.contactor_b.edm_sample_sha256,
            result.watchdog_a.heartbeat_sha256,
            result.watchdog_b.heartbeat_sha256,
            result.estop.sample_sha256,
            result.usb_latch.sample_sha256,
            result.anti_swap_sample_sha256,
            *(sample.sample_sha256 for sample in measurements),
        ),
        "safety sample digests",
    )
    return result


def _fixture_mapping(value: Nano3FixtureContactIdentity) -> Dict[str, object]:
    return {
        "fixture_asset_id": value.fixture_asset_id,
        "fixture_firmware_revision": value.fixture_firmware_revision,
        "fixture_firmware_sha256": value.fixture_firmware_sha256,
        "station_asset_id": value.station_asset_id,
        "station_firmware_revision": value.station_firmware_revision,
        "station_firmware_sha256": value.station_firmware_sha256,
        "controller_asset_id": value.controller_asset_id,
        "controller_firmware_revision": value.controller_firmware_revision,
        "controller_firmware_sha256": value.controller_firmware_sha256,
        "fixture_key_id": value.fixture_key_id,
    }


def _parse_fixture(value: object) -> Nano3FixtureContactIdentity:
    item = _object(value, "fixture")
    _keys(
        item, tuple(_fixture_mapping(Nano3FixtureContactIdentity(*([""] * 10))).keys()), "fixture"
    )
    result = Nano3FixtureContactIdentity(
        fixture_asset_id=_token(item["fixture_asset_id"], "fixture.fixture_asset_id"),
        fixture_firmware_revision=_token(
            item["fixture_firmware_revision"], "fixture.fixture_firmware_revision"
        ),
        fixture_firmware_sha256=_sha(
            item["fixture_firmware_sha256"], "fixture.fixture_firmware_sha256"
        ),
        station_asset_id=_token(item["station_asset_id"], "fixture.station_asset_id"),
        station_firmware_revision=_token(
            item["station_firmware_revision"], "fixture.station_firmware_revision"
        ),
        station_firmware_sha256=_sha(
            item["station_firmware_sha256"], "fixture.station_firmware_sha256"
        ),
        controller_asset_id=_token(item["controller_asset_id"], "fixture.controller_asset_id"),
        controller_firmware_revision=_token(
            item["controller_firmware_revision"], "fixture.controller_firmware_revision"
        ),
        controller_firmware_sha256=_sha(
            item["controller_firmware_sha256"], "fixture.controller_firmware_sha256"
        ),
        fixture_key_id=_key_id(item["fixture_key_id"], "fixture.fixture_key_id"),
    )
    _unique(
        (result.fixture_asset_id, result.station_asset_id, result.controller_asset_id),
        "fixture/station/controller asset IDs",
    )
    return result


def _power_mapping(value: Nano3FixtureContactPowerChain) -> Dict[str, object]:
    return {
        "power_fixture_asset_id": value.power_fixture_asset_id,
        "power_fixture_serial": value.power_fixture_serial,
        "charger_asset_id": value.charger_asset_id,
        "charger_serial": value.charger_serial,
        "cable_asset_id": value.cable_asset_id,
        "cable_serial": value.cable_serial,
        "topology": value.topology,
    }


def _parse_power(value: object) -> Nano3FixtureContactPowerChain:
    item = _object(value, "power_chain")
    _keys(
        item,
        tuple(_power_mapping(Nano3FixtureContactPowerChain(*([""] * 7))).keys()),
        "power_chain",
    )
    result = Nano3FixtureContactPowerChain(
        power_fixture_asset_id=_token(
            item["power_fixture_asset_id"], "power_chain.power_fixture_asset_id"
        ),
        power_fixture_serial=_token(
            item["power_fixture_serial"], "power_chain.power_fixture_serial"
        ),
        charger_asset_id=_token(item["charger_asset_id"], "power_chain.charger_asset_id"),
        charger_serial=_token(item["charger_serial"], "power_chain.charger_serial"),
        cable_asset_id=_token(item["cable_asset_id"], "power_chain.cable_asset_id"),
        cable_serial=_token(item["cable_serial"], "power_chain.cable_serial"),
        topology=_claim(item["topology"], NANO3_FIXTURE_CONTACT_TOPOLOGY, "power_chain.topology"),
    )
    _unique(
        (result.power_fixture_asset_id, result.charger_asset_id, result.cable_asset_id),
        "power asset IDs",
    )
    _unique(
        (result.power_fixture_serial, result.charger_serial, result.cable_serial), "power serials"
    )
    return result


def nano3_fixture_contact_label_correlation_sha256(
    *,
    session: Nano3FixtureContactSession,
    fixture: Nano3FixtureContactIdentity,
    fixture_label_id: str,
    power_chain: Nano3FixtureContactPowerChain,
) -> str:
    return _domain_sha256(
        NANO3_FIXTURE_CONTACT_LABEL_DOMAIN,
        {
            "campaign_id": session.campaign_id,
            "fixture": _fixture_mapping(fixture),
            "target": {
                "target_profile": NANO3_FIXTURE_CONTACT_TARGET_PROFILE,
                "fixture_label_id": fixture_label_id,
            },
            "power_chain": _power_mapping(power_chain),
        },
    )


def nano3_fixture_contact_counter_domain(
    *, fixture_key_id: str, controller_asset_id: str, campaign_id: str
) -> str:
    digest = _domain_sha256(
        NANO3_FIXTURE_CONTACT_COUNTER_DOMAIN,
        {
            "schema": NANO3_FIXTURE_CONTACT_READINESS_SCHEMA,
            "fixture_key_id": fixture_key_id,
            "controller_asset_id": controller_asset_id,
            "campaign_id": campaign_id,
        },
    )
    return "sha256:" + digest


def nano3_fixture_contact_anti_swap_sha256(
    *,
    session: Nano3FixtureContactSession,
    fixture: Nano3FixtureContactIdentity,
    target: Nano3FixtureContactTarget,
    power_chain: Nano3FixtureContactPowerChain,
    recovery_media: Sequence[Nano3FixtureContactRecoveryMedium],
    anti_swap_source_id: str,
    anti_swap_acquisition_id: str,
    anti_swap_sampled_at_utc: int,
    anti_swap_sample_sha256: str,
) -> str:
    return _domain_sha256(
        NANO3_FIXTURE_CONTACT_ANTI_SWAP_DOMAIN,
        {
            "session": _session_mapping(session),
            "fixture": _fixture_mapping(fixture),
            "target": {
                "target_profile": target.target_profile,
                "fixture_label_id": target.fixture_label_id,
                "fixture_label_correlation_sha256": target.fixture_label_correlation_sha256,
                "identity_scope": target.identity_scope,
            },
            "power_chain": _power_mapping(power_chain),
            "recovery_media": [_medium_mapping(item) for item in recovery_media],
            "anti_swap_acquisition": {
                "source_id": anti_swap_source_id,
                "acquisition_id": anti_swap_acquisition_id,
                "sampled_at_utc": anti_swap_sampled_at_utc,
                "sample_sha256": anti_swap_sample_sha256,
            },
        },
    )


def nano3_fixture_contact_medium_identity_sha256(
    *, medium: Nano3FixtureContactRecoveryMedium, campaign_id: str
) -> str:
    """Recompute a fixture-local medium correlation digest from signed labels."""

    return _domain_sha256(
        NANO3_FIXTURE_CONTACT_MEDIUM_IDENTITY_DOMAIN,
        {
            "campaign_id": campaign_id,
            "role": medium.role,
            "asset_id": medium.asset_id,
            "serial": medium.serial,
            "hardware_attestation_id": medium.hardware_attestation_id,
            "hardware_attestation_digest": medium.hardware_attestation_digest,
        },
    )


def _threshold_mapping(value: Nano3FixtureContactChannelThreshold) -> Dict[str, object]:
    return {
        "unit": value.unit,
        "minimum_with_uncertainty": value.minimum_with_uncertainty,
        "maximum_with_uncertainty": value.maximum_with_uncertainty,
        "maximum_uncertainty": value.maximum_uncertainty,
    }


def nano3_fixture_contact_threshold_acquisition_sha256(
    *,
    safety: Nano3FixtureContactSafetyState,
    thresholds: Nano3FixtureContactThresholds,
    session: Nano3FixtureContactSession,
) -> str:
    return _domain_sha256(
        NANO3_FIXTURE_CONTACT_PROFILE_DOMAIN,
        {
            "profile": NANO3_FIXTURE_CONTACT_THRESHOLD_PROFILE,
            "session": _session_mapping(session),
            "thresholds": {
                "rail": _threshold_mapping(thresholds.rail),
                "current": _threshold_mapping(thresholds.current),
                "fixture_temperature": _threshold_mapping(thresholds.fixture_temperature),
                "charger_temperature": _threshold_mapping(thresholds.charger_temperature),
                "cable_temperature": _threshold_mapping(thresholds.cable_temperature),
            },
            "acquisition": {
                "rail": _measurement_mapping(safety.rail),
                "current": _measurement_mapping(safety.current),
                "fixture_temperature": _measurement_mapping(safety.fixture_temperature),
                "charger_temperature": _measurement_mapping(safety.charger_temperature),
                "cable_temperature": _measurement_mapping(safety.cable_temperature),
            },
        },
    )


def _payload_sha256(payload_type: str, payload: Mapping[str, object]) -> str:
    return _domain_sha256(
        NANO3_FIXTURE_CONTACT_PAYLOAD_DOMAIN,
        {"payload_type": payload_type, "payload": payload},
    )


def _record_mapping(record: Nano3FixtureContactReadiness) -> Dict[str, object]:
    return {
        "schema": record.schema,
        "domain": record.domain,
        "session": _session_mapping(record.session),
        "fixture": _fixture_mapping(record.fixture),
        "target": {
            "target_profile": record.target.target_profile,
            "fixture_label_id": record.target.fixture_label_id,
            "fixture_label_correlation_sha256": record.target.fixture_label_correlation_sha256,
            "identity_scope": record.target.identity_scope,
        },
        "release": record.release.__dict__,
        "recovery": record.recovery.__dict__,
        "power_chain": _power_mapping(record.power_chain),
        "recovery_media": [_medium_mapping(item) for item in record.recovery_media],
        "safety": _safety_mapping(record.safety),
        "counter": record.counter.__dict__,
        "validity": _validity_mapping(record.validity),
        "signer": _signer_mapping(record.signer),
    }


def parse_nano3_fixture_contact_readiness(raw: bytes) -> Nano3FixtureContactReadiness:
    root = _load_canonical(
        raw, NANO3_FIXTURE_CONTACT_READINESS_MAX_BYTES, "contact-readiness record"
    )
    keys = (
        "schema",
        "domain",
        "session",
        "fixture",
        "target",
        "release",
        "recovery",
        "power_chain",
        "recovery_media",
        "safety",
        "counter",
        "validity",
        "signer",
    )
    _keys(root, keys, "contact-readiness record")
    if (
        root["schema"] != NANO3_FIXTURE_CONTACT_READINESS_SCHEMA
        or root["domain"] != NANO3_FIXTURE_CONTACT_READINESS_DOMAIN
    ):
        raise Nano3FixtureContactReadinessError("contact-readiness schema/domain mismatch")
    session = _parse_session(root["session"])
    fixture = _parse_fixture(root["fixture"])
    target_item = _object(root["target"], "target")
    _keys(
        target_item,
        (
            "target_profile",
            "fixture_label_id",
            "fixture_label_correlation_sha256",
            "identity_scope",
        ),
        "target",
    )
    target = Nano3FixtureContactTarget(
        target_profile=_claim(
            target_item["target_profile"],
            NANO3_FIXTURE_CONTACT_TARGET_PROFILE,
            "target.target_profile",
        ),
        fixture_label_id=_token(target_item["fixture_label_id"], "target.fixture_label_id"),
        fixture_label_correlation_sha256=_sha(
            target_item["fixture_label_correlation_sha256"],
            "target.fixture_label_correlation_sha256",
        ),
        identity_scope=_claim(
            target_item["identity_scope"],
            NANO3_FIXTURE_CONTACT_IDENTITY_SCOPE,
            "target.identity_scope",
        ),
    )
    release_item = _object(root["release"], "release")
    release_keys = tuple(Nano3FixtureContactReleaseBindings.__dataclass_fields__)
    _keys(release_item, release_keys, "release")
    release = Nano3FixtureContactReleaseBindings(
        **{key: _sha(release_item[key], f"release.{key}") for key in release_keys}
    )
    _unique(tuple(release.__dict__.values()), "release artifact hashes/nonces")
    recovery_item = _object(root["recovery"], "recovery")
    _keys(
        recovery_item,
        ("recovery_capsule_sha256", "recovery_set_binding_sha256"),
        "recovery",
    )
    recovery = Nano3FixtureContactRecoveryBindings(
        recovery_capsule_sha256=_sha(
            recovery_item["recovery_capsule_sha256"], "recovery.recovery_capsule_sha256"
        ),
        recovery_set_binding_sha256=_sha(
            recovery_item["recovery_set_binding_sha256"],
            "recovery.recovery_set_binding_sha256",
        ),
    )
    if recovery.recovery_capsule_sha256 == recovery.recovery_set_binding_sha256:
        raise Nano3FixtureContactReadinessError("recovery capsule and set hashes must differ")
    media_items = _array(root["recovery_media"], "recovery_media")
    if len(media_items) != 2:
        raise Nano3FixtureContactReadinessError("exactly two recovery media are required")
    media = tuple(
        _parse_medium(item, f"recovery_media[{index}]") for index, item in enumerate(media_items)
    )
    if tuple(item.role for item in media) != ("recovery-primary", "recovery-secondary"):
        raise Nano3FixtureContactReadinessError(
            "recovery media require canonical primary/secondary order"
        )
    _unique(tuple(item.asset_id for item in media), "recovery medium asset IDs")
    _unique(tuple(item.serial for item in media), "recovery medium serials")
    _unique(
        tuple(item.hardware_identity_digest for item in media), "recovery medium hardware digests"
    )
    _unique(
        tuple(item.hardware_attestation_id for item in media),
        "recovery medium hardware-attestation IDs",
    )
    _unique(
        tuple(item.hardware_attestation_digest for item in media),
        "recovery medium hardware-attestation digests",
    )
    _unique(
        tuple(item.acquisition_id for item in media),
        "recovery medium acquisition IDs",
    )
    _unique(
        tuple(item.acquisition_digest for item in media),
        "recovery medium acquisition digests",
    )
    _unique(
        tuple(item.receipt_session_id for item in media),
        "historical recovery receipt session IDs",
    )
    _unique(
        tuple(item.historical_recovery_receipt_sha256 for item in media),
        "historical recovery receipt digests",
    )
    counter_item = _object(root["counter"], "counter")
    counter_keys = tuple(Nano3FixtureContactCounterState.__dataclass_fields__)
    _keys(counter_item, counter_keys, "counter")
    counter = Nano3FixtureContactCounterState(
        counter_domain=_token(counter_item["counter_domain"], "counter.counter_domain"),
        predecessor_checkpoint_id=_uuid(
            counter_item["predecessor_checkpoint_id"], "counter.predecessor_checkpoint_id"
        ),
        predecessor_checkpoint_sha256=_sha(
            counter_item["predecessor_checkpoint_sha256"], "counter.predecessor_checkpoint_sha256"
        ),
        predecessor_counter=_integer(
            counter_item["predecessor_counter"], "counter.predecessor_counter", 0, _MAX_INTEGER - 1
        ),
        current_counter=_integer(counter_item["current_counter"], "counter.current_counter", 1),
    )
    if counter.current_counter != counter.predecessor_counter + 1:
        raise Nano3FixtureContactReadinessError(
            "current counter must advance predecessor exactly once"
        )
    signer = _parse_signer(root["signer"], "signer")
    if (
        signer.role != NANO3_FIXTURE_CONTACT_OBSERVER_ROLE
        or signer.purpose != NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE
    ):
        raise Nano3FixtureContactReadinessError("readiness signer role/purpose mismatch")
    result = Nano3FixtureContactReadiness(
        schema=NANO3_FIXTURE_CONTACT_READINESS_SCHEMA,
        domain=NANO3_FIXTURE_CONTACT_READINESS_DOMAIN,
        session=session,
        fixture=fixture,
        target=target,
        release=release,
        recovery=recovery,
        power_chain=_parse_power(root["power_chain"]),
        recovery_media=media,
        safety=_parse_safety(root["safety"]),
        counter=counter,
        validity=_parse_validity(root["validity"], "validity"),
        signer=signer,
    )
    if result.fixture.fixture_key_id != result.signer.fixture_key_id:
        raise Nano3FixtureContactReadinessError("fixture and signer key IDs differ")
    if result.session.host_challenge == result.release.permit_nonce:
        raise Nano3FixtureContactReadinessError("host challenge and permit nonce must differ")
    _unique(
        (
            result.power_chain.power_fixture_asset_id,
            result.power_chain.charger_asset_id,
            result.power_chain.cable_asset_id,
            *(item.asset_id for item in media),
        ),
        "power/recovery asset IDs",
    )
    return result


def _expected_record(
    expected: Nano3FixtureContactReadinessExpectedBindings,
) -> Nano3FixtureContactReadiness:
    if type(expected) is not Nano3FixtureContactReadinessExpectedBindings:
        raise Nano3FixtureContactReadinessError("typed independent expected bindings are required")
    record = Nano3FixtureContactReadiness(
        schema=NANO3_FIXTURE_CONTACT_READINESS_SCHEMA,
        domain=NANO3_FIXTURE_CONTACT_READINESS_DOMAIN,
        session=expected.session,
        fixture=expected.fixture,
        target=expected.target,
        release=expected.release,
        recovery=expected.recovery,
        power_chain=expected.power_chain,
        recovery_media=expected.recovery_media,
        safety=expected.safety,
        counter=expected.counter,
        validity=expected.validity,
        signer=expected.signer,
    )
    return parse_nano3_fixture_contact_readiness(
        _canonical(_record_mapping(record), "expected readiness")
    )


def build_nano3_fixture_contact_readiness(
    *, expected_bindings: Nano3FixtureContactReadinessExpectedBindings
) -> bytes:
    return _canonical(
        _record_mapping(_expected_record(expected_bindings)), "contact-readiness record"
    )


def _envelope_mapping(value: Nano3FixtureContactEvidenceEnvelope) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "domain": value.domain,
        "role": value.role,
        "purpose": value.purpose,
        "session": _session_mapping(value.session),
        "fixture_asset_id": value.fixture_asset_id,
        "station_asset_id": value.station_asset_id,
        "controller_asset_id": value.controller_asset_id,
        "fixture_key_id": value.fixture_key_id,
        "target_label_correlation_sha256": value.target_label_correlation_sha256,
        "anti_swap_binding_sha256": value.anti_swap_binding_sha256,
        "payload_type": value.payload_type,
        "payload_sha256": value.payload_sha256,
        "validity": _validity_mapping(value.validity),
        "signer": _signer_mapping(value.signer),
    }


def build_nano3_fixture_contact_evidence(*, envelope: Nano3FixtureContactEvidenceEnvelope) -> bytes:
    return parse_and_canonicalize_nano3_fixture_contact_evidence(
        _canonical(_envelope_mapping(envelope), "contact evidence envelope")
    )


def parse_and_canonicalize_nano3_fixture_contact_evidence(raw: bytes) -> bytes:
    envelope = parse_nano3_fixture_contact_evidence(raw)
    return _canonical(_envelope_mapping(envelope), "contact evidence envelope")


def parse_nano3_fixture_contact_evidence(raw: bytes) -> Nano3FixtureContactEvidenceEnvelope:
    root = _load_canonical(
        raw, NANO3_FIXTURE_CONTACT_EVIDENCE_MAX_BYTES, "contact evidence envelope"
    )
    keys = (
        "schema",
        "domain",
        "role",
        "purpose",
        "session",
        "fixture_asset_id",
        "station_asset_id",
        "controller_asset_id",
        "fixture_key_id",
        "target_label_correlation_sha256",
        "anti_swap_binding_sha256",
        "payload_type",
        "payload_sha256",
        "validity",
        "signer",
    )
    _keys(root, keys, "contact evidence envelope")
    if (
        root["schema"] != NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA
        or root["domain"] != NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA
    ):
        raise Nano3FixtureContactReadinessError("contact evidence schema/domain mismatch")
    signer = _parse_signer(root["signer"], "evidence.signer")
    result = Nano3FixtureContactEvidenceEnvelope(
        schema=NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA,
        domain=NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA,
        role=_token(root["role"], "evidence.role"),
        purpose=_token(root["purpose"], "evidence.purpose"),
        session=_parse_session(root["session"], "evidence.session"),
        fixture_asset_id=_token(root["fixture_asset_id"], "evidence.fixture_asset_id"),
        station_asset_id=_token(root["station_asset_id"], "evidence.station_asset_id"),
        controller_asset_id=_token(root["controller_asset_id"], "evidence.controller_asset_id"),
        fixture_key_id=_key_id(root["fixture_key_id"], "evidence.fixture_key_id"),
        target_label_correlation_sha256=_sha(
            root["target_label_correlation_sha256"], "evidence.target_label_correlation_sha256"
        ),
        anti_swap_binding_sha256=_sha(
            root["anti_swap_binding_sha256"], "evidence.anti_swap_binding_sha256"
        ),
        payload_type=_token(root["payload_type"], "evidence.payload_type"),
        payload_sha256=_sha(root["payload_sha256"], "evidence.payload_sha256"),
        validity=_parse_validity(root["validity"], "evidence.validity"),
        signer=signer,
    )
    if result.role != signer.role or result.purpose != signer.purpose:
        raise Nano3FixtureContactReadinessError("evidence role/purpose differs from signer")
    return result


def _checkpoint_mapping(value: Nano3FixtureContactDurableCheckpoint) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "domain": value.domain,
        "role": value.role,
        "purpose": value.purpose,
        "checkpoint_id": value.checkpoint_id,
        "session": _session_mapping(value.session),
        "fixture_asset_id": value.fixture_asset_id,
        "controller_asset_id": value.controller_asset_id,
        "fixture_key_id": value.fixture_key_id,
        "counter_domain": value.counter_domain,
        "predecessor_counter": value.predecessor_counter,
        "committed_at_utc": value.committed_at_utc,
        "outcome": value.outcome,
        "signer": _signer_mapping(value.signer),
    }


def build_nano3_fixture_contact_checkpoint(
    *, checkpoint: Nano3FixtureContactDurableCheckpoint
) -> bytes:
    parsed = parse_nano3_fixture_contact_checkpoint(
        _canonical(_checkpoint_mapping(checkpoint), "durable checkpoint")
    )
    return _canonical(_checkpoint_mapping(parsed), "durable checkpoint")


def parse_nano3_fixture_contact_checkpoint(raw: bytes) -> Nano3FixtureContactDurableCheckpoint:
    root = _load_canonical(raw, NANO3_FIXTURE_CONTACT_EVIDENCE_MAX_BYTES, "durable checkpoint")
    keys = (
        "schema",
        "domain",
        "role",
        "purpose",
        "checkpoint_id",
        "session",
        "fixture_asset_id",
        "controller_asset_id",
        "fixture_key_id",
        "counter_domain",
        "predecessor_counter",
        "committed_at_utc",
        "outcome",
        "signer",
    )
    _keys(root, keys, "durable checkpoint")
    if (
        root["schema"] != NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA
        or root["domain"] != NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA
    ):
        raise Nano3FixtureContactReadinessError("durable checkpoint schema/domain mismatch")
    signer = _parse_signer(root["signer"], "checkpoint.signer")
    result = Nano3FixtureContactDurableCheckpoint(
        schema=NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
        domain=NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
        role=_claim(root["role"], NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE, "checkpoint.role"),
        purpose=_claim(
            root["purpose"], NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE, "checkpoint.purpose"
        ),
        checkpoint_id=_uuid(root["checkpoint_id"], "checkpoint.checkpoint_id"),
        session=_parse_session(root["session"], "checkpoint.session"),
        fixture_asset_id=_token(root["fixture_asset_id"], "checkpoint.fixture_asset_id"),
        controller_asset_id=_token(root["controller_asset_id"], "checkpoint.controller_asset_id"),
        fixture_key_id=_key_id(root["fixture_key_id"], "checkpoint.fixture_key_id"),
        counter_domain=_token(root["counter_domain"], "checkpoint.counter_domain"),
        predecessor_counter=_integer(
            root["predecessor_counter"], "checkpoint.predecessor_counter", 0, _MAX_INTEGER - 1
        ),
        committed_at_utc=_integer(root["committed_at_utc"], "checkpoint.committed_at_utc", 1),
        outcome=_claim(
            root["outcome"], "fixture-claimed-durable-log-committed", "checkpoint.outcome"
        ),
        signer=signer,
    )
    if result.role != signer.role or result.purpose != signer.purpose:
        raise Nano3FixtureContactReadinessError("checkpoint role/purpose differs from signer")
    return result


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    denominator_x = (1 + product) % _ED25519_FIELD
    denominator_y = (1 - product) % _ED25519_FIELD
    if denominator_x == 0 or denominator_y == 0:
        raise Nano3FixtureContactReadinessError(
            "Ed25519 public encoding has singular group arithmetic"
        )
    x3 = (x1 * y2 + y1 * x2) * pow(denominator_x, _ED25519_FIELD - 2, _ED25519_FIELD)
    y3 = (y1 * y2 + x1 * x2) * pow(denominator_y, _ED25519_FIELD - 2, _ED25519_FIELD)
    return x3 % _ED25519_FIELD, y3 % _ED25519_FIELD


def _ed25519_multiply(scalar: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_ed25519_public_encoding(encoded: bytes, context: str) -> None:
    """Require a canonical nonidentity point in the prime-order subgroup."""

    if type(encoded) is not bytes or len(encoded) != 32:
        raise Nano3FixtureContactReadinessError(f"{context} must be exactly 32 raw bytes")
    encoded_value = int.from_bytes(encoded, "little")
    sign = encoded_value >> 255
    y = encoded_value & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3FixtureContactReadinessError(f"{context} is a non-canonical Ed25519 encoding")
    y_squared = y * y % _ED25519_FIELD
    numerator = (y_squared - 1) % _ED25519_FIELD
    denominator = (_ED25519_D * y_squared + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3FixtureContactReadinessError(f"{context} is not an Ed25519 curve point")
    x_squared = numerator * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x_squared, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x_squared:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x_squared:
        raise Nano3FixtureContactReadinessError(f"{context} is not an Ed25519 curve point")
    if x == 0 and sign:
        raise Nano3FixtureContactReadinessError(f"{context} uses a non-canonical Ed25519 sign bit")
    if x & 1 != sign:
        x = _ED25519_FIELD - x
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3FixtureContactReadinessError(f"{context} is a small-order Ed25519 point")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3FixtureContactReadinessError(
            f"{context} is not in the prime-order Ed25519 subgroup"
        )


def _validate_ed25519_signature_encoding(signature: bytes, context: str) -> None:
    if type(signature) is not bytes or len(signature) != NANO3_FIXTURE_CONTACT_SIGNATURE_BYTES:
        raise Nano3FixtureContactReadinessError(
            f"{context} must be exactly 64 raw bytes for a detached signature"
        )
    _validate_ed25519_public_encoding(signature[:32], f"{context}.R")
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3FixtureContactReadinessError(f"{context}.S is not a canonical Ed25519 scalar")


def _validate_role_key_inputs(
    signature: bytes,
    public_key: bytes,
    authorization: Nano3FixtureContactRoleAuthorization,
    role: str,
    purpose: str,
) -> Tuple[str, str]:
    """Validate all caller-controlled key material without invoking crypto."""

    if type(authorization) is not Nano3FixtureContactRoleAuthorization:
        raise Nano3FixtureContactReadinessError("typed independent role-key authorization required")
    if authorization.role != role or authorization.purpose != purpose:
        raise Nano3FixtureContactReadinessError(
            "independent key role/purpose authorization mismatch"
        )
    _validate_ed25519_signature_encoding(signature, "detached signature")
    _validate_ed25519_public_encoding(public_key, "public key")
    digest = hashlib.sha256(public_key).hexdigest()
    key_id = "ed25519-sha256:" + digest
    if (
        _key_id(authorization.key_id, "role authorization.key_id") != key_id
        or _sha(
            authorization.public_key_sha256,
            "role authorization.public_key_sha256",
        )
        != digest
    ):
        raise Nano3FixtureContactReadinessError(
            "public key differs from independent role authorization"
        )
    return key_id, digest


def _verify_role_key(
    raw: bytes,
    signature: bytes,
    public_key: bytes,
    authorization: Nano3FixtureContactRoleAuthorization,
    role: str,
    purpose: str,
) -> str:
    key_id, _ = _validate_role_key_inputs(signature, public_key, authorization, role, purpose)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, raw)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureContactReadinessError("detached Ed25519 signature is invalid") from exc
    return key_id


def _fresh(validity: Nano3FixtureContactValidity, now: int, context: str) -> None:
    if (
        validity.issued_at_utc > now + NANO3_FIXTURE_CONTACT_FUTURE_SKEW_SECONDS
        or validity.observed_at_utc > now + NANO3_FIXTURE_CONTACT_FUTURE_SKEW_SECONDS
    ):
        raise Nano3FixtureContactReadinessError(f"{context} is too far in the future")
    if now >= validity.expires_at_utc:
        raise Nano3FixtureContactReadinessError(f"{context} is expired")
    if now - validity.observed_at_utc >= NANO3_FIXTURE_CONTACT_MAX_AGE_SECONDS:
        raise Nano3FixtureContactReadinessError(f"{context} age is not strictly below 30 seconds")


def _validate_threshold(
    sample: Nano3FixtureContactMeasurement,
    threshold: Nano3FixtureContactChannelThreshold,
    expected_unit: str,
    context: str,
) -> None:
    if type(threshold) is not Nano3FixtureContactChannelThreshold:
        raise Nano3FixtureContactReadinessError(f"{context} independent threshold must be typed")
    if threshold.unit != expected_unit or sample.unit != expected_unit:
        raise Nano3FixtureContactReadinessError(f"{context} exact measurement unit mismatch")
    minimum = _integer(
        threshold.minimum_with_uncertainty, f"{context}.minimum", _MIN_TEMPERATURE, _MAX_TEMPERATURE
    )
    maximum = _integer(
        threshold.maximum_with_uncertainty, f"{context}.maximum", _MIN_TEMPERATURE, _MAX_TEMPERATURE
    )
    max_uncertainty = _integer(
        threshold.maximum_uncertainty, f"{context}.maximum_uncertainty", 1, 100_000
    )
    if minimum >= maximum or sample.uncertainty > max_uncertainty:
        raise Nano3FixtureContactReadinessError(
            f"{context} independent bounds/uncertainty are invalid"
        )
    if (
        sample.measured_value - sample.uncertainty < minimum
        or sample.measured_value + sample.uncertainty > maximum
    ):
        raise Nano3FixtureContactReadinessError(
            f"{context} conservative measured uncertainty interval exceeds bounds"
        )


def _validate_acquisition_times(record: Nano3FixtureContactReadiness) -> None:
    start = record.validity.issued_at_utc
    end = record.validity.observed_at_utc
    safety = record.safety
    times = (
        safety.contactor_a.command_sampled_at_utc,
        safety.contactor_a.edm_sampled_at_utc,
        safety.contactor_b.command_sampled_at_utc,
        safety.contactor_b.edm_sampled_at_utc,
        safety.estop.sampled_at_utc,
        safety.watchdog_a.heartbeat_at_utc,
        safety.watchdog_b.heartbeat_at_utc,
        safety.rail.sampled_at_utc,
        safety.current.sampled_at_utc,
        safety.fixture_temperature.sampled_at_utc,
        safety.charger_temperature.sampled_at_utc,
        safety.cable_temperature.sampled_at_utc,
        safety.usb_latch.sampled_at_utc,
        safety.anti_swap_sampled_at_utc,
        *(item.acquired_at_utc for item in record.recovery_media),
    )
    if any(not start <= value <= end for value in times):
        raise Nano3FixtureContactReadinessError(
            "all acquisitions must occur within readiness observation window"
        )
    edm_barrier = max(
        safety.contactor_a.edm_sampled_at_utc,
        safety.contactor_b.edm_sampled_at_utc,
    )
    final_snapshot_times = (
        safety.rail.sampled_at_utc,
        safety.current.sampled_at_utc,
        safety.estop.sampled_at_utc,
        safety.watchdog_a.heartbeat_at_utc,
        safety.watchdog_b.heartbeat_at_utc,
        safety.fixture_temperature.sampled_at_utc,
        safety.charger_temperature.sampled_at_utc,
        safety.cable_temperature.sampled_at_utc,
        safety.anti_swap_sampled_at_utc,
        safety.usb_latch.sampled_at_utc,
    )
    if any(value < edm_barrier for value in final_snapshot_times):
        raise Nano3FixtureContactReadinessError(
            "every final safety snapshot must be sampled at or after both EDM-open confirmations"
        )
    if (
        max(final_snapshot_times) - edm_barrier
        > NANO3_FIXTURE_CONTACT_MAX_FINAL_SNAPSHOT_SPAN_SECONDS
    ):
        raise Nano3FixtureContactReadinessError(
            "final safety snapshot exceeds the fixed post-EDM snapshot-span policy"
        )


def _validate_evidence_envelope(
    *,
    raw: bytes,
    authorization: Nano3FixtureContactRoleAuthorization,
    record: Nano3FixtureContactReadiness,
    payload_type: str,
    payload_mapping: Mapping[str, object],
    now: int,
    role: str,
    purpose: str,
) -> None:
    envelope = parse_nano3_fixture_contact_evidence(raw)
    expected = Nano3FixtureContactEvidenceEnvelope(
        schema=NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA,
        domain=NANO3_FIXTURE_CONTACT_EVIDENCE_SCHEMA,
        role=role,
        purpose=purpose,
        session=record.session,
        fixture_asset_id=record.fixture.fixture_asset_id,
        station_asset_id=record.fixture.station_asset_id,
        controller_asset_id=record.fixture.controller_asset_id,
        fixture_key_id=record.fixture.fixture_key_id,
        target_label_correlation_sha256=record.target.fixture_label_correlation_sha256,
        anti_swap_binding_sha256=record.safety.anti_swap_binding_sha256,
        payload_type=payload_type,
        payload_sha256=_payload_sha256(payload_type, payload_mapping),
        validity=record.validity,
        signer=Nano3FixtureContactSigner(
            "ed25519", authorization.key_id, role, purpose, "detached-raw-64"
        ),
    )
    if envelope != expected:
        raise Nano3FixtureContactReadinessError(
            "raw contact evidence differs from exact expected envelope"
        )
    _fresh(envelope.validity, now, "contact evidence")
    if envelope.signer.fixture_key_id != authorization.key_id:
        raise Nano3FixtureContactReadinessError(
            "evidence signer key differs from role authorization"
        )


def verify_nano3_fixture_contact_readiness(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_bindings: Nano3FixtureContactReadinessExpectedBindings,
    verification_time_utc: int,
    predecessor_checkpoint_bytes: bytes,
    predecessor_checkpoint_signature: bytes,
    predecessor_checkpoint_public_key: bytes,
    safety_evidence_bytes: bytes,
    safety_evidence_signature: bytes,
    safety_evidence_public_key: bytes,
    recovery_set_binding_bytes: bytes,
    recovery_medium_evidence_bytes: Sequence[bytes],
    recovery_medium_evidence_signatures: Sequence[bytes],
    recovery_medium_evidence_public_keys: Sequence[bytes],
) -> Nano3FixtureContactReadinessVerification:
    """Internally verify all raw pre-contact evidence; return no authority."""

    record = parse_nano3_fixture_contact_readiness(record_bytes)
    expected = _expected_record(expected_bindings)
    if record != expected:
        raise Nano3FixtureContactReadinessError(
            "readiness differs from independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1)

    # Validate every public byte/string/tuple input and parse every raw record
    # before the first Ed25519 operation.  This keeps malformed late evidence
    # from being hidden behind an earlier valid signature.
    if (
        type(recovery_medium_evidence_bytes) is not tuple
        or type(recovery_medium_evidence_signatures) is not tuple
        or type(recovery_medium_evidence_public_keys) is not tuple
        or type(expected_bindings.recovery_medium_key_authorizations) is not tuple
    ):
        raise Nano3FixtureContactReadinessError(
            "recovery-medium raw evidence, signatures, keys, and authorizations must be tuples"
        )
    medium_raw = recovery_medium_evidence_bytes
    medium_signatures = recovery_medium_evidence_signatures
    medium_keys = recovery_medium_evidence_public_keys
    medium_authorizations = expected_bindings.recovery_medium_key_authorizations
    if not (
        len(medium_raw)
        == len(medium_signatures)
        == len(medium_keys)
        == len(medium_authorizations)
        == 2
    ):
        raise Nano3FixtureContactReadinessError(
            "exactly two aligned raw recovery-medium evidence sets required"
        )
    authorizations = (
        expected_bindings.readiness_key_authorization,
        expected_bindings.checkpoint_key_authorization,
        expected_bindings.safety_key_authorization,
        *medium_authorizations,
    )
    roles = (
        (NANO3_FIXTURE_CONTACT_OBSERVER_ROLE, NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE),
        (NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE, NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE),
        (NANO3_FIXTURE_CONTACT_SAFETY_ROLE, NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE),
        ("recovery-primary-observer", NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE),
        ("recovery-secondary-observer", NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE),
    )
    signatures = (
        signature,
        predecessor_checkpoint_signature,
        safety_evidence_signature,
        *medium_signatures,
    )
    public_keys = (
        fixture_public_key,
        predecessor_checkpoint_public_key,
        safety_evidence_public_key,
        *medium_keys,
    )
    if any(type(item) is not Nano3FixtureContactRoleAuthorization for item in authorizations):
        raise Nano3FixtureContactReadinessError(
            "typed independent role-key authorizations are required"
        )
    checkpoint = parse_nano3_fixture_contact_checkpoint(predecessor_checkpoint_bytes)
    parse_nano3_fixture_contact_evidence(safety_evidence_bytes)
    for raw in medium_raw:
        parse_nano3_fixture_contact_evidence(raw)
    try:
        expected_recovery_set_bytes = build_nano3_recovery_set_binding(
            expected_bindings=expected_bindings.recovery_set_expected_bindings
        )
        recovery_set = parse_nano3_recovery_set_binding(recovery_set_binding_bytes)
    except Nano3RecoverySetBindingError as exc:
        raise Nano3FixtureContactReadinessError(
            f"raw recovery-set binding failed closed: {exc}"
        ) from exc
    if recovery_set_binding_bytes != expected_recovery_set_bytes:
        raise Nano3FixtureContactReadinessError(
            "raw recovery-set binding differs from independent structure"
        )
    if (
        len(recovery_set.receipts) != 2
        or recovery_set.redundancy.receipt_reference_count != 2
        or recovery_set.redundancy.minimum_required_copies != 2
        or recovery_set.capsule_policy.fields.minimum_verified_copies != 2
    ):
        raise Nano3FixtureContactReadinessError(
            "contact readiness requires exactly two historical recovery receipts and minimum copies two"
        )
    _validate_evidence_envelope(
        raw=safety_evidence_bytes,
        authorization=expected_bindings.safety_key_authorization,
        record=record,
        payload_type="pre-contact-safety",
        payload_mapping=_safety_mapping(record.safety),
        now=now,
        role=NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
        purpose=NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
    )
    for index, medium in enumerate(record.recovery_media):
        _validate_evidence_envelope(
            raw=medium_raw[index],
            authorization=medium_authorizations[index],
            record=record,
            payload_type=medium.role,
            payload_mapping=_medium_mapping(medium),
            now=now,
            role=f"{medium.role}-observer",
            purpose=NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
        )

    _fresh(record.validity, now, "contact-readiness record")
    expected_label = nano3_fixture_contact_label_correlation_sha256(
        session=record.session,
        fixture=record.fixture,
        fixture_label_id=record.target.fixture_label_id,
        power_chain=record.power_chain,
    )
    if record.target.fixture_label_correlation_sha256 != expected_label:
        raise Nano3FixtureContactReadinessError("target label correlation digest mismatch")
    anti_swap = nano3_fixture_contact_anti_swap_sha256(
        session=record.session,
        fixture=record.fixture,
        target=record.target,
        power_chain=record.power_chain,
        recovery_media=record.recovery_media,
        anti_swap_source_id=record.safety.anti_swap_source_id,
        anti_swap_acquisition_id=record.safety.anti_swap_acquisition_id,
        anti_swap_sampled_at_utc=record.safety.anti_swap_sampled_at_utc,
        anti_swap_sample_sha256=record.safety.anti_swap_sample_sha256,
    )
    if record.safety.anti_swap_binding_sha256 != anti_swap:
        raise Nano3FixtureContactReadinessError("anti-swap identity/acquisition binding mismatch")
    threshold_pairs = (
        (record.safety.rail, expected_bindings.thresholds.rail, "millivolts", "rail"),
        (record.safety.current, expected_bindings.thresholds.current, "milliamps", "current"),
        (
            record.safety.fixture_temperature,
            expected_bindings.thresholds.fixture_temperature,
            "millicelsius",
            "fixture temperature",
        ),
        (
            record.safety.charger_temperature,
            expected_bindings.thresholds.charger_temperature,
            "millicelsius",
            "charger temperature",
        ),
        (
            record.safety.cable_temperature,
            expected_bindings.thresholds.cable_temperature,
            "millicelsius",
            "cable temperature",
        ),
    )
    for sample, threshold, unit, context in threshold_pairs:
        _validate_threshold(sample, threshold, unit, context)
    profile = nano3_fixture_contact_threshold_acquisition_sha256(
        safety=record.safety, thresholds=expected_bindings.thresholds, session=record.session
    )
    if record.safety.threshold_acquisition_profile_sha256 != profile:
        raise Nano3FixtureContactReadinessError("threshold/acquisition profile digest mismatch")
    _validate_acquisition_times(record)
    derived_domain = nano3_fixture_contact_counter_domain(
        fixture_key_id=record.fixture.fixture_key_id,
        controller_asset_id=record.fixture.controller_asset_id,
        campaign_id=record.session.campaign_id,
    )
    if record.counter.counter_domain != derived_domain:
        raise Nano3FixtureContactReadinessError("readiness counter domain derivation mismatch")

    checkpoint_sha = hashlib.sha256(predecessor_checkpoint_bytes).hexdigest()
    if (
        checkpoint
        != Nano3FixtureContactDurableCheckpoint(
            schema=NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
            domain=NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
            role=NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
            purpose=NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
            checkpoint_id=record.counter.predecessor_checkpoint_id,
            session=record.session,
            fixture_asset_id=record.fixture.fixture_asset_id,
            controller_asset_id=record.fixture.controller_asset_id,
            fixture_key_id=record.fixture.fixture_key_id,
            counter_domain=derived_domain,
            predecessor_counter=record.counter.predecessor_counter,
            committed_at_utc=checkpoint.committed_at_utc,
            outcome="fixture-claimed-durable-log-committed",
            signer=checkpoint.signer,
        )
        or checkpoint_sha != record.counter.predecessor_checkpoint_sha256
    ):
        raise Nano3FixtureContactReadinessError(
            "raw durable predecessor checkpoint binding mismatch"
        )
    if checkpoint.signer.fixture_key_id != expected_bindings.checkpoint_key_authorization.key_id:
        raise Nano3FixtureContactReadinessError("checkpoint signer key mismatch")
    if (
        nano3_recovery_set_binding_sha256(recovery_set_binding_bytes)
        != record.recovery.recovery_set_binding_sha256
    ):
        raise Nano3FixtureContactReadinessError("raw recovery-set domain digest mismatch")
    if recovery_set.capsule_sha256 != record.recovery.recovery_capsule_sha256:
        raise Nano3FixtureContactReadinessError("raw recovery-set capsule binding mismatch")
    if (
        recovery_set.campaign.campaign_id != record.session.campaign_id
        or recovery_set.campaign.host_challenge != record.session.host_challenge
        or recovery_set.campaign.fixture_asset_id != record.fixture.fixture_asset_id
        or recovery_set.campaign.fixture_key_id != record.fixture.fixture_key_id
        or recovery_set.campaign.counter_domain != derived_domain
        or recovery_set.current_checkpoint.checkpoint_id != checkpoint.checkpoint_id
        or recovery_set.current_checkpoint.checkpoint_sha256 != checkpoint_sha
        or recovery_set.current_checkpoint.fixture_counter != checkpoint.predecessor_counter
    ):
        raise Nano3FixtureContactReadinessError(
            "recovery-set campaign/durable predecessor cross-binding mismatch"
        )

    for index, medium in enumerate(record.recovery_media):
        receipt = recovery_set.receipts[index]
        if (
            medium.hardware_identity_digest
            != nano3_fixture_contact_medium_identity_sha256(
                medium=medium, campaign_id=record.session.campaign_id
            )
            or medium.immutable_prefix_offset != 0
            or medium.immutable_prefix_size_bytes
            != recovery_set.payload.immutable_prefix_size_bytes
            or medium.immutable_prefix_sha256 != recovery_set.payload.immutable_prefix_sha256
            or medium.opaque_journal_offset != recovery_set.payload.receipt_journal_offset
            or medium.opaque_journal_size_bytes != recovery_set.payload.receipt_journal_size_bytes
            or medium.predecessor_checkpoint_id != recovery_set.predecessor_checkpoint.checkpoint_id
            or medium.predecessor_checkpoint_sha256
            != recovery_set.predecessor_checkpoint.checkpoint_sha256
            or medium.current_checkpoint_id != recovery_set.current_checkpoint.checkpoint_id
            or medium.current_checkpoint_sha256 != recovery_set.current_checkpoint.checkpoint_sha256
        ):
            raise Nano3FixtureContactReadinessError(
                "recovery medium immutable-prefix/journal/identity/checkpoint binding mismatch"
            )
        if (
            receipt.receipt_sha256 != medium.historical_recovery_receipt_sha256
            or receipt.issued_at_utc != medium.historical_receipt_issued_at_utc
            or receipt.verified_at_utc != medium.historical_receipt_verified_at_utc
            or receipt.expires_at_utc != medium.historical_receipt_expires_at_utc
            or receipt.medium_asset_id != medium.asset_id
            or receipt.medium_hardware_identity_digest != medium.hardware_identity_digest
            or receipt.fixture_counter != medium.fixture_counter
            or receipt.session_id != medium.receipt_session_id
            or receipt.fixture_asset_id != record.fixture.fixture_asset_id
            or receipt.fixture_key_id != record.fixture.fixture_key_id
            or receipt.capsule_sha256 != record.recovery.recovery_capsule_sha256
            or receipt.host_challenge != record.session.host_challenge
            or receipt.campaign_id != record.session.campaign_id
            or receipt.counter_domain != derived_domain
            or receipt.verified_at_utc > medium.acquired_at_utc
            or not (
                receipt.issued_at_utc <= receipt.verified_at_utc <= now < receipt.expires_at_utc
            )
        ):
            raise Nano3FixtureContactReadinessError(
                "recovery-set receipt differs from raw signed medium evidence"
            )
    final_recovery_verified_at = recovery_set.receipts[-1].verified_at_utc
    if not (
        final_recovery_verified_at <= checkpoint.committed_at_utc <= record.validity.issued_at_utc
    ):
        raise Nano3FixtureContactReadinessError(
            "durable predecessor checkpoint must follow final historical recovery verification and not follow readiness issue"
        )

    # Only after every raw record and cross-binding has been checked does
    # Ed25519 key admission, key hashing, or detached-signature verification
    # execute.
    for authorization, (role, purpose), raw_signature, public_key in zip(
        authorizations, roles, signatures, public_keys
    ):
        _validate_role_key_inputs(raw_signature, public_key, authorization, role, purpose)
    _unique(tuple(item.key_id for item in authorizations), "role-authorized key IDs")
    _unique(
        tuple(item.public_key_sha256 for item in authorizations),
        "role-authorized public-key digests",
    )
    _verify_role_key(
        predecessor_checkpoint_bytes,
        predecessor_checkpoint_signature,
        predecessor_checkpoint_public_key,
        expected_bindings.checkpoint_key_authorization,
        NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
        NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
    )
    _verify_role_key(
        safety_evidence_bytes,
        safety_evidence_signature,
        safety_evidence_public_key,
        expected_bindings.safety_key_authorization,
        NANO3_FIXTURE_CONTACT_SAFETY_ROLE,
        NANO3_FIXTURE_CONTACT_SAFETY_PURPOSE,
    )
    for index, medium in enumerate(record.recovery_media):
        _verify_role_key(
            medium_raw[index],
            medium_signatures[index],
            medium_keys[index],
            medium_authorizations[index],
            f"{medium.role}-observer",
            NANO3_FIXTURE_CONTACT_MEDIUM_PURPOSE,
        )
    key_id = _verify_role_key(
        record_bytes,
        signature,
        fixture_public_key,
        expected_bindings.readiness_key_authorization,
        NANO3_FIXTURE_CONTACT_OBSERVER_ROLE,
        NANO3_FIXTURE_CONTACT_OBSERVER_PURPOSE,
    )
    if key_id != record.signer.fixture_key_id:
        raise Nano3FixtureContactReadinessError("readiness signer key mismatch")
    return Nano3FixtureContactReadinessVerification(
        record=record,
        record_sha256=hashlib.sha256(record_bytes).hexdigest(),
        fixture_key_id=key_id,
        verification_time_utc=now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("canonical_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("build_nano3_")
    or name.startswith("verify_nano3_")
    or name.startswith("nano3_fixture_")
]
