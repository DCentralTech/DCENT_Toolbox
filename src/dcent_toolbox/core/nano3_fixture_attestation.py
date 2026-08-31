# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Offline verification primitives for Nano 3 fixture-origin records.

This module verifies two closed, canonical records produced by a separately
qualified fixture: a short-lived boundary attestation captured immediately
before the first erase, and a post-run receipt that binds the exact six live
evidence records to fixed acquisition-source labels.  Those labels are signed
claims, not measurement provenance.  The module performs no key discovery,
private-key operation, persistence, device contact, or fixture I/O.

Verification result records intentionally expose no positive boolean proof
claims: a Python data object is not an authenticity capability.  Success is
represented only by a verifier returning normally, while every authority and
physical/trusted-time claim remains explicitly false.

A valid signature proves only that the supplied fixture key signed the exact
bytes.  It cannot prove key non-exportability, counter persistence, physical
wiring, sensor calibration, or a cryptographically immutable Nano 3 identity.
The verification result therefore remains explicitly non-authorizing.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, Iterable, Mapping, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA = "dcent.nano3.fixture-boundary-attestation.v1"
NANO3_FIXTURE_RUN_RECEIPT_SCHEMA = "dcent.nano3.fixture-run-receipt.v1"
NANO3_FIXTURE_DEVICE_IDENTITY_METHOD = "fixture-observed-nano3-identity-sha256-v1"
NANO3_FIXTURE_DEVICE_IDENTITY_PREIMAGE_SCOPE = "fixture-local-asset-and-manufacturer-labels-v1"
NANO3_FIXTURE_GLOBAL_CONSUMPTION_OUTCOME = "consumed"
NANO3_FIXTURE_RUN_RECEIPT_OUTCOME = "completed"

NANO3_FIXTURE_SIGNATURE_BYTES = 64
NANO3_FIXTURE_PUBLIC_KEY_BYTES = 32
MAX_NANO3_FIXTURE_RECORD_BYTES = 128 * 1024
MAX_NANO3_FIXTURE_BOUNDARY_TTL_S = 30
MAX_NANO3_FIXTURE_RUN_DURATION_S = 24 * 60 * 60
MAX_NANO3_FIXTURE_TOTAL_RUN_DURATION_S = 24 * 60 * 60
MAX_NANO3_FIXTURE_RECEIPT_DELAY_S = 60
MAX_NANO3_FIXTURE_RECEIPT_LIVE_AGE_S = 5 * 60
MAX_NANO3_FIXTURE_RECEIPT_FUTURE_SKEW_S = 5
MAX_NANO3_FIXTURE_EVIDENCE_FILE_BYTES = 64 * 1024
MAX_COUNTER_VALUE = 0x7FFF_FFFF_FFFF_FFFF

NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS: Mapping[str, str] = MappingProxyType(
    {
        "boot-identity": "fixture-device-proxy",
        "mining-share-window": "fixture-stratum-proxy",
        "payout-address-validation": "fixture-stratum-proxy",
        "post-hash-ssh-management": "fixture-device-proxy",
        "stock-btcminer-runtime": "fixture-device-proxy",
        "thermal-fan-snapshot": "fixture-sensor",
    }
)

_SAFETY_STATE_FIELDS = (
    "independent_interlock_armed",
    "hash_power_contactor_open",
    "contactor_edm_healthy",
    "e_stop_healthy",
    "permit_consumed",
)

_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "dummy",
    "example",
    "not approved",
    "not-approved",
    "not_approved",
    "pending",
    "placeholder",
    "sample",
    "tbd",
    "to-be-determined",
    "to_be_determined",
    "unapproved",
    "unknown",
    "unverified",
)


class Nano3FixtureAttestationError(RuntimeError):
    """A fixture-origin record failed closed without live contact."""


@dataclass(frozen=True)
class Nano3FixtureIdentity:
    asset_id: str
    fixture_key_id: str
    controller_firmware_sha256: str
    counter_namespace: str


@dataclass(frozen=True)
class Nano3FixtureReleaseBindings:
    manifest_sha256: str
    image_sha256: str
    qualification_record_sha256: str


@dataclass(frozen=True)
class Nano3FixturePermitBindings:
    permit_id: str
    permit_sha256: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3FixtureRecoveryBindings:
    recovery_capsule_sha256: str
    recovery_medium_receipt_sha256: str


@dataclass(frozen=True)
class Nano3FixtureGlobalConsumption:
    request_sha256: str
    receipt_sha256: str
    authority_domain: str
    authority_counter: int
    outcome: str
    durable_commit: bool


@dataclass(frozen=True)
class Nano3FixtureUnitIdentity:
    unit_asset_id: str
    device_identity_method: str
    device_identity_preimage_scope: str
    device_identity_digest: str


@dataclass(frozen=True)
class Nano3FixtureSession:
    session_id: str
    session_counter: int
    host_challenge: str


@dataclass(frozen=True)
class Nano3FixtureSafetyState:
    independent_interlock_armed: bool
    hash_power_contactor_open: bool
    contactor_edm_healthy: bool
    e_stop_healthy: bool
    permit_consumed: bool


@dataclass(frozen=True)
class Nano3FixtureValidity:
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3FixtureSigner:
    algorithm: str
    fixture_key_id: str
    detached: bool


@dataclass(frozen=True)
class Nano3FixtureBoundaryAttestation:
    schema: str
    attestation_id: str
    fixture: Nano3FixtureIdentity
    session: Nano3FixtureSession
    release: Nano3FixtureReleaseBindings
    permit: Nano3FixturePermitBindings
    recovery: Nano3FixtureRecoveryBindings
    global_consumption: Nano3FixtureGlobalConsumption
    unit: Nano3FixtureUnitIdentity
    validity: Nano3FixtureValidity
    safety_state: Nano3FixtureSafetyState
    signer: Nano3FixtureSigner


@dataclass(frozen=True)
class Nano3FixtureBoundaryExpectedBindings:
    fixture: Nano3FixtureIdentity
    session: Nano3FixtureSession
    minimum_session_counter_exclusive: int
    release: Nano3FixtureReleaseBindings
    permit: Nano3FixturePermitBindings
    recovery: Nano3FixtureRecoveryBindings
    global_consumption: Nano3FixtureGlobalConsumption
    minimum_global_authority_counter_exclusive: int
    unit: Nano3FixtureUnitIdentity


@dataclass(frozen=True)
class Nano3FixtureBoundaryVerification:
    attestation: Nano3FixtureBoundaryAttestation
    attestation_sha256: str
    fixture_public_key_sha256: str
    verification_time_utc: int
    session_counter_persistence_proven: bool = field(default=False, init=False)
    global_consumption_authority_signature_verified: bool = field(default=False, init=False)
    global_authority_counter_persistence_proven: bool = field(default=False, init=False)
    exact_unit_cryptographically_proven: bool = field(default=False, init=False)
    physical_state_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


@dataclass(frozen=True)
class Nano3FixtureBoundaryReference:
    attestation_id: str
    attestation_sha256: str


@dataclass(frozen=True)
class Nano3FixtureRunTiming:
    boot_id: str
    first_erase_at_utc: int
    observation_started_at_utc: int
    observation_ended_at_utc: int
    receipt_issued_at_utc: int


@dataclass(frozen=True)
class Nano3FixtureEvidenceBinding:
    evidence_type: str
    evidence_id: str
    sha256: str
    size_bytes: int
    acquisition_source_label: str


@dataclass(frozen=True)
class Nano3FixtureRunLog:
    counter_domain: str
    receipt_counter: int
    outcome: str
    durable_log_committed: bool


@dataclass(frozen=True)
class Nano3FixtureRunReceipt:
    schema: str
    receipt_id: str
    fixture: Nano3FixtureIdentity
    session: Nano3FixtureSession
    release: Nano3FixtureReleaseBindings
    permit: Nano3FixturePermitBindings
    recovery: Nano3FixtureRecoveryBindings
    global_consumption: Nano3FixtureGlobalConsumption
    unit: Nano3FixtureUnitIdentity
    boundary: Nano3FixtureBoundaryReference
    run: Nano3FixtureRunTiming
    run_log: Nano3FixtureRunLog
    evidence: Tuple[Nano3FixtureEvidenceBinding, ...]
    signer: Nano3FixtureSigner


@dataclass(frozen=True)
class Nano3FixtureRunExpectedBindings:
    fixture_key_id: str
    boundary_attestation_sha256: str
    run: Nano3FixtureRunTiming
    run_log: Nano3FixtureRunLog
    minimum_run_receipt_counter_exclusive: int
    evidence: Tuple[Nano3FixtureEvidenceBinding, ...]


@dataclass(frozen=True)
class Nano3FixtureRunReceiptVerification:
    receipt: Nano3FixtureRunReceipt
    receipt_sha256: str
    fixture_public_key_sha256: str
    evidence_sha256_by_type: Mapping[str, str]
    verification_time_utc: int
    session_counter_persistence_proven: bool = field(default=False, init=False)
    global_consumption_authority_signature_verified: bool = field(default=False, init=False)
    global_authority_counter_persistence_proven: bool = field(default=False, init=False)
    run_receipt_counter_persistence_proven: bool = field(default=False, init=False)
    measurement_origin_label: str = field(default="fixture-signed-claim-labels", init=False)
    measurement_provenance_verified: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    exact_unit_cryptographically_proven: bool = field(default=False, init=False)
    physical_measurements_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical_fixture_record_bytes(record: Mapping[str, object], context: str) -> bytes:
    try:
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureAttestationError(
            f"{context} cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_fixture_boundary_attestation_bytes(
    record: Mapping[str, object],
) -> bytes:
    """Serialize a fixture boundary record as canonical ASCII JSON."""

    return _canonical_fixture_record_bytes(record, "fixture boundary attestation")


def canonical_nano3_fixture_run_receipt_bytes(
    record: Mapping[str, object],
) -> bytes:
    """Serialize a fixture run receipt as canonical ASCII JSON."""

    return _canonical_fixture_record_bytes(record, "fixture run receipt")


def _reject_duplicate_json_keys(
    pairs: Iterable[Tuple[str, object]],
) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureAttestationError(f"fixture record repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer_number(value: str) -> object:
    raise Nano3FixtureAttestationError(f"fixture record contains non-integer number {value!r}")


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3FixtureAttestationError(f"fixture record {context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], expected: Sequence[str], context: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3FixtureAttestationError(
            f"fixture record {context} keys mismatch: "
            f"missing={sorted(expected_set - actual)}, "
            f"unknown={sorted(actual - expected_set)}"
        )


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise Nano3FixtureAttestationError(
            f"fixture record {context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _contains_placeholder(value: str) -> bool:
    normalized = value.lower()
    return any(marker in normalized for marker in _PLACEHOLDER_MARKERS)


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
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or _contains_placeholder(value)
    ):
        raise Nano3FixtureAttestationError(
            f"fixture record {context} must be bounded printable non-placeholder ASCII "
            "without whitespace"
        )
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureAttestationError(
            f"fixture record {context} must be nonzero lowercase SHA-256"
        )
    return value


def _require_key_id(value: object, context: str) -> str:
    text = _require_text(value, context, maximum_length=79)
    prefix = "ed25519-sha256:"
    if not text.startswith(prefix):
        raise Nano3FixtureAttestationError(
            f"fixture record {context} must be an Ed25519 SHA-256 key ID"
        )
    _require_sha256(text[len(prefix) :], context)
    return text


def _require_uuid(value: object, context: str) -> str:
    text = _require_text(value, context, maximum_length=36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3FixtureAttestationError(
            f"fixture record {context} must be a canonical UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != text:
        raise Nano3FixtureAttestationError(
            f"fixture record {context} must be a nonzero lowercase canonical UUID"
        )
    return text


def _parse_json_record(
    record_bytes: bytes,
    *,
    context: str,
    canonicalizer: Callable[[Mapping[str, object]], bytes],
) -> Dict[str, object]:
    if not isinstance(record_bytes, bytes):
        raise Nano3FixtureAttestationError(f"{context} must be supplied as bytes")
    if not 0 < len(record_bytes) <= MAX_NANO3_FIXTURE_RECORD_BYTES:
        raise Nano3FixtureAttestationError(f"{context} size is outside the admitted bound")
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_number,
            parse_constant=_reject_non_integer_number,
        )
    except Nano3FixtureAttestationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3FixtureAttestationError(f"cannot parse {context}: {exc}") from exc
    root = _require_object(root, "root")
    if canonicalizer(root) != record_bytes:
        raise Nano3FixtureAttestationError(f"{context} is not canonical deterministic ASCII JSON")
    return root


def _parse_fixture(value: object) -> Nano3FixtureIdentity:
    item = _require_object(value, "fixture")
    _require_exact_keys(
        item,
        (
            "asset_id",
            "fixture_key_id",
            "controller_firmware_sha256",
            "counter_namespace",
        ),
        "fixture",
    )
    return Nano3FixtureIdentity(
        asset_id=_require_text(item["asset_id"], "fixture.asset_id"),
        fixture_key_id=_require_key_id(item["fixture_key_id"], "fixture.fixture_key_id"),
        controller_firmware_sha256=_require_sha256(
            item["controller_firmware_sha256"],
            "fixture.controller_firmware_sha256",
        ),
        counter_namespace=_require_text(item["counter_namespace"], "fixture.counter_namespace"),
    )


def _parse_session(value: object) -> Nano3FixtureSession:
    item = _require_object(value, "session")
    _require_exact_keys(item, ("session_id", "session_counter", "host_challenge"), "session")
    return Nano3FixtureSession(
        session_id=_require_uuid(item["session_id"], "session.session_id"),
        session_counter=_require_integer(
            item["session_counter"],
            "session.session_counter",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        host_challenge=_require_sha256(item["host_challenge"], "session.host_challenge"),
    )


def _parse_release(value: object) -> Nano3FixtureReleaseBindings:
    item = _require_object(value, "release")
    _require_exact_keys(
        item,
        ("manifest_sha256", "image_sha256", "qualification_record_sha256"),
        "release",
    )
    return Nano3FixtureReleaseBindings(
        manifest_sha256=_require_sha256(item["manifest_sha256"], "release.manifest_sha256"),
        image_sha256=_require_sha256(item["image_sha256"], "release.image_sha256"),
        qualification_record_sha256=_require_sha256(
            item["qualification_record_sha256"],
            "release.qualification_record_sha256",
        ),
    )


def _parse_permit(value: object) -> Nano3FixturePermitBindings:
    item = _require_object(value, "permit")
    _require_exact_keys(item, ("permit_id", "permit_sha256", "operation_nonce"), "permit")
    return Nano3FixturePermitBindings(
        permit_id=_require_text(item["permit_id"], "permit.permit_id"),
        permit_sha256=_require_sha256(item["permit_sha256"], "permit.permit_sha256"),
        operation_nonce=_require_sha256(item["operation_nonce"], "permit.operation_nonce"),
    )


def _parse_recovery(value: object) -> Nano3FixtureRecoveryBindings:
    item = _require_object(value, "recovery")
    _require_exact_keys(
        item,
        ("recovery_capsule_sha256", "recovery_medium_receipt_sha256"),
        "recovery",
    )
    capsule = _require_sha256(item["recovery_capsule_sha256"], "recovery.recovery_capsule_sha256")
    medium_receipt = _require_sha256(
        item["recovery_medium_receipt_sha256"],
        "recovery.recovery_medium_receipt_sha256",
    )
    if capsule == medium_receipt:
        raise Nano3FixtureAttestationError(
            "fixture record recovery capsule and medium receipt digests must differ"
        )
    return Nano3FixtureRecoveryBindings(
        recovery_capsule_sha256=capsule,
        recovery_medium_receipt_sha256=medium_receipt,
    )


def _parse_global_consumption(value: object) -> Nano3FixtureGlobalConsumption:
    item = _require_object(value, "global_consumption")
    _require_exact_keys(
        item,
        (
            "request_sha256",
            "receipt_sha256",
            "authority_domain",
            "authority_counter",
            "outcome",
            "durable_commit",
        ),
        "global_consumption",
    )
    if item["outcome"] != NANO3_FIXTURE_GLOBAL_CONSUMPTION_OUTCOME:
        raise Nano3FixtureAttestationError(
            "fixture record global_consumption.outcome must be exactly 'consumed'"
        )
    if item["durable_commit"] is not True:
        raise Nano3FixtureAttestationError(
            "fixture record global_consumption.durable_commit must be exactly true"
        )
    request_sha256 = _require_sha256(item["request_sha256"], "global_consumption.request_sha256")
    receipt_sha256 = _require_sha256(item["receipt_sha256"], "global_consumption.receipt_sha256")
    if request_sha256 == receipt_sha256:
        raise Nano3FixtureAttestationError(
            "fixture record global-consumption request and receipt digests must differ"
        )
    return Nano3FixtureGlobalConsumption(
        request_sha256=request_sha256,
        receipt_sha256=receipt_sha256,
        authority_domain=_require_text(
            item["authority_domain"], "global_consumption.authority_domain"
        ),
        authority_counter=_require_integer(
            item["authority_counter"],
            "global_consumption.authority_counter",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        outcome=NANO3_FIXTURE_GLOBAL_CONSUMPTION_OUTCOME,
        durable_commit=True,
    )


def _parse_unit(value: object) -> Nano3FixtureUnitIdentity:
    item = _require_object(value, "unit")
    _require_exact_keys(
        item,
        (
            "unit_asset_id",
            "device_identity_method",
            "device_identity_preimage_scope",
            "device_identity_digest",
        ),
        "unit",
    )
    method = _require_text(item["device_identity_method"], "unit.device_identity_method")
    if method != NANO3_FIXTURE_DEVICE_IDENTITY_METHOD:
        raise Nano3FixtureAttestationError(
            "fixture record unit.device_identity_method is not admitted"
        )
    preimage_scope = _require_text(
        item["device_identity_preimage_scope"],
        "unit.device_identity_preimage_scope",
    )
    if preimage_scope != NANO3_FIXTURE_DEVICE_IDENTITY_PREIMAGE_SCOPE:
        raise Nano3FixtureAttestationError(
            "fixture record unit.device_identity_preimage_scope is not admitted"
        )
    return Nano3FixtureUnitIdentity(
        unit_asset_id=_require_text(item["unit_asset_id"], "unit.unit_asset_id"),
        device_identity_method=method,
        device_identity_preimage_scope=preimage_scope,
        device_identity_digest=_require_sha256(
            item["device_identity_digest"], "unit.device_identity_digest"
        ),
    )


def _parse_signer(value: object) -> Nano3FixtureSigner:
    item = _require_object(value, "signer")
    _require_exact_keys(item, ("algorithm", "fixture_key_id", "detached"), "signer")
    if item["algorithm"] != "ed25519":
        raise Nano3FixtureAttestationError(
            "fixture record signer.algorithm must be exactly 'ed25519'"
        )
    if item["detached"] is not True:
        raise Nano3FixtureAttestationError("fixture record signer.detached must be exactly true")
    return Nano3FixtureSigner(
        algorithm="ed25519",
        fixture_key_id=_require_key_id(item["fixture_key_id"], "signer.fixture_key_id"),
        detached=True,
    )


def _parse_validity(value: object) -> Nano3FixtureValidity:
    item = _require_object(value, "validity")
    _require_exact_keys(item, ("issued_at_utc", "expires_at_utc"), "validity")
    issued = _require_integer(
        item["issued_at_utc"], "validity.issued_at_utc", minimum=1, maximum=MAX_COUNTER_VALUE
    )
    expires = _require_integer(
        item["expires_at_utc"],
        "validity.expires_at_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    ttl = expires - issued
    if ttl <= 0 or ttl > MAX_NANO3_FIXTURE_BOUNDARY_TTL_S:
        raise Nano3FixtureAttestationError("fixture boundary validity TTL must be in 1..30 seconds")
    return Nano3FixtureValidity(issued_at_utc=issued, expires_at_utc=expires)


def _parse_safety_state(value: object) -> Nano3FixtureSafetyState:
    item = _require_object(value, "safety_state")
    _require_exact_keys(item, _SAFETY_STATE_FIELDS, "safety_state")
    for field_name in _SAFETY_STATE_FIELDS:
        if item[field_name] is not True:
            raise Nano3FixtureAttestationError(
                f"fixture boundary safety_state.{field_name} must be exactly true"
            )
    return Nano3FixtureSafetyState(**{field_name: True for field_name in _SAFETY_STATE_FIELDS})


def parse_nano3_fixture_boundary_attestation(
    record_bytes: bytes,
) -> Nano3FixtureBoundaryAttestation:
    """Parse strict canonical boundary bytes into non-authorizing facts."""

    root = _parse_json_record(
        record_bytes,
        context="fixture boundary attestation",
        canonicalizer=canonical_nano3_fixture_boundary_attestation_bytes,
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "attestation_id",
            "fixture",
            "session",
            "release",
            "permit",
            "recovery",
            "global_consumption",
            "unit",
            "validity",
            "safety_state",
            "signer",
        ),
        "root",
    )
    if root["schema"] != NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA:
        raise Nano3FixtureAttestationError(
            f"unsupported fixture boundary schema {root['schema']!r}"
        )
    fixture = _parse_fixture(root["fixture"])
    signer = _parse_signer(root["signer"])
    if fixture.fixture_key_id != signer.fixture_key_id:
        raise Nano3FixtureAttestationError("fixture boundary fixture and signer key IDs differ")
    return Nano3FixtureBoundaryAttestation(
        schema=NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA,
        attestation_id=_require_uuid(root["attestation_id"], "attestation_id"),
        fixture=fixture,
        session=_parse_session(root["session"]),
        release=_parse_release(root["release"]),
        permit=_parse_permit(root["permit"]),
        recovery=_parse_recovery(root["recovery"]),
        global_consumption=_parse_global_consumption(root["global_consumption"]),
        unit=_parse_unit(root["unit"]),
        validity=_parse_validity(root["validity"]),
        safety_state=_parse_safety_state(root["safety_state"]),
        signer=signer,
    )


def _derived_fixture_key_id(public_key: bytes) -> str:
    return "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()


def _verify_fixture_signature(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_fixture_key_id: str,
) -> str:
    if not isinstance(record_bytes, bytes):
        raise Nano3FixtureAttestationError("fixture signed record must be supplied as bytes")
    if not 0 < len(record_bytes) <= MAX_NANO3_FIXTURE_RECORD_BYTES:
        raise Nano3FixtureAttestationError(
            "fixture signed record size is outside the admitted bound"
        )
    if not isinstance(signature, bytes) or len(signature) != NANO3_FIXTURE_SIGNATURE_BYTES:
        raise Nano3FixtureAttestationError(
            "fixture detached signature must be exactly 64 raw bytes"
        )
    if (
        not isinstance(fixture_public_key, bytes)
        or len(fixture_public_key) != NANO3_FIXTURE_PUBLIC_KEY_BYTES
    ):
        raise Nano3FixtureAttestationError("fixture public key must be exactly 32 raw bytes")
    expected_key_id = _require_key_id(expected_fixture_key_id, "expected_fixture_key_id")
    derived_key_id = _derived_fixture_key_id(fixture_public_key)
    if derived_key_id != expected_key_id:
        raise Nano3FixtureAttestationError(
            "fixture public key does not match the independently expected key ID"
        )
    try:
        Ed25519PublicKey.from_public_bytes(fixture_public_key).verify(signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureAttestationError("fixture detached Ed25519 signature is invalid") from exc
    return derived_key_id


def _validate_expected_boundary_bindings(
    expected: Nano3FixtureBoundaryExpectedBindings,
) -> None:
    if not isinstance(expected, Nano3FixtureBoundaryExpectedBindings):
        raise Nano3FixtureAttestationError(
            "expected boundary bindings must be typed independent expectations"
        )
    if (
        type(expected.minimum_session_counter_exclusive) is not int
        or expected.minimum_session_counter_exclusive < 0
        or expected.minimum_session_counter_exclusive >= MAX_COUNTER_VALUE
    ):
        raise Nano3FixtureAttestationError(
            "minimum_session_counter_exclusive is outside the admitted range"
        )
    if expected.session.session_counter <= expected.minimum_session_counter_exclusive:
        raise Nano3FixtureAttestationError(
            "expected session counter does not advance the trusted prior counter"
        )
    if (
        type(expected.minimum_global_authority_counter_exclusive) is not int
        or expected.minimum_global_authority_counter_exclusive < 0
        or expected.minimum_global_authority_counter_exclusive >= MAX_COUNTER_VALUE
    ):
        raise Nano3FixtureAttestationError(
            "minimum_global_authority_counter_exclusive is outside the admitted range"
        )
    if (
        expected.global_consumption.authority_counter
        <= expected.minimum_global_authority_counter_exclusive
    ):
        raise Nano3FixtureAttestationError(
            "expected global authority counter does not advance the trusted prior counter"
        )
    # Re-parse a canonical projection so malformed caller expectations cannot
    # weaken the comparison merely by inhabiting a dataclass.
    projection = {
        "schema": NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA,
        "attestation_id": "00000000-0000-0000-0000-000000000001",
        "fixture": expected.fixture.__dict__,
        "session": expected.session.__dict__,
        "release": expected.release.__dict__,
        "permit": expected.permit.__dict__,
        "recovery": expected.recovery.__dict__,
        "global_consumption": expected.global_consumption.__dict__,
        "unit": expected.unit.__dict__,
        "validity": {"issued_at_utc": 1, "expires_at_utc": 2},
        "safety_state": {field: True for field in _SAFETY_STATE_FIELDS},
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": expected.fixture.fixture_key_id,
            "detached": True,
        },
    }
    parse_nano3_fixture_boundary_attestation(
        canonical_nano3_fixture_boundary_attestation_bytes(projection)
    )


def verify_nano3_fixture_boundary_attestation(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_bindings: Nano3FixtureBoundaryExpectedBindings,
    verification_time_utc: int,
) -> Nano3FixtureBoundaryVerification:
    """Verify one fresh fixture boundary record without authorizing an erase."""

    _validate_expected_boundary_bindings(expected_bindings)
    verification_time = _require_integer(
        verification_time_utc,
        "verification_time_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    fixture_key_id = _verify_fixture_signature(
        record_bytes=record_bytes,
        signature=signature,
        fixture_public_key=fixture_public_key,
        expected_fixture_key_id=expected_bindings.fixture.fixture_key_id,
    )
    attestation = parse_nano3_fixture_boundary_attestation(record_bytes)
    if attestation.signer.fixture_key_id != fixture_key_id:
        raise Nano3FixtureAttestationError(
            "fixture boundary signed key ID does not match the verified fixture key"
        )
    if attestation.fixture != expected_bindings.fixture:
        raise Nano3FixtureAttestationError("fixture boundary exact fixture mismatch")
    if attestation.session != expected_bindings.session:
        raise Nano3FixtureAttestationError(
            "fixture boundary exact session/counter/challenge mismatch"
        )
    if attestation.release != expected_bindings.release:
        raise Nano3FixtureAttestationError("fixture boundary exact release mismatch")
    if attestation.permit != expected_bindings.permit:
        raise Nano3FixtureAttestationError("fixture boundary exact permit mismatch")
    if attestation.recovery != expected_bindings.recovery:
        raise Nano3FixtureAttestationError("fixture boundary exact recovery mismatch")
    if attestation.global_consumption != expected_bindings.global_consumption:
        raise Nano3FixtureAttestationError("fixture boundary exact global-consumption mismatch")
    if attestation.unit != expected_bindings.unit:
        raise Nano3FixtureAttestationError("fixture boundary exact unit identity mismatch")
    if not (
        attestation.validity.issued_at_utc
        <= verification_time
        < attestation.validity.expires_at_utc
    ):
        raise Nano3FixtureAttestationError(
            "fixture boundary attestation is not valid at the verification time"
        )
    return Nano3FixtureBoundaryVerification(
        attestation=attestation,
        attestation_sha256=hashlib.sha256(record_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(fixture_public_key).hexdigest(),
        verification_time_utc=verification_time,
    )


def _parse_boundary_reference(value: object) -> Nano3FixtureBoundaryReference:
    item = _require_object(value, "boundary")
    _require_exact_keys(item, ("attestation_id", "attestation_sha256"), "boundary")
    return Nano3FixtureBoundaryReference(
        attestation_id=_require_uuid(item["attestation_id"], "boundary.attestation_id"),
        attestation_sha256=_require_sha256(
            item["attestation_sha256"], "boundary.attestation_sha256"
        ),
    )


def _parse_run(value: object) -> Nano3FixtureRunTiming:
    item = _require_object(value, "run")
    _require_exact_keys(
        item,
        (
            "boot_id",
            "first_erase_at_utc",
            "observation_started_at_utc",
            "observation_ended_at_utc",
            "receipt_issued_at_utc",
        ),
        "run",
    )
    first_erase = _require_integer(
        item["first_erase_at_utc"],
        "run.first_erase_at_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    started = _require_integer(
        item["observation_started_at_utc"],
        "run.observation_started_at_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    ended = _require_integer(
        item["observation_ended_at_utc"],
        "run.observation_ended_at_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    issued = _require_integer(
        item["receipt_issued_at_utc"],
        "run.receipt_issued_at_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    if not first_erase <= started < ended <= issued:
        raise Nano3FixtureAttestationError("fixture receipt run timestamps are not monotonic")
    if ended - started > MAX_NANO3_FIXTURE_RUN_DURATION_S:
        raise Nano3FixtureAttestationError(
            "fixture receipt observation duration exceeds the admitted bound"
        )
    if issued - ended > MAX_NANO3_FIXTURE_RECEIPT_DELAY_S:
        raise Nano3FixtureAttestationError(
            "fixture receipt was not issued promptly after observation"
        )
    return Nano3FixtureRunTiming(
        boot_id=_require_uuid(item["boot_id"], "run.boot_id"),
        first_erase_at_utc=first_erase,
        observation_started_at_utc=started,
        observation_ended_at_utc=ended,
        receipt_issued_at_utc=issued,
    )


def _parse_run_log(value: object) -> Nano3FixtureRunLog:
    item = _require_object(value, "run_log")
    _require_exact_keys(
        item,
        (
            "counter_domain",
            "receipt_counter",
            "outcome",
            "durable_log_committed",
        ),
        "run_log",
    )
    if item["outcome"] != NANO3_FIXTURE_RUN_RECEIPT_OUTCOME:
        raise Nano3FixtureAttestationError(
            "fixture receipt run_log.outcome must be exactly 'completed'"
        )
    if item["durable_log_committed"] is not True:
        raise Nano3FixtureAttestationError(
            "fixture receipt run_log.durable_log_committed must be exactly true"
        )
    return Nano3FixtureRunLog(
        counter_domain=_require_text(item["counter_domain"], "run_log.counter_domain"),
        receipt_counter=_require_integer(
            item["receipt_counter"],
            "run_log.receipt_counter",
            minimum=1,
            maximum=MAX_COUNTER_VALUE,
        ),
        outcome=NANO3_FIXTURE_RUN_RECEIPT_OUTCOME,
        durable_log_committed=True,
    )


def _parse_evidence(value: object) -> Tuple[Nano3FixtureEvidenceBinding, ...]:
    if not isinstance(value, list):
        raise Nano3FixtureAttestationError("fixture record evidence must be an array")
    if len(value) != len(NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS):
        raise Nano3FixtureAttestationError(
            "fixture receipt must bind exactly one record per required evidence type"
        )
    parsed = []
    evidence_types = set()
    evidence_ids = set()
    for index, raw in enumerate(value):
        item = _require_object(raw, f"evidence[{index}]")
        _require_exact_keys(
            item,
            (
                "evidence_type",
                "evidence_id",
                "sha256",
                "size_bytes",
                "acquisition_source_label",
            ),
            f"evidence[{index}]",
        )
        evidence_type = _require_text(item["evidence_type"], f"evidence[{index}].evidence_type")
        if evidence_type not in NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS:
            raise Nano3FixtureAttestationError(
                f"fixture receipt evidence type {evidence_type!r} is not admitted"
            )
        if evidence_type in evidence_types:
            raise Nano3FixtureAttestationError(
                f"fixture receipt repeats evidence type {evidence_type!r}"
            )
        evidence_id = _require_text(item["evidence_id"], f"evidence[{index}].evidence_id")
        if evidence_id in evidence_ids:
            raise Nano3FixtureAttestationError(
                f"fixture receipt repeats evidence ID {evidence_id!r}"
            )
        source = _require_text(
            item["acquisition_source_label"],
            f"evidence[{index}].acquisition_source_label",
        )
        if source != NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS[evidence_type]:
            raise Nano3FixtureAttestationError(
                f"fixture receipt {evidence_type!r} acquisition source label is not admitted"
            )
        parsed.append(
            Nano3FixtureEvidenceBinding(
                evidence_type=evidence_type,
                evidence_id=evidence_id,
                sha256=_require_sha256(item["sha256"], f"evidence[{index}].sha256"),
                size_bytes=_require_integer(
                    item["size_bytes"],
                    f"evidence[{index}].size_bytes",
                    minimum=1,
                    maximum=MAX_NANO3_FIXTURE_EVIDENCE_FILE_BYTES,
                ),
                acquisition_source_label=source,
            )
        )
        evidence_types.add(evidence_type)
        evidence_ids.add(evidence_id)
    if evidence_types != set(NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS):
        raise Nano3FixtureAttestationError("fixture receipt evidence type set is incomplete")
    if [item.evidence_type for item in parsed] != sorted(evidence_types):
        raise Nano3FixtureAttestationError(
            "fixture receipt evidence must be ordered by evidence_type"
        )
    return tuple(parsed)


def parse_nano3_fixture_run_receipt(record_bytes: bytes) -> Nano3FixtureRunReceipt:
    """Parse strict canonical fixture receipt bytes into non-authorizing facts."""

    root = _parse_json_record(
        record_bytes,
        context="fixture run receipt",
        canonicalizer=canonical_nano3_fixture_run_receipt_bytes,
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "receipt_id",
            "fixture",
            "session",
            "release",
            "permit",
            "recovery",
            "global_consumption",
            "unit",
            "boundary",
            "run",
            "run_log",
            "evidence",
            "signer",
        ),
        "root",
    )
    if root["schema"] != NANO3_FIXTURE_RUN_RECEIPT_SCHEMA:
        raise Nano3FixtureAttestationError(f"unsupported fixture receipt schema {root['schema']!r}")
    fixture = _parse_fixture(root["fixture"])
    signer = _parse_signer(root["signer"])
    if fixture.fixture_key_id != signer.fixture_key_id:
        raise Nano3FixtureAttestationError("fixture receipt fixture and signer key IDs differ")
    return Nano3FixtureRunReceipt(
        schema=NANO3_FIXTURE_RUN_RECEIPT_SCHEMA,
        receipt_id=_require_uuid(root["receipt_id"], "receipt_id"),
        fixture=fixture,
        session=_parse_session(root["session"]),
        release=_parse_release(root["release"]),
        permit=_parse_permit(root["permit"]),
        recovery=_parse_recovery(root["recovery"]),
        global_consumption=_parse_global_consumption(root["global_consumption"]),
        unit=_parse_unit(root["unit"]),
        boundary=_parse_boundary_reference(root["boundary"]),
        run=_parse_run(root["run"]),
        run_log=_parse_run_log(root["run_log"]),
        evidence=_parse_evidence(root["evidence"]),
        signer=signer,
    )


def _validate_expected_run_bindings(
    expected: Nano3FixtureRunExpectedBindings,
) -> None:
    if not isinstance(expected, Nano3FixtureRunExpectedBindings):
        raise Nano3FixtureAttestationError(
            "expected run bindings must be typed independent expectations"
        )
    _require_key_id(expected.fixture_key_id, "expected_run.fixture_key_id")
    _require_sha256(
        expected.boundary_attestation_sha256,
        "expected_run.boundary_attestation_sha256",
    )
    _parse_run(expected.run.__dict__)
    _parse_run_log(expected.run_log.__dict__)
    if (
        type(expected.minimum_run_receipt_counter_exclusive) is not int
        or expected.minimum_run_receipt_counter_exclusive < 0
        or expected.minimum_run_receipt_counter_exclusive >= MAX_COUNTER_VALUE
    ):
        raise Nano3FixtureAttestationError(
            "minimum_run_receipt_counter_exclusive is outside the admitted range"
        )
    if expected.run_log.receipt_counter <= expected.minimum_run_receipt_counter_exclusive:
        raise Nano3FixtureAttestationError(
            "expected run receipt counter does not advance the trusted prior counter"
        )
    evidence_record = [item.__dict__ for item in expected.evidence]
    _parse_evidence(evidence_record)


def verify_nano3_fixture_run_receipt(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    boundary_record_bytes: bytes,
    boundary_signature: bytes,
    boundary_expected_bindings: Nano3FixtureBoundaryExpectedBindings,
    boundary_verification_time_utc: int,
    expected_bindings: Nano3FixtureRunExpectedBindings,
    verification_time_utc: int,
) -> Nano3FixtureRunReceiptVerification:
    """Reverify the raw boundary and then verify its exact run receipt."""

    _validate_expected_run_bindings(expected_bindings)
    verification_time = _require_integer(
        verification_time_utc,
        "verification_time_utc",
        minimum=1,
        maximum=MAX_COUNTER_VALUE,
    )
    boundary_verification = verify_nano3_fixture_boundary_attestation(
        record_bytes=boundary_record_bytes,
        signature=boundary_signature,
        fixture_public_key=fixture_public_key,
        expected_bindings=boundary_expected_bindings,
        verification_time_utc=boundary_verification_time_utc,
    )
    boundary = boundary_verification.attestation
    if boundary.fixture.fixture_key_id != expected_bindings.fixture_key_id:
        raise Nano3FixtureAttestationError(
            "verified boundary fixture key differs from the independent expectation"
        )
    if boundary_verification.attestation_sha256 != expected_bindings.boundary_attestation_sha256:
        raise Nano3FixtureAttestationError(
            "verified boundary digest differs from the independent expectation"
        )
    fixture_key_id = _verify_fixture_signature(
        record_bytes=record_bytes,
        signature=signature,
        fixture_public_key=fixture_public_key,
        expected_fixture_key_id=expected_bindings.fixture_key_id,
    )
    receipt = parse_nano3_fixture_run_receipt(record_bytes)
    if receipt.signer.fixture_key_id != fixture_key_id:
        raise Nano3FixtureAttestationError(
            "fixture receipt signed key ID does not match the verified fixture key"
        )
    if hashlib.sha256(fixture_public_key).hexdigest() != (
        boundary_verification.fixture_public_key_sha256
    ):
        raise Nano3FixtureAttestationError(
            "fixture receipt public key differs from the boundary public key"
        )
    if receipt.fixture != boundary.fixture:
        raise Nano3FixtureAttestationError(
            "fixture receipt fixture identity differs from the boundary"
        )
    if receipt.session != boundary.session:
        raise Nano3FixtureAttestationError(
            "fixture receipt session/counter/challenge differs from the boundary"
        )
    if receipt.release != boundary.release:
        raise Nano3FixtureAttestationError(
            "fixture receipt release identity differs from the boundary"
        )
    if receipt.permit != boundary.permit:
        raise Nano3FixtureAttestationError(
            "fixture receipt permit identity differs from the boundary"
        )
    if receipt.recovery != boundary.recovery:
        raise Nano3FixtureAttestationError(
            "fixture receipt recovery identity differs from the boundary"
        )
    if receipt.global_consumption != boundary.global_consumption:
        raise Nano3FixtureAttestationError(
            "fixture receipt global-consumption identity differs from the boundary"
        )
    if receipt.unit != boundary.unit:
        raise Nano3FixtureAttestationError(
            "fixture receipt unit identity differs from the boundary"
        )
    expected_boundary = Nano3FixtureBoundaryReference(
        attestation_id=boundary.attestation_id,
        attestation_sha256=boundary_verification.attestation_sha256,
    )
    if receipt.boundary != expected_boundary:
        raise Nano3FixtureAttestationError(
            "fixture receipt does not bind the exact verified boundary"
        )
    if not (
        boundary.validity.issued_at_utc
        <= receipt.run.first_erase_at_utc
        < boundary.validity.expires_at_utc
    ):
        raise Nano3FixtureAttestationError(
            "fixture receipt first erase is outside the verified boundary TTL"
        )
    if boundary_verification.verification_time_utc >= receipt.run.first_erase_at_utc:
        raise Nano3FixtureAttestationError(
            "fixture receipt boundary verification does not strictly predate first erase"
        )
    if (
        receipt.run.receipt_issued_at_utc - receipt.run.first_erase_at_utc
        > MAX_NANO3_FIXTURE_TOTAL_RUN_DURATION_S
    ):
        raise Nano3FixtureAttestationError(
            "fixture receipt total first-erase-to-receipt duration exceeds the admitted bound"
        )
    if boundary_verification.verification_time_utc > verification_time:
        raise Nano3FixtureAttestationError(
            "fixture receipt live verification time predates boundary verification"
        )
    if (
        receipt.run.receipt_issued_at_utc - verification_time
        > MAX_NANO3_FIXTURE_RECEIPT_FUTURE_SKEW_S
    ):
        raise Nano3FixtureAttestationError(
            "fixture receipt issue time exceeds the admitted future-clock skew"
        )
    if verification_time - receipt.run.receipt_issued_at_utc > MAX_NANO3_FIXTURE_RECEIPT_LIVE_AGE_S:
        raise Nano3FixtureAttestationError(
            "fixture receipt is older than the admitted live verification age"
        )
    if receipt.run != expected_bindings.run:
        raise Nano3FixtureAttestationError("fixture receipt run identity/timeline mismatch")
    if receipt.run_log != expected_bindings.run_log:
        raise Nano3FixtureAttestationError(
            "fixture receipt durable run-log counter/outcome mismatch"
        )
    if receipt.evidence != expected_bindings.evidence:
        raise Nano3FixtureAttestationError(
            "fixture receipt exact evidence identity/hash/source-label mismatch"
        )
    evidence_map = MappingProxyType({item.evidence_type: item.sha256 for item in receipt.evidence})
    return Nano3FixtureRunReceiptVerification(
        receipt=receipt,
        receipt_sha256=hashlib.sha256(record_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(fixture_public_key).hexdigest(),
        evidence_sha256_by_type=evidence_map,
        verification_time_utc=verification_time,
    )


__all__ = [
    "NANO3_FIXTURE_BOUNDARY_ATTESTATION_SCHEMA",
    "NANO3_FIXTURE_RUN_RECEIPT_SCHEMA",
    "NANO3_FIXTURE_DEVICE_IDENTITY_METHOD",
    "NANO3_FIXTURE_DEVICE_IDENTITY_PREIMAGE_SCOPE",
    "NANO3_FIXTURE_GLOBAL_CONSUMPTION_OUTCOME",
    "NANO3_FIXTURE_RUN_RECEIPT_OUTCOME",
    "NANO3_FIXTURE_SIGNATURE_BYTES",
    "NANO3_FIXTURE_PUBLIC_KEY_BYTES",
    "MAX_NANO3_FIXTURE_RECORD_BYTES",
    "MAX_NANO3_FIXTURE_BOUNDARY_TTL_S",
    "MAX_NANO3_FIXTURE_RUN_DURATION_S",
    "MAX_NANO3_FIXTURE_TOTAL_RUN_DURATION_S",
    "MAX_NANO3_FIXTURE_RECEIPT_DELAY_S",
    "MAX_NANO3_FIXTURE_RECEIPT_LIVE_AGE_S",
    "MAX_NANO3_FIXTURE_RECEIPT_FUTURE_SKEW_S",
    "MAX_NANO3_FIXTURE_EVIDENCE_FILE_BYTES",
    "NANO3_FIXTURE_EVIDENCE_SOURCE_LABELS",
    "Nano3FixtureAttestationError",
    "Nano3FixtureIdentity",
    "Nano3FixtureReleaseBindings",
    "Nano3FixturePermitBindings",
    "Nano3FixtureRecoveryBindings",
    "Nano3FixtureGlobalConsumption",
    "Nano3FixtureUnitIdentity",
    "Nano3FixtureSession",
    "Nano3FixtureSafetyState",
    "Nano3FixtureValidity",
    "Nano3FixtureSigner",
    "Nano3FixtureBoundaryAttestation",
    "Nano3FixtureBoundaryExpectedBindings",
    "Nano3FixtureBoundaryVerification",
    "Nano3FixtureBoundaryReference",
    "Nano3FixtureRunTiming",
    "Nano3FixtureEvidenceBinding",
    "Nano3FixtureRunLog",
    "Nano3FixtureRunReceipt",
    "Nano3FixtureRunExpectedBindings",
    "Nano3FixtureRunReceiptVerification",
    "canonical_nano3_fixture_boundary_attestation_bytes",
    "canonical_nano3_fixture_run_receipt_bytes",
    "parse_nano3_fixture_boundary_attestation",
    "verify_nano3_fixture_boundary_attestation",
    "parse_nano3_fixture_run_receipt",
    "verify_nano3_fixture_run_receipt",
]
