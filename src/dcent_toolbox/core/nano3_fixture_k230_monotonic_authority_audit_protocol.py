# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed fail-closed protocol for the authority's external durable audit sink.

The authority signs every bounded, secret-free event.  A separately custodied
sink signs an exact request-bound durable acknowledgement.  This module owns no
transport, listener, file, device, or mutable state; sequence and predecessor
state are supplied by the durable authority journal and the append-only sink.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230MonotonicAuthorityProfile,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENT_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-audit-event.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ACK_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-audit-ack.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ENVELOPE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-audit-envelope.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_EVENT_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ACK_BYTES = 8 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES = 32 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS = 5
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256 = "0" * 64
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENTS = (
    "startup_state_join",
    "current_request",
    "advance_prepared",
    "counter_advance_attempt",
    "counter_advance_result",
    "advance_committed",
    "prepared_reconciled",
    "request_refused",
    "hardware_failure",
    "shutdown",
)

_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF
_PHASES = frozenset({"empty", "prepared", "committed"})


class Nano3FixtureK230MonotonicAuthorityAuditProtocolError(RuntimeError):
    """The external authority audit protocol failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAuditProfile:
    authority_profile: Nano3FixtureK230MonotonicAuthorityProfile
    journal_generation_id: str
    audit_sink_id: str
    audit_sink_key_id: str
    audit_sink_public_key: bytes
    required_events: tuple[str, ...] = field(
        default=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENTS,
        init=False,
    )
    authority_signature_required: bool = field(default=True, init=False)
    sink_signature_required: bool = field(default=True, init=False)
    durable_ack_required: bool = field(default=True, init=False)
    append_only_required: bool = field(default=True, init=False)
    fresh_event_required: bool = field(default=True, init=False)
    durable_external_audit_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAuditEvent:
    record_bytes: bytes
    signature: bytes
    event_id: str
    event_type: str
    sequence: int
    predecessor_ack_sha256: str
    occurred_at_utc: int
    expires_at_utc: int
    journal_revision: int
    journal_phase: str
    committed_counter: int
    transition_record_sha256: str | None
    detail_sha256: str
    signature_verified: bool = field(default=True, init=False)
    secrets_forbidden: bool = field(default=True, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
    record_bytes: bytes
    signature: bytes
    envelope_bytes: bytes
    event_id: str
    event_record_sha256: str
    event_signature_sha256: str
    sequence: int
    predecessor_ack_sha256: str
    accepted_at_utc: int
    signature_verified: bool = field(default=True, init=False)
    durable_acknowledgement: bool = field(default=True, init=False)
    append_only_acknowledgement: bool = field(default=True, init=False)
    durable_external_audit_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityAuditSigner = Callable[[bytes], bytes]


def _canonical(value: object, *, maximum: int, context: str) -> bytes:
    try:
        raw = (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} canonicalization failed: {exc}"
        ) from exc
    if not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} exceeds its byte bound"
        )
    return raw


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
                "authority audit JSON contains a duplicate key"
            )
        result[key] = value
    return result


def _load(raw: bytes, *, maximum: int, context: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} bytes are invalid or oversized"
        )
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityAuditProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} is invalid JSON: {exc}"
        ) from exc
    if type(value) is not dict or _canonical(value, maximum=maximum, context=context) != raw:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} is not canonical ASCII JSON"
        )
    return value


def _keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if type(value) is not dict or set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} has unknown or missing fields"
        )


def _identifier(value: object, context: str) -> str:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(character not in allowed for character in value)
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} must be bounded ASCII"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _integer(value: object, context: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= _MAX_INTEGER:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} must be a bounded integer"
        )
    return value


def _sha256(value: object, context: str, *, zero_allowed: bool = False) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (not zero_allowed and value == NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256)
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} must be a lowercase SHA-256"
        )
    return value


def _base64(
    value: object,
    context: str,
    *,
    maximum: int,
    exact: int | None = None,
) -> bytes:
    if type(value) is not str or not value or len(value) > (maximum * 4 // 3) + 8:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} base64 is invalid or oversized"
        )
    try:
        raw = base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} base64 is invalid"
        ) from exc
    if (
        not raw
        or len(raw) > maximum
        or (exact is not None and len(raw) != exact)
        or base64.b64encode(raw).decode("ascii") != value
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"{context} is not canonical bounded base64"
        )
    return raw


def _signature(signer: Nano3FixtureK230MonotonicAuthorityAuditSigner, record: bytes) -> bytes:
    if not callable(signer):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit signer is required"
        )
    try:
        signature = signer(record)
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"authority audit signer failed: {exc}"
        ) from exc
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit signer returned an invalid signature"
        )
    return signature


def _envelope(record: bytes, signature: bytes) -> bytes:
    return _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ENVELOPE_SCHEMA,
            "record_base64": base64.b64encode(record).decode("ascii"),
            "signature_base64": base64.b64encode(signature).decode("ascii"),
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES,
        context="authority audit envelope",
    )


def _parse_envelope(envelope_bytes: bytes, *, record_maximum: int) -> tuple[bytes, bytes]:
    value = _load(
        envelope_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES,
        context="authority audit envelope",
    )
    _keys(value, {"schema", "record_base64", "signature_base64"}, "authority audit envelope")
    if value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ENVELOPE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit envelope schema differs"
        )
    record = _base64(
        value["record_base64"],
        "authority audit record",
        maximum=record_maximum,
    )
    signature = _base64(
        value["signature_base64"],
        "authority audit signature",
        maximum=64,
        exact=64,
    )
    if len(record) > record_maximum:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit embedded record exceeds its byte bound"
        )
    return record, signature


def validate_nano3_fixture_k230_monotonic_authority_audit_profile(
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
) -> Nano3FixtureK230MonotonicAuthorityAuditProfile:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityAuditProfile:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "exact authority audit profile is required"
        )
    authority = profile.authority_profile
    if type(authority) is not Nano3FixtureK230MonotonicAuthorityProfile:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "exact monotonic authority profile is required"
        )
    _identifier(authority.authority_id, "audit authority ID")
    _uuid(profile.journal_generation_id, "audit journal generation ID")
    _identifier(profile.audit_sink_id, "audit sink ID")
    _identifier(profile.audit_sink_key_id, "audit sink key ID")
    if (
        type(authority.authority_public_key) is not bytes
        or len(authority.authority_public_key) != 32
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "audit authority public key must be exactly 32 immutable bytes"
        )
    if (
        authority.authority_key_id
        != "ed25519-sha256:" + hashlib.sha256(authority.authority_public_key).hexdigest()
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "audit authority key ID differs from its public key"
        )
    for name in (
        "hardware_backed_counter_required",
        "rollback_protection_required",
        "durable_append_required",
        "online_current_read_required",
        "mtls_required",
    ):
        if getattr(authority, name) is not True:
            raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
                "audit authority profile weakens a mandatory requirement"
            )
    for name in (
        "hardware_backed_counter_proven",
        "rollback_protection_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    ):
        if getattr(authority, name):
            raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
                "audit authority profile contains runtime claims"
            )
    if type(profile.audit_sink_public_key) is not bytes or len(profile.audit_sink_public_key) != 32:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "audit sink public key must be exactly 32 immutable bytes"
        )
    if (
        profile.audit_sink_key_id
        != "ed25519-sha256:" + hashlib.sha256(profile.audit_sink_public_key).hexdigest()
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "audit sink key ID differs from its public key"
        )
    if profile.required_events != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENTS:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit required event set differs"
        )
    for name in (
        "authority_signature_required",
        "sink_signature_required",
        "durable_ack_required",
        "append_only_required",
        "fresh_event_required",
    ):
        if getattr(profile, name) is not True:
            raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
                "authority audit profile weakens a mandatory requirement"
            )
    for name in (
        "durable_external_audit_proven",
        "production_key_custody_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    ):
        if getattr(profile, name):
            raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
                "authority audit profile contains runtime claims"
            )
    return profile


def build_nano3_fixture_k230_monotonic_authority_audit_event(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    event_id: str,
    event_type: str,
    sequence: int,
    predecessor_ack_sha256: str,
    occurred_at_utc: int,
    journal_revision: int,
    journal_phase: str,
    committed_counter: int,
    detail_sha256: str,
    authority_signer: Nano3FixtureK230MonotonicAuthorityAuditSigner,
    transition_record_sha256: str | None = None,
) -> Nano3FixtureK230MonotonicAuthorityAuditEvent:
    profile = validate_nano3_fixture_k230_monotonic_authority_audit_profile(profile)
    event_id = _uuid(event_id, "authority audit event ID")
    if event_type not in profile.required_events:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event type is not required"
        )
    sequence = _integer(sequence, "authority audit sequence", minimum=1)
    predecessor = _sha256(
        predecessor_ack_sha256,
        "authority audit predecessor acknowledgement",
        zero_allowed=True,
    )
    if (sequence == 1) != (predecessor == NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit origin/predecessor relationship differs"
        )
    occurred = _integer(occurred_at_utc, "authority audit occurrence time", minimum=1)
    if occurred > _MAX_INTEGER - NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit occurrence time cannot form a bounded expiry"
        )
    revision = _integer(journal_revision, "authority audit journal revision")
    counter = _integer(committed_counter, "authority audit committed counter")
    if journal_phase not in _PHASES:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit journal phase differs"
        )
    detail = _sha256(detail_sha256, "authority audit detail")
    transition = (
        None
        if transition_record_sha256 is None
        else _sha256(transition_record_sha256, "authority audit transition")
    )
    record = _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENT_SCHEMA,
            "event_id": event_id,
            "event_type": event_type,
            "authority_id": profile.authority_profile.authority_id,
            "authority_key_id": profile.authority_profile.authority_key_id,
            "journal_generation_id": profile.journal_generation_id,
            "audit_sink_id": profile.audit_sink_id,
            "audit_sink_key_id": profile.audit_sink_key_id,
            "sequence": sequence,
            "predecessor_ack_sha256": predecessor,
            "occurred_at_utc": occurred,
            "expires_at_utc": occurred + NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS,
            "journal_revision": revision,
            "journal_phase": journal_phase,
            "committed_counter": counter,
            "transition_record_sha256": transition,
            "detail_sha256": detail,
            "requirements": {
                "append_only": True,
                "durable_ack": True,
                "secrets_forbidden": True,
            },
            "claims": {
                "authorizes_device_contact": False,
                "authorizes_mutation": False,
            },
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_EVENT_BYTES,
        context="authority audit event",
    )
    signature = _signature(authority_signer, record)
    try:
        Ed25519PublicKey.from_public_bytes(profile.authority_profile.authority_public_key).verify(
            signature, record
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event signature self-verification failed"
        ) from exc
    return Nano3FixtureK230MonotonicAuthorityAuditEvent(
        record_bytes=record,
        signature=signature,
        event_id=event_id,
        event_type=event_type,
        sequence=sequence,
        predecessor_ack_sha256=predecessor,
        occurred_at_utc=occurred,
        expires_at_utc=occurred + NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS,
        journal_revision=revision,
        journal_phase=journal_phase,
        committed_counter=counter,
        transition_record_sha256=transition,
        detail_sha256=detail,
    )


def canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
    event: Nano3FixtureK230MonotonicAuthorityAuditEvent,
) -> bytes:
    if type(event) is not Nano3FixtureK230MonotonicAuthorityAuditEvent:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "exact authority audit event is required"
        )
    return _envelope(event.record_bytes, event.signature)


def _verify_nano3_fixture_k230_monotonic_authority_audit_event(
    *,
    envelope_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    verification_time_utc: int,
    freshness_required: bool,
) -> Nano3FixtureK230MonotonicAuthorityAuditEvent:
    profile = validate_nano3_fixture_k230_monotonic_authority_audit_profile(profile)
    record, signature = _parse_envelope(
        envelope_bytes,
        record_maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_EVENT_BYTES,
    )
    try:
        Ed25519PublicKey.from_public_bytes(profile.authority_profile.authority_public_key).verify(
            signature, record
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event signature is invalid"
        ) from exc
    value = _load(
        record,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_EVENT_BYTES,
        context="authority audit event",
    )
    _keys(
        value,
        {
            "schema",
            "event_id",
            "event_type",
            "authority_id",
            "authority_key_id",
            "journal_generation_id",
            "audit_sink_id",
            "audit_sink_key_id",
            "sequence",
            "predecessor_ack_sha256",
            "occurred_at_utc",
            "expires_at_utc",
            "journal_revision",
            "journal_phase",
            "committed_counter",
            "transition_record_sha256",
            "detail_sha256",
            "requirements",
            "claims",
        },
        "authority audit event",
    )
    requirements = value["requirements"]
    claims = value["claims"]
    _keys(requirements, {"append_only", "durable_ack", "secrets_forbidden"}, "audit requirements")
    _keys(claims, {"authorizes_device_contact", "authorizes_mutation"}, "audit claims")
    if requirements != {"append_only": True, "durable_ack": True, "secrets_forbidden": True}:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event requirements differ"
        )
    if claims != {"authorizes_device_contact": False, "authorizes_mutation": False}:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event contains runtime claims"
        )
    event_type = value["event_type"]
    if type(event_type) is not str or event_type not in profile.required_events:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event type is not required"
        )
    sequence = _integer(value["sequence"], "authority audit sequence", minimum=1)
    predecessor = _sha256(
        value["predecessor_ack_sha256"],
        "authority audit predecessor acknowledgement",
        zero_allowed=True,
    )
    occurred = _integer(value["occurred_at_utc"], "authority audit occurrence time", minimum=1)
    expires = _integer(value["expires_at_utc"], "authority audit expiry time", minimum=1)
    now = _integer(verification_time_utc, "authority audit verification time", minimum=1)
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENT_SCHEMA
        or value["authority_id"] != profile.authority_profile.authority_id
        or value["authority_key_id"] != profile.authority_profile.authority_key_id
        or value["journal_generation_id"] != profile.journal_generation_id
        or value["audit_sink_id"] != profile.audit_sink_id
        or value["audit_sink_key_id"] != profile.audit_sink_key_id
        or expires != occurred + NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS
        or now < occurred
        or (freshness_required and now >= expires)
        or (sequence == 1)
        != (predecessor == NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256)
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event identity, chain, or freshness differs"
        )
    transition_value = value["transition_record_sha256"]
    transition = (
        None
        if transition_value is None
        else _sha256(transition_value, "authority audit transition")
    )
    phase = value["journal_phase"]
    if type(phase) is not str or phase not in _PHASES:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit journal phase differs"
        )
    return Nano3FixtureK230MonotonicAuthorityAuditEvent(
        record_bytes=record,
        signature=signature,
        event_id=_uuid(value["event_id"], "authority audit event ID"),
        event_type=event_type,
        sequence=sequence,
        predecessor_ack_sha256=predecessor,
        occurred_at_utc=occurred,
        expires_at_utc=expires,
        journal_revision=_integer(value["journal_revision"], "authority audit journal revision"),
        journal_phase=phase,
        committed_counter=_integer(value["committed_counter"], "authority audit counter"),
        transition_record_sha256=transition,
        detail_sha256=_sha256(value["detail_sha256"], "authority audit detail"),
    )


def verify_nano3_fixture_k230_monotonic_authority_audit_event(
    *,
    envelope_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230MonotonicAuthorityAuditEvent:
    """Verify one fresh event for a new append attempt."""

    return _verify_nano3_fixture_k230_monotonic_authority_audit_event(
        envelope_bytes=envelope_bytes,
        profile=profile,
        verification_time_utc=verification_time_utc,
        freshness_required=True,
    )


def verify_stored_nano3_fixture_k230_monotonic_authority_audit_event(
    *,
    envelope_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230MonotonicAuthorityAuditEvent:
    """Verify an already-persisted event without granting a new append window."""

    return _verify_nano3_fixture_k230_monotonic_authority_audit_event(
        envelope_bytes=envelope_bytes,
        profile=profile,
        verification_time_utc=verification_time_utc,
        freshness_required=False,
    )


def acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
    *,
    event_envelope_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    accepted_at_utc: int,
    expected_sequence: int,
    expected_predecessor_ack_sha256: str,
    sink_signer: Nano3FixtureK230MonotonicAuthorityAuditSigner,
) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
    event = verify_nano3_fixture_k230_monotonic_authority_audit_event(
        envelope_bytes=event_envelope_bytes,
        profile=profile,
        verification_time_utc=accepted_at_utc,
    )
    expected_sequence = _integer(expected_sequence, "expected audit sequence", minimum=1)
    expected_predecessor = _sha256(
        expected_predecessor_ack_sha256,
        "expected audit predecessor acknowledgement",
        zero_allowed=True,
    )
    if event.sequence != expected_sequence or event.predecessor_ack_sha256 != expected_predecessor:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event is not the exact next append"
        )
    accepted = _integer(accepted_at_utc, "authority audit acceptance time", minimum=1)
    record = _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ACK_SCHEMA,
            "event_id": event.event_id,
            "event_record_sha256": hashlib.sha256(event.record_bytes).hexdigest(),
            "event_signature_sha256": hashlib.sha256(event.signature).hexdigest(),
            "authority_id": profile.authority_profile.authority_id,
            "journal_generation_id": profile.journal_generation_id,
            "audit_sink_id": profile.audit_sink_id,
            "audit_sink_key_id": profile.audit_sink_key_id,
            "sequence": event.sequence,
            "predecessor_ack_sha256": event.predecessor_ack_sha256,
            "accepted_at_utc": accepted,
            "durable_sequence": event.sequence,
            "durable": True,
            "append_only": True,
            "claims": {
                "authorizes_device_contact": False,
                "authorizes_mutation": False,
            },
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ACK_BYTES,
        context="authority audit acknowledgement",
    )
    signature = _signature(sink_signer, record)
    try:
        Ed25519PublicKey.from_public_bytes(profile.audit_sink_public_key).verify(signature, record)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit acknowledgement self-verification failed"
        ) from exc
    envelope = _envelope(record, signature)
    return Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement(
        record_bytes=record,
        signature=signature,
        envelope_bytes=envelope,
        event_id=event.event_id,
        event_record_sha256=hashlib.sha256(event.record_bytes).hexdigest(),
        event_signature_sha256=hashlib.sha256(event.signature).hexdigest(),
        sequence=event.sequence,
        predecessor_ack_sha256=event.predecessor_ack_sha256,
        accepted_at_utc=accepted,
    )


def verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
    *,
    event: Nano3FixtureK230MonotonicAuthorityAuditEvent,
    acknowledgement_envelope_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
    profile = validate_nano3_fixture_k230_monotonic_authority_audit_profile(profile)
    if type(event) is not Nano3FixtureK230MonotonicAuthorityAuditEvent:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "exact verified authority audit event is required"
        )
    verified_event = _verify_nano3_fixture_k230_monotonic_authority_audit_event(
        envelope_bytes=_envelope(event.record_bytes, event.signature),
        profile=profile,
        verification_time_utc=verification_time_utc,
        freshness_required=False,
    )
    if verified_event != event:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit event object differs from its verified bytes"
        )
    record, signature = _parse_envelope(
        acknowledgement_envelope_bytes,
        record_maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ACK_BYTES,
    )
    try:
        Ed25519PublicKey.from_public_bytes(profile.audit_sink_public_key).verify(signature, record)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit acknowledgement signature is invalid"
        ) from exc
    value = _load(
        record,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ACK_BYTES,
        context="authority audit acknowledgement",
    )
    _keys(
        value,
        {
            "schema",
            "event_id",
            "event_record_sha256",
            "event_signature_sha256",
            "authority_id",
            "journal_generation_id",
            "audit_sink_id",
            "audit_sink_key_id",
            "sequence",
            "predecessor_ack_sha256",
            "accepted_at_utc",
            "durable_sequence",
            "durable",
            "append_only",
            "claims",
        },
        "authority audit acknowledgement",
    )
    claims = value["claims"]
    _keys(claims, {"authorizes_device_contact", "authorizes_mutation"}, "audit ack claims")
    accepted = _integer(value["accepted_at_utc"], "authority audit acceptance time", minimum=1)
    now = _integer(verification_time_utc, "authority audit verification time", minimum=1)
    ack_sequence = _integer(
        value["sequence"], "authority audit acknowledgement sequence", minimum=1
    )
    durable_sequence = _integer(
        value["durable_sequence"],
        "authority audit durable sequence",
        minimum=1,
    )
    predecessor = _sha256(
        value["predecessor_ack_sha256"],
        "authority audit acknowledgement predecessor",
        zero_allowed=True,
    )
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ACK_SCHEMA
        or value["event_id"] != event.event_id
        or value["event_record_sha256"] != hashlib.sha256(event.record_bytes).hexdigest()
        or value["event_signature_sha256"] != hashlib.sha256(event.signature).hexdigest()
        or value["authority_id"] != profile.authority_profile.authority_id
        or value["journal_generation_id"] != profile.journal_generation_id
        or value["audit_sink_id"] != profile.audit_sink_id
        or value["audit_sink_key_id"] != profile.audit_sink_key_id
        or ack_sequence != event.sequence
        or durable_sequence != event.sequence
        or predecessor != event.predecessor_ack_sha256
        or value["durable"] is not True
        or value["append_only"] is not True
        or claims != {"authorizes_device_contact": False, "authorizes_mutation": False}
        or not event.occurred_at_utc <= accepted < event.expires_at_utc
        or accepted > now
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "authority audit acknowledgement bindings differ"
        )
    return Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement(
        record_bytes=record,
        signature=signature,
        envelope_bytes=acknowledgement_envelope_bytes,
        event_id=event.event_id,
        event_record_sha256=value["event_record_sha256"],
        event_signature_sha256=value["event_signature_sha256"],
        sequence=event.sequence,
        predecessor_ack_sha256=event.predecessor_ack_sha256,
        accepted_at_utc=accepted,
    )


def nano3_fixture_k230_monotonic_authority_audit_ack_sha256(
    acknowledgement: Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement,
) -> str:
    if type(acknowledgement) is not Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            "exact verified audit acknowledgement is required"
        )
    return hashlib.sha256(acknowledgement.envelope_bytes).hexdigest()


def load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
) -> Nano3FixtureK230MonotonicAuthorityAuditProfile:
    """Derive both authority and sink trust only through package-v7 verification."""

    from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
        Nano3FixtureK230MonotonicAuthorityPackageError,
        load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
    )

    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        )
    except Nano3FixtureK230MonotonicAuthorityPackageError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditProtocolError(
            f"authority audit package failed closed: {exc}"
        ) from exc
    package_profile = loaded.package.envelope.profile
    deployment = loaded.bootstrap.controller_deployment.profile
    profile = Nano3FixtureK230MonotonicAuthorityAuditProfile(
        authority_profile=deployment.monotonic_authority,
        journal_generation_id=deployment.journal_generation_id,
        audit_sink_id=package_profile.audit_sink_id,
        audit_sink_key_id=package_profile.audit_sink_key_id,
        audit_sink_public_key=package_profile.audit_sink_public_key,
    )
    return validate_nano3_fixture_k230_monotonic_authority_audit_profile(profile)


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENT_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ACK_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ENVELOPE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_EVENT_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ACK_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_EVENTS",
    "Nano3FixtureK230MonotonicAuthorityAuditProtocolError",
    "Nano3FixtureK230MonotonicAuthorityAuditProfile",
    "Nano3FixtureK230MonotonicAuthorityAuditEvent",
    "Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement",
    "validate_nano3_fixture_k230_monotonic_authority_audit_profile",
    "build_nano3_fixture_k230_monotonic_authority_audit_event",
    "canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes",
    "verify_nano3_fixture_k230_monotonic_authority_audit_event",
    "verify_stored_nano3_fixture_k230_monotonic_authority_audit_event",
    "acknowledge_nano3_fixture_k230_monotonic_authority_audit_event",
    "verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement",
    "nano3_fixture_k230_monotonic_authority_audit_ack_sha256",
    "load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package",
]
