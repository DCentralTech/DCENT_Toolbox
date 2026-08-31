# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed request-bound protocol for a separate counter/HSM adapter process.

The authority runtime owns transport and process supervision.  This module owns
the bounded canonical messages and converts a verified remote adapter into the
existing strict hardware interface.  It opens no listener, device, subprocess,
or USB transport and treats all physical/hardware posture claims as unproven.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import uuid
from dataclasses import dataclass, field
from typing import Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230MonotonicAuthorityProfile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware import (
    Nano3FixtureK230AuthorityCounterAdvancer,
    Nano3FixtureK230AuthorityCounterReader,
    Nano3FixtureK230AuthorityHardwareSigner,
    Nano3FixtureK230MonotonicAuthorityHardware,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-adapter-request.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_RESPONSE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-adapter-response.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_ENVELOPE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-adapter-envelope.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES = 512 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES = 256 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES = 3_000
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S = 5
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_OPERATIONS = frozenset(
    {"current", "advance", "sign"}
)

_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF
_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(RuntimeError):
    """The external authority-adapter protocol failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAdapterProfile:
    authority_profile: Nano3FixtureK230MonotonicAuthorityProfile
    journal_generation_id: str
    counter_resource_id: str
    signer_resource_id: str
    signed_responses_required: bool = field(default=True, init=False)
    fresh_request_required: bool = field(default=True, init=False)
    compare_and_advance_required: bool = field(default=True, init=False)
    hardware_counter_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    process_exclusive_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAdapterRequest:
    record_bytes: bytes
    request_id: str
    operation: str
    issued_at_utc: int
    expires_at_utc: int
    expected_counter: int | None
    transition_request_sha256: str | None
    payload: bytes | None
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAdapterResponse:
    record_bytes: bytes
    signature: bytes
    request_id: str
    operation: str
    request_record_sha256: str
    issued_at_utc: int
    counter_before: int | None
    counter_after: int | None
    payload_sha256: str | None
    payload_signature: bytes | None
    signature_verified: bool = field(default=True, init=False)
    hardware_counter_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityAdapterExchange = Callable[[bytes], bytes]
Nano3FixtureK230MonotonicAuthorityAdapterClock = Callable[[], int]
Nano3FixtureK230MonotonicAuthorityAdapterRequestId = Callable[[], str]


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
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} canonicalization failed: {exc}"
        ) from exc
    if not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} exceeds its byte bound"
        )
    return raw


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "authority adapter JSON contains a duplicate key"
            )
        result[key] = value
    return result


def _load(raw: bytes, *, maximum: int, context: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} bytes are invalid or oversized"
        )
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityAdapterProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} is invalid JSON: {exc}"
        ) from exc
    if type(value) is not dict or _canonical(value, maximum=maximum, context=context) != raw:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} is not canonical ASCII JSON"
        )
    return value


def _keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if type(value) is not dict or set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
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
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} must be bounded ASCII"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _integer(value: object, context: str, *, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} must be a bounded nonnegative integer"
        )
    return value


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _base64(value: object, context: str, *, maximum: int, exact: int | None = None) -> bytes:
    if type(value) is not str or not value or len(value) > (maximum * 4 // 3) + 8:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} base64 is invalid or oversized"
        )
    try:
        raw = base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} base64 is invalid"
        ) from exc
    if (
        not raw
        or len(raw) > maximum
        or (exact is not None and len(raw) != exact)
        or base64.b64encode(raw).decode("ascii") != value
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} is not canonical bounded base64"
        )
    return raw


def _encoded(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _clock(clock: Nano3FixtureK230MonotonicAuthorityAdapterClock, context: str) -> int:
    if not callable(clock):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter clock is required"
        )
    try:
        value = clock()
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} failed: {exc}"
        ) from exc
    return _integer(value, context, maximum=_MAX_CLOCK)


def validate_nano3_fixture_k230_monotonic_authority_adapter_profile(
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
) -> Nano3FixtureK230MonotonicAuthorityAdapterProfile:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityAdapterProfile:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "exact authority adapter profile is required"
        )
    authority = profile.authority_profile
    if type(authority) is not Nano3FixtureK230MonotonicAuthorityProfile:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "exact monotonic authority profile is required"
        )
    _identifier(authority.authority_id, "adapter authority ID")
    _uuid(profile.journal_generation_id, "adapter journal generation ID")
    _identifier(profile.counter_resource_id, "adapter counter resource ID")
    _identifier(profile.signer_resource_id, "adapter signer resource ID")
    if (
        type(authority.authority_public_key) is not bytes
        or len(authority.authority_public_key) != 32
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "adapter authority public key must be exactly 32 immutable bytes"
        )
    expected_key_id = "ed25519-sha256:" + hashlib.sha256(authority.authority_public_key).hexdigest()
    if authority.authority_key_id != expected_key_id:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "adapter authority key ID differs from its public key"
        )
    for name in (
        "hardware_backed_counter_required",
        "rollback_protection_required",
        "durable_append_required",
        "online_current_read_required",
        "mtls_required",
    ):
        if getattr(authority, name) is not True:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter authority profile weakens a mandatory requirement"
            )
    for name in (
        "signed_responses_required",
        "fresh_request_required",
        "compare_and_advance_required",
    ):
        if getattr(profile, name) is not True:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "authority adapter profile weakens a mandatory requirement"
            )
    for name in (
        "hardware_backed_counter_proven",
        "rollback_protection_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    ):
        if getattr(authority, name):
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter authority profile contains runtime claims"
            )
    for name in (
        "hardware_counter_proven",
        "production_key_custody_proven",
        "process_exclusive_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    ):
        if getattr(profile, name):
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "authority adapter profile contains runtime claims"
            )
    return profile


def _request_mapping(
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    *,
    request_id: str,
    operation: str,
    issued_at_utc: int,
    expires_at_utc: int,
    expected_counter: int | None,
    transition_request_sha256: str | None,
    payload: bytes | None,
) -> dict[str, object]:
    authority = profile.authority_profile
    return {
        "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA,
        "request_id": request_id,
        "authority_id": authority.authority_id,
        "journal_generation_id": profile.journal_generation_id,
        "counter_resource_id": profile.counter_resource_id,
        "signer_resource_id": profile.signer_resource_id,
        "operation": operation,
        "issued_at_utc": issued_at_utc,
        "expires_at_utc": expires_at_utc,
        "expected_counter": expected_counter,
        "transition_request_sha256": transition_request_sha256,
        "payload_base64": None if payload is None else _encoded(payload),
        "claims": {
            "authorizes_device_contact": False,
            "authorizes_mutation": False,
        },
    }


def build_nano3_fixture_k230_monotonic_authority_adapter_request(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    operation: str,
    issued_at_utc: int,
    request_id: str,
    expected_counter: int | None = None,
    transition_request_sha256: str | None = None,
    payload: bytes | None = None,
) -> Nano3FixtureK230MonotonicAuthorityAdapterRequest:
    profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)
    request_uuid = _uuid(request_id, "authority adapter request ID")
    issued = _integer(issued_at_utc, "authority adapter issue time", maximum=_MAX_CLOCK)
    if (
        issued == 0
        or issued > _MAX_CLOCK - NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter issue time cannot carry its fixed lifetime"
        )
    if (
        type(operation) is not str
        or operation not in NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_OPERATIONS
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter operation is invalid"
        )
    if operation == "current":
        if any(
            value is not None for value in (expected_counter, transition_request_sha256, payload)
        ):
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "current adapter request contains operation data"
            )
    elif operation == "advance":
        expected_counter = _integer(
            expected_counter, "adapter expected counter", maximum=_MAX_COUNTER
        )
        if expected_counter >= _MAX_COUNTER:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter expected counter is exhausted"
            )
        transition_request_sha256 = _sha256(transition_request_sha256, "adapter transition request")
        if payload is not None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "advance adapter request contains signing payload"
            )
    else:
        if (
            type(payload) is not bytes
            or not payload
            or len(payload)
            > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter signing payload is invalid or oversized"
            )
        if expected_counter is not None or transition_request_sha256 is not None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "sign adapter request contains counter data"
            )
    expires = issued + NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S
    record_bytes = _canonical(
        _request_mapping(
            profile,
            request_id=request_uuid,
            operation=operation,
            issued_at_utc=issued,
            expires_at_utc=expires,
            expected_counter=expected_counter,
            transition_request_sha256=transition_request_sha256,
            payload=payload,
        ),
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES,
        context="authority adapter request",
    )
    return Nano3FixtureK230MonotonicAuthorityAdapterRequest(
        record_bytes=record_bytes,
        request_id=request_uuid,
        operation=operation,
        issued_at_utc=issued,
        expires_at_utc=expires,
        expected_counter=expected_counter,
        transition_request_sha256=transition_request_sha256,
        payload=payload,
    )


def parse_nano3_fixture_k230_monotonic_authority_adapter_request(
    *,
    record_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230MonotonicAuthorityAdapterRequest:
    profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)
    value = _load(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES,
        context="authority adapter request",
    )
    _keys(
        value,
        {
            "schema",
            "request_id",
            "authority_id",
            "journal_generation_id",
            "counter_resource_id",
            "signer_resource_id",
            "operation",
            "issued_at_utc",
            "expires_at_utc",
            "expected_counter",
            "transition_request_sha256",
            "payload_base64",
            "claims",
        },
        "authority adapter request",
    )
    claims = value["claims"]
    _keys(claims, {"authorizes_device_contact", "authorizes_mutation"}, "adapter claims")
    if any(item is not False for item in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter request contains runtime claims"
        )
    authority = profile.authority_profile
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA
        or value["authority_id"] != authority.authority_id
        or value["journal_generation_id"] != profile.journal_generation_id
        or value["counter_resource_id"] != profile.counter_resource_id
        or value["signer_resource_id"] != profile.signer_resource_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter request identity differs"
        )
    operation = value["operation"]
    issued = _integer(value["issued_at_utc"], "adapter issue time", maximum=_MAX_CLOCK)
    expires = _integer(value["expires_at_utc"], "adapter expiry time", maximum=_MAX_CLOCK)
    now = _integer(verification_time_utc, "adapter verification time", maximum=_MAX_CLOCK)
    if (
        issued == 0
        or expires - issued != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S
        or not issued <= now < expires
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter request is outside its exact live window"
        )
    payload_value = value["payload_base64"]
    payload = (
        None
        if payload_value is None
        else _base64(
            payload_value,
            "adapter signing payload",
            maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES,
        )
    )
    parsed = build_nano3_fixture_k230_monotonic_authority_adapter_request(
        profile=profile,
        operation=operation,
        issued_at_utc=issued,
        request_id=value["request_id"],
        expected_counter=value["expected_counter"],
        transition_request_sha256=value["transition_request_sha256"],
        payload=payload,
    )
    if parsed.record_bytes != record_bytes or parsed.expires_at_utc != expires:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter request differs after exact reconstruction"
        )
    return parsed


def _response_mapping(
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    request: Nano3FixtureK230MonotonicAuthorityAdapterRequest,
    *,
    issued_at_utc: int,
    counter_before: int | None,
    counter_after: int | None,
    payload_signature: bytes | None,
) -> dict[str, object]:
    payload_sha = None if request.payload is None else hashlib.sha256(request.payload).hexdigest()
    return {
        "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_RESPONSE_SCHEMA,
        "request_id": request.request_id,
        "request_record_sha256": hashlib.sha256(request.record_bytes).hexdigest(),
        "authority_id": profile.authority_profile.authority_id,
        "journal_generation_id": profile.journal_generation_id,
        "counter_resource_id": profile.counter_resource_id,
        "signer_resource_id": profile.signer_resource_id,
        "operation": request.operation,
        "issued_at_utc": issued_at_utc,
        "counter_before": counter_before,
        "counter_after": counter_after,
        "payload_sha256": payload_sha,
        "payload_signature_base64": (
            None if payload_signature is None else _encoded(payload_signature)
        ),
        "claims": {
            "hardware_counter_proven": False,
            "production_key_custody_proven": False,
            "authorizes_device_contact": False,
            "authorizes_mutation": False,
        },
    }


def _verify_signature(
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    signature: bytes,
    payload: bytes,
    context: str,
) -> None:
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} must be exactly 64 immutable bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(profile.authority_profile.authority_public_key).verify(
            signature, payload
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"{context} differs from the pinned authority key"
        ) from exc


def handle_nano3_fixture_k230_monotonic_authority_adapter_request(
    *,
    request_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    counter_reader: Nano3FixtureK230AuthorityCounterReader,
    counter_advancer: Nano3FixtureK230AuthorityCounterAdvancer,
    signer: Nano3FixtureK230AuthorityHardwareSigner,
    clock: Nano3FixtureK230MonotonicAuthorityAdapterClock,
) -> bytes:
    """Execute one live adapter request and return a signed canonical envelope."""

    profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)
    if not all(callable(item) for item in (counter_reader, counter_advancer, signer)):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter server callbacks are incomplete"
        )
    now = _clock(clock, "authority adapter server clock")
    request = parse_nano3_fixture_k230_monotonic_authority_adapter_request(
        record_bytes=request_bytes,
        profile=profile,
        verification_time_utc=now,
    )
    before: int | None = None
    after: int | None = None
    payload_signature: bytes | None = None
    try:
        if request.operation == "current":
            before = _integer(
                counter_reader(profile.journal_generation_id),
                "adapter current counter",
                maximum=_MAX_COUNTER,
            )
            after = before
        elif request.operation == "advance":
            before = _integer(
                counter_reader(profile.journal_generation_id),
                "adapter pre-advance counter",
                maximum=_MAX_COUNTER,
            )
            if before != request.expected_counter:
                raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                    "adapter counter differs before compare-and-advance"
                )
            after = _integer(
                counter_advancer(
                    profile.journal_generation_id,
                    before,
                    request.transition_request_sha256,
                ),
                "adapter advanced counter",
                maximum=_MAX_COUNTER,
            )
            if after != before + 1:
                raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                    "adapter counter did not advance exactly once"
                )
            observed = _integer(
                counter_reader(profile.journal_generation_id),
                "adapter post-advance counter",
                maximum=_MAX_COUNTER,
            )
            if observed != after:
                raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                    "adapter post-advance counter differs"
                )
        else:
            payload_signature = signer(request.payload)
            _verify_signature(
                profile, payload_signature, request.payload, "adapter payload signature"
            )
    except Nano3FixtureK230MonotonicAuthorityAdapterProtocolError:
        raise
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"authority adapter operation failed: {exc}"
        ) from exc
    response_record = _canonical(
        _response_mapping(
            profile,
            request,
            issued_at_utc=now,
            counter_before=before,
            counter_after=after,
            payload_signature=payload_signature,
        ),
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
        context="authority adapter response",
    )
    try:
        response_signature = signer(response_record)
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"authority adapter response signing failed: {exc}"
        ) from exc
    _verify_signature(profile, response_signature, response_record, "adapter response signature")
    return _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_ENVELOPE_SCHEMA,
            "record_base64": _encoded(response_record),
            "signature_base64": _encoded(response_signature),
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
        context="authority adapter response envelope",
    )


def verify_nano3_fixture_k230_monotonic_authority_adapter_response(
    *,
    envelope_bytes: bytes,
    request: Nano3FixtureK230MonotonicAuthorityAdapterRequest,
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230MonotonicAuthorityAdapterResponse:
    profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)
    if type(request) is not Nano3FixtureK230MonotonicAuthorityAdapterRequest:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "exact authority adapter request is required"
        )
    envelope = _load(
        envelope_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
        context="authority adapter response envelope",
    )
    _keys(envelope, {"schema", "record_base64", "signature_base64"}, "adapter envelope")
    if envelope["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_ENVELOPE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter response envelope schema mismatch"
        )
    record_bytes = _base64(
        envelope["record_base64"],
        "adapter response record",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES // 2,
    )
    signature = _base64(
        envelope["signature_base64"],
        "adapter response signature",
        maximum=64,
        exact=64,
    )
    _verify_signature(profile, signature, record_bytes, "adapter response signature")
    value = _load(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
        context="authority adapter response",
    )
    _keys(
        value,
        {
            "schema",
            "request_id",
            "request_record_sha256",
            "authority_id",
            "journal_generation_id",
            "counter_resource_id",
            "signer_resource_id",
            "operation",
            "issued_at_utc",
            "counter_before",
            "counter_after",
            "payload_sha256",
            "payload_signature_base64",
            "claims",
        },
        "authority adapter response",
    )
    claims = value["claims"]
    _keys(
        claims,
        {
            "hardware_counter_proven",
            "production_key_custody_proven",
            "authorizes_device_contact",
            "authorizes_mutation",
        },
        "adapter response claims",
    )
    if any(item is not False for item in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter response contains runtime claims"
        )
    authority = profile.authority_profile
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_RESPONSE_SCHEMA
        or value["request_id"] != request.request_id
        or value["request_record_sha256"] != hashlib.sha256(request.record_bytes).hexdigest()
        or value["authority_id"] != authority.authority_id
        or value["journal_generation_id"] != profile.journal_generation_id
        or value["counter_resource_id"] != profile.counter_resource_id
        or value["signer_resource_id"] != profile.signer_resource_id
        or value["operation"] != request.operation
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter response identity or request binding differs"
        )
    issued = _integer(value["issued_at_utc"], "adapter response issue time", maximum=_MAX_CLOCK)
    verified = _integer(
        verification_time_utc, "adapter response verification time", maximum=_MAX_CLOCK
    )
    if not request.issued_at_utc <= issued <= verified < request.expires_at_utc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter response is outside the live request window"
        )
    before = value["counter_before"]
    after = value["counter_after"]
    payload_sha = value["payload_sha256"]
    payload_signature_value = value["payload_signature_base64"]
    payload_signature = None
    if request.operation == "current":
        before = _integer(before, "adapter current counter", maximum=_MAX_COUNTER)
        after = _integer(after, "adapter current result", maximum=_MAX_COUNTER)
        if after != before or payload_sha is not None or payload_signature_value is not None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter current response semantics differ"
            )
    elif request.operation == "advance":
        before = _integer(before, "adapter counter before", maximum=_MAX_COUNTER)
        after = _integer(after, "adapter counter after", maximum=_MAX_COUNTER)
        if (
            before != request.expected_counter
            or after != before + 1
            or payload_sha is not None
            or payload_signature_value is not None
        ):
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter advance response semantics differ"
            )
    else:
        if before is not None or after is not None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter sign response contains counter state"
            )
        expected_payload_sha = hashlib.sha256(request.payload).hexdigest()
        if payload_sha != expected_payload_sha:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "adapter sign response payload digest differs"
            )
        payload_signature = _base64(
            payload_signature_value,
            "adapter payload signature",
            maximum=64,
            exact=64,
        )
        _verify_signature(profile, payload_signature, request.payload, "adapter payload signature")
    expected_record = _canonical(
        _response_mapping(
            profile,
            request,
            issued_at_utc=issued,
            counter_before=before,
            counter_after=after,
            payload_signature=payload_signature,
        ),
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
        context="authority adapter response",
    )
    if expected_record != record_bytes:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter response differs after exact reconstruction"
        )
    return Nano3FixtureK230MonotonicAuthorityAdapterResponse(
        record_bytes=record_bytes,
        signature=signature,
        request_id=request.request_id,
        operation=request.operation,
        request_record_sha256=hashlib.sha256(request.record_bytes).hexdigest(),
        issued_at_utc=issued,
        counter_before=before,
        counter_after=after,
        payload_sha256=payload_sha,
        payload_signature=payload_signature,
    )


class Nano3FixtureK230MonotonicAuthorityAdapterClient:
    """Synchronous request-bound client over an injected bounded exchange."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
        exchange: Nano3FixtureK230MonotonicAuthorityAdapterExchange,
        clock: Nano3FixtureK230MonotonicAuthorityAdapterClock,
        request_id: Nano3FixtureK230MonotonicAuthorityAdapterRequestId,
    ):
        self._profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)
        if not all(callable(item) for item in (exchange, clock, request_id)):
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "authority adapter client dependencies are incomplete"
            )
        self._exchange = exchange
        self._clock = clock
        self._request_id = request_id
        self._lock = threading.Lock()
        self._live_request_ids: dict[str, int] = {}

    @property
    def profile(self) -> Nano3FixtureK230MonotonicAuthorityAdapterProfile:
        return self._profile

    def _call(
        self,
        operation: str,
        *,
        expected_counter: int | None = None,
        transition_request_sha256: str | None = None,
        payload: bytes | None = None,
    ) -> Nano3FixtureK230MonotonicAuthorityAdapterResponse:
        with self._lock:
            issued = _clock(self._clock, "authority adapter client clock")
            self._live_request_ids = {
                request_id: expires
                for request_id, expires in self._live_request_ids.items()
                if expires > issued
            }
            request = build_nano3_fixture_k230_monotonic_authority_adapter_request(
                profile=self._profile,
                operation=operation,
                issued_at_utc=issued,
                request_id=self._request_id(),
                expected_counter=expected_counter,
                transition_request_sha256=transition_request_sha256,
                payload=payload,
            )
            if request.request_id in self._live_request_ids:
                raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                    "authority adapter request ID was reused inside its live window"
                )
            self._live_request_ids[request.request_id] = request.expires_at_utc
            try:
                envelope = self._exchange(request.record_bytes)
            except Exception as exc:
                raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                    f"authority adapter exchange failed: {exc}"
                ) from exc
            if type(envelope) is not bytes:
                raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                    "authority adapter exchange returned mutable or non-byte output"
                )
            return verify_nano3_fixture_k230_monotonic_authority_adapter_response(
                envelope_bytes=envelope,
                request=request,
                profile=self._profile,
                verification_time_utc=_clock(
                    self._clock, "authority adapter client verification clock"
                ),
            )

    def current(self) -> int:
        response = self._call("current")
        if response.counter_after is None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "verified adapter current response lacks its counter"
            )
        return response.counter_after

    def advance(self, *, expected_counter: int, request_sha256: str) -> int:
        response = self._call(
            "advance",
            expected_counter=expected_counter,
            transition_request_sha256=request_sha256,
        )
        if response.counter_after is None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "verified adapter advance response lacks its counter"
            )
        return response.counter_after

    def sign(self, payload: bytes) -> bytes:
        response = self._call("sign", payload=payload)
        if response.payload_signature is None:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "verified adapter sign response lacks its payload signature"
            )
        return response.payload_signature


def build_nano3_fixture_k230_monotonic_authority_remote_hardware(
    client: Nano3FixtureK230MonotonicAuthorityAdapterClient,
) -> Nano3FixtureK230MonotonicAuthorityHardware:
    """Bind a verified adapter client to the existing authority hardware API."""

    if type(client) is not Nano3FixtureK230MonotonicAuthorityAdapterClient:
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "exact authority adapter client is required"
        )
    profile = client.profile

    def reader(generation: str) -> int:
        if generation != profile.journal_generation_id:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "remote adapter reader generation differs"
            )
        return client.current()

    def advancer(generation: str, expected: int, request_sha256: str) -> int:
        if generation != profile.journal_generation_id:
            raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
                "remote adapter advancer generation differs"
            )
        return client.advance(expected_counter=expected, request_sha256=request_sha256)

    return Nano3FixtureK230MonotonicAuthorityHardware(
        authority_profile=profile.authority_profile,
        journal_generation_id=profile.journal_generation_id,
        counter_reader=reader,
        counter_advancer=advancer,
        signer=client.sign,
    )


def load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
) -> Nano3FixtureK230MonotonicAuthorityAdapterProfile:
    """Derive adapter identity only through the complete package-v7 trust-pin loader."""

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
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            f"authority adapter package failed closed: {exc}"
        ) from exc
    package_profile = loaded.package.envelope.profile
    deployment_profile = loaded.bootstrap.controller_deployment.profile
    authority = deployment_profile.monotonic_authority
    if (
        package_profile.authority_id != authority.authority_id
        or package_profile.journal_generation_id != deployment_profile.journal_generation_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterProtocolError(
            "authority adapter package/deployment identity differs"
        )
    return validate_nano3_fixture_k230_monotonic_authority_adapter_profile(
        Nano3FixtureK230MonotonicAuthorityAdapterProfile(
            authority_profile=authority,
            journal_generation_id=deployment_profile.journal_generation_id,
            counter_resource_id=package_profile.counter_resource_id,
            signer_resource_id=package_profile.signer_resource_id,
        )
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_RESPONSE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_ENVELOPE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_SIGNING_PAYLOAD_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_OPERATIONS",
    "Nano3FixtureK230MonotonicAuthorityAdapterProtocolError",
    "Nano3FixtureK230MonotonicAuthorityAdapterProfile",
    "Nano3FixtureK230MonotonicAuthorityAdapterRequest",
    "Nano3FixtureK230MonotonicAuthorityAdapterResponse",
    "Nano3FixtureK230MonotonicAuthorityAdapterExchange",
    "Nano3FixtureK230MonotonicAuthorityAdapterClock",
    "Nano3FixtureK230MonotonicAuthorityAdapterRequestId",
    "validate_nano3_fixture_k230_monotonic_authority_adapter_profile",
    "build_nano3_fixture_k230_monotonic_authority_adapter_request",
    "parse_nano3_fixture_k230_monotonic_authority_adapter_request",
    "handle_nano3_fixture_k230_monotonic_authority_adapter_request",
    "verify_nano3_fixture_k230_monotonic_authority_adapter_response",
    "Nano3FixtureK230MonotonicAuthorityAdapterClient",
    "build_nano3_fixture_k230_monotonic_authority_remote_hardware",
    "load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package",
]
