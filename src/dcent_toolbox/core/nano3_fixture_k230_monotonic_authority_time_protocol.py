# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fresh signed time samples for the independent Nano 3 authority.

This module defines the semantic boundary between the authority process and a
separately qualified trusted-time adapter.  Requests deliberately contain no
wall-clock value: a fresh UUID and 256-bit challenge bootstrap the first sample
without trusting the authority host clock.  Every response is signed by the
package-pinned time-source key and binds the exact request bytes.

The client additionally enforces a local monotonic round-trip deadline,
bounded source uncertainty, and no rollback or implausible forward jump across
accepted samples.  It opens no device, subprocess, network transport, or USB
path and makes no claim that a concrete source has been physically qualified.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-time-request.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_RESPONSE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-time-response.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_ENVELOPE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-time-envelope.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_REQUEST_BYTES = 4 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES = 8 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_CHALLENGE_BYTES = 32
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_UNCERTAINTY_MS = 1_000
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_ROUND_TRIP_MS = 2_000

_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF
_MAX_RECENT_REQUEST_IDS = 4096


class Nano3FixtureK230MonotonicAuthorityTimeProtocolError(RuntimeError):
    """The signed trusted-time protocol failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityTimeProfile:
    time_source_id: str
    time_source_key_id: str
    time_source_public_key: bytes
    maximum_uncertainty_ms: int
    maximum_round_trip_ms: int
    signed_samples_required: bool = field(default=True, init=False)
    fresh_challenge_required: bool = field(default=True, init=False)
    monotonic_rollback_refusal_required: bool = field(default=True, init=False)
    trusted_time_source_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityTimeRequest:
    record_bytes: bytes
    request_id: str
    challenge: bytes
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityTimeSample:
    record_bytes: bytes
    signature: bytes
    request_id: str
    request_record_sha256: str
    observed_at_utc: int
    uncertainty_ms: int
    signature_verified: bool = field(default=True, init=False)
    fresh_challenge_verified: bool = field(default=True, init=False)
    trusted_time_source_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityTimeExchange = Callable[[bytes], bytes]
Nano3FixtureK230MonotonicAuthorityTimeRequestId = Callable[[], str]
Nano3FixtureK230MonotonicAuthorityTimeChallenge = Callable[[], bytes]
Nano3FixtureK230MonotonicAuthorityTimeMonotonicNs = Callable[[], int]
Nano3FixtureK230MonotonicAuthorityTimeClock = Callable[[], int]
Nano3FixtureK230MonotonicAuthorityTimeUncertainty = Callable[[], int]
Nano3FixtureK230MonotonicAuthorityTimeSigner = Callable[[bytes], bytes]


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
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} cannot be canonicalized"
        ) from exc
    if not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} exceeds its byte bound"
        )
    return raw


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                "trusted-time JSON contains a duplicate key"
            )
        result[key] = value
    return result


def _load(raw: bytes, *, maximum: int, context: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} bytes are invalid or oversized"
        )
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityTimeProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} is invalid JSON"
        ) from exc
    if type(value) is not dict or _canonical(value, maximum=maximum, context=context) != raw:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} is not canonical ASCII JSON"
        )
    return value


def _keys(value: object, expected: set[str], context: str) -> Mapping[str, object]:
    if type(value) is not dict or set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} has unknown or missing fields"
        )
    return value


def _identifier(value: object, context: str) -> str:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(character not in allowed for character in value)
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be bounded ASCII"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be a UUID"
        )
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be a UUID"
        ) from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _integer(value: object, context: str, *, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} is outside its exact integer range"
        )
    return value


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be lowercase SHA-256"
        )
    return value


def _encoded(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _base64(
    value: object,
    context: str,
    *,
    exact: int | None = None,
    maximum: int | None = None,
) -> bytes:
    if type(value) is not str or not value:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be canonical base64"
        )
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error) as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} must be canonical base64"
        ) from exc
    if (
        (exact is not None and len(raw) != exact)
        or (maximum is not None and len(raw) > maximum)
        or _encoded(raw) != value
    ):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"{context} has the wrong length or encoding"
        )
    return raw


def validate_nano3_fixture_k230_monotonic_authority_time_profile(
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
) -> Nano3FixtureK230MonotonicAuthorityTimeProfile:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityTimeProfile:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "exact trusted-time profile is required"
        )
    _identifier(profile.time_source_id, "trusted-time source ID")
    _identifier(profile.time_source_key_id, "trusted-time source key ID")
    if type(profile.time_source_public_key) is not bytes or len(profile.time_source_public_key) != 32:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time source public key must be exactly 32 bytes"
        )
    expected_key_id = "ed25519-sha256:" + hashlib.sha256(
        profile.time_source_public_key
    ).hexdigest()
    if profile.time_source_key_id != expected_key_id:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time source key ID differs from its public key"
        )
    _integer(
        profile.maximum_uncertainty_ms,
        "trusted-time maximum uncertainty",
        minimum=0,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_UNCERTAINTY_MS,
    )
    _integer(
        profile.maximum_round_trip_ms,
        "trusted-time maximum round trip",
        minimum=1,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_ROUND_TRIP_MS,
    )
    return profile


def _claims() -> dict[str, bool]:
    return {
        "trusted_time_source_proven": False,
        "production_key_custody_proven": False,
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
    }


def build_nano3_fixture_k230_monotonic_authority_time_request(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
    request_id: str,
    challenge: bytes,
) -> Nano3FixtureK230MonotonicAuthorityTimeRequest:
    profile = validate_nano3_fixture_k230_monotonic_authority_time_profile(profile)
    request_id = _uuid(request_id, "trusted-time request ID")
    if type(challenge) is not bytes or len(challenge) != (
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_CHALLENGE_BYTES
    ):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time challenge must be exactly 32 bytes"
        )
    record = _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA,
            "request_id": request_id,
            "time_source_id": profile.time_source_id,
            "challenge_base64": _encoded(challenge),
            "claims": _claims(),
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_REQUEST_BYTES,
        context="trusted-time request",
    )
    return Nano3FixtureK230MonotonicAuthorityTimeRequest(
        record_bytes=record,
        request_id=request_id,
        challenge=challenge,
    )


def parse_nano3_fixture_k230_monotonic_authority_time_request(
    *,
    request_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
) -> Nano3FixtureK230MonotonicAuthorityTimeRequest:
    profile = validate_nano3_fixture_k230_monotonic_authority_time_profile(profile)
    value = _load(
        request_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_REQUEST_BYTES,
        context="trusted-time request",
    )
    _keys(
        value,
        {"schema", "request_id", "time_source_id", "challenge_base64", "claims"},
        "trusted-time request",
    )
    claims = _keys(value["claims"], set(_claims()), "trusted-time request claims")
    if any(item is not False for item in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time request contains runtime claims"
        )
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA
        or value["time_source_id"] != profile.time_source_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time request identity differs"
        )
    request_id = _uuid(value["request_id"], "trusted-time request ID")
    challenge = _base64(
        value["challenge_base64"],
        "trusted-time challenge",
        exact=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_CHALLENGE_BYTES,
    )
    expected = build_nano3_fixture_k230_monotonic_authority_time_request(
        profile=profile,
        request_id=request_id,
        challenge=challenge,
    )
    if expected.record_bytes != request_bytes:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time request differs after exact reconstruction"
        )
    return expected


def _response_record(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
    request: Nano3FixtureK230MonotonicAuthorityTimeRequest,
    observed_at_utc: int,
    uncertainty_ms: int,
) -> bytes:
    return _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_RESPONSE_SCHEMA,
            "request_id": request.request_id,
            "request_record_sha256": hashlib.sha256(request.record_bytes).hexdigest(),
            "challenge_sha256": hashlib.sha256(request.challenge).hexdigest(),
            "time_source_id": profile.time_source_id,
            "time_source_key_id": profile.time_source_key_id,
            "observed_at_utc": observed_at_utc,
            "uncertainty_ms": uncertainty_ms,
            "claims": _claims(),
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES,
        context="trusted-time response",
    )


def handle_nano3_fixture_k230_monotonic_authority_time_request(
    *,
    request_bytes: bytes,
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
    clock: Nano3FixtureK230MonotonicAuthorityTimeClock,
    uncertainty: Nano3FixtureK230MonotonicAuthorityTimeUncertainty,
    signer: Nano3FixtureK230MonotonicAuthorityTimeSigner,
) -> bytes:
    """Return one request-bound signed sample from injected qualified hardware."""

    profile = validate_nano3_fixture_k230_monotonic_authority_time_profile(profile)
    if not all(callable(item) for item in (clock, uncertainty, signer)):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time adapter dependencies are incomplete"
        )
    request = parse_nano3_fixture_k230_monotonic_authority_time_request(
        request_bytes=request_bytes,
        profile=profile,
    )
    try:
        observed = clock()
        uncertain = uncertainty()
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time source read failed"
        ) from exc
    observed = _integer(
        observed,
        "trusted-time observation",
        minimum=1,
        maximum=_MAX_CLOCK,
    )
    uncertain = _integer(
        uncertain,
        "trusted-time uncertainty",
        minimum=0,
        maximum=profile.maximum_uncertainty_ms,
    )
    record = _response_record(
        profile=profile,
        request=request,
        observed_at_utc=observed,
        uncertainty_ms=uncertain,
    )
    try:
        signature = signer(record)
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response signing failed"
        ) from exc
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response signature must be exactly 64 bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(profile.time_source_public_key).verify(
            signature, record
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response signer does not match the pinned key"
        ) from exc
    return _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_ENVELOPE_SCHEMA,
            "record_base64": _encoded(record),
            "signature_base64": _encoded(signature),
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES,
        context="trusted-time response envelope",
    )


def verify_nano3_fixture_k230_monotonic_authority_time_response(
    *,
    response_bytes: bytes,
    request: Nano3FixtureK230MonotonicAuthorityTimeRequest,
    profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
) -> Nano3FixtureK230MonotonicAuthorityTimeSample:
    profile = validate_nano3_fixture_k230_monotonic_authority_time_profile(profile)
    if type(request) is not Nano3FixtureK230MonotonicAuthorityTimeRequest:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "exact trusted-time request is required"
        )
    envelope = _load(
        response_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES,
        context="trusted-time response envelope",
    )
    _keys(
        envelope,
        {"schema", "record_base64", "signature_base64"},
        "trusted-time response envelope",
    )
    if envelope["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_ENVELOPE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response envelope schema mismatch"
        )
    record = _base64(
        envelope["record_base64"],
        "trusted-time response record",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES // 2,
    )
    if not record:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response record is oversized"
        )
    signature = _base64(
        envelope["signature_base64"],
        "trusted-time response signature",
        exact=64,
    )
    try:
        Ed25519PublicKey.from_public_bytes(profile.time_source_public_key).verify(signature, record)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response signature is invalid"
        ) from exc
    value = _load(
        record,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES // 2,
        context="trusted-time response",
    )
    _keys(
        value,
        {
            "schema",
            "request_id",
            "request_record_sha256",
            "challenge_sha256",
            "time_source_id",
            "time_source_key_id",
            "observed_at_utc",
            "uncertainty_ms",
            "claims",
        },
        "trusted-time response",
    )
    claims = _keys(value["claims"], set(_claims()), "trusted-time response claims")
    if any(item is not False for item in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response contains runtime claims"
        )
    request_sha = _sha256(value["request_record_sha256"], "trusted-time request digest")
    challenge_sha = _sha256(value["challenge_sha256"], "trusted-time challenge digest")
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_RESPONSE_SCHEMA
        or value["request_id"] != request.request_id
        or request_sha != hashlib.sha256(request.record_bytes).hexdigest()
        or challenge_sha != hashlib.sha256(request.challenge).hexdigest()
        or value["time_source_id"] != profile.time_source_id
        or value["time_source_key_id"] != profile.time_source_key_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response identity or challenge binding differs"
        )
    observed = _integer(
        value["observed_at_utc"],
        "trusted-time observation",
        minimum=1,
        maximum=_MAX_CLOCK,
    )
    uncertain = _integer(
        value["uncertainty_ms"],
        "trusted-time uncertainty",
        minimum=0,
        maximum=profile.maximum_uncertainty_ms,
    )
    expected = _response_record(
        profile=profile,
        request=request,
        observed_at_utc=observed,
        uncertainty_ms=uncertain,
    )
    if expected != record:
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            "trusted-time response differs after exact reconstruction"
        )
    return Nano3FixtureK230MonotonicAuthorityTimeSample(
        record_bytes=record,
        signature=signature,
        request_id=request.request_id,
        request_record_sha256=request_sha,
        observed_at_utc=observed,
        uncertainty_ms=uncertain,
    )


class Nano3FixtureK230MonotonicAuthorityTrustedUtcClock:
    """Synchronous signed clock over an injected private bounded exchange."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
        exchange: Nano3FixtureK230MonotonicAuthorityTimeExchange,
        request_id: Nano3FixtureK230MonotonicAuthorityTimeRequestId,
        challenge: Nano3FixtureK230MonotonicAuthorityTimeChallenge,
        monotonic_ns: Nano3FixtureK230MonotonicAuthorityTimeMonotonicNs,
    ):
        self.profile = validate_nano3_fixture_k230_monotonic_authority_time_profile(profile)
        if not all(callable(item) for item in (exchange, request_id, challenge, monotonic_ns)):
            raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                "trusted-time client dependencies are incomplete"
            )
        self._exchange = exchange
        self._request_id = request_id
        self._challenge = challenge
        self._monotonic_ns = monotonic_ns
        self._lock = threading.Lock()
        self._recent_ids: set[str] = set()
        self._recent_order: deque[str] = deque()
        self._last_sample: Nano3FixtureK230MonotonicAuthorityTimeSample | None = None
        self._last_monotonic_ns: int | None = None

    def _remember_request_id(self, request_id: str) -> None:
        if request_id in self._recent_ids:
            raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                "trusted-time request ID was reused"
            )
        self._recent_ids.add(request_id)
        self._recent_order.append(request_id)
        if len(self._recent_order) > _MAX_RECENT_REQUEST_IDS:
            self._recent_ids.remove(self._recent_order.popleft())

    def __call__(self) -> int:
        with self._lock:
            started = self._monotonic_ns()
            _integer(started, "trusted-time local monotonic start", minimum=0, maximum=_MAX_CLOCK)
            request = build_nano3_fixture_k230_monotonic_authority_time_request(
                profile=self.profile,
                request_id=self._request_id(),
                challenge=self._challenge(),
            )
            self._remember_request_id(request.request_id)
            try:
                response = self._exchange(request.record_bytes)
            except Exception as exc:
                raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                    "trusted-time exchange failed"
                ) from exc
            ended = self._monotonic_ns()
            _integer(ended, "trusted-time local monotonic end", minimum=0, maximum=_MAX_CLOCK)
            if ended < started:
                raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                    "trusted-time local monotonic clock rolled back"
                )
            elapsed_ns = ended - started
            if elapsed_ns > self.profile.maximum_round_trip_ms * 1_000_000:
                raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                    "trusted-time response exceeded the local round-trip deadline"
                )
            sample = verify_nano3_fixture_k230_monotonic_authority_time_response(
                response_bytes=response,
                request=request,
                profile=self.profile,
            )
            if self._last_sample is not None:
                assert self._last_monotonic_ns is not None
                if ended < self._last_monotonic_ns:
                    raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                        "trusted-time local monotonic history rolled back"
                    )
                if sample.observed_at_utc < self._last_sample.observed_at_utc:
                    raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                        "trusted-time signed source rolled back"
                    )
                local_delta_ns = ended - self._last_monotonic_ns
                local_delta_ceiling_s = (local_delta_ns + 999_999_999) // 1_000_000_000
                uncertainty_ceiling_s = (
                    self._last_sample.uncertainty_ms + sample.uncertainty_ms + 999
                ) // 1_000
                maximum_advance = local_delta_ceiling_s + uncertainty_ceiling_s + 1
                if sample.observed_at_utc > (
                    self._last_sample.observed_at_utc + maximum_advance
                ):
                    raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
                        "trusted-time signed source jumped beyond local monotonic bounds"
                    )
            self._last_sample = sample
            self._last_monotonic_ns = ended
            return sample.observed_at_utc


def load_nano3_fixture_k230_monotonic_authority_time_profile_from_package(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    maximum_uncertainty_ms: int = 100,
    maximum_round_trip_ms: int = 1_000,
) -> Nano3FixtureK230MonotonicAuthorityTimeProfile:
    """Derive signed-time identity through the complete package trust-pin loader."""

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
        raise Nano3FixtureK230MonotonicAuthorityTimeProtocolError(
            f"trusted-time package failed closed: {exc}"
        ) from exc
    package_profile = loaded.package.envelope.profile
    authority = loaded.bootstrap.controller_deployment.profile.monotonic_authority
    return validate_nano3_fixture_k230_monotonic_authority_time_profile(
        Nano3FixtureK230MonotonicAuthorityTimeProfile(
            time_source_id=package_profile.trusted_time_source_id,
            time_source_key_id=authority.authority_key_id,
            time_source_public_key=authority.authority_public_key,
            maximum_uncertainty_ms=maximum_uncertainty_ms,
            maximum_round_trip_ms=maximum_round_trip_ms,
        )
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_RESPONSE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_ENVELOPE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_REQUEST_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_CHALLENGE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_UNCERTAINTY_MS",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_ROUND_TRIP_MS",
    "Nano3FixtureK230MonotonicAuthorityTimeProtocolError",
    "Nano3FixtureK230MonotonicAuthorityTimeProfile",
    "Nano3FixtureK230MonotonicAuthorityTimeRequest",
    "Nano3FixtureK230MonotonicAuthorityTimeSample",
    "Nano3FixtureK230MonotonicAuthorityTrustedUtcClock",
    "validate_nano3_fixture_k230_monotonic_authority_time_profile",
    "build_nano3_fixture_k230_monotonic_authority_time_request",
    "parse_nano3_fixture_k230_monotonic_authority_time_request",
    "handle_nano3_fixture_k230_monotonic_authority_time_request",
    "verify_nano3_fixture_k230_monotonic_authority_time_response",
    "load_nano3_fixture_k230_monotonic_authority_time_profile_from_package",
]
