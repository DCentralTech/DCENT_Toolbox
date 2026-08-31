# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed live protocol for an independent acquisition-journal counter.

Every request is signed by the pinned controller key and carries a fresh UUID
and short lifetime.  The independent authority returns a separately signed
checkpoint plus a signed response binding that exact request.  A live current
read therefore cannot be replaced by an old checkpoint response without also
forging the fresh request binding.

This module supplies protocol semantics and an injected transport boundary. It
does not deploy an authority, provision an HSM/counter, or prove the authority's
hardware, durability, network, TLS, time, or key-custody claims.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import ssl
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_acquisition_state import (
    Nano3FixtureK230AcquisitionJournalError,
    Nano3FixtureK230AcquisitionJournalSnapshot,
    canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes,
)
from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230ControllerDeploymentEnvelope,
    Nano3FixtureK230ControllerDeploymentProfile,
    Nano3FixtureK230DeploymentProfileError,
    Nano3FixtureK230MonotonicAuthorityProfile,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH,
    verify_nano3_fixture_k230_controller_deployment_envelope,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_profile import (
    Nano3FixtureK230AcquisitionProfile,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_tls_spki_sha256,
)


NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SCHEMA = "dcent.nano3.fixture-k230-monotonic-request.v1"
NANO3_FIXTURE_K230_MONOTONIC_CHECKPOINT_SCHEMA = "dcent.nano3.fixture-k230-monotonic-checkpoint.v1"
NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SCHEMA = "dcent.nano3.fixture-k230-monotonic-response.v1"
NANO3_FIXTURE_K230_MONOTONIC_OPERATIONS = frozenset({"advance", "current"})
NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES = 64 * 1024
NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_TTL_S = 15
NANO3_FIXTURE_K230_MONOTONIC_MAX_FUTURE_SKEW_S = 2
NANO3_FIXTURE_K230_MONOTONIC_TRANSPORT_TIMEOUT_S = 10
NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE = (
    "application/vnd.dcent.nano3-fixture-k230-monotonic-request-v1+json"
)
NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE = (
    "application/vnd.dcent.nano3-fixture-k230-monotonic-response-v1+json"
)
NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER = "X-DCENT-Monotonic-Controller-Signature"
NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SIGNATURE_HEADER = "X-DCENT-Monotonic-Authority-Signature"

_ZERO_SHA256 = "0" * 64
_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230MonotonicProtocolError(RuntimeError):
    """The independent journal-checkpoint protocol failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicRequest:
    schema: str
    operation: str
    request_id: str
    deployment_profile_sha256: str
    journal_generation_id: str
    journal_state_sha256: str
    journal_sequence: int
    journal_status: str
    expected_predecessor_checkpoint_sha256: str
    expected_previous_counter: int
    issued_at_utc: int
    expires_at_utc: int
    controller_key_id: str
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicCheckpoint:
    schema: str
    deployment_profile_sha256: str
    journal_generation_id: str
    journal_state_sha256: str
    journal_sequence: int
    journal_status: str
    predecessor_checkpoint_sha256: str
    previous_counter: int
    counter: int
    advance_request_sha256: str
    committed_at_utc: int
    authority_id: str
    authority_key_id: str
    hardware_backed: bool
    rollback_protected: bool
    durable_append: bool
    hardware_backed_counter_proven: bool = field(default=False, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    durable_append_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicCheckpointEnvelope:
    record_bytes: bytes
    signature: bytes
    checkpoint: Nano3FixtureK230MonotonicCheckpoint
    live_authority_response_verified: bool = field(default=False, init=False)
    hardware_backed_counter_proven: bool = field(default=False, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    durable_append_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityResponse:
    schema: str
    operation: str
    request_id: str
    request_sha256: str
    checkpoint_record_bytes: bytes
    checkpoint_signature: bytes
    observed_at_utc: int
    authority_id: str
    authority_key_id: str


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicWireResponse:
    record_bytes: bytes
    signature: bytes
    peer_tls_spki_sha256: str


Nano3FixtureK230MonotonicSigner = Callable[[bytes], bytes]
Nano3FixtureK230MonotonicClock = Callable[[], int]
Nano3FixtureK230MonotonicRequestIdFactory = Callable[[], str]
Nano3FixtureK230MonotonicTransport = Callable[
    [str, str, bytes, bytes, int], Nano3FixtureK230MonotonicWireResponse
]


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
        raise Nano3FixtureK230MonotonicProtocolError(
            f"{context} canonicalization failed: {exc}"
        ) from exc
    if len(raw) > maximum:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} exceeds its fixed byte bound")
    return raw


def _sha256(value: object, context: str, *, allow_zero: bool = False) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (not allow_zero and value == _ZERO_SHA256)
    ):
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be a lowercase SHA-256")
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be a UUID") from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be a canonical nonzero UUID")
    return value


def _integer(value: object, context: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= _MAX_INTEGER:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be a bounded integer")
    return value


def _signature(value: object, context: str) -> bytes:
    if type(value) is not bytes or len(value) != 64:
        raise Nano3FixtureK230MonotonicProtocolError(
            f"{context} must be exactly 64 immutable bytes"
        )
    return value


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic protocol JSON contains duplicate keys"
            )
        result[key] = value
    return result


def _parse_json(raw: bytes, *, maximum: int, context: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be bounded immutable bytes")
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} is invalid JSON: {exc}") from exc
    if type(value) is not dict or _canonical(value, maximum=maximum, context=context) != raw:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} is not canonical JSON")
    return value


def _deployment(
    envelope: Nano3FixtureK230ControllerDeploymentEnvelope,
) -> tuple[Nano3FixtureK230ControllerDeploymentProfile, str]:
    if type(envelope) is not Nano3FixtureK230ControllerDeploymentEnvelope:
        raise Nano3FixtureK230MonotonicProtocolError(
            "exact verified controller deployment envelope is required"
        )
    if (
        type(envelope.record_bytes) is not bytes
        or not envelope.record_bytes
        or type(envelope.signature) is not bytes
        or len(envelope.signature) != 64
        or type(envelope.profile) is not Nano3FixtureK230ControllerDeploymentProfile
    ):
        raise Nano3FixtureK230MonotonicProtocolError("controller deployment envelope is malformed")
    return envelope.profile, hashlib.sha256(envelope.record_bytes).hexdigest()


def _snapshot_binding(
    snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
) -> tuple[str, int, str]:
    try:
        raw = canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes(snapshot)
    except Nano3FixtureK230AcquisitionJournalError as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            f"journal snapshot failed closed: {exc}"
        ) from exc
    return hashlib.sha256(raw).hexdigest(), snapshot.sequence, snapshot.status


def _request_mapping(request: Nano3FixtureK230MonotonicRequest) -> dict[str, object]:
    return {
        "schema": request.schema,
        "operation": request.operation,
        "request_id": request.request_id,
        "deployment_profile_sha256": request.deployment_profile_sha256,
        "journal_generation_id": request.journal_generation_id,
        "journal": {
            "state_sha256": request.journal_state_sha256,
            "sequence": request.journal_sequence,
            "status": request.journal_status,
        },
        "expected_predecessor": {
            "checkpoint_sha256": request.expected_predecessor_checkpoint_sha256,
            "counter": request.expected_previous_counter,
        },
        "issued_at_utc": request.issued_at_utc,
        "expires_at_utc": request.expires_at_utc,
        "controller_key_id": request.controller_key_id,
    }


def canonical_nano3_fixture_k230_monotonic_request_bytes(
    request: Nano3FixtureK230MonotonicRequest,
) -> bytes:
    if type(request) is not Nano3FixtureK230MonotonicRequest:
        raise Nano3FixtureK230MonotonicProtocolError("exact monotonic request is required")
    if request.schema != NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SCHEMA:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic request schema mismatch")
    if request.operation not in NANO3_FIXTURE_K230_MONOTONIC_OPERATIONS:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic request operation is invalid")
    _uuid(request.request_id, "monotonic request ID")
    _uuid(request.journal_generation_id, "monotonic journal generation ID")
    _sha256(request.deployment_profile_sha256, "monotonic deployment profile")
    _sha256(request.journal_state_sha256, "monotonic journal state")
    _sha256(
        request.expected_predecessor_checkpoint_sha256,
        "monotonic predecessor checkpoint",
        allow_zero=True,
    )
    _integer(request.journal_sequence, "monotonic journal sequence")
    if request.journal_status not in {"ready", "authorized", "acquired", "completed"}:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic journal status is invalid")
    if (
        request.journal_sequence
        != {
            "ready": 0,
            "authorized": 1,
            "acquired": 2,
            "completed": 3,
        }[request.journal_status]
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic journal status contradicts its sequence"
        )
    _integer(request.expected_previous_counter, "monotonic predecessor counter")
    issued = _integer(request.issued_at_utc, "monotonic request issue time", minimum=1)
    expires = _integer(request.expires_at_utc, "monotonic request expiry time", minimum=1)
    if not 0 < expires - issued <= NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_TTL_S:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic request lifetime is outside its strict bound"
        )
    if type(request.controller_key_id) is not str or not request.controller_key_id.startswith(
        "ed25519-sha256:"
    ):
        raise Nano3FixtureK230MonotonicProtocolError("monotonic controller key ID is invalid")
    if request.operation == "advance":
        if (request.expected_previous_counter == 0) != (
            request.expected_predecessor_checkpoint_sha256 == _ZERO_SHA256
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic advance predecessor counter/digest disagree"
            )
    return _canonical(
        _request_mapping(request),
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES,
        context="monotonic request",
    )


def parse_nano3_fixture_k230_monotonic_request(
    record_bytes: bytes,
) -> Nano3FixtureK230MonotonicRequest:
    value = _parse_json(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES,
        context="monotonic request",
    )
    if set(value) != {
        "schema",
        "operation",
        "request_id",
        "deployment_profile_sha256",
        "journal_generation_id",
        "journal",
        "expected_predecessor",
        "issued_at_utc",
        "expires_at_utc",
        "controller_key_id",
    }:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic request has unknown or missing fields"
        )
    journal = value["journal"]
    predecessor = value["expected_predecessor"]
    if type(journal) is not dict or set(journal) != {"state_sha256", "sequence", "status"}:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic request journal is invalid")
    if type(predecessor) is not dict or set(predecessor) != {"checkpoint_sha256", "counter"}:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic request predecessor is invalid")
    request = Nano3FixtureK230MonotonicRequest(
        schema=value["schema"],
        operation=value["operation"],
        request_id=value["request_id"],
        deployment_profile_sha256=value["deployment_profile_sha256"],
        journal_generation_id=value["journal_generation_id"],
        journal_state_sha256=journal["state_sha256"],
        journal_sequence=journal["sequence"],
        journal_status=journal["status"],
        expected_predecessor_checkpoint_sha256=predecessor["checkpoint_sha256"],
        expected_previous_counter=predecessor["counter"],
        issued_at_utc=value["issued_at_utc"],
        expires_at_utc=value["expires_at_utc"],
        controller_key_id=value["controller_key_id"],
    )
    if canonical_nano3_fixture_k230_monotonic_request_bytes(request) != record_bytes:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic request changed on parse")
    return request


def verify_nano3_fixture_k230_monotonic_request(
    *,
    record_bytes: bytes,
    signature: bytes,
    deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    verification_time_utc: int,
) -> Nano3FixtureK230MonotonicRequest:
    profile, deployment_sha = _deployment(deployment)
    request = parse_nano3_fixture_k230_monotonic_request(record_bytes)
    now = _integer(verification_time_utc, "monotonic request verification time", minimum=1)
    authority = profile.monotonic_authority
    if (
        request.deployment_profile_sha256 != deployment_sha
        or request.journal_generation_id != profile.journal_generation_id
        or request.controller_key_id != authority.controller_key_id
        or not request.issued_at_utc <= now < request.expires_at_utc
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic request differs from the live deployment/time"
        )
    try:
        Ed25519PublicKey.from_public_bytes(authority.controller_public_key).verify(
            _signature(signature, "monotonic controller signature"),
            record_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic controller signature is invalid"
        ) from exc
    return request


def _checkpoint_mapping(
    checkpoint: Nano3FixtureK230MonotonicCheckpoint,
) -> dict[str, object]:
    return {
        "schema": checkpoint.schema,
        "deployment_profile_sha256": checkpoint.deployment_profile_sha256,
        "journal_generation_id": checkpoint.journal_generation_id,
        "journal": {
            "state_sha256": checkpoint.journal_state_sha256,
            "sequence": checkpoint.journal_sequence,
            "status": checkpoint.journal_status,
        },
        "predecessor": {
            "checkpoint_sha256": checkpoint.predecessor_checkpoint_sha256,
            "counter": checkpoint.previous_counter,
        },
        "counter": checkpoint.counter,
        "advance_request_sha256": checkpoint.advance_request_sha256,
        "committed_at_utc": checkpoint.committed_at_utc,
        "authority": {
            "authority_id": checkpoint.authority_id,
            "authority_key_id": checkpoint.authority_key_id,
            "hardware_backed": checkpoint.hardware_backed,
            "rollback_protected": checkpoint.rollback_protected,
            "durable_append": checkpoint.durable_append,
        },
    }


def canonical_nano3_fixture_k230_monotonic_checkpoint_bytes(
    checkpoint: Nano3FixtureK230MonotonicCheckpoint,
) -> bytes:
    if type(checkpoint) is not Nano3FixtureK230MonotonicCheckpoint:
        raise Nano3FixtureK230MonotonicProtocolError("exact monotonic checkpoint is required")
    if checkpoint.schema != NANO3_FIXTURE_K230_MONOTONIC_CHECKPOINT_SCHEMA:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic checkpoint schema mismatch")
    _uuid(checkpoint.journal_generation_id, "checkpoint journal generation ID")
    for value, context, allow_zero in (
        (checkpoint.deployment_profile_sha256, "checkpoint deployment profile", False),
        (checkpoint.journal_state_sha256, "checkpoint journal state", False),
        (checkpoint.predecessor_checkpoint_sha256, "checkpoint predecessor", True),
        (checkpoint.advance_request_sha256, "checkpoint advance request", False),
    ):
        _sha256(value, context, allow_zero=allow_zero)
    _integer(checkpoint.journal_sequence, "checkpoint journal sequence")
    if checkpoint.journal_status not in {"ready", "authorized", "acquired", "completed"}:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint journal status is invalid")
    if (
        checkpoint.journal_sequence
        != {
            "ready": 0,
            "authorized": 1,
            "acquired": 2,
            "completed": 3,
        }[checkpoint.journal_status]
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "checkpoint journal status contradicts its sequence"
        )
    previous = _integer(checkpoint.previous_counter, "checkpoint previous counter")
    counter = _integer(checkpoint.counter, "checkpoint counter", minimum=1)
    if counter != previous + 1:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint counter is not exactly adjacent")
    if (previous == 0) != (checkpoint.predecessor_checkpoint_sha256 == _ZERO_SHA256):
        raise Nano3FixtureK230MonotonicProtocolError(
            "checkpoint predecessor counter/digest disagree"
        )
    _integer(checkpoint.committed_at_utc, "checkpoint commit time", minimum=1)
    if type(checkpoint.authority_id) is not str or not checkpoint.authority_id:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint authority ID is invalid")
    if type(checkpoint.authority_key_id) is not str or not checkpoint.authority_key_id.startswith(
        "ed25519-sha256:"
    ):
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint authority key ID is invalid")
    if not (
        checkpoint.hardware_backed is True
        and checkpoint.rollback_protected is True
        and checkpoint.durable_append is True
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "checkpoint authority commitments must all be true"
        )
    return _canonical(
        _checkpoint_mapping(checkpoint),
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES,
        context="monotonic checkpoint",
    )


def parse_nano3_fixture_k230_monotonic_checkpoint(
    record_bytes: bytes,
) -> Nano3FixtureK230MonotonicCheckpoint:
    value = _parse_json(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES,
        context="monotonic checkpoint",
    )
    if set(value) != {
        "schema",
        "deployment_profile_sha256",
        "journal_generation_id",
        "journal",
        "predecessor",
        "counter",
        "advance_request_sha256",
        "committed_at_utc",
        "authority",
    }:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic checkpoint has unknown or missing fields"
        )
    journal = value["journal"]
    predecessor = value["predecessor"]
    authority = value["authority"]
    if type(journal) is not dict or set(journal) != {"state_sha256", "sequence", "status"}:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint journal is invalid")
    if type(predecessor) is not dict or set(predecessor) != {"checkpoint_sha256", "counter"}:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint predecessor is invalid")
    if type(authority) is not dict or set(authority) != {
        "authority_id",
        "authority_key_id",
        "hardware_backed",
        "rollback_protected",
        "durable_append",
    }:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint authority is invalid")
    checkpoint = Nano3FixtureK230MonotonicCheckpoint(
        schema=value["schema"],
        deployment_profile_sha256=value["deployment_profile_sha256"],
        journal_generation_id=value["journal_generation_id"],
        journal_state_sha256=journal["state_sha256"],
        journal_sequence=journal["sequence"],
        journal_status=journal["status"],
        predecessor_checkpoint_sha256=predecessor["checkpoint_sha256"],
        previous_counter=predecessor["counter"],
        counter=value["counter"],
        advance_request_sha256=value["advance_request_sha256"],
        committed_at_utc=value["committed_at_utc"],
        authority_id=authority["authority_id"],
        authority_key_id=authority["authority_key_id"],
        hardware_backed=authority["hardware_backed"],
        rollback_protected=authority["rollback_protected"],
        durable_append=authority["durable_append"],
    )
    if canonical_nano3_fixture_k230_monotonic_checkpoint_bytes(checkpoint) != record_bytes:
        raise Nano3FixtureK230MonotonicProtocolError("checkpoint changed on parse")
    return checkpoint


def verify_nano3_fixture_k230_monotonic_checkpoint(
    *,
    record_bytes: bytes,
    signature: bytes,
    deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
) -> Nano3FixtureK230MonotonicCheckpointEnvelope:
    profile, deployment_sha = _deployment(deployment)
    checkpoint = parse_nano3_fixture_k230_monotonic_checkpoint(record_bytes)
    authority = profile.monotonic_authority
    if (
        checkpoint.deployment_profile_sha256 != deployment_sha
        or checkpoint.journal_generation_id != profile.journal_generation_id
        or checkpoint.authority_id != authority.authority_id
        or checkpoint.authority_key_id != authority.authority_key_id
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "checkpoint differs from the controller deployment"
        )
    try:
        Ed25519PublicKey.from_public_bytes(authority.authority_public_key).verify(
            _signature(signature, "monotonic checkpoint signature"),
            record_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic checkpoint signature is invalid"
        ) from exc
    return Nano3FixtureK230MonotonicCheckpointEnvelope(
        record_bytes=record_bytes,
        signature=signature,
        checkpoint=checkpoint,
    )


def _response_mapping(
    response: Nano3FixtureK230MonotonicAuthorityResponse,
) -> dict[str, object]:
    return {
        "schema": response.schema,
        "operation": response.operation,
        "request_id": response.request_id,
        "request_sha256": response.request_sha256,
        "checkpoint": {
            "record_b64": base64.b64encode(response.checkpoint_record_bytes).decode("ascii"),
            "record_size_bytes": len(response.checkpoint_record_bytes),
            "record_sha256": hashlib.sha256(response.checkpoint_record_bytes).hexdigest(),
            "signature_b64": base64.b64encode(response.checkpoint_signature).decode("ascii"),
            "signature_sha256": hashlib.sha256(response.checkpoint_signature).hexdigest(),
        },
        "observed_at_utc": response.observed_at_utc,
        "authority": {
            "authority_id": response.authority_id,
            "authority_key_id": response.authority_key_id,
            "algorithm": "ed25519",
            "detached": True,
        },
    }


def canonical_nano3_fixture_k230_monotonic_response_bytes(
    response: Nano3FixtureK230MonotonicAuthorityResponse,
) -> bytes:
    if type(response) is not Nano3FixtureK230MonotonicAuthorityResponse:
        raise Nano3FixtureK230MonotonicProtocolError("exact monotonic response is required")
    if response.schema != NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SCHEMA:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic response schema mismatch")
    if response.operation not in NANO3_FIXTURE_K230_MONOTONIC_OPERATIONS:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic response operation is invalid")
    _uuid(response.request_id, "monotonic response request ID")
    _sha256(response.request_sha256, "monotonic response request")
    if type(response.checkpoint_record_bytes) is not bytes or not (
        0
        < len(response.checkpoint_record_bytes)
        <= NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic response checkpoint bytes are invalid"
        )
    _signature(response.checkpoint_signature, "monotonic response checkpoint signature")
    _integer(response.observed_at_utc, "monotonic response observation time", minimum=1)
    if type(response.authority_id) is not str or not response.authority_id:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic response authority ID is invalid")
    if type(response.authority_key_id) is not str or not response.authority_key_id.startswith(
        "ed25519-sha256:"
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic response authority key ID is invalid"
        )
    return _canonical(
        _response_mapping(response),
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES,
        context="monotonic response",
    )


def _base64(value: object, context: str, *, maximum: int, exact: int | None = None) -> bytes:
    if type(value) is not str or not value:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} is invalid base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} is invalid base64") from exc
    if (
        base64.b64encode(decoded).decode("ascii") != value
        or not decoded
        or len(decoded) > maximum
        or (exact is not None and len(decoded) != exact)
    ):
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} decoded length is invalid")
    return decoded


def parse_nano3_fixture_k230_monotonic_response(
    record_bytes: bytes,
) -> Nano3FixtureK230MonotonicAuthorityResponse:
    value = _parse_json(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES,
        context="monotonic response",
    )
    if set(value) != {
        "schema",
        "operation",
        "request_id",
        "request_sha256",
        "checkpoint",
        "observed_at_utc",
        "authority",
    }:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic response has unknown or missing fields"
        )
    checkpoint = value["checkpoint"]
    authority = value["authority"]
    if type(checkpoint) is not dict or set(checkpoint) != {
        "record_b64",
        "record_size_bytes",
        "record_sha256",
        "signature_b64",
        "signature_sha256",
    }:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic response checkpoint is invalid")
    if type(authority) is not dict or set(authority) != {
        "authority_id",
        "authority_key_id",
        "algorithm",
        "detached",
    }:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic response authority is invalid")
    if authority["algorithm"] != "ed25519" or authority["detached"] is not True:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic response signer must be detached Ed25519"
        )
    checkpoint_bytes = _base64(
        checkpoint["record_b64"],
        "monotonic checkpoint record",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES,
    )
    checkpoint_signature = _base64(
        checkpoint["signature_b64"],
        "monotonic checkpoint signature",
        maximum=64,
        exact=64,
    )
    if (
        _integer(checkpoint["record_size_bytes"], "checkpoint record size", minimum=1)
        != len(checkpoint_bytes)
        or _sha256(checkpoint["record_sha256"], "checkpoint record digest")
        != hashlib.sha256(checkpoint_bytes).hexdigest()
        or _sha256(checkpoint["signature_sha256"], "checkpoint signature digest")
        != hashlib.sha256(checkpoint_signature).hexdigest()
    ):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic response checkpoint metadata mismatch"
        )
    response = Nano3FixtureK230MonotonicAuthorityResponse(
        schema=value["schema"],
        operation=value["operation"],
        request_id=value["request_id"],
        request_sha256=value["request_sha256"],
        checkpoint_record_bytes=checkpoint_bytes,
        checkpoint_signature=checkpoint_signature,
        observed_at_utc=value["observed_at_utc"],
        authority_id=authority["authority_id"],
        authority_key_id=authority["authority_key_id"],
    )
    if canonical_nano3_fixture_k230_monotonic_response_bytes(response) != record_bytes:
        raise Nano3FixtureK230MonotonicProtocolError("monotonic response changed on parse")
    return response


def build_nano3_fixture_k230_monotonic_authority_response(
    *,
    request_bytes: bytes,
    request_signature: bytes,
    deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    current_checkpoint: Nano3FixtureK230MonotonicCheckpointEnvelope | None,
    verification_time_utc: int,
    authority_signer: Nano3FixtureK230MonotonicSigner,
) -> tuple[bytes, bytes, Nano3FixtureK230MonotonicCheckpointEnvelope]:
    """Reference authority transition/current-read primitive."""

    request = verify_nano3_fixture_k230_monotonic_request(
        record_bytes=request_bytes,
        signature=request_signature,
        deployment=deployment,
        verification_time_utc=verification_time_utc,
    )
    profile, deployment_sha = _deployment(deployment)
    authority = profile.monotonic_authority
    now = _integer(verification_time_utc, "monotonic authority time", minimum=1)
    if not callable(authority_signer):
        raise Nano3FixtureK230MonotonicProtocolError("monotonic authority signer is required")
    if current_checkpoint is not None:
        current = verify_nano3_fixture_k230_monotonic_checkpoint(
            record_bytes=current_checkpoint.record_bytes,
            signature=current_checkpoint.signature,
            deployment=deployment,
        )
    else:
        current = None
    if request.operation == "advance":
        predecessor_sha = (
            _ZERO_SHA256 if current is None else hashlib.sha256(current.record_bytes).hexdigest()
        )
        previous_counter = 0 if current is None else current.checkpoint.counter
        if (
            request.expected_predecessor_checkpoint_sha256 != predecessor_sha
            or request.expected_previous_counter != previous_counter
            or (
                current is not None
                and request.journal_sequence != current.checkpoint.journal_sequence + 1
            )
            or (current is None and request.journal_sequence != 0)
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic advance is not adjacent to the authority's current checkpoint"
            )
        checkpoint = Nano3FixtureK230MonotonicCheckpoint(
            schema=NANO3_FIXTURE_K230_MONOTONIC_CHECKPOINT_SCHEMA,
            deployment_profile_sha256=deployment_sha,
            journal_generation_id=profile.journal_generation_id,
            journal_state_sha256=request.journal_state_sha256,
            journal_sequence=request.journal_sequence,
            journal_status=request.journal_status,
            predecessor_checkpoint_sha256=predecessor_sha,
            previous_counter=previous_counter,
            counter=previous_counter + 1,
            advance_request_sha256=hashlib.sha256(request_bytes).hexdigest(),
            committed_at_utc=now,
            authority_id=authority.authority_id,
            authority_key_id=authority.authority_key_id,
            hardware_backed=True,
            rollback_protected=True,
            durable_append=True,
        )
        checkpoint_bytes = canonical_nano3_fixture_k230_monotonic_checkpoint_bytes(checkpoint)
        try:
            checkpoint_signature = authority_signer(checkpoint_bytes)
        except Exception as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic checkpoint signing failed: {exc}"
            ) from exc
        checkpoint_envelope = verify_nano3_fixture_k230_monotonic_checkpoint(
            record_bytes=checkpoint_bytes,
            signature=_signature(checkpoint_signature, "monotonic checkpoint signature"),
            deployment=deployment,
        )
    else:
        if current is None:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic current read requires a provisioned checkpoint"
            )
        checkpoint_envelope = current
    response = Nano3FixtureK230MonotonicAuthorityResponse(
        schema=NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SCHEMA,
        operation=request.operation,
        request_id=request.request_id,
        request_sha256=hashlib.sha256(request_bytes).hexdigest(),
        checkpoint_record_bytes=checkpoint_envelope.record_bytes,
        checkpoint_signature=checkpoint_envelope.signature,
        observed_at_utc=now,
        authority_id=authority.authority_id,
        authority_key_id=authority.authority_key_id,
    )
    response_bytes = canonical_nano3_fixture_k230_monotonic_response_bytes(response)
    try:
        response_signature = authority_signer(response_bytes)
    except Exception as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            f"monotonic response signing failed: {exc}"
        ) from exc
    response_signature = _signature(response_signature, "monotonic response signature")
    try:
        Ed25519PublicKey.from_public_bytes(authority.authority_public_key).verify(
            response_signature,
            response_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic response failed signature self-verification"
        ) from exc
    return response_bytes, response_signature, checkpoint_envelope


def _tls_file(value: str | Path, context: str, *, private: bool = False) -> Path:
    if not isinstance(value, (str, Path)):
        raise Nano3FixtureK230MonotonicProtocolError(f"{context} must be an exact path")
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise Nano3FixtureK230MonotonicProtocolError(
            f"{context} must be an absolute regular non-symlink file"
        )
    if private and os.name != "nt" and path.stat().st_mode & 0o077:
        raise Nano3FixtureK230MonotonicProtocolError(
            f"{context} must not be accessible by group or other users"
        )
    return path


def _response_tls_spki_sha256(response: httpx.Response) -> str:
    stream = response.extensions.get("network_stream")
    get_extra_info = getattr(stream, "get_extra_info", None)
    if not callable(get_extra_info):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic HTTPS transport did not expose its TLS peer"
        )
    ssl_object = get_extra_info("ssl_object")
    getpeercert = getattr(ssl_object, "getpeercert", None)
    if not callable(getpeercert):
        raise Nano3FixtureK230MonotonicProtocolError(
            "monotonic HTTPS transport did not expose its TLS certificate"
        )
    try:
        return nano3_fixture_mutation_tls_spki_sha256(getpeercert(binary_form=True))
    except Nano3FixtureMutationProtocolError as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            f"monotonic TLS peer certificate failed closed: {exc}"
        ) from exc


def build_nano3_fixture_k230_monotonic_https_transport(
    *,
    ca_bundle_path: str | Path,
    client_certificate_path: str | Path,
    client_private_key_path: str | Path,
) -> Nano3FixtureK230MonotonicTransport:
    """Build the no-redirect TLS-1.3/mTLS monotonic-authority transport."""

    ca_path = _tls_file(ca_bundle_path, "monotonic authority CA bundle")
    certificate_path = _tls_file(
        client_certificate_path,
        "monotonic authority client certificate",
    )
    private_key_path = _tls_file(
        client_private_key_path,
        "monotonic authority client private key",
        private=True,
    )
    try:
        context = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=str(ca_path),
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(
            certfile=str(certificate_path),
            keyfile=str(private_key_path),
        )
    except (OSError, ssl.SSLError) as exc:
        raise Nano3FixtureK230MonotonicProtocolError(
            f"monotonic authority mTLS material cannot be loaded: {exc}"
        ) from exc

    def transport(
        operation: str,
        endpoint_url: str,
        request_bytes: bytes,
        request_signature: bytes,
        timeout_s: int,
    ) -> Nano3FixtureK230MonotonicWireResponse:
        parsed = urlsplit(endpoint_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic endpoint must be the exact credential-free HTTPS path"
            )
        try:
            port = parsed.port
        except ValueError as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic endpoint port is invalid"
            ) from exc
        if port is not None and not 1 <= port <= 65535:
            raise Nano3FixtureK230MonotonicProtocolError("monotonic endpoint port is invalid")
        hostname = parsed.hostname.rstrip(".").lower()
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            address = None
        if (
            hostname == "localhost"
            or hostname.endswith(".localhost")
            or (address is not None and (address.is_loopback or address.is_unspecified))
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic endpoint must not be local or unspecified"
            )
        request = parse_nano3_fixture_k230_monotonic_request(request_bytes)
        if (
            operation not in NANO3_FIXTURE_K230_MONOTONIC_OPERATIONS
            or request.operation != operation
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic HTTPS operation differs from the signed request"
            )
        signature = _signature(
            request_signature,
            "monotonic HTTPS controller signature",
        )
        timeout = _integer(timeout_s, "monotonic HTTPS timeout", minimum=1)
        headers = {
            "Accept": NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE,
            "Accept-Encoding": "identity",
            "Content-Type": NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE,
            NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER: base64.b64encode(
                signature
            ).decode("ascii"),
        }
        try:
            with httpx.Client(
                verify=context,
                follow_redirects=False,
                trust_env=False,
                timeout=timeout,
            ) as client:
                with client.stream(
                    "POST",
                    endpoint_url,
                    content=request_bytes,
                    headers=headers,
                ) as response:
                    if response.status_code != 200:
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS endpoint returned unsigned/nonterminal "
                            f"HTTP status {response.status_code}"
                        )
                    if (
                        response.headers.get("Content-Type")
                        != NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE
                    ):
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response has the wrong media type"
                        )
                    if response.headers.get("Content-Encoding", "").lower() != "identity":
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response compression is forbidden"
                        )
                    raw_length = response.headers.get("Content-Length")
                    if (
                        raw_length is None
                        or not raw_length.isascii()
                        or not raw_length.isdecimal()
                        or (len(raw_length) > 1 and raw_length.startswith("0"))
                        or not 0
                        < int(raw_length)
                        <= NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES
                    ):
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response Content-Length is invalid"
                        )
                    expected_length = int(raw_length)
                    peer_spki = _response_tls_spki_sha256(response)
                    chunks = []
                    total = 0
                    for chunk in response.iter_raw():
                        total += len(chunk)
                        if total > expected_length:
                            raise Nano3FixtureK230MonotonicProtocolError(
                                "monotonic HTTPS response exceeds Content-Length"
                            )
                        chunks.append(chunk)
                    response_bytes = b"".join(chunks)
                    if len(response_bytes) != expected_length:
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response differs from Content-Length"
                        )
                    encoded_signature = response.headers.get(
                        NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SIGNATURE_HEADER
                    )
                    if encoded_signature is None:
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response signature header is absent"
                        )
                    try:
                        response_signature = base64.b64decode(
                            encoded_signature,
                            validate=True,
                        )
                    except (TypeError, ValueError) as exc:
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response signature is invalid base64"
                        ) from exc
                    if base64.b64encode(response_signature).decode("ascii") != encoded_signature:
                        raise Nano3FixtureK230MonotonicProtocolError(
                            "monotonic HTTPS response signature is not canonical base64"
                        )
                    _signature(
                        response_signature,
                        "monotonic HTTPS authority signature",
                    )
        except Nano3FixtureK230MonotonicProtocolError:
            raise
        except httpx.HTTPError as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic HTTPS request failed closed: {exc}"
            ) from exc
        return Nano3FixtureK230MonotonicWireResponse(
            record_bytes=response_bytes,
            signature=response_signature,
            peer_tls_spki_sha256=peer_spki,
        )

    return transport


class Nano3FixtureK230MonotonicClient:
    """Controller-side exact live current/advance client."""

    def __init__(
        self,
        *,
        deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
        endpoint_profile: Nano3FixtureMutationEndpointProfile,
        acquisition_profile: Nano3FixtureK230AcquisitionProfile,
        signer: Nano3FixtureK230MonotonicSigner,
        clock: Nano3FixtureK230MonotonicClock,
        request_id_factory: Nano3FixtureK230MonotonicRequestIdFactory,
        transport: Nano3FixtureK230MonotonicTransport,
    ):
        if type(deployment) is not Nano3FixtureK230ControllerDeploymentEnvelope:
            raise Nano3FixtureK230MonotonicProtocolError(
                "exact controller deployment envelope is required"
            )
        try:
            deployment = verify_nano3_fixture_k230_controller_deployment_envelope(
                record_bytes=deployment.record_bytes,
                signature=deployment.signature,
                expected_profile=deployment.profile,
                endpoint_profile=endpoint_profile,
                acquisition_profile=acquisition_profile,
            )
        except Nano3FixtureK230DeploymentProfileError as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic client deployment failed closed: {exc}"
            ) from exc
        self._profile, self._deployment_sha = _deployment(deployment)
        if not all(callable(item) for item in (signer, clock, request_id_factory, transport)):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic client requires signer, clock, ID, and transport adapters"
            )
        self._deployment = deployment
        self._signer = signer
        self._clock = clock
        self._request_id_factory = request_id_factory
        self._transport = transport

    @property
    def deployment(self) -> Nano3FixtureK230ControllerDeploymentEnvelope:
        return self._deployment

    def _clock_value(self) -> int:
        try:
            return _integer(self._clock(), "monotonic client clock", minimum=1)
        except Nano3FixtureK230MonotonicProtocolError:
            raise
        except Exception as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic client clock failed: {exc}"
            ) from exc

    def _request_id(self) -> str:
        try:
            return _uuid(self._request_id_factory(), "monotonic client request ID")
        except Nano3FixtureK230MonotonicProtocolError:
            raise
        except Exception as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic client request ID failed: {exc}"
            ) from exc

    def _exchange(
        self,
        *,
        operation: str,
        snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
        predecessor: Nano3FixtureK230MonotonicCheckpointEnvelope | None,
    ) -> Nano3FixtureK230MonotonicCheckpointEnvelope:
        state_sha, sequence, status = _snapshot_binding(snapshot)
        issued = self._clock_value()
        predecessor_sha = (
            _ZERO_SHA256
            if predecessor is None
            else hashlib.sha256(predecessor.record_bytes).hexdigest()
        )
        previous_counter = 0 if predecessor is None else predecessor.checkpoint.counter
        request = Nano3FixtureK230MonotonicRequest(
            schema=NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SCHEMA,
            operation=operation,
            request_id=self._request_id(),
            deployment_profile_sha256=self._deployment_sha,
            journal_generation_id=self._profile.journal_generation_id,
            journal_state_sha256=state_sha,
            journal_sequence=sequence,
            journal_status=status,
            expected_predecessor_checkpoint_sha256=predecessor_sha,
            expected_previous_counter=previous_counter,
            issued_at_utc=issued,
            expires_at_utc=issued + NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_TTL_S,
            controller_key_id=self._profile.monotonic_authority.controller_key_id,
        )
        request_bytes = canonical_nano3_fixture_k230_monotonic_request_bytes(request)
        try:
            request_signature = self._signer(request_bytes)
        except Exception as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic controller signing failed: {exc}"
            ) from exc
        request_signature = _signature(request_signature, "monotonic controller signature")
        try:
            Ed25519PublicKey.from_public_bytes(
                self._profile.monotonic_authority.controller_public_key
            ).verify(request_signature, request_bytes)
        except (InvalidSignature, ValueError) as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic request failed controller-signature self-verification"
            ) from exc
        authority = self._profile.monotonic_authority
        try:
            wire = self._transport(
                operation,
                authority.endpoint_url,
                request_bytes,
                request_signature,
                NANO3_FIXTURE_K230_MONOTONIC_TRANSPORT_TIMEOUT_S,
            )
        except Nano3FixtureK230MonotonicProtocolError:
            raise
        except Exception as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                f"monotonic authority transport failed: {exc}"
            ) from exc
        if type(wire) is not Nano3FixtureK230MonotonicWireResponse:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic transport returned the wrong exact response type"
            )
        if wire.peer_tls_spki_sha256 != authority.tls_server_spki_sha256:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic authority TLS peer differs from the deployment pin"
            )
        response = parse_nano3_fixture_k230_monotonic_response(wire.record_bytes)
        now = self._clock_value()
        if (
            response.operation != operation
            or response.request_id != request.request_id
            or response.request_sha256 != hashlib.sha256(request_bytes).hexdigest()
            or response.authority_id != authority.authority_id
            or response.authority_key_id != authority.authority_key_id
            or not issued
            <= response.observed_at_utc
            <= now + NANO3_FIXTURE_K230_MONOTONIC_MAX_FUTURE_SKEW_S
            or not issued <= now < request.expires_at_utc
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic authority response differs from the live request/time"
            )
        try:
            Ed25519PublicKey.from_public_bytes(authority.authority_public_key).verify(
                _signature(wire.signature, "monotonic authority response signature"),
                wire.record_bytes,
            )
        except (InvalidSignature, ValueError) as exc:
            raise Nano3FixtureK230MonotonicProtocolError(
                "monotonic authority response signature is invalid"
            ) from exc
        checkpoint = verify_nano3_fixture_k230_monotonic_checkpoint(
            record_bytes=response.checkpoint_record_bytes,
            signature=response.checkpoint_signature,
            deployment=self._deployment,
        )
        if operation == "advance":
            if (
                checkpoint.checkpoint.journal_state_sha256 != state_sha
                or checkpoint.checkpoint.journal_sequence != sequence
                or checkpoint.checkpoint.journal_status != status
                or checkpoint.checkpoint.predecessor_checkpoint_sha256 != predecessor_sha
                or checkpoint.checkpoint.previous_counter != previous_counter
                or checkpoint.checkpoint.advance_request_sha256
                != hashlib.sha256(request_bytes).hexdigest()
                or not issued <= checkpoint.checkpoint.committed_at_utc <= response.observed_at_utc
            ):
                raise Nano3FixtureK230MonotonicProtocolError(
                    "monotonic checkpoint differs from the exact advance request"
                )
        return checkpoint

    def advance(
        self,
        *,
        snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
        predecessor: Nano3FixtureK230MonotonicCheckpointEnvelope | None,
    ) -> Nano3FixtureK230MonotonicCheckpointEnvelope:
        return self._exchange(
            operation="advance",
            snapshot=snapshot,
            predecessor=predecessor,
        )

    def current(
        self,
        *,
        snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
    ) -> Nano3FixtureK230MonotonicCheckpointEnvelope:
        state_sha, sequence, status = _snapshot_binding(snapshot)
        checkpoint = self._exchange(
            operation="current",
            snapshot=snapshot,
            predecessor=None,
        )
        if (
            checkpoint.checkpoint.journal_state_sha256 != state_sha
            or checkpoint.checkpoint.journal_sequence != sequence
            or checkpoint.checkpoint.journal_status != status
        ):
            raise Nano3FixtureK230MonotonicProtocolError(
                "live monotonic checkpoint differs from the local journal state"
            )
        return checkpoint


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_CHECKPOINT_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_OPERATIONS",
    "NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_TTL_S",
    "NANO3_FIXTURE_K230_MONOTONIC_MAX_FUTURE_SKEW_S",
    "NANO3_FIXTURE_K230_MONOTONIC_TRANSPORT_TIMEOUT_S",
    "NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE",
    "NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE",
    "NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER",
    "NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SIGNATURE_HEADER",
    "Nano3FixtureK230MonotonicProtocolError",
    "Nano3FixtureK230MonotonicRequest",
    "Nano3FixtureK230MonotonicCheckpoint",
    "Nano3FixtureK230MonotonicCheckpointEnvelope",
    "Nano3FixtureK230MonotonicAuthorityResponse",
    "Nano3FixtureK230MonotonicWireResponse",
    "Nano3FixtureK230MonotonicSigner",
    "Nano3FixtureK230MonotonicClock",
    "Nano3FixtureK230MonotonicRequestIdFactory",
    "Nano3FixtureK230MonotonicTransport",
    "canonical_nano3_fixture_k230_monotonic_request_bytes",
    "parse_nano3_fixture_k230_monotonic_request",
    "verify_nano3_fixture_k230_monotonic_request",
    "canonical_nano3_fixture_k230_monotonic_checkpoint_bytes",
    "parse_nano3_fixture_k230_monotonic_checkpoint",
    "verify_nano3_fixture_k230_monotonic_checkpoint",
    "canonical_nano3_fixture_k230_monotonic_response_bytes",
    "parse_nano3_fixture_k230_monotonic_response",
    "build_nano3_fixture_k230_monotonic_authority_response",
    "build_nano3_fixture_k230_monotonic_https_transport",
    "Nano3FixtureK230MonotonicClient",
]
