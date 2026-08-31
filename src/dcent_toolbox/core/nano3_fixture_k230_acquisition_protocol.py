# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Authenticated host/fixture exchange for one Nano 3 K230 acquisition.

The requester sends the canonical signed acquisition ticket to a companion
path on the already pinned fixture HTTPS authority.  A successful response is
outer-signed by the fixture and contains only the exact first-USB record,
first-USB signature, and canonical live-fingerprint bytes needed to construct
the final erase-boundary bundle.  No USB object crosses this protocol.

This module defines and tests a transport boundary.  It does not bind a
listener, acquire a device, provision keys, prove trusted time, or authorize
the ordinary host to contact or mutate a target.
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
from urllib.parse import urlsplit, urlunsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_agent import Nano3FixtureHeldSessionFacts
from dcent_toolbox.core.nano3_fixture_erase_boundary import (
    Nano3FixtureEraseBoundaryError,
    parse_nano3_k230_live_fingerprint,
)
from dcent_toolbox.core.nano3_fixture_first_usb import (
    Nano3FixtureFirstUsbError,
    Nano3FixtureFirstUsbExpectedBindings,
    Nano3FixtureFirstUsbObservationFacts,
    parse_nano3_fixture_first_usb_observation,
    verify_nano3_fixture_first_usb_observation,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA,
    NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_TTL_S,
    Nano3FixtureK230AcquiredSession,
    Nano3FixtureK230AcquisitionProfile,
    Nano3FixtureK230AcquisitionTicket,
    Nano3FixtureK230SessionError,
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
    nano3_fixture_k230_acquisition_profile_sha256,
    parse_nano3_fixture_k230_acquisition_ticket,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_ENDPOINT_PATH,
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_profile_sha256,
    nano3_fixture_mutation_tls_spki_sha256,
)


NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH = "/v1/nano3/acquisitions"
NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SCHEMA = "dcent.nano3.fixture-k230-acquisition-response.v1"
NANO3_FIXTURE_K230_ACQUISITION_REQUEST_MEDIA_TYPE = (
    "application/vnd.dcent.nano3-fixture-k230-acquisition-ticket-v1+json"
)
NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE = (
    "application/vnd.dcent.nano3-fixture-k230-acquisition-response-v1+json"
)
NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER = "X-DCENT-Acquisition-Requester-Signature"
NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SIGNATURE_HEADER = "X-DCENT-Acquisition-Fixture-Signature"
NANO3_FIXTURE_K230_ACQUISITION_TRANSPORT_TIMEOUT_S = 15
NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES = 512 * 1024
NANO3_FIXTURE_K230_ACQUISITION_MAX_FUTURE_SKEW_S = 2


class Nano3FixtureK230AcquisitionProtocolError(RuntimeError):
    """The authenticated acquisition exchange failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionResponse:
    response_id: str
    ticket_sha256: str
    acquisition_profile_sha256: str
    fixture_asset_id: str
    fixture_key_id: str
    controller_firmware_sha256: str
    session_id: str
    host_challenge: str
    global_consumption_receipt_sha256: str
    first_usb_record_bytes: bytes
    first_usb_signature: bytes
    live_fingerprint_bytes: bytes
    issued_at_utc: int


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionEnvelope:
    record_bytes: bytes
    signature: bytes
    response: Nano3FixtureK230AcquisitionResponse
    physical_fixture_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    durable_counter_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionWireResponse:
    record_bytes: bytes
    signature: bytes
    peer_tls_spki_sha256: str


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionSubmission:
    ticket: Nano3FixtureK230AcquisitionTicket
    response: Nano3FixtureK230AcquisitionResponse
    first_usb_facts: Nano3FixtureFirstUsbObservationFacts
    ticket_sha256: str
    response_sha256: str
    fixture_public_key_sha256: str
    tls_server_spki_sha256: str
    physical_fixture_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    durable_counter_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


Nano3FixtureK230AcquisitionSigner = Callable[[bytes], bytes]
Nano3FixtureK230AcquisitionTransport = Callable[
    [str, bytes, bytes, int], Nano3FixtureK230AcquisitionWireResponse
]


def _canonical(value: object) -> bytes:
    try:
        return (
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
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition response canonicalization failed: {exc}"
        ) from exc


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _integer(value: object, context: str, *, minimum: int = 1) -> int:
    if type(value) is not int or not minimum <= value <= 0x7FFF_FFFF_FFFF_FFFF:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be a bounded integer")
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be a UUID") from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _text(value: object, context: str, *, maximum: int = 512) -> str:
    if type(value) is not str or not value or len(value) > maximum or not value.isascii():
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be bounded ASCII text")
    return value


def _signature(value: object, context: str) -> bytes:
    if type(value) is not bytes or len(value) != 64:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"{context} must be an exact 64-byte Ed25519 signature"
        )
    return value


def _profiles(
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> tuple[Nano3FixtureMutationEndpointProfile, Nano3FixtureK230AcquisitionProfile]:
    if type(endpoint_profile) is not Nano3FixtureMutationEndpointProfile:
        raise Nano3FixtureK230AcquisitionProtocolError("exact fixture endpoint profile is required")
    if type(acquisition_profile) is not Nano3FixtureK230AcquisitionProfile:
        raise Nano3FixtureK230AcquisitionProtocolError("exact K230 acquisition profile is required")
    try:
        nano3_fixture_mutation_profile_sha256(endpoint_profile)
        acquisition_sha256 = nano3_fixture_k230_acquisition_profile_sha256(acquisition_profile)
    except (Nano3FixtureMutationProtocolError, Nano3FixtureK230SessionError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"fixture acquisition deployment profile failed closed: {exc}"
        ) from exc
    expected_fixture_key_id = (
        "ed25519-sha256:" + hashlib.sha256(acquisition_profile.fixture_public_key).hexdigest()
    )
    if (
        acquisition_profile.fixture.fixture_id != endpoint_profile.fixture_asset_id
        or acquisition_profile.fixture.fixture_key_id != endpoint_profile.fixture_key_id
        or acquisition_profile.fixture_public_key != endpoint_profile.fixture_public_key
        or acquisition_profile.fixture.controller_firmware_sha256
        != endpoint_profile.controller_firmware_sha256
        or acquisition_profile.fixture.fixture_key_id != expected_fixture_key_id
        or not acquisition_sha256
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition and HTTPS endpoint deployment identities differ"
        )
    return endpoint_profile, acquisition_profile


def nano3_fixture_k230_acquisition_endpoint_url(
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
) -> str:
    _profiles_only_endpoint(endpoint_profile)
    parsed = urlsplit(endpoint_profile.endpoint_url)
    return urlunsplit(
        (parsed.scheme, parsed.netloc, NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH, "", "")
    )


def _profiles_only_endpoint(
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
) -> Nano3FixtureMutationEndpointProfile:
    if type(endpoint_profile) is not Nano3FixtureMutationEndpointProfile:
        raise Nano3FixtureK230AcquisitionProtocolError("exact fixture endpoint profile is required")
    try:
        nano3_fixture_mutation_profile_sha256(endpoint_profile)
    except Nano3FixtureMutationProtocolError as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"fixture endpoint profile failed closed: {exc}"
        ) from exc
    parsed = urlsplit(endpoint_profile.endpoint_url)
    if parsed.path != NANO3_FIXTURE_MUTATION_ENDPOINT_PATH:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "fixture endpoint profile does not use the exact mutation companion path"
        )
    return endpoint_profile


def _verify_ticket_authorization(
    *,
    ticket_bytes: bytes,
    ticket_signature: bytes,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230AcquisitionTicket:
    _profiles(endpoint_profile, acquisition_profile)
    try:
        ticket = parse_nano3_fixture_k230_acquisition_ticket(ticket_bytes)
    except Nano3FixtureK230SessionError as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition ticket failed closed: {exc}"
        ) from exc
    if ticket.schema != NANO3_FIXTURE_K230_ACQUISITION_TICKET_SCHEMA:
        raise Nano3FixtureK230AcquisitionProtocolError("acquisition ticket schema mismatch")
    if ticket.profile_sha256 != nano3_fixture_k230_acquisition_profile_sha256(acquisition_profile):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition ticket differs from the exact deployment profile"
        )
    if ticket.requester_key_id != endpoint_profile.requester_key_id:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition ticket requester differs from the endpoint pin"
        )
    now = _integer(verification_time_utc, "acquisition verification time")
    if (
        not 0
        < ticket.expires_at_utc - ticket.issued_at_utc
        <= (NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_TTL_S)
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition ticket lifetime is outside its strict bound"
        )
    if not ticket.issued_at_utc <= now < ticket.expires_at_utc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition ticket is not live at verification time"
        )
    sig = _signature(ticket_signature, "acquisition requester signature")
    try:
        Ed25519PublicKey.from_public_bytes(endpoint_profile.requester_public_key).verify(
            sig,
            ticket_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition requester signature is invalid"
        ) from exc
    return ticket


def verify_nano3_fixture_k230_acquisition_ticket(
    *,
    ticket_bytes: bytes,
    ticket_signature: bytes,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    verification_time_utc: int,
) -> Nano3FixtureK230AcquisitionTicket:
    """Verify one canonical live ticket before a service is allowed to acquire."""

    return _verify_ticket_authorization(
        ticket_bytes=ticket_bytes,
        ticket_signature=ticket_signature,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=verification_time_utc,
    )


def _response_mapping(response: Nano3FixtureK230AcquisitionResponse) -> dict[str, object]:
    return {
        "schema": NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SCHEMA,
        "response_id": response.response_id,
        "ticket_sha256": response.ticket_sha256,
        "acquisition_profile_sha256": response.acquisition_profile_sha256,
        "fixture": {
            "fixture_asset_id": response.fixture_asset_id,
            "fixture_key_id": response.fixture_key_id,
            "controller_firmware_sha256": response.controller_firmware_sha256,
        },
        "session": {
            "session_id": response.session_id,
            "host_challenge": response.host_challenge,
        },
        "global_consumption_receipt_sha256": (response.global_consumption_receipt_sha256),
        "first_usb": {
            "record_b64": base64.b64encode(response.first_usb_record_bytes).decode("ascii"),
            "record_size_bytes": len(response.first_usb_record_bytes),
            "record_sha256": hashlib.sha256(response.first_usb_record_bytes).hexdigest(),
            "signature_b64": base64.b64encode(response.first_usb_signature).decode("ascii"),
            "signature_sha256": hashlib.sha256(response.first_usb_signature).hexdigest(),
        },
        "live_fingerprint": {
            "record_b64": base64.b64encode(response.live_fingerprint_bytes).decode("ascii"),
            "record_size_bytes": len(response.live_fingerprint_bytes),
            "record_sha256": hashlib.sha256(response.live_fingerprint_bytes).hexdigest(),
        },
        "issued_at_utc": response.issued_at_utc,
        "signer": {
            "algorithm": "ed25519",
            "fixture_key_id": response.fixture_key_id,
            "detached": True,
        },
    }


def canonical_nano3_fixture_k230_acquisition_response_bytes(
    response: Nano3FixtureK230AcquisitionResponse,
) -> bytes:
    if type(response) is not Nano3FixtureK230AcquisitionResponse:
        raise Nano3FixtureK230AcquisitionProtocolError("exact acquisition response is required")
    return _canonical(_response_mapping(response))


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230AcquisitionProtocolError(
                "acquisition response contains duplicate JSON keys"
            )
        result[key] = value
    return result


def _object(value: object, context: str) -> dict[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be an exact JSON object")
    return value


def _keys(value: dict[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} has unknown or missing fields")


def _base64_bytes(
    value: object,
    context: str,
    *,
    maximum: int,
    exact: int | None = None,
) -> bytes:
    if type(value) is not str or not value:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be canonical base64 text")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"{context} must be canonical base64 text"
        ) from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be canonical base64 text")
    if not decoded or len(decoded) > maximum or (exact is not None and len(decoded) != exact):
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} decoded length is invalid")
    return decoded


def parse_nano3_fixture_k230_acquisition_response(
    record_bytes: bytes,
) -> Nano3FixtureK230AcquisitionResponse:
    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response must be bounded immutable bytes"
        )
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_duplicate_pairs,
        )
    except Nano3FixtureK230AcquisitionProtocolError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition response is invalid JSON: {exc}"
        ) from exc
    item = _object(root, "acquisition response")
    _keys(
        item,
        {
            "schema",
            "response_id",
            "ticket_sha256",
            "acquisition_profile_sha256",
            "fixture",
            "session",
            "global_consumption_receipt_sha256",
            "first_usb",
            "live_fingerprint",
            "issued_at_utc",
            "signer",
        },
        "acquisition response",
    )
    if item["schema"] != NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SCHEMA:
        raise Nano3FixtureK230AcquisitionProtocolError("acquisition response schema mismatch")
    fixture = _object(item["fixture"], "acquisition response fixture")
    _keys(
        fixture,
        {"fixture_asset_id", "fixture_key_id", "controller_firmware_sha256"},
        "acquisition response fixture",
    )
    session = _object(item["session"], "acquisition response session")
    _keys(session, {"session_id", "host_challenge"}, "acquisition response session")
    first_usb = _object(item["first_usb"], "acquisition response first-USB")
    _keys(
        first_usb,
        {
            "record_b64",
            "record_size_bytes",
            "record_sha256",
            "signature_b64",
            "signature_sha256",
        },
        "acquisition response first-USB",
    )
    live = _object(item["live_fingerprint"], "acquisition response live fingerprint")
    _keys(
        live,
        {"record_b64", "record_size_bytes", "record_sha256"},
        "acquisition response live fingerprint",
    )
    signer = _object(item["signer"], "acquisition response signer")
    _keys(
        signer,
        {"algorithm", "fixture_key_id", "detached"},
        "acquisition response signer",
    )
    if signer["algorithm"] != "ed25519" or signer["detached"] is not True:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response signer must use detached Ed25519"
        )
    first_record = _base64_bytes(
        first_usb["record_b64"],
        "acquisition first-USB record",
        maximum=256 * 1024,
    )
    first_signature = _base64_bytes(
        first_usb["signature_b64"],
        "acquisition first-USB signature",
        maximum=64,
        exact=64,
    )
    live_record = _base64_bytes(
        live["record_b64"],
        "acquisition live fingerprint",
        maximum=256 * 1024,
    )
    if (
        _integer(first_usb["record_size_bytes"], "first-USB record size") != len(first_record)
        or _sha256(first_usb["record_sha256"], "first-USB record SHA-256")
        != hashlib.sha256(first_record).hexdigest()
        or _sha256(first_usb["signature_sha256"], "first-USB signature SHA-256")
        != hashlib.sha256(first_signature).hexdigest()
        or _integer(live["record_size_bytes"], "live fingerprint size") != len(live_record)
        or _sha256(live["record_sha256"], "live fingerprint SHA-256")
        != hashlib.sha256(live_record).hexdigest()
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response embedded byte metadata mismatch"
        )
    response = Nano3FixtureK230AcquisitionResponse(
        response_id=_uuid(item["response_id"], "acquisition response ID"),
        ticket_sha256=_sha256(item["ticket_sha256"], "acquisition ticket SHA-256"),
        acquisition_profile_sha256=_sha256(
            item["acquisition_profile_sha256"], "acquisition profile SHA-256"
        ),
        fixture_asset_id=_text(fixture["fixture_asset_id"], "acquisition fixture asset ID"),
        fixture_key_id=_text(fixture["fixture_key_id"], "acquisition fixture key ID"),
        controller_firmware_sha256=_sha256(
            fixture["controller_firmware_sha256"],
            "acquisition controller firmware SHA-256",
        ),
        session_id=_uuid(session["session_id"], "acquisition response session ID"),
        host_challenge=_sha256(session["host_challenge"], "acquisition response host challenge"),
        global_consumption_receipt_sha256=_sha256(
            item["global_consumption_receipt_sha256"],
            "acquisition response global receipt SHA-256",
        ),
        first_usb_record_bytes=first_record,
        first_usb_signature=first_signature,
        live_fingerprint_bytes=live_record,
        issued_at_utc=_integer(item["issued_at_utc"], "acquisition response issue time"),
    )
    if signer["fixture_key_id"] != response.fixture_key_id:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response signer differs from fixture identity"
        )
    if canonical_nano3_fixture_k230_acquisition_response_bytes(response) != record_bytes:
        raise Nano3FixtureK230AcquisitionProtocolError("acquisition response is not canonical JSON")
    return response


def _join_acquired_session(
    *,
    acquired: Nano3FixtureK230AcquiredSession,
    ticket: Nano3FixtureK230AcquisitionTicket,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
) -> None:
    if type(acquired) is not Nano3FixtureK230AcquiredSession:
        raise Nano3FixtureK230AcquisitionProtocolError("exact acquired K230 session is required")
    if (
        type(acquired.held_session_facts) is not Nano3FixtureHeldSessionFacts
        or type(acquired.first_usb_facts) is not Nano3FixtureFirstUsbObservationFacts
        or type(acquired.first_usb_record_bytes) is not bytes
        or type(acquired.first_usb_signature) is not bytes
        or len(acquired.first_usb_signature) != 64
        or type(acquired.live_fingerprint_bytes) is not bytes
        or not acquired.first_usb_record_bytes
        or not acquired.live_fingerprint_bytes
        or acquired.host_usb_transport is not None
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquired K230 session contains malformed evidence or a host transport"
        )
    facts = acquired.held_session_facts
    if (
        facts.session_id != ticket.session.session_id
        or facts.host_challenge != ticket.session.host_challenge
        or facts.fixture_asset_id != endpoint_profile.fixture_asset_id
        or facts.controller_firmware_sha256 != endpoint_profile.controller_firmware_sha256
        or facts.global_consumption_receipt_sha256 != ticket.global_consumption_receipt_sha256
        or facts.first_usb_observation_sha256
        != hashlib.sha256(acquired.first_usb_record_bytes).hexdigest()
        or facts.live_fingerprint_sha256
        != hashlib.sha256(acquired.live_fingerprint_bytes).hexdigest()
        or acquired.first_usb_facts.observation_sha256 != facts.first_usb_observation_sha256
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquired K230 session differs from its signed ticket/profile"
        )


def build_nano3_fixture_k230_acquisition_response(
    *,
    response_id: str,
    ticket_bytes: bytes,
    ticket_signature: bytes,
    acquired: Nano3FixtureK230AcquiredSession,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    issued_at_utc: int,
    signer: Nano3FixtureK230AcquisitionSigner,
) -> Nano3FixtureK230AcquisitionEnvelope:
    """Build, sign, and self-verify one exact fixture acquisition response."""

    ticket = _verify_ticket_authorization(
        ticket_bytes=ticket_bytes,
        ticket_signature=ticket_signature,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=issued_at_utc,
    )
    _join_acquired_session(
        acquired=acquired,
        ticket=ticket,
        endpoint_profile=endpoint_profile,
    )
    response = Nano3FixtureK230AcquisitionResponse(
        response_id=_uuid(response_id, "acquisition response ID"),
        ticket_sha256=hashlib.sha256(ticket_bytes).hexdigest(),
        acquisition_profile_sha256=nano3_fixture_k230_acquisition_profile_sha256(
            acquisition_profile
        ),
        fixture_asset_id=endpoint_profile.fixture_asset_id,
        fixture_key_id=endpoint_profile.fixture_key_id,
        controller_firmware_sha256=endpoint_profile.controller_firmware_sha256,
        session_id=ticket.session.session_id,
        host_challenge=ticket.session.host_challenge,
        global_consumption_receipt_sha256=(ticket.global_consumption_receipt_sha256),
        first_usb_record_bytes=acquired.first_usb_record_bytes,
        first_usb_signature=acquired.first_usb_signature,
        live_fingerprint_bytes=acquired.live_fingerprint_bytes,
        issued_at_utc=_integer(issued_at_utc, "acquisition response issue time"),
    )
    _join_first_usb_and_live_fingerprint(
        response=response,
        ticket=ticket,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=issued_at_utc,
    )
    record_bytes = canonical_nano3_fixture_k230_acquisition_response_bytes(response)
    if not callable(signer):
        raise Nano3FixtureK230AcquisitionProtocolError("acquisition response signer is required")
    try:
        signature = signer(record_bytes)
    except Exception as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition response signing failed: {exc}"
        ) from exc
    signature = _signature(signature, "acquisition fixture response signature")
    try:
        Ed25519PublicKey.from_public_bytes(endpoint_profile.fixture_public_key).verify(
            signature,
            record_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response failed fixture-signature self-verification"
        ) from exc
    parsed, _facts = verify_nano3_fixture_k230_acquisition_response(
        record_bytes=record_bytes,
        signature=signature,
        ticket_bytes=ticket_bytes,
        ticket_signature=ticket_signature,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=issued_at_utc,
    )
    if parsed != response:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response changed during self-verification"
        )
    return Nano3FixtureK230AcquisitionEnvelope(
        record_bytes=record_bytes,
        signature=signature,
        response=response,
    )


def _first_usb_expected(response: Nano3FixtureK230AcquisitionResponse):
    try:
        observation = parse_nano3_fixture_first_usb_observation(response.first_usb_record_bytes)
    except Nano3FixtureFirstUsbError as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition response first-USB record failed closed: {exc}"
        ) from exc
    return observation, Nano3FixtureFirstUsbExpectedBindings(
        observation_id=observation.observation_id,
        session=observation.session,
        fixture=observation.fixture,
        target=observation.target,
        usb=observation.usb,
        bindings=observation.bindings,
        fingerprint=observation.fingerprint,
        counter=observation.counter,
        timing=observation.timing,
    )


def _join_first_usb_and_live_fingerprint(
    *,
    response: Nano3FixtureK230AcquisitionResponse,
    ticket: Nano3FixtureK230AcquisitionTicket,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    verification_time_utc: int,
) -> Nano3FixtureFirstUsbObservationFacts:
    observation, expected = _first_usb_expected(response)
    if (
        observation.observation_id != ticket.observation_id
        or observation.session != ticket.session
        or observation.fixture != acquisition_profile.fixture
        or observation.target != acquisition_profile.target
        or observation.usb.bus != acquisition_profile.usb_bus
        or observation.usb.port_numbers != acquisition_profile.usb_port_numbers
        or observation.usb.loader_sha256 != acquisition_profile.loader_sha256
        or observation.bindings != ticket.bindings
        or observation.counter != ticket.counter
        or observation.signer.fixture_key_id != endpoint_profile.fixture_key_id
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response first-USB evidence differs from the signed ticket/profile"
        )
    try:
        first_usb_facts = verify_nano3_fixture_first_usb_observation(
            record_bytes=response.first_usb_record_bytes,
            signature=response.first_usb_signature,
            fixture_public_key=acquisition_profile.fixture_public_key,
            expected_bindings=expected,
            verification_time_utc=verification_time_utc,
        )
        live = parse_nano3_k230_live_fingerprint(response.live_fingerprint_bytes)
    except (Nano3FixtureFirstUsbError, Nano3FixtureEraseBoundaryError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition response embedded evidence failed closed: {exc}"
        ) from exc
    fingerprint = observation.fingerprint
    if (
        not live.accepted
        or not live.read_only
        or live.persistent_media_mutated
        or live.schema != fingerprint.schema
        or live.model != fingerprint.model
        or live.profile_revision != fingerprint.profile_revision
        or live.verdict != fingerprint.verdict
        or live.accepted_revision != fingerprint.accepted_revision
        or live.fingerprint_sha256 != fingerprint.fingerprint_sha256
        or live.capacity != fingerprint.capacity
        or live.block_size != fingerprint.block_size
        or live.erase_size != fingerprint.erase_size
        or live.media_type != fingerprint.media_type
        or live.bytes_read != fingerprint.bytes_read
        or tuple((item.name, item.offset, item.size, item.sha256) for item in live.windows)
        != tuple((item.name, item.offset, item.size, item.sha256) for item in fingerprint.windows)
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition live fingerprint differs from the signed first-USB projection"
        )
    return first_usb_facts


def verify_nano3_fixture_k230_acquisition_response(
    *,
    record_bytes: bytes,
    signature: bytes,
    ticket_bytes: bytes,
    ticket_signature: bytes,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    verification_time_utc: int,
) -> tuple[Nano3FixtureK230AcquisitionResponse, Nano3FixtureFirstUsbObservationFacts]:
    ticket = _verify_ticket_authorization(
        ticket_bytes=ticket_bytes,
        ticket_signature=ticket_signature,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=verification_time_utc,
    )
    response = parse_nano3_fixture_k230_acquisition_response(record_bytes)
    if (
        response.ticket_sha256 != hashlib.sha256(ticket_bytes).hexdigest()
        or response.acquisition_profile_sha256
        != nano3_fixture_k230_acquisition_profile_sha256(acquisition_profile)
        or response.fixture_asset_id != endpoint_profile.fixture_asset_id
        or response.fixture_key_id != endpoint_profile.fixture_key_id
        or response.controller_firmware_sha256 != endpoint_profile.controller_firmware_sha256
        or response.session_id != ticket.session.session_id
        or response.host_challenge != ticket.session.host_challenge
        or response.global_consumption_receipt_sha256 != ticket.global_consumption_receipt_sha256
    ):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response does not exactly bind its ticket/profile"
        )
    now = _integer(verification_time_utc, "acquisition response verification time")
    if response.issued_at_utc < ticket.issued_at_utc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response predates its signed ticket"
        )
    if response.issued_at_utc > now + NANO3_FIXTURE_K230_ACQUISITION_MAX_FUTURE_SKEW_S:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition response is too far in the future"
        )
    outer_signature = _signature(signature, "acquisition fixture response signature")
    try:
        Ed25519PublicKey.from_public_bytes(endpoint_profile.fixture_public_key).verify(
            outer_signature,
            record_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition fixture response signature is invalid"
        ) from exc
    first_usb_facts = _join_first_usb_and_live_fingerprint(
        response=response,
        ticket=ticket,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=now,
    )
    return response, first_usb_facts


def _tls_file(value: str | Path, context: str, *, private: bool = False) -> Path:
    if not isinstance(value, (str, Path)):
        raise Nano3FixtureK230AcquisitionProtocolError(f"{context} must be an exact path")
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"{context} must be an absolute regular non-symlink file"
        )
    if private and os.name != "nt" and path.stat().st_mode & 0o077:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"{context} must not be accessible by group or other users"
        )
    return path


def _response_tls_spki_sha256(response: httpx.Response) -> str:
    stream = response.extensions.get("network_stream")
    get_extra_info = getattr(stream, "get_extra_info", None)
    if not callable(get_extra_info):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition HTTPS transport did not expose its TLS peer"
        )
    ssl_object = get_extra_info("ssl_object")
    getpeercert = getattr(ssl_object, "getpeercert", None)
    if not callable(getpeercert):
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition HTTPS transport did not expose its TLS certificate"
        )
    try:
        return nano3_fixture_mutation_tls_spki_sha256(getpeercert(binary_form=True))
    except Nano3FixtureMutationProtocolError as exc:
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition TLS peer certificate failed closed: {exc}"
        ) from exc


def build_nano3_fixture_k230_acquisition_https_transport(
    *,
    ca_bundle_path: str | Path,
    client_certificate_path: str | Path,
    client_private_key_path: str | Path,
) -> Nano3FixtureK230AcquisitionTransport:
    """Build the no-redirect TLS-1.3/mTLS acquisition client transport."""

    ca_path = _tls_file(ca_bundle_path, "acquisition CA bundle")
    certificate_path = _tls_file(
        client_certificate_path,
        "acquisition client certificate",
    )
    private_key_path = _tls_file(
        client_private_key_path,
        "acquisition client private key",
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
        raise Nano3FixtureK230AcquisitionProtocolError(
            f"acquisition mTLS material cannot be loaded: {exc}"
        ) from exc

    def transport(
        endpoint_url: str,
        ticket_bytes: bytes,
        ticket_signature: bytes,
        timeout_s: int,
    ) -> Nano3FixtureK230AcquisitionWireResponse:
        parsed = urlsplit(endpoint_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.path != NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH
        ):
            raise Nano3FixtureK230AcquisitionProtocolError(
                "acquisition endpoint must be the exact credential-free HTTPS path"
            )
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
            raise Nano3FixtureK230AcquisitionProtocolError(
                "acquisition endpoint must not be localhost or unspecified"
            )
        try:
            port = parsed.port
        except ValueError as exc:
            raise Nano3FixtureK230AcquisitionProtocolError(
                "acquisition endpoint port is invalid"
            ) from exc
        if port is not None and not 1 <= port <= 65535:
            raise Nano3FixtureK230AcquisitionProtocolError("acquisition endpoint port is invalid")
        try:
            parsed_ticket = parse_nano3_fixture_k230_acquisition_ticket(ticket_bytes)
        except Nano3FixtureK230SessionError as exc:
            raise Nano3FixtureK230AcquisitionProtocolError(
                f"acquisition HTTPS ticket failed closed: {exc}"
            ) from exc
        if canonical_nano3_fixture_k230_acquisition_ticket_bytes(parsed_ticket) != ticket_bytes:
            raise Nano3FixtureK230AcquisitionProtocolError(
                "acquisition HTTPS ticket is not canonical"
            )
        request_signature = _signature(
            ticket_signature,
            "acquisition HTTPS requester signature",
        )
        timeout = _integer(timeout_s, "acquisition HTTPS timeout")
        headers = {
            "Accept": NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE,
            "Accept-Encoding": "identity",
            "Content-Type": NANO3_FIXTURE_K230_ACQUISITION_REQUEST_MEDIA_TYPE,
            NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER: base64.b64encode(
                request_signature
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
                    content=ticket_bytes,
                    headers=headers,
                ) as response:
                    if response.status_code != 200:
                        raise Nano3FixtureK230AcquisitionProtocolError(
                            "acquisition HTTPS endpoint returned unsigned/nonterminal "
                            f"HTTP status {response.status_code}"
                        )
                    content_type = response.headers.get("Content-Type", "").split(";", 1)[0]
                    if content_type != NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE:
                        raise Nano3FixtureK230AcquisitionProtocolError(
                            "acquisition HTTPS response has the wrong media type"
                        )
                    if response.headers.get("Content-Encoding", "identity").lower() != ("identity"):
                        raise Nano3FixtureK230AcquisitionProtocolError(
                            "acquisition HTTPS response compression is forbidden"
                        )
                    peer_spki = _response_tls_spki_sha256(response)
                    chunks = []
                    total = 0
                    for chunk in response.iter_raw():
                        total += len(chunk)
                        if total > NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES:
                            raise Nano3FixtureK230AcquisitionProtocolError(
                                "acquisition HTTPS response exceeds its fixed byte bound"
                            )
                        chunks.append(chunk)
                    response_bytes = b"".join(chunks)
                    if not response_bytes:
                        raise Nano3FixtureK230AcquisitionProtocolError(
                            "acquisition HTTPS response body is empty"
                        )
                    encoded_signature = response.headers.get(
                        NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SIGNATURE_HEADER
                    )
                    if encoded_signature is None:
                        raise Nano3FixtureK230AcquisitionProtocolError(
                            "acquisition HTTPS response signature header is absent"
                        )
                    try:
                        response_signature = base64.b64decode(
                            encoded_signature,
                            validate=True,
                        )
                    except (TypeError, ValueError) as exc:
                        raise Nano3FixtureK230AcquisitionProtocolError(
                            "acquisition HTTPS response signature header is invalid base64"
                        ) from exc
                    _signature(
                        response_signature,
                        "acquisition HTTPS fixture response signature",
                    )
        except Nano3FixtureK230AcquisitionProtocolError:
            raise
        except httpx.HTTPError as exc:
            raise Nano3FixtureK230AcquisitionProtocolError(
                f"acquisition HTTPS request failed closed: {exc}"
            ) from exc
        return Nano3FixtureK230AcquisitionWireResponse(
            record_bytes=response_bytes,
            signature=response_signature,
            peer_tls_spki_sha256=peer_spki,
        )

    return transport


def submit_nano3_fixture_k230_acquisition(
    *,
    ticket_bytes: bytes,
    ticket_signature: bytes,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    verification_time_utc: int,
    transport: Nano3FixtureK230AcquisitionTransport,
) -> Nano3FixtureK230AcquisitionSubmission:
    """Submit one signed ticket and return verified evidence, never a USB handle."""

    if not callable(transport):
        raise Nano3FixtureK230AcquisitionProtocolError("acquisition transport is required")
    ticket = _verify_ticket_authorization(
        ticket_bytes=ticket_bytes,
        ticket_signature=ticket_signature,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=verification_time_utc,
    )
    wire = transport(
        nano3_fixture_k230_acquisition_endpoint_url(endpoint_profile),
        ticket_bytes,
        ticket_signature,
        NANO3_FIXTURE_K230_ACQUISITION_TRANSPORT_TIMEOUT_S,
    )
    if type(wire) is not Nano3FixtureK230AcquisitionWireResponse:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition transport returned the wrong immutable response type"
        )
    peer_spki = _sha256(
        wire.peer_tls_spki_sha256,
        "acquisition TLS peer SPKI SHA-256",
    )
    if peer_spki != endpoint_profile.tls_server_spki_sha256:
        raise Nano3FixtureK230AcquisitionProtocolError(
            "acquisition TLS peer SPKI differs from the endpoint pin"
        )
    response, first_usb_facts = verify_nano3_fixture_k230_acquisition_response(
        record_bytes=wire.record_bytes,
        signature=wire.signature,
        ticket_bytes=ticket_bytes,
        ticket_signature=ticket_signature,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
        verification_time_utc=verification_time_utc,
    )
    return Nano3FixtureK230AcquisitionSubmission(
        ticket=ticket,
        response=response,
        first_usb_facts=first_usb_facts,
        ticket_sha256=hashlib.sha256(ticket_bytes).hexdigest(),
        response_sha256=hashlib.sha256(wire.record_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(endpoint_profile.fixture_public_key).hexdigest(),
        tls_server_spki_sha256=peer_spki,
    )


__all__ = [
    "NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH",
    "NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SCHEMA",
    "NANO3_FIXTURE_K230_ACQUISITION_REQUEST_MEDIA_TYPE",
    "NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE",
    "NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER",
    "NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SIGNATURE_HEADER",
    "NANO3_FIXTURE_K230_ACQUISITION_TRANSPORT_TIMEOUT_S",
    "NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES",
    "Nano3FixtureK230AcquisitionProtocolError",
    "Nano3FixtureK230AcquisitionResponse",
    "Nano3FixtureK230AcquisitionEnvelope",
    "Nano3FixtureK230AcquisitionWireResponse",
    "Nano3FixtureK230AcquisitionSubmission",
    "Nano3FixtureK230AcquisitionSigner",
    "Nano3FixtureK230AcquisitionTransport",
    "nano3_fixture_k230_acquisition_endpoint_url",
    "verify_nano3_fixture_k230_acquisition_ticket",
    "canonical_nano3_fixture_k230_acquisition_response_bytes",
    "parse_nano3_fixture_k230_acquisition_response",
    "build_nano3_fixture_k230_acquisition_response",
    "verify_nano3_fixture_k230_acquisition_response",
    "build_nano3_fixture_k230_acquisition_https_transport",
    "submit_nano3_fixture_k230_acquisition",
]
