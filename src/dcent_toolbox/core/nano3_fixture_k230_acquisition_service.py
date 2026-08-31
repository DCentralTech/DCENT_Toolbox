# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Authenticated fixture-side HTTP route for one Nano 3 K230 acquisition.

The route is deliberately separate from host runtime and CLI code.  It admits
the exact mTLS peer and canonical requester-signed acquisition ticket before
calling the one-shot fixture acquirer, then returns only a fixture-signed
evidence envelope.  Its composite router can share the existing fixture HTTPS
listener with the mutation service without weakening either route's framing.

Importing or testing this module does not bind a listener, contact USB, prove a
controller deployment, or grant host contact or mutation authority.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import threading
import uuid
from dataclasses import dataclass, field
from http.server import HTTPServer
from typing import Callable, Mapping, Tuple

from dcent_toolbox.core.nano3_fixture_k230_acquisition_protocol import (
    NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH,
    NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES,
    NANO3_FIXTURE_K230_ACQUISITION_REQUEST_MEDIA_TYPE,
    NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER,
    NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE,
    NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SIGNATURE_HEADER,
    Nano3FixtureK230AcquisitionEnvelope,
    Nano3FixtureK230AcquisitionProtocolError,
    build_nano3_fixture_k230_acquisition_response,
    nano3_fixture_k230_acquisition_endpoint_url,
    parse_nano3_fixture_k230_acquisition_response,
    verify_nano3_fixture_k230_acquisition_response,
    verify_nano3_fixture_k230_acquisition_ticket,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_journal import (
    Nano3FixtureK230AcquisitionJournal,
    Nano3FixtureK230AcquisitionJournalError,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES,
    Nano3FixtureK230AcquiredSession,
    Nano3FixtureK230SessionAcquirer,
    Nano3FixtureK230SessionError,
    nano3_fixture_k230_acquisition_profile_sha256,
    parse_nano3_fixture_k230_acquisition_ticket,
)
from dcent_toolbox.core.nano3_fixture_k230_session_recovery import (
    NANO3_FIXTURE_K230_COMPLETED_RECOVERY_SCHEMA,
    Nano3FixtureK230RecoveredCompletedSession,
)
from dcent_toolbox.core.nano3_fixture_k230_protected_journal import (
    Nano3FixtureK230ProtectedAcquisitionJournal,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_ENDPOINT_PATH,
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_tls_spki_sha256,
)
from dcent_toolbox.core.nano3_fixture_service import (
    NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES,
    Nano3FixtureHttpRequest,
    Nano3FixtureHttpTerminalResponse,
    Nano3FixtureHttpsServerProfile,
    Nano3FixtureMutationService,
    Nano3FixtureServiceError,
    _Nano3FixtureHttpServer,
    _Nano3FixtureHttpServerV6,
    _Nano3FixtureRequestHandler,
    _validate_server_profile,
    build_nano3_fixture_server_tls_context,
)


NANO3_FIXTURE_K230_ACQUISITION_SERVICE_SCHEMA = "dcent.nano3.fixture-k230-acquisition-service.v1"

_SIGNATURE_HEADER = NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER.lower()
_ALLOWED_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "connection",
        "content-length",
        "content-type",
        "host",
        _SIGNATURE_HEADER,
        "user-agent",
    }
)
_REQUIRED_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "content-length",
        "content-type",
        "host",
        _SIGNATURE_HEADER,
    }
)
_HEADER_NAME_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~")
_MAX_CLOCK_VALUE = 0x7FFF_FFFF_FFFF_FFFF


Nano3FixtureK230ResponseIdFactory = Callable[[], str]


@dataclass(frozen=True)
class Nano3FixtureHttpAcquisitionResponse:
    status_code: int
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    envelope: Nano3FixtureK230AcquisitionEnvelope
    peer_tls_client_spki_sha256: str
    physical_fixture_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    rollback_protected_state_proven: bool = field(default=False, init=False)
    exclusive_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


@dataclass(frozen=True)
class _PendingAcquisition:
    ticket_bytes: bytes
    ticket_signature: bytes
    response_id: str
    acquired: Nano3FixtureK230AcquiredSession


def _header_mapping(
    headers: Tuple[Tuple[str, str], ...],
) -> Mapping[str, str]:
    if type(headers) is not tuple:
        raise Nano3FixtureServiceError("fixture acquisition HTTP headers must be an exact tuple")
    result: dict[str, str] = {}
    total = 0
    for index, pair in enumerate(headers):
        if (
            type(pair) is not tuple
            or len(pair) != 2
            or type(pair[0]) is not str
            or type(pair[1]) is not str
        ):
            raise Nano3FixtureServiceError(
                f"fixture acquisition HTTP header {index} is not an exact string pair"
            )
        name, value = pair
        lowered = name.lower()
        if (
            not name
            or name != name.strip()
            or any(character not in _HEADER_NAME_CHARACTERS for character in lowered)
        ):
            raise Nano3FixtureServiceError("fixture acquisition HTTP header name is invalid")
        if lowered in result:
            raise Nano3FixtureServiceError(
                "duplicate fixture acquisition HTTP headers are forbidden"
            )
        if lowered not in _ALLOWED_REQUEST_HEADERS:
            raise Nano3FixtureServiceError("unknown fixture acquisition HTTP headers are forbidden")
        if (
            value != value.strip()
            or not value
            or any(ord(character) < 0x20 or ord(character) > 0x7E for character in value)
        ):
            raise Nano3FixtureServiceError("fixture acquisition HTTP header value is invalid")
        total += len(name.encode("ascii")) + len(value.encode("ascii")) + 4
        if total > NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES:
            raise Nano3FixtureServiceError(
                "fixture acquisition HTTP headers exceed their fixed byte bound",
                http_status=431,
            )
        result[lowered] = value
    if not _REQUIRED_REQUEST_HEADERS.issubset(result):
        raise Nano3FixtureServiceError(
            "fixture acquisition HTTP request is missing a mandatory header"
        )
    return result


def _body_length(
    *,
    method: object,
    target: object,
    headers: Tuple[Tuple[str, str], ...],
    authority: str,
) -> int:
    if method != "POST":
        raise Nano3FixtureServiceError(
            "fixture acquisition service accepts POST only",
            http_status=405,
        )
    if target != NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH:
        raise Nano3FixtureServiceError(
            "fixture request target differs from the exact acquisition endpoint",
            http_status=404,
        )
    parsed = _header_mapping(headers)
    if parsed["host"].lower() != authority:
        raise Nano3FixtureServiceError("fixture acquisition HTTP Host differs from the endpoint")
    if parsed["accept"] != NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE:
        raise Nano3FixtureServiceError(
            "fixture acquisition HTTP Accept is invalid",
            http_status=406,
        )
    if parsed["accept-encoding"].lower() != "identity":
        raise Nano3FixtureServiceError(
            "fixture acquisition HTTP compression is forbidden",
            http_status=406,
        )
    if parsed["content-type"] != NANO3_FIXTURE_K230_ACQUISITION_REQUEST_MEDIA_TYPE:
        raise Nano3FixtureServiceError(
            "fixture acquisition HTTP request media type is invalid",
            http_status=415,
        )
    raw_length = parsed["content-length"]
    if (
        not raw_length.isascii()
        or not raw_length.isdecimal()
        or (len(raw_length) > 1 and raw_length.startswith("0"))
    ):
        raise Nano3FixtureServiceError("fixture acquisition Content-Length is not canonical")
    length = int(raw_length)
    if not 0 < length <= NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES:
        raise Nano3FixtureServiceError(
            "fixture acquisition request body exceeds its fixed byte bound",
            http_status=413,
        )
    return length


def _request_signature(headers: Tuple[Tuple[str, str], ...]) -> bytes:
    encoded = _header_mapping(headers)[_SIGNATURE_HEADER]
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            "fixture acquisition requester signature header is invalid base64"
        ) from exc
    if base64.b64encode(signature).decode("ascii") != encoded or len(signature) != 64:
        raise Nano3FixtureServiceError(
            "fixture acquisition requester signature header is not canonical 64-byte base64"
        )
    return signature


def _response_id(factory: Nano3FixtureK230ResponseIdFactory) -> str:
    try:
        value = factory()
        parsed = uuid.UUID(value)
    except Exception as exc:
        raise Nano3FixtureServiceError(
            f"fixture acquisition response ID factory failed: {exc}",
            http_status=503,
        ) from exc
    if type(value) is not str or parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureServiceError(
            "fixture acquisition response ID factory returned a noncanonical UUID",
            http_status=503,
        )
    return value


class Nano3FixtureK230AcquisitionService:
    """Exact HTTP adapter around one pinned one-shot K230 session acquirer."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureHttpsServerProfile,
        acquirer: Nano3FixtureK230SessionAcquirer,
        journal: Nano3FixtureK230AcquisitionJournal,
        loader: bytes,
        response_id_factory: Nano3FixtureK230ResponseIdFactory,
    ):
        self._profile = _validate_server_profile(profile)
        self._https_profile = profile
        if type(acquirer) is not Nano3FixtureK230SessionAcquirer:
            raise Nano3FixtureServiceError("exact Nano 3 K230 session acquirer is required")
        if type(journal) not in {
            Nano3FixtureK230AcquisitionJournal,
            Nano3FixtureK230ProtectedAcquisitionJournal,
        }:
            raise Nano3FixtureServiceError("exact Nano 3 K230 acquisition journal is required")
        if type(loader) is not bytes or not loader:
            raise Nano3FixtureServiceError(
                "fixture acquisition loader must be nonempty immutable bytes"
            )
        if hashlib.sha256(loader).hexdigest() != acquirer.profile.loader_sha256:
            raise Nano3FixtureServiceError(
                "fixture acquisition loader differs from the acquisition profile"
            )
        if not callable(response_id_factory):
            raise Nano3FixtureServiceError("fixture acquisition response ID factory is required")
        endpoint = self._profile.endpoint_profile
        acquisition = acquirer.profile
        try:
            nano3_fixture_k230_acquisition_endpoint_url(endpoint)
            nano3_fixture_k230_acquisition_profile_sha256(acquisition)
        except (
            Nano3FixtureK230AcquisitionProtocolError,
            Nano3FixtureK230SessionError,
        ) as exc:
            raise Nano3FixtureServiceError(
                f"fixture acquisition deployment profile failed closed: {exc}"
            ) from exc
        if (
            acquisition.fixture.fixture_id != endpoint.fixture_asset_id
            or acquisition.fixture.fixture_key_id != endpoint.fixture_key_id
            or acquisition.fixture.controller_firmware_sha256 != endpoint.controller_firmware_sha256
            or acquisition.fixture_public_key != endpoint.fixture_public_key
        ):
            raise Nano3FixtureServiceError(
                "fixture acquisition and HTTPS deployment identities differ"
            )
        if (
            journal.fixture_asset_id != endpoint.fixture_asset_id
            or journal.controller_firmware_sha256 != endpoint.controller_firmware_sha256
            or journal.acquisition_profile_sha256
            != nano3_fixture_k230_acquisition_profile_sha256(acquisition)
        ):
            raise Nano3FixtureServiceError(
                "fixture acquisition journal differs from the deployment identity"
            )
        try:
            journal_ready = journal.ready
        except Nano3FixtureK230AcquisitionJournalError as exc:
            raise Nano3FixtureServiceError(
                f"fixture acquisition journal failed closed: {exc}"
            ) from exc
        if not journal_ready:
            raise Nano3FixtureServiceError(
                "fixture acquisition journal requires manual crash/session audit"
            )
        self._acquirer = acquirer
        self._journal = journal
        self._loader = loader
        self._response_id_factory = response_id_factory
        self._lock = threading.Lock()
        self._pending: _PendingAcquisition | None = None
        self._completed: Nano3FixtureK230AcquisitionEnvelope | None = None
        self._completed_ticket_bytes: bytes | None = None
        self._completed_ticket_signature: bytes | None = None

    @classmethod
    def from_recovered_completed(
        cls,
        *,
        profile: Nano3FixtureHttpsServerProfile,
        recovered: Nano3FixtureK230RecoveredCompletedSession,
    ) -> "Nano3FixtureK230AcquisitionService":
        """Build a replay-only route after qualified held-session recovery."""

        validated = _validate_server_profile(profile)
        if type(recovered) is not Nano3FixtureK230RecoveredCompletedSession:
            raise Nano3FixtureServiceError("exact recovered completed K230 session is required")
        if (
            recovered.schema != NANO3_FIXTURE_K230_COMPLETED_RECOVERY_SCHEMA
            or not recovered.session_registered
            or not recovered.completed_response_replay_only
            or recovered.host_usb_transport is not None
        ):
            raise Nano3FixtureServiceError(
                "recovered completed K230 session has invalid exact posture"
            )
        endpoint = validated.endpoint_profile
        acquisition = recovered.acquisition_profile
        try:
            nano3_fixture_k230_acquisition_endpoint_url(endpoint)
            ticket = parse_nano3_fixture_k230_acquisition_ticket(recovered.ticket_bytes)
            parsed, _first_usb = verify_nano3_fixture_k230_acquisition_response(
                record_bytes=recovered.envelope.record_bytes,
                signature=recovered.envelope.signature,
                ticket_bytes=recovered.ticket_bytes,
                ticket_signature=recovered.ticket_signature,
                endpoint_profile=endpoint,
                acquisition_profile=acquisition,
                verification_time_utc=recovered.envelope.response.issued_at_utc,
            )
        except (
            Nano3FixtureK230AcquisitionProtocolError,
            Nano3FixtureK230SessionError,
        ) as exc:
            raise Nano3FixtureServiceError(
                f"recovered acquisition service evidence failed closed: {exc}"
            ) from exc
        if (
            parsed != recovered.envelope.response
            or ticket != recovered.ticket
            or recovered.ticket.requester_key_id != endpoint.requester_key_id
            or acquisition.fixture.fixture_id != endpoint.fixture_asset_id
            or acquisition.fixture.fixture_key_id != endpoint.fixture_key_id
            or acquisition.fixture.controller_firmware_sha256 != endpoint.controller_firmware_sha256
            or acquisition.fixture_public_key != endpoint.fixture_public_key
            or recovered.recovery_fingerprint_bytes
            != recovered.envelope.response.live_fingerprint_bytes
            or recovered.held_session_facts.session_id != recovered.ticket.session.session_id
            or recovered.held_session_facts.host_challenge
            != recovered.ticket.session.host_challenge
            or recovered.held_session_facts.first_usb_observation_sha256
            != hashlib.sha256(recovered.envelope.response.first_usb_record_bytes).hexdigest()
            or recovered.held_session_facts.live_fingerprint_sha256
            != hashlib.sha256(recovered.envelope.response.live_fingerprint_bytes).hexdigest()
        ):
            raise Nano3FixtureServiceError(
                "recovered acquisition and HTTPS deployment identities differ"
            )
        instance = cls.__new__(cls)
        instance._profile = validated
        instance._https_profile = profile
        instance._acquirer = None
        instance._journal = None
        instance._loader = b""
        instance._response_id_factory = None
        instance._lock = threading.Lock()
        instance._pending = None
        instance._completed = recovered.envelope
        instance._completed_ticket_bytes = recovered.ticket_bytes
        instance._completed_ticket_signature = recovered.ticket_signature
        return instance

    @property
    def https_profile(self) -> Nano3FixtureHttpsServerProfile:
        return self._https_profile

    @property
    def profile(self) -> Nano3FixtureMutationEndpointProfile:
        return self._profile.endpoint_profile

    @property
    def listen_address(self) -> Tuple[str, int]:
        return (str(self._profile.listen_ip), self._profile.listen_port)

    @property
    def connection_timeout_seconds(self) -> int:
        return self._profile.connection_timeout_seconds

    @property
    def completed(self) -> bool:
        with self._lock:
            return self._completed is not None

    def _clock(self) -> int:
        if self._acquirer is None:
            raise Nano3FixtureServiceError(
                "replay-only acquisition service has no acquisition clock",
                http_status=503,
            )
        try:
            value = self._acquirer.clock()
        except Exception as exc:
            raise Nano3FixtureServiceError(
                f"fixture acquisition clock failed: {exc}",
                http_status=503,
            ) from exc
        if type(value) is not int or not 1 <= value <= _MAX_CLOCK_VALUE:
            raise Nano3FixtureServiceError(
                "fixture acquisition clock returned an invalid timestamp",
                http_status=503,
            )
        return value

    def expected_body_bytes(
        self,
        *,
        method: object,
        target: object,
        headers: Tuple[Tuple[str, str], ...],
    ) -> int:
        return _body_length(
            method=method,
            target=target,
            headers=headers,
            authority=self._profile.endpoint_authority,
        )

    def _http_response(
        self,
        envelope: Nano3FixtureK230AcquisitionEnvelope,
        peer_spki: str,
    ) -> Nano3FixtureHttpAcquisitionResponse:
        if (
            type(envelope) is not Nano3FixtureK230AcquisitionEnvelope
            or type(envelope.record_bytes) is not bytes
            or not 0
            < len(envelope.record_bytes)
            <= NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES
            or type(envelope.signature) is not bytes
            or len(envelope.signature) != 64
        ):
            raise Nano3FixtureServiceError(
                "fixture acquisition returned malformed response bytes",
                http_status=503,
            )
        headers = (
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("Content-Type", NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE),
            ("Content-Encoding", "identity"),
            ("Content-Length", str(len(envelope.record_bytes))),
            (
                NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SIGNATURE_HEADER,
                base64.b64encode(envelope.signature).decode("ascii"),
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Connection", "close"),
        )
        return Nano3FixtureHttpAcquisitionResponse(
            status_code=200,
            headers=headers,
            body=envelope.record_bytes,
            envelope=envelope,
            peer_tls_client_spki_sha256=peer_spki,
        )

    def _resume_completed(
        self,
        pending: _PendingAcquisition,
    ) -> Nano3FixtureK230AcquisitionEnvelope:
        """Recover the exact durable response after a post-commit failure."""

        try:
            completed = self._journal.load_completed()
            projected = parse_nano3_fixture_k230_acquisition_response(
                completed.response_record_bytes
            )
            response, _first_usb = verify_nano3_fixture_k230_acquisition_response(
                record_bytes=completed.response_record_bytes,
                signature=completed.response_signature,
                ticket_bytes=completed.ticket_bytes,
                ticket_signature=completed.ticket_signature,
                endpoint_profile=self._profile.endpoint_profile,
                acquisition_profile=self._acquirer.profile,
                verification_time_utc=projected.issued_at_utc,
            )
        except (
            Nano3FixtureK230AcquisitionJournalError,
            Nano3FixtureK230AcquisitionProtocolError,
        ) as exc:
            raise Nano3FixtureServiceError(
                f"fixture completed acquisition recovery failed closed: {exc}",
                http_status=503,
            ) from exc
        acquired = pending.acquired
        if (
            response != projected
            or completed.ticket_bytes != pending.ticket_bytes
            or completed.ticket_signature != pending.ticket_signature
            or response.response_id != pending.response_id
            or response.first_usb_record_bytes != acquired.first_usb_record_bytes
            or response.first_usb_signature != acquired.first_usb_signature
            or response.live_fingerprint_bytes != acquired.live_fingerprint_bytes
        ):
            raise Nano3FixtureServiceError(
                "fixture completed response differs from its pending acquisition",
                http_status=503,
            )
        return Nano3FixtureK230AcquisitionEnvelope(
            record_bytes=completed.response_record_bytes,
            signature=completed.response_signature,
            response=response,
        )

    def handle(self, request: Nano3FixtureHttpRequest) -> Nano3FixtureHttpAcquisitionResponse:
        if type(request) is not Nano3FixtureHttpRequest:
            raise Nano3FixtureServiceError("exact fixture acquisition HTTP request is required")
        expected_length = self.expected_body_bytes(
            method=request.method,
            target=request.target,
            headers=request.headers,
        )
        if type(request.body) is not bytes or len(request.body) != expected_length:
            raise Nano3FixtureServiceError(
                "fixture acquisition body differs from its exact Content-Length"
            )
        if type(request.peer_certificate_der) is not bytes:
            raise Nano3FixtureServiceError(
                "fixture TLS client certificate must be immutable DER bytes",
                http_status=403,
            )
        try:
            peer_spki = nano3_fixture_mutation_tls_spki_sha256(request.peer_certificate_der)
        except Nano3FixtureMutationProtocolError as exc:
            raise Nano3FixtureServiceError(
                f"fixture TLS client certificate failed closed: {exc}",
                http_status=403,
            ) from exc
        if peer_spki != self._profile.requester_tls_client_spki_sha256:
            raise Nano3FixtureServiceError(
                "fixture TLS client SPKI differs from the pinned requester",
                http_status=403,
            )
        ticket_signature = _request_signature(request.headers)

        with self._lock:
            pending = self._pending
            if self._completed is not None:
                if (
                    self._completed_ticket_bytes != request.body
                    or self._completed_ticket_signature != ticket_signature
                ):
                    raise Nano3FixtureServiceError(
                        "fixture acquisition slot was consumed by another request",
                        http_status=409,
                    )
                return self._http_response(self._completed, peer_spki)
            if pending is not None and (
                pending.ticket_bytes != request.body or pending.ticket_signature != ticket_signature
            ):
                raise Nano3FixtureServiceError(
                    "fixture acquisition slot is held by another request",
                    http_status=409,
                )

            if pending is None:
                verification_time = self._clock()
                try:
                    ticket = verify_nano3_fixture_k230_acquisition_ticket(
                        ticket_bytes=request.body,
                        ticket_signature=ticket_signature,
                        endpoint_profile=self._profile.endpoint_profile,
                        acquisition_profile=self._acquirer.profile,
                        verification_time_utc=verification_time,
                    )
                except Nano3FixtureK230AcquisitionProtocolError as exc:
                    raise Nano3FixtureServiceError(
                        f"fixture acquisition authorization failed closed: {exc}",
                        http_status=403,
                    ) from exc
                response_id = _response_id(self._response_id_factory)
                try:
                    self._journal.claim(
                        ticket_bytes=request.body,
                        ticket_signature=ticket_signature,
                        response_id=response_id,
                    )
                except Nano3FixtureK230AcquisitionJournalError as exc:
                    raise Nano3FixtureServiceError(
                        f"fixture acquisition journal claim failed closed: {exc}",
                        http_status=503,
                    ) from exc
                try:
                    acquired = self._acquirer.acquire(
                        ticket=ticket,
                        ticket_signature=ticket_signature,
                        loader=self._loader,
                    )
                except Nano3FixtureK230SessionError as exc:
                    raise Nano3FixtureServiceError(
                        f"fixture K230 acquisition failed closed: {exc}",
                        http_status=409,
                    ) from exc
                except Exception as exc:
                    raise Nano3FixtureServiceError(
                        f"fixture K230 acquisition did not terminate: {exc}",
                        http_status=503,
                    ) from exc
                pending = _PendingAcquisition(
                    ticket_bytes=request.body,
                    ticket_signature=ticket_signature,
                    response_id=response_id,
                    acquired=acquired,
                )
                self._pending = pending

            try:
                journal_status = self._journal.snapshot.status
                if journal_status == "authorized":
                    self._journal.mark_acquired(pending.acquired)
                elif journal_status == "completed":
                    envelope = self._resume_completed(pending)
                    self._completed = envelope
                    self._completed_ticket_bytes = pending.ticket_bytes
                    self._completed_ticket_signature = pending.ticket_signature
                    return self._http_response(envelope, peer_spki)
                elif journal_status != "acquired":
                    raise Nano3FixtureK230AcquisitionJournalError(
                        "acquisition journal is not at the response boundary"
                    )
            except Nano3FixtureK230AcquisitionJournalError as exc:
                raise Nano3FixtureServiceError(
                    f"fixture acquired-evidence journal failed closed: {exc}",
                    http_status=503,
                ) from exc

            issued_at = self._clock()
            try:
                envelope = build_nano3_fixture_k230_acquisition_response(
                    response_id=pending.response_id,
                    ticket_bytes=pending.ticket_bytes,
                    ticket_signature=pending.ticket_signature,
                    acquired=pending.acquired,
                    endpoint_profile=self._profile.endpoint_profile,
                    acquisition_profile=self._acquirer.profile,
                    issued_at_utc=issued_at,
                    signer=self._acquirer.signer,
                )
            except Nano3FixtureK230AcquisitionProtocolError as exc:
                raise Nano3FixtureServiceError(
                    f"fixture acquisition response failed closed: {exc}",
                    http_status=503,
                ) from exc
            try:
                self._journal.complete(envelope)
            except Nano3FixtureK230AcquisitionJournalError as exc:
                raise Nano3FixtureServiceError(
                    f"fixture acquisition completion journal failed closed: {exc}",
                    http_status=503,
                ) from exc
            self._completed = envelope
            self._completed_ticket_bytes = pending.ticket_bytes
            self._completed_ticket_signature = pending.ticket_signature
            return self._http_response(envelope, peer_spki)


class Nano3FixtureCompositeService:
    """Route exact mutation and acquisition paths over one HTTPS identity."""

    def __init__(
        self,
        *,
        mutation_service: Nano3FixtureMutationService,
        acquisition_service: Nano3FixtureK230AcquisitionService,
    ):
        if type(mutation_service) is not Nano3FixtureMutationService:
            raise Nano3FixtureServiceError("exact Nano 3 mutation service is required")
        if type(acquisition_service) is not Nano3FixtureK230AcquisitionService:
            raise Nano3FixtureServiceError("exact Nano 3 K230 acquisition service is required")
        if (
            mutation_service.profile != acquisition_service.profile
            or mutation_service.listen_address != acquisition_service.listen_address
            or mutation_service.connection_timeout_seconds
            != acquisition_service.connection_timeout_seconds
        ):
            raise Nano3FixtureServiceError(
                "fixture mutation and acquisition service deployments differ"
            )
        self._mutation = mutation_service
        self._acquisition = acquisition_service

    @property
    def https_profile(self) -> Nano3FixtureHttpsServerProfile:
        return self._acquisition.https_profile

    @property
    def profile(self) -> Nano3FixtureMutationEndpointProfile:
        return self._mutation.profile

    @property
    def listen_address(self) -> Tuple[str, int]:
        return self._mutation.listen_address

    @property
    def connection_timeout_seconds(self) -> int:
        return self._mutation.connection_timeout_seconds

    def expected_body_bytes(
        self,
        *,
        method: object,
        target: object,
        headers: Tuple[Tuple[str, str], ...],
    ) -> int:
        if target == NANO3_FIXTURE_MUTATION_ENDPOINT_PATH:
            return self._mutation.expected_body_bytes(
                method=method,
                target=target,
                headers=headers,
            )
        if target == NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH:
            return self._acquisition.expected_body_bytes(
                method=method,
                target=target,
                headers=headers,
            )
        raise Nano3FixtureServiceError(
            "fixture request target is not an exact configured route",
            http_status=404,
        )

    def handle(
        self, request: Nano3FixtureHttpRequest
    ) -> Nano3FixtureHttpTerminalResponse | Nano3FixtureHttpAcquisitionResponse:
        if type(request) is not Nano3FixtureHttpRequest:
            raise Nano3FixtureServiceError("exact fixture HTTP request is required")
        if request.target == NANO3_FIXTURE_MUTATION_ENDPOINT_PATH:
            return self._mutation.handle(request)
        if request.target == NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH:
            return self._acquisition.handle(request)
        raise Nano3FixtureServiceError(
            "fixture request target is not an exact configured route",
            http_status=404,
        )


def build_nano3_fixture_composite_https_server(
    *,
    profile: Nano3FixtureHttpsServerProfile,
    service: Nano3FixtureCompositeService,
) -> HTTPServer:
    """Bind the exact two-route fixture service; caller owns shutdown/close."""

    if type(service) is not Nano3FixtureCompositeService:
        raise Nano3FixtureServiceError("exact Nano 3 composite fixture service is required")
    if type(profile) is not Nano3FixtureHttpsServerProfile:
        raise Nano3FixtureServiceError("exact fixture HTTPS profile is required")
    if profile != service.https_profile:
        raise Nano3FixtureServiceError(
            "fixture composite listener profile differs from its services"
        )
    context = build_nano3_fixture_server_tls_context(profile)
    address = ipaddress.ip_address(service.listen_address[0])
    server_type = (
        _Nano3FixtureHttpServerV6
        if isinstance(address, ipaddress.IPv6Address)
        else _Nano3FixtureHttpServer
    )
    server = server_type(
        service.listen_address,
        _Nano3FixtureRequestHandler,
        bind_and_activate=False,
    )
    server.fixture_service = service  # type: ignore[assignment]
    try:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.server_bind()
        server.server_activate()
    except Exception:
        server.server_close()
        raise
    return server


def serve_nano3_fixture_composite_https_forever(
    *,
    profile: Nano3FixtureHttpsServerProfile,
    service: Nano3FixtureCompositeService,
) -> None:
    """Run the exact two-route fixture endpoint until externally stopped."""

    server = build_nano3_fixture_composite_https_server(
        profile=profile,
        service=service,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


__all__ = [
    "NANO3_FIXTURE_K230_ACQUISITION_SERVICE_SCHEMA",
    "Nano3FixtureK230ResponseIdFactory",
    "Nano3FixtureHttpAcquisitionResponse",
    "Nano3FixtureK230AcquisitionService",
    "Nano3FixtureCompositeService",
    "build_nano3_fixture_composite_https_server",
    "serve_nano3_fixture_composite_https_forever",
]
