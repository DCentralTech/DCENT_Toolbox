# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Independent HTTPS authority for Nano 3 acquisition checkpoints.

The service authenticates exact mTLS/controller-signed requests, journals a
fully signed prepared transition before the injected counter advances, and
requires separately signed durable external-audit acknowledgements around
every state transition.  It commits or reconciles only the exact adjacent
result.  It has no miner, USB, loader, NAND, or mutation integration.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import ssl
import stat
import threading
from dataclasses import dataclass, field
from http.server import HTTPServer
from pathlib import Path
from typing import Callable, Mapping, Tuple
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230ControllerDeploymentEnvelope,
    Nano3FixtureK230DeploymentProfileError,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH,
    verify_nano3_fixture_k230_controller_deployment_envelope,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware import (
    Nano3FixtureK230MonotonicAuthorityHardware,
    Nano3FixtureK230MonotonicAuthorityHardwareError,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_journal import (
    Nano3FixtureK230MonotonicAuthorityAuditJournalError,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_runtime import (
    Nano3FixtureK230MonotonicAuthorityAuditRuntime,
    Nano3FixtureK230MonotonicAuthorityAuditRuntimeError,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_journal import (
    Nano3FixtureK230MonotonicAuthorityJournal,
    Nano3FixtureK230MonotonicAuthorityJournalError,
    Nano3FixtureK230MonotonicAuthorityJournalTransition,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE,
    NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER,
    NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE,
    NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SIGNATURE_HEADER,
    Nano3FixtureK230MonotonicProtocolError,
    build_nano3_fixture_k230_monotonic_authority_response,
    parse_nano3_fixture_k230_monotonic_request,
    verify_nano3_fixture_k230_monotonic_request,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_profile import (
    Nano3FixtureK230AcquisitionProfile,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_tls_spki_sha256,
)
from dcent_toolbox.core.nano3_fixture_service import (
    NANO3_FIXTURE_SERVICE_ALPN,
    NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES,
    Nano3FixtureHttpRequest,
    Nano3FixtureServiceError,
    _Nano3FixtureHttpServer,
    _Nano3FixtureHttpServerV6,
    _Nano3FixtureRequestHandler,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-service.v2"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONNECTION_TIMEOUT_S = 10

_SIGNATURE_HEADER = NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER.lower()
_ALLOWED_HEADERS = frozenset(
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
_REQUIRED_HEADERS = frozenset(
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
_MAX_CLOCK = 0x7FFF_FFFF_FFFF_FFFF


Nano3FixtureK230MonotonicAuthorityClock = Callable[[], int]


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityHttpsProfile:
    deployment: Nano3FixtureK230ControllerDeploymentEnvelope
    endpoint_profile: Nano3FixtureMutationEndpointProfile
    acquisition_profile: Nano3FixtureK230AcquisitionProfile
    listen_ip: str
    ca_bundle_path: Path
    server_certificate_path: Path
    server_private_key_path: Path
    connection_timeout_seconds: int = NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONNECTION_TIMEOUT_S
    deployed_authority_proven: bool = field(default=False, init=False)
    hardware_counter_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    process_exclusive_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityHttpResponse:
    status_code: int
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    signature: bytes
    peer_tls_controller_spki_sha256: str
    deployed_authority_proven: bool = field(default=False, init=False)
    hardware_counter_proven: bool = field(default=False, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _clock(clock: Nano3FixtureK230MonotonicAuthorityClock) -> int:
    try:
        value = clock()
    except Exception as exc:
        raise Nano3FixtureServiceError(
            f"monotonic authority clock failed: {exc}",
            http_status=503,
        ) from exc
    if type(value) is not int or not 1 <= value <= _MAX_CLOCK:
        raise Nano3FixtureServiceError(
            "monotonic authority clock is invalid",
            http_status=503,
        )
    return value


def _audit_detail_sha256(event_type: str, values: Mapping[str, object]) -> str:
    try:
        raw = (
            json.dumps(
                {"event_type": event_type, "values": values},
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise Nano3FixtureServiceError(
            f"monotonic authority audit detail failed closed: {exc}",
            http_status=503,
        ) from exc
    if len(raw) > 16 * 1024:
        raise Nano3FixtureServiceError(
            "monotonic authority audit detail exceeds its byte bound",
            http_status=503,
        )
    return hashlib.sha256(raw).hexdigest()


def _header_mapping(headers: Tuple[Tuple[str, str], ...]) -> Mapping[str, str]:
    if type(headers) is not tuple:
        raise Nano3FixtureServiceError("monotonic authority headers must be an exact tuple")
    result: dict[str, str] = {}
    total = 0
    for pair in headers:
        if (
            type(pair) is not tuple
            or len(pair) != 2
            or type(pair[0]) is not str
            or type(pair[1]) is not str
        ):
            raise Nano3FixtureServiceError("monotonic authority header is not an exact pair")
        name, value = pair
        lowered = name.lower()
        if (
            not name
            or name != name.strip()
            or any(character not in _HEADER_NAME_CHARACTERS for character in lowered)
            or lowered in result
            or lowered not in _ALLOWED_HEADERS
        ):
            raise Nano3FixtureServiceError("monotonic authority header name/duplication is invalid")
        if (
            not value
            or value != value.strip()
            or any(ord(character) < 0x20 or ord(character) > 0x7E for character in value)
        ):
            raise Nano3FixtureServiceError("monotonic authority header value is invalid")
        total += len(name.encode("ascii")) + len(value.encode("ascii")) + 4
        if total > NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES:
            raise Nano3FixtureServiceError(
                "monotonic authority headers exceed their byte bound",
                http_status=431,
            )
        result[lowered] = value
    if not _REQUIRED_HEADERS.issubset(result):
        raise Nano3FixtureServiceError("monotonic authority request lacks a mandatory header")
    return result


def _request_signature(headers: Tuple[Tuple[str, str], ...]) -> bytes:
    encoded = _header_mapping(headers)[_SIGNATURE_HEADER]
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            "monotonic controller signature header is invalid base64"
        ) from exc
    if base64.b64encode(signature).decode("ascii") != encoded or len(signature) != 64:
        raise Nano3FixtureServiceError(
            "monotonic controller signature header is not canonical 64-byte base64"
        )
    return signature


def _tls_file(value: Path, context: str, *, private: bool = False) -> Path:
    if (
        not isinstance(value, Path)
        or not value.is_absolute()
        or value.is_symlink()
        or not value.is_file()
    ):
        raise Nano3FixtureServiceError(f"{context} must be an absolute regular non-symlink file")
    if private and os.name != "nt" and stat.S_IMODE(value.stat().st_mode) & 0o077:
        raise Nano3FixtureServiceError(f"{context} must be private")
    return value


def _validated_profile(
    profile: Nano3FixtureK230MonotonicAuthorityHttpsProfile,
) -> tuple[
    Nano3FixtureK230ControllerDeploymentEnvelope,
    ipaddress.IPv4Address | ipaddress.IPv6Address,
    int,
    str,
]:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityHttpsProfile:
        raise Nano3FixtureServiceError("exact monotonic authority HTTPS profile is required")
    try:
        deployment = verify_nano3_fixture_k230_controller_deployment_envelope(
            record_bytes=profile.deployment.record_bytes,
            signature=profile.deployment.signature,
            expected_profile=profile.deployment.profile,
            endpoint_profile=profile.endpoint_profile,
            acquisition_profile=profile.acquisition_profile,
        )
    except Nano3FixtureK230DeploymentProfileError as exc:
        raise Nano3FixtureServiceError(
            f"monotonic authority deployment failed closed: {exc}"
        ) from exc
    parsed = urlsplit(deployment.profile.monotonic_authority.endpoint_url)
    if parsed.path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH:
        raise Nano3FixtureServiceError("monotonic authority endpoint path is invalid")
    port = parsed.port or 443
    try:
        listen_ip = ipaddress.ip_address(profile.listen_ip)
    except ValueError as exc:
        raise Nano3FixtureServiceError("monotonic authority listen IP is invalid") from exc
    if listen_ip.is_loopback or listen_ip.is_unspecified or not listen_ip.is_private:
        raise Nano3FixtureServiceError(
            "monotonic authority listen IP must be private, non-loopback, and specified"
        )
    if (
        type(profile.connection_timeout_seconds) is not int
        or not 1 <= profile.connection_timeout_seconds <= 60
    ):
        raise Nano3FixtureServiceError("monotonic authority timeout is invalid")
    _tls_file(profile.ca_bundle_path, "monotonic authority CA bundle")
    _tls_file(profile.server_certificate_path, "monotonic authority certificate")
    _tls_file(profile.server_private_key_path, "monotonic authority private key", private=True)
    if any(
        getattr(profile, name)
        for name in (
            "deployed_authority_proven",
            "hardware_counter_proven",
            "production_key_custody_proven",
            "process_exclusive_proven",
            "authorizes_device_contact",
            "authorizes_mutation",
        )
    ):
        raise Nano3FixtureServiceError("monotonic authority profile contains runtime claims")
    return deployment, listen_ip, port, parsed.netloc.lower()


class Nano3FixtureK230MonotonicAuthorityService:
    """Exact durable authority request handler with injected hardware custody."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureK230MonotonicAuthorityHttpsProfile,
        journal: Nano3FixtureK230MonotonicAuthorityJournal,
        hardware: Nano3FixtureK230MonotonicAuthorityHardware,
        audit: Nano3FixtureK230MonotonicAuthorityAuditRuntime,
        clock: Nano3FixtureK230MonotonicAuthorityClock,
    ):
        deployment, listen_ip, port, authority = _validated_profile(profile)
        if type(journal) is not Nano3FixtureK230MonotonicAuthorityJournal:
            raise Nano3FixtureServiceError("exact monotonic authority journal is required")
        if type(hardware) is not Nano3FixtureK230MonotonicAuthorityHardware:
            raise Nano3FixtureServiceError("exact monotonic authority hardware adapter is required")
        if type(audit) is not Nano3FixtureK230MonotonicAuthorityAuditRuntime:
            raise Nano3FixtureServiceError("exact monotonic authority audit runtime is required")
        if not callable(clock):
            raise Nano3FixtureServiceError("monotonic authority clock is required")
        deployment_sha = hashlib.sha256(deployment.record_bytes).hexdigest()
        authority_profile = deployment.profile.monotonic_authority
        if (
            journal.deployment_profile_sha256 != deployment_sha
            or journal.journal_generation_id != deployment.profile.journal_generation_id
            or hardware.authority_profile != authority_profile
            or hardware.journal_generation_id != deployment.profile.journal_generation_id
            or audit.profile.authority_profile != authority_profile
            or audit.profile.journal_generation_id != deployment.profile.journal_generation_id
        ):
            raise Nano3FixtureServiceError(
                "monotonic authority journal/hardware differs from deployment"
            )
        self._https_profile = profile
        self._deployment = deployment
        self._journal = journal
        self._hardware = hardware
        self._audit = audit
        self._clock_adapter = clock
        self._listen_address = (str(listen_ip), port)
        self._authority = authority
        self._lock = threading.Lock()
        self._shutdown_audited = False
        try:
            self._audit.recover_pending()
        except Nano3FixtureK230MonotonicAuthorityAuditRuntimeError as exc:
            raise Nano3FixtureServiceError(
                f"monotonic authority audit recovery failed closed: {exc}",
                http_status=503,
            ) from exc
        self._synchronize()
        self._emit_audit(
            event_type="startup_state_join",
            transition_record_sha256=None,
            values={"listen_authority": self._authority},
        )

    @property
    def https_profile(self) -> Nano3FixtureK230MonotonicAuthorityHttpsProfile:
        return self._https_profile

    @property
    def listen_address(self) -> Tuple[str, int]:
        return self._listen_address

    @property
    def connection_timeout_seconds(self) -> int:
        return self._https_profile.connection_timeout_seconds

    def _emit_audit(
        self,
        *,
        event_type: str,
        transition_record_sha256: str | None,
        values: Mapping[str, object],
    ) -> None:
        snapshot = self._journal.snapshot
        try:
            self._audit.emit(
                event_type=event_type,
                journal_revision=snapshot.revision,
                journal_phase=snapshot.phase,
                committed_counter=snapshot.committed_counter,
                transition_record_sha256=transition_record_sha256,
                detail_sha256=_audit_detail_sha256(event_type, values),
            )
        except (
            Nano3FixtureK230MonotonicAuthorityAuditRuntimeError,
            Nano3FixtureK230MonotonicAuthorityJournalError,
        ) as exc:
            raise Nano3FixtureServiceError(
                f"monotonic authority external audit failed closed: {exc}",
                http_status=503,
            ) from exc

    def _emit_audit_once(
        self,
        *,
        event_type: str,
        transition_record_sha256: str,
        values: Mapping[str, object],
    ) -> None:
        now = _clock(self._clock_adapter)
        try:
            already_committed = self._audit.journal.contains_committed_event(
                event_type=event_type,
                transition_record_sha256=transition_record_sha256,
                verification_time_utc=now,
            )
        except Nano3FixtureK230MonotonicAuthorityAuditJournalError as exc:
            raise Nano3FixtureServiceError(
                f"monotonic authority audit history failed closed: {exc}",
                http_status=503,
            ) from exc
        if not already_committed:
            self._emit_audit(
                event_type=event_type,
                transition_record_sha256=transition_record_sha256,
                values=values,
            )

    def _synchronize(self) -> None:
        """Join journal and fresh counter, finalizing only an already-moved exact prepare."""

        try:
            snapshot = self._journal.snapshot
            observed = self._hardware.current()
            if snapshot.phase == "prepared":
                pending = self._journal.pending_transition()
                if pending is None:
                    raise Nano3FixtureK230MonotonicAuthorityJournalError(
                        "prepared authority state has no transition"
                    )
                desired = pending.checkpoint.checkpoint.counter
                if observed == desired:
                    transition_sha256 = hashlib.sha256(pending.checkpoint.record_bytes).hexdigest()
                    self._emit_audit_once(
                        event_type="prepared_reconciled",
                        transition_record_sha256=transition_sha256,
                        values={"observed_counter": observed},
                    )
                    committed = self._journal.commit_prepared()
                    self._emit_audit_once(
                        event_type="advance_committed",
                        transition_record_sha256=transition_sha256,
                        values={
                            "checkpoint_record_sha256": hashlib.sha256(
                                committed.checkpoint.record_bytes
                            ).hexdigest()
                        },
                    )
                elif observed != snapshot.committed_counter:
                    raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                        "authority counter is neither prepared predecessor nor result"
                    )
            elif observed != snapshot.committed_counter:
                raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                    "authority counter differs from committed journal state"
                )
        except Nano3FixtureK230MonotonicAuthorityHardwareError as exc:
            transition_sha256 = hashlib.sha256(
                f"counter-sync:{snapshot.revision}".encode("ascii")
            ).hexdigest()
            self._emit_audit_once(
                event_type="hardware_failure",
                transition_record_sha256=transition_sha256,
                values={"operation": "counter_state_synchronization"},
            )
            raise Nano3FixtureServiceError(
                f"monotonic authority state synchronization failed closed: {exc}",
                http_status=503,
            ) from exc
        except Nano3FixtureK230MonotonicAuthorityJournalError as exc:
            raise Nano3FixtureServiceError(
                f"monotonic authority state synchronization failed closed: {exc}",
                http_status=503,
            ) from exc

    def audit_shutdown(self) -> None:
        """Durably acknowledge one terminal service shutdown event."""

        with self._lock:
            if self._shutdown_audited:
                return
            self._emit_audit(
                event_type="shutdown",
                transition_record_sha256=None,
                values={"listen_authority": self._authority},
            )
            self._shutdown_audited = True

    def expected_body_bytes(
        self,
        *,
        method: object,
        target: object,
        headers: Tuple[Tuple[str, str], ...],
    ) -> int:
        if method != "POST":
            raise Nano3FixtureServiceError(
                "monotonic authority accepts POST only",
                http_status=405,
            )
        if target != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH:
            raise Nano3FixtureServiceError(
                "monotonic authority target is invalid",
                http_status=404,
            )
        parsed = _header_mapping(headers)
        if parsed["host"].lower() != self._authority:
            raise Nano3FixtureServiceError("monotonic authority Host header is invalid")
        if parsed["accept"] != NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE:
            raise Nano3FixtureServiceError(
                "monotonic authority Accept is invalid",
                http_status=406,
            )
        if parsed["accept-encoding"].lower() != "identity":
            raise Nano3FixtureServiceError(
                "monotonic authority compression is forbidden",
                http_status=406,
            )
        if parsed["content-type"] != NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE:
            raise Nano3FixtureServiceError(
                "monotonic authority media type is invalid",
                http_status=415,
            )
        raw_length = parsed["content-length"]
        if (
            not raw_length.isascii()
            or not raw_length.isdecimal()
            or (len(raw_length) > 1 and raw_length.startswith("0"))
        ):
            raise Nano3FixtureServiceError("monotonic authority Content-Length is not canonical")
        length = int(raw_length)
        if not 0 < length <= NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES:
            raise Nano3FixtureServiceError(
                "monotonic authority body exceeds its fixed bound",
                http_status=413,
            )
        return length

    def _response(
        self,
        transition: Nano3FixtureK230MonotonicAuthorityJournalTransition,
        *,
        peer_spki: str,
    ) -> Nano3FixtureK230MonotonicAuthorityHttpResponse:
        headers = (
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("Content-Type", NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE),
            ("Content-Encoding", "identity"),
            ("Content-Length", str(len(transition.response_bytes))),
            (
                NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SIGNATURE_HEADER,
                base64.b64encode(transition.response_signature).decode("ascii"),
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Connection", "close"),
        )
        return Nano3FixtureK230MonotonicAuthorityHttpResponse(
            status_code=200,
            headers=headers,
            body=transition.response_bytes,
            signature=transition.response_signature,
            peer_tls_controller_spki_sha256=peer_spki,
        )

    def handle(
        self,
        request: Nano3FixtureHttpRequest,
    ) -> Nano3FixtureK230MonotonicAuthorityHttpResponse:
        if type(request) is not Nano3FixtureHttpRequest:
            raise Nano3FixtureServiceError("exact monotonic authority HTTP request is required")
        expected_length = self.expected_body_bytes(
            method=request.method,
            target=request.target,
            headers=request.headers,
        )
        if type(request.body) is not bytes or len(request.body) != expected_length:
            raise Nano3FixtureServiceError("monotonic authority body length differs")
        try:
            peer_spki = nano3_fixture_mutation_tls_spki_sha256(request.peer_certificate_der)
        except Nano3FixtureMutationProtocolError as exc:
            raise Nano3FixtureServiceError(
                f"monotonic controller TLS certificate failed closed: {exc}",
                http_status=403,
            ) from exc
        authority_profile = self._deployment.profile.monotonic_authority
        if peer_spki != authority_profile.controller_tls_client_spki_sha256:
            raise Nano3FixtureServiceError(
                "monotonic controller TLS peer differs from deployment",
                http_status=403,
            )
        signature = _request_signature(request.headers)
        now = _clock(self._clock_adapter)
        try:
            parsed = verify_nano3_fixture_k230_monotonic_request(
                record_bytes=request.body,
                signature=signature,
                deployment=self._deployment,
                verification_time_utc=now,
            )
        except Nano3FixtureK230MonotonicProtocolError as exc:
            raise Nano3FixtureServiceError(
                f"monotonic controller request failed closed: {exc}"
            ) from exc
        with self._lock:
            if self._shutdown_audited:
                raise Nano3FixtureServiceError(
                    "monotonic authority service is shut down",
                    http_status=503,
                )
            self._synchronize()
            if parsed.operation == "current":
                snapshot = self._journal.snapshot
                if snapshot.phase == "prepared":
                    self._emit_audit_once(
                        event_type="request_refused",
                        transition_record_sha256=hashlib.sha256(request.body).hexdigest(),
                        values={"reason": "unresolved_prepared_advance"},
                    )
                    raise Nano3FixtureServiceError(
                        "monotonic authority has an unresolved prepared advance",
                        http_status=503,
                    )
                current = self._journal.current_checkpoint()
                if current is None:
                    self._emit_audit_once(
                        event_type="request_refused",
                        transition_record_sha256=hashlib.sha256(request.body).hexdigest(),
                        values={"reason": "no_provisioned_checkpoint"},
                    )
                    raise Nano3FixtureServiceError(
                        "monotonic authority has no provisioned checkpoint",
                        http_status=409,
                    )
                try:
                    response_bytes, response_signature, checkpoint = (
                        build_nano3_fixture_k230_monotonic_authority_response(
                            request_bytes=request.body,
                            request_signature=signature,
                            deployment=self._deployment,
                            current_checkpoint=current,
                            verification_time_utc=now,
                            authority_signer=self._hardware.sign,
                        )
                    )
                except (
                    Nano3FixtureK230MonotonicProtocolError,
                    Nano3FixtureK230MonotonicAuthorityHardwareError,
                ) as exc:
                    raise Nano3FixtureServiceError(
                        f"monotonic current response failed closed: {exc}",
                        http_status=503,
                    ) from exc
                transition = Nano3FixtureK230MonotonicAuthorityJournalTransition(
                    request_bytes=request.body,
                    request_signature=signature,
                    checkpoint=checkpoint,
                    response_bytes=response_bytes,
                    response_signature=response_signature,
                )
                self._emit_audit_once(
                    event_type="current_request",
                    transition_record_sha256=hashlib.sha256(request.body).hexdigest(),
                    values={
                        "request_record_sha256": hashlib.sha256(request.body).hexdigest(),
                        "response_record_sha256": hashlib.sha256(response_bytes).hexdigest(),
                    },
                )
                return self._response(transition, peer_spki=peer_spki)

            snapshot = self._journal.snapshot
            if snapshot.phase == "committed":
                previous = self._journal.last_committed_transition()
                if (
                    previous is not None
                    and previous.request_bytes == request.body
                    and previous.request_signature == signature
                ):
                    self._emit_audit_once(
                        event_type="advance_committed",
                        transition_record_sha256=hashlib.sha256(
                            previous.checkpoint.record_bytes
                        ).hexdigest(),
                        values={"replayed_exact_response": True},
                    )
                    return self._response(previous, peer_spki=peer_spki)
            if snapshot.phase == "prepared":
                transition = self._journal.pending_transition()
                if (
                    transition is None
                    or transition.request_bytes != request.body
                    or transition.request_signature != signature
                ):
                    self._emit_audit_once(
                        event_type="request_refused",
                        transition_record_sha256=hashlib.sha256(request.body).hexdigest(),
                        values={"reason": "different_prepared_transition"},
                    )
                    raise Nano3FixtureServiceError(
                        "monotonic authority prepared transition belongs to another request",
                        http_status=409,
                    )
            else:
                current = self._journal.current_checkpoint()
                try:
                    response_bytes, response_signature, checkpoint = (
                        build_nano3_fixture_k230_monotonic_authority_response(
                            request_bytes=request.body,
                            request_signature=signature,
                            deployment=self._deployment,
                            current_checkpoint=current,
                            verification_time_utc=now,
                            authority_signer=self._hardware.sign,
                        )
                    )
                except (
                    Nano3FixtureK230MonotonicProtocolError,
                    Nano3FixtureK230MonotonicAuthorityHardwareError,
                ) as exc:
                    raise Nano3FixtureServiceError(
                        f"monotonic advance preparation failed closed: {exc}",
                        http_status=503,
                    ) from exc
                transition = Nano3FixtureK230MonotonicAuthorityJournalTransition(
                    request_bytes=request.body,
                    request_signature=signature,
                    checkpoint=checkpoint,
                    response_bytes=response_bytes,
                    response_signature=response_signature,
                )
                try:
                    self._journal.prepare(transition)
                except Nano3FixtureK230MonotonicAuthorityJournalError as exc:
                    raise Nano3FixtureServiceError(
                        f"monotonic authority prepare journal failed closed: {exc}",
                        http_status=503,
                    ) from exc
            transition_sha256 = hashlib.sha256(transition.checkpoint.record_bytes).hexdigest()
            self._emit_audit_once(
                event_type="advance_prepared",
                transition_record_sha256=transition_sha256,
                values={
                    "request_record_sha256": hashlib.sha256(transition.request_bytes).hexdigest()
                },
            )
            self._emit_audit_once(
                event_type="counter_advance_attempt",
                transition_record_sha256=transition_sha256,
                values={
                    "expected_counter": transition.checkpoint.checkpoint.previous_counter,
                },
            )
            try:
                advanced = self._hardware.advance(
                    expected_counter=transition.checkpoint.checkpoint.previous_counter,
                    request_sha256=hashlib.sha256(transition.request_bytes).hexdigest(),
                )
                if advanced != transition.checkpoint.checkpoint.counter:
                    raise Nano3FixtureK230MonotonicAuthorityHardwareError(
                        "authority hardware result differs from prepared checkpoint"
                    )
            except Nano3FixtureK230MonotonicAuthorityHardwareError as exc:
                self._emit_audit_once(
                    event_type="hardware_failure",
                    transition_record_sha256=transition_sha256,
                    values={"operation": "counter_advance"},
                )
                raise Nano3FixtureServiceError(
                    f"monotonic authority commit failed closed: {exc}",
                    http_status=503,
                ) from exc
            self._emit_audit_once(
                event_type="counter_advance_result",
                transition_record_sha256=transition_sha256,
                values={"advanced_counter": advanced},
            )
            try:
                committed = self._journal.commit_prepared()
            except Nano3FixtureK230MonotonicAuthorityJournalError as exc:
                raise Nano3FixtureServiceError(
                    f"monotonic authority commit failed closed: {exc}",
                    http_status=503,
                ) from exc
            if committed != transition:
                raise Nano3FixtureServiceError(
                    "monotonic authority committed transition changed",
                    http_status=503,
                )
            self._emit_audit_once(
                event_type="advance_committed",
                transition_record_sha256=transition_sha256,
                values={"committed_counter": committed.checkpoint.checkpoint.counter},
            )
            return self._response(committed, peer_spki=peer_spki)


def build_nano3_fixture_k230_monotonic_authority_tls_context(
    profile: Nano3FixtureK230MonotonicAuthorityHttpsProfile,
) -> ssl.SSLContext:
    """Build the exact TLS-1.3-only mTLS authority context without binding."""

    deployment, _listen_ip, _port, _authority = _validated_profile(profile)
    try:
        certificate = x509.load_pem_x509_certificate(profile.server_certificate_path.read_bytes())
        public_key_info = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (OSError, TypeError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            f"monotonic authority certificate cannot be parsed: {exc}"
        ) from exc
    if (
        hashlib.sha256(public_key_info).hexdigest()
        != deployment.profile.monotonic_authority.tls_server_spki_sha256
    ):
        raise Nano3FixtureServiceError(
            "monotonic authority certificate differs from deployment SPKI"
        )
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.verify_flags |= getattr(ssl, "VERIFY_X509_STRICT", 0)
        context.load_verify_locations(cafile=str(profile.ca_bundle_path))
        context.load_cert_chain(
            certfile=str(profile.server_certificate_path),
            keyfile=str(profile.server_private_key_path),
        )
        context.set_alpn_protocols([NANO3_FIXTURE_SERVICE_ALPN])
        context.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        context.options |= getattr(ssl, "OP_NO_TICKET", 0)
        if hasattr(context, "num_tickets"):
            context.num_tickets = 0
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            f"monotonic authority TLS material cannot be loaded: {exc}"
        ) from exc
    return context


def build_nano3_fixture_k230_monotonic_authority_https_server(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityHttpsProfile,
    service: Nano3FixtureK230MonotonicAuthorityService,
) -> HTTPServer:
    """Bind the exact authority endpoint; the caller owns shutdown/close."""

    if type(service) is not Nano3FixtureK230MonotonicAuthorityService:
        raise Nano3FixtureServiceError("exact monotonic authority service is required")
    if profile != service.https_profile:
        raise Nano3FixtureServiceError("monotonic authority listener profile differs")
    context = build_nano3_fixture_k230_monotonic_authority_tls_context(profile)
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


def serve_nano3_fixture_k230_monotonic_authority_https_forever(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityHttpsProfile,
    service: Nano3FixtureK230MonotonicAuthorityService,
) -> None:
    server = build_nano3_fixture_k230_monotonic_authority_https_server(
        profile=profile,
        service=service,
    )
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        try:
            service.audit_shutdown()
        finally:
            server.server_close()


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONNECTION_TIMEOUT_S",
    "Nano3FixtureK230MonotonicAuthorityClock",
    "Nano3FixtureK230MonotonicAuthorityHttpsProfile",
    "Nano3FixtureK230MonotonicAuthorityHttpResponse",
    "Nano3FixtureK230MonotonicAuthorityService",
    "build_nano3_fixture_k230_monotonic_authority_tls_context",
    "build_nano3_fixture_k230_monotonic_authority_https_server",
    "serve_nano3_fixture_k230_monotonic_authority_https_forever",
]
