# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed HTTPS service boundary for the Nano 3 fixture agent.

This module belongs on the independently powered fixture, never on the
ordinary flash host.  It validates an exact HTTP/1.1 envelope and a pinned
mTLS client leaf SPKI before passing immutable request bytes to the fixture
agent.  Successful application processing returns only the agent's signed
terminal record; no USB or executor object crosses the HTTP boundary.

The server implementation is reference deployment software.  A production
image still has to pin its filesystem, controller build, concrete agent
adapters, key service, clock, counter, audit sink, update path, interlock, and
exclusive target USB wiring.  Merely importing or testing this module proves
none of those properties and does not enable the host CLI.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import socket
import ssl
import stat
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Mapping, Tuple
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core.nano3_fixture_agent import (
    Nano3FixtureAgent,
    Nano3FixtureAgentError,
    Nano3FixtureAgentTerminal,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_ENDPOINT_PATH,
    NANO3_FIXTURE_MUTATION_MAX_REQUEST_BYTES,
    NANO3_FIXTURE_MUTATION_MAX_RESPONSE_BYTES,
    NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE,
    NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER,
    NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE,
    NANO3_FIXTURE_MUTATION_RESPONSE_SIGNATURE_HEADER,
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_profile_sha256,
    nano3_fixture_mutation_tls_spki_sha256,
)


NANO3_FIXTURE_SERVICE_SCHEMA = "dcent.nano3.fixture-service.v1"
NANO3_FIXTURE_SERVICE_HTTP_VERSION = "HTTP/1.1"
NANO3_FIXTURE_SERVICE_ALPN = "http/1.1"
NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES = 16 * 1024
NANO3_FIXTURE_SERVICE_MIN_TIMEOUT_SECONDS = 1
NANO3_FIXTURE_SERVICE_MAX_TIMEOUT_SECONDS = 30

_SIGNATURE_HEADER = NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER.lower()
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
_HEADER_NAME_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~"
)


class Nano3FixtureServiceError(RuntimeError):
    """A fixture HTTPS request or deployment profile failed closed."""

    def __init__(self, message: str, *, http_status: int = 400):
        super().__init__(message)
        self.http_status = http_status


@dataclass(frozen=True)
class Nano3FixtureHttpsServerProfile:
    endpoint_profile: Nano3FixtureMutationEndpointProfile
    listen_ip: str
    requester_tls_client_spki_sha256: str
    ca_bundle_path: Path
    server_certificate_path: Path
    server_private_key_path: Path
    connection_timeout_seconds: int = 10
    physical_fixture_proven: bool = field(default=False, init=False)
    rollback_protected_state_proven: bool = field(default=False, init=False)
    exclusive_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureHttpRequest:
    method: str
    target: str
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    peer_certificate_der: bytes


@dataclass(frozen=True)
class Nano3FixtureHttpTerminalResponse:
    status_code: int
    headers: Tuple[Tuple[str, str], ...]
    body: bytes
    terminal: Nano3FixtureAgentTerminal
    peer_tls_client_spki_sha256: str
    physical_fixture_proven: bool = field(default=False, init=False)
    rollback_protected_state_proven: bool = field(default=False, init=False)
    exclusive_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


@dataclass(frozen=True)
class _ValidatedServerProfile:
    endpoint_profile: Nano3FixtureMutationEndpointProfile
    endpoint_authority: str
    listen_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    listen_port: int
    requester_tls_client_spki_sha256: str
    ca_bundle_path: Path
    server_certificate_path: Path
    server_private_key_path: Path
    connection_timeout_seconds: int


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureServiceError(f"{context} must be a lowercase SHA-256")
    return value


def _tls_file(value: object, context: str, *, private: bool = False) -> Path:
    if not isinstance(value, Path):
        raise Nano3FixtureServiceError(f"{context} must be an exact Path")
    if not value.is_absolute() or value.is_symlink() or not value.is_file():
        raise Nano3FixtureServiceError(
            f"{context} must be an absolute regular non-symlink file"
        )
    metadata = value.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise Nano3FixtureServiceError(f"{context} must have one regular link")
    if private and os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise Nano3FixtureServiceError(
            f"{context} must not be accessible by group or other users"
        )
    return value


def _validate_server_profile(
    profile: Nano3FixtureHttpsServerProfile,
) -> _ValidatedServerProfile:
    if type(profile) is not Nano3FixtureHttpsServerProfile:
        raise Nano3FixtureServiceError("exact fixture HTTPS profile is required")
    if type(profile.endpoint_profile) is not Nano3FixtureMutationEndpointProfile:
        raise Nano3FixtureServiceError("exact fixture endpoint profile is required")
    try:
        nano3_fixture_mutation_profile_sha256(profile.endpoint_profile)
    except Nano3FixtureMutationProtocolError as exc:
        raise Nano3FixtureServiceError(
            f"fixture endpoint profile failed closed: {exc}"
        ) from exc
    endpoint = urlsplit(profile.endpoint_profile.endpoint_url)
    if endpoint.path != NANO3_FIXTURE_MUTATION_ENDPOINT_PATH:
        raise Nano3FixtureServiceError("fixture endpoint path differs from service v1")
    try:
        address = ipaddress.ip_address(profile.listen_ip)
    except ValueError as exc:
        raise Nano3FixtureServiceError(
            "fixture listen address must be an exact IP address"
        ) from exc
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
        or not address.is_private
    ):
        raise Nano3FixtureServiceError(
            "fixture listen address must be a specific private non-loopback IP"
        )
    try:
        port = endpoint.port or 443
    except ValueError as exc:
        raise Nano3FixtureServiceError("fixture endpoint port is invalid") from exc
    timeout = profile.connection_timeout_seconds
    if type(timeout) is not int or not (
        NANO3_FIXTURE_SERVICE_MIN_TIMEOUT_SECONDS
        <= timeout
        <= NANO3_FIXTURE_SERVICE_MAX_TIMEOUT_SECONDS
    ):
        raise Nano3FixtureServiceError(
            "fixture connection timeout is outside the fixed service bound"
        )
    return _ValidatedServerProfile(
        endpoint_profile=profile.endpoint_profile,
        endpoint_authority=endpoint.netloc.lower(),
        listen_ip=address,
        listen_port=port,
        requester_tls_client_spki_sha256=_sha256(
            profile.requester_tls_client_spki_sha256,
            "fixture requester TLS client SPKI",
        ),
        ca_bundle_path=_tls_file(profile.ca_bundle_path, "fixture client CA bundle"),
        server_certificate_path=_tls_file(
            profile.server_certificate_path,
            "fixture TLS server certificate",
        ),
        server_private_key_path=_tls_file(
            profile.server_private_key_path,
            "fixture TLS server private key",
            private=True,
        ),
        connection_timeout_seconds=timeout,
    )


def _header_mapping(
    headers: Tuple[Tuple[str, str], ...],
) -> Mapping[str, str]:
    if type(headers) is not tuple:
        raise Nano3FixtureServiceError("fixture HTTP headers must be an exact tuple")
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
                f"fixture HTTP header {index} is not an exact string pair"
            )
        name, value = pair
        lowered = name.lower()
        if (
            not name
            or name != name.strip()
            or any(character not in _HEADER_NAME_CHARACTERS for character in lowered)
        ):
            raise Nano3FixtureServiceError("fixture HTTP header name is invalid")
        if lowered in result:
            raise Nano3FixtureServiceError("duplicate fixture HTTP headers are forbidden")
        if lowered not in _ALLOWED_REQUEST_HEADERS:
            raise Nano3FixtureServiceError("unknown fixture HTTP headers are forbidden")
        if (
            value != value.strip()
            or not value
            or any(
                ord(character) < 0x20 or ord(character) > 0x7E
                for character in value
            )
        ):
            raise Nano3FixtureServiceError("fixture HTTP header value is invalid")
        total += len(name.encode("ascii")) + len(value.encode("ascii")) + 4
        if total > NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES:
            raise Nano3FixtureServiceError(
                "fixture HTTP headers exceed their fixed byte bound",
                http_status=431,
            )
        result[lowered] = value
    if not _REQUIRED_REQUEST_HEADERS.issubset(result):
        raise Nano3FixtureServiceError(
            "fixture HTTP request is missing a mandatory header"
        )
    return result


def _request_body_length(
    *, method: object, target: object, headers: Tuple[Tuple[str, str], ...], authority: str
) -> int:
    if method != "POST":
        raise Nano3FixtureServiceError(
            "fixture service accepts POST only",
            http_status=405,
        )
    if target != NANO3_FIXTURE_MUTATION_ENDPOINT_PATH:
        raise Nano3FixtureServiceError(
            "fixture request target differs from the exact mutation endpoint",
            http_status=404,
        )
    parsed = _header_mapping(headers)
    if parsed["host"].lower() != authority:
        raise Nano3FixtureServiceError("fixture HTTP Host differs from the endpoint")
    if parsed["accept"] != NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE:
        raise Nano3FixtureServiceError(
            "fixture HTTP Accept is invalid",
            http_status=406,
        )
    if parsed["accept-encoding"].lower() != "identity":
        raise Nano3FixtureServiceError(
            "fixture HTTP compression is forbidden",
            http_status=406,
        )
    if parsed["content-type"] != NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE:
        raise Nano3FixtureServiceError(
            "fixture HTTP request media type is invalid",
            http_status=415,
        )
    raw_length = parsed["content-length"]
    if (
        not raw_length.isascii()
        or not raw_length.isdecimal()
        or (len(raw_length) > 1 and raw_length.startswith("0"))
    ):
        raise Nano3FixtureServiceError("fixture Content-Length is not canonical")
    length = int(raw_length)
    if not 0 < length <= NANO3_FIXTURE_MUTATION_MAX_REQUEST_BYTES:
        raise Nano3FixtureServiceError(
            "fixture request body exceeds its fixed byte bound",
            http_status=413,
        )
    return length


def _request_signature(headers: Tuple[Tuple[str, str], ...]) -> bytes:
    encoded = _header_mapping(headers)[_SIGNATURE_HEADER]
    try:
        signature = base64.b64decode(encoded, validate=True)
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            "fixture requester signature header is invalid base64"
        ) from exc
    if len(signature) != 64:
        raise Nano3FixtureServiceError(
            "fixture requester signature header is not 64 bytes"
        )
    return signature


class Nano3FixtureMutationService:
    """Exact HTTP envelope adapter around one profile-matched fixture agent."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureHttpsServerProfile,
        agent: Nano3FixtureAgent,
    ):
        self._profile = _validate_server_profile(profile)
        if type(agent) is not Nano3FixtureAgent:
            raise Nano3FixtureServiceError("exact Nano 3 fixture agent is required")
        if agent.endpoint_profile != self._profile.endpoint_profile:
            raise Nano3FixtureServiceError(
                "fixture service and agent endpoint profiles differ"
            )
        self._agent = agent

    @property
    def profile(self) -> Nano3FixtureMutationEndpointProfile:
        return self._profile.endpoint_profile

    @property
    def listen_address(self) -> Tuple[str, int]:
        return (str(self._profile.listen_ip), self._profile.listen_port)

    @property
    def connection_timeout_seconds(self) -> int:
        return self._profile.connection_timeout_seconds

    def expected_body_bytes(
        self,
        *,
        method: object,
        target: object,
        headers: Tuple[Tuple[str, str], ...],
    ) -> int:
        return _request_body_length(
            method=method,
            target=target,
            headers=headers,
            authority=self._profile.endpoint_authority,
        )

    def handle(
        self, request: Nano3FixtureHttpRequest
    ) -> Nano3FixtureHttpTerminalResponse:
        if type(request) is not Nano3FixtureHttpRequest:
            raise Nano3FixtureServiceError("exact fixture HTTP request is required")
        expected_length = self.expected_body_bytes(
            method=request.method,
            target=request.target,
            headers=request.headers,
        )
        if type(request.body) is not bytes or len(request.body) != expected_length:
            raise Nano3FixtureServiceError(
                "fixture HTTP body differs from its exact Content-Length"
            )
        if type(request.peer_certificate_der) is not bytes:
            raise Nano3FixtureServiceError(
                "fixture TLS client certificate must be immutable DER bytes",
                http_status=403,
            )
        try:
            peer_spki = nano3_fixture_mutation_tls_spki_sha256(
                request.peer_certificate_der
            )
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
        signature = _request_signature(request.headers)
        try:
            terminal = self._agent.process(
                record_bytes=request.body,
                signature=signature,
            )
        except Nano3FixtureAgentError as exc:
            raise Nano3FixtureServiceError(
                f"fixture agent refused the request: {exc}",
                http_status=409,
            ) from exc
        except Exception as exc:
            raise Nano3FixtureServiceError(
                f"fixture agent did not produce a terminal response: {exc}",
                http_status=503,
            ) from exc
        if type(terminal) is not Nano3FixtureAgentTerminal:
            raise Nano3FixtureServiceError(
                "fixture agent returned a non-terminal object",
                http_status=503,
            )
        if (
            type(terminal.record_bytes) is not bytes
            or not 0 < len(terminal.record_bytes) <= NANO3_FIXTURE_MUTATION_MAX_RESPONSE_BYTES
            or type(terminal.signature) is not bytes
            or len(terminal.signature) != 64
        ):
            raise Nano3FixtureServiceError(
                "fixture agent returned malformed terminal bytes",
                http_status=503,
            )
        response_headers = (
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("Content-Type", NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE),
            ("Content-Encoding", "identity"),
            ("Content-Length", str(len(terminal.record_bytes))),
            (
                NANO3_FIXTURE_MUTATION_RESPONSE_SIGNATURE_HEADER,
                base64.b64encode(terminal.signature).decode("ascii"),
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Connection", "close"),
        )
        return Nano3FixtureHttpTerminalResponse(
            status_code=200,
            headers=response_headers,
            body=terminal.record_bytes,
            terminal=terminal,
            peer_tls_client_spki_sha256=peer_spki,
        )


def build_nano3_fixture_server_tls_context(
    profile: Nano3FixtureHttpsServerProfile,
) -> ssl.SSLContext:
    """Build the TLS-1.3-only, mTLS-required server context without binding."""

    validated = _validate_server_profile(profile)
    try:
        certificate_bytes = validated.server_certificate_path.read_bytes()
        certificate = x509.load_pem_x509_certificate(certificate_bytes)
        public_key_info = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (OSError, TypeError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            f"fixture TLS server certificate cannot be parsed: {exc}"
        ) from exc
    certificate_spki = hashlib.sha256(public_key_info).hexdigest()
    if certificate_spki != validated.endpoint_profile.tls_server_spki_sha256:
        raise Nano3FixtureServiceError(
            "fixture TLS server certificate differs from the endpoint SPKI pin"
        )
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(validated.ca_bundle_path))
        context.load_cert_chain(
            certfile=str(validated.server_certificate_path),
            keyfile=str(validated.server_private_key_path),
        )
        context.set_alpn_protocols([NANO3_FIXTURE_SERVICE_ALPN])
        context.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        context.options |= getattr(ssl, "OP_NO_TICKET", 0)
        if hasattr(context, "num_tickets"):
            context.num_tickets = 0
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise Nano3FixtureServiceError(
            f"fixture TLS server material cannot be loaded: {exc}"
        ) from exc
    return context


class _Nano3FixtureHttpServer(HTTPServer):
    fixture_service: Nano3FixtureMutationService


class _Nano3FixtureHttpServerV6(_Nano3FixtureHttpServer):
    address_family = socket.AF_INET6


class _Nano3FixtureRequestHandler(BaseHTTPRequestHandler):
    protocol_version = NANO3_FIXTURE_SERVICE_HTTP_VERSION
    server_version = "DCENT-Nano3-Fixture"
    sys_version = ""

    @property
    def fixture_server(self) -> _Nano3FixtureHttpServer:
        return self.server  # type: ignore[return-value]

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(
            self.fixture_server.fixture_service.connection_timeout_seconds
        )

    def log_message(self, _format: str, *_args: object) -> None:
        # Production audit logging must use a separately qualified durable sink.
        return

    def send_error(
        self,
        code: int,
        message: str | None = None,
        explain: str | None = None,
    ) -> None:
        del message, explain
        self._send_empty(code)

    def _send_empty(self, status: int) -> None:
        self.close_connection = True
        self.send_response_only(status)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", "0")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()

    def _reject_method(self) -> None:
        self._send_empty(405)

    do_GET = _reject_method
    do_HEAD = _reject_method
    do_PUT = _reject_method
    do_DELETE = _reject_method
    do_PATCH = _reject_method
    do_OPTIONS = _reject_method
    do_CONNECT = _reject_method
    do_TRACE = _reject_method

    def do_POST(self) -> None:
        self.close_connection = True
        raw_headers = tuple(self.headers.raw_items())
        try:
            length = self.fixture_server.fixture_service.expected_body_bytes(
                method=self.command,
                target=self.path,
                headers=raw_headers,
            )
            body = self.rfile.read(length)
            if len(body) != length:
                raise Nano3FixtureServiceError(
                    "fixture HTTP client ended before Content-Length bytes",
                    http_status=400,
                )
            get_peer_certificate = getattr(self.connection, "getpeercert", None)
            if not callable(get_peer_certificate):
                raise Nano3FixtureServiceError(
                    "fixture connection did not expose its TLS client certificate",
                    http_status=403,
                )
            peer_certificate_der = get_peer_certificate(binary_form=True)
            selected_alpn = getattr(self.connection, "selected_alpn_protocol", None)
            if not callable(selected_alpn) or selected_alpn() != (
                NANO3_FIXTURE_SERVICE_ALPN
            ):
                raise Nano3FixtureServiceError(
                    "fixture connection did not negotiate exact HTTP/1.1 ALPN",
                    http_status=400,
                )
            response = self.fixture_server.fixture_service.handle(
                Nano3FixtureHttpRequest(
                    method=self.command,
                    target=self.path,
                    headers=raw_headers,
                    body=body,
                    peer_certificate_der=peer_certificate_der,
                )
            )
        except socket.timeout:
            self._send_empty(408)
            return
        except Nano3FixtureServiceError as exc:
            self._send_empty(exc.http_status)
            return
        except OSError:
            self._send_empty(400)
            return
        self.send_response_only(response.status_code)
        for name, value in response.headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(response.body)
        self.wfile.flush()


def build_nano3_fixture_https_server(
    *,
    profile: Nano3FixtureHttpsServerProfile,
    agent: Nano3FixtureAgent,
) -> HTTPServer:
    """Bind the exact private fixture endpoint; caller owns shutdown/close."""

    service = Nano3FixtureMutationService(profile=profile, agent=agent)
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
    server.fixture_service = service
    try:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.server_bind()
        server.server_activate()
    except Exception:
        server.server_close()
        raise
    return server


def serve_nano3_fixture_https_forever(
    *,
    profile: Nano3FixtureHttpsServerProfile,
    agent: Nano3FixtureAgent,
) -> None:
    """Run the isolated fixture endpoint until externally stopped."""

    server = build_nano3_fixture_https_server(profile=profile, agent=agent)
    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


__all__ = [
    "NANO3_FIXTURE_SERVICE_SCHEMA",
    "NANO3_FIXTURE_SERVICE_HTTP_VERSION",
    "NANO3_FIXTURE_SERVICE_ALPN",
    "NANO3_FIXTURE_SERVICE_MAX_HEADER_BYTES",
    "Nano3FixtureServiceError",
    "Nano3FixtureHttpsServerProfile",
    "Nano3FixtureHttpRequest",
    "Nano3FixtureHttpTerminalResponse",
    "Nano3FixtureMutationService",
    "build_nano3_fixture_server_tls_context",
    "build_nano3_fixture_https_server",
    "serve_nano3_fixture_https_forever",
]
