# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact TLS 1.3 mTLS transport for the external durable audit sink.

Production construction starts from the fixed rooted package-v7 credential
loader.  Every call dials the signed literal IP directly, authenticates the
server through the signed CA bundle and leaf-SPKI pin, sends one bounded HTTP
request, receives one bounded response, and closes.  There are no redirects,
proxies, resolver results, retries, connection pools, cookies, or ambient
environment settings in this transport.
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Union
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS,
    Nano3FixtureK230MonotonicAuthorityAuditProfile,
    Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
    load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package,
    verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement,
    verify_nano3_fixture_k230_monotonic_authority_audit_event,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_credentials import (
    Nano3FixtureK230MonotonicAuthorityCredentials,
    load_nano3_fixture_k230_monotonic_authority_credentials,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_PATH = "/v1/dcent/nano3/authority-audit"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_CONTENT_TYPE = (
    "application/vnd.dcent.nano3.authority-audit-envelope+json"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_TIMEOUT_SECONDS = 4.0
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_MAX_HEADER_BYTES = 8 * 1024

_Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
_Dialer = Callable[[_Address, int, float], socket.socket]
_MonotonicClock = Callable[[], float]
_UtcClock = Callable[[], int]


class Nano3FixtureK230MonotonicAuthorityAuditHttpsError(RuntimeError):
    """The exact external audit HTTPS exchange failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAuditHttpsPosture:
    literal_signed_ip_required: bool = field(default=True, init=False)
    direct_socket_required: bool = field(default=True, init=False)
    tls_1_3_only_required: bool = field(default=True, init=False)
    mutual_tls_required: bool = field(default=True, init=False)
    ca_and_leaf_spki_verification_required: bool = field(default=True, init=False)
    exact_http_framing_required: bool = field(default=True, init=False)
    redirects_proxies_retries_forbidden: bool = field(default=True, init=False)
    total_deadline_seconds: float = field(
        default=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_TIMEOUT_SECONDS,
        init=False,
    )
    live_exchange_proven: bool = field(default=False, init=False)
    production_credentials_proven: bool = field(default=False, init=False)
    durable_external_audit_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _exact_endpoint(
    credentials: Nano3FixtureK230MonotonicAuthorityCredentials,
) -> tuple[
    str,
    _Address,
    int,
    str,
]:
    package_profile = credentials.loaded_package.package.envelope.profile
    endpoint = package_profile.audit_endpoint_url
    network_text = package_profile.audit_network_cidr
    try:
        parsed = urlsplit(endpoint)
        address = ipaddress.ip_address(parsed.hostname or "")
        network = ipaddress.ip_network(network_text, strict=True)
        port = parsed.port
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
            "signed audit endpoint/network cannot be parsed"
        ) from exc
    authority = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    if (
        parsed.scheme != "https"
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or parsed.path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_PATH
        or port is None
        or endpoint
        != f"https://{authority}{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_PATH}"
        or address not in network
        or address.version != network.version
        or address.is_loopback
        or address.is_unspecified
        or address.is_link_local
        or address.is_multicast
        or not address.is_private
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
            "signed audit endpoint is not the exact isolated literal IP"
        )
    return endpoint, address, port, authority


def _audit_profile(
    credentials: Nano3FixtureK230MonotonicAuthorityCredentials,
) -> Nano3FixtureK230MonotonicAuthorityAuditProfile:
    package = credentials.loaded_package.package
    try:
        return load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=(
                package.envelope.profile.deployment_authority_public_key
            ),
        )
    except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
            "signed audit transport profile failed closed"
        ) from exc


def _tls_context(credentials: Nano3FixtureK230MonotonicAuthorityCredentials) -> ssl.SSLContext:
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        if hasattr(context, "hostname_checks_common_name"):
            context.hostname_checks_common_name = False
        context.verify_flags |= getattr(ssl, "VERIFY_X509_STRICT", 0)
        context.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
        context.options |= getattr(ssl, "OP_NO_TICKET", 0)
        context.set_alpn_protocols(["http/1.1"])
        context.load_verify_locations(cafile=str(credentials.audit_ca_bundle_path))
        context.load_cert_chain(
            certfile=str(credentials.audit_client_certificate_path),
            keyfile=str(credentials.audit_client_private_key_path),
        )
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
            "audit TLS 1.3 mTLS context construction failed"
        ) from exc
    return context


def _dial_exact(address: _Address, port: int, timeout: float) -> socket.socket:
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    try:
        raw.settimeout(timeout)
        target = (str(address), port, 0, 0) if address.version == 6 else (str(address), port)
        raw.connect(target)
        return raw
    except BaseException:
        raw.close()
        raise


def _peer_address(raw: socket.socket) -> _Address:
    try:
        peer = raw.getpeername()
        if type(peer) is not tuple or not peer:
            raise ValueError("peer address tuple is absent")
        return ipaddress.ip_address(peer[0])
    except (OSError, ValueError, TypeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
            "audit socket peer address cannot be verified"
        ) from exc


def _peer_spki_sha256(tls_socket: ssl.SSLSocket) -> str:
    try:
        certificate_bytes = tls_socket.getpeercert(binary_form=True)
        if type(certificate_bytes) is not bytes or not certificate_bytes:
            raise ValueError("peer certificate is absent")
        certificate = x509.load_der_x509_certificate(certificate_bytes)
        public_key = certificate.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except (ValueError, TypeError, AttributeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
            "audit TLS peer certificate cannot be pinned"
        ) from exc
    return hashlib.sha256(public_key).hexdigest()


class Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange:
    """One-shot, exact and independently authenticated audit exchange."""

    def __init__(
        self,
        *,
        credentials: Nano3FixtureK230MonotonicAuthorityCredentials,
        _dialer: _Dialer = _dial_exact,
        _monotonic_clock: _MonotonicClock = time.monotonic,
        _utc_clock: _UtcClock | None = None,
        _verify_socket_peer: bool = True,
    ):
        if type(credentials) is not Nano3FixtureK230MonotonicAuthorityCredentials:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "exact verified authority credentials are required"
            )
        if not callable(_dialer) or not callable(_monotonic_clock):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport clocks and dialer are required"
            )
        if _utc_clock is None:
            _utc_clock = lambda: int(time.time())
        if not callable(_utc_clock) or type(_verify_socket_peer) is not bool:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport UTC clock or peer policy is invalid"
            )
        endpoint, address, port, authority = _exact_endpoint(credentials)
        package_profile = credentials.loaded_package.package.envelope.profile
        self.credentials = credentials
        self.audit_profile = _audit_profile(credentials)
        self.endpoint_url = endpoint
        self.address = address
        self.port = port
        self.authority = authority
        self.server_spki_sha256 = package_profile.audit_tls_server_spki_sha256
        self.posture = Nano3FixtureK230MonotonicAuthorityAuditHttpsPosture()
        self._context = _tls_context(credentials)
        self._dialer = _dialer
        self._monotonic_clock = _monotonic_clock
        self._utc_clock = _utc_clock
        self._verify_socket_peer = _verify_socket_peer
        self._lock = threading.Lock()

    def _utc(self) -> int:
        try:
            value = self._utc_clock()
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport UTC clock failed"
            ) from exc
        if type(value) is not int or not 1 <= value <= 0x7FFF_FFFF_FFFF_FFFF:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport UTC clock returned an invalid value"
            )
        return value

    def _monotonic(self) -> float:
        try:
            value = self._monotonic_clock()
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport monotonic clock failed"
            ) from exc
        if type(value) not in (int, float) or not math.isfinite(value):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport monotonic clock returned an invalid value"
            )
        return float(value)

    def _remaining(self, *, started: float, deadline: float) -> float:
        now = self._monotonic()
        if now < started:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit transport monotonic clock moved backward"
            )
        remaining = deadline - now
        if remaining <= 0:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS exchange exceeded its total deadline"
            )
        return remaining

    def _request_bytes(self, envelope_bytes: bytes) -> bytes:
        if (
            type(envelope_bytes) is not bytes
            or not 0
            < len(envelope_bytes)
            <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit request body is invalid or oversized"
            )
        head = (
            f"POST {NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_PATH} HTTP/1.1\r\n"
            f"Host: {self.authority}\r\n"
            f"Content-Type: {NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_CONTENT_TYPE}\r\n"
            f"Accept: {NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_CONTENT_TYPE}\r\n"
            f"Content-Length: {len(envelope_bytes)}\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "\r\n"
        ).encode("ascii")
        return head + envelope_bytes

    def _read_response(
        self,
        tls_socket: ssl.SSLSocket,
        *,
        started: float,
        deadline: float,
    ) -> bytes:
        buffer = bytearray()
        marker = b"\r\n\r\n"
        while marker not in buffer:
            if len(buffer) >= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_MAX_HEADER_BYTES:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS response headers are oversized"
                )
            tls_socket.settimeout(self._remaining(started=started, deadline=deadline))
            chunk = tls_socket.recv(
                min(
                    4096,
                    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_MAX_HEADER_BYTES
                    + 1
                    - len(buffer),
                )
            )
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS response ended before its headers"
                )
            buffer.extend(chunk)
        raw_head, initial_body = bytes(buffer).split(marker, 1)
        if len(raw_head) + len(marker) > (
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_MAX_HEADER_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response headers are oversized"
            )
        try:
            lines = raw_head.decode("ascii").split("\r\n")
        except UnicodeDecodeError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response headers are not ASCII"
            ) from exc
        if not lines or lines[0] != "HTTP/1.1 200 OK":
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response status is not exact success"
            )
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if not line or line[0] in " \t" or ": " not in line:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS response header framing differs"
                )
            name, value = line.split(": ", 1)
            if name in headers:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS response contains duplicate headers"
                )
            headers[name] = value
        expected_names = {
            "Content-Type",
            "Content-Length",
            "Cache-Control",
            "Connection",
            "X-Content-Type-Options",
        }
        if (
            set(headers) != expected_names
            or headers["Content-Type"]
            != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_CONTENT_TYPE
            or headers["Cache-Control"] != "no-store"
            or headers["Connection"] != "close"
            or headers["X-Content-Type-Options"] != "nosniff"
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response metadata differs"
            )
        length_text = headers["Content-Length"]
        try:
            content_length = int(length_text, 10)
        except ValueError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response content length is invalid"
            ) from exc
        if (
            str(content_length) != length_text
            or not 0
            < content_length
            <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES
            or len(initial_body) > content_length
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response body length is invalid or oversized"
            )
        body = bytearray(initial_body)
        while len(body) < content_length:
            tls_socket.settimeout(self._remaining(started=started, deadline=deadline))
            chunk = tls_socket.recv(content_length - len(body))
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS response body is truncated"
                )
            body.extend(chunk)
        tls_socket.settimeout(self._remaining(started=started, deadline=deadline))
        if tls_socket.recv(1):
            raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                "audit HTTPS response has trailing bytes"
            )
        return bytes(body)

    def __call__(self, envelope_bytes: bytes) -> bytes:
        with self._lock:
            verification_time = self._utc()
            try:
                event = verify_nano3_fixture_k230_monotonic_authority_audit_event(
                    envelope_bytes=envelope_bytes,
                    profile=self.audit_profile,
                    verification_time_utc=verification_time,
                )
            except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS request is not a fresh signed event"
                ) from exc
            request = self._request_bytes(envelope_bytes)
            started = self._monotonic()
            deadline = started + NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_TIMEOUT_SECONDS
            raw_socket: socket.socket | None = None
            tls_socket: ssl.SSLSocket | None = None
            try:
                raw_socket = self._dialer(
                    self.address,
                    self.port,
                    self._remaining(started=started, deadline=deadline),
                )
                if not isinstance(raw_socket, socket.socket):
                    raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                        "audit dialer returned an invalid socket"
                    )
                if self._verify_socket_peer and _peer_address(raw_socket) != self.address:
                    raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                        "audit socket peer differs from the signed literal IP"
                    )
                raw_socket.settimeout(self._remaining(started=started, deadline=deadline))
                tls_socket = self._context.wrap_socket(
                    raw_socket,
                    server_hostname=str(self.address),
                )
                raw_socket = None
                if (
                    tls_socket.version() != "TLSv1.3"
                    or tls_socket.selected_alpn_protocol() != "http/1.1"
                    or _peer_spki_sha256(tls_socket) != self.server_spki_sha256
                ):
                    raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                        "audit TLS version, ALPN, or signed server SPKI differs"
                    )
                tls_socket.settimeout(self._remaining(started=started, deadline=deadline))
                tls_socket.sendall(request)
                response = self._read_response(
                    tls_socket,
                    started=started,
                    deadline=deadline,
                )
            except Nano3FixtureK230MonotonicAuthorityAuditHttpsError:
                raise
            except (OSError, ssl.SSLError, ValueError) as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit TLS 1.3 mTLS exchange failed closed"
                ) from exc
            finally:
                if tls_socket is not None:
                    tls_socket.close()
                if raw_socket is not None:
                    raw_socket.close()
            try:
                verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
                    event=event,
                    acknowledgement_envelope_bytes=response,
                    profile=self.audit_profile,
                    verification_time_utc=self._utc(),
                )
            except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditHttpsError(
                    "audit HTTPS response is not the exact signed durable acknowledgement"
                ) from exc
            return response


def load_nano3_fixture_k230_monotonic_authority_audit_https_exchange(
    *,
    filesystem_root: Path,
) -> Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange:
    """Load fixed package-v7 credentials and construct the production exchange."""

    credentials = load_nano3_fixture_k230_monotonic_authority_credentials(
        filesystem_root=filesystem_root
    )
    return Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(credentials=credentials)


if not (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_TIMEOUT_SECONDS
    < NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS
):
    raise RuntimeError("audit HTTPS total deadline must remain below signed event freshness")


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_CONTENT_TYPE",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_TIMEOUT_SECONDS",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_MAX_HEADER_BYTES",
    "Nano3FixtureK230MonotonicAuthorityAuditHttpsError",
    "Nano3FixtureK230MonotonicAuthorityAuditHttpsPosture",
    "Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange",
    "load_nano3_fixture_k230_monotonic_authority_audit_https_exchange",
]
