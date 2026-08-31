# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import runpy
import socket
import ssl
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_https as https
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_protocol as audit
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_credentials as credentials


_CREDENTIAL_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_credentials.py"))
)
_stage = _CREDENTIAL_TEST["_stage"]
_SINK_PRIVATE = Ed25519PrivateKey.from_private_bytes(b"u" * 32)
_NOW = 1_787_465_601


def _loaded(tmp_path, monkeypatch: pytest.MonkeyPatch, **kwargs):
    item, profile, built, material, root, directory = _stage(
        tmp_path,
        monkeypatch,
        **kwargs,
    )
    loaded = credentials.load_nano3_fixture_k230_monotonic_authority_credentials(
        filesystem_root=root
    )
    return item, profile, built, material, root, directory, loaded


def _event(item, profile: audit.Nano3FixtureK230MonotonicAuthorityAuditProfile):
    value = audit.build_nano3_fixture_k230_monotonic_authority_audit_event(
        profile=profile,
        event_id="00000000-0000-4000-8000-000000000991",
        event_type="startup_state_join",
        sequence=1,
        predecessor_ack_sha256=audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256,
        occurred_at_utc=_NOW,
        journal_revision=1,
        journal_phase="committed",
        committed_counter=0,
        detail_sha256=hashlib.sha256(b"transport-live-test").hexdigest(),
        authority_signer=item.authority_private.sign,
    )
    envelope = audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
        value
    )
    return value, envelope


def _read_request(tls_socket: ssl.SSLSocket) -> tuple[bytes, bytes]:
    buffer = bytearray()
    marker = b"\r\n\r\n"
    while marker not in buffer:
        chunk = tls_socket.recv(4096)
        if not chunk:
            raise RuntimeError("test audit client closed before request headers")
        buffer.extend(chunk)
        if len(buffer) > 64 * 1024:
            raise RuntimeError("test audit request headers exceeded bound")
    raw_head, body = bytes(buffer).split(marker, 1)
    content_length = None
    for line in raw_head.split(b"\r\n")[1:]:
        if line.startswith(b"Content-Length: "):
            content_length = int(line.removeprefix(b"Content-Length: "), 10)
    if content_length is None:
        raise RuntimeError("test audit request lacks content length")
    while len(body) < content_length:
        chunk = tls_socket.recv(content_length - len(body))
        if not chunk:
            raise RuntimeError("test audit request body is truncated")
        body += chunk
    if len(body) != content_length:
        raise RuntimeError("test audit request has trailing bytes")
    return raw_head, body


def _response(body: bytes, *, status: str = "HTTP/1.1 200 OK", extra: bytes = b"") -> bytes:
    return (
        status.encode("ascii")
        + b"\r\n"
        + b"Content-Type: "
        + https.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_HTTPS_CONTENT_TYPE.encode("ascii")
        + b"\r\n"
        + f"Content-Length: {len(body)}\r\n".encode("ascii")
        + b"Cache-Control: no-store\r\n"
        + b"Connection: close\r\n"
        + b"X-Content-Type-Options: nosniff\r\n"
        + extra
        + b"\r\n"
        + body
    )


def _server(
    tmp_path: Path,
    *,
    material: dict[str, bytes | str],
    ca_path: Path,
    handler,
    maximum_tls_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
):
    certificate_path = tmp_path / "audit-server.pem"
    key_path = tmp_path / "audit-server-key.pem"
    certificate_path.write_bytes(material["audit_server_certificate"])
    key_path.write_bytes(material["audit_server_key"])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = maximum_tls_version
    context.maximum_version = maximum_tls_version
    context.verify_mode = ssl.CERT_REQUIRED
    context.verify_flags |= getattr(ssl, "VERIFY_X509_STRICT", 0)
    context.options |= getattr(ssl, "OP_NO_COMPRESSION", 0)
    context.options |= getattr(ssl, "OP_NO_TICKET", 0)
    context.set_alpn_protocols(["http/1.1"])
    context.load_verify_locations(cafile=str(ca_path))
    context.load_cert_chain(certfile=str(certificate_path), keyfile=str(key_path))

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(5.0)
    port = listener.getsockname()[1]
    state: dict[str, object] = {}

    def serve() -> None:
        try:
            raw, _peer = listener.accept()
            raw.settimeout(5.0)
            with context.wrap_socket(raw, server_side=True) as tls_socket:
                state["tls_version"] = tls_socket.version()
                state["alpn"] = tls_socket.selected_alpn_protocol()
                state["client_certificate"] = tls_socket.getpeercert(binary_form=True)
                handler(tls_socket, state)
        except BaseException as exc:
            state["error"] = exc
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def dialer(_address, _port, timeout: float) -> socket.socket:
        state["dial_target"] = (str(_address), _port)
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)

    return dialer, state, thread


def _join(
    thread: threading.Thread, state: dict[str, object], *, error_allowed: bool = False
) -> None:
    thread.join(timeout=6.0)
    assert not thread.is_alive()
    if not error_allowed and "error" in state:
        raise state["error"]


def test_factory_binds_signed_endpoint_credentials_and_fail_closed_posture(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, _built, _material_value, root, _directory, _loaded_value = _loaded(
        tmp_path, monkeypatch
    )
    exchange = https.load_nano3_fixture_k230_monotonic_authority_audit_https_exchange(
        filesystem_root=root
    )

    assert exchange.endpoint_url == profile.audit_endpoint_url
    assert str(exchange.address) == "10.41.0.2"
    assert exchange.port == 9445
    assert exchange.server_spki_sha256 == profile.audit_tls_server_spki_sha256
    assert exchange.posture.tls_1_3_only_required is True
    assert exchange.posture.mutual_tls_required is True
    assert exchange.posture.total_deadline_seconds < (
        audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_TTL_SECONDS
    )
    assert exchange.posture.live_exchange_proven is False
    assert exchange.posture.production_credentials_proven is False
    assert exchange.posture.authorizes_device_contact is False
    assert exchange.posture.authorizes_mutation is False


def test_live_tls13_mtls_spki_and_exact_http_exchange(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _package_profile, _built, material, _root, _directory, loaded = _loaded(
        tmp_path, monkeypatch
    )
    probe = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _utc_clock=lambda: _NOW + 1,
    )
    event, envelope = _event(item, probe.audit_profile)

    def handler(tls_socket: ssl.SSLSocket, state: dict[str, object]) -> None:
        raw_head, body = _read_request(tls_socket)
        state["request_head"] = raw_head
        state["request_body"] = body
        acknowledgement = audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
            event_envelope_bytes=body,
            profile=probe.audit_profile,
            accepted_at_utc=_NOW + 1,
            expected_sequence=1,
            expected_predecessor_ack_sha256=(
                audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256
            ),
            sink_signer=_SINK_PRIVATE.sign,
        )
        state["acknowledgement"] = acknowledgement
        tls_socket.sendall(_response(acknowledgement.envelope_bytes))

    dialer, state, thread = _server(
        tmp_path,
        material=material,
        ca_path=loaded.audit_ca_bundle_path,
        handler=handler,
    )
    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _utc_clock=lambda: _NOW + 1,
        _verify_socket_peer=False,
    )
    response = exchange(envelope)
    _join(thread, state)

    assert response == state["acknowledgement"].envelope_bytes
    assert state["tls_version"] == "TLSv1.3"
    assert state["alpn"] == "http/1.1"
    assert state["client_certificate"]
    assert state["dial_target"] == ("10.41.0.2", 9445)
    assert state["request_body"] == envelope
    assert state["request_head"] == (
        b"POST /v1/dcent/nano3/authority-audit HTTP/1.1\r\n"
        b"Host: 10.41.0.2:9445\r\n"
        b"Content-Type: application/vnd.dcent.nano3.authority-audit-envelope+json\r\n"
        b"Accept: application/vnd.dcent.nano3.authority-audit-envelope+json\r\n"
        + f"Content-Length: {len(envelope)}\r\n".encode("ascii")
        + b"Cache-Control: no-store\r\n"
        b"Connection: close\r\n"
        b"X-Content-Type-Options: nosniff"
    )
    verified = audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
        event=event,
        acknowledgement_envelope_bytes=response,
        profile=exchange.audit_profile,
        verification_time_utc=_NOW + 1,
    )
    assert verified.sequence == 1


def test_signed_wrong_server_spki_refuses_before_http_request(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, material, _root, _directory, loaded = _loaded(
        tmp_path,
        monkeypatch,
        audit_tls_server_spki_sha256="d" * 64,
    )
    probe = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _utc_clock=lambda: _NOW + 1,
    )
    _event_value, envelope = _event(item, probe.audit_profile)

    def handler(tls_socket: ssl.SSLSocket, state: dict[str, object]) -> None:
        state["request_byte"] = tls_socket.recv(1)

    dialer, state, thread = _server(
        tmp_path,
        material=material,
        ca_path=loaded.audit_ca_bundle_path,
        handler=handler,
    )
    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _utc_clock=lambda: _NOW + 1,
        _verify_socket_peer=False,
    )
    with pytest.raises(
        https.Nano3FixtureK230MonotonicAuthorityAuditHttpsError,
        match="SPKI differs",
    ):
        exchange(envelope)
    _join(thread, state, error_allowed=True)
    assert state.get("request_byte", b"") == b""


def test_tls12_only_sink_is_refused(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    item, _profile, _built, material, _root, _directory, loaded = _loaded(tmp_path, monkeypatch)
    probe = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _utc_clock=lambda: _NOW + 1,
    )
    _event_value, envelope = _event(item, probe.audit_profile)
    dialer, state, thread = _server(
        tmp_path,
        material=material,
        ca_path=loaded.audit_ca_bundle_path,
        handler=lambda _socket, _state: None,
        maximum_tls_version=ssl.TLSVersion.TLSv1_2,
    )
    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _utc_clock=lambda: _NOW + 1,
        _verify_socket_peer=False,
    )
    with pytest.raises(
        https.Nano3FixtureK230MonotonicAuthorityAuditHttpsError,
        match="failed closed",
    ):
        exchange(envelope)
    _join(thread, state, error_allowed=True)
    assert isinstance(state.get("error"), ssl.SSLError)


@pytest.mark.parametrize("failure", ["status", "extra_header", "tampered_ack", "oversized"])
def test_non_exact_http_or_ack_response_is_refused(
    tmp_path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    item, _profile, _built, material, _root, _directory, loaded = _loaded(tmp_path, monkeypatch)
    probe = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _utc_clock=lambda: _NOW + 1,
    )
    _event_value, envelope = _event(item, probe.audit_profile)

    def handler(tls_socket: ssl.SSLSocket, _state: dict[str, object]) -> None:
        _raw_head, body = _read_request(tls_socket)
        acknowledgement = audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
            event_envelope_bytes=body,
            profile=probe.audit_profile,
            accepted_at_utc=_NOW + 1,
            expected_sequence=1,
            expected_predecessor_ack_sha256=(
                audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256
            ),
            sink_signer=_SINK_PRIVATE.sign,
        ).envelope_bytes
        if failure == "status":
            raw = _response(acknowledgement, status="HTTP/1.1 302 Found")
        elif failure == "extra_header":
            raw = _response(acknowledgement, extra=b"Server: forbidden\r\n")
        elif failure == "tampered_ack":
            raw = _response(acknowledgement[:-1] + b" ")
        else:
            raw = _response(b"x").replace(
                b"Content-Length: 1\r\n",
                f"Content-Length: {audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_MAX_ENVELOPE_BYTES + 1}\r\n".encode(
                    "ascii"
                ),
            )
        tls_socket.sendall(raw)

    dialer, state, thread = _server(
        tmp_path,
        material=material,
        ca_path=loaded.audit_ca_bundle_path,
        handler=handler,
    )
    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _utc_clock=lambda: _NOW + 1,
        _verify_socket_peer=False,
    )
    with pytest.raises(https.Nano3FixtureK230MonotonicAuthorityAuditHttpsError):
        exchange(envelope)
    _join(thread, state)


def test_invalid_event_refuses_before_dial(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    _item, _profile, _built, _material_value, _root, _directory, loaded = _loaded(
        tmp_path, monkeypatch
    )
    called = False

    def dialer(_address, _port, _timeout):
        nonlocal called
        called = True
        raise AssertionError("invalid event reached the network")

    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _utc_clock=lambda: _NOW + 1,
    )
    with pytest.raises(
        https.Nano3FixtureK230MonotonicAuthorityAuditHttpsError,
        match="not a fresh signed event",
    ):
        exchange(b"{}\n")
    assert called is False


def test_production_peer_address_check_rejects_redirected_socket(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, material, _root, _directory, loaded = _loaded(tmp_path, monkeypatch)
    probe = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _utc_clock=lambda: _NOW + 1,
    )
    _event_value, envelope = _event(item, probe.audit_profile)
    dialer, state, thread = _server(
        tmp_path,
        material=material,
        ca_path=loaded.audit_ca_bundle_path,
        handler=lambda _socket, _state: None,
    )
    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _utc_clock=lambda: _NOW + 1,
    )
    with pytest.raises(
        https.Nano3FixtureK230MonotonicAuthorityAuditHttpsError,
        match="peer differs",
    ):
        exchange(envelope)
    _join(thread, state, error_allowed=True)


def test_total_deadline_cannot_reset_between_io_phases(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _profile, _built, _material_value, _root, _directory, loaded = _loaded(
        tmp_path, monkeypatch
    )
    times = iter([0.0, 0.0, 5.0])
    probe = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _utc_clock=lambda: _NOW + 1,
    )
    _event_value, envelope = _event(item, probe.audit_profile)

    def dialer(_address, _port, _timeout):
        return socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    exchange = https.Nano3FixtureK230MonotonicAuthorityAuditHttpsExchange(
        credentials=loaded,
        _dialer=dialer,
        _monotonic_clock=lambda: next(times),
        _utc_clock=lambda: _NOW + 1,
        _verify_socket_peer=False,
    )
    with pytest.raises(
        https.Nano3FixtureK230MonotonicAuthorityAuditHttpsError,
        match="total deadline",
    ):
        exchange(envelope)


def test_transport_has_no_generic_http_client_or_device_boundary_import() -> None:
    source = Path(https.__file__).read_text(encoding="utf-8")
    assert "httpx" not in source
    assert "urllib.request" not in source
    assert "dcent_toolbox.transport" not in source
    assert "authorizes_device_contact: bool = field(default=False, init=False)" in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
