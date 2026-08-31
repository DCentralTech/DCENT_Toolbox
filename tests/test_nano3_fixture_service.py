from __future__ import annotations

import base64
import datetime
import hashlib
import os
from dataclasses import replace

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from dcent_toolbox.core import nano3_fixture_agent as agent_module
from dcent_toolbox.core import nano3_fixture_mutation_protocol as protocol
from dcent_toolbox.core import nano3_fixture_service as service_module


FIXTURE_ID = "fixture-dcent-0017"
LISTEN_IP = "10.23.0.17"
REQUEST_BODY = b'{"schema":"signed-test-request"}\n'
REQUEST_SIGNATURE = b"R" * 64


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _spki_sha256(certificate: x509.Certificate) -> str:
    raw = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(raw).hexdigest()


def _certificate_material(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    not_before = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    not_after = datetime.datetime(2035, 1, 1, tzinfo=datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DCENT Fixture Test CA")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    def issue(common_name, usage):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
        )
        if usage == ExtendedKeyUsageOID.SERVER_AUTH:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName("fixture-17.production.dcent.test")]
                ),
                critical=False,
            )
        return key, builder.sign(ca_key, hashes.SHA256())

    server_key, server_certificate = issue(
        "fixture-17.production.dcent.test",
        ExtendedKeyUsageOID.SERVER_AUTH,
    )
    client_key, client_certificate = issue(
        "fixture-requester-17",
        ExtendedKeyUsageOID.CLIENT_AUTH,
    )
    ca_path = (tmp_path / "fixture-ca.pem").resolve()
    server_certificate_path = (tmp_path / "fixture-server.pem").resolve()
    server_key_path = (tmp_path / "fixture-server.key").resolve()
    client_certificate_path = (tmp_path / "fixture-client.pem").resolve()
    client_key_path = (tmp_path / "fixture-client.key").resolve()
    ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    server_certificate_path.write_bytes(
        server_certificate.public_bytes(serialization.Encoding.PEM)
    )
    server_key_path.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    client_certificate_path.write_bytes(
        client_certificate.public_bytes(serialization.Encoding.PEM)
    )
    client_key_path.write_bytes(
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(server_key_path, 0o600)
    os.chmod(client_key_path, 0o600)
    return {
        "ca_path": ca_path,
        "server_certificate_path": server_certificate_path,
        "server_key_path": server_key_path,
        "client_certificate_path": client_certificate_path,
        "client_key_path": client_key_path,
        "server_certificate": server_certificate,
        "client_certificate_der": client_certificate.public_bytes(
            serialization.Encoding.DER
        ),
        "client_spki_sha256": _spki_sha256(client_certificate),
        "client_key": client_key,
    }


def _memory_tls_handshake(server_context, client_context):
    server_in = service_module.ssl.MemoryBIO()
    server_out = service_module.ssl.MemoryBIO()
    client_in = service_module.ssl.MemoryBIO()
    client_out = service_module.ssl.MemoryBIO()
    server = server_context.wrap_bio(server_in, server_out, server_side=True)
    client = client_context.wrap_bio(
        client_in,
        client_out,
        server_side=False,
        server_hostname="fixture-17.production.dcent.test",
    )
    server_done = False
    client_done = False
    for _iteration in range(100):
        if not client_done:
            try:
                client.do_handshake()
                client_done = True
            except service_module.ssl.SSLWantReadError:
                pass
        client_bytes = client_out.read()
        if client_bytes:
            server_in.write(client_bytes)
        if not server_done:
            try:
                server.do_handshake()
                server_done = True
            except service_module.ssl.SSLWantReadError:
                pass
        server_bytes = server_out.read()
        if server_bytes:
            client_in.write(server_bytes)
        if server_done and client_done:
            return server, client
    raise AssertionError("in-memory TLS handshake did not terminate")


def _endpoint_profile(server_spki_sha256):
    fixture_key = Ed25519PrivateKey.generate()
    requester_key = Ed25519PrivateKey.generate()
    fixture_public_key = _raw_public_key(fixture_key)
    requester_public_key = _raw_public_key(requester_key)
    return protocol.Nano3FixtureMutationEndpointProfile(
        endpoint_url=(
            "https://fixture-17.production.dcent.test:9443"
            "/v1/nano3/mutations"
        ),
        fixture_asset_id=FIXTURE_ID,
        fixture_key_id="ed25519-sha256:"
        + hashlib.sha256(fixture_public_key).hexdigest(),
        fixture_public_key=fixture_public_key,
        tls_server_spki_sha256=server_spki_sha256,
        controller_firmware_sha256="3" * 64,
        requester_key_id="ed25519-sha256:"
        + hashlib.sha256(requester_public_key).hexdigest(),
        requester_public_key=requester_public_key,
    )


def _server_profile(tmp_path):
    material = _certificate_material(tmp_path)
    endpoint = _endpoint_profile(_spki_sha256(material["server_certificate"]))
    profile = service_module.Nano3FixtureHttpsServerProfile(
        endpoint_profile=endpoint,
        listen_ip=LISTEN_IP,
        requester_tls_client_spki_sha256=material["client_spki_sha256"],
        ca_bundle_path=material["ca_path"],
        server_certificate_path=material["server_certificate_path"],
        server_private_key_path=material["server_key_path"],
        connection_timeout_seconds=7,
    )
    return profile, material


def _terminal():
    return agent_module.Nano3FixtureAgentTerminal(
        record_bytes=b'{"schema":"signed-terminal"}\n',
        signature=b"S" * 64,
        request_sha256="a" * 64,
        response_sha256="b" * 64,
        outcome="refused-before-usb",
        mutation_latch_crossed=False,
        stages=(),
        readback_sha256=(),
    )


def _agent(endpoint_profile, *, result=None, error=None):
    agent = object.__new__(agent_module.Nano3FixtureAgent)
    agent._profile = endpoint_profile
    calls = []

    def process(*, record_bytes, signature):
        calls.append((record_bytes, signature))
        if error is not None:
            raise error
        return _terminal() if result is None else result

    agent.process = process
    return agent, calls


def _headers(*, length=len(REQUEST_BODY)):
    return (
        ("Host", "fixture-17.production.dcent.test:9443"),
        ("Accept", protocol.NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE),
        ("Accept-Encoding", "identity"),
        ("Content-Type", protocol.NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE),
        ("Content-Length", str(length)),
        (
            protocol.NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER,
            base64.b64encode(REQUEST_SIGNATURE).decode("ascii"),
        ),
        ("User-Agent", "python-httpx/test"),
    )


def _request(material, **updates):
    values = {
        "method": "POST",
        "target": protocol.NANO3_FIXTURE_MUTATION_ENDPOINT_PATH,
        "headers": _headers(),
        "body": REQUEST_BODY,
        "peer_certificate_der": material["client_certificate_der"],
    }
    values.update(updates)
    return service_module.Nano3FixtureHttpRequest(**values)


def _service(tmp_path, *, result=None, error=None):
    profile, material = _server_profile(tmp_path)
    agent, calls = _agent(profile.endpoint_profile, result=result, error=error)
    service = service_module.Nano3FixtureMutationService(
        profile=profile,
        agent=agent,
    )
    return service, profile, material, calls


def _replace_header(headers, name, value):
    return tuple(
        (header_name, value if header_name.lower() == name.lower() else header_value)
        for header_name, header_value in headers
    )


def test_service_accepts_the_exact_client_contract_and_returns_only_terminal_bytes(
    tmp_path,
):
    service, _profile, material, calls = _service(tmp_path)

    response = service.handle(_request(material))

    assert calls == [(REQUEST_BODY, REQUEST_SIGNATURE)]
    assert response.status_code == 200
    assert response.body == _terminal().record_bytes
    assert dict(response.headers)["Content-Type"] == (
        protocol.NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE
    )
    assert dict(response.headers)[
        protocol.NANO3_FIXTURE_MUTATION_RESPONSE_SIGNATURE_HEADER
    ] == base64.b64encode(b"S" * 64).decode("ascii")
    assert dict(response.headers)["Content-Encoding"] == "identity"
    assert dict(response.headers)["Connection"] == "close"
    assert response.peer_tls_client_spki_sha256 == material["client_spki_sha256"]
    assert response.authorizes_host_device_contact is False
    assert response.authorizes_host_mutation is False
    assert response.host_usb_transport is None


def test_httpx_client_wire_headers_are_accepted_without_normalization(tmp_path):
    service, profile, _material, calls = _service(tmp_path)
    with httpx.Client(trust_env=False) as client:
        request = client.build_request(
            "POST",
            profile.endpoint_profile.endpoint_url,
            content=REQUEST_BODY,
            headers={
                "Accept": protocol.NANO3_FIXTURE_MUTATION_RESPONSE_MEDIA_TYPE,
                "Accept-Encoding": "identity",
                "Content-Type": protocol.NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE,
                protocol.NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER: (
                    base64.b64encode(REQUEST_SIGNATURE).decode("ascii")
                ),
            },
        )

    assert service.expected_body_bytes(
        method=request.method,
        target=request.url.raw_path.decode("ascii"),
        headers=tuple(request.headers.multi_items()),
    ) == len(REQUEST_BODY)
    assert calls == []


@pytest.mark.parametrize(
    "field, value, status",
    (
        ("method", "GET", 405),
        ("target", "/v1/nano3/mutations?job=1", 404),
    ),
)
def test_service_rejects_wrong_method_or_target_before_agent(
    tmp_path, field, value, status
):
    service, _profile, material, calls = _service(tmp_path)
    request = _request(material, **{field: value})

    with pytest.raises(service_module.Nano3FixtureServiceError) as error:
        service.handle(request)

    assert error.value.http_status == status
    assert calls == []


@pytest.mark.parametrize(
    "name, value, status",
    (
        ("Host", "fixture-18.production.dcent.test:9443", 400),
        ("Accept", "*/*", 406),
        ("Accept-Encoding", "gzip", 406),
        (
            "Content-Type",
            protocol.NANO3_FIXTURE_MUTATION_REQUEST_MEDIA_TYPE + "; charset=utf-8",
            415,
        ),
        ("Content-Length", "033", 400),
        ("Content-Length", "0", 413),
        (
            "Content-Length",
            str(protocol.NANO3_FIXTURE_MUTATION_MAX_REQUEST_BYTES + 1),
            413,
        ),
        ("User-Agent", "non-ascii-é", 400),
    ),
)
def test_service_rejects_noncanonical_required_headers_before_agent(
    tmp_path, name, value, status
):
    service, _profile, material, calls = _service(tmp_path)
    headers = _replace_header(_headers(), name, value)

    with pytest.raises(service_module.Nano3FixtureServiceError) as error:
        service.handle(_request(material, headers=headers))

    assert error.value.http_status == status
    assert calls == []


def test_service_rejects_duplicate_unknown_or_missing_headers(tmp_path):
    service, _profile, material, calls = _service(tmp_path)
    cases = (
        _headers() + (("Content-Length", str(len(REQUEST_BODY))),),
        _headers() + (("Transfer-Encoding", "chunked"),),
        tuple(item for item in _headers() if item[0] != "Accept"),
    )

    for headers in cases:
        with pytest.raises(service_module.Nano3FixtureServiceError):
            service.handle(_request(material, headers=headers))

    assert calls == []


def test_service_rejects_body_length_signature_and_peer_spki_before_agent(tmp_path):
    service, _profile, material, calls = _service(tmp_path)
    wrong_material = _certificate_material(tmp_path / "wrong-peer")
    invalid_signature_headers = _replace_header(
        _headers(),
        protocol.NANO3_FIXTURE_MUTATION_REQUEST_SIGNATURE_HEADER,
        base64.b64encode(b"short").decode("ascii"),
    )
    cases = (
        (_request(material, body=REQUEST_BODY[:-1]), 400),
        (_request(material, headers=invalid_signature_headers), 400),
        (
            _request(
                material,
                peer_certificate_der=wrong_material["client_certificate_der"],
            ),
            403,
        ),
        (_request(material, peer_certificate_der=b"not DER"), 403),
    )

    for request, status in cases:
        with pytest.raises(service_module.Nano3FixtureServiceError) as error:
            service.handle(request)
        assert error.value.http_status == status

    assert calls == []


def test_service_maps_agent_refusal_and_nonterminal_failure_without_false_success(
    tmp_path,
):
    refusal_service, _profile, material, refusal_calls = _service(
        tmp_path / "refusal",
        error=agent_module.Nano3FixtureAgentError("durable counter mismatch"),
    )
    with pytest.raises(service_module.Nano3FixtureServiceError) as refusal:
        refusal_service.handle(_request(material))
    assert refusal.value.http_status == 409
    assert len(refusal_calls) == 1

    failure_service, _profile, material, failure_calls = _service(
        tmp_path / "failure",
        error=RuntimeError("signer unavailable"),
    )
    with pytest.raises(service_module.Nano3FixtureServiceError) as failure:
        failure_service.handle(_request(material))
    assert failure.value.http_status == 503
    assert len(failure_calls) == 1


@pytest.mark.parametrize(
    "result",
    (
        object(),
        replace(_terminal(), signature=b"short"),
        replace(_terminal(), record_bytes=b""),
        replace(
            _terminal(),
            record_bytes=b"x" * (
                protocol.NANO3_FIXTURE_MUTATION_MAX_RESPONSE_BYTES + 1
            ),
        ),
    ),
)
def test_service_rejects_malformed_agent_terminal_objects(tmp_path, result):
    service, _profile, material, calls = _service(tmp_path, result=result)

    with pytest.raises(service_module.Nano3FixtureServiceError) as error:
        service.handle(_request(material))

    assert error.value.http_status == 503
    assert len(calls) == 1


def test_service_requires_the_exact_profile_matched_agent(tmp_path):
    profile, material = _server_profile(tmp_path)
    wrong_endpoint = replace(
        profile.endpoint_profile,
        fixture_asset_id="fixture-dcent-0099",
    )
    wrong_agent, _calls = _agent(wrong_endpoint)

    with pytest.raises(service_module.Nano3FixtureServiceError, match="profiles differ"):
        service_module.Nano3FixtureMutationService(
            profile=profile,
            agent=wrong_agent,
        )
    with pytest.raises(service_module.Nano3FixtureServiceError, match="exact Nano"):
        service_module.Nano3FixtureMutationService(
            profile=profile,
            agent=object(),  # type: ignore[arg-type]
        )
    assert material["client_certificate_der"]


def test_tls_context_is_tls13_only_mtls_required_and_server_spki_pinned(tmp_path):
    profile, _material = _server_profile(tmp_path)

    context = service_module.build_nano3_fixture_server_tls_context(profile)

    assert context.minimum_version == service_module.ssl.TLSVersion.TLSv1_3
    assert context.maximum_version == service_module.ssl.TLSVersion.TLSv1_3
    assert context.verify_mode == service_module.ssl.CERT_REQUIRED
    assert context.options & getattr(service_module.ssl, "OP_NO_COMPRESSION", 0)

    wrong_pin = replace(
        profile,
        endpoint_profile=replace(
            profile.endpoint_profile,
            tls_server_spki_sha256="f" * 64,
        ),
    )
    with pytest.raises(service_module.Nano3FixtureServiceError, match="SPKI pin"):
        service_module.build_nano3_fixture_server_tls_context(wrong_pin)


def test_tls_context_completes_only_tls13_http11_with_a_client_certificate(tmp_path):
    profile, material = _server_profile(tmp_path)
    server_context = service_module.build_nano3_fixture_server_tls_context(profile)
    client_context = service_module.ssl.SSLContext(
        service_module.ssl.PROTOCOL_TLS_CLIENT
    )
    client_context.minimum_version = service_module.ssl.TLSVersion.TLSv1_3
    client_context.maximum_version = service_module.ssl.TLSVersion.TLSv1_3
    client_context.check_hostname = False
    client_context.verify_mode = service_module.ssl.CERT_REQUIRED
    client_context.load_verify_locations(cafile=str(material["ca_path"]))
    client_context.load_cert_chain(
        certfile=str(material["client_certificate_path"]),
        keyfile=str(material["client_key_path"]),
    )
    client_context.set_alpn_protocols([service_module.NANO3_FIXTURE_SERVICE_ALPN])

    server, client = _memory_tls_handshake(server_context, client_context)

    assert server.version() == "TLSv1.3"
    assert client.version() == "TLSv1.3"
    assert server.selected_alpn_protocol() == service_module.NANO3_FIXTURE_SERVICE_ALPN
    peer_der = server.getpeercert(binary_form=True)
    assert protocol.nano3_fixture_mutation_tls_spki_sha256(peer_der) == (
        material["client_spki_sha256"]
    )


def test_tls_context_rejects_a_client_without_a_certificate(tmp_path):
    profile, material = _server_profile(tmp_path)
    server_context = service_module.build_nano3_fixture_server_tls_context(profile)
    client_context = service_module.ssl.SSLContext(
        service_module.ssl.PROTOCOL_TLS_CLIENT
    )
    client_context.minimum_version = service_module.ssl.TLSVersion.TLSv1_3
    client_context.maximum_version = service_module.ssl.TLSVersion.TLSv1_3
    client_context.check_hostname = False
    client_context.verify_mode = service_module.ssl.CERT_REQUIRED
    client_context.load_verify_locations(cafile=str(material["ca_path"]))
    client_context.set_alpn_protocols([service_module.NANO3_FIXTURE_SERVICE_ALPN])

    with pytest.raises(service_module.ssl.SSLError):
        _memory_tls_handshake(server_context, client_context)


@pytest.mark.parametrize(
    "updates, message",
    (
        ({"listen_ip": "127.0.0.1"}, "private non-loopback"),
        ({"listen_ip": "0.0.0.0"}, "private non-loopback"),
        ({"listen_ip": "8.8.8.8"}, "private non-loopback"),
        ({"connection_timeout_seconds": 0}, "timeout"),
        ({"connection_timeout_seconds": 31}, "timeout"),
        ({"requester_tls_client_spki_sha256": "0" * 64}, "SHA-256"),
    ),
)
def test_service_profile_rejects_unsafe_listen_timeout_or_peer_pin(
    tmp_path, updates, message
):
    profile, _material = _server_profile(tmp_path)
    changed = replace(profile, **updates)
    agent, _calls = _agent(changed.endpoint_profile)

    with pytest.raises(service_module.Nano3FixtureServiceError, match=message):
        service_module.Nano3FixtureMutationService(
            profile=changed,
            agent=agent,
        )


def test_service_profile_rejects_hardlinked_private_key(tmp_path):
    profile, _material = _server_profile(tmp_path)
    alias = (tmp_path / "server-key-alias").resolve()
    os.link(profile.server_private_key_path, alias)
    agent, _calls = _agent(profile.endpoint_profile)

    with pytest.raises(service_module.Nano3FixtureServiceError, match="one regular"):
        service_module.Nano3FixtureMutationService(profile=profile, agent=agent)


def test_service_positive_authority_fields_are_not_constructible():
    profile_fields = service_module.Nano3FixtureHttpsServerProfile.__dataclass_fields__
    response_fields = (
        service_module.Nano3FixtureHttpTerminalResponse.__dataclass_fields__
    )
    for name in (
        "physical_fixture_proven",
        "rollback_protected_state_proven",
        "exclusive_usb_custody_proven",
        "authorizes_host_device_contact",
        "authorizes_host_mutation",
    ):
        assert profile_fields[name].init is False
        assert response_fields[name].init is False
    assert response_fields["host_usb_transport"].init is False
