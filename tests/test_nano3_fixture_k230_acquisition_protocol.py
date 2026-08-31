# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from dcent_toolbox.core import nano3_fixture_k230_acquisition_protocol as protocol
from dcent_toolbox.core.nano3_fixture_k230_session import (
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
)


_SESSION_TEST = runpy.run_path(str(Path(__file__).with_name("test_nano3_fixture_k230_session.py")))
_environment = _SESSION_TEST["_environment"]
_acquirer = _SESSION_TEST["_acquirer"]


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    case = _environment(tmp_path, monkeypatch)
    case.ticket_bytes = canonical_nano3_fixture_k230_acquisition_ticket_bytes(case.ticket)
    case.acquired = _acquirer(case).acquire(
        ticket=case.ticket,
        ticket_signature=case.ticket_signature,
        loader=case.loader,
    )
    case.envelope = protocol.build_nano3_fixture_k230_acquisition_response(
        response_id="00000000-0000-4000-8000-000000000401",
        ticket_bytes=case.ticket_bytes,
        ticket_signature=case.ticket_signature,
        acquired=case.acquired,
        endpoint_profile=case.agent.endpoint_profile,
        acquisition_profile=case.profile,
        issued_at_utc=104,
        signer=case.private_key.sign,
    )
    return case


def _resign(case: SimpleNamespace, response):
    raw = protocol.canonical_nano3_fixture_k230_acquisition_response_bytes(response)
    return raw, case.private_key.sign(raw)


def test_response_round_trip_and_submission_return_only_verified_evidence(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(tmp_path, monkeypatch)
    response, first_usb = protocol.verify_nano3_fixture_k230_acquisition_response(
        record_bytes=case.envelope.record_bytes,
        signature=case.envelope.signature,
        ticket_bytes=case.ticket_bytes,
        ticket_signature=case.ticket_signature,
        endpoint_profile=case.agent.endpoint_profile,
        acquisition_profile=case.profile,
        verification_time_utc=105,
    )
    assert response == case.envelope.response
    assert first_usb.observation == case.acquired.first_usb_facts.observation
    assert first_usb.observation_sha256 == case.acquired.first_usb_facts.observation_sha256
    assert (
        protocol.parse_nano3_fixture_k230_acquisition_response(case.envelope.record_bytes)
        == response
    )

    calls = []

    def transport(endpoint, body, signature, timeout):
        calls.append((endpoint, body, signature, timeout))
        return protocol.Nano3FixtureK230AcquisitionWireResponse(
            record_bytes=case.envelope.record_bytes,
            signature=case.envelope.signature,
            peer_tls_spki_sha256=case.agent.endpoint_profile.tls_server_spki_sha256,
        )

    result = protocol.submit_nano3_fixture_k230_acquisition(
        ticket_bytes=case.ticket_bytes,
        ticket_signature=case.ticket_signature,
        endpoint_profile=case.agent.endpoint_profile,
        acquisition_profile=case.profile,
        verification_time_utc=105,
        transport=transport,
    )
    assert result.ticket == case.ticket
    assert result.response == response
    assert result.first_usb_facts == first_usb
    assert calls == [
        (
            "https://fixture-17.production.dcent.test:9443/v1/nano3/acquisitions",
            case.ticket_bytes,
            case.ticket_signature,
            protocol.NANO3_FIXTURE_K230_ACQUISITION_TRANSPORT_TIMEOUT_S,
        )
    ]
    for value in (case.envelope, result):
        assert value.host_usb_transport is None
        assert not value.physical_fixture_proven
        assert not value.trusted_time_proven
        assert not value.durable_counter_proven
        assert not value.authorizes_host_device_contact
        assert not value.authorizes_host_mutation


def test_response_and_submission_authority_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(tmp_path, monkeypatch)
    for value_type in (
        protocol.Nano3FixtureK230AcquisitionEnvelope,
        protocol.Nano3FixtureK230AcquisitionSubmission,
    ):
        authority = {
            item.name: item
            for item in fields(value_type)
            if item.name.startswith("authorizes_")
            or item.name.endswith("_proven")
            or item.name == "host_usb_transport"
        }
        assert authority
        assert all(not item.init for item in authority.values())
    assert case.envelope.host_usb_transport is None


@pytest.mark.parametrize(
    ("field_name", "replacement", "match"),
    [
        ("ticket_sha256", "f" * 64, "ticket/profile"),
        ("acquisition_profile_sha256", "e" * 64, "ticket/profile"),
        ("session_id", "00000000-0000-4000-8000-000000000999", "ticket/profile"),
        ("global_consumption_receipt_sha256", "d" * 64, "ticket/profile"),
        ("first_usb_signature", b"x" * 64, "embedded evidence"),
        ("live_fingerprint_bytes", b"{}\n", "embedded evidence|live fingerprint"),
    ],
)
def test_response_rejects_outer_resigned_join_and_embedded_evidence_splices(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    field_name: str,
    replacement: object,
    match: str,
) -> None:
    case = _case(tmp_path, monkeypatch)
    changed = replace(case.envelope.response, **{field_name: replacement})
    raw, signature = _resign(case, changed)
    with pytest.raises(protocol.Nano3FixtureK230AcquisitionProtocolError, match=match):
        protocol.verify_nano3_fixture_k230_acquisition_response(
            record_bytes=raw,
            signature=signature,
            ticket_bytes=case.ticket_bytes,
            ticket_signature=case.ticket_signature,
            endpoint_profile=case.agent.endpoint_profile,
            acquisition_profile=case.profile,
            verification_time_utc=105,
        )


def test_response_rejects_wrong_outer_signature_ticket_and_tls_peer(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(tmp_path, monkeypatch)
    with pytest.raises(protocol.Nano3FixtureK230AcquisitionProtocolError, match="signature"):
        protocol.verify_nano3_fixture_k230_acquisition_response(
            record_bytes=case.envelope.record_bytes,
            signature=Ed25519PrivateKey.generate().sign(case.envelope.record_bytes),
            ticket_bytes=case.ticket_bytes,
            ticket_signature=case.ticket_signature,
            endpoint_profile=case.agent.endpoint_profile,
            acquisition_profile=case.profile,
            verification_time_utc=105,
        )

    calls = []

    def transport(*args):
        calls.append(args)
        return protocol.Nano3FixtureK230AcquisitionWireResponse(
            case.envelope.record_bytes,
            case.envelope.signature,
            "f" * 64,
        )

    with pytest.raises(protocol.Nano3FixtureK230AcquisitionProtocolError, match="TLS peer"):
        protocol.submit_nano3_fixture_k230_acquisition(
            ticket_bytes=case.ticket_bytes,
            ticket_signature=case.ticket_signature,
            endpoint_profile=case.agent.endpoint_profile,
            acquisition_profile=case.profile,
            verification_time_utc=105,
            transport=transport,
        )
    assert len(calls) == 1

    with pytest.raises(protocol.Nano3FixtureK230AcquisitionProtocolError, match="requester"):
        protocol.submit_nano3_fixture_k230_acquisition(
            ticket_bytes=case.ticket_bytes,
            ticket_signature=Ed25519PrivateKey.generate().sign(case.ticket_bytes),
            endpoint_profile=case.agent.endpoint_profile,
            acquisition_profile=case.profile,
            verification_time_utc=105,
            transport=lambda *_args: pytest.fail("transport called"),
        )


def test_builder_rejects_bad_embedded_evidence_before_fixture_signing(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(tmp_path, monkeypatch)
    calls = []
    changed = replace(case.acquired, first_usb_signature=b"x" * 64)

    with pytest.raises(
        protocol.Nano3FixtureK230AcquisitionProtocolError,
        match="embedded evidence",
    ):
        protocol.build_nano3_fixture_k230_acquisition_response(
            response_id="00000000-0000-4000-8000-000000000402",
            ticket_bytes=case.ticket_bytes,
            ticket_signature=case.ticket_signature,
            acquired=changed,
            endpoint_profile=case.agent.endpoint_profile,
            acquisition_profile=case.profile,
            issued_at_utc=104,
            signer=lambda record: calls.append(record) or case.private_key.sign(record),
        )
    assert calls == []


def _json(raw: bytes):
    return json.loads(raw)


def _canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"
    ).encode("ascii")


@pytest.mark.parametrize("mutation", ["unknown", "missing", "base64", "metadata"])
def test_response_parser_rejects_ambiguous_or_tampered_carriers(
    tmp_path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    case = _case(tmp_path, monkeypatch)
    value = _json(case.envelope.record_bytes)
    if mutation == "unknown":
        value["unknown"] = True
    elif mutation == "missing":
        del value["session"]
    elif mutation == "base64":
        value["first_usb"]["record_b64"] = "!"
    else:
        value["live_fingerprint"]["record_sha256"] = "f" * 64
    with pytest.raises(protocol.Nano3FixtureK230AcquisitionProtocolError):
        protocol.parse_nano3_fixture_k230_acquisition_response(_canonical(value))

    with pytest.raises(protocol.Nano3FixtureK230AcquisitionProtocolError, match="duplicate"):
        protocol.parse_nano3_fixture_k230_acquisition_response(b'{"schema":"one","schema":"two"}\n')


def _tls_certificate_der() -> bytes:
    private_key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.test")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(private_key.public_key())
        .serial_number(1)
        .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc))
        .sign(private_key, algorithm=None)
    )
    return certificate.public_bytes(serialization.Encoding.DER)


def test_https_transport_is_tls13_mtls_no_redirect_bounded_and_peer_pinned(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(tmp_path, monkeypatch)
    certificate_der = _tls_certificate_der()
    certificate = x509.load_der_x509_certificate(certificate_der)
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    endpoint = replace(
        case.agent.endpoint_profile,
        tls_server_spki_sha256=hashlib.sha256(spki).hexdigest(),
    )
    ca = tmp_path / "fixture-ca.pem"
    client_certificate = tmp_path / "client.pem"
    client_private_key = tmp_path / "client.key"
    for path in (ca, client_certificate, client_private_key):
        path.write_bytes(b"synthetic mTLS fixture")
    client_private_key.chmod(0o600)
    context_calls = []

    class FakeContext:
        minimum_version = None

        def load_cert_chain(self, **kwargs):
            context_calls.append(kwargs)

    monkeypatch.setattr(
        protocol.ssl,
        "create_default_context",
        lambda **kwargs: context_calls.append(kwargs) or FakeContext(),
    )

    class FakeSslObject:
        def getpeercert(self, *, binary_form):
            assert binary_form is True
            return certificate_der

    class FakeNetworkStream:
        def get_extra_info(self, name):
            assert name == "ssl_object"
            return FakeSslObject()

    class FakeResponse:
        status_code = 200
        headers = {
            "Content-Type": protocol.NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE,
            "Content-Encoding": "identity",
            protocol.NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_SIGNATURE_HEADER: (
                base64.b64encode(case.envelope.signature).decode("ascii")
            ),
        }
        extensions = {"network_stream": FakeNetworkStream()}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def iter_raw(self):
            midpoint = len(case.envelope.record_bytes) // 2
            yield case.envelope.record_bytes[:midpoint]
            yield case.envelope.record_bytes[midpoint:]

    client_calls = []

    class FakeClient:
        def __init__(self, **kwargs):
            client_calls.append(("init", kwargs))

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def stream(self, method, url, **kwargs):
            client_calls.append(("stream", method, url, kwargs))
            return FakeResponse()

    monkeypatch.setattr(protocol.httpx, "Client", FakeClient)
    transport = protocol.build_nano3_fixture_k230_acquisition_https_transport(
        ca_bundle_path=ca.resolve(),
        client_certificate_path=client_certificate.resolve(),
        client_private_key_path=client_private_key.resolve(),
    )
    result = protocol.submit_nano3_fixture_k230_acquisition(
        ticket_bytes=case.ticket_bytes,
        ticket_signature=case.ticket_signature,
        endpoint_profile=endpoint,
        acquisition_profile=case.profile,
        verification_time_utc=105,
        transport=transport,
    )
    assert result.response == case.envelope.response
    assert context_calls[0]["purpose"] == protocol.ssl.Purpose.SERVER_AUTH
    assert context_calls[1] == {
        "certfile": str(client_certificate.resolve()),
        "keyfile": str(client_private_key.resolve()),
    }
    assert client_calls[0][1]["follow_redirects"] is False
    assert client_calls[0][1]["trust_env"] is False
    assert client_calls[0][1]["verify"].minimum_version == protocol.ssl.TLSVersion.TLSv1_3
    stream = client_calls[1]
    assert stream[1:3] == (
        "POST",
        "https://fixture-17.production.dcent.test:9443/v1/nano3/acquisitions",
    )
    assert stream[3]["content"] == case.ticket_bytes
    assert stream[3]["headers"][
        protocol.NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER
    ] == base64.b64encode(case.ticket_signature).decode("ascii")
