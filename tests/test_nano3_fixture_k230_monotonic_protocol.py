# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_acquisition_journal as journal_module
from dcent_toolbox.core import nano3_fixture_k230_deployment_profile as deployment_module
from dcent_toolbox.core import nano3_fixture_k230_monotonic_protocol as protocol
from dcent_toolbox.core.nano3_fixture_k230_session import (
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
)


_DEPLOYMENT_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_deployment_profile.py"))
)
_deployment_case = _DEPLOYMENT_TEST["_case"]

_ACQUISITION_PROTOCOL_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_acquisition_protocol.py"))
)
_tls_certificate_der = _ACQUISITION_PROTOCOL_TEST["_tls_certificate_der"]


class _Ids:
    def __init__(self):
        self.value = 800

    def __call__(self) -> str:
        self.value += 1
        return f"00000000-0000-4000-8000-{self.value:012d}"


class _Authority:
    def __init__(self, item, *, verification_time: int = 100):
        self.item = item
        self.verification_time = verification_time
        self.current_checkpoint = None
        self.calls = []

    def __call__(self, operation, endpoint_url, request_bytes, request_signature, timeout_s):
        self.calls.append((operation, endpoint_url, request_bytes, request_signature, timeout_s))
        response_bytes, response_signature, checkpoint = (
            protocol.build_nano3_fixture_k230_monotonic_authority_response(
                request_bytes=request_bytes,
                request_signature=request_signature,
                deployment=self.item.deployment,
                current_checkpoint=self.current_checkpoint,
                verification_time_utc=self.verification_time,
                authority_signer=self.item.authority_private.sign,
            )
        )
        if operation == "advance":
            self.current_checkpoint = checkpoint
        return protocol.Nano3FixtureK230MonotonicWireResponse(
            record_bytes=response_bytes,
            signature=response_signature,
            peer_tls_spki_sha256=(self.item.profile.monotonic_authority.tls_server_spki_sha256),
        )


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    item = _deployment_case(tmp_path / "deployment", monkeypatch)
    item.deployment = deployment_module.build_nano3_fixture_k230_controller_deployment_envelope(
        profile=item.profile,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    journal_root = journal_module.provision_nano3_fixture_k230_acquisition_journal(
        root=(tmp_path / "journal").resolve(),
        fixture_asset_id=item.base.agent.endpoint_profile.fixture_asset_id,
        controller_firmware_sha256=(item.base.agent.endpoint_profile.controller_firmware_sha256),
        acquisition_profile_sha256=item.base.ticket.profile_sha256,
    )
    item.journal = journal_module.Nano3FixtureK230AcquisitionJournal(
        journal_root,
        fixture_asset_id=item.base.agent.endpoint_profile.fixture_asset_id,
        controller_firmware_sha256=(item.base.agent.endpoint_profile.controller_firmware_sha256),
        acquisition_profile_sha256=item.base.ticket.profile_sha256,
    )
    item.authority = _Authority(item)
    item.ids = _Ids()
    item.client = protocol.Nano3FixtureK230MonotonicClient(
        deployment=item.deployment,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.base.requester_private_key.sign,
        clock=lambda: 100,
        request_id_factory=item.ids,
        transport=item.authority,
    )
    return item


def test_live_ready_and_authorized_checkpoint_chain_is_exact_and_adjacent(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    ready = item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    observed_ready = item.client.current(snapshot=item.journal.snapshot)
    assert observed_ready == ready
    assert ready.checkpoint.counter == 1
    assert ready.checkpoint.previous_counter == 0
    assert ready.checkpoint.predecessor_checkpoint_sha256 == "0" * 64
    assert ready.checkpoint.journal_status == "ready"

    ticket_bytes = canonical_nano3_fixture_k230_acquisition_ticket_bytes(item.base.ticket)
    item.journal.claim(
        ticket_bytes=ticket_bytes,
        ticket_signature=item.base.ticket_signature,
        response_id="00000000-0000-4000-8000-000000000901",
    )
    authorized = item.client.advance(
        snapshot=item.journal.snapshot,
        predecessor=ready,
    )
    assert authorized.checkpoint.counter == 2
    assert authorized.checkpoint.previous_counter == 1
    assert (
        authorized.checkpoint.predecessor_checkpoint_sha256
        == hashlib.sha256(ready.record_bytes).hexdigest()
    )
    assert authorized.checkpoint.journal_status == "authorized"
    assert item.client.current(snapshot=item.journal.snapshot) == authorized
    assert len(item.authority.calls) == 4
    assert all(
        call[1] == item.profile.monotonic_authority.endpoint_url
        and call[4] == protocol.NANO3_FIXTURE_K230_MONOTONIC_TRANSPORT_TIMEOUT_S
        for call in item.authority.calls
    )
    assert item.base.bootrom_device.ctrl_count == 0
    assert item.base.bootrom_device.raw_writes == []


def test_live_current_read_detects_local_journal_rollback(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    ready_snapshot = item.journal.snapshot
    ready = item.client.advance(snapshot=ready_snapshot, predecessor=None)
    item.journal.claim(
        ticket_bytes=canonical_nano3_fixture_k230_acquisition_ticket_bytes(item.base.ticket),
        ticket_signature=item.base.ticket_signature,
        response_id="00000000-0000-4000-8000-000000000902",
    )
    item.client.advance(snapshot=item.journal.snapshot, predecessor=ready)

    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="differs from the local journal state",
    ):
        item.client.current(snapshot=ready_snapshot)


def test_replayed_current_response_is_rejected_by_fresh_request_binding(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    first = item.client.current(snapshot=item.journal.snapshot)
    assert first.checkpoint.counter == 1
    replay_wire = item.authority(
        "current",
        item.profile.monotonic_authority.endpoint_url,
        item.authority.calls[-1][2],
        item.authority.calls[-1][3],
        protocol.NANO3_FIXTURE_K230_MONOTONIC_TRANSPORT_TIMEOUT_S,
    )
    item.client._transport = lambda *_args: replay_wire

    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="live request/time",
    ):
        item.client.current(snapshot=item.journal.snapshot)


def test_wrong_tls_outer_signature_and_checkpoint_signature_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    request_call_count = len(item.authority.calls)

    def response_for_live_request(
        operation, endpoint_url, request_bytes, request_signature, timeout_s
    ):
        return item.authority(
            operation,
            endpoint_url,
            request_bytes,
            request_signature,
            timeout_s,
        )

    wrong_private = Ed25519PrivateKey.generate()
    variants = []

    def wrong_tls(*args):
        wire = response_for_live_request(*args)
        return replace(wire, peer_tls_spki_sha256="f" * 64)

    variants.append((wrong_tls, "TLS peer"))

    def wrong_outer(*args):
        wire = response_for_live_request(*args)
        return replace(wire, signature=wrong_private.sign(wire.record_bytes))

    variants.append((wrong_outer, "response signature"))

    def wrong_checkpoint(*args):
        wire = response_for_live_request(*args)
        value = json.loads(wire.record_bytes)
        value["checkpoint"]["signature_b64"] = "eA=="
        value["checkpoint"]["signature_sha256"] = hashlib.sha256(b"x").hexdigest()
        value["checkpoint"]["record_size_bytes"] = len(
            protocol.parse_nano3_fixture_k230_monotonic_response(
                wire.record_bytes
            ).checkpoint_record_bytes
        )
        raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        return replace(
            wire,
            record_bytes=raw,
            signature=item.authority_private.sign(raw),
        )

    variants.append((wrong_checkpoint, "decoded length"))

    for transport, match in variants:
        item.client._transport = transport
        with pytest.raises(protocol.Nano3FixtureK230MonotonicProtocolError, match=match):
            item.client.current(snapshot=item.journal.snapshot)
    assert len(item.authority.calls) >= request_call_count + len(variants)


def test_authority_rejects_nonadjacent_advance_and_wrong_controller_signature(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    ready = item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    request = protocol.Nano3FixtureK230MonotonicRequest(
        schema=protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SCHEMA,
        operation="advance",
        request_id="00000000-0000-4000-8000-000000000903",
        deployment_profile_sha256=hashlib.sha256(item.deployment.record_bytes).hexdigest(),
        journal_generation_id=item.profile.journal_generation_id,
        journal_state_sha256=ready.checkpoint.journal_state_sha256,
        journal_sequence=3,
        journal_status="completed",
        expected_predecessor_checkpoint_sha256=hashlib.sha256(ready.record_bytes).hexdigest(),
        expected_previous_counter=1,
        issued_at_utc=100,
        expires_at_utc=115,
        controller_key_id=item.profile.monotonic_authority.controller_key_id,
    )
    raw = protocol.canonical_nano3_fixture_k230_monotonic_request_bytes(request)
    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="not adjacent",
    ):
        protocol.build_nano3_fixture_k230_monotonic_authority_response(
            request_bytes=raw,
            request_signature=item.base.requester_private_key.sign(raw),
            deployment=item.deployment,
            current_checkpoint=ready,
            verification_time_utc=100,
            authority_signer=item.authority_private.sign,
        )
    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="controller signature",
    ):
        protocol.build_nano3_fixture_k230_monotonic_authority_response(
            request_bytes=raw,
            request_signature=Ed25519PrivateKey.generate().sign(raw),
            deployment=item.deployment,
            current_checkpoint=ready,
            verification_time_utc=100,
            authority_signer=item.authority_private.sign,
        )


def test_canonical_parsers_reject_duplicate_unknown_and_noncanonical_json(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    ready = item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    request_raw = item.authority.calls[0][2]
    checkpoint_raw = ready.record_bytes
    item.client.current(snapshot=item.journal.snapshot)

    with pytest.raises(protocol.Nano3FixtureK230MonotonicProtocolError, match="duplicate"):
        protocol.parse_nano3_fixture_k230_monotonic_request(
            request_raw.replace(b'{"controller_key_id":', b'{"schema":"x","controller_key_id":')
        )
    value = json.loads(checkpoint_raw)
    value["unknown"] = True
    changed = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    with pytest.raises(protocol.Nano3FixtureK230MonotonicProtocolError, match="unknown"):
        protocol.parse_nano3_fixture_k230_monotonic_checkpoint(changed)
    with pytest.raises(protocol.Nano3FixtureK230MonotonicProtocolError, match="canonical"):
        protocol.parse_nano3_fixture_k230_monotonic_request(request_raw[:-1] + b" \n")


def test_checkpoint_claims_do_not_become_runtime_proof_or_authority(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    envelope = item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    assert envelope.checkpoint.hardware_backed
    assert envelope.checkpoint.rollback_protected
    assert envelope.checkpoint.durable_append
    for value in (envelope.checkpoint, envelope):
        guarded = {
            field.name: field
            for field in fields(value)
            if field.name.endswith("_proven")
            or field.name.startswith("authorizes_")
            or field.name == "live_authority_response_verified"
        }
        assert guarded
        assert all(not field.init for field in guarded.values())
        assert all(getattr(value, name) is False for name in guarded)


def test_client_rejects_unverified_deployment_and_clock_rollback(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    wrong = Ed25519PrivateKey.generate()
    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="deployment failed closed",
    ):
        protocol.Nano3FixtureK230MonotonicClient(
            deployment=replace(
                item.deployment,
                signature=wrong.sign(item.deployment.record_bytes),
            ),
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=item.base.requester_private_key.sign,
            clock=lambda: 100,
            request_id_factory=_Ids(),
            transport=item.authority,
        )

    values = iter((100, 99))
    client = protocol.Nano3FixtureK230MonotonicClient(
        deployment=item.deployment,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.base.requester_private_key.sign,
        clock=lambda: next(values),
        request_id_factory=_Ids(),
        transport=item.authority,
    )
    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="live request/time",
    ):
        client.advance(snapshot=item.journal.snapshot, predecessor=None)


def test_https_transport_is_tls13_mtls_no_redirect_exact_length_and_peer_pinned(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    certificate_der = _tls_certificate_der()
    certificate = x509.load_der_x509_certificate(certificate_der)
    spki = certificate.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    authority_profile = replace(
        item.profile.monotonic_authority,
        tls_server_spki_sha256=hashlib.sha256(spki).hexdigest(),
    )
    profile = replace(item.profile, monotonic_authority=authority_profile)
    signed_deployment = deployment_module.build_nano3_fixture_k230_controller_deployment_envelope(
        profile=profile,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    holder = SimpleNamespace(
        deployment=signed_deployment,
        profile=profile,
        authority_private=item.authority_private,
    )
    ca = tmp_path / "authority-ca.pem"
    client_certificate = tmp_path / "controller.pem"
    client_private_key = tmp_path / "controller.key"
    for path in (ca, client_certificate, client_private_key):
        path.write_bytes(b"synthetic monotonic mTLS material")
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

        def __init__(self, response_bytes, response_signature):
            self._body = response_bytes
            self.headers = {
                "Content-Type": protocol.NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE,
                "Content-Encoding": "identity",
                "Content-Length": str(len(response_bytes)),
                protocol.NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_SIGNATURE_HEADER: (
                    base64.b64encode(response_signature).decode("ascii")
                ),
            }
            self.extensions = {"network_stream": FakeNetworkStream()}

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def iter_raw(self):
            midpoint = len(self._body) // 2
            yield self._body[:midpoint]
            yield self._body[midpoint:]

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
            signature = base64.b64decode(
                kwargs["headers"][protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER]
            )
            response_bytes, response_signature, _checkpoint = (
                protocol.build_nano3_fixture_k230_monotonic_authority_response(
                    request_bytes=kwargs["content"],
                    request_signature=signature,
                    deployment=holder.deployment,
                    current_checkpoint=None,
                    verification_time_utc=100,
                    authority_signer=holder.authority_private.sign,
                )
            )
            return FakeResponse(response_bytes, response_signature)

    monkeypatch.setattr(protocol.httpx, "Client", FakeClient)
    https_transport = protocol.build_nano3_fixture_k230_monotonic_https_transport(
        ca_bundle_path=ca.resolve(),
        client_certificate_path=client_certificate.resolve(),
        client_private_key_path=client_private_key.resolve(),
    )
    client = protocol.Nano3FixtureK230MonotonicClient(
        deployment=signed_deployment,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.base.requester_private_key.sign,
        clock=lambda: 100,
        request_id_factory=_Ids(),
        transport=https_transport,
    )
    checkpoint = client.advance(snapshot=item.journal.snapshot, predecessor=None)

    assert checkpoint.checkpoint.counter == 1
    assert context_calls[0]["purpose"] == protocol.ssl.Purpose.SERVER_AUTH
    assert context_calls[1] == {
        "certfile": str(client_certificate.resolve()),
        "keyfile": str(client_private_key.resolve()),
    }
    assert client_calls[0][1]["follow_redirects"] is False
    assert client_calls[0][1]["trust_env"] is False
    assert client_calls[0][1]["verify"].minimum_version == protocol.ssl.TLSVersion.TLSv1_3
    stream = client_calls[1]
    assert stream[1:3] == ("POST", authority_profile.endpoint_url)
    assert stream[3]["headers"]["Accept-Encoding"] == "identity"
