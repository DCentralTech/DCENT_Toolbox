# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import hashlib
import runpy
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_journal as audit_journal
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_audit_protocol as audit_protocol,
)
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_runtime as audit_runtime
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_service as service
from dcent_toolbox.core import nano3_fixture_k230_monotonic_protocol as protocol
from dcent_toolbox.core import nano3_fixture_k230_deployment_profile as deployment_module
from dcent_toolbox.core.nano3_fixture_k230_acquisition_journal import (
    canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware import (
    Nano3FixtureK230MonotonicAuthorityHardware,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_journal import (
    Nano3FixtureK230MonotonicAuthorityJournal,
    Nano3FixtureK230MonotonicAuthorityJournalError,
    provision_nano3_fixture_k230_monotonic_authority_journal,
)
from dcent_toolbox.core.nano3_fixture_service import (
    Nano3FixtureHttpRequest,
    Nano3FixtureServiceError,
)


_MONOTONIC_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_protocol.py"))
)
_monotonic_case = _MONOTONIC_TEST["_case"]

_FIXTURE_SERVICE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_service.py"))
)
_certificate_material = _FIXTURE_SERVICE_TEST["_certificate_material"]
_memory_tls_handshake = _FIXTURE_SERVICE_TEST["_memory_tls_handshake"]
_spki_sha256 = _FIXTURE_SERVICE_TEST["_spki_sha256"]


class _Ids:
    def __init__(self):
        self.value = 1300

    def __call__(self) -> str:
        self.value += 1
        return f"00000000-0000-4000-8000-{self.value:012d}"


class _AuditIds:
    def __init__(self):
        self.value = 5000

    def __call__(self) -> str:
        self.value += 1
        return f"00000000-0000-4000-8000-{self.value:012d}"


class _AuditSink:
    def __init__(self, profile, private):
        self.profile = profile
        self.private = private
        self.sequence = 0
        self.head = "0" * 64
        self.acks = {}
        self.events = []
        self.fail_before_types = set()
        self.fail_after_types = set()

    def exchange(self, envelope: bytes) -> bytes:
        if envelope in self.acks:
            return self.acks[envelope]
        event = audit_protocol.verify_nano3_fixture_k230_monotonic_authority_audit_event(
            envelope_bytes=envelope,
            profile=self.profile,
            verification_time_utc=100,
        )
        if event.event_type in self.fail_before_types:
            raise RuntimeError(f"synthetic audit outage before {event.event_type}")
        acknowledgement = (
            audit_protocol.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
                event_envelope_bytes=envelope,
                profile=self.profile,
                accepted_at_utc=100,
                expected_sequence=self.sequence + 1,
                expected_predecessor_ack_sha256=self.head,
                sink_signer=self.private.sign,
            )
        )
        self.sequence = event.sequence
        self.head = hashlib.sha256(acknowledgement.envelope_bytes).hexdigest()
        self.acks[envelope] = acknowledgement.envelope_bytes
        self.events.append(event)
        if event.event_type in self.fail_after_types:
            self.fail_after_types.remove(event.event_type)
            raise RuntimeError(f"synthetic audit response loss after {event.event_type}")
        return acknowledgement.envelope_bytes


def _request(item, *, operation: str, predecessor=None, issued: int = 100):
    snapshot = item.journal.snapshot
    predecessor_sha = (
        "0" * 64 if predecessor is None else hashlib.sha256(predecessor.record_bytes).hexdigest()
    )
    previous_counter = 0 if predecessor is None else predecessor.checkpoint.counter
    request = protocol.Nano3FixtureK230MonotonicRequest(
        schema=protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SCHEMA,
        operation=operation,
        request_id=item.request_ids(),
        deployment_profile_sha256=hashlib.sha256(item.deployment.record_bytes).hexdigest(),
        journal_generation_id=item.profile.journal_generation_id,
        journal_state_sha256=hashlib.sha256(
            canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes(snapshot)
        ).hexdigest(),
        journal_sequence=snapshot.sequence,
        journal_status=snapshot.status,
        expected_predecessor_checkpoint_sha256=predecessor_sha,
        expected_previous_counter=previous_counter,
        issued_at_utc=issued,
        expires_at_utc=issued + protocol.NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_TTL_S,
        controller_key_id=item.profile.monotonic_authority.controller_key_id,
    )
    body = protocol.canonical_nano3_fixture_k230_monotonic_request_bytes(request)
    signature = item.base.requester_private_key.sign(body)
    headers = (
        ("Accept", protocol.NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE),
        ("Accept-Encoding", "identity"),
        ("Content-Type", protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE),
        ("Content-Length", str(len(body))),
        ("Host", "counter-1.production.dcent.test:9444"),
        (
            protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER,
            base64.b64encode(signature).decode("ascii"),
        ),
    )
    return Nano3FixtureHttpRequest(
        method="POST",
        target=protocol.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH,
        headers=headers,
        body=body,
        peer_certificate_der=b"synthetic-controller-certificate",
    )


def _audit_event_types(item) -> list[str]:
    return [event.event_type for event in item.audit_sink.events]


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch):
    case_root = tmp_path / "case"
    case_root.mkdir()
    item = _monotonic_case(case_root, monkeypatch)
    item.request_ids = _Ids()
    authority_root = provision_nano3_fixture_k230_monotonic_authority_journal(
        root=(tmp_path / "authority-journal").resolve(),
        deployment_profile_sha256=hashlib.sha256(item.deployment.record_bytes).hexdigest(),
        journal_generation_id=item.profile.journal_generation_id,
    )
    journal = Nano3FixtureK230MonotonicAuthorityJournal(
        authority_root,
        deployment=item.deployment,
    )
    counter = {"value": 0, "calls": [], "fail": False}

    def read(generation: str) -> int:
        assert generation == item.profile.journal_generation_id
        return counter["value"]

    def advance(generation: str, expected: int, request_sha: str) -> int:
        assert generation == item.profile.journal_generation_id
        counter["calls"].append((expected, request_sha))
        if counter["fail"]:
            raise RuntimeError("synthetic counter outage")
        counter["value"] = expected + 1
        return counter["value"]

    hardware = Nano3FixtureK230MonotonicAuthorityHardware(
        authority_profile=item.profile.monotonic_authority,
        journal_generation_id=item.profile.journal_generation_id,
        counter_reader=read,
        counter_advancer=advance,
        signer=item.authority_private.sign,
    )
    audit_private = Ed25519PrivateKey.from_private_bytes(b"u" * 32)
    audit_public = audit_private.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    audit_profile = audit_protocol.Nano3FixtureK230MonotonicAuthorityAuditProfile(
        authority_profile=item.profile.monotonic_authority,
        journal_generation_id=item.profile.journal_generation_id,
        audit_sink_id="append-only:test-audit-sink",
        audit_sink_key_id="ed25519-sha256:" + hashlib.sha256(audit_public).hexdigest(),
        audit_sink_public_key=audit_public,
    )
    audit_root = (tmp_path / "authority-audit-journal").resolve()
    audit_journal.provision_nano3_fixture_k230_monotonic_authority_audit_journal(
        root=audit_root,
        profile=audit_profile,
    )
    audit_store = audit_journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(
        root=audit_root,
        profile=audit_profile,
    )
    audit_sink = _AuditSink(audit_profile, audit_private)
    audit = audit_runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntime(
        journal=audit_store,
        authority_signer=item.authority_private.sign,
        exchange=audit_sink.exchange,
        clock=lambda: 100,
        event_id=_AuditIds(),
    )
    tls_root = tmp_path / "tls"
    tls_root.mkdir()
    ca = tls_root / "ca.pem"
    certificate = tls_root / "server.pem"
    private_key = tls_root / "server.key"
    for path in (ca, certificate, private_key):
        path.touch()
    # The service refuses a group/other-accessible key on POSIX; the default umask is not private.
    private_key.chmod(0o600)
    https_profile = service.Nano3FixtureK230MonotonicAuthorityHttpsProfile(
        deployment=item.deployment,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        listen_ip="192.0.2.40",
        ca_bundle_path=ca.resolve(),
        server_certificate_path=certificate.resolve(),
        server_private_key_path=private_key.resolve(),
    )
    monkeypatch.setattr(
        service,
        "nano3_fixture_mutation_tls_spki_sha256",
        lambda _certificate_der: item.profile.monotonic_authority.controller_tls_client_spki_sha256,
    )
    authority_service = service.Nano3FixtureK230MonotonicAuthorityService(
        profile=https_profile,
        journal=journal,
        hardware=hardware,
        audit=audit,
        clock=lambda: 100,
    )
    item.authority_journal = journal
    item.hardware = hardware
    item.counter = counter
    item.audit = audit
    item.audit_journal = audit_store
    item.audit_sink = audit_sink
    item.https_profile = https_profile
    item.service = authority_service
    return item


def test_advance_is_prepared_counter_advanced_committed_and_retry_exact(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    request = _request(item, operation="advance")
    response = item.service.handle(request)
    parsed = protocol.parse_nano3_fixture_k230_monotonic_response(response.body)

    assert response.status_code == 200
    assert parsed.operation == "advance"
    assert item.counter["value"] == 1
    assert item.authority_journal.snapshot.phase == "committed"
    assert item.authority_journal.snapshot.committed_counter == 1
    assert len(item.counter["calls"]) == 1
    assert item.service.handle(request) == response
    assert len(item.counter["calls"]) == 1
    assert response.deployed_authority_proven is False
    assert response.hardware_counter_proven is False
    assert response.authorizes_device_contact is False
    assert response.authorizes_mutation is False
    assert item.base.bootrom_device.ctrl_count == 0
    assert _audit_event_types(item) == [
        "startup_state_join",
        "advance_prepared",
        "counter_advance_attempt",
        "counter_advance_result",
        "advance_committed",
    ]
    assert item.audit_journal.snapshot.committed_sequence == 5


def test_fresh_current_response_reads_counter_without_advancing(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    advance = _request(item, operation="advance")
    item.service.handle(advance)
    checkpoint = item.authority_journal.current_checkpoint()
    current = _request(item, operation="current")
    response = item.service.handle(current)
    parsed = protocol.parse_nano3_fixture_k230_monotonic_response(response.body)

    assert parsed.operation == "current"
    assert parsed.request_sha256 == hashlib.sha256(current.body).hexdigest()
    assert parsed.checkpoint_record_bytes == checkpoint.record_bytes
    assert item.counter["value"] == 1
    assert len(item.counter["calls"]) == 1
    assert _audit_event_types(item)[-1] == "current_request"


def test_controller_client_and_authority_service_compose_end_to_end(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)

    def transport(operation, endpoint_url, request_bytes, request_signature, timeout_s):
        assert endpoint_url == item.profile.monotonic_authority.endpoint_url
        assert timeout_s == protocol.NANO3_FIXTURE_K230_MONOTONIC_TRANSPORT_TIMEOUT_S
        headers = (
            ("Accept", protocol.NANO3_FIXTURE_K230_MONOTONIC_RESPONSE_MEDIA_TYPE),
            ("Accept-Encoding", "identity"),
            ("Content-Type", protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_MEDIA_TYPE),
            ("Content-Length", str(len(request_bytes))),
            ("Host", "counter-1.production.dcent.test:9444"),
            (
                protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER,
                base64.b64encode(request_signature).decode("ascii"),
            ),
        )
        response = item.service.handle(
            Nano3FixtureHttpRequest(
                method="POST",
                target=protocol.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH,
                headers=headers,
                body=request_bytes,
                peer_certificate_der=b"synthetic-controller-certificate",
            )
        )
        assert (
            protocol.parse_nano3_fixture_k230_monotonic_request(request_bytes).operation
            == operation
        )
        return protocol.Nano3FixtureK230MonotonicWireResponse(
            record_bytes=response.body,
            signature=response.signature,
            peer_tls_spki_sha256=item.profile.monotonic_authority.tls_server_spki_sha256,
        )

    client = protocol.Nano3FixtureK230MonotonicClient(
        deployment=item.deployment,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.base.requester_private_key.sign,
        clock=lambda: 100,
        request_id_factory=item.request_ids,
        transport=transport,
    )
    ready = client.advance(snapshot=item.journal.snapshot, predecessor=None)
    assert ready.checkpoint.counter == 1
    assert client.current(snapshot=item.journal.snapshot) == ready
    assert item.authority_journal.snapshot.committed_counter == 1
    assert item.counter["value"] == 1


def test_counter_outage_leaves_prepared_and_exact_retry_finishes(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    request = _request(item, operation="advance")
    item.counter["fail"] = True
    with pytest.raises(Nano3FixtureServiceError, match="counter outage"):
        item.service.handle(request)
    assert item.authority_journal.snapshot.phase == "prepared"
    assert item.counter["value"] == 0
    assert _audit_event_types(item) == [
        "startup_state_join",
        "advance_prepared",
        "counter_advance_attempt",
        "hardware_failure",
    ]

    different = _request(item, operation="advance")
    with pytest.raises(Nano3FixtureServiceError, match="another request") as conflict:
        item.service.handle(different)
    assert conflict.value.http_status == 409
    item.counter["fail"] = False
    response = item.service.handle(request)
    assert response.status_code == 200
    assert item.authority_journal.snapshot.phase == "committed"
    assert item.counter["value"] == 1
    assert _audit_event_types(item) == [
        "startup_state_join",
        "advance_prepared",
        "counter_advance_attempt",
        "hardware_failure",
        "request_refused",
        "counter_advance_result",
        "advance_committed",
    ]


def test_restart_finalizes_exact_prepare_when_counter_already_moved(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    request = _request(item, operation="advance")
    original_commit = item.authority_journal.commit_prepared

    def fail_commit():
        raise Nano3FixtureK230MonotonicAuthorityJournalError("synthetic state fsync failure")

    monkeypatch.setattr(item.authority_journal, "commit_prepared", fail_commit)
    with pytest.raises(Nano3FixtureServiceError, match="state fsync failure"):
        item.service.handle(request)
    assert item.counter["value"] == 1
    monkeypatch.setattr(item.authority_journal, "commit_prepared", original_commit)

    restarted = service.Nano3FixtureK230MonotonicAuthorityService(
        profile=item.https_profile,
        journal=item.authority_journal,
        hardware=item.hardware,
        audit=item.audit,
        clock=lambda: 100,
    )
    assert item.authority_journal.snapshot.phase == "committed"
    assert restarted.handle(request).status_code == 200
    assert len(item.counter["calls"]) == 1
    assert _audit_event_types(item) == [
        "startup_state_join",
        "advance_prepared",
        "counter_advance_attempt",
        "counter_advance_result",
        "prepared_reconciled",
        "advance_committed",
        "startup_state_join",
    ]


def test_audit_outage_before_advance_prevents_counter_call(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    item.audit_sink.fail_before_types.add("advance_prepared")
    with pytest.raises(Nano3FixtureServiceError, match="external audit failed closed"):
        item.service.handle(_request(item, operation="advance"))

    assert item.counter["calls"] == []
    assert item.counter["value"] == 0
    assert item.authority_journal.snapshot.phase == "prepared"
    assert item.audit_journal.snapshot.phase == "pending"


def test_lost_audit_response_after_counter_move_recovers_before_commit(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    request = _request(item, operation="advance")
    item.audit_sink.fail_after_types.add("counter_advance_result")
    with pytest.raises(Nano3FixtureServiceError, match="external audit failed closed"):
        item.service.handle(request)

    assert item.counter["value"] == 1
    assert item.authority_journal.snapshot.phase == "prepared"
    assert item.audit_journal.snapshot.phase == "pending"
    restarted = service.Nano3FixtureK230MonotonicAuthorityService(
        profile=item.https_profile,
        journal=item.authority_journal,
        hardware=item.hardware,
        audit=item.audit,
        clock=lambda: 100,
    )

    assert item.audit_journal.snapshot.phase == "committed"
    assert item.authority_journal.snapshot.phase == "committed"
    assert restarted.handle(request).status_code == 200
    assert len(item.counter["calls"]) == 1
    assert _audit_event_types(item)[-3:] == [
        "prepared_reconciled",
        "advance_committed",
        "startup_state_join",
    ]


def test_lost_terminal_audit_response_recovers_before_exact_retry(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    request = _request(item, operation="advance")
    item.audit_sink.fail_after_types.add("advance_committed")
    with pytest.raises(Nano3FixtureServiceError, match="external audit failed closed"):
        item.service.handle(request)

    assert item.authority_journal.snapshot.phase == "committed"
    assert item.audit_journal.snapshot.phase == "pending"
    restarted = service.Nano3FixtureK230MonotonicAuthorityService(
        profile=item.https_profile,
        journal=item.authority_journal,
        hardware=item.hardware,
        audit=item.audit,
        clock=lambda: 100,
    )

    assert item.audit_journal.snapshot.phase == "committed"
    assert restarted.handle(request).status_code == 200
    assert len(item.counter["calls"]) == 1
    assert _audit_event_types(item)[-1] == "startup_state_join"


def test_shutdown_is_acknowledged_once_and_closes_handler(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    item.service.audit_shutdown()
    item.service.audit_shutdown()

    assert _audit_event_types(item) == ["startup_state_join", "shutdown"]
    with pytest.raises(Nano3FixtureServiceError, match="is shut down") as closed:
        item.service.handle(_request(item, operation="advance"))
    assert closed.value.http_status == 503
    assert item.counter["calls"] == []


def test_serve_forever_audits_shutdown_and_closes_on_server_failure(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    calls = []

    def serve_forever(*, poll_interval: float) -> None:
        calls.append(("serve", poll_interval))
        raise RuntimeError("synthetic server failure")

    fake = SimpleNamespace(
        serve_forever=serve_forever,
        server_close=lambda: calls.append(("close", None)),
    )
    monkeypatch.setattr(
        service,
        "build_nano3_fixture_k230_monotonic_authority_https_server",
        lambda **_kwargs: fake,
    )

    with pytest.raises(RuntimeError, match="synthetic server failure"):
        service.serve_nano3_fixture_k230_monotonic_authority_https_forever(
            profile=item.https_profile,
            service=item.service,
        )

    assert calls == [("serve", 0.5), ("close", None)]
    assert _audit_event_types(item) == ["startup_state_join", "shutdown"]


def test_counter_rollback_or_jump_refuses_service_construction(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    item.service.handle(_request(item, operation="advance"))
    item.counter["value"] = 0
    with pytest.raises(Nano3FixtureServiceError, match="differs from committed"):
        service.Nano3FixtureK230MonotonicAuthorityService(
            profile=item.https_profile,
            journal=item.authority_journal,
            hardware=item.hardware,
            audit=item.audit,
            clock=lambda: 100,
        )


def test_wrong_tls_framing_and_signature_refuse_before_counter(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    request = _request(item, operation="advance")
    monkeypatch.setattr(
        service,
        "nano3_fixture_mutation_tls_spki_sha256",
        lambda _certificate_der: "d" * 64,
    )
    with pytest.raises(Nano3FixtureServiceError, match="TLS peer") as forbidden:
        item.service.handle(request)
    assert forbidden.value.http_status == 403
    assert item.counter["calls"] == []

    monkeypatch.setattr(
        service,
        "nano3_fixture_mutation_tls_spki_sha256",
        lambda _certificate_der: item.profile.monotonic_authority.controller_tls_client_spki_sha256,
    )
    bad_headers = tuple(
        (name, base64.b64encode(b"x" * 64).decode("ascii"))
        if name == protocol.NANO3_FIXTURE_K230_MONOTONIC_REQUEST_SIGNATURE_HEADER
        else (name, value)
        for name, value in request.headers
    )
    with pytest.raises(Nano3FixtureServiceError, match="signature"):
        item.service.handle(
            Nano3FixtureHttpRequest(
                method=request.method,
                target=request.target,
                headers=bad_headers,
                body=request.body,
                peer_certificate_der=request.peer_certificate_der,
            )
        )
    assert item.counter["calls"] == []


def test_unprovisioned_current_and_expired_prepared_retry_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    with pytest.raises(Nano3FixtureServiceError, match="no provisioned") as absent:
        item.service.handle(_request(item, operation="current"))
    assert absent.value.http_status == 409
    assert _audit_event_types(item) == ["startup_state_join", "request_refused"]

    request = _request(item, operation="advance")
    item.counter["fail"] = True
    with pytest.raises(Nano3FixtureServiceError):
        item.service.handle(request)
    item.counter["fail"] = False
    item.service._clock_adapter = lambda: 116
    with pytest.raises(Nano3FixtureServiceError, match="live deployment/time"):
        item.service.handle(request)
    assert item.counter["value"] == 0


def test_tls_context_is_tls13_mtls_and_exact_server_spki(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case_root = tmp_path / "case"
    case_root.mkdir()
    item = _monotonic_case(case_root, monkeypatch)
    material = _certificate_material(tmp_path / "certificates")
    authority_profile = replace(
        item.profile.monotonic_authority,
        tls_server_spki_sha256=_spki_sha256(material["server_certificate"]),
        controller_tls_client_spki_sha256=material["client_spki_sha256"],
    )
    profile = replace(item.profile, monotonic_authority=authority_profile)
    envelope = deployment_module.build_nano3_fixture_k230_controller_deployment_envelope(
        profile=profile,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        signer=item.deployment_private.sign,
    )
    https_profile = service.Nano3FixtureK230MonotonicAuthorityHttpsProfile(
        deployment=envelope,
        endpoint_profile=item.base.agent.endpoint_profile,
        acquisition_profile=item.base.profile,
        listen_ip="10.23.0.40",
        ca_bundle_path=material["ca_path"],
        server_certificate_path=material["server_certificate_path"],
        server_private_key_path=material["server_key_path"],
    )
    server_context = service.build_nano3_fixture_k230_monotonic_authority_tls_context(https_profile)
    client_context = service.ssl.SSLContext(service.ssl.PROTOCOL_TLS_CLIENT)
    client_context.minimum_version = service.ssl.TLSVersion.TLSv1_3
    client_context.maximum_version = service.ssl.TLSVersion.TLSv1_3
    client_context.check_hostname = False
    client_context.verify_mode = service.ssl.CERT_REQUIRED
    client_context.load_verify_locations(cafile=str(material["ca_path"]))
    client_context.load_cert_chain(
        certfile=str(material["client_certificate_path"]),
        keyfile=str(material["client_key_path"]),
    )
    client_context.set_alpn_protocols([service.NANO3_FIXTURE_SERVICE_ALPN])
    server, client = _memory_tls_handshake(server_context, client_context)
    assert server.version() == "TLSv1.3"
    assert client.version() == "TLSv1.3"
    assert server.selected_alpn_protocol() == service.NANO3_FIXTURE_SERVICE_ALPN

    wrong_profile = replace(
        https_profile,
        deployment=deployment_module.build_nano3_fixture_k230_controller_deployment_envelope(
            profile=replace(
                profile,
                monotonic_authority=replace(
                    authority_profile,
                    tls_server_spki_sha256="f" * 64,
                ),
            ),
            endpoint_profile=item.base.agent.endpoint_profile,
            acquisition_profile=item.base.profile,
            signer=item.deployment_private.sign,
        ),
    )
    with pytest.raises(Nano3FixtureServiceError, match="certificate differs"):
        service.build_nano3_fixture_k230_monotonic_authority_tls_context(wrong_profile)


def test_listener_builder_wraps_before_bind_without_real_listener(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    calls = []

    class FakeContext:
        def wrap_socket(self, sock, *, server_side):
            calls.append(("wrap", sock, server_side))
            return "wrapped-socket"

    class FakeServer:
        def __init__(self, address, handler, *, bind_and_activate):
            calls.append(("init", address, handler, bind_and_activate))
            self.socket = "raw-socket"
            self.fixture_service = None

        def server_bind(self):
            calls.append(("bind",))

        def server_activate(self):
            calls.append(("activate",))

        def server_close(self):
            calls.append(("close",))

    monkeypatch.setattr(service, "_Nano3FixtureHttpServer", FakeServer)
    monkeypatch.setattr(service, "_Nano3FixtureHttpServerV6", FakeServer)
    monkeypatch.setattr(
        service,
        "build_nano3_fixture_k230_monotonic_authority_tls_context",
        lambda profile: calls.append(("context", profile)) or FakeContext(),
    )
    server = service.build_nano3_fixture_k230_monotonic_authority_https_server(
        profile=item.https_profile,
        service=item.service,
    )
    assert server.fixture_service is item.service
    assert calls[0] == ("context", item.https_profile)
    assert calls[1][0:2] == ("init", ("192.0.2.40", 9444))
    assert calls[1][3] is False
    assert calls[2] == ("wrap", "raw-socket", True)
    assert calls[3:] == [("bind",), ("activate",)]

    with pytest.raises(Nano3FixtureServiceError, match="listener profile"):
        service.build_nano3_fixture_k230_monotonic_authority_https_server(
            profile=replace(item.https_profile, listen_ip="192.0.2.41"),
            service=item.service,
        )
