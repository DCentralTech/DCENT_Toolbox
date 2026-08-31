# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import runpy
from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_acquisition_protocol as protocol
from dcent_toolbox.core import nano3_fixture_k230_acquisition_journal as journal_module
from dcent_toolbox.core import nano3_fixture_k230_acquisition_service as service
from dcent_toolbox.core import nano3_fixture_service as mutation_service
from dcent_toolbox.core.nano3_fixture_k230_session import (
    Nano3FixtureK230SessionAcquirer,
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
)


_SESSION_TEST = runpy.run_path(str(Path(__file__).with_name("test_nano3_fixture_k230_session.py")))
_SERVICE_TEST = runpy.run_path(str(Path(__file__).with_name("test_nano3_fixture_service.py")))
_environment = _SESSION_TEST["_environment"]
_certificate_material = _SERVICE_TEST["_certificate_material"]
_mutation_headers = _SERVICE_TEST["_headers"]
_MUTATION_BODY = _SERVICE_TEST["REQUEST_BODY"]


class _Signer:
    def __init__(self, private_key, *, fail_call: int | None = None):
        self.private_key = private_key
        self.fail_call = fail_call
        self.calls: list[bytes] = []

    def __call__(self, value: bytes) -> bytes:
        self.calls.append(value)
        if len(self.calls) == self.fail_call:
            raise RuntimeError("synthetic signer outage")
        return self.private_key.sign(value)


class _ResponseIds:
    def __init__(self, *values: str):
        self.values = list(values)
        self.calls = 0

    def __call__(self) -> str:
        value = self.values[min(self.calls, len(self.values) - 1)]
        self.calls += 1
        return value


def _headers(body: bytes, signature: bytes):
    return (
        ("Host", "fixture-17.production.dcent.test:9443"),
        ("Accept", protocol.NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE),
        ("Accept-Encoding", "identity"),
        ("Content-Type", protocol.NANO3_FIXTURE_K230_ACQUISITION_REQUEST_MEDIA_TYPE),
        ("Content-Length", str(len(body))),
        (
            protocol.NANO3_FIXTURE_K230_ACQUISITION_REQUEST_SIGNATURE_HEADER,
            base64.b64encode(signature).decode("ascii"),
        ),
        ("User-Agent", "python-httpx/test"),
    )


def _fixture(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    signer: _Signer | None = None,
    fail_signer_call: int | None = None,
    response_ids: _ResponseIds | None = None,
    listen_ip: str = "10.23.0.17",
) -> SimpleNamespace:
    case = _environment(tmp_path / "session", monkeypatch)
    material = _certificate_material(tmp_path / "tls")
    https_profile = mutation_service.Nano3FixtureHttpsServerProfile(
        endpoint_profile=case.agent.endpoint_profile,
        listen_ip=listen_ip,
        requester_tls_client_spki_sha256=material["client_spki_sha256"],
        ca_bundle_path=material["ca_path"],
        server_certificate_path=material["server_certificate_path"],
        server_private_key_path=material["server_key_path"],
    )
    exact_signer = (
        _Signer(case.private_key, fail_call=fail_signer_call) if signer is None else signer
    )
    clock = lambda: 105
    acquirer = Nano3FixtureK230SessionAcquirer(
        profile=case.profile,
        agent=case.agent,
        boundary_adapter=case.boundary_adapter,
        bootrom_transport=case.bootrom,
        signer=exact_signer,
        clock=clock,
    )
    ids = (
        _ResponseIds("00000000-0000-4000-8000-000000000501")
        if response_ids is None
        else response_ids
    )
    journal_root = journal_module.provision_nano3_fixture_k230_acquisition_journal(
        root=(tmp_path / "acquisition-journal").resolve(),
        fixture_asset_id=case.agent.endpoint_profile.fixture_asset_id,
        controller_firmware_sha256=(case.agent.endpoint_profile.controller_firmware_sha256),
        acquisition_profile_sha256=case.ticket.profile_sha256,
    )
    journal = journal_module.Nano3FixtureK230AcquisitionJournal(
        journal_root,
        fixture_asset_id=case.agent.endpoint_profile.fixture_asset_id,
        controller_firmware_sha256=(case.agent.endpoint_profile.controller_firmware_sha256),
        acquisition_profile_sha256=case.ticket.profile_sha256,
    )
    acquisition = service.Nano3FixtureK230AcquisitionService(
        profile=https_profile,
        acquirer=acquirer,
        journal=journal,
        loader=case.loader,
        response_id_factory=ids,
    )
    ticket_bytes = canonical_nano3_fixture_k230_acquisition_ticket_bytes(case.ticket)
    request = mutation_service.Nano3FixtureHttpRequest(
        method="POST",
        target=protocol.NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH,
        headers=_headers(ticket_bytes, case.ticket_signature),
        body=ticket_bytes,
        peer_certificate_der=material["client_certificate_der"],
    )
    return SimpleNamespace(
        case=case,
        material=material,
        https_profile=https_profile,
        signer=exact_signer,
        ids=ids,
        acquirer=acquirer,
        journal=journal,
        service=acquisition,
        ticket_bytes=ticket_bytes,
        request=request,
    )


def _replace_header(headers, name: str, value: str):
    return tuple(
        (header_name, value if header_name.lower() == name.lower() else header_value)
        for header_name, header_value in headers
    )


def test_service_acquires_once_and_returns_only_verified_signed_evidence(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)

    response = item.service.handle(item.request)
    parsed, first_usb = protocol.verify_nano3_fixture_k230_acquisition_response(
        record_bytes=response.body,
        signature=response.envelope.signature,
        ticket_bytes=item.ticket_bytes,
        ticket_signature=item.case.ticket_signature,
        endpoint_profile=item.case.agent.endpoint_profile,
        acquisition_profile=item.case.profile,
        verification_time_utc=105,
    )

    assert response.status_code == 200
    assert parsed == response.envelope.response
    assert first_usb.observation.session == item.case.ticket.session
    assert response.peer_tls_client_spki_sha256 == item.material["client_spki_sha256"]
    assert dict(response.headers)["Content-Type"] == (
        protocol.NANO3_FIXTURE_K230_ACQUISITION_RESPONSE_MEDIA_TYPE
    )
    assert dict(response.headers)["Content-Encoding"] == "identity"
    assert dict(response.headers)["Connection"] == "close"
    assert item.acquirer.consumed
    assert item.service.completed
    assert item.journal.snapshot.status == "completed"
    assert item.ids.calls == 1
    assert item.case.bootrom_device.raw_writes
    for device in (item.case.bootrom_device, item.case.fresh_device):
        assert device.erases == []
        assert device.nand_writes == []
        assert device.reboot_mark is None
    for name in (
        "physical_fixture_proven",
        "trusted_time_proven",
        "rollback_protected_state_proven",
        "exclusive_usb_custody_proven",
        "authorizes_host_device_contact",
        "authorizes_host_mutation",
    ):
        assert getattr(response, name) is False
    assert response.host_usb_transport is None

    repeated = item.service.handle(item.request)
    assert repeated.body == response.body
    assert repeated.envelope.signature == response.envelope.signature
    assert item.ids.calls == 1


def test_invalid_requester_signature_refuses_before_usb_and_allows_valid_retry(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    wrong_signature = Ed25519PrivateKey.generate().sign(item.ticket_bytes)
    bad_request = replace(
        item.request,
        headers=_headers(item.ticket_bytes, wrong_signature),
    )

    with pytest.raises(mutation_service.Nano3FixtureServiceError) as error:
        item.service.handle(bad_request)

    assert error.value.http_status == 403
    assert not item.acquirer.consumed
    assert item.journal.snapshot.status == "ready"
    assert item.case.bootrom_device.raw_writes == []
    assert item.service.handle(item.request).status_code == 200


def test_wrong_mtls_peer_and_noncanonical_framing_refuse_before_usb(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    wrong_material = _certificate_material(tmp_path / "wrong-tls")
    cases = (
        replace(
            item.request,
            peer_certificate_der=wrong_material["client_certificate_der"],
        ),
        replace(
            item.request,
            target=protocol.NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH + "?retry=1",
        ),
        replace(
            item.request,
            headers=_replace_header(item.request.headers, "Accept-Encoding", "gzip"),
        ),
        replace(
            item.request,
            headers=item.request.headers + (("Transfer-Encoding", "chunked"),),
        ),
    )

    for request in cases:
        with pytest.raises(mutation_service.Nano3FixtureServiceError):
            item.service.handle(request)

    assert not item.acquirer.consumed
    assert item.journal.snapshot.status == "ready"
    assert item.case.bootrom_device.raw_writes == []


def test_response_id_failure_refuses_before_usb_and_can_retry(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ids = _ResponseIds(
        "not-a-uuid",
        "00000000-0000-4000-8000-000000000502",
    )
    item = _fixture(tmp_path, monkeypatch, response_ids=ids)

    with pytest.raises(mutation_service.Nano3FixtureServiceError) as error:
        item.service.handle(item.request)

    assert error.value.http_status == 503
    assert not item.acquirer.consumed
    assert item.journal.snapshot.status == "ready"
    assert item.case.bootrom_device.raw_writes == []
    assert item.service.handle(item.request).status_code == 200
    assert ids.calls == 2


def test_journal_claim_failure_refuses_before_usb(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)

    def fail_claim(**_kwargs):
        raise journal_module.Nano3FixtureK230AcquisitionJournalError(
            "synthetic durable-store outage"
        )

    monkeypatch.setattr(item.journal, "claim", fail_claim)
    with pytest.raises(mutation_service.Nano3FixtureServiceError) as error:
        item.service.handle(item.request)

    assert error.value.http_status == 503
    assert not item.acquirer.consumed
    assert item.case.bootrom_device.raw_writes == []


def test_post_acquisition_signer_failure_retains_same_request_for_retry(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch, fail_signer_call=2)

    with pytest.raises(mutation_service.Nano3FixtureServiceError) as error:
        item.service.handle(item.request)

    assert error.value.http_status == 503
    assert item.acquirer.consumed
    assert not item.service.completed
    assert item.journal.snapshot.status == "acquired"
    raw_writes = list(item.case.bootrom_device.raw_writes)

    response = item.service.handle(item.request)
    assert response.status_code == 200
    assert item.service.completed
    assert item.journal.snapshot.status == "completed"
    assert item.case.bootrom_device.raw_writes == raw_writes
    assert len(item.signer.calls) == 3


def test_completed_slot_rejects_a_different_request_without_usb_reentry(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    item.service.handle(item.request)
    raw_writes = list(item.case.bootrom_device.raw_writes)
    changed_body = item.ticket_bytes.replace(b"000000000301", b"000000000399")
    changed = replace(
        item.request,
        body=changed_body,
        headers=_headers(changed_body, item.case.ticket_signature),
    )

    with pytest.raises(mutation_service.Nano3FixtureServiceError) as error:
        item.service.handle(changed)

    assert error.value.http_status == 409
    assert item.case.bootrom_device.raw_writes == raw_writes


def test_concurrent_exact_retries_share_one_acquisition_and_response(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)

    with ThreadPoolExecutor(max_workers=2) as executor:
        responses = list(executor.map(lambda _index: item.service.handle(item.request), range(2)))

    assert responses[0].body == responses[1].body
    assert responses[0].envelope.signature == responses[1].envelope.signature
    assert item.ids.calls == 1
    assert len(item.signer.calls) == 2


def test_composite_routes_exact_acquisition_and_mutation_contracts(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    mutations = mutation_service.Nano3FixtureMutationService(
        profile=item.https_profile,
        agent=item.case.agent,
    )
    composite = service.Nano3FixtureCompositeService(
        mutation_service=mutations,
        acquisition_service=item.service,
    )

    assert composite.expected_body_bytes(
        method="POST",
        target=protocol.NANO3_FIXTURE_K230_ACQUISITION_ENDPOINT_PATH,
        headers=item.request.headers,
    ) == len(item.ticket_bytes)
    assert composite.expected_body_bytes(
        method="POST",
        target="/v1/nano3/mutations",
        headers=_mutation_headers(),
    ) == len(_MUTATION_BODY)
    assert composite.handle(item.request).status_code == 200
    with pytest.raises(mutation_service.Nano3FixtureServiceError) as error:
        composite.expected_body_bytes(
            method="POST",
            target="/v1/nano3/acquisitions/extra",
            headers=item.request.headers,
        )
    assert error.value.http_status == 404


def test_composite_rejects_different_listener_deployments(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path / "one", monkeypatch)
    other = _fixture(
        tmp_path / "two",
        monkeypatch,
        listen_ip="10.23.0.18",
    )
    mutations = mutation_service.Nano3FixtureMutationService(
        profile=item.https_profile,
        agent=item.case.agent,
    )

    with pytest.raises(
        mutation_service.Nano3FixtureServiceError,
        match="deployments differ",
    ):
        service.Nano3FixtureCompositeService(
            mutation_service=mutations,
            acquisition_service=other.service,
        )


def test_composite_listener_builder_uses_exact_tls_wrapping_without_live_bind(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    mutations = mutation_service.Nano3FixtureMutationService(
        profile=item.https_profile,
        agent=item.case.agent,
    )
    composite = service.Nano3FixtureCompositeService(
        mutation_service=mutations,
        acquisition_service=item.service,
    )
    calls = []

    class FakeContext:
        def wrap_socket(self, value, *, server_side):
            calls.append(("wrap", value, server_side))
            return ("tls", value)

    class FakeServer:
        def __init__(self, address, handler, *, bind_and_activate):
            calls.append(("init", address, handler, bind_and_activate))
            self.socket = object()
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
        "build_nano3_fixture_server_tls_context",
        lambda profile: calls.append(("context", profile)) or FakeContext(),
    )

    server = service.build_nano3_fixture_composite_https_server(
        profile=item.https_profile,
        service=composite,
    )

    assert server.fixture_service is composite
    assert calls[0] == ("context", item.https_profile)
    assert calls[1][0:2] == ("init", ("10.23.0.17", 9443))
    assert calls[1][3] is False
    assert calls[2][0] == "wrap"
    assert calls[2][2] is True
    assert calls[3:] == [("bind",), ("activate",)]

    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="listener profile"):
        service.build_nano3_fixture_composite_https_server(
            profile=replace(item.https_profile, listen_ip="10.23.0.18"),
            service=composite,
        )


def test_service_requires_exact_loader_acquirer_and_deployment_identity(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    kwargs = {
        "profile": item.https_profile,
        "acquirer": item.acquirer,
        "journal": item.journal,
        "loader": item.case.loader,
        "response_id_factory": item.ids,
    }
    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="loader differs"):
        service.Nano3FixtureK230AcquisitionService(**{**kwargs, "loader": item.case.loader[:-1]})
    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="exact Nano"):
        service.Nano3FixtureK230AcquisitionService(**{**kwargs, "acquirer": object()})
    changed_endpoint = replace(
        item.https_profile.endpoint_profile,
        fixture_asset_id="fixture-dcent-0099",
    )
    changed_profile = replace(item.https_profile, endpoint_profile=changed_endpoint)
    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="identities differ"):
        service.Nano3FixtureK230AcquisitionService(**{**kwargs, "profile": changed_profile})


def test_acquisition_response_authority_fields_are_constructor_inaccessible() -> None:
    authority = {
        item.name: item
        for item in fields(service.Nano3FixtureHttpAcquisitionResponse)
        if item.name.startswith("authorizes_")
        or item.name.endswith("_proven")
        or item.name == "host_usb_transport"
    }
    assert authority
    assert all(not item.init for item in authority.values())
