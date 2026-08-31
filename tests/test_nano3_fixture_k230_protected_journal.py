# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import runpy
from dataclasses import fields
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_acquisition_service as service_module
from dcent_toolbox.core import nano3_fixture_k230_deployment_profile as deployment
from dcent_toolbox.core import nano3_fixture_k230_monotonic_protocol as protocol
from dcent_toolbox.core import nano3_fixture_k230_protected_journal as protected_module
from dcent_toolbox.core.nano3_fixture_k230_session import (
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
)
from dcent_toolbox.core.nano3_fixture_service import Nano3FixtureServiceError


_MONOTONIC_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_protocol.py"))
)
_monotonic_case = _MONOTONIC_TEST["_case"]
_Authority = _MONOTONIC_TEST["_Authority"]
_Ids = _MONOTONIC_TEST["_Ids"]

_SERVICE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_acquisition_service.py"))
)
_service_fixture = _SERVICE_TEST["_fixture"]


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _key_id(public_key: bytes) -> str:
    return "ed25519-sha256:" + hashlib.sha256(public_key).hexdigest()


def test_provisioned_wrapper_requires_live_current_and_anchors_claim(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _monotonic_case(tmp_path, monkeypatch)
    protected = protected_module.Nano3FixtureK230ProtectedAcquisitionJournal.provision(
        journal=item.journal,
        monotonic_client=item.client,
    )
    assert protected.ready
    assert protected.snapshot.status == "ready"
    assert protected.posture.counter == 1
    assert protected.posture.journal_status == "ready"

    protected.claim(
        ticket_bytes=canonical_nano3_fixture_k230_acquisition_ticket_bytes(item.base.ticket),
        ticket_signature=item.base.ticket_signature,
        response_id="00000000-0000-4000-8000-000000000911",
    )
    posture = protected.posture
    assert protected.snapshot.status == "authorized"
    assert posture.counter == 2
    assert posture.journal_status == "authorized"
    assert (
        posture.deployment_profile_sha256
        == hashlib.sha256(item.deployment.record_bytes).hexdigest()
    )
    assert posture.journal_generation_id == item.profile.journal_generation_id
    assert posture.authority_id == item.profile.monotonic_authority.authority_id

    restarted = protected_module.Nano3FixtureK230ProtectedAcquisitionJournal(
        journal=item.journal,
        monotonic_client=item.client,
    )
    assert restarted.snapshot.status == "authorized"
    assert restarted.posture.counter == 2


def test_live_authority_failure_and_local_rollback_fail_closed(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _monotonic_case(tmp_path, monkeypatch)
    protected = protected_module.Nano3FixtureK230ProtectedAcquisitionJournal.provision(
        journal=item.journal,
        monotonic_client=item.client,
    )
    ready_snapshot = item.journal.snapshot
    protected.claim(
        ticket_bytes=canonical_nano3_fixture_k230_acquisition_ticket_bytes(item.base.ticket),
        ticket_signature=item.base.ticket_signature,
        response_id="00000000-0000-4000-8000-000000000912",
    )

    original = item.client._transport
    item.client._transport = lambda *_args: (_ for _ in ()).throw(
        RuntimeError("synthetic authority outage")
    )
    with pytest.raises(
        protected_module.Nano3FixtureK230ProtectedJournalError,
        match="authority outage",
    ):
        _ = protected.snapshot
    item.client._transport = original

    with pytest.raises(
        protocol.Nano3FixtureK230MonotonicProtocolError,
        match="local journal state",
    ):
        item.client.current(snapshot=ready_snapshot)


def test_posture_attestations_never_become_runtime_proof_or_authority(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _monotonic_case(tmp_path, monkeypatch)
    protected = protected_module.Nano3FixtureK230ProtectedAcquisitionJournal.provision(
        journal=item.journal,
        monotonic_client=item.client,
    )
    posture = protected.posture
    assert posture.rollback_protection_attested
    assert posture.hardware_backed_counter_attested
    assert posture.durable_append_attested
    guarded = {
        field.name: field
        for field in fields(posture)
        if field.name.endswith("_proven") or field.name.startswith("authorizes_")
    }
    assert guarded
    assert all(not field.init for field in guarded.values())
    assert all(getattr(posture, name) is False for name in guarded)


def _protected_service_case(tmp_path, monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    item = _service_fixture(tmp_path / "service", monkeypatch)
    authority_private = Ed25519PrivateKey.generate()
    authority_public = _raw_public_key(authority_private)
    deployment_private = Ed25519PrivateKey.generate()
    deployment_public = _raw_public_key(deployment_private)
    monotonic = deployment.Nano3FixtureK230MonotonicAuthorityProfile(
        schema=deployment.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
        authority_id="nano3-monotonic-authority-service",
        endpoint_url=(
            "https://counter-service.production.dcent.test:9444"
            + deployment.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH
        ),
        authority_key_id=_key_id(authority_public),
        authority_public_key=authority_public,
        controller_key_id=item.case.agent.endpoint_profile.requester_key_id,
        controller_public_key=item.case.agent.endpoint_profile.requester_public_key,
        tls_server_spki_sha256="b" * 64,
        controller_tls_client_spki_sha256="c" * 64,
    )
    profile = deployment.Nano3FixtureK230ControllerDeploymentProfile(
        schema=deployment.NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA,
        deployment_id="00000000-0000-4000-8000-000000000921",
        deployment_revision=1,
        fixture_asset_id=item.case.agent.endpoint_profile.fixture_asset_id,
        controller_firmware_sha256=(item.case.agent.endpoint_profile.controller_firmware_sha256),
        controller_image_sha256="1" * 64,
        controller_boot_chain_sha256="2" * 64,
        service_artifact_sha256="3" * 64,
        immutable_config_sha256="4" * 64,
        journal_storage_identity_sha256="5" * 64,
        journal_generation_id="00000000-0000-4000-8000-000000000922",
        service_account="dcent-fixture",
        endpoint_profile_sha256=deployment.nano3_fixture_mutation_profile_sha256(
            item.case.agent.endpoint_profile
        ),
        acquisition_profile_sha256=item.case.ticket.profile_sha256,
        monotonic_authority=monotonic,
        deployment_authority_key_id=_key_id(deployment_public),
        deployment_authority_public_key=deployment_public,
    )
    envelope = deployment.build_nano3_fixture_k230_controller_deployment_envelope(
        profile=profile,
        endpoint_profile=item.case.agent.endpoint_profile,
        acquisition_profile=item.case.profile,
        signer=deployment_private.sign,
    )
    holder = SimpleNamespace(
        profile=profile,
        deployment=envelope,
        authority_private=authority_private,
    )
    authority = _Authority(holder, verification_time=105)
    client = protocol.Nano3FixtureK230MonotonicClient(
        deployment=envelope,
        endpoint_profile=item.case.agent.endpoint_profile,
        acquisition_profile=item.case.profile,
        signer=item.case.requester_private_key.sign,
        clock=lambda: 105,
        request_id_factory=_Ids(),
        transport=authority,
    )
    protected = protected_module.Nano3FixtureK230ProtectedAcquisitionJournal.provision(
        journal=item.journal,
        monotonic_client=client,
    )
    acquisition = service_module.Nano3FixtureK230AcquisitionService(
        profile=item.https_profile,
        acquirer=item.acquirer,
        journal=protected,
        loader=item.case.loader,
        response_id_factory=item.ids,
    )
    return SimpleNamespace(
        item=item,
        authority=authority,
        client=client,
        protected=protected,
        service=acquisition,
    )


def test_acquisition_service_anchors_all_four_states_before_success(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _protected_service_case(tmp_path, monkeypatch)
    response = case.service.handle(case.item.request)
    posture = case.protected.posture

    assert response.status_code == 200
    assert case.protected.snapshot.status == "completed"
    assert posture.counter == 4
    assert posture.journal_status == "completed"
    checkpoints = [
        protocol.parse_nano3_fixture_k230_monotonic_request(call[2])
        for call in case.authority.calls
        if call[0] == "advance"
    ]
    assert [item.journal_status for item in checkpoints] == [
        "ready",
        "authorized",
        "acquired",
        "completed",
    ]
    assert case.item.case.bootrom_device.raw_writes
    assert case.item.case.fresh_device.erases == []
    assert case.item.case.fresh_device.nand_writes == []


def test_lost_completed_checkpoint_response_recovers_exact_durable_response(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _protected_service_case(tmp_path, monkeypatch)
    original_transport = case.client._transport
    lost = False

    def lose_completed(operation, endpoint_url, request_bytes, request_signature, timeout_s):
        nonlocal lost
        request = protocol.parse_nano3_fixture_k230_monotonic_request(request_bytes)
        wire = original_transport(
            operation,
            endpoint_url,
            request_bytes,
            request_signature,
            timeout_s,
        )
        if operation == "advance" and request.journal_status == "completed" and not lost:
            lost = True
            raise RuntimeError("synthetic response loss after authority commit")
        return wire

    case.client._transport = lose_completed
    with pytest.raises(Nano3FixtureServiceError, match="counter advance"):
        case.service.handle(case.item.request)
    assert case.item.journal.snapshot.status == "completed"
    assert case.authority.current_checkpoint.checkpoint.journal_status == "completed"
    signer_calls = list(case.item.signer.calls)
    raw_writes = list(case.item.case.bootrom_device.raw_writes)

    recovered = case.service.handle(case.item.request)
    assert recovered.status_code == 200
    assert case.service.completed
    assert case.item.signer.calls == signer_calls
    assert case.item.case.bootrom_device.raw_writes == raw_writes
    assert case.protected.posture.counter == 4


def test_unavailable_live_authority_refuses_service_before_usb(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _protected_service_case(tmp_path, monkeypatch)
    case.client._transport = lambda *_args: (_ for _ in ()).throw(
        RuntimeError("synthetic authority unavailable")
    )
    with pytest.raises(Nano3FixtureServiceError, match="authority unavailable"):
        service_module.Nano3FixtureK230AcquisitionService(
            profile=case.item.https_profile,
            acquirer=case.item.acquirer,
            journal=case.protected,
            loader=case.item.case.loader,
            response_id_factory=case.item.ids,
        )
    assert not case.item.acquirer.consumed
    assert case.item.case.bootrom_device.raw_writes == []
