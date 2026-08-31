# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import runpy
import hashlib
from dataclasses import fields, replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_acquisition_service as acquisition_service
from dcent_toolbox.core import nano3_fixture_k230_session_recovery as recovery
from dcent_toolbox.core.nano3_fixture_agent import Nano3FixtureAgent
from dcent_toolbox.core.nano3_fixture_k230_session_recovery import (
    Nano3FixtureK230RecoveredCompletedSession,
    Nano3FixtureK230SessionRecoveryError,
)
from dcent_toolbox.core.nano3_fixture_service import (
    Nano3FixtureMutationService,
    Nano3FixtureServiceError,
)


_SERVICE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_acquisition_service.py"))
)
_SESSION_TEST = runpy.run_path(str(Path(__file__).with_name("test_nano3_fixture_k230_session.py")))
_fixture = _SERVICE_TEST["_fixture"]
_headers = _SERVICE_TEST["_headers"]
_selected_transport = _SESSION_TEST["_selected_transport"]


def _new_agent(case) -> Nano3FixtureAgent:
    return Nano3FixtureAgent(
        profile=case.agent.endpoint_profile,
        content_store=case.agent._content_store,
        state_store=case.agent._state_store,
        signer=case.private_key.sign,
        clock=lambda: 500,
    )


def _recover_completed(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item = _fixture(tmp_path, monkeypatch)
    original = item.service.handle(item.request)
    agent = _new_agent(item.case)
    transport, device = _selected_transport("loader", monkeypatch)
    monkeypatch.setattr(
        recovery,
        "fingerprint_device",
        lambda _transport, _model: item.case.fingerprint,
    )
    recovered = recovery.recover_nano3_fixture_k230_completed_session(
        acquisition_profile=item.case.profile,
        agent=agent,
        boundary_adapter=item.case.boundary_adapter,
        transport=transport,
        journal=item.journal,
        clock=lambda: 500,
    )
    return item, original, agent, transport, device, recovered


def test_completed_recovery_reopens_exact_loader_session_and_replays_response(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, original, agent, transport, device, recovered = _recover_completed(tmp_path, monkeypatch)

    assert type(recovered) is Nano3FixtureK230RecoveredCompletedSession
    assert recovered.envelope == original.envelope
    assert recovered.recovery_fingerprint_bytes == original.envelope.response.live_fingerprint_bytes
    held = agent._sessions[item.case.ticket.session.session_id]
    assert held.facts == recovered.held_session_facts
    assert held.boundary_verifier is item.case.boundary_adapter
    assert held.executor._transport is transport
    assert device.set_data_address_value is None
    assert device.prog_start_value is None
    assert device.erases == []
    assert device.nand_writes == []
    assert device.reboot_mark is None

    replay = item.service.from_recovered_completed(
        profile=item.https_profile,
        recovered=recovered,
    )
    replayed = replay.handle(item.request)
    assert replayed.body == original.body
    assert replayed.envelope.signature == original.envelope.signature
    assert replay.completed
    with pytest.raises(Nano3FixtureServiceError, match="consumed by another request"):
        replay.handle(
            replace(
                item.request,
                headers=_headers(item.ticket_bytes, b"x" * 64),
            )
        )

    mutations = Nano3FixtureMutationService(profile=item.https_profile, agent=agent)
    composite = acquisition_service.Nano3FixtureCompositeService(
        mutation_service=mutations,
        acquisition_service=replay,
    )
    assert composite.handle(item.request).body == original.body


def test_recovery_authority_claims_are_constructor_inaccessible(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _original, _agent, _transport, _device, recovered = _recover_completed(
        tmp_path, monkeypatch
    )
    authority = {
        item.name: item
        for item in fields(Nano3FixtureK230RecoveredCompletedSession)
        if item.name.startswith("authorizes_")
        or item.name.endswith("_proven")
        or item.name in {"historical_evidence_current"}
    }
    assert authority
    assert all(not item.init for item in authority.values())
    assert all(not getattr(recovered, name) for name in authority)
    assert recovered.completed_response_replay_only
    assert recovered.host_usb_transport is None


@pytest.mark.parametrize("status", ["ready", "authorized", "acquired"])
def test_noncompleted_journal_refuses_before_recovery_usb(
    tmp_path, monkeypatch: pytest.MonkeyPatch, status: str
) -> None:
    fail_signer_call = 2 if status == "acquired" else None
    item = _fixture(tmp_path, monkeypatch, fail_signer_call=fail_signer_call)
    if status == "authorized":
        item.journal.claim(
            ticket_bytes=item.ticket_bytes,
            ticket_signature=item.case.ticket_signature,
            response_id="00000000-0000-4000-8000-000000000601",
        )
    elif status == "acquired":
        with pytest.raises(Nano3FixtureServiceError):
            item.service.handle(item.request)
    agent = _new_agent(item.case)
    transport, device = _selected_transport("loader", monkeypatch)

    with pytest.raises(Nano3FixtureK230SessionRecoveryError, match="unlocked completed"):
        recovery.recover_nano3_fixture_k230_completed_session(
            acquisition_profile=item.case.profile,
            agent=agent,
            boundary_adapter=item.case.boundary_adapter,
            transport=transport,
            journal=item.journal,
            clock=lambda: 500,
        )

    assert device.ctrl_count == 0
    assert device.raw_writes == []
    assert agent._sessions == {}


def test_clock_rollback_and_wrong_topology_refuse_without_loader_or_nand_writes(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    item.service.handle(item.request)
    agent = _new_agent(item.case)
    transport, device = _selected_transport("loader", monkeypatch)

    with pytest.raises(Nano3FixtureK230SessionRecoveryError, match="predates"):
        recovery.recover_nano3_fixture_k230_completed_session(
            acquisition_profile=item.case.profile,
            agent=agent,
            boundary_adapter=item.case.boundary_adapter,
            transport=transport,
            journal=item.journal,
            clock=lambda: 104,
        )
    assert device.ctrl_count == 0

    wrong, wrong_device = _selected_transport("loader", monkeypatch, port_numbers=(2, 4))
    with pytest.raises(Nano3FixtureK230SessionRecoveryError, match="physical USB path"):
        recovery.recover_nano3_fixture_k230_completed_session(
            acquisition_profile=item.case.profile,
            agent=agent,
            boundary_adapter=item.case.boundary_adapter,
            transport=wrong,
            journal=item.journal,
            clock=lambda: 500,
        )
    assert wrong_device.ctrl_count == 0
    for observed in (device, wrong_device):
        assert observed.set_data_address_value is None
        assert observed.prog_start_value is None
        assert observed.erases == []
        assert observed.nand_writes == []


def test_bootrom_or_changed_fingerprint_never_registers_recovered_session(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    item.service.handle(item.request)
    agent = _new_agent(item.case)
    bootrom, bootrom_device = _selected_transport("brom", monkeypatch)
    with pytest.raises(Nano3FixtureK230SessionRecoveryError, match="loader-mode"):
        recovery.recover_nano3_fixture_k230_completed_session(
            acquisition_profile=item.case.profile,
            agent=agent,
            boundary_adapter=item.case.boundary_adapter,
            transport=bootrom,
            journal=item.journal,
            clock=lambda: 500,
        )
    assert bootrom_device.raw_writes == []
    assert agent._sessions == {}

    loader, loader_device = _selected_transport("loader", monkeypatch)
    monkeypatch.setattr(
        recovery,
        "fingerprint_device",
        lambda _transport, _model: item.case.fingerprint,
    )
    monkeypatch.setattr(
        recovery,
        "canonical_nano3_fixture_k230_live_fingerprint_bytes",
        lambda _fingerprint: b"changed-canonical-fingerprint\n",
    )
    with pytest.raises(Nano3FixtureK230SessionRecoveryError, match="fingerprint differs"):
        recovery.recover_nano3_fixture_k230_completed_session(
            acquisition_profile=item.case.profile,
            agent=agent,
            boundary_adapter=item.case.boundary_adapter,
            transport=loader,
            journal=item.journal,
            clock=lambda: 500,
        )
    assert loader_device.erases == []
    assert loader_device.nand_writes == []
    assert loader_device.reboot_mark is None
    assert agent._sessions == {}


def test_recovered_service_revalidates_https_requester_identity(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item, _original, _agent, _transport, _device, recovered = _recover_completed(
        tmp_path, monkeypatch
    )
    wrong_private = Ed25519PrivateKey.generate()
    wrong_public = wrong_private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    endpoint = replace(
        item.https_profile.endpoint_profile,
        requester_key_id="ed25519-sha256:" + hashlib.sha256(wrong_public).hexdigest(),
        requester_public_key=wrong_public,
    )
    changed = replace(item.https_profile, endpoint_profile=endpoint)

    with pytest.raises(Nano3FixtureServiceError, match="evidence failed closed"):
        item.service.from_recovered_completed(profile=changed, recovered=recovered)
