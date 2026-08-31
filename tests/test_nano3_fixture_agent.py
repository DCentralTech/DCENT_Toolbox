from __future__ import annotations

import functools
import hashlib
import json
import os
from dataclasses import replace
from types import MappingProxyType, SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_agent as agent_module
from dcent_toolbox.core import nano3_fixture_mutation_protocol as protocol


SLOT_SIZE = 0x01800000
FIXTURE_ID = "fixture-dcent-0017"
SESSION_ID = "ed8afb2d-44f4-4f37-8072-52bbd8df018e"
HOST_CHALLENGE = "8" * 64
GLOBAL_RECEIPT_SHA256 = "a" * 64
FINGERPRINT_BYTES = b"canonical live Nano 3 fingerprint record\n"


@functools.lru_cache(maxsize=1)
def _candidate() -> bytes:
    return b"A" * SLOT_SIZE + b"B" * SLOT_SIZE


def _raw_public_key(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _profile():
    fixture_private_key = Ed25519PrivateKey.generate()
    requester_private_key = Ed25519PrivateKey.generate()
    fixture_public_key = _raw_public_key(fixture_private_key)
    requester_public_key = _raw_public_key(requester_private_key)
    profile = protocol.Nano3FixtureMutationEndpointProfile(
        endpoint_url="https://fixture-17.production.dcent.test:9443/v1/nano3/mutations",
        fixture_asset_id=FIXTURE_ID,
        fixture_key_id="ed25519-sha256:"
        + hashlib.sha256(fixture_public_key).hexdigest(),
        fixture_public_key=fixture_public_key,
        tls_server_spki_sha256="2" * 64,
        controller_firmware_sha256="3" * 64,
        requester_key_id="ed25519-sha256:"
        + hashlib.sha256(requester_public_key).hexdigest(),
        requester_public_key=requester_public_key,
    )
    return profile, fixture_private_key, requester_private_key


def _artifact_bytes():
    return {
        "candidate-image": _candidate(),
        "rollback-image": b"rollback image bytes",
        "loader": b"pinned loader bytes",
        "fixture-erase-boundary-record": b'{"schema":"boundary"}\n',
        "fixture-erase-boundary-signature": b"S" * 64,
        "fixture-erase-boundary-observer-public-key": b"K" * 32,
        "fixture-erase-boundary-input-bundle": b'{"schema":"input-bundle"}\n',
    }


def _artifacts(data):
    return tuple(
        protocol.Nano3FixtureMutationArtifact(
            role=role,
            media_type=protocol.NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[role],
            size_bytes=len(data[role]),
            sha256=hashlib.sha256(data[role]).hexdigest(),
        )
        for role in protocol.NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
    )


def _write_steps():
    candidate = _candidate()
    return (
        protocol.Nano3FixtureMutationWriteStep(
            slot="rootfs_2",
            offset=0x02C00000,
            size_bytes=SLOT_SIZE,
            candidate_offset=0,
            payload_sha256=hashlib.sha256(candidate[:SLOT_SIZE]).hexdigest(),
        ),
        protocol.Nano3FixtureMutationWriteStep(
            slot="rootfs_1",
            offset=0x01400000,
            size_bytes=SLOT_SIZE,
            candidate_offset=SLOT_SIZE,
            payload_sha256=hashlib.sha256(candidate[SLOT_SIZE:]).hexdigest(),
        ),
    )


def _request(
    profile,
    requester_private_key,
    data,
    *,
    counter=42,
    session_id=SESSION_ID,
    request_id="2e36ed8a-e72d-4a7a-a2d4-71153a528287",
):
    artifacts = _artifacts(data)
    boundary_sha = next(
        item.sha256
        for item in artifacts
        if item.role == "fixture-erase-boundary-record"
    )
    record = protocol.build_nano3_fixture_mutation_request(
        profile=profile,
        request_id=request_id,
        session_id=session_id,
        host_challenge=HOST_CHALLENGE,
        permit_operation_nonce="9" * 64,
        global_consumption_receipt_sha256=GLOBAL_RECEIPT_SHA256,
        fixture_erase_boundary_sha256=boundary_sha,
        expected_fixture_counter=counter,
        artifacts=artifacts,
        write_steps=_write_steps(),
        issued_at_utc=1000,
        expires_at_utc=1020,
    )
    return record, requester_private_key.sign(record)


class FakeContentStore:
    def __init__(self, profile, data):
        self.profile = SimpleNamespace(fixture_asset_id=profile.fixture_asset_id)
        self.data = data
        self.error = None
        self.calls = []

    def load_job(self, artifacts):
        self.calls.append(artifacts)
        if self.error is not None:
            raise self.error
        return MappingProxyType(dict(self.data))


def _state_store(tmp_path, profile, *, counter=42):
    root = agent_module.provision_nano3_fixture_agent_state(
        root=(tmp_path / "fixture-agent-state").resolve(),
        fixture_asset_id=profile.fixture_asset_id,
        initial_counter=counter,
    )
    return agent_module.Nano3FixtureAgentStateStore(
        root, fixture_asset_id=profile.fixture_asset_id
    )


def _rewrite_state(state_store, **updates):
    value = state_store._load_state()
    value.update(updates)
    raw = (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")
    state_store._state_path.write_bytes(raw)


def _facts(profile, data, *, fingerprint_sha256=None):
    return agent_module.Nano3FixtureHeldSessionFacts(
        session_id=SESSION_ID,
        host_challenge=HOST_CHALLENGE,
        fixture_asset_id=profile.fixture_asset_id,
        controller_firmware_sha256=profile.controller_firmware_sha256,
        loader_sha256=hashlib.sha256(data["loader"]).hexdigest(),
        global_consumption_receipt_sha256=GLOBAL_RECEIPT_SHA256,
        first_usb_observation_sha256=hashlib.sha256(b"first-usb-observation").hexdigest(),
        live_fingerprint_sha256=(
            fingerprint_sha256
            if fingerprint_sha256 is not None
            else hashlib.sha256(FINGERPRINT_BYTES).hexdigest()
        ),
    )


def _successful_executor(events):
    def executor(artifacts, request, before_first_erase, report_stage):
        events.append(("executor", tuple(artifacts), request.request_id))
        before_first_erase(FINGERPRINT_BYTES)
        for stage in protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[7:]:
            digest = None
            if stage == "rootfs-2-readback-verified":
                digest = request.write_steps[0].payload_sha256
            elif stage == "rootfs-1-readback-verified":
                digest = request.write_steps[1].payload_sha256
            report_stage(stage, digest)

    return executor


def _agent_environment(tmp_path):
    profile, fixture_private_key, requester_private_key = _profile()
    data = _artifact_bytes()
    content_store = FakeContentStore(profile, data)
    state_store = _state_store(tmp_path, profile)
    agent = agent_module.Nano3FixtureAgent(
        profile=profile,
        content_store=content_store,  # type: ignore[arg-type]
        state_store=state_store,
        signer=fixture_private_key.sign,
        clock=lambda: 1005,
    )
    record, signature = _request(profile, requester_private_key, data)
    return (
        profile,
        fixture_private_key,
        requester_private_key,
        data,
        content_store,
        state_store,
        agent,
        record,
        signature,
    )


def test_agent_completes_exact_recovery_first_job_and_returns_no_host_handle(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    events = []

    def verify_boundary(artifacts, request, facts, live_fingerprint):
        events.append(("boundary", request.request_id, live_fingerprint))
        assert artifacts["candidate-image"] is data["candidate-image"]
        assert facts.session_id == request.session_id

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=verify_boundary,
        executor=_successful_executor(events),
    )
    result = agent.process(record_bytes=record, signature=signature)

    assert result.outcome == "completed"
    assert result.mutation_latch_crossed is True
    assert result.stages == protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES
    assert result.readback_sha256 == tuple(
        (step.slot, step.payload_sha256) for step in _write_steps()
    )
    assert result.authorizes_host_device_contact is False
    assert result.authorizes_host_mutation is False
    assert result.host_usb_transport is None
    assert [item[0] for item in events] == ["executor", "boundary"]
    assert len(content_store.calls) == 1
    verified = protocol.verify_nano3_fixture_mutation_response(
        record_bytes=result.record_bytes,
        signature=result.signature,
        request=protocol.parse_nano3_fixture_mutation_request(record),
        request_sha256=hashlib.sha256(record).hexdigest(),
        profile=profile,
        verification_time_utc=1005,
    )
    assert verified.outcome == "completed"


def test_agent_rejects_invalid_held_first_usb_digest(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store,
        agent,
        _record,
        _signature,
    ) = _agent_environment(tmp_path)
    facts = replace(_facts(profile, data), first_usb_observation_sha256="invalid")

    with pytest.raises(agent_module.Nano3FixtureAgentError, match="first-USB observation"):
        agent.hold_session(
            facts=facts,
            boundary_verifier=lambda *_args: None,
            executor=_successful_executor([]),
        )


def test_invalid_request_signature_does_not_claim_counter_or_consume_session(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        state_store,
        agent,
        record,
        _signature,
    ) = _agent_environment(tmp_path)
    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=_successful_executor([]),
    )
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="before counter claim"):
        agent.process(
            record_bytes=record,
            signature=Ed25519PrivateKey.generate().sign(record),
        )
    state = state_store._load_state()
    assert state["counter"] == 42
    assert state["status"] == "ready"


def test_missing_held_session_returns_signed_before_usb_refusal_and_burns_counter(
    tmp_path,
):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        _data,
        _content_store,
        state_store,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    result = agent.process(record_bytes=record, signature=signature)

    assert result.outcome == "refused-before-usb"
    assert result.stages == ()
    assert result.mutation_latch_crossed is False
    state = state_store._load_state()
    assert state["counter"] == 43
    assert state["status"] == "terminal"
    assert state["outcome"] == "refused-before-usb"


def test_boundary_failure_returns_refusal_without_crossing_latch(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        state_store,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)

    def refuse_boundary(*_args):
        raise RuntimeError("full boundary refused")

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=refuse_boundary,
        executor=_successful_executor([]),
    )
    result = agent.process(record_bytes=record, signature=signature)

    assert result.outcome == "refused-before-mutation"
    assert result.mutation_latch_crossed is False
    assert result.stages == protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:5]
    assert state_store._load_state()["mutation_latch_crossed"] is False


def test_staged_content_failure_never_invokes_executor(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    content_store.error = RuntimeError("content hash mismatch")
    executor_calls = []
    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=lambda *_args: executor_calls.append(True),
    )
    result = agent.process(record_bytes=record, signature=signature)
    assert result.outcome == "refused-before-mutation"
    assert executor_calls == []


@pytest.mark.parametrize(
    "replacement",
    (
        lambda candidate: candidate + b"x",
        lambda candidate: b"x" + candidate[1:],
    ),
)
def test_candidate_size_or_span_tamper_refuses_before_boundary_and_executor(
    tmp_path, replacement
):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    content_store.data = {
        **data,
        "candidate-image": replacement(data["candidate-image"]),
    }
    boundary_calls = []
    executor_calls = []
    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: boundary_calls.append(True),
        executor=lambda *_args: executor_calls.append(True),
    )

    result = agent.process(record_bytes=record, signature=signature)

    assert result.outcome == "refused-before-mutation"
    assert result.mutation_latch_crossed is False
    assert boundary_calls == []
    assert executor_calls == []


def test_live_fingerprint_swap_refuses_before_boundary_and_latch(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    boundary_calls = []
    agent.hold_session(
        facts=_facts(profile, data, fingerprint_sha256="e" * 64),
        boundary_verifier=lambda *_args: boundary_calls.append(True),
        executor=_successful_executor([]),
    )
    result = agent.process(record_bytes=record, signature=signature)
    assert result.outcome == "refused-before-mutation"
    assert result.mutation_latch_crossed is False
    assert boundary_calls == []


def test_executor_progress_before_callback_is_refused_without_latch(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)

    def executor(_artifacts, _request, _before, report):
        report("rootfs-2-erased", None)

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=executor,
    )
    result = agent.process(record_bytes=record, signature=signature)
    assert result.outcome == "refused-before-mutation"
    assert result.mutation_latch_crossed is False


def test_wrong_stage_after_latch_is_reported_uncertain(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        state_store,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)

    def executor(_artifacts, _request, before, report):
        before(FINGERPRINT_BYTES)
        report("rootfs-1-erased", None)

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=executor,
    )
    result = agent.process(record_bytes=record, signature=signature)
    assert result.outcome == "uncertain-after-mutation-latch"
    assert result.mutation_latch_crossed is True
    assert result.stages == protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:7]
    assert state_store._load_state()["mutation_latch_crossed"] is True


def test_first_erase_boundary_callback_may_cross_the_latch_only_once(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)

    def executor(_artifacts, _request, before, _report):
        before(FINGERPRINT_BYTES)
        before(FINGERPRINT_BYTES)

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=executor,
    )

    result = agent.process(record_bytes=record, signature=signature)

    assert result.outcome == "uncertain-after-mutation-latch"
    assert result.mutation_latch_crossed is True
    assert result.stages == protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:7]


def test_wrong_readback_after_latch_is_reported_uncertain_without_false_readback(
    tmp_path,
):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)

    def executor(_artifacts, _request, before, report):
        before(FINGERPRINT_BYTES)
        report("rootfs-2-erased", None)
        report("rootfs-2-written", None)
        report("rootfs-2-readback-verified", "e" * 64)

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=executor,
    )
    result = agent.process(record_bytes=record, signature=signature)
    assert result.outcome == "uncertain-after-mutation-latch"
    assert result.readback_sha256 == ()
    assert result.stages[-1] == "rootfs-2-written"


def test_executor_return_before_reboot_is_uncertain(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)

    def executor(_artifacts, request, before, report):
        before(FINGERPRINT_BYTES)
        for stage in protocol.NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[7:-1]:
            digest = None
            if stage == "rootfs-2-readback-verified":
                digest = request.write_steps[0].payload_sha256
            elif stage == "rootfs-1-readback-verified":
                digest = request.write_steps[1].payload_sha256
            report(stage, digest)

    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=executor,
    )
    result = agent.process(record_bytes=record, signature=signature)
    assert result.outcome == "uncertain-after-mutation-latch"
    assert result.stages[-1] == "rootfs-1-readback-verified"


def test_exact_request_replay_is_rejected_by_adjacent_state(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        _content_store,
        _state_store_value,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=_successful_executor([]),
    )
    assert agent.process(record_bytes=record, signature=signature).outcome == "completed"
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="counter differs"):
        agent.process(record_bytes=record, signature=signature)


def test_terminal_job_burns_the_held_session_before_a_new_request(tmp_path):
    (
        profile,
        _fixture_private_key,
        requester_private_key,
        data,
        _content_store,
        state_store,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=_successful_executor([]),
    )
    assert agent.process(record_bytes=record, signature=signature).outcome == "completed"
    next_record, next_signature = _request(
        profile,
        requester_private_key,
        data,
        counter=43,
        request_id="f506430a-b6c9-4b23-823d-3852882a6f34",
    )

    result = agent.process(record_bytes=next_record, signature=next_signature)

    assert result.outcome == "refused-before-usb"
    assert state_store._load_state()["counter"] == 44


def test_reusing_the_previous_request_id_with_new_signed_bytes_is_rejected(tmp_path):
    (
        profile,
        _fixture_private_key,
        requester_private_key,
        _data,
        _content_store,
        state_store,
        agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    assert agent.process(record_bytes=record, signature=signature).outcome == "refused-before-usb"
    repeated_id_record, repeated_id_signature = _request(
        profile,
        requester_private_key,
        _artifact_bytes(),
        counter=43,
    )

    with pytest.raises(agent_module.Nano3FixtureAgentError, match="ID replay"):
        agent.process(
            record_bytes=repeated_id_record,
            signature=repeated_id_signature,
        )

    assert state_store._load_state()["counter"] == 43


def test_state_store_persists_latch_before_terminal_and_crash_lock_blocks_reentry(
    tmp_path,
):
    profile, _fixture_private_key, _requester_private_key = _profile()
    state_store = _state_store(tmp_path, profile)
    transaction = state_store.begin(
        request_id="2e36ed8a-e72d-4a7a-a2d4-71153a528287",
        request_sha256="d" * 64,
        expected_counter=42,
    )
    transaction.mark_mutation_latch_crossed()
    state = state_store._load_state()
    assert state["counter"] == 43
    assert state["status"] == "in-progress"
    assert state["mutation_latch_crossed"] is True

    restarted = agent_module.Nano3FixtureAgentStateStore(
        state_store._root, fixture_asset_id=profile.fixture_asset_id
    )
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="lock already exists"):
        restarted.begin(
            request_id="3dc0f90b-6cc3-4898-8b3a-d6ee2f1bc6db",
            request_sha256="e" * 64,
            expected_counter=43,
        )


def test_state_tamper_is_rejected_on_reopen(tmp_path):
    profile, _fixture_private_key, _requester_private_key = _profile()
    state_store = _state_store(tmp_path, profile)
    state_store._state_path.write_text('{ "schema": "wrong" }\n', encoding="ascii")
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="not canonical"):
        agent_module.Nano3FixtureAgentStateStore(
            state_store._root, fixture_asset_id=profile.fixture_asset_id
        )


@pytest.mark.parametrize(
    "updates, message",
    (
        (
            {"status": "ready", "request_id": SESSION_ID},
            "ready fixture-agent state",
        ),
        (
            {
                "status": "in-progress",
                "request_id": SESSION_ID,
                "request_sha256": "d" * 64,
                "outcome": "in-progress-after-mutation-latch",
                "mutation_latch_crossed": False,
            },
            "contradicts its latch",
        ),
        (
            {
                "status": "terminal",
                "request_id": SESSION_ID,
                "request_sha256": "d" * 64,
                "outcome": "completed",
                "mutation_latch_crossed": False,
                "response_sha256": "e" * 64,
            },
            "contradicts its outcome",
        ),
        (
            {
                "status": "terminal",
                "request_id": SESSION_ID,
                "request_sha256": "d" * 64,
                "outcome": "completed",
                "mutation_latch_crossed": True,
                "response_sha256": None,
            },
            "response SHA-256",
        ),
    ),
)
def test_canonical_but_contradictory_state_is_rejected(tmp_path, updates, message):
    profile, _fixture_private_key, _requester_private_key = _profile()
    state_store = _state_store(tmp_path, profile)
    _rewrite_state(state_store, **updates)

    with pytest.raises(agent_module.Nano3FixtureAgentError, match=message):
        agent_module.Nano3FixtureAgentStateStore(
            state_store._root, fixture_asset_id=profile.fixture_asset_id
        )


def test_state_store_rejects_a_second_hardlink_to_the_counter_file(tmp_path):
    profile, _fixture_private_key, _requester_private_key = _profile()
    state_store = _state_store(tmp_path, profile)
    alias = tmp_path / "state-alias.json"
    os.link(state_store._state_path, alias)

    with pytest.raises(agent_module.Nano3FixtureAgentError, match="one regular"):
        agent_module.Nano3FixtureAgentStateStore(
            state_store._root, fixture_asset_id=profile.fixture_asset_id
        )


def test_wrong_fixture_signer_fails_closed_and_leaves_crash_audit_lock(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        _data,
        content_store,
        state_store,
        _agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    wrong_key = Ed25519PrivateKey.generate()
    agent = agent_module.Nano3FixtureAgent(
        profile=profile,
        content_store=content_store,  # type: ignore[arg-type]
        state_store=state_store,
        signer=wrong_key.sign,
        clock=lambda: 1005,
    )
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="self-verification"):
        agent.process(record_bytes=record, signature=signature)
    assert state_store._lock_path.exists()
    assert state_store._load_state()["status"] == "in-progress"


def test_terminal_signer_failure_is_not_retried_with_a_different_outcome(tmp_path):
    (
        profile,
        _fixture_private_key,
        _requester_private_key,
        data,
        content_store,
        state_store,
        _agent,
        record,
        signature,
    ) = _agent_environment(tmp_path)
    calls = []

    def unavailable_signer(record_bytes):
        calls.append(record_bytes)
        raise RuntimeError("fixture key service unavailable")

    agent = agent_module.Nano3FixtureAgent(
        profile=profile,
        content_store=content_store,  # type: ignore[arg-type]
        state_store=state_store,
        signer=unavailable_signer,
        clock=lambda: 1005,
    )
    agent.hold_session(
        facts=_facts(profile, data),
        boundary_verifier=lambda *_args: None,
        executor=_successful_executor([]),
    )

    with pytest.raises(RuntimeError, match="key service unavailable"):
        agent.process(record_bytes=record, signature=signature)

    assert len(calls) == 1
    assert state_store._lock_path.exists()
    state = state_store._load_state()
    assert state["status"] == "in-progress"
    assert state["outcome"] == "in-progress-after-mutation-latch"


def test_agent_rejects_store_or_state_for_a_different_fixture(tmp_path):
    profile, fixture_private_key, _requester_private_key = _profile()
    data = _artifact_bytes()
    wrong_store = FakeContentStore(
        replace(profile, fixture_asset_id="fixture-dcent-0099"), data
    )
    state_store = _state_store(tmp_path, profile)
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="content store differs"):
        agent_module.Nano3FixtureAgent(
            profile=profile,
            content_store=wrong_store,  # type: ignore[arg-type]
            state_store=state_store,
            signer=fixture_private_key.sign,
            clock=lambda: 1005,
        )

    correct_store = FakeContentStore(profile, data)
    wrong_profile = replace(profile, fixture_asset_id="fixture-dcent-0099")
    wrong_state_root = agent_module.provision_nano3_fixture_agent_state(
        root=(tmp_path / "wrong-fixture-state").resolve(),
        fixture_asset_id=wrong_profile.fixture_asset_id,
        initial_counter=42,
    )
    wrong_state = agent_module.Nano3FixtureAgentStateStore(
        wrong_state_root,
        fixture_asset_id=wrong_profile.fixture_asset_id,
    )
    with pytest.raises(agent_module.Nano3FixtureAgentError, match="state store differs"):
        agent_module.Nano3FixtureAgent(
            profile=profile,
            content_store=correct_store,  # type: ignore[arg-type]
            state_store=wrong_state,
            signer=fixture_private_key.sign,
            clock=lambda: 1005,
        )


def test_terminal_result_positive_host_authority_fields_are_not_constructible():
    fields = agent_module.Nano3FixtureAgentTerminal.__dataclass_fields__
    assert fields["authorizes_host_device_contact"].init is False
    assert fields["authorizes_host_mutation"].init is False
    assert fields["host_usb_transport"].init is False
    assert fields["physical_fixture_proven"].init is False
    assert fields["counter_rollback_resistance_proven"].init is False
