# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import base64
import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_protocol as audit


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]
_SINK_PRIVATE = Ed25519PrivateKey.from_private_bytes(b"u" * 32)
_ZERO = audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256


def _canonical(value: object) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item, _controller, package_profile, _envelope, _payloads, built = _package_case(
        tmp_path, monkeypatch
    )
    profile = audit.load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=package_profile.deployment_authority_public_key,
    )
    return item, package_profile, built, profile


def _event(
    item,
    profile,
    *,
    sequence: int = 1,
    predecessor: str = _ZERO,
    event_id: str = "00000000-0000-4000-8000-000000000001",
    occurred: int = 100,
    event_type: str = "startup_state_join",
):
    return audit.build_nano3_fixture_k230_monotonic_authority_audit_event(
        profile=profile,
        event_id=event_id,
        event_type=event_type,
        sequence=sequence,
        predecessor_ack_sha256=predecessor,
        occurred_at_utc=occurred,
        journal_revision=2,
        journal_phase="committed",
        committed_counter=1,
        transition_record_sha256=hashlib.sha256(b"transition").hexdigest(),
        detail_sha256=hashlib.sha256(b"bounded-secret-free-detail").hexdigest(),
        authority_signer=item.authority_private.sign,
    )


def _ack(event, profile, *, accepted: int = 101, sequence: int | None = None):
    envelope = audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
        event
    )
    return audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
        event_envelope_bytes=envelope,
        profile=profile,
        accepted_at_utc=accepted,
        expected_sequence=event.sequence if sequence is None else sequence,
        expected_predecessor_ack_sha256=event.predecessor_ack_sha256,
        sink_signer=_SINK_PRIVATE.sign,
    )


def _resign(envelope_bytes: bytes, private: Ed25519PrivateKey, mutate) -> bytes:
    envelope = json.loads(envelope_bytes)
    record = json.loads(base64.b64decode(envelope["record_base64"]))
    mutate(record)
    record_bytes = _canonical(record)
    return _canonical(
        {
            "schema": envelope["schema"],
            "record_base64": base64.b64encode(record_bytes).decode("ascii"),
            "signature_base64": base64.b64encode(private.sign(record_bytes)).decode("ascii"),
        }
    )


def test_package_bound_two_event_append_chain_roundtrip(tmp_path, monkeypatch) -> None:
    item, package_profile, _built, profile = _case(tmp_path, monkeypatch)
    first = _event(item, profile)
    first_envelope = (
        audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(first)
    )
    verified_first = audit.verify_nano3_fixture_k230_monotonic_authority_audit_event(
        envelope_bytes=first_envelope,
        profile=profile,
        verification_time_utc=101,
    )
    first_ack = _ack(first, profile)
    verified_first_ack = audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
        event=verified_first,
        acknowledgement_envelope_bytes=first_ack.envelope_bytes,
        profile=profile,
        verification_time_utc=102,
    )
    predecessor = audit.nano3_fixture_k230_monotonic_authority_audit_ack_sha256(verified_first_ack)
    second = _event(
        item,
        profile,
        sequence=2,
        predecessor=predecessor,
        event_id="00000000-0000-4000-8000-000000000002",
        occurred=103,
        event_type="advance_prepared",
    )
    second_ack = _ack(second, profile, accepted=104)
    verified_second = audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
        event=second,
        acknowledgement_envelope_bytes=second_ack.envelope_bytes,
        profile=profile,
        verification_time_utc=104,
    )

    assert profile.audit_sink_key_id == package_profile.audit_sink_key_id
    assert verified_first_ack.sequence == 1
    assert verified_second.sequence == 2
    assert verified_second.predecessor_ack_sha256 == predecessor
    assert verified_second.durable_acknowledgement is True
    assert verified_second.durable_external_audit_proven is False
    assert verified_second.authorizes_mutation is False
    assert item.base.bootrom_device.ctrl_count == 0


def test_event_and_ack_signatures_are_separately_custodied(tmp_path, monkeypatch) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    wrong = Ed25519PrivateKey.from_private_bytes(b"w" * 32)
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError, match="event signature"
    ):
        audit.build_nano3_fixture_k230_monotonic_authority_audit_event(
            profile=profile,
            event_id="00000000-0000-4000-8000-000000000001",
            event_type="startup_state_join",
            sequence=1,
            predecessor_ack_sha256=_ZERO,
            occurred_at_utc=100,
            journal_revision=0,
            journal_phase="empty",
            committed_counter=0,
            detail_sha256="a" * 64,
            authority_signer=wrong.sign,
        )
    event = _event(item, profile)
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="acknowledgement self-verification",
    ):
        audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
            event_envelope_bytes=audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
                event
            ),
            profile=profile,
            accepted_at_utc=101,
            expected_sequence=1,
            expected_predecessor_ack_sha256=_ZERO,
            sink_signer=wrong.sign,
        )


@pytest.mark.parametrize(
    ("sequence", "predecessor"),
    [(1, "a" * 64), (2, _ZERO)],
)
def test_origin_and_predecessor_relationship_is_exact(
    tmp_path, monkeypatch, sequence: int, predecessor: str
) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="origin/predecessor",
    ):
        _event(item, profile, sequence=sequence, predecessor=predecessor)


def test_sink_refuses_gap_replay_and_wrong_predecessor(tmp_path, monkeypatch) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    envelope = audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
        event
    )
    for expected_sequence, predecessor in ((2, _ZERO), (1, "a" * 64)):
        with pytest.raises(
            audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
            match="exact next append",
        ):
            audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
                event_envelope_bytes=envelope,
                profile=profile,
                accepted_at_utc=101,
                expected_sequence=expected_sequence,
                expected_predecessor_ack_sha256=predecessor,
                sink_signer=_SINK_PRIVATE.sign,
            )


def test_five_second_window_is_strict(tmp_path, monkeypatch) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    envelope = audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
        event
    )
    audit.verify_nano3_fixture_k230_monotonic_authority_audit_event(
        envelope_bytes=envelope, profile=profile, verification_time_utc=104
    )
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="freshness differs",
    ):
        audit.verify_nano3_fixture_k230_monotonic_authority_audit_event(
            envelope_bytes=envelope, profile=profile, verification_time_utc=105
        )

    acknowledgement = _ack(event, profile)
    verified = audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
        event=event,
        acknowledgement_envelope_bytes=acknowledgement.envelope_bytes,
        profile=profile,
        verification_time_utc=10_000,
    )
    assert verified.accepted_at_utc == 101


def test_ack_is_bound_to_exact_event_record_and_signature(tmp_path, monkeypatch) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    first = _event(item, profile)
    acknowledgement = _ack(first, profile)
    other = _event(
        item,
        profile,
        event_id="00000000-0000-4000-8000-000000000009",
        event_type="current_request",
    )
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="bindings differ",
    ):
        audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
            event=other,
            acknowledgement_envelope_bytes=acknowledgement.envelope_bytes,
            profile=profile,
            verification_time_utc=102,
        )


def test_ack_verifier_refuses_caller_constructed_event_claim(tmp_path, monkeypatch) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    acknowledgement = _ack(event, profile)
    fabricated = replace(event, committed_counter=999)
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="differs from its verified bytes",
    ):
        audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
            event=fabricated,
            acknowledgement_envelope_bytes=acknowledgement.envelope_bytes,
            profile=profile,
            verification_time_utc=102,
        )


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda value: value.__setitem__("audit_sink_id", "other-sink"), "identity"),
        (lambda value: value["requirements"].__setitem__("durable_ack", False), "requirements"),
        (lambda value: value["claims"].__setitem__("authorizes_mutation", True), "runtime claims"),
        (lambda value: value.__setitem__("event_type", "secret_dump"), "not required"),
    ],
)
def test_authority_signed_but_semantically_weakened_event_refuses(
    tmp_path, monkeypatch, mutate, match: str
) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    envelope = audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
        event
    )
    changed = _resign(envelope, item.authority_private, mutate)
    with pytest.raises(audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError, match=match):
        audit.verify_nano3_fixture_k230_monotonic_authority_audit_event(
            envelope_bytes=changed,
            profile=profile,
            verification_time_utc=101,
        )


def test_sink_signed_but_non_durable_ack_refuses(tmp_path, monkeypatch) -> None:
    item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    acknowledgement = _ack(event, profile)
    changed = _resign(
        acknowledgement.envelope_bytes,
        _SINK_PRIVATE,
        lambda value: value.__setitem__("durable", False),
    )
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="bindings differ",
    ):
        audit.verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
            event=event,
            acknowledgement_envelope_bytes=changed,
            profile=profile,
            verification_time_utc=102,
        )


def test_profile_refuses_sink_key_substitution_and_requirement_weakening(
    tmp_path, monkeypatch
) -> None:
    _item, _package_profile, _built, profile = _case(tmp_path, monkeypatch)
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError, match="key ID differs"
    ):
        audit.validate_nano3_fixture_k230_monotonic_authority_audit_profile(
            replace(profile, audit_sink_public_key=b"x" * 32)
        )
    weakened = object.__new__(audit.Nano3FixtureK230MonotonicAuthorityAuditProfile)
    for item in fields(profile):
        object.__setattr__(weakened, item.name, getattr(profile, item.name))
    object.__setattr__(weakened, "durable_ack_required", False)
    with pytest.raises(audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError, match="weakens"):
        audit.validate_nano3_fixture_k230_monotonic_authority_audit_profile(weakened)


def test_package_loader_refuses_wrong_external_deployment_pin(tmp_path, monkeypatch) -> None:
    _item, _package_profile, built, _profile = _case(tmp_path, monkeypatch)
    wrong = Ed25519PrivateKey.from_private_bytes(b"z" * 32).public_key().public_bytes_raw()
    with pytest.raises(
        audit.Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
        match="package failed closed",
    ):
        audit.load_nano3_fixture_k230_monotonic_authority_audit_profile_from_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=wrong,
        )


def test_module_is_transport_free_and_non_authorizing() -> None:
    source = Path(audit.__file__).read_text(encoding="utf-8")
    assert "dcent_toolbox.transport" not in source
    assert "subprocess" not in source
    assert "socket" not in source
    assert "serial" not in source
    assert "usb" not in source.lower()
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
