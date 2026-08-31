# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
import os
import runpy
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_journal as journal
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_protocol as audit


_AUDIT_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_audit_protocol.py"))
)
_audit_case = _AUDIT_TEST["_case"]
_event = _AUDIT_TEST["_event"]
_ack = _AUDIT_TEST["_ack"]
_ZERO = audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item, _package_profile, _built, profile = _audit_case(tmp_path, monkeypatch)
    root = (tmp_path / "audit-journal").resolve()
    journal.provision_nano3_fixture_k230_monotonic_authority_audit_journal(
        root=root,
        profile=profile,
    )
    store = journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(
        root=root,
        profile=profile,
    )
    return item, profile, root, store


def test_origin_is_exact_private_and_non_authorizing(tmp_path, monkeypatch) -> None:
    item, _profile, root, store = _case(tmp_path, monkeypatch)
    snapshot = store.snapshot
    raw = (
        root / journal.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_STATE_FILE
    ).read_bytes()

    assert snapshot.phase == "empty"
    assert snapshot.revision == 0
    assert snapshot.committed_sequence == 0
    assert snapshot.committed_ack_sha256 == _ZERO
    assert snapshot.durable_external_audit_proven is False
    assert snapshot.authorizes_device_contact is False
    assert snapshot.authorizes_mutation is False
    assert raw.endswith(b"\n")
    assert json.loads(raw)["claims"]["durable_external_audit_proven"] is False
    if os.name != "nt":
        assert (root.stat().st_mode & 0o777) == 0o700
    assert item.base.bootrom_device.ctrl_count == 0


def test_prepare_is_durable_and_exact_across_restart(tmp_path, monkeypatch) -> None:
    item, profile, root, store = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    store.prepare(event, verification_time_utc=101)

    reopened = journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)
    snapshot = reopened.snapshot
    pending = reopened.pending_event(verification_time_utc=10_000)

    assert snapshot.phase == "pending"
    assert snapshot.revision == 1
    assert snapshot.committed_sequence == 0
    assert pending == event
    assert reopened.pending_event_envelope_bytes() == (
        audit.canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(event)
    )


def test_external_ack_then_crash_can_commit_exact_stored_receipt(tmp_path, monkeypatch) -> None:
    item, profile, root, store = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    store.prepare(event, verification_time_utc=101)
    acknowledgement = _ack(event, profile)

    reopened = journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)
    committed = reopened.commit_pending(
        acknowledgement_envelope_bytes=acknowledgement.envelope_bytes,
        verification_time_utc=10_000,
    )
    final = journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)

    assert committed == acknowledgement
    assert final.snapshot.phase == "committed"
    assert final.snapshot.revision == 2
    assert final.snapshot.committed_sequence == 1
    assert final.snapshot.committed_ack_sha256 == hashlib_sha256(acknowledgement.envelope_bytes)
    assert final.pending_event(verification_time_utc=10_000) is None
    assert final.last_acknowledgement(verification_time_utc=10_000) == acknowledgement


def hashlib_sha256(value: bytes) -> str:
    import hashlib

    return hashlib.sha256(value).hexdigest()


def test_two_event_chain_preserves_history_and_adjacency(tmp_path, monkeypatch) -> None:
    item, profile, root, store = _case(tmp_path, monkeypatch)
    first = _event(item, profile)
    store.prepare(first, verification_time_utc=101)
    first_ack = _ack(first, profile)
    store.commit_pending(
        acknowledgement_envelope_bytes=first_ack.envelope_bytes,
        verification_time_utc=102,
    )
    second = _event(
        item,
        profile,
        sequence=2,
        predecessor=hashlib_sha256(first_ack.envelope_bytes),
        event_id="00000000-0000-4000-8000-000000000002",
        occurred=103,
        event_type="advance_prepared",
    )
    store.prepare(second, verification_time_utc=104)
    second_ack = _ack(second, profile, accepted=104)
    store.commit_pending(
        acknowledgement_envelope_bytes=second_ack.envelope_bytes,
        verification_time_utc=20_000,
    )

    reopened = journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)
    assert reopened.snapshot.revision == 4
    assert reopened.snapshot.committed_sequence == 2
    assert reopened.snapshot.committed_ack_sha256 == hashlib_sha256(second_ack.envelope_bytes)
    assert reopened.last_acknowledgement(verification_time_utc=20_000) == second_ack
    assert [
        event.event_type for event in reopened.committed_events(verification_time_utc=20_000)
    ] == [
        "startup_state_join",
        "advance_prepared",
    ]
    transition = hashlib_sha256(b"transition")
    assert reopened.contains_committed_event(
        event_type="advance_prepared",
        transition_record_sha256=transition,
        verification_time_utc=20_000,
    )
    assert not reopened.contains_committed_event(
        event_type="advance_committed",
        transition_record_sha256=transition,
        verification_time_utc=20_000,
    )


def test_pending_event_cannot_be_replaced_or_skipped(tmp_path, monkeypatch) -> None:
    item, profile, _root, store = _case(tmp_path, monkeypatch)
    first = _event(item, profile)
    store.prepare(first, verification_time_utc=101)
    second = _event(
        item,
        profile,
        event_id="00000000-0000-4000-8000-000000000002",
        event_type="current_request",
    )
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="already has a pending event",
    ):
        store.prepare(second, verification_time_utc=101)

    assert not hasattr(store, "discard_pending")
    assert store.pending_event(verification_time_utc=10_000) == first


def test_nonadjacent_event_refuses_before_persistence(tmp_path, monkeypatch) -> None:
    item, profile, _root, store = _case(tmp_path, monkeypatch)
    event = _event(
        item,
        profile,
        sequence=2,
        predecessor="a" * 64,
    )
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="not adjacent",
    ):
        store.prepare(event, verification_time_utc=101)
    assert store.snapshot.revision == 0


def test_fabricated_event_object_refuses(tmp_path, monkeypatch) -> None:
    item, profile, _root, store = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="differs from its verified bytes",
    ):
        store.prepare(replace(event, committed_counter=999), verification_time_utc=101)


def test_wrong_or_cross_event_ack_refuses_and_leaves_pending(tmp_path, monkeypatch) -> None:
    item, profile, _root, store = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    store.prepare(event, verification_time_utc=101)
    other = _event(
        item,
        profile,
        event_id="00000000-0000-4000-8000-000000000009",
        event_type="current_request",
    )
    other_ack = _ack(other, profile)
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="acknowledgement failed verification",
    ):
        store.commit_pending(
            acknowledgement_envelope_bytes=other_ack.envelope_bytes,
            verification_time_utc=102,
        )
    assert store.snapshot.phase == "pending"


def test_wrong_sink_signature_refuses_and_leaves_pending(tmp_path, monkeypatch) -> None:
    item, profile, _root, store = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    store.prepare(event, verification_time_utc=101)
    acknowledgement = _ack(event, profile)
    envelope = json.loads(acknowledgement.envelope_bytes)
    record = base64_decode(envelope["record_base64"])
    wrong = Ed25519PrivateKey.from_private_bytes(b"w" * 32).sign(record)
    envelope["signature_base64"] = base64_encode(wrong)
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="acknowledgement failed verification",
    ):
        store.commit_pending(
            acknowledgement_envelope_bytes=canonical(envelope),
            verification_time_utc=102,
        )
    assert store.snapshot.phase == "pending"


def base64_decode(value: str) -> bytes:
    import base64

    return base64.b64decode(value)


def base64_encode(value: bytes) -> str:
    import base64

    return base64.b64encode(value).decode("ascii")


def canonical(value: object) -> bytes:
    return (
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n"
    ).encode("ascii")


def test_state_tamper_unknown_claim_and_noncanonical_bytes_refuse(tmp_path, monkeypatch) -> None:
    _item, profile, root, _store = _case(tmp_path, monkeypatch)
    state_path = root / journal.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_STATE_FILE
    original = state_path.read_bytes()
    for mutate in (
        lambda value: value.__setitem__("phase", "committed"),
        lambda value: value["claims"].__setitem__("durable_external_audit_proven", True),
        lambda value: value.__setitem__("extra", False),
    ):
        value = json.loads(original)
        mutate(value)
        state_path.write_bytes(canonical(value))
        with pytest.raises(journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError):
            journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)
    state_path.write_bytes(original + b" ")
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="not canonical",
    ):
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)


def test_object_tamper_refuses(tmp_path, monkeypatch) -> None:
    item, profile, root, store = _case(tmp_path, monkeypatch)
    event = _event(item, profile)
    store.prepare(event, verification_time_utc=101)
    snapshot = store.snapshot
    event_path = root / "objects" / snapshot.pending_event_envelope_object_sha256
    original = event_path.read_bytes()
    event_path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="differs from its name",
    ):
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)


def test_missing_predecessor_state_refuses(tmp_path, monkeypatch) -> None:
    item, profile, root, store = _case(tmp_path, monkeypatch)
    store.prepare(_event(item, profile), verification_time_utc=101)
    predecessor = store.snapshot.predecessor_state_sha256
    (root / "objects" / predecessor).unlink()
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="cannot be opened",
    ):
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=root, profile=profile)


def test_symlink_root_and_reprovision_refuse(tmp_path, monkeypatch) -> None:
    _item, profile, root, _store = _case(tmp_path, monkeypatch)
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="already exists",
    ):
        journal.provision_nano3_fixture_k230_monotonic_authority_audit_journal(
            root=root,
            profile=profile,
        )
    link = (tmp_path / "audit-link").resolve()
    try:
        link.symlink_to(root, target_is_directory=True)
    except OSError:
        pytest.skip("directory symlinks are unavailable")
    with pytest.raises(
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournalError,
        match="real directory",
    ):
        journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(root=link, profile=profile)


def test_module_has_no_transport_or_pending_discard_path() -> None:
    source = Path(journal.__file__).read_text(encoding="utf-8")
    assert "dcent_toolbox.transport" not in source
    assert "subprocess" not in source
    assert "socket" not in source
    assert "discard_pending" not in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
