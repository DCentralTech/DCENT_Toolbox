# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import json
import runpy
from dataclasses import fields, replace
from pathlib import Path

import pytest

from dcent_toolbox.core import nano3_fixture_k230_monotonic_protocol as protocol
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_journal as journal_module
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_journal import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE,
    Nano3FixtureK230MonotonicAuthorityJournal,
    Nano3FixtureK230MonotonicAuthorityJournalError,
    Nano3FixtureK230MonotonicAuthorityJournalTransition,
    provision_nano3_fixture_k230_monotonic_authority_journal,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    canonical_nano3_fixture_k230_acquisition_ticket_bytes,
)


_MONOTONIC_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_protocol.py"))
)
_monotonic_case = _MONOTONIC_TEST["_case"]


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch):
    case_root = tmp_path / "case"
    case_root.mkdir()
    return _monotonic_case(case_root, monkeypatch)


def _new_journal(tmp_path, item) -> Nano3FixtureK230MonotonicAuthorityJournal:
    root = provision_nano3_fixture_k230_monotonic_authority_journal(
        root=(tmp_path / "authority-journal").resolve(),
        deployment_profile_sha256=hashlib.sha256(item.deployment.record_bytes).hexdigest(),
        journal_generation_id=item.profile.journal_generation_id,
    )
    return Nano3FixtureK230MonotonicAuthorityJournal(root, deployment=item.deployment)


def _transition_for_latest_call(item, *, current_checkpoint):
    call = item.authority.calls[-1]
    response_bytes, response_signature, checkpoint = (
        protocol.build_nano3_fixture_k230_monotonic_authority_response(
            request_bytes=call[2],
            request_signature=call[3],
            deployment=item.deployment,
            current_checkpoint=current_checkpoint,
            verification_time_utc=item.authority.verification_time,
            authority_signer=item.authority_private.sign,
        )
    )
    return Nano3FixtureK230MonotonicAuthorityJournalTransition(
        request_bytes=call[2],
        request_signature=call[3],
        checkpoint=checkpoint,
        response_bytes=response_bytes,
        response_signature=response_signature,
    )


def test_prepared_then_committed_transition_is_durable_and_exact(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    journal = _new_journal(tmp_path, item)
    assert journal.snapshot.phase == "empty"
    assert journal.current_checkpoint() is None

    checkpoint = item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    transition = _transition_for_latest_call(item, current_checkpoint=None)
    assert transition.checkpoint == checkpoint
    journal.prepare(transition)

    prepared = journal.snapshot
    assert prepared.phase == "prepared"
    assert prepared.committed_counter == 0
    assert journal.pending_transition() == transition
    assert journal.current_checkpoint() is None

    committed = journal.commit_prepared()
    assert committed == transition
    assert journal.snapshot.phase == "committed"
    assert journal.snapshot.committed_counter == 1
    assert journal.current_checkpoint() == checkpoint
    assert journal.last_committed_transition() == transition

    restarted = Nano3FixtureK230MonotonicAuthorityJournal(
        (tmp_path / "authority-journal").resolve(),
        deployment=item.deployment,
    )
    assert restarted.snapshot == journal.snapshot
    assert restarted.last_committed_transition() == transition


def test_two_adjacent_transitions_preserve_recursive_history(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    journal = _new_journal(tmp_path, item)
    ready = item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    first = _transition_for_latest_call(item, current_checkpoint=None)
    journal.prepare(first)
    journal.commit_prepared()

    item.journal.claim(
        ticket_bytes=canonical_nano3_fixture_k230_acquisition_ticket_bytes(item.base.ticket),
        ticket_signature=item.base.ticket_signature,
        response_id="00000000-0000-4000-8000-000000001201",
    )
    authorized = item.client.advance(snapshot=item.journal.snapshot, predecessor=ready)
    second = _transition_for_latest_call(item, current_checkpoint=ready)
    journal.prepare(second)
    journal.commit_prepared()

    assert journal.snapshot.revision == 4
    assert journal.snapshot.committed_counter == 2
    assert journal.current_checkpoint() == authorized
    assert journal.last_committed_transition() == second


def test_wrong_predecessor_or_spliced_response_refuses_before_state_change(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    journal = _new_journal(tmp_path, item)
    item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    transition = _transition_for_latest_call(item, current_checkpoint=None)
    wrong = replace(
        transition,
        response_signature=b"x" * 64,
    )
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityJournalError, match="verification"):
        journal.prepare(wrong)
    assert journal.snapshot.phase == "empty"

    journal.prepare(transition)
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityJournalError, match="already"):
        journal.prepare(transition)


def test_object_tamper_and_state_rollback_claims_fail_closed(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    journal = _new_journal(tmp_path, item)
    item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    transition = _transition_for_latest_call(item, current_checkpoint=None)
    journal.prepare(transition)
    snapshot = journal.snapshot
    object_path = (
        tmp_path / "authority-journal" / "objects"
    ) / snapshot.pending_response_record_sha256
    object_path.write_bytes(b"tampered")
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityJournalError, match="content address"):
        _ = journal.snapshot


def test_noncanonical_or_unknown_state_and_authority_fields_refuse(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    journal = _new_journal(tmp_path, item)
    posture_fields = {
        field.name: field
        for field in fields(journal.snapshot)
        if field.name.endswith("_proven") or field.name.startswith("authorizes_")
    }
    assert posture_fields
    assert all(not field.init for field in posture_fields.values())
    assert all(getattr(journal.snapshot, name) is False for name in posture_fields)

    state_path = (
        tmp_path / "authority-journal" / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE
    )
    value = json.loads(state_path.read_text(encoding="ascii"))
    value["unknown"] = True
    state_path.write_text(json.dumps(value), encoding="ascii")
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityJournalError, match="canonical|unknown"):
        _ = journal.snapshot


def test_atomic_state_replace_failure_leaves_empty_state_pointer(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _case(tmp_path, monkeypatch)
    journal = _new_journal(tmp_path, item)
    item.client.advance(snapshot=item.journal.snapshot, predecessor=None)
    transition = _transition_for_latest_call(item, current_checkpoint=None)
    state_path = (
        tmp_path / "authority-journal" / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE
    )
    original_state = state_path.read_bytes()

    def fail_replace(_source, _destination):
        raise OSError("synthetic atomic replace failure")

    monkeypatch.setattr(journal_module.os, "replace", fail_replace)
    with pytest.raises(Nano3FixtureK230MonotonicAuthorityJournalError, match="state update"):
        journal.prepare(transition)
    assert state_path.read_bytes() == original_state
    assert journal.snapshot.phase == "empty"
