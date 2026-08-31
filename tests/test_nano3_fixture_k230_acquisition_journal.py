# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
import os
import runpy
from dataclasses import fields
from pathlib import Path

import pytest

from dcent_toolbox.core import nano3_fixture_k230_acquisition_journal as journal_module
from dcent_toolbox.core import nano3_fixture_k230_acquisition_service as service_module
from dcent_toolbox.core import nano3_fixture_service as mutation_service


_SERVICE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_acquisition_service.py"))
)
_fixture = _SERVICE_TEST["_fixture"]


def _reopen(item):
    return journal_module.Nano3FixtureK230AcquisitionJournal(
        item.journal._root,
        fixture_asset_id=item.journal.fixture_asset_id,
        controller_firmware_sha256=item.journal.controller_firmware_sha256,
        acquisition_profile_sha256=item.journal.acquisition_profile_sha256,
    )


def test_completed_journal_reopens_and_verifies_every_content_address(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    response = item.service.handle(item.request)

    snapshot = item.journal.snapshot
    assert snapshot.status == "completed"
    assert snapshot.sequence == 3
    assert snapshot.predecessor_state_sha256 != "0" * 64
    assert snapshot.ticket_sha256 == response.envelope.response.ticket_sha256
    assert item.journal.read_object(snapshot.ticket_sha256) == item.ticket_bytes
    assert item.journal.read_object(snapshot.response_record_sha256) == response.body
    assert item.journal.read_object(snapshot.response_signature_sha256) == (
        response.envelope.signature
    )
    assert not snapshot.rollback_protected
    assert not snapshot.authorizes_device_contact
    assert not snapshot.authorizes_mutation

    restarted = _reopen(item)
    assert restarted.snapshot == snapshot
    assert not restarted.ready
    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="manual crash"):
        service_module.Nano3FixtureK230AcquisitionService(
            profile=item.https_profile,
            acquirer=item.acquirer,
            journal=restarted,
            loader=item.case.loader,
            response_id_factory=item.ids,
        )


def test_outer_signer_crash_leaves_durable_acquired_stop_and_exact_live_retry(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch, fail_signer_call=2)

    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="response"):
        item.service.handle(item.request)

    snapshot = item.journal.snapshot
    assert snapshot.status == "acquired"
    assert snapshot.sequence == 2
    assert item.journal._lock_path.is_file()
    assert item.journal.read_object(snapshot.first_usb_record_sha256)
    assert item.journal.read_object(snapshot.first_usb_signature_sha256)
    assert item.journal.read_object(snapshot.live_fingerprint_sha256)

    restarted = _reopen(item)
    assert restarted.snapshot == snapshot
    assert not restarted.ready
    with pytest.raises(mutation_service.Nano3FixtureServiceError, match="manual crash"):
        service_module.Nano3FixtureK230AcquisitionService(
            profile=item.https_profile,
            acquirer=item.acquirer,
            journal=restarted,
            loader=item.case.loader,
            response_id_factory=item.ids,
        )

    assert item.service.handle(item.request).status_code == 200
    assert item.journal.snapshot.status == "completed"
    assert not item.journal._lock_path.exists()


def test_invalid_claim_never_creates_lock_or_advances_ready_state(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)

    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="signature",
    ):
        item.journal.claim(
            ticket_bytes=item.ticket_bytes,
            ticket_signature=b"short",
            response_id="00000000-0000-4000-8000-000000000601",
        )

    assert item.journal.ready
    assert item.journal.snapshot.status == "ready"
    assert not item.journal._lock_path.exists()


def test_authorized_state_is_one_shot_and_rejects_wrong_transition_type(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    item.journal.claim(
        ticket_bytes=item.ticket_bytes,
        ticket_signature=item.case.ticket_signature,
        response_id="00000000-0000-4000-8000-000000000602",
    )

    assert item.journal.snapshot.status == "authorized"
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="not ready",
    ):
        item.journal.claim(
            ticket_bytes=item.ticket_bytes,
            ticket_signature=item.case.ticket_signature,
            response_id="00000000-0000-4000-8000-000000000603",
        )
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="exact acquired",
    ):
        item.journal.mark_acquired(object())  # type: ignore[arg-type]
    assert item.journal.snapshot.status == "authorized"


def test_state_replace_failure_leaves_durable_crash_stop_lock(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)

    def fail_replace(*_args):
        raise OSError("synthetic atomic replace outage")

    monkeypatch.setattr(journal_module.os, "replace", fail_replace)
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="state update",
    ):
        item.journal.claim(
            ticket_bytes=item.ticket_bytes,
            ticket_signature=item.case.ticket_signature,
            response_id="00000000-0000-4000-8000-000000000604",
        )

    assert item.journal.snapshot.status == "ready"
    assert item.journal._lock_path.is_file()
    assert not item.journal.ready


def test_journal_rejects_noncanonical_state_identity_and_object_tampering(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_case = _fixture(tmp_path / "state", monkeypatch)
    raw = json.loads(state_case.journal._state_path.read_text(encoding="ascii"))
    raw["unknown"] = True
    state_case.journal._state_path.write_text(json.dumps(raw), encoding="ascii")
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="canonical|unknown",
    ):
        state_case.journal.snapshot

    identity_case = _fixture(tmp_path / "identity", monkeypatch)
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="controller identity",
    ):
        journal_module.Nano3FixtureK230AcquisitionJournal(
            identity_case.journal._root,
            fixture_asset_id=identity_case.journal.fixture_asset_id,
            controller_firmware_sha256="f" * 64,
            acquisition_profile_sha256=(identity_case.journal.acquisition_profile_sha256),
        )

    object_case = _fixture(tmp_path / "object", monkeypatch)
    object_case.service.handle(object_case.request)
    digest = object_case.journal.snapshot.response_record_sha256
    (object_case.journal._objects / digest).write_bytes(b"tampered")
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="content address",
    ):
        object_case.journal.snapshot

    chain_case = _fixture(tmp_path / "chain", monkeypatch)
    chain_case.service.handle(chain_case.request)
    predecessor = chain_case.journal.snapshot.predecessor_state_sha256
    (chain_case.journal._objects / predecessor).unlink()
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="cannot be opened",
    ):
        chain_case.journal.snapshot

    splice_case = _fixture(tmp_path / "splice", monkeypatch)
    splice_case.service.handle(splice_case.request)
    raw = json.loads(splice_case.journal._state_path.read_text(encoding="ascii"))
    raw["response_signature_sha256"] = raw["response_record_sha256"]
    splice_case.journal._state_path.write_bytes(
        (json.dumps(raw, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    )
    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="response signature.*length",
    ):
        splice_case.journal.snapshot


def test_journal_rejects_hardlinked_state_and_constructible_authority(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    item = _fixture(tmp_path, monkeypatch)
    alias = item.journal._root / "state-alias.json"
    os.link(item.journal._state_path, alias)

    with pytest.raises(
        journal_module.Nano3FixtureK230AcquisitionJournalError,
        match="one regular",
    ):
        _reopen(item)

    journal_fields = {
        item.name: item
        for item in fields(journal_module.Nano3FixtureK230AcquisitionJournalSnapshot)
        if item.name.startswith("authorizes_") or item.name == "rollback_protected"
    }
    assert journal_fields
    assert all(not item.init for item in journal_fields.values())
