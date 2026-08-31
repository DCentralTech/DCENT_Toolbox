# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import runpy
import threading
from pathlib import Path

import pytest

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_journal as journal
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_protocol as audit
from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_audit_runtime as runtime


_AUDIT_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_audit_protocol.py"))
)
_audit_case = _AUDIT_TEST["_case"]
_SINK_PRIVATE = _AUDIT_TEST["_SINK_PRIVATE"]
_ZERO = audit.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256


class _Ids:
    def __init__(self):
        self.value = 700

    def __call__(self) -> str:
        self.value += 1
        return f"00000000-0000-4000-8000-{self.value:012d}"


class _Sink:
    def __init__(self, profile, now):
        self.profile = profile
        self.now = now
        self.sequence = 0
        self.head = _ZERO
        self.acknowledgements: dict[bytes, bytes] = {}
        self.appended: list[bytes] = []
        self.fail_after_append_once = False
        self.fail_before_append = False
        self._lock = threading.Lock()

    def exchange(self, envelope: bytes) -> bytes:
        with self._lock:
            if envelope in self.acknowledgements:
                return self.acknowledgements[envelope]
            if self.fail_before_append:
                raise RuntimeError("synthetic sink outage before append")
            event = audit.verify_nano3_fixture_k230_monotonic_authority_audit_event(
                envelope_bytes=envelope,
                profile=self.profile,
                verification_time_utc=self.now[0],
            )
            acknowledgement = audit.acknowledge_nano3_fixture_k230_monotonic_authority_audit_event(
                event_envelope_bytes=envelope,
                profile=self.profile,
                accepted_at_utc=self.now[0],
                expected_sequence=self.sequence + 1,
                expected_predecessor_ack_sha256=self.head,
                sink_signer=_SINK_PRIVATE.sign,
            )
            self.sequence = event.sequence
            self.head = hashlib.sha256(acknowledgement.envelope_bytes).hexdigest()
            self.acknowledgements[envelope] = acknowledgement.envelope_bytes
            self.appended.append(envelope)
            if self.fail_after_append_once:
                self.fail_after_append_once = False
                raise RuntimeError("synthetic response loss after durable append")
            return acknowledgement.envelope_bytes


def _case(tmp_path, monkeypatch: pytest.MonkeyPatch):
    item, _package_profile, _built, profile = _audit_case(tmp_path, monkeypatch)
    root = (tmp_path / "audit-runtime-journal").resolve()
    journal.provision_nano3_fixture_k230_monotonic_authority_audit_journal(
        root=root,
        profile=profile,
    )
    now = [100]
    sink = _Sink(profile, now)
    ids = _Ids()

    def build():
        store = journal.Nano3FixtureK230MonotonicAuthorityAuditJournal(
            root=root,
            profile=profile,
        )
        instance = runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntime(
            journal=store,
            authority_signer=item.authority_private.sign,
            exchange=sink.exchange,
            clock=lambda: now[0],
            event_id=ids,
        )
        return store, instance

    store, instance = build()
    return item, profile, root, now, sink, build, store, instance


def _emit(instance, *, event_type: str = "startup_state_join"):
    return instance.emit(
        event_type=event_type,
        journal_revision=2,
        journal_phase="committed",
        committed_counter=1,
        transition_record_sha256=hashlib.sha256(b"transition").hexdigest(),
        detail_sha256=hashlib.sha256(event_type.encode("ascii")).hexdigest(),
    )


def test_emit_prepares_appends_and_commits_exact_ack(tmp_path, monkeypatch) -> None:
    item, _profile, _root, _now, sink, _build, store, instance = _case(tmp_path, monkeypatch)
    acknowledgement = _emit(instance)

    assert store.snapshot.phase == "committed"
    assert store.snapshot.committed_sequence == 1
    assert sink.sequence == 1
    assert len(sink.appended) == 1
    assert store.last_acknowledgement(verification_time_utc=10_000) == acknowledgement
    assert instance.posture.durable_external_audit_proven is False
    assert instance.posture.transport_proven is False
    assert instance.posture.authorizes_mutation is False
    assert item.base.bootrom_device.ctrl_count == 0


def test_response_loss_after_durable_append_replays_identical_event(tmp_path, monkeypatch) -> None:
    _item, _profile, _root, now, sink, build, store, instance = _case(tmp_path, monkeypatch)
    sink.fail_after_append_once = True
    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntimeError,
        match="exchange failed closed",
    ):
        _emit(instance)

    pending = store.pending_event_envelope_bytes()
    assert pending is not None
    assert sink.appended == [pending]
    now[0] = 10_000
    reopened_store, reopened = build()
    acknowledgement = reopened.recover_pending()

    assert acknowledgement is not None
    assert reopened_store.snapshot.phase == "committed"
    assert sink.appended == [pending]
    assert reopened_store.snapshot.committed_sequence == 1


def test_outage_before_append_leaves_same_pending_event_fail_closed(tmp_path, monkeypatch) -> None:
    _item, _profile, _root, now, sink, build, store, instance = _case(tmp_path, monkeypatch)
    sink.fail_before_append = True
    with pytest.raises(runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntimeError):
        _emit(instance)
    pending = store.pending_event_envelope_bytes()
    assert pending is not None
    assert sink.appended == []

    sink.fail_before_append = False
    now[0] = 10_000
    reopened_store, reopened = build()
    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntimeError,
        match="exchange failed closed",
    ):
        reopened.recover_pending()
    assert reopened_store.pending_event_envelope_bytes() == pending
    assert sink.appended == []


def test_emit_recovers_pending_before_creating_next_event(tmp_path, monkeypatch) -> None:
    _item, _profile, _root, now, sink, _build, store, instance = _case(tmp_path, monkeypatch)
    sink.fail_after_append_once = True
    with pytest.raises(runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntimeError):
        _emit(instance)
    now[0] = 102
    second = _emit(instance, event_type="current_request")

    assert store.snapshot.committed_sequence == 2
    assert sink.sequence == 2
    assert len(sink.appended) == 2
    assert second.sequence == 2


def test_malformed_or_wrong_ack_leaves_pending(tmp_path, monkeypatch) -> None:
    _item, _profile, _root, _now, _sink, _build, store, instance = _case(tmp_path, monkeypatch)
    instance._exchange = lambda _event: b"not-an-envelope"
    with pytest.raises(
        runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntimeError,
        match="acknowledgement commit failed closed",
    ):
        _emit(instance)
    assert store.snapshot.phase == "pending"


def test_clock_and_event_id_failures_precede_new_prepare(tmp_path, monkeypatch) -> None:
    item, _profile, _root, _now, sink, _build, store, _instance = _case(tmp_path, monkeypatch)
    for clock, ids, match in (
        (lambda: 0, _Ids(), "clock returned"),
        (lambda: 100, lambda: (_ for _ in ()).throw(RuntimeError("id outage")), "ID source"),
    ):
        instance = runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntime(
            journal=store,
            authority_signer=item.authority_private.sign,
            exchange=sink.exchange,
            clock=clock,
            event_id=ids,
        )
        with pytest.raises(
            runtime.Nano3FixtureK230MonotonicAuthorityAuditRuntimeError, match=match
        ):
            _emit(instance)
        assert store.snapshot.revision == 0


def test_concurrent_emits_are_serial_and_adjacent(tmp_path, monkeypatch) -> None:
    _item, _profile, _root, _now, sink, _build, store, instance = _case(tmp_path, monkeypatch)
    errors: list[Exception] = []

    def worker(index: int) -> None:
        try:
            _emit(instance, event_type="current_request" if index else "startup_state_join")
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    assert errors == []
    assert not any(thread.is_alive() for thread in threads)
    assert store.snapshot.committed_sequence == 5
    assert sink.sequence == 5
    assert len(set(sink.appended)) == 5


def test_runtime_module_is_transport_free_and_has_no_pending_discard() -> None:
    source = Path(runtime.__file__).read_text(encoding="utf-8")
    assert "dcent_toolbox.transport" not in source
    assert "subprocess" not in source
    assert "socket" not in source
    assert "discard_pending" not in source
    assert "authorizes_mutation: bool = field(default=False, init=False)" in source
