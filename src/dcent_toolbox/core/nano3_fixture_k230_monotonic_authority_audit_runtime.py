# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fail-closed authority-side runtime for the external durable audit protocol.

The runtime durably prepares one signed event before exchange and commits only
an exact sink-signed acknowledgement.  Recovery always replays the identical
pending envelope; the injected sink exchange must be idempotent for an already
appended exact event.  No transport, listener, credential, or device is owned
by this module.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Callable

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_journal import (
    Nano3FixtureK230MonotonicAuthorityAuditJournal,
    Nano3FixtureK230MonotonicAuthorityAuditJournalError,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_protocol import (
    Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement,
    Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
    Nano3FixtureK230MonotonicAuthorityAuditSigner,
    build_nano3_fixture_k230_monotonic_authority_audit_event,
)


Nano3FixtureK230MonotonicAuthorityAuditExchange = Callable[[bytes], bytes]
Nano3FixtureK230MonotonicAuthorityAuditClock = Callable[[], int]
Nano3FixtureK230MonotonicAuthorityAuditEventId = Callable[[], str]


class Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(RuntimeError):
    """The authority-side durable audit runtime failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAuditRuntimePosture:
    signed_events_required: bool = field(default=True, init=False)
    durable_prepare_before_exchange_required: bool = field(default=True, init=False)
    exact_pending_replay_required: bool = field(default=True, init=False)
    signed_durable_ack_before_progress_required: bool = field(default=True, init=False)
    sink_idempotency_required: bool = field(default=True, init=False)
    durable_external_audit_proven: bool = field(default=False, init=False)
    production_credentials_proven: bool = field(default=False, init=False)
    transport_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


class Nano3FixtureK230MonotonicAuthorityAuditRuntime:
    """Serialize prepare/exchange/ack commit against one durable audit journal."""

    def __init__(
        self,
        *,
        journal: Nano3FixtureK230MonotonicAuthorityAuditJournal,
        authority_signer: Nano3FixtureK230MonotonicAuthorityAuditSigner,
        exchange: Nano3FixtureK230MonotonicAuthorityAuditExchange,
        clock: Nano3FixtureK230MonotonicAuthorityAuditClock,
        event_id: Nano3FixtureK230MonotonicAuthorityAuditEventId,
    ):
        if type(journal) is not Nano3FixtureK230MonotonicAuthorityAuditJournal:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                "exact authority audit journal is required"
            )
        for value, context in (
            (authority_signer, "authority audit signer"),
            (exchange, "authority audit exchange"),
            (clock, "authority audit clock"),
            (event_id, "authority audit event ID source"),
        ):
            if not callable(value):
                raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(f"{context} is required")
        self.journal = journal
        self.profile = journal.profile
        self.posture = Nano3FixtureK230MonotonicAuthorityAuditRuntimePosture()
        self._authority_signer = authority_signer
        self._exchange = exchange
        self._clock = clock
        self._event_id = event_id
        self._lock = threading.RLock()

    def _now(self) -> int:
        try:
            value = self._clock()
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                f"authority audit clock failed: {exc}"
            ) from exc
        if type(value) is not int or not 1 <= value <= 0x7FFF_FFFF_FFFF_FFFF:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                "authority audit clock returned an invalid value"
            )
        return value

    def _exchange_pending(
        self,
        *,
        verification_time_utc: int,
    ) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
        envelope = self.journal.pending_event_envelope_bytes()
        if envelope is None:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                "authority audit pending envelope is absent"
            )
        try:
            response = self._exchange(envelope)
        except Exception as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                f"authority audit exchange failed closed: {exc}"
            ) from exc
        if type(response) is not bytes:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                "authority audit exchange returned non-byte acknowledgement"
            )
        try:
            return self.journal.commit_pending(
                acknowledgement_envelope_bytes=response,
                verification_time_utc=verification_time_utc,
            )
        except Nano3FixtureK230MonotonicAuthorityAuditJournalError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                f"authority audit acknowledgement commit failed closed: {exc}"
            ) from exc

    def recover_pending(
        self,
    ) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement | None:
        """Replay exactly one pending event; never replace, skip, or auto-refresh it."""

        with self._lock:
            now = self._now()
            try:
                pending = self.journal.pending_event(verification_time_utc=now)
            except Nano3FixtureK230MonotonicAuthorityAuditJournalError as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                    f"authority audit pending recovery failed closed: {exc}"
                ) from exc
            if pending is None:
                return None
            return self._exchange_pending(verification_time_utc=self._now())

    def emit(
        self,
        *,
        event_type: str,
        journal_revision: int,
        journal_phase: str,
        committed_counter: int,
        detail_sha256: str,
        transition_record_sha256: str | None = None,
    ) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
        """Prepare, append, verify, and commit one exact audit event."""

        with self._lock:
            self.recover_pending()
            snapshot = self.journal.snapshot
            try:
                raw_event_id = self._event_id()
            except Exception as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                    f"authority audit event ID source failed: {exc}"
                ) from exc
            now = self._now()
            try:
                event = build_nano3_fixture_k230_monotonic_authority_audit_event(
                    profile=self.profile,
                    event_id=raw_event_id,
                    event_type=event_type,
                    sequence=snapshot.committed_sequence + 1,
                    predecessor_ack_sha256=snapshot.committed_ack_sha256,
                    occurred_at_utc=now,
                    journal_revision=journal_revision,
                    journal_phase=journal_phase,
                    committed_counter=committed_counter,
                    transition_record_sha256=transition_record_sha256,
                    detail_sha256=detail_sha256,
                    authority_signer=self._authority_signer,
                )
                self.journal.prepare(event, verification_time_utc=now)
            except (
                Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
                Nano3FixtureK230MonotonicAuthorityAuditJournalError,
            ) as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditRuntimeError(
                    f"authority audit event prepare failed closed: {exc}"
                ) from exc
            return self._exchange_pending(verification_time_utc=self._now())


__all__ = [
    "Nano3FixtureK230MonotonicAuthorityAuditExchange",
    "Nano3FixtureK230MonotonicAuthorityAuditClock",
    "Nano3FixtureK230MonotonicAuthorityAuditEventId",
    "Nano3FixtureK230MonotonicAuthorityAuditRuntimeError",
    "Nano3FixtureK230MonotonicAuthorityAuditRuntimePosture",
    "Nano3FixtureK230MonotonicAuthorityAuditRuntime",
]
