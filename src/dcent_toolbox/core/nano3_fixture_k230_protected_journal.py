# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Live independent-checkpoint wrapper for the K230 acquisition journal.

Every local journal state is compared with a fresh signed authority response.
Each transition updates the local crash-stop journal first and advances the
independent adjacent counter before returning success. A local rollback, an
authority rollback, a split transition, or an unavailable live authority fails
closed. No USB operation is implemented here.

The wrapper verifies signed claims that the authority is hardware-backed,
rollback-protected, and durable. Software verification alone does not prove the
physical authority deployment, HSM/counter construction, key custody, time,
network, TLS termination, or storage implementation.
"""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field

from dcent_toolbox.core.nano3_fixture_k230_acquisition_journal import (
    Nano3FixtureK230AcquisitionJournal,
    Nano3FixtureK230AcquisitionJournalCompleted,
    Nano3FixtureK230AcquisitionJournalError,
    Nano3FixtureK230AcquisitionJournalSnapshot,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_protocol import (
    Nano3FixtureK230AcquisitionEnvelope,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_protocol import (
    Nano3FixtureK230MonotonicCheckpointEnvelope,
    Nano3FixtureK230MonotonicClient,
    Nano3FixtureK230MonotonicProtocolError,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    Nano3FixtureK230AcquiredSession,
)


class Nano3FixtureK230ProtectedJournalError(Nano3FixtureK230AcquisitionJournalError):
    """Local and live independent journal state did not agree exactly."""


@dataclass(frozen=True)
class Nano3FixtureK230ProtectedJournalPosture:
    deployment_profile_sha256: str
    journal_generation_id: str
    authority_id: str
    counter: int
    journal_status: str
    rollback_protection_attested: bool = field(default=True, init=False)
    hardware_backed_counter_attested: bool = field(default=True, init=False)
    durable_append_attested: bool = field(default=True, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    hardware_backed_counter_proven: bool = field(default=False, init=False)
    durable_append_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


class Nano3FixtureK230ProtectedAcquisitionJournal:
    """Compose one local journal with one live independent checkpoint stream."""

    def __init__(
        self,
        *,
        journal: Nano3FixtureK230AcquisitionJournal,
        monotonic_client: Nano3FixtureK230MonotonicClient,
    ):
        if type(journal) is not Nano3FixtureK230AcquisitionJournal:
            raise Nano3FixtureK230ProtectedJournalError(
                "exact local K230 acquisition journal is required"
            )
        if type(monotonic_client) is not Nano3FixtureK230MonotonicClient:
            raise Nano3FixtureK230ProtectedJournalError("exact live monotonic client is required")
        self._journal = journal
        self._client = monotonic_client
        self._lock = threading.Lock()
        self.fixture_asset_id = journal.fixture_asset_id
        self.controller_firmware_sha256 = journal.controller_firmware_sha256
        self.acquisition_profile_sha256 = journal.acquisition_profile_sha256
        self._checkpoint = self._read_current(journal.snapshot)

    @classmethod
    def provision(
        cls,
        *,
        journal: Nano3FixtureK230AcquisitionJournal,
        monotonic_client: Nano3FixtureK230MonotonicClient,
    ) -> "Nano3FixtureK230ProtectedAcquisitionJournal":
        """Create the authority's first checkpoint for one pristine journal."""

        if type(journal) is not Nano3FixtureK230AcquisitionJournal:
            raise Nano3FixtureK230ProtectedJournalError(
                "exact local K230 acquisition journal is required"
            )
        if type(monotonic_client) is not Nano3FixtureK230MonotonicClient:
            raise Nano3FixtureK230ProtectedJournalError("exact live monotonic client is required")
        try:
            if not journal.ready or journal.snapshot.status != "ready":
                raise Nano3FixtureK230ProtectedJournalError(
                    "only a pristine ready journal can provision a checkpoint stream"
                )
            monotonic_client.advance(snapshot=journal.snapshot, predecessor=None)
        except Nano3FixtureK230ProtectedJournalError:
            raise
        except (
            Nano3FixtureK230AcquisitionJournalError,
            Nano3FixtureK230MonotonicProtocolError,
        ) as exc:
            raise Nano3FixtureK230ProtectedJournalError(
                f"protected journal provisioning failed closed: {exc}"
            ) from exc
        return cls(journal=journal, monotonic_client=monotonic_client)

    @property
    def monotonic_client(self) -> Nano3FixtureK230MonotonicClient:
        return self._client

    def _read_current(
        self,
        snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
    ) -> Nano3FixtureK230MonotonicCheckpointEnvelope:
        try:
            return self._client.current(snapshot=snapshot)
        except Nano3FixtureK230MonotonicProtocolError as exc:
            raise Nano3FixtureK230ProtectedJournalError(
                f"live protected journal check failed closed: {exc}"
            ) from exc

    def _advance(
        self,
        *,
        snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
        predecessor: Nano3FixtureK230MonotonicCheckpointEnvelope,
    ) -> Nano3FixtureK230MonotonicCheckpointEnvelope:
        try:
            return self._client.advance(
                snapshot=snapshot,
                predecessor=predecessor,
            )
        except Nano3FixtureK230MonotonicProtocolError as exc:
            raise Nano3FixtureK230ProtectedJournalError(
                f"protected journal counter advance failed closed: {exc}"
            ) from exc

    def _require_current(
        self,
    ) -> tuple[
        Nano3FixtureK230AcquisitionJournalSnapshot,
        Nano3FixtureK230MonotonicCheckpointEnvelope,
    ]:
        try:
            snapshot = self._journal.snapshot
        except Nano3FixtureK230AcquisitionJournalError as exc:
            raise Nano3FixtureK230ProtectedJournalError(
                f"local protected journal failed closed: {exc}"
            ) from exc
        current = self._read_current(snapshot)
        previous = self._checkpoint
        if previous.checkpoint.journal_sequence == snapshot.sequence:
            if current != previous:
                raise Nano3FixtureK230ProtectedJournalError(
                    "live authority changed a checkpoint for unchanged local state"
                )
        elif snapshot.sequence == previous.checkpoint.journal_sequence + 1:
            if (
                current.checkpoint.predecessor_checkpoint_sha256
                != hashlib.sha256(previous.record_bytes).hexdigest()
                or current.checkpoint.previous_counter != previous.checkpoint.counter
            ):
                raise Nano3FixtureK230ProtectedJournalError(
                    "live authority recovery checkpoint is not adjacent"
                )
        else:
            raise Nano3FixtureK230ProtectedJournalError(
                "local protected journal moved by more than one state"
            )
        self._checkpoint = current
        return snapshot, current

    @property
    def snapshot(self) -> Nano3FixtureK230AcquisitionJournalSnapshot:
        with self._lock:
            return self._require_current()[0]

    @property
    def ready(self) -> bool:
        with self._lock:
            snapshot, _current = self._require_current()
            try:
                return snapshot.status == "ready" and self._journal.ready
            except Nano3FixtureK230AcquisitionJournalError as exc:
                raise Nano3FixtureK230ProtectedJournalError(
                    f"local protected journal readiness failed closed: {exc}"
                ) from exc

    @property
    def posture(self) -> Nano3FixtureK230ProtectedJournalPosture:
        with self._lock:
            snapshot, current = self._require_current()
            deployment = self._client.deployment
            return Nano3FixtureK230ProtectedJournalPosture(
                deployment_profile_sha256=hashlib.sha256(deployment.record_bytes).hexdigest(),
                journal_generation_id=deployment.profile.journal_generation_id,
                authority_id=(deployment.profile.monotonic_authority.authority_id),
                counter=current.checkpoint.counter,
                journal_status=snapshot.status,
            )

    def claim(self, *, ticket_bytes: bytes, ticket_signature: bytes, response_id: str) -> None:
        with self._lock:
            snapshot, current = self._require_current()
            if snapshot.status != "ready":
                raise Nano3FixtureK230ProtectedJournalError(
                    "protected acquisition journal is not ready for claim"
                )
            self._journal.claim(
                ticket_bytes=ticket_bytes,
                ticket_signature=ticket_signature,
                response_id=response_id,
            )
            self._checkpoint = self._advance(
                snapshot=self._journal.snapshot,
                predecessor=current,
            )

    def mark_acquired(self, acquired: Nano3FixtureK230AcquiredSession) -> None:
        with self._lock:
            snapshot, current = self._require_current()
            if snapshot.status != "authorized":
                raise Nano3FixtureK230ProtectedJournalError(
                    "protected acquisition journal is not at acquired transition"
                )
            self._journal.mark_acquired(acquired)
            self._checkpoint = self._advance(
                snapshot=self._journal.snapshot,
                predecessor=current,
            )

    def complete(self, envelope: Nano3FixtureK230AcquisitionEnvelope) -> None:
        with self._lock:
            snapshot, current = self._require_current()
            if snapshot.status != "acquired":
                raise Nano3FixtureK230ProtectedJournalError(
                    "protected acquisition journal is not at completion transition"
                )
            self._journal.complete(envelope)
            self._checkpoint = self._advance(
                snapshot=self._journal.snapshot,
                predecessor=current,
            )

    def load_completed(self) -> Nano3FixtureK230AcquisitionJournalCompleted:
        with self._lock:
            snapshot, _current = self._require_current()
            if snapshot.status != "completed":
                raise Nano3FixtureK230ProtectedJournalError(
                    "protected acquisition journal is not completed"
                )
            try:
                return self._journal.load_completed()
            except Nano3FixtureK230AcquisitionJournalError as exc:
                raise Nano3FixtureK230ProtectedJournalError(
                    f"completed protected journal failed closed: {exc}"
                ) from exc


__all__ = [
    "Nano3FixtureK230ProtectedJournalError",
    "Nano3FixtureK230ProtectedJournalPosture",
    "Nano3FixtureK230ProtectedAcquisitionJournal",
]
