# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Completed-journal recovery for one privately held Nano 3 K230 session.

This adapter never uploads a loader and never accepts an authorized or merely
acquired journal.  It historically verifies the exact completed response,
requires one uniquely selected already-open loader-mode device at the pinned
USB path, freshly fingerprints that device read-only, and requires byte-exact
equality with the journaled live fingerprint before rebuilding the private
fixture-agent session and recovery-first executor.

The original response is replay evidence, not fresh acquisition evidence.  The
local journal remains non-rollback-protected, and this module does not grant a
host USB handle or independently authorize device contact or mutation.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Callable

from dcent_toolbox.core.k230_fingerprint import (
    K230FingerprintError,
    fingerprint_device,
)
from dcent_toolbox.core.nano3_fixture_agent import (
    Nano3FixtureAgent,
    Nano3FixtureAgentError,
    Nano3FixtureHeldSessionFacts,
)
from dcent_toolbox.core.nano3_fixture_boundary_bundle import (
    Nano3FixtureEraseBoundaryAdapter,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_journal import (
    Nano3FixtureK230AcquisitionJournal,
    Nano3FixtureK230AcquisitionJournalCompleted,
    Nano3FixtureK230AcquisitionJournalError,
)
from dcent_toolbox.core.nano3_fixture_k230_protected_journal import (
    Nano3FixtureK230ProtectedAcquisitionJournal,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_protocol import (
    Nano3FixtureK230AcquisitionEnvelope,
    Nano3FixtureK230AcquisitionProtocolError,
    Nano3FixtureK230AcquisitionResponse,
    parse_nano3_fixture_k230_acquisition_response,
    verify_nano3_fixture_k230_acquisition_response,
)
from dcent_toolbox.core.nano3_fixture_k230_executor import (
    NANO3_FIXTURE_K230_EXECUTOR_MODEL,
    NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA,
    Nano3FixtureK230Executor,
    Nano3FixtureK230ExecutorError,
    Nano3FixtureK230ExecutorProfile,
    canonical_nano3_fixture_k230_live_fingerprint_bytes,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    Nano3FixtureK230AcquisitionProfile,
    Nano3FixtureK230AcquisitionTicket,
    Nano3FixtureK230SessionError,
    nano3_fixture_k230_acquisition_profile_sha256,
    parse_nano3_fixture_k230_acquisition_ticket,
    validate_nano3_fixture_k230_acquisition_profile,
)
from dcent_toolbox.transport.k230_kburn import (
    DEV_UBOOT,
    K230Error,
    K230Kburn,
)


NANO3_FIXTURE_K230_COMPLETED_RECOVERY_SCHEMA = (
    "dcent.nano3.fixture-k230-completed-session-recovery.v1"
)
_MAX_CLOCK_VALUE = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230SessionRecoveryError(RuntimeError):
    """A completed fixture session could not be safely re-established."""


Nano3FixtureK230RecoveryClock = Callable[[], int]


@dataclass(frozen=True)
class Nano3FixtureK230RecoveredCompletedSession:
    schema: str
    acquisition_profile: Nano3FixtureK230AcquisitionProfile
    ticket: Nano3FixtureK230AcquisitionTicket
    ticket_bytes: bytes
    ticket_signature: bytes
    envelope: Nano3FixtureK230AcquisitionEnvelope
    held_session_facts: Nano3FixtureHeldSessionFacts
    recovery_fingerprint_bytes: bytes
    session_registered: bool = field(default=True, init=False)
    completed_response_replay_only: bool = field(default=True, init=False)
    historical_evidence_current: bool = field(default=False, init=False)
    physical_fixture_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    rollback_protected_state_proven: bool = field(default=False, init=False)
    exclusive_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


def _clock_value(clock: Nano3FixtureK230RecoveryClock) -> int:
    if not callable(clock):
        raise Nano3FixtureK230SessionRecoveryError(
            "completed-session recovery requires a pinned clock adapter"
        )
    try:
        value = clock()
    except Exception as exc:
        raise Nano3FixtureK230SessionRecoveryError(
            f"completed-session recovery clock failed: {exc}"
        ) from exc
    if type(value) is not int or not 1 <= value <= _MAX_CLOCK_VALUE:
        raise Nano3FixtureK230SessionRecoveryError(
            "completed-session recovery clock returned an invalid timestamp"
        )
    return value


def _load_completed(
    journal: Nano3FixtureK230AcquisitionJournal | Nano3FixtureK230ProtectedAcquisitionJournal,
) -> Nano3FixtureK230AcquisitionJournalCompleted:
    if type(journal) not in {
        Nano3FixtureK230AcquisitionJournal,
        Nano3FixtureK230ProtectedAcquisitionJournal,
    }:
        raise Nano3FixtureK230SessionRecoveryError(
            "exact K230 acquisition journal is required for recovery"
        )
    try:
        return journal.load_completed()
    except Nano3FixtureK230AcquisitionJournalError as exc:
        raise Nano3FixtureK230SessionRecoveryError(
            f"completed acquisition journal failed closed: {exc}"
        ) from exc


def _verify_completed_evidence(
    *,
    completed: Nano3FixtureK230AcquisitionJournalCompleted,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    agent: Nano3FixtureAgent,
) -> tuple[
    Nano3FixtureK230AcquisitionTicket,
    Nano3FixtureK230AcquisitionResponse,
    Nano3FixtureK230AcquisitionEnvelope,
]:
    snapshot = completed.snapshot
    if (
        snapshot.acquisition_profile_sha256
        != nano3_fixture_k230_acquisition_profile_sha256(acquisition_profile)
        or snapshot.fixture_asset_id != agent.endpoint_profile.fixture_asset_id
        or snapshot.controller_firmware_sha256 != agent.endpoint_profile.controller_firmware_sha256
    ):
        raise Nano3FixtureK230SessionRecoveryError(
            "completed acquisition journal differs from the recovery deployment"
        )
    try:
        projected = parse_nano3_fixture_k230_acquisition_response(completed.response_record_bytes)
        response, first_usb_facts = verify_nano3_fixture_k230_acquisition_response(
            record_bytes=completed.response_record_bytes,
            signature=completed.response_signature,
            ticket_bytes=completed.ticket_bytes,
            ticket_signature=completed.ticket_signature,
            endpoint_profile=agent.endpoint_profile,
            acquisition_profile=acquisition_profile,
            verification_time_utc=projected.issued_at_utc,
        )
        ticket = parse_nano3_fixture_k230_acquisition_ticket(completed.ticket_bytes)
    except (
        Nano3FixtureK230AcquisitionProtocolError,
        Nano3FixtureK230SessionError,
    ) as exc:
        raise Nano3FixtureK230SessionRecoveryError(
            f"completed acquisition evidence failed historical verification: {exc}"
        ) from exc
    if projected != response:
        raise Nano3FixtureK230SessionRecoveryError(
            "completed acquisition response changed during verification"
        )
    if (
        snapshot.response_id != response.response_id
        or snapshot.ticket_sha256 != hashlib.sha256(completed.ticket_bytes).hexdigest()
        or snapshot.ticket_signature_sha256
        != hashlib.sha256(completed.ticket_signature).hexdigest()
        or snapshot.first_usb_record_sha256
        != hashlib.sha256(response.first_usb_record_bytes).hexdigest()
        or snapshot.first_usb_signature_sha256
        != hashlib.sha256(response.first_usb_signature).hexdigest()
        or snapshot.live_fingerprint_sha256
        != hashlib.sha256(response.live_fingerprint_bytes).hexdigest()
        or snapshot.response_record_sha256
        != hashlib.sha256(completed.response_record_bytes).hexdigest()
        or snapshot.response_signature_sha256
        != hashlib.sha256(completed.response_signature).hexdigest()
        or completed.first_usb_record_bytes != response.first_usb_record_bytes
        or completed.first_usb_signature != response.first_usb_signature
        or completed.live_fingerprint_bytes != response.live_fingerprint_bytes
        or first_usb_facts.observation_sha256 != snapshot.first_usb_record_sha256
    ):
        raise Nano3FixtureK230SessionRecoveryError(
            "completed acquisition journal objects do not form one exact transaction"
        )
    envelope = Nano3FixtureK230AcquisitionEnvelope(
        record_bytes=completed.response_record_bytes,
        signature=completed.response_signature,
        response=response,
    )
    return ticket, response, envelope


def recover_nano3_fixture_k230_completed_session(
    *,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    agent: Nano3FixtureAgent,
    boundary_adapter: Nano3FixtureEraseBoundaryAdapter,
    transport: K230Kburn,
    journal: Nano3FixtureK230AcquisitionJournal | Nano3FixtureK230ProtectedAcquisitionJournal,
    clock: Nano3FixtureK230RecoveryClock,
) -> Nano3FixtureK230RecoveredCompletedSession:
    """Re-register one exact completed session around an existing loader."""

    if type(agent) is not Nano3FixtureAgent:
        raise Nano3FixtureK230SessionRecoveryError("exact fixture agent is required")
    if type(boundary_adapter) is not Nano3FixtureEraseBoundaryAdapter:
        raise Nano3FixtureK230SessionRecoveryError("exact boundary adapter is required")
    try:
        profile = validate_nano3_fixture_k230_acquisition_profile(
            acquisition_profile,
            agent=agent,
            boundary_adapter=boundary_adapter,
        )
    except Nano3FixtureK230SessionError as exc:
        raise Nano3FixtureK230SessionRecoveryError(
            f"completed-session recovery deployment failed closed: {exc}"
        ) from exc
    completed = _load_completed(journal)
    ticket, response, envelope = _verify_completed_evidence(
        completed=completed,
        acquisition_profile=profile,
        agent=agent,
    )
    now = _clock_value(clock)
    if now < response.issued_at_utc:
        raise Nano3FixtureK230SessionRecoveryError(
            "completed-session recovery clock predates the signed response"
        )
    if type(transport) is not K230Kburn:
        raise Nano3FixtureK230SessionRecoveryError(
            "completed-session recovery requires one exact K230 transport"
        )
    try:
        topology = transport.require_unique_usb_selection()
        if topology.bus != profile.usb_bus or topology.port_numbers != profile.usb_port_numbers:
            raise Nano3FixtureK230SessionRecoveryError(
                "recovery transport differs from the pinned physical USB path"
            )
        if type(transport.ep_in) is not int or type(transport.ep_out) is not int:
            raise Nano3FixtureK230SessionRecoveryError("recovery transport is not already open")
        if transport.detect_mode() != DEV_UBOOT:
            raise Nano3FixtureK230SessionRecoveryError(
                "completed-session recovery requires an existing loader-mode device"
            )
        fingerprint = fingerprint_device(transport, NANO3_FIXTURE_K230_EXECUTOR_MODEL)
        recovery_fingerprint_bytes = canonical_nano3_fixture_k230_live_fingerprint_bytes(
            fingerprint
        )
    except Nano3FixtureK230SessionRecoveryError:
        raise
    except (K230Error, K230FingerprintError, Nano3FixtureK230ExecutorError) as exc:
        raise Nano3FixtureK230SessionRecoveryError(
            f"completed-session recovery fingerprint failed closed: {exc}"
        ) from exc
    if recovery_fingerprint_bytes != completed.live_fingerprint_bytes:
        raise Nano3FixtureK230SessionRecoveryError(
            "recovery fingerprint differs from the completed acquisition"
        )

    held_facts = Nano3FixtureHeldSessionFacts(
        session_id=ticket.session.session_id,
        host_challenge=ticket.session.host_challenge,
        fixture_asset_id=profile.fixture.fixture_id,
        controller_firmware_sha256=profile.fixture.controller_firmware_sha256,
        loader_sha256=profile.loader_sha256,
        global_consumption_receipt_sha256=ticket.global_consumption_receipt_sha256,
        first_usb_observation_sha256=hashlib.sha256(completed.first_usb_record_bytes).hexdigest(),
        live_fingerprint_sha256=hashlib.sha256(completed.live_fingerprint_bytes).hexdigest(),
    )
    if (
        held_facts.session_id != response.session_id
        or held_facts.host_challenge != response.host_challenge
        or held_facts.global_consumption_receipt_sha256
        != response.global_consumption_receipt_sha256
    ):
        raise Nano3FixtureK230SessionRecoveryError(
            "recovered held-session facts differ from the signed response"
        )

    # Re-read the full chain after physical observation so state replacement
    # during recovery cannot silently register a different transaction.
    if _load_completed(journal) != completed:
        raise Nano3FixtureK230SessionRecoveryError(
            "completed acquisition journal changed during session recovery"
        )
    try:
        executor = Nano3FixtureK230Executor(
            profile=Nano3FixtureK230ExecutorProfile(
                schema=NANO3_FIXTURE_K230_EXECUTOR_PROFILE_SCHEMA,
                usb_bus=profile.usb_bus,
                usb_port_numbers=profile.usb_port_numbers,
                loader_sha256=profile.loader_sha256,
            ),
            transport=transport,
        )
        agent.hold_session(
            facts=held_facts,
            boundary_verifier=boundary_adapter,
            executor=executor,
        )
    except (Nano3FixtureAgentError, Nano3FixtureK230ExecutorError) as exc:
        raise Nano3FixtureK230SessionRecoveryError(
            f"recovered K230 session registration failed: {exc}"
        ) from exc
    return Nano3FixtureK230RecoveredCompletedSession(
        schema=NANO3_FIXTURE_K230_COMPLETED_RECOVERY_SCHEMA,
        acquisition_profile=profile,
        ticket=ticket,
        ticket_bytes=completed.ticket_bytes,
        ticket_signature=completed.ticket_signature,
        envelope=envelope,
        held_session_facts=held_facts,
        recovery_fingerprint_bytes=recovery_fingerprint_bytes,
    )


__all__ = [
    "NANO3_FIXTURE_K230_COMPLETED_RECOVERY_SCHEMA",
    "Nano3FixtureK230SessionRecoveryError",
    "Nano3FixtureK230RecoveryClock",
    "Nano3FixtureK230RecoveredCompletedSession",
    "recover_nano3_fixture_k230_completed_session",
]
