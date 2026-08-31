# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Transport-free public state contract for one K230 fixture acquisition.

This module deliberately contains no USB, K230, listener, filesystem, or
mutation implementation.  Authority-side code can therefore authenticate an
acquisition snapshot without importing the device-contact stack.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field, fields
from typing import Mapping


NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA = "dcent.nano3.fixture-k230-acquisition-journal.v1"
NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATUSES = frozenset(
    {"ready", "authorized", "acquired", "completed"}
)

_ZERO_SHA256 = "0" * 64


class Nano3FixtureK230AcquisitionJournalError(RuntimeError):
    """The acquisition state contract failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionJournalSnapshot:
    schema: str
    fixture_asset_id: str
    controller_firmware_sha256: str
    acquisition_profile_sha256: str
    sequence: int
    status: str
    predecessor_state_sha256: str
    ticket_sha256: str | None
    ticket_signature_sha256: str | None
    response_id: str | None
    first_usb_record_sha256: str | None
    first_usb_signature_sha256: str | None
    live_fingerprint_sha256: str | None
    response_record_sha256: str | None
    response_signature_sha256: str | None
    rollback_protected: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


_STATE_FIELDS = frozenset(item.name for item in fields(Nano3FixtureK230AcquisitionJournalSnapshot))
_NON_AUTHORITY_STATE_FIELDS = _STATE_FIELDS - {
    "rollback_protected",
    "authorizes_device_contact",
    "authorizes_mutation",
}


def _canonical(value: Mapping[str, object]) -> bytes:
    try:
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
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise Nano3FixtureK230AcquisitionJournalError(
            f"acquisition journal canonicalization failed: {exc}"
        ) from exc


def _sha256(value: object, context: str, *, allow_zero: bool = False) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (not allow_zero and value == _ZERO_SHA256)
    ):
        raise Nano3FixtureK230AcquisitionJournalError(f"{context} must be a lowercase SHA-256")
    return value


def _optional_sha256(value: object, context: str) -> str | None:
    if value is None:
        return None
    return _sha256(value, context)


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230AcquisitionJournalError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230AcquisitionJournalError(f"{context} must be a UUID") from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230AcquisitionJournalError(f"{context} must be a canonical nonzero UUID")
    return value


def _state_mapping(snapshot: Nano3FixtureK230AcquisitionJournalSnapshot) -> dict[str, object]:
    return {
        item.name: getattr(snapshot, item.name)
        for item in fields(Nano3FixtureK230AcquisitionJournalSnapshot)
        if item.name in _NON_AUTHORITY_STATE_FIELDS
    }


def _validate_snapshot(
    value: Mapping[str, object],
    *,
    fixture_asset_id: str,
    controller_firmware_sha256: str,
    acquisition_profile_sha256: str,
) -> Nano3FixtureK230AcquisitionJournalSnapshot:
    if type(value) is not dict or set(value) != _NON_AUTHORITY_STATE_FIELDS:
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal state has unknown or missing fields"
        )
    if value["schema"] != NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA:
        raise Nano3FixtureK230AcquisitionJournalError("acquisition journal state schema mismatch")
    if value["fixture_asset_id"] != fixture_asset_id:
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal fixture identity mismatch"
        )
    if value["controller_firmware_sha256"] != controller_firmware_sha256:
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal controller identity mismatch"
        )
    if value["acquisition_profile_sha256"] != acquisition_profile_sha256:
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal profile identity mismatch"
        )
    sequence = value["sequence"]
    if type(sequence) is not int or not 0 <= sequence <= 3:
        raise Nano3FixtureK230AcquisitionJournalError("acquisition journal sequence is invalid")
    status = value["status"]
    if type(status) is not str or status not in NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATUSES:
        raise Nano3FixtureK230AcquisitionJournalError("acquisition journal status is invalid")
    expected_sequence = {"ready": 0, "authorized": 1, "acquired": 2, "completed": 3}
    if sequence != expected_sequence[status]:
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal sequence contradicts its status"
        )
    predecessor = _sha256(
        value["predecessor_state_sha256"],
        "acquisition journal predecessor state",
        allow_zero=status == "ready",
    )
    optional_names = (
        "ticket_sha256",
        "ticket_signature_sha256",
        "first_usb_record_sha256",
        "first_usb_signature_sha256",
        "live_fingerprint_sha256",
        "response_record_sha256",
        "response_signature_sha256",
    )
    optional = {
        name: _optional_sha256(value[name], f"acquisition journal {name}")
        for name in optional_names
    }
    response_id = value["response_id"]
    if response_id is not None:
        response_id = _uuid(response_id, "acquisition journal response ID")
    request_fields = (
        optional["ticket_sha256"],
        optional["ticket_signature_sha256"],
        response_id,
    )
    acquired_fields = (
        optional["first_usb_record_sha256"],
        optional["first_usb_signature_sha256"],
        optional["live_fingerprint_sha256"],
    )
    response_fields = (
        optional["response_record_sha256"],
        optional["response_signature_sha256"],
    )
    if status == "ready":
        if predecessor != _ZERO_SHA256 or any(
            item is not None for item in request_fields + acquired_fields + response_fields
        ):
            raise Nano3FixtureK230AcquisitionJournalError(
                "ready acquisition journal contains transaction state"
            )
    elif (
        any(item is None for item in request_fields)
        or (status in {"acquired", "completed"} and any(item is None for item in acquired_fields))
        or (status == "completed" and any(item is None for item in response_fields))
        or (
            status == "authorized"
            and any(item is not None for item in acquired_fields + response_fields)
        )
        or (status == "acquired" and any(item is not None for item in response_fields))
    ):
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal fields contradict its status"
        )
    return Nano3FixtureK230AcquisitionJournalSnapshot(
        schema=NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA,
        fixture_asset_id=fixture_asset_id,
        controller_firmware_sha256=controller_firmware_sha256,
        acquisition_profile_sha256=acquisition_profile_sha256,
        sequence=sequence,
        status=status,
        predecessor_state_sha256=predecessor,
        ticket_sha256=optional["ticket_sha256"],
        ticket_signature_sha256=optional["ticket_signature_sha256"],
        response_id=response_id,
        first_usb_record_sha256=optional["first_usb_record_sha256"],
        first_usb_signature_sha256=optional["first_usb_signature_sha256"],
        live_fingerprint_sha256=optional["live_fingerprint_sha256"],
        response_record_sha256=optional["response_record_sha256"],
        response_signature_sha256=optional["response_signature_sha256"],
    )


def canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes(
    snapshot: Nano3FixtureK230AcquisitionJournalSnapshot,
) -> bytes:
    """Return exact canonical bytes for one validated public snapshot."""

    if type(snapshot) is not Nano3FixtureK230AcquisitionJournalSnapshot:
        raise Nano3FixtureK230AcquisitionJournalError(
            "exact acquisition journal snapshot is required"
        )
    raw = _canonical(_state_mapping(snapshot))
    parsed = _validate_snapshot(
        json.loads(raw.decode("ascii")),
        fixture_asset_id=snapshot.fixture_asset_id,
        controller_firmware_sha256=snapshot.controller_firmware_sha256,
        acquisition_profile_sha256=snapshot.acquisition_profile_sha256,
    )
    if parsed != snapshot:
        raise Nano3FixtureK230AcquisitionJournalError(
            "acquisition journal snapshot contains noncanonical authority fields"
        )
    return raw


__all__ = [
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATUSES",
    "Nano3FixtureK230AcquisitionJournalError",
    "Nano3FixtureK230AcquisitionJournalSnapshot",
    "canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes",
]
