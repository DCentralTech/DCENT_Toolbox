# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Crash-stop local journal for one Nano 3 K230 fixture acquisition.

The journal persists exact content-addressed request, acquired-evidence, and
response bytes with canonical state transitions.  It is a local crash/audit
boundary, not rollback-resistant storage.  A restarted service must fail closed
on any non-ready state until a separately qualified held-session recovery flow
has re-established the exact fixture session.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
import uuid
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Mapping

from dcent_toolbox.core.nano3_fixture_k230_acquisition_protocol import (
    NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES,
    Nano3FixtureK230AcquisitionEnvelope,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_state import (
    NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA,
    NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATUSES,
    Nano3FixtureK230AcquisitionJournalError,
    Nano3FixtureK230AcquisitionJournalSnapshot,
)
from dcent_toolbox.core.nano3_fixture_k230_session import (
    NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES,
    Nano3FixtureK230AcquiredSession,
)


NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATE_FILE = "state.json"
NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_OBJECTS_DIRECTORY = "objects"
NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_LOCK_FILE = "acquisition.lock"
NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_STATE_BYTES = 16 * 1024
NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES = 512 * 1024

_ZERO_SHA256 = "0" * 64


@dataclass(frozen=True)
class Nano3FixtureK230AcquisitionJournalCompleted:
    snapshot: Nano3FixtureK230AcquisitionJournalSnapshot
    ticket_bytes: bytes
    ticket_signature: bytes
    first_usb_record_bytes: bytes
    first_usb_signature: bytes
    live_fingerprint_bytes: bytes
    response_record_bytes: bytes
    response_signature: bytes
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


def _token(value: object, context: str) -> str:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(character not in allowed for character in value)
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureK230AcquisitionJournalError(f"{context} must be bounded ASCII")
    return value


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


def _private_directory(path: Path, context: str) -> Path:
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise Nano3FixtureK230AcquisitionJournalError(
            f"{context} must be an absolute private non-symlink directory"
        )
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise Nano3FixtureK230AcquisitionJournalError(
            f"{context} must not be accessible by group or other users"
        )
    return path


def _fsync_directory(path: Path) -> None:
    """Persist directory entries where the host exposes POSIX directory fsync."""

    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _read_exact_descriptor(
    descriptor: int,
    *,
    expected_size: int,
    maximum_size: int,
    context: str,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total <= maximum_size:
        chunk = os.read(descriptor, min(4096, maximum_size + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total != expected_size or total > maximum_size:
        raise Nano3FixtureK230AcquisitionJournalError(f"{context} changed length while reading")
    return b"".join(chunks)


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
    """Return the exact state bytes committed by one validated snapshot."""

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


def provision_nano3_fixture_k230_acquisition_journal(
    *,
    root: str | Path,
    fixture_asset_id: str,
    controller_firmware_sha256: str,
    acquisition_profile_sha256: str,
) -> Path:
    """Provision a new empty local journal; rollback protection remains external."""

    root_path = Path(root)
    if not root_path.is_absolute() or root_path.exists():
        raise Nano3FixtureK230AcquisitionJournalError(
            "new acquisition journal root must be an absolute nonexistent path"
        )
    fixture_id = _token(fixture_asset_id, "acquisition journal fixture asset ID")
    controller_sha = _sha256(
        controller_firmware_sha256,
        "acquisition journal controller firmware",
    )
    profile_sha = _sha256(
        acquisition_profile_sha256,
        "acquisition journal profile",
    )
    snapshot = Nano3FixtureK230AcquisitionJournalSnapshot(
        schema=NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA,
        fixture_asset_id=fixture_id,
        controller_firmware_sha256=controller_sha,
        acquisition_profile_sha256=profile_sha,
        sequence=0,
        status="ready",
        predecessor_state_sha256=_ZERO_SHA256,
        ticket_sha256=None,
        ticket_signature_sha256=None,
        response_id=None,
        first_usb_record_sha256=None,
        first_usb_signature_sha256=None,
        live_fingerprint_sha256=None,
        response_record_sha256=None,
        response_signature_sha256=None,
    )
    try:
        root_path.mkdir(mode=0o700, parents=False)
        objects = root_path / NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_OBJECTS_DIRECTORY
        objects.mkdir(mode=0o700)
        state_path = root_path / NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATE_FILE
        descriptor = os.open(state_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            raw = _canonical(_state_mapping(snapshot))
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
        _fsync_directory(objects)
        _fsync_directory(root_path)
    except OSError as exc:
        raise Nano3FixtureK230AcquisitionJournalError(
            f"acquisition journal provisioning failed closed: {exc}"
        ) from exc
    return root_path


class Nano3FixtureK230AcquisitionJournal:
    """Canonical content-addressed one-shot acquisition crash journal."""

    def __init__(
        self,
        root: str | Path,
        *,
        fixture_asset_id: str,
        controller_firmware_sha256: str,
        acquisition_profile_sha256: str,
    ):
        self._root = _private_directory(Path(root), "acquisition journal root")
        self._objects = _private_directory(
            self._root / NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_OBJECTS_DIRECTORY,
            "acquisition journal objects directory",
        )
        self._state_path = self._root / NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATE_FILE
        self._lock_path = self._root / NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_LOCK_FILE
        self.fixture_asset_id = _token(fixture_asset_id, "acquisition journal fixture asset ID")
        self.controller_firmware_sha256 = _sha256(
            controller_firmware_sha256,
            "acquisition journal controller firmware",
        )
        self.acquisition_profile_sha256 = _sha256(
            acquisition_profile_sha256,
            "acquisition journal profile",
        )
        self._thread_lock = threading.Lock()
        self._load_state()

    def _load_state(self) -> tuple[Nano3FixtureK230AcquisitionJournalSnapshot, bytes]:
        if self._state_path.is_symlink():
            raise Nano3FixtureK230AcquisitionJournalError(
                "acquisition journal state must not be a symlink"
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self._state_path, flags)
        except OSError as exc:
            raise Nano3FixtureK230AcquisitionJournalError(
                f"acquisition journal state cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal state must be one regular non-symlink link"
                )
            if not 1 <= metadata.st_size <= NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_STATE_BYTES:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal state exceeds its fixed byte bound"
                )
            raw = _read_exact_descriptor(
                descriptor,
                expected_size=metadata.st_size,
                maximum_size=NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_STATE_BYTES,
                context="acquisition journal state",
            )
            value = json.loads(raw.decode("ascii"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Nano3FixtureK230AcquisitionJournalError(
                f"acquisition journal state is unreadable: {exc}"
            ) from exc
        finally:
            os.close(descriptor)
        if type(value) is not dict or _canonical(value) != raw:
            raise Nano3FixtureK230AcquisitionJournalError(
                "acquisition journal state is not canonical JSON"
            )
        snapshot = _validate_snapshot(
            value,
            fixture_asset_id=self.fixture_asset_id,
            controller_firmware_sha256=self.controller_firmware_sha256,
            acquisition_profile_sha256=self.acquisition_profile_sha256,
        )
        cursor = snapshot
        while True:
            for digest, maximum, exact, context in (
                (
                    cursor.ticket_sha256,
                    NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES,
                    None,
                    "ticket",
                ),
                (cursor.ticket_signature_sha256, 64, 64, "ticket signature"),
                (
                    cursor.first_usb_record_sha256,
                    NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES,
                    None,
                    "first-USB record",
                ),
                (cursor.first_usb_signature_sha256, 64, 64, "first-USB signature"),
                (
                    cursor.live_fingerprint_sha256,
                    NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES,
                    None,
                    "live fingerprint",
                ),
                (
                    cursor.response_record_sha256,
                    NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES,
                    None,
                    "response record",
                ),
                (cursor.response_signature_sha256, 64, 64, "response signature"),
            ):
                if digest is not None:
                    object_bytes = self.read_object(digest)
                    if len(object_bytes) > maximum or (
                        exact is not None and len(object_bytes) != exact
                    ):
                        raise Nano3FixtureK230AcquisitionJournalError(
                            f"acquisition journal {context} object has invalid length"
                        )
            if cursor.predecessor_state_sha256 == _ZERO_SHA256:
                if cursor.sequence != 0:
                    raise Nano3FixtureK230AcquisitionJournalError(
                        "acquisition journal state chain ended before ready state"
                    )
                break
            predecessor_raw = self.read_object(cursor.predecessor_state_sha256)
            if len(predecessor_raw) > NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_STATE_BYTES:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal predecessor exceeds the state byte bound"
                )
            try:
                predecessor_value = json.loads(predecessor_raw.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise Nano3FixtureK230AcquisitionJournalError(
                    f"acquisition journal predecessor is unreadable: {exc}"
                ) from exc
            if (
                type(predecessor_value) is not dict
                or _canonical(predecessor_value) != predecessor_raw
            ):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal predecessor is not canonical JSON"
                )
            predecessor = _validate_snapshot(
                predecessor_value,
                fixture_asset_id=self.fixture_asset_id,
                controller_firmware_sha256=self.controller_firmware_sha256,
                acquisition_profile_sha256=self.acquisition_profile_sha256,
            )
            if predecessor.sequence != cursor.sequence - 1:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal predecessor sequence is not adjacent"
                )
            cursor = predecessor
        return snapshot, raw

    @property
    def snapshot(self) -> Nano3FixtureK230AcquisitionJournalSnapshot:
        with self._thread_lock:
            return self._load_state()[0]

    @property
    def ready(self) -> bool:
        with self._thread_lock:
            snapshot, _raw = self._load_state()
            return snapshot.status == "ready" and not self._lock_path.exists()

    def load_completed(self) -> Nano3FixtureK230AcquisitionJournalCompleted:
        """Load one exact completed transaction for qualified session recovery."""

        with self._thread_lock:
            snapshot, _raw = self._load_state()
            if snapshot.status != "completed" or os.path.lexists(self._lock_path):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal is not an unlocked completed transaction"
                )
            required = (
                snapshot.ticket_sha256,
                snapshot.ticket_signature_sha256,
                snapshot.first_usb_record_sha256,
                snapshot.first_usb_signature_sha256,
                snapshot.live_fingerprint_sha256,
                snapshot.response_record_sha256,
                snapshot.response_signature_sha256,
            )
            if any(item is None for item in required):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "completed acquisition journal is missing transaction objects"
                )
            return Nano3FixtureK230AcquisitionJournalCompleted(
                snapshot=snapshot,
                ticket_bytes=self.read_object(snapshot.ticket_sha256),
                ticket_signature=self.read_object(snapshot.ticket_signature_sha256),
                first_usb_record_bytes=self.read_object(snapshot.first_usb_record_sha256),
                first_usb_signature=self.read_object(snapshot.first_usb_signature_sha256),
                live_fingerprint_bytes=self.read_object(snapshot.live_fingerprint_sha256),
                response_record_bytes=self.read_object(snapshot.response_record_sha256),
                response_signature=self.read_object(snapshot.response_signature_sha256),
            )

    def read_object(self, digest: str) -> bytes:
        object_sha = _sha256(digest, "acquisition journal object digest")
        path = self._objects / object_sha
        if path.is_symlink():
            raise Nano3FixtureK230AcquisitionJournalError(
                "acquisition journal object must not be a symlink"
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise Nano3FixtureK230AcquisitionJournalError(
                f"acquisition journal object cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal object must be one regular non-symlink link"
                )
            if not 1 <= metadata.st_size <= NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal object exceeds its fixed byte bound"
                )
            value = _read_exact_descriptor(
                descriptor,
                expected_size=metadata.st_size,
                maximum_size=NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES,
                context="acquisition journal object",
            )
        finally:
            os.close(descriptor)
        if hashlib.sha256(value).hexdigest() != object_sha:
            raise Nano3FixtureK230AcquisitionJournalError(
                "acquisition journal object differs from its content address"
            )
        return value

    def _store_object(self, value: bytes, context: str) -> str:
        if type(value) is not bytes or not (
            0 < len(value) <= NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES
        ):
            raise Nano3FixtureK230AcquisitionJournalError(
                f"{context} must be bounded immutable bytes"
            )
        digest = hashlib.sha256(value).hexdigest()
        destination = self._objects / digest
        if destination.exists():
            if self.read_object(digest) != value:
                raise Nano3FixtureK230AcquisitionJournalError(
                    f"{context} content address collision"
                )
            return digest
        try:
            descriptor = os.open(
                destination,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            try:
                with os.fdopen(descriptor, "wb", closefd=False) as handle:
                    handle.write(value)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(descriptor)
            _fsync_directory(self._objects)
        except OSError as exc:
            raise Nano3FixtureK230AcquisitionJournalError(
                f"{context} persistence failed closed: {exc}"
            ) from exc
        return digest

    def _write_state(
        self,
        previous_raw: bytes,
        *,
        status: str,
        ticket_sha256: str,
        ticket_signature_sha256: str,
        response_id: str,
        first_usb_record_sha256: str | None = None,
        first_usb_signature_sha256: str | None = None,
        live_fingerprint_sha256: str | None = None,
        response_record_sha256: str | None = None,
        response_signature_sha256: str | None = None,
    ) -> None:
        sequence = {"authorized": 1, "acquired": 2, "completed": 3}[status]
        predecessor_sha256 = self._store_object(
            previous_raw,
            "acquisition journal predecessor state",
        )
        snapshot = Nano3FixtureK230AcquisitionJournalSnapshot(
            schema=NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA,
            fixture_asset_id=self.fixture_asset_id,
            controller_firmware_sha256=self.controller_firmware_sha256,
            acquisition_profile_sha256=self.acquisition_profile_sha256,
            sequence=sequence,
            status=status,
            predecessor_state_sha256=predecessor_sha256,
            ticket_sha256=ticket_sha256,
            ticket_signature_sha256=ticket_signature_sha256,
            response_id=response_id,
            first_usb_record_sha256=first_usb_record_sha256,
            first_usb_signature_sha256=first_usb_signature_sha256,
            live_fingerprint_sha256=live_fingerprint_sha256,
            response_record_sha256=response_record_sha256,
            response_signature_sha256=response_signature_sha256,
        )
        raw = _canonical(_state_mapping(snapshot))
        _validate_snapshot(
            json.loads(raw.decode("ascii")),
            fixture_asset_id=self.fixture_asset_id,
            controller_firmware_sha256=self.controller_firmware_sha256,
            acquisition_profile_sha256=self.acquisition_profile_sha256,
        )
        descriptor = -1
        temporary_path: Path | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(prefix=".state-", dir=self._root)
            temporary_path = Path(temporary_name)
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.close(descriptor)
            descriptor = -1
            os.replace(temporary_path, self._state_path)
            temporary_path = None
            os.chmod(self._state_path, 0o600)
            _fsync_directory(self._root)
        except OSError as exc:
            raise Nano3FixtureK230AcquisitionJournalError(
                f"acquisition journal state update failed closed: {exc}"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_path is not None:
                try:
                    temporary_path.unlink()
                except FileNotFoundError:
                    pass

    def claim(self, *, ticket_bytes: bytes, ticket_signature: bytes, response_id: str) -> None:
        with self._thread_lock:
            snapshot, previous_raw = self._load_state()
            if snapshot.status != "ready" or self._lock_path.exists():
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal is not ready for a new one-shot claim"
                )
            if type(ticket_bytes) is not bytes or not (
                0 < len(ticket_bytes) <= NANO3_FIXTURE_K230_MAX_ACQUISITION_TICKET_BYTES
            ):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal ticket must be bounded immutable bytes"
                )
            if type(ticket_signature) is not bytes or len(ticket_signature) != 64:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal ticket signature must be exact 64-byte evidence"
                )
            parsed_response_id = _uuid(response_id, "acquisition journal response ID")
            lock_descriptor = -1
            try:
                lock_descriptor = os.open(
                    self._lock_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                os.fsync(lock_descriptor)
                os.close(lock_descriptor)
                lock_descriptor = -1
                _fsync_directory(self._root)
            except OSError as exc:
                raise Nano3FixtureK230AcquisitionJournalError(
                    f"acquisition journal claim lock failed closed: {exc}"
                ) from exc
            finally:
                if lock_descriptor >= 0:
                    os.close(lock_descriptor)
            ticket_sha = self._store_object(ticket_bytes, "acquisition journal ticket")
            signature_sha = self._store_object(
                ticket_signature,
                "acquisition journal ticket signature",
            )
            self._write_state(
                previous_raw,
                status="authorized",
                ticket_sha256=ticket_sha,
                ticket_signature_sha256=signature_sha,
                response_id=parsed_response_id,
            )

    def mark_acquired(self, acquired: Nano3FixtureK230AcquiredSession) -> None:
        with self._thread_lock:
            snapshot, previous_raw = self._load_state()
            if snapshot.status != "authorized" or not self._lock_path.is_file():
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal cannot record evidence outside an active claim"
                )
            if type(acquired) is not Nano3FixtureK230AcquiredSession:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal requires exact acquired-session evidence"
                )
            if acquired.host_usb_transport is not None or not acquired.session_registered:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal refuses unregistered or host-transport evidence"
                )
            if (
                type(acquired.first_usb_signature) is not bytes
                or len(acquired.first_usb_signature) != 64
            ):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal first-USB signature must be exactly 64 bytes"
                )
            first_usb_sha = self._store_object(
                acquired.first_usb_record_bytes,
                "acquisition journal first-USB record",
            )
            first_usb_signature_sha = self._store_object(
                acquired.first_usb_signature,
                "acquisition journal first-USB signature",
            )
            live_sha = self._store_object(
                acquired.live_fingerprint_bytes,
                "acquisition journal live fingerprint",
            )
            if (
                first_usb_sha != acquired.held_session_facts.first_usb_observation_sha256
                or live_sha != acquired.held_session_facts.live_fingerprint_sha256
            ):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal evidence differs from held-session facts"
                )
            self._write_state(
                previous_raw,
                status="acquired",
                ticket_sha256=snapshot.ticket_sha256,
                ticket_signature_sha256=snapshot.ticket_signature_sha256,
                response_id=snapshot.response_id,
                first_usb_record_sha256=first_usb_sha,
                first_usb_signature_sha256=first_usb_signature_sha,
                live_fingerprint_sha256=live_sha,
            )

    def complete(self, envelope: Nano3FixtureK230AcquisitionEnvelope) -> None:
        with self._thread_lock:
            snapshot, previous_raw = self._load_state()
            if snapshot.status != "acquired" or not self._lock_path.is_file():
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal cannot complete outside acquired state"
                )
            if type(envelope) is not Nano3FixtureK230AcquisitionEnvelope:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal requires an exact response envelope"
                )
            if type(envelope.signature) is not bytes or len(envelope.signature) != 64:
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal response signature must be exactly 64 bytes"
                )
            if (
                envelope.response.response_id != snapshot.response_id
                or envelope.response.ticket_sha256 != snapshot.ticket_sha256
                or hashlib.sha256(envelope.response.first_usb_record_bytes).hexdigest()
                != snapshot.first_usb_record_sha256
                or hashlib.sha256(envelope.response.first_usb_signature).hexdigest()
                != snapshot.first_usb_signature_sha256
                or hashlib.sha256(envelope.response.live_fingerprint_bytes).hexdigest()
                != snapshot.live_fingerprint_sha256
            ):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal response differs from its acquired transaction"
                )
            if (
                not 0
                < len(envelope.record_bytes)
                <= NANO3_FIXTURE_K230_ACQUISITION_MAX_RESPONSE_BYTES
            ):
                raise Nano3FixtureK230AcquisitionJournalError(
                    "acquisition journal response exceeds its fixed byte bound"
                )
            response_sha = self._store_object(
                envelope.record_bytes,
                "acquisition journal response record",
            )
            signature_sha = self._store_object(
                envelope.signature,
                "acquisition journal response signature",
            )
            self._write_state(
                previous_raw,
                status="completed",
                ticket_sha256=snapshot.ticket_sha256,
                ticket_signature_sha256=snapshot.ticket_signature_sha256,
                response_id=snapshot.response_id,
                first_usb_record_sha256=snapshot.first_usb_record_sha256,
                first_usb_signature_sha256=snapshot.first_usb_signature_sha256,
                live_fingerprint_sha256=snapshot.live_fingerprint_sha256,
                response_record_sha256=response_sha,
                response_signature_sha256=signature_sha,
            )
            try:
                self._lock_path.unlink()
                _fsync_directory(self._root)
            except OSError as exc:
                raise Nano3FixtureK230AcquisitionJournalError(
                    f"acquisition journal completion lock release failed closed: {exc}"
                ) from exc


__all__ = [
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_SCHEMA",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATE_FILE",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_OBJECTS_DIRECTORY",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_LOCK_FILE",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_STATE_BYTES",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_MAX_OBJECT_BYTES",
    "NANO3_FIXTURE_K230_ACQUISITION_JOURNAL_STATUSES",
    "Nano3FixtureK230AcquisitionJournalError",
    "Nano3FixtureK230AcquisitionJournalSnapshot",
    "Nano3FixtureK230AcquisitionJournalCompleted",
    "canonical_nano3_fixture_k230_acquisition_journal_snapshot_bytes",
    "provision_nano3_fixture_k230_acquisition_journal",
    "Nano3FixtureK230AcquisitionJournal",
]
