# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Crash-stop local journal for external authority audit acknowledgements.

An exact authority-signed event is made durable before transport.  Only an
exact sink-signed acknowledgement may advance the local audit head.  A pending
event is never discarded or refreshed implicitly: recovery must replay it to
an idempotent sink or obtain a separately authenticated absence proof.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
from dataclasses import dataclass, field, replace
from pathlib import Path

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_audit_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256,
    Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement,
    Nano3FixtureK230MonotonicAuthorityAuditEvent,
    Nano3FixtureK230MonotonicAuthorityAuditProfile,
    Nano3FixtureK230MonotonicAuthorityAuditProtocolError,
    canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes,
    nano3_fixture_k230_monotonic_authority_audit_ack_sha256,
    validate_nano3_fixture_k230_monotonic_authority_audit_profile,
    verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement,
    verify_nano3_fixture_k230_monotonic_authority_audit_event,
    verify_stored_nano3_fixture_k230_monotonic_authority_audit_event,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-audit-journal.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_STATE_FILE = "state.json"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_OBJECTS_DIRECTORY = "objects"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_STATE_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_OBJECT_BYTES = 64 * 1024

_ZERO = NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_ZERO_SHA256
_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230MonotonicAuthorityAuditJournalError(RuntimeError):
    """The local external-audit journal failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot:
    schema: str
    authority_id: str
    journal_generation_id: str
    audit_sink_id: str
    audit_sink_key_id: str
    revision: int
    phase: str
    committed_sequence: int
    committed_ack_sha256: str
    last_event_envelope_object_sha256: str | None
    last_ack_envelope_object_sha256: str | None
    pending_event_envelope_object_sha256: str | None
    predecessor_state_sha256: str
    durable_external_audit_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _canonical(value: object) -> bytes:
    try:
        raw = (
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
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            f"authority audit journal canonicalization failed: {exc}"
        ) from exc
    if not 0 < len(raw) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_STATE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal state exceeds its byte bound"
        )
    return raw


def _sha256(value: object, context: str, *, zero_allowed: bool = False) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (not zero_allowed and value == _ZERO)
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            f"{context} must be a lowercase SHA-256"
        )
    return value


def _mapping(snapshot: Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot) -> dict[str, object]:
    return {
        "schema": snapshot.schema,
        "authority_id": snapshot.authority_id,
        "journal_generation_id": snapshot.journal_generation_id,
        "audit_sink_id": snapshot.audit_sink_id,
        "audit_sink_key_id": snapshot.audit_sink_key_id,
        "revision": snapshot.revision,
        "phase": snapshot.phase,
        "committed_sequence": snapshot.committed_sequence,
        "committed_ack_sha256": snapshot.committed_ack_sha256,
        "last_event_envelope_object_sha256": snapshot.last_event_envelope_object_sha256,
        "last_ack_envelope_object_sha256": snapshot.last_ack_envelope_object_sha256,
        "pending_event_envelope_object_sha256": snapshot.pending_event_envelope_object_sha256,
        "predecessor_state_sha256": snapshot.predecessor_state_sha256,
        "claims": {
            "durable_external_audit_proven": False,
            "authorizes_device_contact": False,
            "authorizes_mutation": False,
        },
    }


def _snapshot(
    value: object,
    *,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
) -> Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot:
    expected = {
        "schema",
        "authority_id",
        "journal_generation_id",
        "audit_sink_id",
        "audit_sink_key_id",
        "revision",
        "phase",
        "committed_sequence",
        "committed_ack_sha256",
        "last_event_envelope_object_sha256",
        "last_ack_envelope_object_sha256",
        "pending_event_envelope_object_sha256",
        "predecessor_state_sha256",
        "claims",
    }
    if type(value) is not dict or set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal state fields differ"
        )
    claims = value["claims"]
    if claims != {
        "durable_external_audit_proven": False,
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
    }:
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal contains runtime claims"
        )
    if (
        value["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_SCHEMA
        or value["authority_id"] != profile.authority_profile.authority_id
        or value["journal_generation_id"] != profile.journal_generation_id
        or value["audit_sink_id"] != profile.audit_sink_id
        or value["audit_sink_key_id"] != profile.audit_sink_key_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal identity differs"
        )
    revision = value["revision"]
    sequence = value["committed_sequence"]
    if (
        type(revision) is not int
        or type(sequence) is not int
        or not 0 <= revision <= _MAX_INTEGER
        or not 0 <= sequence <= _MAX_INTEGER
    ):
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal counters are invalid"
        )
    phase = value["phase"]
    if type(phase) is not str or phase not in {"empty", "pending", "committed"}:
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal phase differs"
        )
    committed_ack = _sha256(
        value["committed_ack_sha256"],
        "authority audit committed acknowledgement",
        zero_allowed=True,
    )
    predecessor = _sha256(
        value["predecessor_state_sha256"],
        "authority audit predecessor state",
        zero_allowed=True,
    )
    nullable_names = (
        "last_event_envelope_object_sha256",
        "last_ack_envelope_object_sha256",
        "pending_event_envelope_object_sha256",
    )
    nullable: dict[str, str | None] = {}
    for name in nullable_names:
        raw = value[name]
        nullable[name] = None if raw is None else _sha256(raw, f"authority audit {name}")
    if revision == 0:
        if (
            phase != "empty"
            or sequence != 0
            or committed_ack != _ZERO
            or predecessor != _ZERO
            or any(nullable.values())
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit journal origin differs"
            )
    else:
        if phase == "empty" or predecessor == _ZERO:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit journal non-origin state is invalid"
            )
        if sequence == 0:
            if committed_ack != _ZERO or any(
                nullable[name]
                for name in (
                    "last_event_envelope_object_sha256",
                    "last_ack_envelope_object_sha256",
                )
            ):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit origin head differs"
                )
        elif committed_ack == _ZERO or not all(
            nullable[name]
            for name in (
                "last_event_envelope_object_sha256",
                "last_ack_envelope_object_sha256",
            )
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit committed head is incomplete"
            )
        if (phase == "pending") != (nullable["pending_event_envelope_object_sha256"] is not None):
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit pending object differs from phase"
            )
    return Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_SCHEMA,
        authority_id=profile.authority_profile.authority_id,
        journal_generation_id=profile.journal_generation_id,
        audit_sink_id=profile.audit_sink_id,
        audit_sink_key_id=profile.audit_sink_key_id,
        revision=revision,
        phase=phase,
        committed_sequence=sequence,
        committed_ack_sha256=committed_ack,
        last_event_envelope_object_sha256=nullable["last_event_envelope_object_sha256"],
        last_ack_envelope_object_sha256=nullable["last_ack_envelope_object_sha256"],
        pending_event_envelope_object_sha256=nullable["pending_event_envelope_object_sha256"],
        predecessor_state_sha256=predecessor,
    )


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _regular_directory(path: Path, context: str) -> None:
    if path.is_symlink() or not path.is_dir():
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            f"{context} must be a real directory"
        )


def provision_nano3_fixture_k230_monotonic_authority_audit_journal(
    *,
    root: Path,
    profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
) -> None:
    profile = validate_nano3_fixture_k230_monotonic_authority_audit_profile(profile)
    if not isinstance(root, Path) or not root.is_absolute():
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal root must be an absolute Path"
        )
    if root.exists() or root.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            "authority audit journal root already exists"
        )
    try:
        root.mkdir(mode=0o700, parents=False)
        objects = root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_OBJECTS_DIRECTORY
        objects.mkdir(mode=0o700)
        origin = Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot(
            schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_SCHEMA,
            authority_id=profile.authority_profile.authority_id,
            journal_generation_id=profile.journal_generation_id,
            audit_sink_id=profile.audit_sink_id,
            audit_sink_key_id=profile.audit_sink_key_id,
            revision=0,
            phase="empty",
            committed_sequence=0,
            committed_ack_sha256=_ZERO,
            last_event_envelope_object_sha256=None,
            last_ack_envelope_object_sha256=None,
            pending_event_envelope_object_sha256=None,
            predecessor_state_sha256=_ZERO,
        )
        raw = _canonical(_mapping(origin))
        state = root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_STATE_FILE
        descriptor = os.open(
            state,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
        try:
            offset = 0
            while offset < len(raw):
                written = os.write(descriptor, raw[offset:])
                if written <= 0:
                    raise OSError("authority audit origin write made no progress")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        _fsync_directory(objects)
        _fsync_directory(root)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
            f"authority audit journal provisioning failed closed: {exc}"
        ) from exc


class Nano3FixtureK230MonotonicAuthorityAuditJournal:
    """Content-addressed pending/ack journal for one exact audit trust profile."""

    def __init__(
        self,
        *,
        root: Path,
        profile: Nano3FixtureK230MonotonicAuthorityAuditProfile,
    ):
        self.profile = validate_nano3_fixture_k230_monotonic_authority_audit_profile(profile)
        if not isinstance(root, Path) or not root.is_absolute():
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit journal root must be an absolute Path"
            )
        self._root = root
        self._objects = (
            root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_OBJECTS_DIRECTORY
        )
        self._state = root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_STATE_FILE
        _regular_directory(self._root, "authority audit journal root")
        _regular_directory(self._objects, "authority audit journal object store")
        self._lock = threading.RLock()
        self._load_state()

    @property
    def root(self) -> Path:
        return self._root

    def _read_file(self, path: Path, *, maximum: int, context: str) -> bytes:
        if path.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"{context} must not be a symlink"
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"{context} cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or not 0 < metadata.st_size <= maximum
            ):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"{context} metadata is invalid"
                )
            chunks: list[bytes] = []
            remaining = metadata.st_size
            while remaining:
                chunk = os.read(descriptor, min(remaining, 64 * 1024))
                if not chunk:
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        f"{context} is truncated"
                    )
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"{context} changed while reading"
                )
            return b"".join(chunks)
        finally:
            os.close(descriptor)

    def read_object(self, digest: str) -> bytes:
        digest = _sha256(digest, "authority audit object")
        path = self._objects / digest
        raw = self._read_file(
            path,
            maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_OBJECT_BYTES,
            context="authority audit object",
        )
        if hashlib.sha256(raw).hexdigest() != digest:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit object differs from its name"
            )
        return raw

    def _store_object(self, raw: bytes, context: str) -> str:
        if type(raw) is not bytes or not 0 < len(raw) <= (
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_OBJECT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"{context} bytes are invalid or oversized"
            )
        digest = hashlib.sha256(raw).hexdigest()
        path = self._objects / digest
        try:
            descriptor = os.open(
                path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            )
        except FileExistsError:
            if self.read_object(digest) != raw:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"{context} existing object differs"
                )
            return digest
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"{context} object creation failed: {exc}"
            ) from exc
        try:
            offset = 0
            while offset < len(raw):
                written = os.write(descriptor, raw[offset:])
                if written <= 0:
                    raise OSError(f"{context} object write made no progress")
                offset += written
            os.fsync(descriptor)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"{context} object persistence failed: {exc}"
            ) from exc
        finally:
            os.close(descriptor)
        _fsync_directory(self._objects)
        return digest

    def _load_state(self) -> tuple[Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot, bytes]:
        raw = self._read_file(
            self._state,
            maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_STATE_BYTES,
            context="authority audit journal state",
        )
        try:
            value = json.loads(raw.decode("ascii"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"authority audit journal state is unreadable: {exc}"
            ) from exc
        if _canonical(value) != raw:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit journal state is not canonical JSON"
            )
        snapshot = _snapshot(value, profile=self.profile)
        cursor = snapshot
        while cursor.revision > 0:
            predecessor_raw = self.read_object(cursor.predecessor_state_sha256)
            try:
                predecessor_value = json.loads(predecessor_raw.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"authority audit predecessor is unreadable: {exc}"
                ) from exc
            if _canonical(predecessor_value) != predecessor_raw:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit predecessor is not canonical"
                )
            predecessor = _snapshot(predecessor_value, profile=self.profile)
            if predecessor.revision != cursor.revision - 1:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit predecessor revision is not adjacent"
                )
            if cursor.phase == "pending":
                if (
                    predecessor.phase not in {"empty", "committed"}
                    or cursor.committed_sequence != predecessor.committed_sequence
                    or cursor.committed_ack_sha256 != predecessor.committed_ack_sha256
                    or cursor.last_event_envelope_object_sha256
                    != predecessor.last_event_envelope_object_sha256
                    or cursor.last_ack_envelope_object_sha256
                    != predecessor.last_ack_envelope_object_sha256
                ):
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        "authority audit pending state differs from its predecessor"
                    )
            elif cursor.phase == "committed":
                if (
                    predecessor.phase != "pending"
                    or cursor.committed_sequence != predecessor.committed_sequence + 1
                    or cursor.last_event_envelope_object_sha256
                    != predecessor.pending_event_envelope_object_sha256
                ):
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        "authority audit committed state differs from its pending predecessor"
                    )
            else:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit history contains a non-origin empty state"
                )
            if cursor.phase == "pending":
                event_envelope = self.read_object(cursor.pending_event_envelope_object_sha256)
                try:
                    event = verify_stored_nano3_fixture_k230_monotonic_authority_audit_event(
                        envelope_bytes=event_envelope,
                        profile=self.profile,
                        verification_time_utc=_MAX_INTEGER,
                    )
                except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        f"authority audit historical pending event failed verification: {exc}"
                    ) from exc
                if (
                    event.sequence != cursor.committed_sequence + 1
                    or event.predecessor_ack_sha256 != cursor.committed_ack_sha256
                ):
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        "authority audit historical pending event differs from its head"
                    )
            else:
                event_envelope = self.read_object(cursor.last_event_envelope_object_sha256)
                ack_envelope = self.read_object(cursor.last_ack_envelope_object_sha256)
                try:
                    event = verify_stored_nano3_fixture_k230_monotonic_authority_audit_event(
                        envelope_bytes=event_envelope,
                        profile=self.profile,
                        verification_time_utc=_MAX_INTEGER,
                    )
                    acknowledgement = (
                        verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
                            event=event,
                            acknowledgement_envelope_bytes=ack_envelope,
                            profile=self.profile,
                            verification_time_utc=_MAX_INTEGER,
                        )
                    )
                except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        f"authority audit historical committed head failed verification: {exc}"
                    ) from exc
                if (
                    acknowledgement.sequence != cursor.committed_sequence
                    or nano3_fixture_k230_monotonic_authority_audit_ack_sha256(acknowledgement)
                    != cursor.committed_ack_sha256
                ):
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        "authority audit historical committed head differs from its objects"
                    )
            cursor = predecessor
        if cursor.phase != "empty" or cursor.predecessor_state_sha256 != _ZERO:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit history does not end at its origin"
            )
        return snapshot, raw

    def _write_state(
        self,
        *,
        previous_raw: bytes,
        snapshot: Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot,
    ) -> None:
        predecessor = self._store_object(previous_raw, "authority audit predecessor state")
        snapshot = replace(snapshot, predecessor_state_sha256=predecessor)
        raw = _canonical(_mapping(snapshot))
        _snapshot(json.loads(raw.decode("ascii")), profile=self.profile)
        descriptor = -1
        temporary: Path | None = None
        try:
            descriptor, name = tempfile.mkstemp(prefix=".audit-state-", dir=self._root)
            temporary = Path(name)
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.close(descriptor)
            descriptor = -1
            os.chmod(temporary, 0o600)
            os.replace(temporary, self._state)
            temporary = None
            _fsync_directory(self._root)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"authority audit journal state update failed closed: {exc}"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary is not None:
                try:
                    temporary.unlink()
                except FileNotFoundError:
                    pass

    @property
    def snapshot(self) -> Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot:
        with self._lock:
            return self._load_state()[0]

    def prepare(
        self,
        event: Nano3FixtureK230MonotonicAuthorityAuditEvent,
        *,
        verification_time_utc: int,
    ) -> None:
        if type(event) is not Nano3FixtureK230MonotonicAuthorityAuditEvent:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "exact authority audit event is required"
            )
        envelope = canonical_nano3_fixture_k230_monotonic_authority_audit_event_envelope_bytes(
            event
        )
        try:
            verified = verify_nano3_fixture_k230_monotonic_authority_audit_event(
                envelope_bytes=envelope,
                profile=self.profile,
                verification_time_utc=verification_time_utc,
            )
        except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                f"authority audit event failed verification: {exc}"
            ) from exc
        if verified != event:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit event differs from its verified bytes"
            )
        with self._lock:
            snapshot, raw = self._load_state()
            if snapshot.phase == "pending":
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit journal already has a pending event"
                )
            if (
                event.sequence != snapshot.committed_sequence + 1
                or event.predecessor_ack_sha256 != snapshot.committed_ack_sha256
            ):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit event is not adjacent to the committed head"
                )
            event_object = self._store_object(envelope, "authority audit pending event")
            pending = replace(
                snapshot,
                revision=snapshot.revision + 1,
                phase="pending",
                pending_event_envelope_object_sha256=event_object,
                predecessor_state_sha256=_ZERO,
            )
            self._write_state(previous_raw=raw, snapshot=pending)
            loaded = self.pending_event(verification_time_utc=verification_time_utc)
            if loaded != event:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit pending event changed during persistence"
                )

    def pending_event(
        self,
        *,
        verification_time_utc: int,
    ) -> Nano3FixtureK230MonotonicAuthorityAuditEvent | None:
        with self._lock:
            snapshot, _raw = self._load_state()
            if snapshot.phase != "pending":
                return None
            envelope = self.read_object(snapshot.pending_event_envelope_object_sha256)
            try:
                event = verify_stored_nano3_fixture_k230_monotonic_authority_audit_event(
                    envelope_bytes=envelope,
                    profile=self.profile,
                    verification_time_utc=verification_time_utc,
                )
            except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"authority audit pending event failed verification: {exc}"
                ) from exc
            if (
                event.sequence != snapshot.committed_sequence + 1
                or event.predecessor_ack_sha256 != snapshot.committed_ack_sha256
            ):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit pending event differs from committed head"
                )
            return event

    def pending_event_envelope_bytes(self) -> bytes | None:
        with self._lock:
            snapshot, _raw = self._load_state()
            if snapshot.phase != "pending":
                return None
            return self.read_object(snapshot.pending_event_envelope_object_sha256)

    def commit_pending(
        self,
        *,
        acknowledgement_envelope_bytes: bytes,
        verification_time_utc: int,
    ) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement:
        with self._lock:
            snapshot, raw = self._load_state()
            if snapshot.phase != "pending":
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit journal has no pending event"
                )
            event = self.pending_event(verification_time_utc=verification_time_utc)
            if event is None:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit pending event is absent"
                )
            try:
                acknowledgement = (
                    verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
                        event=event,
                        acknowledgement_envelope_bytes=acknowledgement_envelope_bytes,
                        profile=self.profile,
                        verification_time_utc=verification_time_utc,
                    )
                )
            except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"authority audit acknowledgement failed verification: {exc}"
                ) from exc
            ack_object = self._store_object(
                acknowledgement.envelope_bytes,
                "authority audit acknowledgement",
            )
            committed = replace(
                snapshot,
                revision=snapshot.revision + 1,
                phase="committed",
                committed_sequence=event.sequence,
                committed_ack_sha256=nano3_fixture_k230_monotonic_authority_audit_ack_sha256(
                    acknowledgement
                ),
                last_event_envelope_object_sha256=(snapshot.pending_event_envelope_object_sha256),
                last_ack_envelope_object_sha256=ack_object,
                pending_event_envelope_object_sha256=None,
                predecessor_state_sha256=_ZERO,
            )
            self._write_state(previous_raw=raw, snapshot=committed)
            checked = self.last_acknowledgement(verification_time_utc=verification_time_utc)
            if checked != acknowledgement:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit acknowledgement changed during persistence"
                )
            return checked

    def last_acknowledgement(
        self,
        *,
        verification_time_utc: int,
    ) -> Nano3FixtureK230MonotonicAuthorityAuditAcknowledgement | None:
        with self._lock:
            snapshot, _raw = self._load_state()
            if snapshot.committed_sequence == 0:
                return None
            event_envelope = self.read_object(snapshot.last_event_envelope_object_sha256)
            ack_envelope = self.read_object(snapshot.last_ack_envelope_object_sha256)
            try:
                event = verify_stored_nano3_fixture_k230_monotonic_authority_audit_event(
                    envelope_bytes=event_envelope,
                    profile=self.profile,
                    verification_time_utc=verification_time_utc,
                )
                acknowledgement = (
                    verify_nano3_fixture_k230_monotonic_authority_audit_acknowledgement(
                        event=event,
                        acknowledgement_envelope_bytes=ack_envelope,
                        profile=self.profile,
                        verification_time_utc=verification_time_utc,
                    )
                )
            except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    f"authority audit committed head failed verification: {exc}"
                ) from exc
            if (
                acknowledgement.sequence != snapshot.committed_sequence
                or nano3_fixture_k230_monotonic_authority_audit_ack_sha256(acknowledgement)
                != snapshot.committed_ack_sha256
            ):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit committed head differs from its objects"
                )
            return acknowledgement

    def committed_events(
        self,
        *,
        verification_time_utc: int,
    ) -> tuple[Nano3FixtureK230MonotonicAuthorityAuditEvent, ...]:
        """Return the verified committed event chain in sequence order."""

        with self._lock:
            snapshot, _raw = self._load_state()
            events: list[Nano3FixtureK230MonotonicAuthorityAuditEvent] = []
            cursor = snapshot
            while cursor.revision > 0:
                predecessor_raw = self.read_object(cursor.predecessor_state_sha256)
                try:
                    predecessor_value = json.loads(predecessor_raw.decode("ascii"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                        f"authority audit predecessor is unreadable: {exc}"
                    ) from exc
                predecessor = _snapshot(predecessor_value, profile=self.profile)
                if cursor.phase == "committed":
                    envelope = self.read_object(cursor.last_event_envelope_object_sha256)
                    try:
                        event = verify_stored_nano3_fixture_k230_monotonic_authority_audit_event(
                            envelope_bytes=envelope,
                            profile=self.profile,
                            verification_time_utc=verification_time_utc,
                        )
                    except Nano3FixtureK230MonotonicAuthorityAuditProtocolError as exc:
                        raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                            f"authority audit committed event failed verification: {exc}"
                        ) from exc
                    events.append(event)
                cursor = predecessor
            events.reverse()
            if tuple(event.sequence for event in events) != tuple(
                range(1, snapshot.committed_sequence + 1)
            ):
                raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                    "authority audit committed event sequence is not complete"
                )
            return tuple(events)

    def contains_committed_event(
        self,
        *,
        event_type: str,
        transition_record_sha256: str,
        verification_time_utc: int,
    ) -> bool:
        """Find one exact transition stage only in the verified committed chain."""

        if event_type not in self.profile.required_events:
            raise Nano3FixtureK230MonotonicAuthorityAuditJournalError(
                "authority audit event type is not required"
            )
        transition = _sha256(transition_record_sha256, "authority audit transition")
        return any(
            event.event_type == event_type and event.transition_record_sha256 == transition
            for event in self.committed_events(verification_time_utc=verification_time_utc)
        )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_STATE_FILE",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_OBJECTS_DIRECTORY",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_STATE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_AUDIT_JOURNAL_MAX_OBJECT_BYTES",
    "Nano3FixtureK230MonotonicAuthorityAuditJournalError",
    "Nano3FixtureK230MonotonicAuthorityAuditJournalSnapshot",
    "provision_nano3_fixture_k230_monotonic_authority_audit_journal",
    "Nano3FixtureK230MonotonicAuthorityAuditJournal",
]
