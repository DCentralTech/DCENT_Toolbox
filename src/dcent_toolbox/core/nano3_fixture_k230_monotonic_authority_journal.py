# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Crash-durable prepared/committed journal for the monotonic authority.

An advance is persisted as a fully signed prepared transition before an
external counter may move.  Only that exact transition can then become the
committed checkpoint.  The content-addressed filesystem journal detects torn
writes and object/history tamper; an external non-resettable counter remains
mandatory to detect whole-journal rollback.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import threading
from dataclasses import dataclass, field, fields, replace
from pathlib import Path
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    Nano3FixtureK230ControllerDeploymentEnvelope,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES,
    Nano3FixtureK230MonotonicCheckpointEnvelope,
    Nano3FixtureK230MonotonicProtocolError,
    parse_nano3_fixture_k230_monotonic_request,
    parse_nano3_fixture_k230_monotonic_response,
    verify_nano3_fixture_k230_monotonic_checkpoint,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-journal.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE = "state.json"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_OBJECTS_DIRECTORY = "objects"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_STATE_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_OBJECT_BYTES = 64 * 1024

_ZERO_SHA256 = "0" * 64
_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF


class Nano3FixtureK230MonotonicAuthorityJournalError(RuntimeError):
    """The authority journal failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityJournalSnapshot:
    schema: str
    deployment_profile_sha256: str
    journal_generation_id: str
    revision: int
    phase: str
    predecessor_state_sha256: str
    committed_counter: int
    committed_checkpoint_record_sha256: str | None
    committed_checkpoint_signature_sha256: str | None
    last_request_record_sha256: str | None
    last_request_signature_sha256: str | None
    last_response_record_sha256: str | None
    last_response_signature_sha256: str | None
    pending_request_record_sha256: str | None
    pending_request_signature_sha256: str | None
    pending_checkpoint_record_sha256: str | None
    pending_checkpoint_signature_sha256: str | None
    pending_response_record_sha256: str | None
    pending_response_signature_sha256: str | None
    rollback_protected_state_proven: bool = field(default=False, init=False)
    durable_append_proven: bool = field(default=False, init=False)
    process_exclusive_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityJournalTransition:
    request_bytes: bytes
    request_signature: bytes
    checkpoint: Nano3FixtureK230MonotonicCheckpointEnvelope
    response_bytes: bytes
    response_signature: bytes
    rollback_protected_state_proven: bool = field(default=False, init=False)
    hardware_counter_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


_STATE_FIELDS = frozenset(
    item.name for item in fields(Nano3FixtureK230MonotonicAuthorityJournalSnapshot)
)
_SERIALIZED_FIELDS = _STATE_FIELDS - {
    "rollback_protected_state_proven",
    "durable_append_proven",
    "process_exclusive_proven",
    "authorizes_device_contact",
    "authorizes_mutation",
}
_COMMITTED_FIELDS = (
    "committed_checkpoint_record_sha256",
    "committed_checkpoint_signature_sha256",
    "last_request_record_sha256",
    "last_request_signature_sha256",
    "last_response_record_sha256",
    "last_response_signature_sha256",
)
_PENDING_FIELDS = (
    "pending_request_record_sha256",
    "pending_request_signature_sha256",
    "pending_checkpoint_record_sha256",
    "pending_checkpoint_signature_sha256",
    "pending_response_record_sha256",
    "pending_response_signature_sha256",
)


def _canonical(value: Mapping[str, object]) -> bytes:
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
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"authority journal canonicalization failed: {exc}"
        ) from exc
    if len(raw) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_STATE_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "authority journal state exceeds its fixed byte bound"
        )
    return raw


def _sha256(value: object, context: str, *, allow_zero: bool = False) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (not allow_zero and value == _ZERO_SHA256)
    ):
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"{context} must be a lowercase{' possibly zero' if allow_zero else ' nonzero'} SHA-256"
        )
    return value


def _optional_sha256(value: object, context: str) -> str | None:
    if value is None:
        return None
    return _sha256(value, context)


def _integer(value: object, context: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_COUNTER:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"{context} must be a bounded nonnegative integer"
        )
    return value


def _state_mapping(
    snapshot: Nano3FixtureK230MonotonicAuthorityJournalSnapshot,
) -> dict[str, object]:
    return {
        item.name: getattr(snapshot, item.name)
        for item in fields(Nano3FixtureK230MonotonicAuthorityJournalSnapshot)
        if item.name in _SERIALIZED_FIELDS
    }


def _validate_snapshot(
    value: Mapping[str, object],
    *,
    deployment_profile_sha256: str,
    journal_generation_id: str,
) -> Nano3FixtureK230MonotonicAuthorityJournalSnapshot:
    if type(value) is not dict or set(value) != _SERIALIZED_FIELDS:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "authority journal state has unknown or missing fields"
        )
    snapshot = Nano3FixtureK230MonotonicAuthorityJournalSnapshot(**value)
    if snapshot.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityJournalError("authority journal schema mismatch")
    if snapshot.deployment_profile_sha256 != deployment_profile_sha256:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "authority journal deployment identity mismatch"
        )
    if snapshot.journal_generation_id != journal_generation_id:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "authority journal generation mismatch"
        )
    revision = _integer(snapshot.revision, "authority journal revision")
    counter = _integer(snapshot.committed_counter, "authority journal committed counter")
    _sha256(snapshot.predecessor_state_sha256, "authority journal predecessor", allow_zero=True)
    for name in _COMMITTED_FIELDS + _PENDING_FIELDS:
        _optional_sha256(getattr(snapshot, name), f"authority journal {name}")
    committed_values = tuple(getattr(snapshot, name) for name in _COMMITTED_FIELDS)
    pending_values = tuple(getattr(snapshot, name) for name in _PENDING_FIELDS)
    if snapshot.phase == "empty":
        if (
            revision != 0
            or counter != 0
            or snapshot.predecessor_state_sha256 != _ZERO_SHA256
            or any(item is not None for item in committed_values + pending_values)
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority empty journal state is inconsistent"
            )
    elif snapshot.phase == "prepared":
        if revision == 0 or any(item is None for item in pending_values):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority prepared journal state is incomplete"
            )
        if (counter == 0) != all(item is None for item in committed_values):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority prepared committed-state projection is inconsistent"
            )
        if counter > 0 and any(item is None for item in committed_values):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority prepared state lacks its committed checkpoint history"
            )
    elif snapshot.phase == "committed":
        if (
            revision == 0
            or counter == 0
            or any(item is None for item in committed_values)
            or any(item is not None for item in pending_values)
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority committed journal state is inconsistent"
            )
    else:
        raise Nano3FixtureK230MonotonicAuthorityJournalError("authority journal phase is invalid")
    if any(getattr(snapshot, name) for name in _STATE_FIELDS - _SERIALIZED_FIELDS):
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "authority journal snapshot contains runtime proof or authority claims"
        )
    return snapshot


def _private_directory(path: Path, context: str) -> Path:
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"{context} must be an absolute private non-symlink directory"
        )
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"{context} must not be accessible by group or other users"
        )
    return path


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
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
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"{context} changed length while reading"
        )
    return b"".join(chunks)


def provision_nano3_fixture_k230_monotonic_authority_journal(
    *,
    root: str | Path,
    deployment_profile_sha256: str,
    journal_generation_id: str,
) -> Path:
    """Provision one empty authority journal; counter provisioning is external."""

    root_path = Path(root)
    if not root_path.is_absolute() or root_path.exists():
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "new authority journal root must be an absolute nonexistent path"
        )
    deployment_sha = _sha256(deployment_profile_sha256, "authority deployment profile")
    if type(journal_generation_id) is not str or not journal_generation_id:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            "authority journal generation is required"
        )
    snapshot = Nano3FixtureK230MonotonicAuthorityJournalSnapshot(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_SCHEMA,
        deployment_profile_sha256=deployment_sha,
        journal_generation_id=journal_generation_id,
        revision=0,
        phase="empty",
        predecessor_state_sha256=_ZERO_SHA256,
        committed_counter=0,
        committed_checkpoint_record_sha256=None,
        committed_checkpoint_signature_sha256=None,
        last_request_record_sha256=None,
        last_request_signature_sha256=None,
        last_response_record_sha256=None,
        last_response_signature_sha256=None,
        pending_request_record_sha256=None,
        pending_request_signature_sha256=None,
        pending_checkpoint_record_sha256=None,
        pending_checkpoint_signature_sha256=None,
        pending_response_record_sha256=None,
        pending_response_signature_sha256=None,
    )
    try:
        root_path.mkdir(mode=0o700, parents=False)
        objects = root_path / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_OBJECTS_DIRECTORY
        objects.mkdir(mode=0o700)
        state_path = root_path / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE
        descriptor = os.open(state_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(_canonical(_state_mapping(snapshot)))
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
        _fsync_directory(objects)
        _fsync_directory(root_path)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityJournalError(
            f"authority journal provisioning failed closed: {exc}"
        ) from exc
    return root_path


class Nano3FixtureK230MonotonicAuthorityJournal:
    """Content-addressed prepared/committed transition journal."""

    def __init__(
        self,
        root: str | Path,
        *,
        deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    ):
        if type(deployment) is not Nano3FixtureK230ControllerDeploymentEnvelope:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "exact controller deployment envelope is required"
            )
        self._root = _private_directory(Path(root), "authority journal root")
        self._objects = _private_directory(
            self._root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_OBJECTS_DIRECTORY,
            "authority journal objects directory",
        )
        self._state_path = self._root / NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE
        self._deployment = deployment
        self.deployment_profile_sha256 = hashlib.sha256(deployment.record_bytes).hexdigest()
        self.journal_generation_id = deployment.profile.journal_generation_id
        self._lock = threading.Lock()
        self._load_state()

    def read_object(self, digest: str) -> bytes:
        object_sha = _sha256(digest, "authority journal object")
        path = self._objects / object_sha
        if path.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal object must not be a symlink"
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"authority journal object cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or not 1
                <= metadata.st_size
                <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_OBJECT_BYTES
            ):
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal object metadata is invalid"
                )
            value = _read_exact_descriptor(
                descriptor,
                expected_size=metadata.st_size,
                maximum_size=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_OBJECT_BYTES,
                context="authority journal object",
            )
        finally:
            os.close(descriptor)
        if hashlib.sha256(value).hexdigest() != object_sha:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal object differs from its content address"
            )
        return value

    def _store_object(self, value: bytes, context: str) -> str:
        if type(value) is not bytes or not (
            0 < len(value) <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_OBJECT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"{context} must be bounded immutable bytes"
            )
        digest = hashlib.sha256(value).hexdigest()
        destination = self._objects / digest
        if destination.exists():
            if self.read_object(digest) != value:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    f"{context} content address collision"
                )
            return digest
        try:
            descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(descriptor, "wb", closefd=False) as handle:
                    handle.write(value)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                os.close(descriptor)
            _fsync_directory(self._objects)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"{context} persistence failed closed: {exc}"
            ) from exc
        return digest

    def _transition(
        self,
        snapshot: Nano3FixtureK230MonotonicAuthorityJournalSnapshot,
        *,
        pending: bool,
    ) -> Nano3FixtureK230MonotonicAuthorityJournalTransition:
        prefix = "pending" if pending else "last"
        request_sha = getattr(snapshot, f"{prefix}_request_record_sha256")
        request_signature_sha = getattr(snapshot, f"{prefix}_request_signature_sha256")
        response_sha = getattr(snapshot, f"{prefix}_response_record_sha256")
        response_signature_sha = getattr(snapshot, f"{prefix}_response_signature_sha256")
        if pending:
            checkpoint_sha = snapshot.pending_checkpoint_record_sha256
            checkpoint_signature_sha = snapshot.pending_checkpoint_signature_sha256
        else:
            checkpoint_sha = snapshot.committed_checkpoint_record_sha256
            checkpoint_signature_sha = snapshot.committed_checkpoint_signature_sha256
        if any(
            item is None
            for item in (
                request_sha,
                request_signature_sha,
                checkpoint_sha,
                checkpoint_signature_sha,
                response_sha,
                response_signature_sha,
            )
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal transition objects are incomplete"
            )
        request_bytes = self.read_object(request_sha)
        request_signature = self.read_object(request_signature_sha)
        checkpoint_bytes = self.read_object(checkpoint_sha)
        checkpoint_signature = self.read_object(checkpoint_signature_sha)
        response_bytes = self.read_object(response_sha)
        response_signature = self.read_object(response_signature_sha)
        if len(request_bytes) > NANO3_FIXTURE_K230_MONOTONIC_MAX_REQUEST_BYTES:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal request exceeds its protocol bound"
            )
        if len(checkpoint_bytes) > NANO3_FIXTURE_K230_MONOTONIC_MAX_CHECKPOINT_BYTES:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal checkpoint exceeds its protocol bound"
            )
        if len(response_bytes) > NANO3_FIXTURE_K230_MONOTONIC_MAX_RESPONSE_BYTES:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal response exceeds its protocol bound"
            )
        if (
            len(request_signature) != 64
            or len(checkpoint_signature) != 64
            or len(response_signature) != 64
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal transition signature length is invalid"
            )
        try:
            request = parse_nano3_fixture_k230_monotonic_request(request_bytes)
            response = parse_nano3_fixture_k230_monotonic_response(response_bytes)
            checkpoint = verify_nano3_fixture_k230_monotonic_checkpoint(
                record_bytes=checkpoint_bytes,
                signature=checkpoint_signature,
                deployment=self._deployment,
            )
            authority = self._deployment.profile.monotonic_authority
            Ed25519PublicKey.from_public_bytes(authority.controller_public_key).verify(
                request_signature, request_bytes
            )
            Ed25519PublicKey.from_public_bytes(authority.authority_public_key).verify(
                response_signature, response_bytes
            )
        except (Nano3FixtureK230MonotonicProtocolError, InvalidSignature, ValueError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"authority journal transition signature/protocol failed: {exc}"
            ) from exc
        request_sha256 = hashlib.sha256(request_bytes).hexdigest()
        checkpoint_value = checkpoint.checkpoint
        if (
            request.operation != "advance"
            or request.deployment_profile_sha256 != self.deployment_profile_sha256
            or request.journal_generation_id != self.journal_generation_id
            or response.operation != "advance"
            or response.request_id != request.request_id
            or response.request_sha256 != request_sha256
            or response.checkpoint_record_bytes != checkpoint_bytes
            or response.checkpoint_signature != checkpoint_signature
            or response.authority_id != authority.authority_id
            or response.authority_key_id != authority.authority_key_id
            or checkpoint_value.journal_state_sha256 != request.journal_state_sha256
            or checkpoint_value.journal_sequence != request.journal_sequence
            or checkpoint_value.journal_status != request.journal_status
            or checkpoint_value.predecessor_checkpoint_sha256
            != request.expected_predecessor_checkpoint_sha256
            or checkpoint_value.previous_counter != request.expected_previous_counter
            or checkpoint_value.counter != request.expected_previous_counter + 1
            or checkpoint_value.advance_request_sha256 != request_sha256
            or not request.issued_at_utc
            <= checkpoint_value.committed_at_utc
            <= response.observed_at_utc
            < request.expires_at_utc
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal transition semantic bindings differ"
            )
        return Nano3FixtureK230MonotonicAuthorityJournalTransition(
            request_bytes=request_bytes,
            request_signature=request_signature,
            checkpoint=checkpoint,
            response_bytes=response_bytes,
            response_signature=response_signature,
        )

    def _load_state(
        self,
    ) -> tuple[Nano3FixtureK230MonotonicAuthorityJournalSnapshot, bytes]:
        if self._state_path.is_symlink():
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal state must not be a symlink"
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self._state_path, flags)
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"authority journal state cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or not 1
                <= metadata.st_size
                <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_STATE_BYTES
            ):
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal state metadata is invalid"
                )
            raw = _read_exact_descriptor(
                descriptor,
                expected_size=metadata.st_size,
                maximum_size=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_STATE_BYTES,
                context="authority journal state",
            )
            value = json.loads(raw.decode("ascii"))
        except Nano3FixtureK230MonotonicAuthorityJournalError:
            raise
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"authority journal state is unreadable: {exc}"
            ) from exc
        finally:
            os.close(descriptor)
        if len(raw) != metadata.st_size or type(value) is not dict or _canonical(value) != raw:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal state is not stable canonical JSON"
            )
        snapshot = _validate_snapshot(
            value,
            deployment_profile_sha256=self.deployment_profile_sha256,
            journal_generation_id=self.journal_generation_id,
        )
        cursor = snapshot
        while cursor.revision > 0:
            predecessor_raw = self.read_object(cursor.predecessor_state_sha256)
            try:
                predecessor_value = json.loads(predecessor_raw.decode("ascii"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    f"authority journal predecessor is unreadable: {exc}"
                ) from exc
            if (
                type(predecessor_value) is not dict
                or _canonical(predecessor_value) != predecessor_raw
            ):
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal predecessor is not canonical JSON"
                )
            predecessor = _validate_snapshot(
                predecessor_value,
                deployment_profile_sha256=self.deployment_profile_sha256,
                journal_generation_id=self.journal_generation_id,
            )
            if predecessor.revision != cursor.revision - 1:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal predecessor revision is not adjacent"
                )
            if cursor.phase == "prepared":
                if predecessor.phase not in {"empty", "committed"} or any(
                    getattr(cursor, name) != getattr(predecessor, name)
                    for name in ("committed_counter",) + _COMMITTED_FIELDS
                ):
                    raise Nano3FixtureK230MonotonicAuthorityJournalError(
                        "authority prepared state differs from its committed predecessor"
                    )
                transition = self._transition(cursor, pending=True)
                if transition.checkpoint.checkpoint.previous_counter != cursor.committed_counter:
                    raise Nano3FixtureK230MonotonicAuthorityJournalError(
                        "authority prepared transition counter differs"
                    )
            elif cursor.phase == "committed":
                if predecessor.phase != "prepared" or (
                    cursor.committed_counter != predecessor.committed_counter + 1
                    or cursor.committed_checkpoint_record_sha256
                    != predecessor.pending_checkpoint_record_sha256
                    or cursor.committed_checkpoint_signature_sha256
                    != predecessor.pending_checkpoint_signature_sha256
                    or cursor.last_request_record_sha256
                    != predecessor.pending_request_record_sha256
                    or cursor.last_request_signature_sha256
                    != predecessor.pending_request_signature_sha256
                    or cursor.last_response_record_sha256
                    != predecessor.pending_response_record_sha256
                    or cursor.last_response_signature_sha256
                    != predecessor.pending_response_signature_sha256
                ):
                    raise Nano3FixtureK230MonotonicAuthorityJournalError(
                        "authority committed state differs from its prepared predecessor"
                    )
                transition = self._transition(cursor, pending=False)
                if transition.checkpoint.checkpoint.counter != cursor.committed_counter:
                    raise Nano3FixtureK230MonotonicAuthorityJournalError(
                        "authority committed transition counter differs"
                    )
            else:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal non-origin history has an invalid phase"
                )
            cursor = predecessor
        if cursor.phase != "empty" or cursor.predecessor_state_sha256 != _ZERO_SHA256:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority journal history does not end at its empty origin"
            )
        return snapshot, raw

    @property
    def snapshot(self) -> Nano3FixtureK230MonotonicAuthorityJournalSnapshot:
        with self._lock:
            return self._load_state()[0]

    def current_checkpoint(self) -> Nano3FixtureK230MonotonicCheckpointEnvelope | None:
        with self._lock:
            snapshot, _raw = self._load_state()
            if snapshot.committed_counter == 0:
                return None
            return self._transition(snapshot, pending=False).checkpoint

    def pending_transition(self) -> Nano3FixtureK230MonotonicAuthorityJournalTransition | None:
        with self._lock:
            snapshot, _raw = self._load_state()
            return (
                self._transition(snapshot, pending=True) if snapshot.phase == "prepared" else None
            )

    def last_committed_transition(
        self,
    ) -> Nano3FixtureK230MonotonicAuthorityJournalTransition | None:
        with self._lock:
            snapshot, _raw = self._load_state()
            if snapshot.phase != "committed":
                return None
            return self._transition(snapshot, pending=False)

    def _write_state(
        self,
        *,
        previous_raw: bytes,
        snapshot: Nano3FixtureK230MonotonicAuthorityJournalSnapshot,
    ) -> None:
        predecessor_sha = self._store_object(previous_raw, "authority predecessor state")
        snapshot = replace(snapshot, predecessor_state_sha256=predecessor_sha)
        raw = _canonical(_state_mapping(snapshot))
        _validate_snapshot(
            json.loads(raw.decode("ascii")),
            deployment_profile_sha256=self.deployment_profile_sha256,
            journal_generation_id=self.journal_generation_id,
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
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"authority journal state update failed closed: {exc}"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_path is not None:
                try:
                    temporary_path.unlink()
                except FileNotFoundError:
                    pass

    def _validate_transition_value(
        self,
        transition: Nano3FixtureK230MonotonicAuthorityJournalTransition,
        *,
        expected_counter: int,
        expected_checkpoint: Nano3FixtureK230MonotonicCheckpointEnvelope | None,
    ) -> None:
        if type(transition) is not Nano3FixtureK230MonotonicAuthorityJournalTransition:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "exact authority journal transition is required"
            )
        try:
            request = parse_nano3_fixture_k230_monotonic_request(transition.request_bytes)
            response = parse_nano3_fixture_k230_monotonic_response(transition.response_bytes)
            checked_checkpoint = verify_nano3_fixture_k230_monotonic_checkpoint(
                record_bytes=transition.checkpoint.record_bytes,
                signature=transition.checkpoint.signature,
                deployment=self._deployment,
            )
            authority = self._deployment.profile.monotonic_authority
            Ed25519PublicKey.from_public_bytes(authority.controller_public_key).verify(
                transition.request_signature,
                transition.request_bytes,
            )
            Ed25519PublicKey.from_public_bytes(authority.authority_public_key).verify(
                transition.response_signature,
                transition.response_bytes,
            )
        except (Nano3FixtureK230MonotonicProtocolError, InvalidSignature, ValueError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                f"authority prepared transition failed verification: {exc}"
            ) from exc
        expected_predecessor = (
            _ZERO_SHA256
            if expected_checkpoint is None
            else hashlib.sha256(expected_checkpoint.record_bytes).hexdigest()
        )
        request_sha = hashlib.sha256(transition.request_bytes).hexdigest()
        checkpoint = checked_checkpoint.checkpoint
        if (
            checked_checkpoint != transition.checkpoint
            or request.operation != "advance"
            or request.deployment_profile_sha256 != self.deployment_profile_sha256
            or request.journal_generation_id != self.journal_generation_id
            or request.expected_previous_counter != expected_counter
            or request.expected_predecessor_checkpoint_sha256 != expected_predecessor
            or checkpoint.previous_counter != expected_counter
            or checkpoint.predecessor_checkpoint_sha256 != expected_predecessor
            or checkpoint.counter != expected_counter + 1
            or checkpoint.journal_state_sha256 != request.journal_state_sha256
            or checkpoint.journal_sequence != request.journal_sequence
            or checkpoint.journal_status != request.journal_status
            or checkpoint.advance_request_sha256 != request_sha
            or response.operation != "advance"
            or response.request_id != request.request_id
            or response.request_sha256 != request_sha
            or response.checkpoint_record_bytes != transition.checkpoint.record_bytes
            or response.checkpoint_signature != transition.checkpoint.signature
            or response.authority_id != authority.authority_id
            or response.authority_key_id != authority.authority_key_id
            or not request.issued_at_utc
            <= checkpoint.committed_at_utc
            <= response.observed_at_utc
            < request.expires_at_utc
        ):
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "authority prepared transition differs from current state"
            )

    def prepare(self, transition: Nano3FixtureK230MonotonicAuthorityJournalTransition) -> None:
        """Persist one fully signed exact advance before the counter may move."""

        if type(transition) is not Nano3FixtureK230MonotonicAuthorityJournalTransition:
            raise Nano3FixtureK230MonotonicAuthorityJournalError(
                "exact authority journal transition is required"
            )
        with self._lock:
            snapshot, raw = self._load_state()
            if snapshot.phase not in {"empty", "committed"}:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal already has a prepared transition"
                )
            expected_checkpoint = (
                None
                if snapshot.committed_counter == 0
                else self._transition(snapshot, pending=False).checkpoint
            )
            self._validate_transition_value(
                transition,
                expected_counter=snapshot.committed_counter,
                expected_checkpoint=expected_checkpoint,
            )
            request_sha = self._store_object(transition.request_bytes, "authority request")
            request_signature_sha = self._store_object(
                transition.request_signature, "authority request signature"
            )
            checkpoint_sha = self._store_object(
                transition.checkpoint.record_bytes, "authority checkpoint"
            )
            checkpoint_signature_sha = self._store_object(
                transition.checkpoint.signature, "authority checkpoint signature"
            )
            response_sha = self._store_object(transition.response_bytes, "authority response")
            response_signature_sha = self._store_object(
                transition.response_signature, "authority response signature"
            )
            prepared = replace(
                snapshot,
                revision=snapshot.revision + 1,
                phase="prepared",
                predecessor_state_sha256=_ZERO_SHA256,
                pending_request_record_sha256=request_sha,
                pending_request_signature_sha256=request_signature_sha,
                pending_checkpoint_record_sha256=checkpoint_sha,
                pending_checkpoint_signature_sha256=checkpoint_signature_sha,
                pending_response_record_sha256=response_sha,
                pending_response_signature_sha256=response_signature_sha,
            )
            self._write_state(previous_raw=raw, snapshot=prepared)
            checked, _raw = self._load_state()
            loaded = self._transition(checked, pending=True)
            if loaded != transition:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority prepared transition changed during persistence"
                )

    def commit_prepared(self) -> Nano3FixtureK230MonotonicAuthorityJournalTransition:
        """Promote the exact prepared checkpoint after external counter success."""

        with self._lock:
            snapshot, raw = self._load_state()
            if snapshot.phase != "prepared":
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority journal has no prepared transition"
                )
            transition = self._transition(snapshot, pending=True)
            committed = replace(
                snapshot,
                revision=snapshot.revision + 1,
                phase="committed",
                predecessor_state_sha256=_ZERO_SHA256,
                committed_counter=transition.checkpoint.checkpoint.counter,
                committed_checkpoint_record_sha256=snapshot.pending_checkpoint_record_sha256,
                committed_checkpoint_signature_sha256=snapshot.pending_checkpoint_signature_sha256,
                last_request_record_sha256=snapshot.pending_request_record_sha256,
                last_request_signature_sha256=snapshot.pending_request_signature_sha256,
                last_response_record_sha256=snapshot.pending_response_record_sha256,
                last_response_signature_sha256=snapshot.pending_response_signature_sha256,
                pending_request_record_sha256=None,
                pending_request_signature_sha256=None,
                pending_checkpoint_record_sha256=None,
                pending_checkpoint_signature_sha256=None,
                pending_response_record_sha256=None,
                pending_response_signature_sha256=None,
            )
            self._write_state(previous_raw=raw, snapshot=committed)
            checked, _raw = self._load_state()
            loaded = self._transition(checked, pending=False)
            if loaded != transition:
                raise Nano3FixtureK230MonotonicAuthorityJournalError(
                    "authority committed transition changed during persistence"
                )
            return loaded


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_STATE_FILE",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_OBJECTS_DIRECTORY",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_STATE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_JOURNAL_MAX_OBJECT_BYTES",
    "Nano3FixtureK230MonotonicAuthorityJournalError",
    "Nano3FixtureK230MonotonicAuthorityJournalSnapshot",
    "Nano3FixtureK230MonotonicAuthorityJournalTransition",
    "provision_nano3_fixture_k230_monotonic_authority_journal",
    "Nano3FixtureK230MonotonicAuthorityJournal",
]
