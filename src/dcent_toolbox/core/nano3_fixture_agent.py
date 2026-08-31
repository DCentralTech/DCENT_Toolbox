# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Reference fixture-side state machine for Nano 3 rootfs mutation jobs.

This module is intended to run on the separately powered fixture that owns the
target USB cable.  It never enables the ordinary host CLI.  A fixture build
must still pin the concrete first-USB session factory, complete erase-boundary
verifier, K230 executor, signer, clock, filesystem, and physical interlock.

The reference agent consumes a valid signed request/counter before evaluating
the held session, rehashes every staged artifact, rechecks the normalized
candidate write spans, invokes the complete boundary callback immediately
before the executor's first erase, persists the local latch first, and emits a
signed terminal response.  Local files do not prove rollback resistance or
physical custody; those remain deployment qualification requirements.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Mapping, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_content_store import (
    Nano3FixtureContentStore,
    Nano3FixtureContentStoreError,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_COMPLETED_STAGES,
    NANO3_FIXTURE_MUTATION_MODE,
    NANO3_FIXTURE_MUTATION_OUTCOMES,
    NANO3_FIXTURE_MUTATION_RESPONSE_SCHEMA,
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    Nano3FixtureMutationRequest,
    canonical_nano3_fixture_mutation_response_bytes,
    verify_nano3_fixture_mutation_request,
    verify_nano3_fixture_mutation_response,
)


NANO3_FIXTURE_AGENT_STATE_SCHEMA = "dcent.nano3.fixture-agent-state.v1"
NANO3_FIXTURE_AGENT_STATE_FILE = "state.json"
NANO3_FIXTURE_AGENT_LOCK_FILE = "mutation.lock"
NANO3_FIXTURE_AGENT_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF
NANO3_FIXTURE_AGENT_STATE_MAX_BYTES = 4096

_NANO3_FIXTURE_AGENT_STATE_FIELDS = frozenset(
    {
        "counter",
        "fixture_asset_id",
        "mutation_latch_crossed",
        "outcome",
        "request_id",
        "request_sha256",
        "response_sha256",
        "schema",
        "status",
    }
)


class Nano3FixtureAgentError(RuntimeError):
    """The independent fixture agent failed closed."""


@dataclass(frozen=True)
class Nano3FixtureHeldSessionFacts:
    session_id: str
    host_challenge: str
    fixture_asset_id: str
    controller_firmware_sha256: str
    loader_sha256: str
    global_consumption_receipt_sha256: str
    first_usb_observation_sha256: str
    live_fingerprint_sha256: str
    physical_usb_custody_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureAgentTerminal:
    record_bytes: bytes
    signature: bytes
    request_sha256: str
    response_sha256: str
    outcome: str
    mutation_latch_crossed: bool
    stages: Tuple[str, ...]
    readback_sha256: Tuple[Tuple[str, str], ...]
    physical_fixture_proven: bool = field(default=False, init=False)
    counter_rollback_resistance_proven: bool = field(default=False, init=False)
    authorizes_host_device_contact: bool = field(default=False, init=False)
    authorizes_host_mutation: bool = field(default=False, init=False)
    host_usb_transport: None = field(default=None, init=False)


Nano3FixtureBoundaryVerifier = Callable[
    [Mapping[str, bytes], Nano3FixtureMutationRequest, Nano3FixtureHeldSessionFacts, bytes],
    None,
]
Nano3FixtureStageReporter = Callable[[str, Optional[str]], None]
Nano3FixtureBeforeFirstErase = Callable[[bytes], None]
Nano3FixtureExecutor = Callable[
    [
        Mapping[str, bytes],
        Nano3FixtureMutationRequest,
        Nano3FixtureBeforeFirstErase,
        Nano3FixtureStageReporter,
    ],
    None,
]
Nano3FixtureSigner = Callable[[bytes], bytes]
Nano3FixtureClock = Callable[[], int]


def _canonical(value: Mapping[str, object]) -> bytes:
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


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureAgentError(f"{context} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureAgentError(f"{context} must be a UUID") from exc
    if str(parsed) != value or parsed.int == 0:
        raise Nano3FixtureAgentError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _token(value: object, context: str) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(
            character
            not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
            for character in value
        )
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureAgentError(f"{context} must be bounded ASCII")
    return value


def _sha256(value: object, context: str, *, allow_zero: bool = False) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (not allow_zero and value == "0" * 64)
    ):
        raise Nano3FixtureAgentError(f"{context} must be a lowercase SHA-256")
    return value


def _counter(value: object, context: str) -> int:
    if type(value) is not int or not 0 <= value <= NANO3_FIXTURE_AGENT_MAX_COUNTER:
        raise Nano3FixtureAgentError(f"{context} is outside the counter domain")
    return value


def _absolute_private_directory(path: Path, context: str) -> Path:
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise Nano3FixtureAgentError(
            f"{context} must be an absolute existing non-symlink directory"
        )
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise Nano3FixtureAgentError(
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


def _state_mapping(
    *,
    fixture_asset_id: str,
    counter: int,
    status: str,
    request_id: str | None,
    request_sha256: str | None,
    outcome: str,
    mutation_latch_crossed: bool,
    response_sha256: str | None,
) -> Dict[str, object]:
    return {
        "schema": NANO3_FIXTURE_AGENT_STATE_SCHEMA,
        "fixture_asset_id": fixture_asset_id,
        "counter": counter,
        "status": status,
        "request_id": request_id,
        "request_sha256": request_sha256,
        "outcome": outcome,
        "mutation_latch_crossed": mutation_latch_crossed,
        "response_sha256": response_sha256,
    }


def _validate_state_mapping(
    value: Mapping[str, object], *, fixture_asset_id: str
) -> None:
    if set(value) != _NANO3_FIXTURE_AGENT_STATE_FIELDS:
        raise Nano3FixtureAgentError(
            "fixture-agent state has unknown or missing fields"
        )
    if value["schema"] != NANO3_FIXTURE_AGENT_STATE_SCHEMA:
        raise Nano3FixtureAgentError("fixture-agent state schema mismatch")
    if value["fixture_asset_id"] != fixture_asset_id:
        raise Nano3FixtureAgentError("fixture-agent state fixture mismatch")
    _counter(value["counter"], "fixture-agent state counter")
    status = value["status"]
    latch = value["mutation_latch_crossed"]
    if type(latch) is not bool:
        raise Nano3FixtureAgentError("fixture-agent latch state must be boolean")
    if status not in {"ready", "in-progress", "terminal"}:
        raise Nano3FixtureAgentError("fixture-agent state status is invalid")

    if status == "ready":
        if (
            value["request_id"] is not None
            or value["request_sha256"] is not None
            or value["outcome"] != "none"
            or latch
            or value["response_sha256"] is not None
        ):
            raise Nano3FixtureAgentError(
                "ready fixture-agent state contains transaction fields"
            )
        return

    _uuid(value["request_id"], "fixture-agent state request ID")
    _sha256(value["request_sha256"], "fixture-agent state request SHA-256")

    if status == "in-progress":
        expected_outcome = (
            "in-progress-after-mutation-latch"
            if latch
            else "in-progress-before-mutation-latch"
        )
        if (
            value["outcome"] != expected_outcome
            or value["response_sha256"] is not None
        ):
            raise Nano3FixtureAgentError(
                "in-progress fixture-agent state contradicts its latch"
            )
        return

    if status == "terminal":
        outcome = value["outcome"]
        if outcome not in NANO3_FIXTURE_MUTATION_OUTCOMES:
            raise Nano3FixtureAgentError(
                "terminal fixture-agent state outcome is invalid"
            )
        expected_latch = outcome in {
            "completed",
            "uncertain-after-mutation-latch",
        }
        if latch != expected_latch:
            raise Nano3FixtureAgentError(
                "terminal fixture-agent state contradicts its outcome"
            )
        _sha256(
            value["response_sha256"],
            "fixture-agent state response SHA-256",
        )
        return

    raise AssertionError("validated fixture-agent status was not handled")


def provision_nano3_fixture_agent_state(
    *, root: str | Path, fixture_asset_id: str, initial_counter: int
) -> Path:
    """Provision new local state; production still needs rollback protection."""

    root_path = Path(root)
    if not root_path.is_absolute() or root_path.exists():
        raise Nano3FixtureAgentError(
            "new fixture-agent state root must be an absolute nonexistent path"
        )
    fixture_id = _token(fixture_asset_id, "fixture asset ID")
    counter = _counter(initial_counter, "initial fixture counter")
    if counter == NANO3_FIXTURE_AGENT_MAX_COUNTER:
        raise Nano3FixtureAgentError("initial fixture counter cannot advance")
    try:
        root_path.mkdir(mode=0o700, parents=False)
        state_path = root_path / NANO3_FIXTURE_AGENT_STATE_FILE
        descriptor = os.open(
            state_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            raw = _canonical(
                _state_mapping(
                    fixture_asset_id=fixture_id,
                    counter=counter,
                    status="ready",
                    request_id=None,
                    request_sha256=None,
                    outcome="none",
                    mutation_latch_crossed=False,
                    response_sha256=None,
                )
            )
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
        _fsync_directory(root_path)
    except OSError as exc:
        raise Nano3FixtureAgentError(
            f"fixture-agent state provisioning failed closed: {exc}"
        ) from exc
    return root_path


class _Nano3FixtureAgentTransaction:
    def __init__(
        self,
        store: "Nano3FixtureAgentStateStore",
        lock_descriptor: int,
        request_id: str,
        request_sha256: str,
        previous_counter: int,
    ):
        self._store = store
        self._lock_descriptor = lock_descriptor
        self.request_id = request_id
        self.request_sha256 = request_sha256
        self.previous_counter = previous_counter
        self.counter = previous_counter + 1
        self.mutation_latch_crossed = False
        self._finalized = False

    def mark_mutation_latch_crossed(self) -> None:
        if self._finalized or self.mutation_latch_crossed:
            raise Nano3FixtureAgentError(
                "fixture mutation latch may cross exactly once"
            )
        self._store._write_state(
            counter=self.counter,
            status="in-progress",
            request_id=self.request_id,
            request_sha256=self.request_sha256,
            outcome="in-progress-after-mutation-latch",
            mutation_latch_crossed=True,
            response_sha256=None,
        )
        self.mutation_latch_crossed = True

    def finalize(self, *, outcome: str, response_sha256: str) -> None:
        if self._finalized:
            raise Nano3FixtureAgentError("fixture transaction is already final")
        digest = _sha256(response_sha256, "terminal response SHA-256")
        self._store._write_state(
            counter=self.counter,
            status="terminal",
            request_id=self.request_id,
            request_sha256=self.request_sha256,
            outcome=outcome,
            mutation_latch_crossed=self.mutation_latch_crossed,
            response_sha256=digest,
        )
        os.close(self._lock_descriptor)
        self._lock_descriptor = -1
        try:
            self._store._lock_path.unlink()
            _fsync_directory(self._store._root)
        except OSError as exc:
            raise Nano3FixtureAgentError(
                f"fixture lock release failed closed: {exc}"
            ) from exc
        self._finalized = True


class Nano3FixtureAgentStateStore:
    """Local adjacent counter and crash-stop lock; not rollback-resistant."""

    def __init__(self, root: str | Path, *, fixture_asset_id: str):
        self._root = _absolute_private_directory(
            Path(root), "fixture-agent state root"
        )
        self.fixture_asset_id = _token(fixture_asset_id, "fixture asset ID")
        self._state_path = self._root / NANO3_FIXTURE_AGENT_STATE_FILE
        self._lock_path = self._root / NANO3_FIXTURE_AGENT_LOCK_FILE
        self._load_state()

    def _load_state(self) -> Dict[str, object]:
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(self._state_path, flags)
        except OSError as exc:
            raise Nano3FixtureAgentError(
                f"fixture-agent state cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise Nano3FixtureAgentError(
                    "fixture-agent state must be one regular non-symlink link"
                )
            if not 1 <= metadata.st_size <= NANO3_FIXTURE_AGENT_STATE_MAX_BYTES:
                raise Nano3FixtureAgentError(
                    "fixture-agent state exceeds its fixed byte bound"
                )
            chunks = []
            total = 0
            while total <= NANO3_FIXTURE_AGENT_STATE_MAX_BYTES:
                chunk = os.read(
                    descriptor,
                    min(
                        1024,
                        NANO3_FIXTURE_AGENT_STATE_MAX_BYTES + 1 - total,
                    ),
                )
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            if total != metadata.st_size or total > NANO3_FIXTURE_AGENT_STATE_MAX_BYTES:
                raise Nano3FixtureAgentError(
                    "fixture-agent state changed length while reading"
                )
            raw = b"".join(chunks)
            value = json.loads(raw.decode("ascii"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Nano3FixtureAgentError(
                f"fixture-agent state is unreadable: {exc}"
            ) from exc
        finally:
            os.close(descriptor)
        if not isinstance(value, dict) or _canonical(value) != raw:
            raise Nano3FixtureAgentError(
                "fixture-agent state is not canonical JSON"
            )
        _validate_state_mapping(value, fixture_asset_id=self.fixture_asset_id)
        return value

    def _write_state(
        self,
        *,
        counter: int,
        status: str,
        request_id: str,
        request_sha256: str,
        outcome: str,
        mutation_latch_crossed: bool,
        response_sha256: str | None,
    ) -> None:
        value = _state_mapping(
            fixture_asset_id=self.fixture_asset_id,
            counter=_counter(counter, "fixture counter"),
            status=status,
            request_id=_uuid(request_id, "fixture request ID"),
            request_sha256=_sha256(request_sha256, "fixture request SHA-256"),
            outcome=outcome,
            mutation_latch_crossed=mutation_latch_crossed,
            response_sha256=response_sha256,
        )
        _validate_state_mapping(value, fixture_asset_id=self.fixture_asset_id)
        raw = _canonical(value)
        descriptor = -1
        temporary_path: Path | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".state-", dir=self._root
            )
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
            raise Nano3FixtureAgentError(
                f"fixture-agent state update failed closed: {exc}"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_path is not None:
                try:
                    temporary_path.unlink()
                except FileNotFoundError:
                    pass

    def begin(
        self,
        *,
        request_id: str,
        request_sha256: str,
        expected_counter: int,
    ) -> _Nano3FixtureAgentTransaction:
        try:
            lock_descriptor = os.open(
                self._lock_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
        except FileExistsError as exc:
            raise Nano3FixtureAgentError(
                "fixture-agent mutation lock already exists; manual crash audit required"
            ) from exc
        except OSError as exc:
            raise Nano3FixtureAgentError(
                f"fixture-agent lock acquisition failed closed: {exc}"
            ) from exc
        try:
            os.fsync(lock_descriptor)
            _fsync_directory(self._root)
            state = self._load_state()
            counter = _counter(state["counter"], "fixture-agent state counter")
            if state["status"] == "in-progress":
                raise Nano3FixtureAgentError(
                    "fixture-agent state records an unfinished prior mutation"
                )
            if counter != expected_counter:
                raise Nano3FixtureAgentError(
                    "fixture request expected counter differs from durable local state"
                )
            if counter == NANO3_FIXTURE_AGENT_MAX_COUNTER:
                raise Nano3FixtureAgentError("fixture counter cannot advance")
            parsed_request_id = _uuid(request_id, "fixture request ID")
            parsed_request_sha = _sha256(request_sha256, "fixture request SHA-256")
            if state["request_id"] == parsed_request_id:
                raise Nano3FixtureAgentError("fixture request ID replay is forbidden")
            if state["request_sha256"] == parsed_request_sha:
                raise Nano3FixtureAgentError("fixture request replay is forbidden")
            self._write_state(
                counter=counter + 1,
                status="in-progress",
                request_id=parsed_request_id,
                request_sha256=parsed_request_sha,
                outcome="in-progress-before-mutation-latch",
                mutation_latch_crossed=False,
                response_sha256=None,
            )
        except Exception:
            os.close(lock_descriptor)
            try:
                self._lock_path.unlink()
            except FileNotFoundError:
                pass
            raise
        return _Nano3FixtureAgentTransaction(
            self,
            lock_descriptor,
            parsed_request_id,
            parsed_request_sha,
            counter,
        )


@dataclass
class _HeldSession:
    facts: Nano3FixtureHeldSessionFacts
    boundary_verifier: Nano3FixtureBoundaryVerifier
    executor: Nano3FixtureExecutor


class Nano3FixtureAgent:
    """One fixture process with private held USB sessions and no host handle."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureMutationEndpointProfile,
        content_store: Nano3FixtureContentStore,
        state_store: Nano3FixtureAgentStateStore,
        signer: Nano3FixtureSigner,
        clock: Nano3FixtureClock,
    ):
        if content_store.profile.fixture_asset_id != profile.fixture_asset_id:
            raise Nano3FixtureAgentError(
                "fixture content store differs from the endpoint profile"
            )
        if state_store.fixture_asset_id != profile.fixture_asset_id:
            raise Nano3FixtureAgentError(
                "fixture state store differs from the endpoint profile"
            )
        if not callable(signer) or not callable(clock):
            raise Nano3FixtureAgentError("fixture signer and clock are required")
        self._profile = profile
        self._content_store = content_store
        self._state_store = state_store
        self._signer = signer
        self._clock = clock
        self._sessions: Dict[str, _HeldSession] = {}

    @property
    def endpoint_profile(self) -> Nano3FixtureMutationEndpointProfile:
        """Return the immutable identity profile compiled into this agent."""

        return self._profile

    def hold_session(
        self,
        *,
        facts: Nano3FixtureHeldSessionFacts,
        boundary_verifier: Nano3FixtureBoundaryVerifier,
        executor: Nano3FixtureExecutor,
    ) -> None:
        if type(facts) is not Nano3FixtureHeldSessionFacts:
            raise Nano3FixtureAgentError("exact held-session facts are required")
        if not callable(boundary_verifier) or not callable(executor):
            raise Nano3FixtureAgentError(
                "held session requires pinned verifier and executor callbacks"
            )
        session_id = _uuid(facts.session_id, "held session ID")
        _sha256(facts.host_challenge, "held host challenge")
        if (
            facts.fixture_asset_id != self._profile.fixture_asset_id
            or facts.controller_firmware_sha256
            != self._profile.controller_firmware_sha256
        ):
            raise Nano3FixtureAgentError(
                "held session differs from the endpoint fixture identity"
            )
        for value, context in (
            (facts.loader_sha256, "held loader SHA-256"),
            (
                facts.global_consumption_receipt_sha256,
                "held global receipt SHA-256",
            ),
            (
                facts.first_usb_observation_sha256,
                "held first-USB observation SHA-256",
            ),
            (facts.live_fingerprint_sha256, "held fingerprint SHA-256"),
        ):
            _sha256(value, context)
        if session_id in self._sessions:
            raise Nano3FixtureAgentError("held session ID is already active")
        self._sessions[session_id] = _HeldSession(
            facts=facts,
            boundary_verifier=boundary_verifier,
            executor=executor,
        )

    @staticmethod
    def _verify_candidate_spans(
        artifacts: Mapping[str, bytes], request: Nano3FixtureMutationRequest
    ) -> None:
        candidate = artifacts["candidate-image"]
        if len(candidate) != sum(step.size_bytes for step in request.write_steps):
            raise Nano3FixtureAgentError(
                "fixture candidate must be exactly the two contiguous write spans"
            )
        for step in request.write_steps:
            end = step.candidate_offset + step.size_bytes
            if end > len(candidate):
                raise Nano3FixtureAgentError(
                    "fixture candidate source span exceeds staged bytes"
                )
            if (
                hashlib.sha256(candidate[step.candidate_offset:end]).hexdigest()
                != step.payload_sha256
            ):
                raise Nano3FixtureAgentError(
                    "fixture candidate payload digest differs from the signed write plan"
                )

    def _terminal(
        self,
        *,
        request: Nano3FixtureMutationRequest,
        request_sha256: str,
        transaction: _Nano3FixtureAgentTransaction,
        outcome: str,
        stages: Tuple[str, ...],
        readbacks: Tuple[Tuple[str, str], ...],
    ) -> Nano3FixtureAgentTerminal:
        issued_at = self._clock()
        response_id = str(uuid.uuid4())
        mapping = {
            "schema": NANO3_FIXTURE_MUTATION_RESPONSE_SCHEMA,
            "mode": NANO3_FIXTURE_MUTATION_MODE,
            "response_id": response_id,
            "request_id": request.request_id,
            "request_sha256": request_sha256,
            "profile_sha256": request.profile_sha256,
            "fixture": {
                "asset_id": self._profile.fixture_asset_id,
                "fixture_key_id": self._profile.fixture_key_id,
                "controller_firmware_sha256": (
                    self._profile.controller_firmware_sha256
                ),
                "previous_fixture_counter": transaction.previous_counter,
                "fixture_counter": transaction.counter,
            },
            "session": {
                "session_id": request.session_id,
                "host_challenge": request.host_challenge,
            },
            "outcome": outcome,
            "mutation_latch_crossed": transaction.mutation_latch_crossed,
            "stages": list(stages),
            "readback_sha256": [
                {"slot": slot, "sha256": digest} for slot, digest in readbacks
            ],
            "issued_at_utc": issued_at,
            "signer": {
                "algorithm": "ed25519",
                "fixture_key_id": self._profile.fixture_key_id,
                "detached": True,
            },
        }
        record_bytes = canonical_nano3_fixture_mutation_response_bytes(mapping)
        signature = self._signer(record_bytes)
        if type(signature) is not bytes or len(signature) != 64:
            raise Nano3FixtureAgentError(
                "fixture signer did not return an exact Ed25519 signature"
            )
        try:
            Ed25519PublicKey.from_public_bytes(
                self._profile.fixture_public_key
            ).verify(signature, record_bytes)
            verify_nano3_fixture_mutation_response(
                record_bytes=record_bytes,
                signature=signature,
                request=request,
                request_sha256=request_sha256,
                profile=self._profile,
                verification_time_utc=issued_at,
            )
        except (InvalidSignature, Nano3FixtureMutationProtocolError) as exc:
            raise Nano3FixtureAgentError(
                f"fixture terminal response self-verification failed: {exc}"
            ) from exc
        response_sha256 = hashlib.sha256(record_bytes).hexdigest()
        transaction.finalize(outcome=outcome, response_sha256=response_sha256)
        return Nano3FixtureAgentTerminal(
            record_bytes=record_bytes,
            signature=signature,
            request_sha256=request_sha256,
            response_sha256=response_sha256,
            outcome=outcome,
            mutation_latch_crossed=transaction.mutation_latch_crossed,
            stages=stages,
            readback_sha256=readbacks,
        )

    def process(
        self, *, record_bytes: bytes, signature: bytes
    ) -> Nano3FixtureAgentTerminal:
        verification_time = self._clock()
        try:
            request = verify_nano3_fixture_mutation_request(
                record_bytes=record_bytes,
                signature=signature,
                profile=self._profile,
                verification_time_utc=verification_time,
            )
        except Nano3FixtureMutationProtocolError as exc:
            raise Nano3FixtureAgentError(
                f"fixture request verification failed before counter claim: {exc}"
            ) from exc
        request_sha256 = hashlib.sha256(record_bytes).hexdigest()
        transaction = self._state_store.begin(
            request_id=request.request_id,
            request_sha256=request_sha256,
            expected_counter=request.expected_fixture_counter,
        )
        held = self._sessions.pop(request.session_id, None)
        if held is None:
            return self._terminal(
                request=request,
                request_sha256=request_sha256,
                transaction=transaction,
                outcome="refused-before-usb",
                stages=(),
                readbacks=(),
            )

        facts = held.facts
        pre_stages = NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[:5]
        stages = list(pre_stages)
        readbacks: list[Tuple[str, str]] = []
        expected_next_index = len(pre_stages)
        artifacts: Mapping[str, bytes]
        try:
            if (
                facts.host_challenge != request.host_challenge
                or facts.loader_sha256
                != next(
                    item.sha256 for item in request.artifacts if item.role == "loader"
                )
                or facts.global_consumption_receipt_sha256
                != request.global_consumption_receipt_sha256
            ):
                raise Nano3FixtureAgentError(
                    "held session differs from the signed mutation request"
                )
            artifacts = self._content_store.load_job(request.artifacts)
            self._verify_candidate_spans(artifacts, request)

            def before_first_erase(live_fingerprint_bytes: bytes) -> None:
                nonlocal expected_next_index
                if transaction.mutation_latch_crossed:
                    raise Nano3FixtureAgentError(
                        "executor invoked the first-erase boundary more than once"
                    )
                if (
                    type(live_fingerprint_bytes) is not bytes
                    or hashlib.sha256(live_fingerprint_bytes).hexdigest()
                    != facts.live_fingerprint_sha256
                ):
                    raise Nano3FixtureAgentError(
                        "executor live fingerprint differs from the held first-USB session"
                    )
                held.boundary_verifier(
                    artifacts, request, facts, live_fingerprint_bytes
                )
                expected_stage = NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[
                    expected_next_index
                ]
                if expected_stage != "fixture-boundary-reverified":
                    raise Nano3FixtureAgentError(
                        "fixture stage machine lost the boundary position"
                    )
                stages.append(expected_stage)
                expected_next_index += 1
                transaction.mark_mutation_latch_crossed()
                expected_stage = NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[
                    expected_next_index
                ]
                if expected_stage != "mutation-latch-crossed":
                    raise Nano3FixtureAgentError(
                        "fixture stage machine lost the latch position"
                    )
                stages.append(expected_stage)
                expected_next_index += 1

            def report_stage(stage: str, readback_sha256: str | None = None) -> None:
                nonlocal expected_next_index
                if not transaction.mutation_latch_crossed:
                    raise Nano3FixtureAgentError(
                        "executor reported mutation progress before the latch"
                    )
                if expected_next_index >= len(
                    NANO3_FIXTURE_MUTATION_COMPLETED_STAGES
                ):
                    raise Nano3FixtureAgentError(
                        "executor reported progress after terminal completion"
                    )
                expected = NANO3_FIXTURE_MUTATION_COMPLETED_STAGES[
                    expected_next_index
                ]
                if stage != expected:
                    raise Nano3FixtureAgentError(
                        "executor stage differs from the fixed recovery-first order"
                    )
                if stage.endswith("-readback-verified"):
                    digest = _sha256(readback_sha256, "executor readback SHA-256")
                    slot = "rootfs_2" if stage.startswith("rootfs-2-") else "rootfs_1"
                    expected_digest = next(
                        item.payload_sha256
                        for item in request.write_steps
                        if item.slot == slot
                    )
                    if digest != expected_digest:
                        raise Nano3FixtureAgentError(
                            "executor readback digest differs from the signed write plan"
                        )
                    readbacks.append((slot, digest))
                elif readback_sha256 is not None:
                    raise Nano3FixtureAgentError(
                        "executor supplied a digest for a non-readback stage"
                    )
                stages.append(stage)
                expected_next_index += 1

            held.executor(artifacts, request, before_first_erase, report_stage)
            if tuple(stages) != NANO3_FIXTURE_MUTATION_COMPLETED_STAGES:
                raise Nano3FixtureAgentError(
                    "executor returned before exact terminal completion"
                )
            if tuple(readbacks) != tuple(
                (item.slot, item.payload_sha256) for item in request.write_steps
            ):
                raise Nano3FixtureAgentError(
                    "executor did not return both exact recovery-first readbacks"
                )
            outcome = "completed"
        except Exception:
            outcome = (
                "uncertain-after-mutation-latch"
                if transaction.mutation_latch_crossed
                else "refused-before-mutation"
            )
        return self._terminal(
            request=request,
            request_sha256=request_sha256,
            transaction=transaction,
            outcome=outcome,
            stages=tuple(stages),
            readbacks=tuple(readbacks),
        )


__all__ = [
    "NANO3_FIXTURE_AGENT_STATE_SCHEMA",
    "NANO3_FIXTURE_AGENT_MAX_COUNTER",
    "NANO3_FIXTURE_AGENT_STATE_MAX_BYTES",
    "Nano3FixtureAgentError",
    "Nano3FixtureHeldSessionFacts",
    "Nano3FixtureAgentTerminal",
    "Nano3FixtureBoundaryVerifier",
    "Nano3FixtureExecutor",
    "Nano3FixtureSigner",
    "Nano3FixtureClock",
    "provision_nano3_fixture_agent_state",
    "Nano3FixtureAgentStateStore",
    "Nano3FixtureAgent",
]
