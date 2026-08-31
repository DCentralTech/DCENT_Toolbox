# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Supervised private stdio transport for the authority counter/HSM adapter.

The transport launches one exact executable without a shell, gives it private
non-inherited stdin/stdout pipes, and permits one bounded request at a time.
It is transport and lifecycle enforcement, not evidence that the child uses a
real HSM, non-resettable counter, protected key, or exclusive hardware resource.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import signal
import stat
import subprocess
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Tuple

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA,
    Nano3FixtureK230MonotonicAuthorityAdapterClock,
    Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
    handle_nano3_fixture_k230_monotonic_authority_adapter_request,
    validate_nano3_fixture_k230_monotonic_authority_adapter_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware import (
    Nano3FixtureK230AuthorityCounterAdvancer,
    Nano3FixtureK230AuthorityCounterReader,
    Nano3FixtureK230AuthorityHardwareSigner,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_time_protocol import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_REQUEST_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA,
    Nano3FixtureK230MonotonicAuthorityTimeClock,
    Nano3FixtureK230MonotonicAuthorityTimeProfile,
    Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
    Nano3FixtureK230MonotonicAuthorityTimeUncertainty,
    handle_nano3_fixture_k230_monotonic_authority_time_request,
    validate_nano3_fixture_k230_monotonic_authority_time_profile,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-adapter-stdio.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_ARGUMENTS = (
    "--stdio-v1",
    "--config",
    "/etc/dcent/nano3-k230-authority-hardware.json",
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_EXECUTABLE_BYTES = 32 * 1024 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_CONFIG_BYTES = 512 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENTS = 16
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENT_BYTES = 16 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MIN_TIMEOUT_S = 1
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TIMEOUT_S = (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TTL_S - 1
)

_FRAME_HEADER_BYTES = 4
_EXECUTABLE_MODE = 0o555
_CONFIG_MODE = 0o440


class Nano3FixtureK230MonotonicAuthorityAdapterStdioError(RuntimeError):
    """The private adapter process or its stdio framing failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile:
    schema: str
    executable_path: Path
    executable_sha256: str
    config_path: Path
    config_sha256: str
    owner_uid: int
    owner_gid: int
    arguments: Tuple[str, ...]
    response_timeout_seconds: int
    shell_forbidden: bool = field(default=True, init=False)
    private_pipes_required: bool = field(default=True, init=False)
    inherited_handles_forbidden: bool = field(default=True, init=False)
    one_outstanding_request_required: bool = field(default=True, init=False)
    bounded_framing_required: bool = field(default=True, init=False)
    kill_on_failure_required: bool = field(default=True, init=False)
    executable_identity_proven: bool = field(default=False, init=False)
    process_exclusive_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityAdapterStdioPosture:
    executable_sha256: str
    config_sha256: str
    process_started: bool
    shell_used: bool = field(default=False, init=False)
    private_pipes_used: bool = field(default=True, init=False)
    inherited_handles_allowed: bool = field(default=False, init=False)
    executable_identity_proven: bool = field(default=False, init=False)
    process_exclusive_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class _ReaderFailure:
    error: Nano3FixtureK230MonotonicAuthorityAdapterStdioError


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _read_file_exact(
    path: Path,
    *,
    maximum: int,
    expected_mode: int,
    expected_uid: int,
    expected_gid: int,
    context: str,
) -> bytes:
    if not isinstance(path, Path) or not path.is_absolute() or path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            f"{context} must be an absolute non-symlink file"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            f"{context} cannot be opened: {exc}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= maximum:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"{context} is not a bounded regular file"
            )
        if os.name != "nt" and stat.S_IMODE(metadata.st_mode) != expected_mode:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"{context} mode differs from {expected_mode:04o}"
            )
        if os.name != "nt" and (metadata.st_uid != expected_uid or metadata.st_gid != expected_gid):
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"{context} ownership differs from {expected_uid}:{expected_gid}"
            )
        chunks: list[bytes] = []
        total = 0
        while total <= maximum:
            chunk = os.read(descriptor, min(64 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total != metadata.st_size or total > maximum:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"{context} changed length while reading"
            )
        return b"".join(chunks)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            f"{context} cannot be read: {exc}"
        ) from exc
    finally:
        os.close(descriptor)


def validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile(
    profile: Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile,
) -> Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile:
    if type(profile) is not Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "exact authority adapter stdio profile is required"
        )
    if profile.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter stdio schema mismatch"
        )
    executable_sha = _sha256(profile.executable_sha256, "adapter executable")
    config_sha = _sha256(profile.config_sha256, "adapter configuration")
    if (
        type(profile.owner_uid) is not int
        or type(profile.owner_gid) is not int
        or not 0 <= profile.owner_uid <= 0xFFFF_FFFF
        or not 0 <= profile.owner_gid <= 0xFFFF_FFFF
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter owner identity is invalid"
        )
    if (
        type(profile.arguments) is not tuple
        or not 1
        <= len(profile.arguments)
        <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENTS
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter arguments must be a bounded exact tuple"
        )
    argument_bytes = 0
    for argument in profile.arguments:
        if (
            type(argument) is not str
            or not argument
            or "\x00" in argument
            or len(argument) > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENT_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                "authority adapter argument is invalid or oversized"
            )
        argument_bytes += len(argument.encode("utf-8"))
    if argument_bytes > NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENT_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter argument vector is oversized"
        )
    if (
        type(profile.response_timeout_seconds) is not int
        or not NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MIN_TIMEOUT_S
        <= profile.response_timeout_seconds
        <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TIMEOUT_S
    ):
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter response timeout is invalid"
        )
    for name in (
        "shell_forbidden",
        "private_pipes_required",
        "inherited_handles_forbidden",
        "one_outstanding_request_required",
        "bounded_framing_required",
        "kill_on_failure_required",
    ):
        if getattr(profile, name) is not True:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                "authority adapter stdio profile weakens a mandatory requirement"
            )
    for name in (
        "executable_identity_proven",
        "process_exclusive_proven",
        "protected_hardware_proven",
        "authorizes_device_contact",
        "authorizes_mutation",
    ):
        if getattr(profile, name) is not False:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                "authority adapter stdio profile contains runtime claims"
            )
    executable = _read_file_exact(
        profile.executable_path,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_EXECUTABLE_BYTES,
        expected_mode=_EXECUTABLE_MODE,
        expected_uid=profile.owner_uid,
        expected_gid=profile.owner_gid,
        context="authority adapter executable",
    )
    config = _read_file_exact(
        profile.config_path,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_CONFIG_BYTES,
        expected_mode=_CONFIG_MODE,
        expected_uid=profile.owner_uid,
        expected_gid=profile.owner_gid,
        context="authority adapter configuration",
    )
    if hashlib.sha256(executable).hexdigest() != executable_sha:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter executable differs from its signed hash"
        )
    if hashlib.sha256(config).hexdigest() != config_sha:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter configuration differs from its signed hash"
        )
    return profile


def _read_exact(stream: BinaryIO, size: int, context: str) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while total < size:
        chunk = stream.read(size - total)
        if not chunk:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"{context} ended before its declared length"
            )
        if type(chunk) is not bytes:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"{context} returned mutable or non-byte data"
            )
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
    stream: BinaryIO,
    *,
    maximum_bytes: int,
    allow_clean_eof: bool = False,
) -> bytes | None:
    """Read one unsigned framing layer; the inner protocol authenticates results."""

    first = stream.read(_FRAME_HEADER_BYTES)
    if first == b"" and allow_clean_eof:
        return None
    if type(first) is not bytes or len(first) != _FRAME_HEADER_BYTES:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter frame header is truncated"
        )
    size = int.from_bytes(first, "big", signed=False)
    if not 0 < size <= maximum_bytes:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter frame length is invalid or oversized"
        )
    return _read_exact(stream, size, "authority adapter frame")


def write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
    stream: BinaryIO,
    payload: bytes,
    *,
    maximum_bytes: int,
) -> None:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum_bytes:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter frame payload is invalid or oversized"
        )
    try:
        stream.write(len(payload).to_bytes(_FRAME_HEADER_BYTES, "big") + payload)
        stream.flush()
    except (OSError, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            f"authority adapter frame write failed: {exc}"
        ) from exc


def serve_nano3_fixture_k230_monotonic_authority_adapter_stdio_forever(
    *,
    profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    counter_reader: Nano3FixtureK230AuthorityCounterReader,
    counter_advancer: Nano3FixtureK230AuthorityCounterAdvancer,
    signer: Nano3FixtureK230AuthorityHardwareSigner,
    clock: Nano3FixtureK230MonotonicAuthorityAdapterClock,
    input_stream: BinaryIO,
    output_stream: BinaryIO,
) -> None:
    """Serve a private already-supervised stdio channel until clean parent EOF."""

    profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(profile)
    while True:
        request = read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            input_stream,
            maximum_bytes=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES,
            allow_clean_eof=True,
        )
        if request is None:
            return
        try:
            response = handle_nano3_fixture_k230_monotonic_authority_adapter_request(
                request_bytes=request,
                profile=profile,
                counter_reader=counter_reader,
                counter_advancer=counter_advancer,
                signer=signer,
                clock=clock,
            )
        except Nano3FixtureK230MonotonicAuthorityAdapterProtocolError as exc:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"authority adapter request failed closed: {exc}"
            ) from exc
        write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            output_stream,
            response,
            maximum_bytes=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
        )


def _multiplex_request_schema(request: bytes) -> str:
    def pairs(values: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in values:
            if key in result:
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter multiplex request contains a duplicate key"
                )
            result[key] = value
        return result

    try:
        value = json.loads(request.decode("ascii"), object_pairs_hook=pairs)
    except Nano3FixtureK230MonotonicAuthorityAdapterStdioError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter multiplex request is invalid JSON"
        ) from exc
    if type(value) is not dict or type(value.get("schema")) is not str:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            "authority adapter multiplex request lacks an exact schema"
        )
    return value["schema"]


def serve_nano3_fixture_k230_monotonic_authority_multiplexed_stdio_forever(
    *,
    adapter_profile: Nano3FixtureK230MonotonicAuthorityAdapterProfile,
    time_profile: Nano3FixtureK230MonotonicAuthorityTimeProfile,
    counter_reader: Nano3FixtureK230AuthorityCounterReader,
    counter_advancer: Nano3FixtureK230AuthorityCounterAdvancer,
    signer: Nano3FixtureK230AuthorityHardwareSigner,
    trusted_time_clock: Nano3FixtureK230MonotonicAuthorityTimeClock,
    trusted_time_uncertainty: Nano3FixtureK230MonotonicAuthorityTimeUncertainty,
    input_stream: BinaryIO,
    output_stream: BinaryIO,
) -> None:
    """Serve counter/sign and signed-time requests on one exact private child."""

    adapter_profile = validate_nano3_fixture_k230_monotonic_authority_adapter_profile(
        adapter_profile
    )
    time_profile = validate_nano3_fixture_k230_monotonic_authority_time_profile(time_profile)
    while True:
        request = read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            input_stream,
            maximum_bytes=max(
                NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES,
                NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_REQUEST_BYTES,
            ),
            allow_clean_eof=True,
        )
        if request is None:
            return
        schema = _multiplex_request_schema(request)
        try:
            if schema == NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_REQUEST_SCHEMA:
                response = handle_nano3_fixture_k230_monotonic_authority_adapter_request(
                    request_bytes=request,
                    profile=adapter_profile,
                    counter_reader=counter_reader,
                    counter_advancer=counter_advancer,
                    signer=signer,
                    clock=trusted_time_clock,
                )
            elif schema == NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_REQUEST_SCHEMA:
                response = handle_nano3_fixture_k230_monotonic_authority_time_request(
                    request_bytes=request,
                    profile=time_profile,
                    clock=trusted_time_clock,
                    uncertainty=trusted_time_uncertainty,
                    signer=signer,
                )
            else:
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter multiplex request schema is not admitted"
                )
        except (
            Nano3FixtureK230MonotonicAuthorityAdapterProtocolError,
            Nano3FixtureK230MonotonicAuthorityTimeProtocolError,
        ) as exc:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"authority adapter multiplex request failed closed: {exc}"
            ) from exc
        write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
            output_stream,
            response,
            maximum_bytes=max(
                NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES,
                NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_TIME_MAX_RESPONSE_BYTES,
            ),
        )


class Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange:
    """One exact shell-free child with serialized bounded private pipe exchange."""

    def __init__(
        self,
        profile: Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile,
    ):
        self._profile = validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile(
            profile
        )
        environment = {"LANG": "C", "LC_ALL": "C"}
        creationflags = 0
        start_new_session = os.name != "nt"
        if os.name == "nt":
            for name in ("SYSTEMROOT", "WINDIR"):
                if name in os.environ:
                    environment[name] = os.environ[name]
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
                subprocess, "CREATE_NEW_PROCESS_GROUP", 0
            )
        command = [str(profile.executable_path), *profile.arguments]
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                shell=False,
                close_fds=True,
                cwd=profile.executable_path.anchor or os.sep,
                env=environment,
                bufsize=0,
                creationflags=creationflags,
                start_new_session=start_new_session,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                f"authority adapter process launch failed: {exc}"
            ) from exc
        if process.stdin is None or process.stdout is None:
            self._terminate_process(process)
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                "authority adapter process lacks private binary pipes"
            )
        self._process = process
        self._stdin = process.stdin
        self._stdout = process.stdout
        self._requests: queue.Queue[bytes | None] = queue.Queue(maxsize=1)
        self._responses: queue.Queue[bytes | _ReaderFailure] = queue.Queue(maxsize=2)
        self._lock = threading.Lock()
        self._closed = False
        self._reader = threading.Thread(
            target=self._read_responses,
            name="nano3-authority-adapter-stdio-reader",
            daemon=True,
        )
        self._writer = threading.Thread(
            target=self._write_requests,
            name="nano3-authority-adapter-stdio-writer",
            daemon=True,
        )
        self._writer.start()
        self._reader.start()
        try:
            validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile(profile)
        except Nano3FixtureK230MonotonicAuthorityAdapterStdioError:
            self._abort()
            raise

    @staticmethod
    def _terminate_process(process: subprocess.Popen[bytes]) -> None:
        try:
            if process.poll() is None:
                if os.name == "nt":
                    process.terminate()
                else:
                    os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    if os.name == "nt":
                        process.kill()
                    else:
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=1)
        except (OSError, subprocess.SubprocessError):
            pass

    def _publish_failure(self, message: str) -> None:
        item = _ReaderFailure(Nano3FixtureK230MonotonicAuthorityAdapterStdioError(message))
        try:
            self._responses.put_nowait(item)
        except queue.Full:
            pass

    def _read_responses(self) -> None:
        try:
            while True:
                response = read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
                    self._stdout,
                    maximum_bytes=(
                        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_RESPONSE_BYTES
                    ),
                    allow_clean_eof=False,
                )
                if response is None:
                    raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                        "authority adapter response stream ended"
                    )
                self._responses.put(response)
        except Nano3FixtureK230MonotonicAuthorityAdapterStdioError as exc:
            self._publish_failure(str(exc))
        except Exception as exc:
            self._publish_failure(f"authority adapter response reader failed: {exc}")

    def _write_requests(self) -> None:
        try:
            while True:
                request = self._requests.get()
                if request is None:
                    self._stdin.close()
                    return
                write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame(
                    self._stdin,
                    request,
                    maximum_bytes=(
                        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES
                    ),
                )
        except Nano3FixtureK230MonotonicAuthorityAdapterStdioError as exc:
            self._publish_failure(str(exc))
        except Exception as exc:
            self._publish_failure(f"authority adapter request writer failed: {exc}")

    def _abort(self) -> None:
        self._closed = True
        self._terminate_process(self._process)
        try:
            self._stdin.close()
        except OSError:
            pass
        try:
            self._stdout.close()
        except OSError:
            pass

    @property
    def posture(self) -> Nano3FixtureK230MonotonicAuthorityAdapterStdioPosture:
        return Nano3FixtureK230MonotonicAuthorityAdapterStdioPosture(
            executable_sha256=self._profile.executable_sha256,
            config_sha256=self._profile.config_sha256,
            process_started=not self._closed and self._process.poll() is None,
        )

    def __call__(self, request_bytes: bytes) -> bytes:
        if (
            type(request_bytes) is not bytes
            or not 0
            < len(request_bytes)
            <= NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_REQUEST_BYTES
        ):
            raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                "authority adapter request bytes are invalid or oversized"
            )
        with self._lock:
            if self._closed or self._process.poll() is not None:
                self._abort()
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter process is not live"
                )
            if not self._responses.empty():
                self._abort()
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter emitted an unsolicited response"
                )
            try:
                self._requests.put_nowait(request_bytes)
                response = self._responses.get(timeout=self._profile.response_timeout_seconds)
            except queue.Full as exc:
                self._abort()
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter request writer is not available"
                ) from exc
            except queue.Empty as exc:
                self._abort()
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter response deadline expired"
                ) from exc
            except Nano3FixtureK230MonotonicAuthorityAdapterStdioError:
                self._abort()
                raise
            if isinstance(response, _ReaderFailure):
                self._abort()
                raise response.error
            if self._process.poll() is not None:
                self._abort()
                raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
                    "authority adapter exited while returning a response"
                )
            return response

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._requests.put_nowait(None)
            except queue.Full:
                self._abort()
                return
            try:
                self._process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                self._terminate_process(self._process)
            try:
                self._stdin.close()
            except OSError:
                pass
            try:
                self._stdout.close()
            except OSError:
                pass

    def __enter__(self) -> Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange:
        return self

    def __exit__(self, _type: object, _value: object, _traceback: object) -> None:
        self.close()


def load_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile_from_package(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    response_timeout_seconds: int = 4,
) -> Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile:
    """Derive the fixed production launch identity from a fully verified package."""

    from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
        Nano3FixtureK230MonotonicAuthorityPackageError,
        load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
    )

    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        )
    except Nano3FixtureK230MonotonicAuthorityPackageError as exc:
        raise Nano3FixtureK230MonotonicAuthorityAdapterStdioError(
            f"authority adapter stdio package failed closed: {exc}"
        ) from exc
    artifacts = {item.purpose: item for item in loaded.package.envelope.profile.artifacts}
    executable = artifacts["hardware_adapter_artifact"]
    config = artifacts["hardware_adapter_config"]
    return Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile(
        schema=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_SCHEMA,
        executable_path=Path(executable.install_path),
        executable_sha256=executable.sha256,
        config_path=Path(config.install_path),
        config_sha256=config.sha256,
        owner_uid=0,
        owner_gid=0,
        arguments=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_ARGUMENTS,
        response_timeout_seconds=response_timeout_seconds,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_STDIO_ARGUMENTS",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_EXECUTABLE_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_CONFIG_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENTS",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_ARGUMENT_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MIN_TIMEOUT_S",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ADAPTER_MAX_TIMEOUT_S",
    "Nano3FixtureK230MonotonicAuthorityAdapterStdioError",
    "Nano3FixtureK230MonotonicAuthorityAdapterStdioProfile",
    "Nano3FixtureK230MonotonicAuthorityAdapterStdioPosture",
    "validate_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile",
    "read_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame",
    "write_nano3_fixture_k230_monotonic_authority_adapter_stdio_frame",
    "serve_nano3_fixture_k230_monotonic_authority_adapter_stdio_forever",
    "serve_nano3_fixture_k230_monotonic_authority_multiplexed_stdio_forever",
    "Nano3FixtureK230MonotonicAuthorityAdapterStdioExchange",
    "load_nano3_fixture_k230_monotonic_authority_adapter_stdio_profile_from_package",
]
