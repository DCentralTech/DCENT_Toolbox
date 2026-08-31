# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fixed production process entrypoint for the independent Nano 3 authority.

The signed systemd unit invokes this module's launcher at one immutable path.
There is intentionally no environment-driven clock, plugin, package, listener,
or filesystem-root selection.  Startup always performs rooted package-v7
preflight, then uses the package-pinned private child for signed time and
counter/signing operations before the HTTPS listener can bind.
"""

from __future__ import annotations

import signal
import sys
import threading
import uuid
from pathlib import Path
from typing import Callable, Sequence, TextIO

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_runtime import (
    Nano3FixtureK230MonotonicAuthorityRuntime,
    Nano3FixtureK230MonotonicAuthorityRuntimePreflight,
    activate_nano3_fixture_k230_monotonic_authority_runtime,
    preflight_nano3_fixture_k230_monotonic_authority_runtime,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONFIG_PATH = (
    "/etc/dcent/nano3-k230-monotonic-authority.json"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_LAUNCHER = (
    b"#!/usr/bin/python3 -I\n"
    b"from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_main import main\n"
    b"raise SystemExit(main())\n"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_USAGE_EXIT = 64
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_EXIT = 70


class _TerminationRequested(BaseException):
    pass


Nano3FixtureK230MonotonicAuthorityPreflightFactory = Callable[
    ...,
    Nano3FixtureK230MonotonicAuthorityRuntimePreflight,
]
Nano3FixtureK230MonotonicAuthorityActivationFactory = Callable[
    ...,
    Nano3FixtureK230MonotonicAuthorityRuntime,
]


def build_nano3_fixture_k230_monotonic_authority_service_launcher() -> bytes:
    """Return the byte-exact executable installed by the signed package."""

    return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_LAUNCHER


def _arguments(argv: Sequence[str]) -> bool:
    return (
        type(argv) in (list, tuple)
        and len(argv) == 2
        and argv[0] == "--config"
        and argv[1] == NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONFIG_PATH
    )


def _new_id() -> str:
    return str(uuid.uuid4())


def _install_termination_handlers() -> dict[int, object]:
    if threading.current_thread() is not threading.main_thread():
        return {}
    previous: dict[int, object] = {}

    def terminate(_signum: int, _frame: object) -> None:
        raise _TerminationRequested

    for name in ("SIGTERM", "SIGINT"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        previous[signum] = signal.getsignal(signum)
        signal.signal(signum, terminate)
    return previous


def _restore_termination_handlers(previous: dict[int, object]) -> None:
    for signum, handler in previous.items():
        signal.signal(signum, handler)


def main(
    argv: Sequence[str] | None = None,
    *,
    _filesystem_root: Path = Path("/"),
    _preflight: Nano3FixtureK230MonotonicAuthorityPreflightFactory = (
        preflight_nano3_fixture_k230_monotonic_authority_runtime
    ),
    _activate: Nano3FixtureK230MonotonicAuthorityActivationFactory = (
        activate_nano3_fixture_k230_monotonic_authority_runtime
    ),
    _stderr: TextIO | None = None,
) -> int:
    """Run the fixed rooted authority service or return a fail-closed exit."""

    selected = list(sys.argv[1:] if argv is None else argv)
    error_stream = sys.stderr if _stderr is None else _stderr
    if not _arguments(selected):
        print(
            "nano3 authority: exact --config /etc/dcent/"
            "nano3-k230-monotonic-authority.json is required",
            file=error_stream,
        )
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_USAGE_EXIT
    if not isinstance(_filesystem_root, Path) or not _filesystem_root.is_absolute():
        print("nano3 authority: filesystem root is invalid", file=error_stream)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_EXIT
    if not all(callable(item) for item in (_preflight, _activate)):
        print("nano3 authority: process factories are invalid", file=error_stream)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_EXIT

    previous: dict[int, object] = {}
    try:
        preflight = _preflight(filesystem_root=_filesystem_root)
        activated = _activate(
            preflight=preflight,
            adapter_request_id=_new_id,
            audit_event_id=_new_id,
        )
        with activated:
            previous = _install_termination_handlers()
            activated.serve_forever()
        return 0
    except _TerminationRequested:
        return 0
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            print("nano3 authority: process interrupted before clean shutdown", file=error_stream)
        else:
            print(f"nano3 authority failed closed: {exc}", file=error_stream)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_EXIT
    finally:
        _restore_termination_handlers(previous)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONFIG_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_LAUNCHER",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_USAGE_EXIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_EXIT",
    "build_nano3_fixture_k230_monotonic_authority_service_launcher",
    "main",
]
