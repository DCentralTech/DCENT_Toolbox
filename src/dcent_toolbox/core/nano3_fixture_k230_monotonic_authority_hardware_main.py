# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fixed stdio entrypoint for the Nano 3 authority hardware adapter."""

from __future__ import annotations

import signal
import sys
import threading
from pathlib import Path
from typing import BinaryIO, Callable, Sequence, TextIO

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_protocol import (
    load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_adapter_stdio import (
    serve_nano3_fixture_k230_monotonic_authority_multiplexed_stdio_forever,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile import (
    parse_nano3_fixture_k230_monotonic_authority_backend_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_credentials import (
    Nano3FixtureK230MonotonicAuthorityCredentials,
    load_nano3_fixture_k230_monotonic_authority_credentials,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_time_protocol import (
    load_nano3_fixture_k230_monotonic_authority_time_profile_from_package,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_yubihsm_tpm2_ptp import (
    Nano3FixtureK230MonotonicAuthorityYubiHsmTpm2Ptp,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH = (
    "/etc/dcent/nano3-k230-authority-hardware.json"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_LAUNCHER = (
    b"#!/usr/bin/python3 -I\n"
    b"from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_hardware_main import main\n"
    b"raise SystemExit(main())\n"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_USAGE_EXIT = 64
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_RUNTIME_EXIT = 70


class _TerminationRequested(BaseException):
    pass


Nano3FixtureK230MonotonicAuthorityCredentialLoader = Callable[
    ...,
    Nano3FixtureK230MonotonicAuthorityCredentials,
]
Nano3FixtureK230MonotonicAuthorityProviderFactory = Callable[..., object]
Nano3FixtureK230MonotonicAuthorityStdioServer = Callable[..., None]


def build_nano3_fixture_k230_monotonic_authority_hardware_launcher() -> bytes:
    """Return the byte-exact child executable bound into the signed package."""

    return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_LAUNCHER


def _arguments(argv: Sequence[str]) -> bool:
    return (
        type(argv) in (list, tuple)
        and tuple(argv)
        == (
            "--stdio-v1",
            "--config",
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH,
        )
    )


def _mapped(root: Path, absolute: str) -> Path:
    return root.joinpath(*Path(absolute).parts[1:])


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
    _load_credentials: Nano3FixtureK230MonotonicAuthorityCredentialLoader = (
        load_nano3_fixture_k230_monotonic_authority_credentials
    ),
    _provider_factory: Nano3FixtureK230MonotonicAuthorityProviderFactory = (
        Nano3FixtureK230MonotonicAuthorityYubiHsmTpm2Ptp
    ),
    _serve: Nano3FixtureK230MonotonicAuthorityStdioServer = (
        serve_nano3_fixture_k230_monotonic_authority_multiplexed_stdio_forever
    ),
    _stdin: BinaryIO | None = None,
    _stdout: BinaryIO | None = None,
    _stderr: TextIO | None = None,
) -> int:
    """Verify the signed package, attach exact hardware, and serve private frames."""

    selected = list(sys.argv[1:] if argv is None else argv)
    error_stream = sys.stderr if _stderr is None else _stderr
    if not _arguments(selected):
        print(
            "nano3 authority hardware: exact --stdio-v1 --config "
            "/etc/dcent/nano3-k230-authority-hardware.json is required",
            file=error_stream,
        )
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_USAGE_EXIT
    if not isinstance(_filesystem_root, Path) or not _filesystem_root.is_absolute():
        print("nano3 authority hardware: filesystem root is invalid", file=error_stream)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_RUNTIME_EXIT
    if not all(callable(item) for item in (_load_credentials, _provider_factory, _serve)):
        print("nano3 authority hardware: process factories are invalid", file=error_stream)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_RUNTIME_EXIT
    input_stream = sys.stdin.buffer if _stdin is None else _stdin
    output_stream = sys.stdout.buffer if _stdout is None else _stdout
    previous: dict[int, object] = {}
    try:
        credentials = _load_credentials(filesystem_root=_filesystem_root)
        if type(credentials) is not Nano3FixtureK230MonotonicAuthorityCredentials:
            raise RuntimeError("exact verified authority credentials are required")
        package = credentials.loaded_package.package
        package_profile = package.envelope.profile
        bootstrap = credentials.loaded_package.bootstrap
        authority = bootstrap.controller_deployment.profile.monotonic_authority
        installed = dict(credentials.installed_artifact_paths)
        if installed["hardware_adapter_config"] != _mapped(
            _filesystem_root,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH,
        ):
            raise RuntimeError("installed hardware configuration path differs")
        backend_profile = parse_nano3_fixture_k230_monotonic_authority_backend_profile(
            profile_bytes=dict(package.payloads)["hardware_adapter_config"],
            expected_authority_id=authority.authority_id,
            expected_journal_generation_id=(
                bootstrap.controller_deployment.profile.journal_generation_id
            ),
            expected_authority_public_key=authority.authority_public_key,
        )
        adapter_profile = load_nano3_fixture_k230_monotonic_authority_adapter_profile_from_package(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=(
                package_profile.deployment_authority_public_key
            ),
        )
        time_profile = load_nano3_fixture_k230_monotonic_authority_time_profile_from_package(
            package_bytes=package.package_bytes,
            pinned_deployment_authority_public_key=(
                package_profile.deployment_authority_public_key
            ),
        )
        provider = _provider_factory(
            profile=backend_profile,
            yubihsm_auth_private_key_path=credentials.yubihsm_auth_private_key_path,
            tpm2_nv_auth_value_path=credentials.tpm2_nv_auth_value_path,
        )
        with provider:
            previous = _install_termination_handlers()
            _serve(
                adapter_profile=adapter_profile,
                time_profile=time_profile,
                counter_reader=provider.current,
                counter_advancer=provider.advance,
                signer=provider.sign,
                trusted_time_clock=provider.trusted_time_clock,
                trusted_time_uncertainty=provider.trusted_time_uncertainty,
                input_stream=input_stream,
                output_stream=output_stream,
            )
        return 0
    except _TerminationRequested:
        return 0
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            print(
                "nano3 authority hardware: process interrupted before clean shutdown",
                file=error_stream,
            )
        else:
            print(f"nano3 authority hardware failed closed: {exc}", file=error_stream)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_RUNTIME_EXIT
    finally:
        _restore_termination_handlers(previous)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_LAUNCHER",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_USAGE_EXIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_RUNTIME_EXIT",
    "build_nano3_fixture_k230_monotonic_authority_hardware_launcher",
    "main",
]
