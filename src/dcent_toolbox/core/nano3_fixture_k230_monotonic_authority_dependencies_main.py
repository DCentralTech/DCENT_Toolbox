# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Fixed launch boundary for the authority's YubiHSM and PTP dependencies.

Both daemons consume only fields from the materialized, signed hardware
profile.  The YubiHSM connector is pinned to one serial and loopback endpoint;
ptp4l is pinned to the one network interface exposed by the signed ``ptp0``
device, its PTP domain, client-only mode, hardware timestamping, and UDS path.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Mapping, Sequence, TextIO, Tuple

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_backend_profile import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BACKEND_PROFILE_BYTES,
    Nano3FixtureK230MonotonicAuthorityBackendProfile,
    Nano3FixtureK230MonotonicAuthorityBackendProfileError,
    parse_nano3_fixture_k230_monotonic_authority_backend_profile,
)
from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES,
    Nano3FixtureK230MonotonicAuthorityPackageError,
    load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH = (
    "/etc/dcent/nano3-k230-authority-hardware.json"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_PATH = (
    "/usr/bin/yubihsm-connector"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_PATH = "/usr/sbin/ptp4l"
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH = (
    "/usr/share/dcent/nano3-k230-monotonic-authority-package.ustar"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_MODES = (
    "yubihsm-connector",
    "ptp4l",
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_USAGE_EXIT = 64
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_RUNTIME_EXIT = 70
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_LAUNCHER = (
    b"#!/usr/bin/python3 -I\n"
    b"from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_"
    b"dependencies_main import main\n"
    b"raise SystemExit(main(['yubihsm-connector']))\n"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_LAUNCHER = (
    b"#!/usr/bin/python3 -I\n"
    b"from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_"
    b"dependencies_main import main\n"
    b"raise SystemExit(main(['ptp4l']))\n"
)

_INTERFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
_ENVIRONMENT = {
    "LANG": "C",
    "LC_ALL": "C",
    "PATH": "/usr/bin:/usr/sbin",
    "TZ": "UTC",
}
_TRUST_PIN_PATHS = {
    "yubihsm-connector": (
        "/run/credentials/yubihsm-connector.service/deployment-trust-pin"
    ),
    "ptp4l": (
        "/run/credentials/ptp4l-nano3-authority.service/deployment-trust-pin"
    ),
}


class Nano3FixtureK230MonotonicAuthorityDependencyError(RuntimeError):
    """A package-bound authority dependency failed closed before exec."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityDependencyCommand:
    mode: str
    executable: Path
    arguments: Tuple[str, ...]
    environment: Tuple[Tuple[str, str], ...]
    hardware_profile: Nano3FixtureK230MonotonicAuthorityBackendProfile
    hardware_profile_sha256: str
    signed_profile_consumed: bool = field(default=True, init=False)
    exact_executable_verified: bool = field(default=True, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityExec = Callable[
    [str, Sequence[str], Mapping[str, str]],
    None,
]


def build_nano3_fixture_k230_monotonic_authority_yubihsm_connector_launcher() -> bytes:
    return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_LAUNCHER


def build_nano3_fixture_k230_monotonic_authority_ptp4l_launcher() -> bytes:
    return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_LAUNCHER


def _root(root: Path) -> Path:
    if not isinstance(root, Path) or not root.is_absolute():
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            "authority dependency filesystem root must be absolute"
        )
    try:
        metadata = root.lstat()
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            f"authority dependency filesystem root is unavailable: {exc}"
        ) from exc
    if not stat.S_ISDIR(metadata.st_mode) or root.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            "authority dependency filesystem root must be a real directory"
        )
    return root


def _mapped(root: Path, path: str) -> Path:
    pure = PurePosixPath(path)
    if not pure.is_absolute() or ".." in pure.parts or str(pure) != path:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            "authority dependency path is not canonical absolute POSIX"
        )
    return root.joinpath(*pure.parts[1:])


def _regular(
    path: Path,
    *,
    context: str,
    maximum: int,
    expected_mode: int | None = None,
    executable: bool = False,
    require_root_owner: bool,
) -> bytes:
    if path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            f"{context} must not be a symlink"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            f"{context} cannot be opened: {exc}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or not 0 < metadata.st_size <= maximum
            or (executable and os.name != "nt" and not metadata.st_mode & 0o111)
        ):
            raise Nano3FixtureK230MonotonicAuthorityDependencyError(
                f"{context} metadata differs"
            )
        if os.name != "nt":
            if require_root_owner and (metadata.st_uid != 0 or metadata.st_gid != 0):
                raise Nano3FixtureK230MonotonicAuthorityDependencyError(
                    f"{context} must be owned by root:root"
                )
            if expected_mode is not None and stat.S_IMODE(metadata.st_mode) != expected_mode:
                raise Nano3FixtureK230MonotonicAuthorityDependencyError(
                    f"{context} mode differs"
                )
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityDependencyError(
                    f"{context} is truncated"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Nano3FixtureK230MonotonicAuthorityDependencyError(
                f"{context} changed while reading"
            )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _profile(
    root: Path,
    *,
    mode: str,
    require_root_owner: bool,
) -> tuple[Nano3FixtureK230MonotonicAuthorityBackendProfile, str]:
    raw = _regular(
        _mapped(root, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH),
        context="authority materialized hardware profile",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BACKEND_PROFILE_BYTES,
        expected_mode=0o440,
        require_root_owner=require_root_owner,
    )
    package_bytes = _regular(
        _mapped(root, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH),
        context="authority materialized package archive",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES,
        expected_mode=0o444,
        require_root_owner=require_root_owner,
    )
    trust_pin = _regular(
        _mapped(root, _TRUST_PIN_PATHS[mode]),
        context="authority dependency deployment trust pin",
        maximum=32,
        expected_mode=0o400,
        require_root_owner=require_root_owner,
    )
    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=trust_pin,
        )
        packaged = dict(loaded.package.payloads)["hardware_adapter_config"]
        if packaged != raw:
            raise Nano3FixtureK230MonotonicAuthorityDependencyError(
                "authority hardware profile differs from the signed package"
            )
        controller = loaded.bootstrap.controller_deployment.profile
        authority = controller.monotonic_authority
        profile = parse_nano3_fixture_k230_monotonic_authority_backend_profile(
            profile_bytes=raw,
            expected_authority_id=authority.authority_id,
            expected_journal_generation_id=controller.journal_generation_id,
            expected_authority_public_key=authority.authority_public_key,
        )
    except (
        Nano3FixtureK230MonotonicAuthorityBackendProfileError,
        Nano3FixtureK230MonotonicAuthorityPackageError,
    ) as exc:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            f"authority hardware profile failed closed: {exc}"
        ) from exc
    return profile, hashlib.sha256(raw).hexdigest()


def _executable(
    root: Path,
    path: str,
    *,
    require_root_owner: bool,
) -> Path:
    result = _mapped(root, path)
    _regular(
        result,
        context="authority dependency executable",
        maximum=64 * 1024 * 1024,
        executable=True,
        require_root_owner=require_root_owner,
    )
    return result


def _ptp_interface(root: Path) -> str:
    net = _mapped(root, "/sys/class/ptp/ptp0/device/net")
    try:
        entries = tuple(net.iterdir())
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            f"authority ptp0 network interface cannot be enumerated: {exc}"
        ) from exc
    if len(entries) != 1 or _INTERFACE.fullmatch(entries[0].name) is None:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            "authority ptp0 must expose one exact network interface"
        )
    return entries[0].name


def build_nano3_fixture_k230_monotonic_authority_dependency_command(
    *,
    mode: str,
    filesystem_root: Path = Path("/"),
    _require_root_owner: bool = True,
) -> Nano3FixtureK230MonotonicAuthorityDependencyCommand:
    """Build one exact exec vector; never starts a process or contacts hardware."""

    if mode not in NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_MODES:
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            "authority dependency mode is invalid"
        )
    root = _root(filesystem_root)
    profile, profile_sha256 = _profile(
        root,
        mode=mode,
        require_root_owner=_require_root_owner,
    )
    if mode == "yubihsm-connector":
        executable = _executable(
            root,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_PATH,
            require_root_owner=_require_root_owner,
        )
        arguments = (
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_PATH,
            "--listen",
            "127.0.0.1:12345",
            "--serial",
            str(profile.yubihsm_serial),
            "--enable-host-header-allowlist",
            "--host-header-allowlist",
            "127.0.0.1:12345,localhost:12345",
        )
    else:
        executable = _executable(
            root,
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_PATH,
            require_root_owner=_require_root_owner,
        )
        interface = _ptp_interface(root)
        arguments = (
            NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_PATH,
            "--interface",
            interface,
            "--clientOnly=1",
            f"--domainNumber={profile.ptp_domain_number}",
            f"--uds_address={profile.ptp_uds_path}",
            "--uds_file_mode=0660",
            "--time_stamping=hardware",
            "--logging_level=6",
        )
    return Nano3FixtureK230MonotonicAuthorityDependencyCommand(
        mode=mode,
        executable=executable,
        arguments=arguments,
        environment=tuple(sorted(_ENVIRONMENT.items())),
        hardware_profile=profile,
        hardware_profile_sha256=profile_sha256,
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    _filesystem_root: Path = Path("/"),
    _build: Callable[..., Nano3FixtureK230MonotonicAuthorityDependencyCommand] = (
        build_nano3_fixture_k230_monotonic_authority_dependency_command
    ),
    _exec: Nano3FixtureK230MonotonicAuthorityExec = os.execve,
    _stderr: TextIO | None = None,
) -> int:
    selected = list(sys.argv[1:] if argv is None else argv)
    error = sys.stderr if _stderr is None else _stderr
    if len(selected) != 1 or selected[0] not in (
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_MODES
    ):
        print("nano3 authority dependency: exact fixed mode is required", file=error)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_USAGE_EXIT
    try:
        command = _build(mode=selected[0], filesystem_root=_filesystem_root)
        _exec(
            command.executable.as_posix(),
            command.arguments,
            dict(command.environment),
        )
        raise Nano3FixtureK230MonotonicAuthorityDependencyError(
            "authority dependency exec unexpectedly returned"
        )
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            print("nano3 authority dependency: launch interrupted", file=error)
        else:
            print(f"nano3 authority dependency failed closed: {exc}", file=error)
        return NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_RUNTIME_EXIT


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_MODES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_USAGE_EXIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_RUNTIME_EXIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_YUBIHSM_CONNECTOR_LAUNCHER",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PTP4L_LAUNCHER",
    "Nano3FixtureK230MonotonicAuthorityDependencyError",
    "Nano3FixtureK230MonotonicAuthorityDependencyCommand",
    "Nano3FixtureK230MonotonicAuthorityExec",
    "build_nano3_fixture_k230_monotonic_authority_yubihsm_connector_launcher",
    "build_nano3_fixture_k230_monotonic_authority_ptp4l_launcher",
    "build_nano3_fixture_k230_monotonic_authority_dependency_command",
    "main",
]
