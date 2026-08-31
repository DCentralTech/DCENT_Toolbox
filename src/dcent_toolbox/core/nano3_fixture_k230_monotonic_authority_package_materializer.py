# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Privileged, transactional activation of a signed Nano 3 authority package.

The immutable authority image contains zero-length, root-owned placeholders at
every package install path.  This module verifies a deployment-specific package
from one external Ed25519 trust pin, stages its exact bytes on volatile storage,
and overlays the package archive and payloads with read-only file bind mounts.

Activation is deliberately separate from package verification.  A verified
archive does not prove installation, hardware custody, device contact, or a
mutation authorization.  Any mount or post-mount verification failure unmounts
the complete partial transaction in reverse order.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable, Tuple

from dcent_toolbox.core.nano3_fixture_k230_monotonic_authority_package import (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_ARTIFACT_BYTES,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES,
    Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    Nano3FixtureK230MonotonicAuthorityPackageError,
    load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_INPUT_PATH = (
    "/run/dcent/nano3-authority-input/package.ustar"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_UNIT = (
    "dcent-nano3-k230-monotonic-authority-materialize.service"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_CREDENTIAL_DIRECTORY = (
    f"/run/credentials/{NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_UNIT}"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_TRUST_PIN_PATH = (
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_CREDENTIAL_DIRECTORY
    + "/deployment-trust-pin"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH = (
    "/usr/share/dcent/nano3-k230-monotonic-authority-package.ustar"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STAGING_ROOT = (
    "/run/dcent/nano3-authority-package"
)

_PACKAGE_PURPOSE = "package_archive"
_PACKAGE_MODE = 0o444
_STAGING_PARENT_MODE = 0o700
_MS_RDONLY = 1
_MS_NOSUID = 2
_MS_NODEV = 4
_MS_NOEXEC = 8
_MS_REMOUNT = 32
_MS_BIND = 4096
_UMOUNT_NOFOLLOW = 8


class Nano3FixtureK230MonotonicAuthorityMaterializerError(RuntimeError):
    """The privileged package activation transaction failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityMaterializedFile:
    purpose: str
    staged_path: Path
    install_path: Path
    sha256: str
    size_bytes: int
    mode: int
    executable: bool
    read_only_bind_verified: bool = field(default=True, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityMaterializedPackage:
    loaded_package: Nano3FixtureK230MonotonicAuthorityLoadedPackage
    package_sha256: str
    staging_directory: Path
    files: Tuple[Nano3FixtureK230MonotonicAuthorityMaterializedFile, ...]
    external_trust_pin_verified: bool = field(default=True, init=False)
    canonical_package_verified: bool = field(default=True, init=False)
    staged_bytes_verified: bool = field(default=True, init=False)
    writable_staging_aliases_removed: bool = field(default=True, init=False)
    read_only_bind_mounts_verified: bool = field(default=True, init=False)
    installed_artifacts_verified: bool = field(default=True, init=False)
    authority_image_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230MonotonicAuthorityBindMount = Callable[[Path, Path, bool], None]
Nano3FixtureK230MonotonicAuthorityUnmount = Callable[[Path], None]
Nano3FixtureK230MonotonicAuthorityMountVerifier = Callable[
    [Path, str, int, int, bool], None
]


def _root(root: Path) -> Path:
    if not isinstance(root, Path) or not root.is_absolute():
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority materializer filesystem root must be absolute"
        )
    try:
        metadata = root.lstat()
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"authority materializer filesystem root is unavailable: {exc}"
        ) from exc
    if not stat.S_ISDIR(metadata.st_mode) or root.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority materializer filesystem root must be a real directory"
        )
    return root


def _mapped(root: Path, absolute_posix_path: str) -> Path:
    pure = PurePosixPath(absolute_posix_path)
    if not pure.is_absolute() or ".." in pure.parts or str(pure) != absolute_posix_path:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority materializer path is not canonical absolute POSIX"
        )
    return root.joinpath(*pure.parts[1:])


def _walk_without_symlinks(root: Path, path: Path, *, include_leaf: bool) -> None:
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority materializer path escapes its filesystem root"
        ) from exc
    parts = relative.parts if include_leaf else relative.parts[:-1]
    cursor = root
    for position, component in enumerate(parts):
        cursor = cursor / component
        try:
            metadata = cursor.lstat()
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority materializer path component is unavailable: {cursor}: {exc}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority materializer path crosses a symlink: {cursor}"
            )
        if position < len(parts) - 1 and not stat.S_ISDIR(metadata.st_mode):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority materializer path parent is not a directory: {cursor}"
            )


def _owner(metadata: os.stat_result, *, root_owned: bool, context: str) -> None:
    if os.name == "nt" or not root_owned:
        return
    if metadata.st_uid != 0 or metadata.st_gid != 0:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} must be owned by root:root"
        )


def _read_regular(
    path: Path,
    *,
    context: str,
    maximum: int,
    exact_size: int | None = None,
    exact_mode: int | None = None,
    private: bool = False,
    root_owned: bool,
) -> bytes:
    if path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} must not be a symlink"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} cannot be opened: {exc}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or not 0 < metadata.st_size <= maximum
            or (exact_size is not None and metadata.st_size != exact_size)
        ):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"{context} metadata differs"
            )
        _owner(metadata, root_owned=root_owned, context=context)
        if os.name != "nt":
            mode = stat.S_IMODE(metadata.st_mode)
            if exact_mode is not None and mode != exact_mode:
                raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                    f"{context} mode differs"
                )
            if private and mode & 0o077:
                raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                    f"{context} is accessible by group or other users"
                )
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                    f"{context} is truncated"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"{context} changed while reading"
            )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _placeholder(
    root: Path,
    path: Path,
    *,
    mode: int,
    root_owned: bool,
    context: str,
) -> None:
    _walk_without_symlinks(root, path, include_leaf=False)
    if path.is_symlink():
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} placeholder must not be a symlink"
        )
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} placeholder cannot be opened: {exc}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size != 0
        ):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"{context} placeholder metadata differs"
            )
        _owner(metadata, root_owned=root_owned, context=f"{context} placeholder")
        if os.name != "nt" and stat.S_IMODE(metadata.st_mode) != mode:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"{context} placeholder mode differs"
            )
    finally:
        os.close(descriptor)


def _ensure_staging_parent(root: Path, *, root_owned: bool) -> Path:
    run = _mapped(root, "/run")
    _walk_without_symlinks(root, run, include_leaf=True)
    parent = _mapped(root, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STAGING_ROOT)
    cursor = run
    for component in parent.relative_to(run).parts:
        cursor = cursor / component
        try:
            os.mkdir(cursor, _STAGING_PARENT_MODE)
        except FileExistsError:
            pass
        except OSError as exc:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority staging parent cannot be created: {cursor}: {exc}"
            ) from exc
        metadata = cursor.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority staging parent is not a real directory: {cursor}"
            )
        _owner(metadata, root_owned=root_owned, context="authority staging parent")
        if os.name != "nt" and stat.S_IMODE(metadata.st_mode) != _STAGING_PARENT_MODE:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                "authority staging parent mode differs"
            )
    return parent


def _write_staged(
    path: Path,
    payload: bytes,
    *,
    mode: int,
    root_owned: bool,
    context: str,
) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, mode)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} staging file cannot be created: {exc}"
        ) from exc
    try:
        if os.name != "nt":
            os.fchmod(descriptor, mode)
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                    f"{context} staging write made no progress"
                )
            view = view[written:]
        os.fsync(descriptor)
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_size != len(payload)
        ):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"{context} staged metadata differs"
            )
        _owner(metadata, root_owned=root_owned, context=f"{context} staged file")
        if os.name != "nt" and stat.S_IMODE(metadata.st_mode) != mode:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"{context} staged mode differs"
            )
    finally:
        os.close(descriptor)
    verified = _read_regular(
        path,
        context=f"{context} staged file",
        maximum=max(len(payload), 1),
        exact_size=len(payload),
        exact_mode=mode,
        root_owned=root_owned,
    )
    if verified != payload:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context} staged bytes differ"
        )


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _cleanup_staging(directory: Path, files: Iterable[Path]) -> None:
    for path in reversed(tuple(files)):
        try:
            if os.name == "nt":
                path.chmod(0o600)
            path.unlink()
        except FileNotFoundError:
            pass
    try:
        directory.rmdir()
    except FileNotFoundError:
        pass


def _materialization_files(
    loaded: Nano3FixtureK230MonotonicAuthorityLoadedPackage,
    *,
    filesystem_root: Path,
    staging_directory: Path,
) -> tuple[tuple[str, bytes, Path, Path, str, int, bool], ...]:
    package = loaded.package
    package_sha256 = hashlib.sha256(package.package_bytes).hexdigest()
    values = [
        (
            _PACKAGE_PURPOSE,
            package.package_bytes,
            staging_directory / "package.ustar",
            _mapped(
                filesystem_root,
                NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH,
            ),
            package_sha256,
            _PACKAGE_MODE,
            False,
        )
    ]
    payloads = dict(package.payloads)
    for position, artifact in enumerate(package.envelope.profile.artifacts):
        payload = payloads[artifact.purpose]
        executable = bool(artifact.mode & 0o111)
        values.append(
            (
                artifact.purpose,
                payload,
                staging_directory / f"{position:02d}-{artifact.purpose}",
                _mapped(filesystem_root, artifact.install_path),
                artifact.sha256,
                artifact.mode,
                executable,
            )
        )
    return tuple(values)


def materialize_nano3_fixture_k230_monotonic_authority_package(
    *,
    package_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    filesystem_root: Path,
    bind_mount: Nano3FixtureK230MonotonicAuthorityBindMount,
    unmount: Nano3FixtureK230MonotonicAuthorityUnmount,
    verify_mount: Nano3FixtureK230MonotonicAuthorityMountVerifier,
    _require_root_ownership: bool = True,
) -> Nano3FixtureK230MonotonicAuthorityMaterializedPackage:
    """Verify, stage, bind, and post-verify one all-or-none package activation."""

    if not all(callable(item) for item in (bind_mount, unmount, verify_mount)):
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority materializer mount operations must be callable"
        )
    root = _root(filesystem_root)
    try:
        loaded = load_nano3_fixture_k230_monotonic_authority_package_from_trust_pin(
            package_bytes=package_bytes,
            pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        )
    except Nano3FixtureK230MonotonicAuthorityPackageError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"authority package verification failed closed: {exc}"
        ) from exc
    package_sha256 = hashlib.sha256(loaded.package.package_bytes).hexdigest()
    staging_parent = _ensure_staging_parent(
        root,
        root_owned=_require_root_ownership,
    )
    staging_directory = staging_parent / package_sha256
    try:
        os.mkdir(staging_directory, _STAGING_PARENT_MODE)
    except OSError as exc:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"authority staging transaction cannot be created: {exc}"
        ) from exc
    files = _materialization_files(
        loaded,
        filesystem_root=root,
        staging_directory=staging_directory,
    )
    staged_paths: list[Path] = []
    mounted_paths: list[Path] = []
    results: list[Nano3FixtureK230MonotonicAuthorityMaterializedFile] = []
    try:
        for purpose, payload, staged, install, digest, mode, _executable in files:
            _placeholder(
                root,
                install,
                mode=mode,
                root_owned=_require_root_ownership,
                context=f"authority {purpose}",
            )
            if hashlib.sha256(payload).hexdigest() != digest:
                raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                    f"authority {purpose} payload differs after package verification"
                )
        for purpose, payload, staged, _install, _digest, mode, _executable in files:
            _write_staged(
                staged,
                payload,
                mode=mode,
                root_owned=_require_root_ownership,
                context=f"authority {purpose}",
            )
            staged_paths.append(staged)
        _fsync_directory(staging_directory)
        for purpose, payload, staged, install, digest, mode, executable in files:
            bind_mount(staged, install, executable)
            mounted_paths.append(install)
            verify_mount(install, digest, len(payload), mode, executable)
            results.append(
                Nano3FixtureK230MonotonicAuthorityMaterializedFile(
                    purpose=purpose,
                    staged_path=staged,
                    install_path=install,
                    sha256=digest,
                    size_bytes=len(payload),
                    mode=mode,
                    executable=executable,
                )
            )
        # A read-only bind is a per-mount property.  Leaving the original
        # staging pathname reachable would retain a writable alias to the same
        # inode for privileged callers.  Once every target is verified, unlink
        # all source dentries; the bind mounts pin the inodes until unmount.
        _cleanup_staging(staging_directory, staged_paths)
    except BaseException as exc:
        rollback_errors: list[str] = []
        for path in reversed(mounted_paths):
            try:
                unmount(path)
            except BaseException as rollback_exc:
                rollback_errors.append(f"{path}: {rollback_exc}")
        if not rollback_errors:
            try:
                _cleanup_staging(staging_directory, staged_paths)
            except OSError as cleanup_exc:
                rollback_errors.append(f"staging cleanup: {cleanup_exc}")
        detail = f"authority package materialization failed closed: {exc}"
        if rollback_errors:
            detail += "; rollback incomplete: " + "; ".join(rollback_errors)
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(detail) from exc
    return Nano3FixtureK230MonotonicAuthorityMaterializedPackage(
        loaded_package=loaded,
        package_sha256=package_sha256,
        staging_directory=staging_directory,
        files=tuple(results),
    )


def _decode_mountinfo_path(value: str) -> str:
    replacements = {"\\040": " ", "\\011": "\t", "\\012": "\n", "\\134": "\\"}
    for escaped, decoded in replacements.items():
        value = value.replace(escaped, decoded)
    return value


class LinuxNano3FixtureK230MonotonicAuthorityBindMounts:
    """Linux mount(2) implementation with read-only per-file post-verification."""

    def __init__(self, *, mountinfo_path: Path = Path("/proc/self/mountinfo")) -> None:
        if os.name != "posix" or not Path("/proc/self").is_dir():
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                "authority bind mounting requires Linux"
            )
        self.mountinfo_path = mountinfo_path
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._mount = self._libc.mount
        self._mount.argtypes = (
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_ulong,
            ctypes.c_void_p,
        )
        self._mount.restype = ctypes.c_int
        self._umount2 = self._libc.umount2
        self._umount2.argtypes = (ctypes.c_char_p, ctypes.c_int)
        self._umount2.restype = ctypes.c_int

    @staticmethod
    def _error(context: str) -> Nano3FixtureK230MonotonicAuthorityMaterializerError:
        code = ctypes.get_errno()
        return Nano3FixtureK230MonotonicAuthorityMaterializerError(
            f"{context}: [Errno {code}] {os.strerror(code)}"
        )

    def bind_read_only(self, source: Path, target: Path, executable: bool) -> None:
        source_raw = os.fsencode(source)
        target_raw = os.fsencode(target)
        if self._mount(source_raw, target_raw, None, _MS_BIND, None) != 0:
            raise self._error(f"authority bind mount failed for {target}")
        flags = _MS_BIND | _MS_REMOUNT | _MS_RDONLY | _MS_NOSUID | _MS_NODEV
        if not executable:
            flags |= _MS_NOEXEC
        if self._mount(None, target_raw, None, flags, None) != 0:
            original = self._error(f"authority read-only remount failed for {target}")
            if self._umount2(target_raw, _UMOUNT_NOFOLLOW) != 0:
                raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                    f"{original}; immediate unmount also failed: {self._error(str(target))}"
                ) from original
            raise original

    def unmount(self, target: Path) -> None:
        if self._umount2(os.fsencode(target), _UMOUNT_NOFOLLOW) != 0:
            raise self._error(f"authority unmount failed for {target}")

    def _mount_options(self, target: Path) -> frozenset[str]:
        expected = target.as_posix()
        try:
            lines = self.mountinfo_path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError) as exc:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority mount table cannot be read: {exc}"
            ) from exc
        matches: list[frozenset[str]] = []
        for line in lines:
            before, separator, _after = line.partition(" - ")
            fields = before.split()
            if not separator or len(fields) < 6:
                continue
            if _decode_mountinfo_path(fields[4]) == expected:
                matches.append(frozenset(fields[5].split(",")))
        if len(matches) != 1:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority target is not one exact mount point: {target}"
            )
        return matches[0]

    def verify(
        self,
        target: Path,
        expected_sha256: str,
        expected_size: int,
        expected_mode: int,
        executable: bool,
    ) -> None:
        raw = _read_regular(
            target,
            context="authority materialized target",
            maximum=max(expected_size, 1),
            exact_size=expected_size,
            exact_mode=expected_mode,
            root_owned=True,
        )
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                "authority materialized target hash differs"
            )
        options = self._mount_options(target)
        required = {"ro", "nosuid", "nodev"}
        if not executable:
            required.add("noexec")
        if not required.issubset(options) or (executable and "noexec" in options):
            raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
                f"authority materialized target mount options differ: {target}"
            )


def activate_nano3_fixture_k230_monotonic_authority_package(
    *,
    filesystem_root: Path = Path("/"),
    mount_operations: LinuxNano3FixtureK230MonotonicAuthorityBindMounts | None = None,
) -> Nano3FixtureK230MonotonicAuthorityMaterializedPackage:
    """Read only the fixed production inputs and perform privileged activation."""

    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority package activation requires Linux root"
        )
    root = _root(filesystem_root)
    package_path = _mapped(
        root,
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_INPUT_PATH,
    )
    trust_pin_path = _mapped(
        root,
        NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_TRUST_PIN_PATH,
    )
    _walk_without_symlinks(root, package_path, include_leaf=False)
    _walk_without_symlinks(root, trust_pin_path, include_leaf=False)
    package_bytes = _read_regular(
        package_path,
        context="authority external package",
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_PACKAGE_BYTES,
        exact_mode=_PACKAGE_MODE,
        root_owned=True,
    )
    trust_pin = _read_regular(
        trust_pin_path,
        context="authority external trust pin",
        maximum=32,
        exact_size=32,
        private=True,
        root_owned=True,
    )
    operations = (
        LinuxNano3FixtureK230MonotonicAuthorityBindMounts()
        if mount_operations is None
        else mount_operations
    )
    if not isinstance(
        operations,
        LinuxNano3FixtureK230MonotonicAuthorityBindMounts,
    ):
        raise Nano3FixtureK230MonotonicAuthorityMaterializerError(
            "authority production mount operations are not exact Linux operations"
        )
    return materialize_nano3_fixture_k230_monotonic_authority_package(
        package_bytes=package_bytes,
        pinned_deployment_authority_public_key=trust_pin,
        filesystem_root=root,
        bind_mount=operations.bind_read_only,
        unmount=operations.unmount,
        verify_mount=operations.verify,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_INPUT_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_UNIT",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_CREDENTIAL_DIRECTORY",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_TRUST_PIN_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STAGING_ROOT",
    "Nano3FixtureK230MonotonicAuthorityMaterializerError",
    "Nano3FixtureK230MonotonicAuthorityMaterializedFile",
    "Nano3FixtureK230MonotonicAuthorityMaterializedPackage",
    "Nano3FixtureK230MonotonicAuthorityBindMount",
    "Nano3FixtureK230MonotonicAuthorityUnmount",
    "Nano3FixtureK230MonotonicAuthorityMountVerifier",
    "LinuxNano3FixtureK230MonotonicAuthorityBindMounts",
    "materialize_nano3_fixture_k230_monotonic_authority_package",
    "activate_nano3_fixture_k230_monotonic_authority_package",
]
