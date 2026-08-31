# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
import os
import runpy
import stat
import tempfile
from pathlib import Path

import pytest

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_package_materializer as materializer,
)
from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_package_materializer_main as materializer_main,
)


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]


class _FakeMounts:
    def __init__(self, *, fail_bind_at: int | None = None, fail_verify_at: int | None = None):
        self.fail_bind_at = fail_bind_at
        self.fail_verify_at = fail_verify_at
        self.bind_calls: list[tuple[Path, Path, bool]] = []
        self.verify_calls: list[tuple[Path, str, int, int, bool]] = []
        self.unmount_calls: list[Path] = []
        self._modes: dict[Path, int] = {}

    @staticmethod
    def _replace(path: Path, raw: bytes, mode: int) -> None:
        if os.name != "nt":
            path.chmod(0o600)
        path.write_bytes(raw)
        if os.name != "nt":
            path.chmod(mode)

    def bind(self, source: Path, target: Path, executable: bool) -> None:
        position = len(self.bind_calls) + 1
        if position == self.fail_bind_at:
            raise OSError("synthetic bind refusal")
        mode = stat.S_IMODE(target.stat().st_mode)
        self._modes[target] = mode
        self._replace(target, source.read_bytes(), mode)
        self.bind_calls.append((source, target, executable))

    def verify(
        self,
        target: Path,
        digest: str,
        size: int,
        mode: int,
        executable: bool,
    ) -> None:
        self.verify_calls.append((target, digest, size, mode, executable))
        if len(self.verify_calls) == self.fail_verify_at:
            raise OSError("synthetic post-mount refusal")
        raw = target.read_bytes()
        assert len(raw) == size
        assert hashlib.sha256(raw).hexdigest() == digest
        if os.name != "nt":
            assert stat.S_IMODE(target.stat().st_mode) == mode
        assert executable is bool(mode & 0o111)

    def unmount(self, target: Path) -> None:
        self.unmount_calls.append(target)
        self._replace(target, b"", self._modes[target])


def _root_with_placeholders(tmp_path: Path, built) -> Path:
    root = tmp_path / "authority-root"
    root.mkdir()
    (root / "run").mkdir(mode=0o755)
    entries = [
        (
            materializer.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH,
            0o444,
        ),
        *((artifact.install_path, artifact.mode) for artifact in built.envelope.profile.artifacts),
    ]
    for absolute, mode in entries:
        path = root.joinpath(*Path(absolute).parts[1:])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        if os.name != "nt":
            path.chmod(mode)
    return root.resolve()


def _materialize(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mounts: _FakeMounts):
    _item, _controller, profile, _envelope, _payloads, built = _package_case(
        tmp_path,
        monkeypatch,
    )
    root = _root_with_placeholders(tmp_path, built)
    result = materializer.materialize_nano3_fixture_k230_monotonic_authority_package(
        package_bytes=built.package_bytes,
        pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
        filesystem_root=root,
        bind_mount=mounts.bind,
        unmount=mounts.unmount,
        verify_mount=mounts.verify,
        _require_root_ownership=False,
    )
    return profile, built, root, result


def test_signed_package_is_staged_and_bound_as_one_non_authorizing_transaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mounts = _FakeMounts()
    profile, built, root, result = _materialize(tmp_path, monkeypatch, mounts)

    assert result.package_sha256 == hashlib.sha256(built.package_bytes).hexdigest()
    assert result.loaded_package.package == built
    assert len(result.files) == len(profile.artifacts) + 1
    assert tuple(item.purpose for item in result.files) == (
        "package_archive",
        *(artifact.purpose for artifact in profile.artifacts),
    )
    assert len(mounts.bind_calls) == len(result.files)
    assert len(mounts.verify_calls) == len(result.files)
    assert mounts.unmount_calls == []
    assert all(item.staged_path.parent == result.staging_directory for item in result.files)
    assert all(not item.staged_path.exists() for item in result.files)
    assert not result.staging_directory.exists()
    assert all(item.read_only_bind_verified is True for item in result.files)
    assert result.external_trust_pin_verified is True
    assert result.canonical_package_verified is True
    assert result.staged_bytes_verified is True
    assert result.writable_staging_aliases_removed is True
    assert result.read_only_bind_mounts_verified is True
    assert result.installed_artifacts_verified is True
    assert result.authority_image_proven is False
    assert result.protected_hardware_proven is False
    assert result.deployed_authority_proven is False
    assert result.authorizes_device_contact is False
    assert result.authorizes_mutation is False
    archive = root.joinpath(
        *Path(
            materializer.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PACKAGE_ARCHIVE_PATH
        ).parts[1:]
    )
    assert archive.read_bytes() == built.package_bytes


def test_wrong_external_trust_pin_fails_before_staging_or_mounting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _item, _controller, _profile, _envelope, _payloads, built = _package_case(
        tmp_path,
        monkeypatch,
    )
    root = _root_with_placeholders(tmp_path, built)
    mounts = _FakeMounts()

    with pytest.raises(
        materializer.Nano3FixtureK230MonotonicAuthorityMaterializerError,
        match="signature is invalid",
    ):
        materializer.materialize_nano3_fixture_k230_monotonic_authority_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=b"x" * 32,
            filesystem_root=root,
            bind_mount=mounts.bind,
            unmount=mounts.unmount,
            verify_mount=mounts.verify,
            _require_root_ownership=False,
        )

    assert mounts.bind_calls == []
    assert not root.joinpath(
        *Path(materializer.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STAGING_ROOT).parts[1:]
    ).exists()


@pytest.mark.parametrize("mutation", ["nonempty", "hardlink"])
def test_inexact_placeholder_fails_before_any_mount(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: str,
) -> None:
    _item, _controller, profile, _envelope, _payloads, built = _package_case(
        tmp_path,
        monkeypatch,
    )
    root = _root_with_placeholders(tmp_path, built)
    target = root.joinpath(*Path(profile.artifacts[0].install_path).parts[1:])
    if mutation == "nonempty":
        if os.name != "nt":
            target.chmod(0o600)
        target.write_bytes(b"not a placeholder")
    else:
        alias = target.with_name(target.name + ".alias")
        os.link(target, alias)
    mounts = _FakeMounts()

    with pytest.raises(
        materializer.Nano3FixtureK230MonotonicAuthorityMaterializerError,
        match="placeholder metadata differs",
    ):
        materializer.materialize_nano3_fixture_k230_monotonic_authority_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            filesystem_root=root,
            bind_mount=mounts.bind,
            unmount=mounts.unmount,
            verify_mount=mounts.verify,
            _require_root_ownership=False,
        )

    assert mounts.bind_calls == []
    staging = root.joinpath(
        *Path(materializer.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STAGING_ROOT).parts[1:]
    )
    assert list(staging.iterdir()) == []


@pytest.mark.parametrize("failure", ["bind", "verify"])
def test_partial_activation_unmounts_every_completed_bind_in_reverse_order(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    _item, _controller, profile, _envelope, _payloads, built = _package_case(
        tmp_path,
        monkeypatch,
    )
    root = _root_with_placeholders(tmp_path, built)
    mounts = _FakeMounts(
        fail_bind_at=3 if failure == "bind" else None,
        fail_verify_at=3 if failure == "verify" else None,
    )

    with pytest.raises(
        materializer.Nano3FixtureK230MonotonicAuthorityMaterializerError,
        match="materialization failed closed",
    ):
        materializer.materialize_nano3_fixture_k230_monotonic_authority_package(
            package_bytes=built.package_bytes,
            pinned_deployment_authority_public_key=profile.deployment_authority_public_key,
            filesystem_root=root,
            bind_mount=mounts.bind,
            unmount=mounts.unmount,
            verify_mount=mounts.verify,
            _require_root_ownership=False,
        )

    expected_completed = 2 if failure == "bind" else 3
    completed_targets = [target for _source, target, _executable in mounts.bind_calls]
    assert len(completed_targets) == expected_completed
    assert mounts.unmount_calls == list(reversed(completed_targets))
    assert all(target.read_bytes() == b"" for target in completed_targets)
    staging = root.joinpath(
        *Path(materializer.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_STAGING_ROOT).parts[1:]
    )
    assert list(staging.iterdir()) == []


def test_mountinfo_parser_requires_one_exact_mountpoint_and_decodes_spaces(tmp_path: Path) -> None:
    mountinfo = tmp_path / "mountinfo"
    mountinfo.write_text(
        "35 23 0:31 /source /target\\040with\\040space ro,nosuid,nodev,noexec - ext4 /dev/vda2 ro\n",
        encoding="utf-8",
    )
    operations = object.__new__(
        materializer.LinuxNano3FixtureK230MonotonicAuthorityBindMounts
    )
    operations.mountinfo_path = mountinfo

    assert operations._mount_options(Path("/target with space")) == frozenset(
        {"ro", "nosuid", "nodev", "noexec"}
    )
    with pytest.raises(
        materializer.Nano3FixtureK230MonotonicAuthorityMaterializerError,
        match="not one exact mount point",
    ):
        operations._mount_options(Path("/not-mounted"))


@pytest.mark.skipif(
    os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0,
    reason="requires privileged Linux file bind mounts",
)
def test_linux_read_only_bind_survives_source_unlink_and_reveals_placeholder_on_unmount(
) -> None:
    # Keep this on the container's native Linux storage.  Docker Desktop's
    # Windows-shared filesystem does not preserve an unlinked source dentry,
    # while the production authority stages on native /run tmpfs.
    with tempfile.TemporaryDirectory(prefix="dcent-nano3-bind-", dir="/tmp") as temporary:
        directory = Path(temporary)
        source = directory / "source"
        target = directory / "target"
        payload = b"immutable authority payload\n"
        source.write_bytes(payload)
        target.touch()
        source.chmod(0o444)
        target.chmod(0o444)
        operations = materializer.LinuxNano3FixtureK230MonotonicAuthorityBindMounts()
        mounted = False
        try:
            operations.bind_read_only(source, target, False)
            mounted = True
            operations.verify(
                target,
                hashlib.sha256(payload).hexdigest(),
                len(payload),
                0o444,
                False,
            )
            source.unlink()
            assert target.read_bytes() == payload
            with pytest.raises(OSError):
                target.write_bytes(b"mutated")
        finally:
            if mounted:
                operations.unmount(target)
        assert target.read_bytes() == b""


def test_materializer_launcher_and_main_are_fixed_and_fail_closed() -> None:
    launcher = (
        materializer_main.build_nano3_fixture_k230_monotonic_authority_materializer_launcher()
    )
    assert launcher.startswith(b"#!/usr/bin/python3 -I\n")
    assert b"package_materializer_main import main" in launcher
    assert b"PYTHONPATH" not in launcher
    assert b"PRIVATE KEY" not in launcher

    for arguments in (["--package", "/tmp/package"], ["--help"]):
        stderr = io.StringIO()
        calls: list[object] = []
        result = materializer_main.main(
            arguments,
            _filesystem_root=Path("/").resolve(),
            _activate=lambda **kwargs: calls.append(kwargs),
            _stderr=stderr,
        )
        assert result == materializer_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_USAGE_EXIT
        assert calls == []
        assert "no arguments" in stderr.getvalue()

    stderr = io.StringIO()
    result = materializer_main.main(
        [],
        _filesystem_root=Path("/").resolve(),
        _activate=lambda **_kwargs: (_ for _ in ()).throw(RuntimeError("synthetic refusal")),
        _stderr=stderr,
    )
    assert result == materializer_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MATERIALIZER_RUNTIME_EXIT
    assert "failed closed" in stderr.getvalue()
    assert "synthetic refusal" in stderr.getvalue()


def test_materializer_main_reports_only_package_hash_and_file_count() -> None:
    value = materializer.Nano3FixtureK230MonotonicAuthorityMaterializedPackage(
        loaded_package=object(),
        package_sha256="a" * 64,
        staging_directory=Path("/run/dcent/staged"),
        files=(),
    )
    stdout = io.StringIO()
    stderr = io.StringIO()

    result = materializer_main.main(
        [],
        _filesystem_root=Path("/").resolve(),
        _activate=lambda **_kwargs: value,
        _stdout=stdout,
        _stderr=stderr,
    )

    assert result == 0
    assert stdout.getvalue() == (
        "nano3 authority package materialized " + f"sha256={'a' * 64} files=0\n"
    )
    assert stderr.getvalue() == ""
