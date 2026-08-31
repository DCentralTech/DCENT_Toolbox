# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import hashlib
import io
import os
import runpy
from pathlib import Path

import pytest

from dcent_toolbox.core import (
    nano3_fixture_k230_monotonic_authority_dependencies_main as dependencies,
)


_PACKAGE_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_package.py"))
)
_package_case = _PACKAGE_TEST["_case"]


def _root(
    tmp_path: Path,
    hardware_config: bytes,
    package_bytes: bytes,
    trust_pin: bytes,
) -> Path:
    root = tmp_path / "dependency-root"
    root.mkdir(parents=True)
    config = root / "etc/dcent/nano3-k230-authority-hardware.json"
    config.parent.mkdir(parents=True)
    config.write_bytes(hardware_config)
    connector = root / "usr/bin/yubihsm-connector"
    ptp4l = root / "usr/sbin/ptp4l"
    connector.parent.mkdir(parents=True)
    ptp4l.parent.mkdir(parents=True)
    connector.write_bytes(b"synthetic connector executable\n")
    ptp4l.write_bytes(b"synthetic ptp4l executable\n")
    interface = root / "sys/class/ptp/ptp0/device/net/enp1s0"
    interface.mkdir(parents=True)
    archive = root / "usr/share/dcent/nano3-k230-monotonic-authority-package.ustar"
    archive.parent.mkdir(parents=True)
    archive.write_bytes(package_bytes)
    trust_paths = (
        root / "run/credentials/yubihsm-connector.service/deployment-trust-pin",
        root / "run/credentials/ptp4l-nano3-authority.service/deployment-trust-pin",
    )
    for trust_path in trust_paths:
        trust_path.parent.mkdir(parents=True)
        trust_path.write_bytes(trust_pin)
    if os.name != "nt":
        config.chmod(0o440)
        connector.chmod(0o555)
        ptp4l.chmod(0o555)
        archive.chmod(0o444)
        for trust_path in trust_paths:
            trust_path.chmod(0o400)
    return root.resolve()


def _case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _item, _controller, profile, _envelope, payloads, built = _package_case(
        tmp_path,
        monkeypatch,
    )
    hardware_config = payloads["hardware_adapter_config"]
    return hardware_config, _root(
        tmp_path,
        hardware_config,
        built.package_bytes,
        profile.deployment_authority_public_key,
    )


def test_yubihsm_connector_is_pinned_to_signed_serial_and_loopback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hardware_config, root = _case(tmp_path, monkeypatch)
    command = dependencies.build_nano3_fixture_k230_monotonic_authority_dependency_command(
        mode="yubihsm-connector",
        filesystem_root=root,
        _require_root_owner=False,
    )

    assert command.executable == root / "usr/bin/yubihsm-connector"
    assert command.arguments == (
        "/usr/bin/yubihsm-connector",
        "--listen",
        "127.0.0.1:12345",
        "--serial",
        "12345678",
        "--enable-host-header-allowlist",
        "--host-header-allowlist",
        "127.0.0.1:12345,localhost:12345",
    )
    assert dict(command.environment) == {
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/usr/sbin",
        "TZ": "UTC",
    }
    assert command.hardware_profile_sha256 == hashlib.sha256(hardware_config).hexdigest()
    assert command.signed_profile_consumed is True
    assert command.exact_executable_verified is True
    assert command.authorizes_device_contact is False
    assert command.authorizes_mutation is False


def test_ptp4l_is_pinned_to_ptp0_interface_signed_domain_and_client_only_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hardware_config, root = _case(tmp_path, monkeypatch)
    command = dependencies.build_nano3_fixture_k230_monotonic_authority_dependency_command(
        mode="ptp4l",
        filesystem_root=root,
        _require_root_owner=False,
    )

    assert command.executable == root / "usr/sbin/ptp4l"
    assert command.arguments == (
        "/usr/sbin/ptp4l",
        "--interface",
        "enp1s0",
        "--clientOnly=1",
        "--domainNumber=0",
        "--uds_address=/run/ptp4l.nano3-authority",
        "--uds_file_mode=0660",
        "--time_stamping=hardware",
        "--logging_level=6",
    )
    assert command.hardware_profile_sha256 == hashlib.sha256(hardware_config).hexdigest()
    assert command.authorizes_device_contact is False
    assert command.authorizes_mutation is False


def test_missing_duplicate_or_noncanonical_ptp0_interface_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _hardware_config, root = _case(tmp_path, monkeypatch)
    net = root / "sys/class/ptp/ptp0/device/net"
    (net / "enp2s0").mkdir()

    with pytest.raises(
        dependencies.Nano3FixtureK230MonotonicAuthorityDependencyError,
        match="one exact network interface",
    ):
        dependencies.build_nano3_fixture_k230_monotonic_authority_dependency_command(
            mode="ptp4l",
            filesystem_root=root,
            _require_root_owner=False,
        )


def test_profile_or_executable_tampering_fails_before_exec_vector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _hardware_config, root = _case(tmp_path, monkeypatch)
    config = root / "etc/dcent/nano3-k230-authority-hardware.json"
    if os.name != "nt":
        config.chmod(0o600)
    config.write_bytes(config.read_bytes().replace(b'"provider":', b'"providerX":', 1))
    if os.name != "nt":
        config.chmod(0o440)

    with pytest.raises(
        dependencies.Nano3FixtureK230MonotonicAuthorityDependencyError,
        match="differs from the signed package",
    ):
        dependencies.build_nano3_fixture_k230_monotonic_authority_dependency_command(
            mode="yubihsm-connector",
            filesystem_root=root,
            _require_root_owner=False,
        )

    _hardware_config, root = _case(tmp_path / "second", monkeypatch)
    connector = root / "usr/bin/yubihsm-connector"
    if os.name != "nt":
        connector.chmod(0o444)
    else:
        connector.write_bytes(b"")
    with pytest.raises(
        dependencies.Nano3FixtureK230MonotonicAuthorityDependencyError,
        match="metadata differs",
    ):
        dependencies.build_nano3_fixture_k230_monotonic_authority_dependency_command(
            mode="yubihsm-connector",
            filesystem_root=root,
            _require_root_owner=False,
        )


def test_launchers_are_fixed_and_main_execs_only_prebuilt_vector() -> None:
    yubi = dependencies.build_nano3_fixture_k230_monotonic_authority_yubihsm_connector_launcher()
    ptp = dependencies.build_nano3_fixture_k230_monotonic_authority_ptp4l_launcher()
    assert yubi.startswith(b"#!/usr/bin/python3 -I\n")
    assert yubi.endswith(b"main(['yubihsm-connector']))\n")
    assert ptp.endswith(b"main(['ptp4l']))\n")
    assert b"PYTHONPATH" not in yubi + ptp

    for arguments in ([], ["other"], ["ptp4l", "--interface", "eth0"]):
        stderr = io.StringIO()
        calls: list[object] = []
        result = dependencies.main(
            arguments,
            _build=lambda **kwargs: calls.append(kwargs),
            _exec=lambda *_args: calls.append("exec"),
            _stderr=stderr,
        )
        assert result == dependencies.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_USAGE_EXIT
        assert calls == []
        assert "exact fixed mode" in stderr.getvalue()

    command = dependencies.Nano3FixtureK230MonotonicAuthorityDependencyCommand(
        mode="ptp4l",
        executable=Path("/usr/sbin/ptp4l"),
        arguments=("/usr/sbin/ptp4l", "--clientOnly=1"),
        environment=(("LANG", "C"),),
        hardware_profile=object(),
        hardware_profile_sha256="a" * 64,
    )
    calls = []
    stderr = io.StringIO()
    result = dependencies.main(
        ["ptp4l"],
        _build=lambda **kwargs: command,
        _exec=lambda *args: calls.append(args),
        _stderr=stderr,
    )
    assert result == dependencies.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_DEPENDENCY_RUNTIME_EXIT
    assert calls == [
        (
            "/usr/sbin/ptp4l",
            ("/usr/sbin/ptp4l", "--clientOnly=1"),
            {"LANG": "C"},
        )
    ]
    assert "exec unexpectedly returned" in stderr.getvalue()
