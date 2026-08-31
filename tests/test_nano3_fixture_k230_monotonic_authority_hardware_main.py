# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import io
import runpy
from pathlib import Path

import pytest

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_hardware_main as main


_CREDENTIAL_TEST = runpy.run_path(
    str(Path(__file__).with_name("test_nano3_fixture_k230_monotonic_authority_credentials.py"))
)
_stage = _CREDENTIAL_TEST["_stage"]


def _args() -> list[str]:
    return [
        "--stdio-v1",
        "--config",
        main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH,
    ]


class _Provider:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.entered = False
        self.closed = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, _type, _value, _traceback):
        self.closed = True

    def current(self) -> int:
        return 11

    def advance(self) -> int:
        return 12

    def sign(self, payload: bytes) -> bytes:
        return payload[:64]

    def trusted_time_clock(self) -> int:
        return 1_787_465_600_000_000_000

    def trusted_time_uncertainty(self) -> int:
        return 26_000_000


def test_launcher_is_exact_isolated_python_entrypoint() -> None:
    launcher = main.build_nano3_fixture_k230_monotonic_authority_hardware_launcher()

    assert launcher == main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_LAUNCHER
    assert launcher.startswith(b"#!/usr/bin/python3 -I\n")
    assert b"nano3_fixture_k230_monotonic_authority_hardware_main import main" in launcher
    assert launcher.endswith(b"raise SystemExit(main())\n")
    assert b"PYTHONPATH" not in launcher
    assert b"PRIVATE KEY" not in launcher


def test_exact_arguments_are_required_before_credentials_load(tmp_path: Path) -> None:
    for arguments in (
        [],
        ["--stdio-v1"],
        ["--config", main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_CONFIG_PATH],
        ["--stdio-v1", "--config", "/tmp/hardware.json"],
        [*_args(), "--debug"],
    ):
        calls: list[str] = []
        stderr = io.StringIO()
        result = main.main(
            arguments,
            _filesystem_root=tmp_path.resolve(),
            _load_credentials=lambda **_kwargs: calls.append("credentials"),
            _stderr=stderr,
        )
        assert result == main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_USAGE_EXIT
        assert calls == []
        assert "exact --stdio-v1 --config" in stderr.getvalue()


def test_verified_package_constructs_serves_and_closes_provider(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, profile, _built, _material, root, _directory = _stage(tmp_path, monkeypatch)
    providers: list[_Provider] = []
    served: list[dict[str, object]] = []
    input_stream = io.BytesIO(b"")
    output_stream = io.BytesIO()

    def provider_factory(**kwargs):
        provider = _Provider(**kwargs)
        providers.append(provider)
        return provider

    def serve(**kwargs):
        served.append(kwargs)
        assert kwargs["adapter_profile"].authority_profile.authority_id == profile.authority_id
        assert kwargs["adapter_profile"].counter_resource_id == profile.counter_resource_id
        assert kwargs["time_profile"].time_source_id == profile.trusted_time_source_id
        assert kwargs["input_stream"] is input_stream
        assert kwargs["output_stream"] is output_stream
        provider = providers[0]
        assert kwargs["counter_reader"] == provider.current
        assert kwargs["counter_advancer"] == provider.advance
        assert kwargs["signer"] == provider.sign
        assert kwargs["trusted_time_clock"] == provider.trusted_time_clock
        assert kwargs["trusted_time_uncertainty"] == provider.trusted_time_uncertainty

    stderr = io.StringIO()
    result = main.main(
        _args(),
        _filesystem_root=root,
        _provider_factory=provider_factory,
        _serve=serve,
        _stdin=input_stream,
        _stdout=output_stream,
        _stderr=stderr,
    )

    assert result == 0, stderr.getvalue()
    assert len(providers) == 1
    provider = providers[0]
    assert provider.entered is True
    assert provider.closed is True
    assert provider.kwargs["profile"].authority_id == profile.authority_id
    assert provider.kwargs["yubihsm_auth_private_key_path"].is_file()
    assert provider.kwargs["tpm2_nv_auth_value_path"].is_file()
    assert len(served) == 1
    assert stderr.getvalue() == ""


def test_provider_failure_refuses_stdio_service(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, _material, root, _directory = _stage(tmp_path, monkeypatch)
    served: list[str] = []
    stderr = io.StringIO()

    def refuse(**_kwargs):
        raise RuntimeError("synthetic hardware identity mismatch")

    result = main.main(
        _args(),
        _filesystem_root=root,
        _provider_factory=refuse,
        _serve=lambda **_kwargs: served.append("serve"),
        _stderr=stderr,
    )

    assert result == main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_HARDWARE_RUNTIME_EXIT
    assert served == []
    assert "failed closed" in stderr.getvalue()
    assert "synthetic hardware identity mismatch" in stderr.getvalue()


def test_termination_returns_success_after_provider_shutdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _item, _profile, _built, _material, root, _directory = _stage(tmp_path, monkeypatch)
    providers: list[_Provider] = []

    def provider_factory(**kwargs):
        provider = _Provider(**kwargs)
        providers.append(provider)
        return provider

    def terminate(**_kwargs):
        raise main._TerminationRequested

    result = main.main(
        _args(),
        _filesystem_root=root,
        _provider_factory=provider_factory,
        _serve=terminate,
        _stderr=io.StringIO(),
    )

    assert result == 0
    assert len(providers) == 1
    assert providers[0].entered is True
    assert providers[0].closed is True
