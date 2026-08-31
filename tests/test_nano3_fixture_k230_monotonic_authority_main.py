# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import io
import uuid
from pathlib import Path

from dcent_toolbox.core import nano3_fixture_k230_monotonic_authority_main as authority_main


class _Activated:
    def __init__(self, *, stop: bool = False):
        self.stop = stop
        self.entered = False
        self.closed = False
        self.served = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, _type, _value, _traceback):
        self.closed = True

    def serve_forever(self) -> None:
        self.served = True
        if self.stop:
            raise authority_main._TerminationRequested


def _args() -> list[str]:
    return ["--config", authority_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_CONFIG_PATH]


def test_service_launcher_is_exact_isolated_python_entrypoint() -> None:
    launcher = authority_main.build_nano3_fixture_k230_monotonic_authority_service_launcher()

    assert launcher == authority_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_SERVICE_LAUNCHER
    assert launcher.startswith(b"#!/usr/bin/python3 -I\n")
    assert b"nano3_fixture_k230_monotonic_authority_main import main" in launcher
    assert launcher.endswith(b"raise SystemExit(main())\n")
    assert b"time.time" not in launcher
    assert b"PYTHONPATH" not in launcher
    assert b"PRIVATE KEY" not in launcher


def test_exact_config_argument_is_required_before_preflight(tmp_path: Path) -> None:
    for arguments in (
        [],
        ["--config"],
        ["--config", "/tmp/authority.json"],
        [*_args(), "--debug"],
    ):
        calls: list[str] = []
        stderr = io.StringIO()
        result = authority_main.main(
            arguments,
            _filesystem_root=tmp_path.resolve(),
            _preflight=lambda **_kwargs: calls.append("preflight"),
            _activate=lambda **_kwargs: calls.append("activate"),
            _stderr=stderr,
        )
        assert result == authority_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_USAGE_EXIT
        assert calls == []
        assert "exact --config" in stderr.getvalue()


def test_main_preflights_activates_serves_and_closes_with_fresh_ids(tmp_path: Path) -> None:
    calls: list[object] = []
    preflight = object()
    activated = _Activated()

    def preflight_factory(*, filesystem_root: Path):
        calls.append(("preflight", filesystem_root))
        return preflight

    def activate_factory(**kwargs):
        calls.append(("activate", kwargs["preflight"]))
        first_adapter_id = kwargs["adapter_request_id"]()
        second_adapter_id = kwargs["adapter_request_id"]()
        audit_id = kwargs["audit_event_id"]()
        assert str(uuid.UUID(first_adapter_id)) == first_adapter_id
        assert str(uuid.UUID(second_adapter_id)) == second_adapter_id
        assert str(uuid.UUID(audit_id)) == audit_id
        assert len({first_adapter_id, second_adapter_id, audit_id}) == 3
        return activated

    stderr = io.StringIO()
    root = tmp_path.resolve()
    result = authority_main.main(
        _args(),
        _filesystem_root=root,
        _preflight=preflight_factory,
        _activate=activate_factory,
        _stderr=stderr,
    )

    assert result == 0
    assert calls == [("preflight", root), ("activate", preflight)]
    assert activated.entered is True
    assert activated.served is True
    assert activated.closed is True
    assert stderr.getvalue() == ""


def test_termination_returns_success_only_after_context_shutdown(tmp_path: Path) -> None:
    activated = _Activated(stop=True)
    result = authority_main.main(
        _args(),
        _filesystem_root=tmp_path.resolve(),
        _preflight=lambda **_kwargs: object(),
        _activate=lambda **_kwargs: activated,
        _stderr=io.StringIO(),
    )

    assert result == 0
    assert activated.served is True
    assert activated.closed is True


def test_preflight_or_activation_failure_never_serves(tmp_path: Path) -> None:
    stderr = io.StringIO()
    served: list[str] = []

    def fail(**_kwargs):
        raise RuntimeError("synthetic package refusal")

    result = authority_main.main(
        _args(),
        _filesystem_root=tmp_path.resolve(),
        _preflight=fail,
        _activate=lambda **_kwargs: served.append("activate"),
        _stderr=stderr,
    )

    assert result == authority_main.NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_RUNTIME_EXIT
    assert served == []
    assert "failed closed" in stderr.getvalue()
    assert "synthetic package refusal" in stderr.getvalue()
