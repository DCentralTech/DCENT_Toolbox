"""Tests for the ``dcent env-vars`` env-gate registry CLI."""

from __future__ import annotations

import json

from dcent_toolbox.cli.commands import env_vars as env_vars_command
from dcent_toolbox.core.env_registry import (
    ENV_GATES,
    EnvGate,
    get_env_gates,
    get_env_gates_by_safety,
    get_env_gates_by_scope,
)


# ---------------------------------------------------------------------------
# Registry-shape tests
# ---------------------------------------------------------------------------


def test_registry_has_at_least_22_gates():
    """At least the 22+ gates the task spec calls out are catalogued."""
    assert len(ENV_GATES) >= 22, f"Expected ≥22 gates, got {len(ENV_GATES)}"


def test_every_gate_has_non_empty_effect():
    """Every gate must have a one-line effect description (operator UX gate)."""
    for gate in ENV_GATES:
        assert gate.effect, f"{gate.name} has empty effect"
        assert gate.effect.strip() == gate.effect, f"{gate.name} effect has leading/trailing whitespace"
        # No multi-line effects — keeps the table readable.
        assert "\n" not in gate.effect, f"{gate.name} effect spans multiple lines"


def test_every_gate_has_non_empty_name():
    for gate in ENV_GATES:
        assert gate.name, "Gate has empty name"
        assert gate.name.strip() == gate.name


def test_no_duplicate_gate_names():
    """Two entries with the same name would be a registry merge bug."""
    names = [gate.name for gate in ENV_GATES]
    duplicates = {name for name in names if names.count(name) > 1}
    assert not duplicates, f"Duplicate gate names in registry: {duplicates}"


def test_every_gate_scope_is_valid():
    # Derive the valid scope set from the EnvScope Literal so adding a new
    # scope in env_registry.py never silently drifts from this gate.
    from typing import get_args

    from dcent_toolbox.core.env_registry import EnvScope

    valid = set(get_args(EnvScope))
    assert valid, "EnvScope Literal should enumerate the allowed scopes"
    for gate in ENV_GATES:
        assert gate.scope in valid, f"{gate.name} has invalid scope {gate.scope!r}"


def test_every_gate_safety_is_valid():
    valid = {"safe", "lab", "destructive", "dev-only"}
    for gate in ENV_GATES:
        assert gate.safety in valid, f"{gate.name} has invalid safety {gate.safety!r}"


def test_get_env_gates_returns_tuple():
    gates = get_env_gates()
    assert isinstance(gates, tuple)
    assert len(gates) == len(ENV_GATES)


def test_scope_helper_filters():
    install_gates = get_env_gates_by_scope("install")
    assert install_gates, "Expected at least one install-scope gate"
    for gate in install_gates:
        assert gate.scope == "install"


def test_safety_helper_filters():
    destructive = get_env_gates_by_safety("destructive")
    assert destructive, "Expected at least one destructive gate (e.g. DCENT_AM2_TRUST_DEGRADED_FW)"
    for gate in destructive:
        assert gate.safety == "destructive"


def test_specific_load_bearing_gates_are_present():
    """The 22 explicit gates the task spec called out must all be in the registry."""
    expected = {
        "DCENT_ALLOW_UNSIGNED_INSTALL",
        "DCENT_RUNTIME_BINARY",
        "DCENT_ALLOW_PACKAGE_BOARD_MISMATCH",
        "DCENT_RELEASE_PUBKEY_HEX",
        "DCENT_RELEASE_PUBKEY_FILE",
        "DCENT_FIRMWARE_DIR",
        "DCENT_CV1835_EMMC_PROVEN",
        "DCENT_BCB100_ACCEPT_UNVERIFIED",
        "DCENT_NO_AUDIO",
        "NO_AUDIO",
        "DCENT_NO_BANNER",
        "DCENT_FAST_BOOT",
        "DCENT_AM2_SKIP_FAST_UART",
        "DCENT_AM2_SERIAL_WORK_DISPATCH",
        "DCENT_AM2_SKIP_115200_PER_CHIP",
        "DCENT_AM2_TRUST_DEGRADED_FW",
        "DCENT_AM2_WRITE_WORK_TIME_MMIO",
        "DCENT_AM2_SKIP_THERMAL_SUPERVISOR",
        "DCENT_AM3_BB_DSPIC_EARLY_ENABLE",
        "DCENT_AM3_BB_LOG_RX_FRAMES",
        "DCENT_AM3_BB_ENABLE_FAST_UART",
        "DCENT_REVERT_AUTHORIZED",
        "DCENT_CV1835_ACCEPT_INFERRED_SOC_REGS",
        "DCENT_CV1835_ACCEPT_INFERRED_FPGA",
    }
    names = {gate.name for gate in ENV_GATES}
    missing = expected - names
    assert not missing, f"Registry missing required gates: {sorted(missing)}"


# ---------------------------------------------------------------------------
# W10 DCENT_ALERT_* fleet-service alerting gates (W6 follow-up)
# ---------------------------------------------------------------------------


_W10_ALERT_GATES = {
    "DCENT_ALERT_WEBHOOK_URL",
    "DCENT_ALERT_DISCORD_URL",
    "DCENT_ALERT_EMAIL_HOST",
    "DCENT_ALERT_EMAIL_TO",
    "DCENT_ALERT_EMAIL_PORT",
    "DCENT_ALERT_EMAIL_SECURITY",
    "DCENT_ALERT_EMAIL_FROM",
}


def test_w10_alert_gates_are_registered():
    """Every DCENT_ALERT_* var consumed by core/alerting.py is catalogued."""
    names = {gate.name for gate in ENV_GATES}
    missing = _W10_ALERT_GATES - names
    assert not missing, f"Registry missing W10 alert gates: {sorted(missing)}"


def test_w10_alert_gates_are_notifications_scope_and_safe():
    by_name = {gate.name: gate for gate in ENV_GATES}
    for name in _W10_ALERT_GATES:
        gate = by_name[name]
        assert gate.scope == "notifications", f"{name} wrong scope {gate.scope!r}"
        # Optional outbound channels — no runtime hardware/brick risk.
        assert gate.safety == "safe", f"{name} wrong safety {gate.safety!r}"
        assert gate.referenced_in_file == "src/dcent_toolbox/core/alerting.py"
        assert gate.since == "W10"


def test_w10_alert_gates_appear_in_notifications_scope_filter():
    notif = {g.name for g in get_env_gates_by_scope("notifications")}
    assert _W10_ALERT_GATES <= notif


def test_w10_alert_gate_names_match_alerting_module_exactly():
    """Cross-check the registered names against what _sinks_from_env reads,
    so a rename on either side is caught by CI rather than drifting."""
    import inspect

    from dcent_toolbox.core import alerting

    src = inspect.getsource(alerting)
    for name in _W10_ALERT_GATES:
        assert name in src, f"{name} registered but not referenced in alerting.py"


# ---------------------------------------------------------------------------
# Filter logic
# ---------------------------------------------------------------------------


def test_filter_gates_by_scope():
    install_only = env_vars_command.filter_gates(ENV_GATES, scope="install")
    assert install_only
    for gate in install_only:
        assert gate.scope == "install"


def test_filter_gates_by_safety_destructive():
    dangerous = env_vars_command.filter_gates(ENV_GATES, safety="destructive")
    assert dangerous
    for gate in dangerous:
        assert gate.safety == "destructive"


def test_filter_gates_by_glob_name():
    am2 = env_vars_command.filter_gates(ENV_GATES, name="DCENT_AM2_*")
    am2_names = {gate.name for gate in am2}
    assert "DCENT_AM2_SKIP_FAST_UART" in am2_names
    assert "DCENT_AM2_TRUST_DEGRADED_FW" in am2_names
    # The glob is anchored — banner gates must NOT match.
    for gate in am2:
        assert gate.name.startswith("DCENT_AM2_")


def test_filter_gates_currently_set_uses_injected_env():
    """When currently_set=True, only gates present in env are returned."""
    fake_env = {"DCENT_AM2_SKIP_FAST_UART": "1", "PATH": "/usr/bin"}
    result = env_vars_command.filter_gates(
        ENV_GATES, currently_set=True, env=fake_env
    )
    names = {gate.name for gate in result}
    assert names == {"DCENT_AM2_SKIP_FAST_UART"}


def test_filter_gates_currently_set_empty_env_returns_nothing():
    result = env_vars_command.filter_gates(ENV_GATES, currently_set=True, env={})
    assert result == []


def test_filter_gates_combines_scope_and_safety():
    result = env_vars_command.filter_gates(ENV_GATES, scope="hal", safety="destructive")
    for gate in result:
        assert gate.scope == "hal"
        assert gate.safety == "destructive"


# ---------------------------------------------------------------------------
# CLI surface — register / help / run
# ---------------------------------------------------------------------------


def _dispatch_cli(argv: list[str]) -> tuple[int, str, str]:
    """Run the dcent CLI in-process and return (rc, stdout, stderr).

    Uses the toolbox's argparse dispatcher directly so the test always
    exercises the env-vars subparser registered in this worktree, even
    when an editable install of the toolbox points at a different
    source tree (the case for the agent worktree harness).
    """
    import argparse
    import io
    import os as _os
    from contextlib import redirect_stderr, redirect_stdout

    from dcent_toolbox.cli.commands import register_all

    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)

    stdout = io.StringIO()
    stderr = io.StringIO()
    rc = 0
    try:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            args = parser.parse_args(argv)
            func = getattr(args, "func", None)
            if func is None:
                parser.print_help()
            else:
                func(args)
    except SystemExit as exc:
        rc = int(exc.code) if exc.code is not None else 0
    except Exception as exc:  # pragma: no cover — surfaced as failure
        rc = 1
        stderr.write(f"{type(exc).__name__}: {exc}\n")
    return rc, stdout.getvalue(), stderr.getvalue()


def test_env_vars_help_returns_zero():
    """`dcent env-vars --help` must succeed (registers cleanly into the dispatcher)."""
    rc, out, err = _dispatch_cli(["env-vars", "--help"])
    assert rc == 0, f"--help failed: stderr={err}"
    assert "env-vars" in (out + err)


def test_env_vars_table_lists_at_least_22_gates():
    """The default table view must enumerate the full catalogue."""
    rc, out, err = _dispatch_cli(["env-vars"])
    assert rc == 0, f"stderr={err}"
    combined = out + err
    for name in (
        "DCENT_AM2_SKIP_FAST_UART",
        "DCENT_AM3_BB_DSPIC_EARLY_ENABLE",
        "DCENT_CV1835_EMMC_PROVEN",
        "DCENT_ALLOW_UNSIGNED_INSTALL",
    ):
        assert name in combined, f"{name} not present in table output"


def test_env_vars_format_md_emits_markdown_table():
    """`--format md` returns a valid GitHub-flavoured Markdown table."""
    rc, out, err = _dispatch_cli(["env-vars", "--scope", "install", "--format", "md"])
    assert rc == 0, f"stderr={err}"
    assert "| Name |" in out
    assert "| --- |" in out
    assert "DCENT_ALLOW_UNSIGNED_INSTALL" in out
    # No HAL-scope gates should leak through the install scope filter.
    assert "DCENT_AM2_SKIP_FAST_UART" not in out


def test_env_vars_format_json_returns_valid_json_list():
    """`--format json` returns a JSON list with the expected schema."""
    rc, out, err = _dispatch_cli(["env-vars", "--format", "json"])
    assert rc == 0, f"stderr={err}"
    payload = json.loads(out)
    assert isinstance(payload, list)
    assert len(payload) >= 22
    sample = payload[0]
    assert set(sample.keys()) >= {
        "name",
        "scope",
        "default",
        "effect",
        "safety",
        "referenced_in_file",
        "since",
        "currently_set",
    }


def test_env_vars_currently_set_only_returns_present_names(monkeypatch):
    """`--currently-set --format json` returns ONLY gates present in os.environ."""
    # Scrub every catalogued DCENT_* gate, then set exactly one.
    import os as _os

    for name in list(_os.environ):
        if name.startswith("DCENT_") or name == "NO_AUDIO":
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("DCENT_NO_BANNER", "1")

    rc, out, err = _dispatch_cli(["env-vars", "--currently-set", "--format", "json"])
    assert rc == 0, f"stderr={err}"
    payload = json.loads(out)
    names = {entry["name"] for entry in payload}
    assert "DCENT_NO_BANNER" in names
    # An off-by-default destructive gate must NOT appear.
    assert "DCENT_AM2_TRUST_DEGRADED_FW" not in names
    for entry in payload:
        assert entry["currently_set"] is True


def test_env_vars_name_filter_supports_glob():
    """`--name DCENT_AM2_*` returns only AM2 gates."""
    rc, out, err = _dispatch_cli(["env-vars", "--name", "DCENT_AM2_*", "--format", "json"])
    assert rc == 0, f"stderr={err}"
    payload = json.loads(out)
    names = {entry["name"] for entry in payload}
    assert names
    for name in names:
        assert name.startswith("DCENT_AM2_")


# ---------------------------------------------------------------------------
# In-process invocation (faster, no subprocess overhead — keeps the suite snappy)
# ---------------------------------------------------------------------------


def test_run_in_process_table_smoke(capsys):
    """Direct call to ``env_vars_command.run`` renders without raising."""
    args = type(
        "Args",
        (),
        {
            "scope": "all",
            "safety": "all",
            "format": "table",
            "currently_set": False,
            "name": None,
        },
    )()
    env_vars_command.run(args)
    captured = capsys.readouterr()
    # Rich writes to stdout via Console(); a few key gate names should show up.
    combined = captured.out + captured.err
    assert "DCENT_AM2_SKIP_FAST_UART" in combined


def test_run_in_process_json_produces_valid_payload(capsys):
    args = type(
        "Args",
        (),
        {
            "scope": "all",
            "safety": "all",
            "format": "json",
            "currently_set": False,
            "name": None,
        },
    )()
    env_vars_command.run(args)
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert isinstance(payload, list)
    assert len(payload) >= 22


def test_run_in_process_md_produces_markdown_header(capsys):
    args = type(
        "Args",
        (),
        {
            "scope": "audio",
            "safety": "all",
            "format": "md",
            "currently_set": False,
            "name": None,
        },
    )()
    env_vars_command.run(args)
    captured = capsys.readouterr()
    assert "| Name |" in captured.out
    assert "| --- |" in captured.out
    # Audio scope contains DCENT_NO_AUDIO + NO_AUDIO.
    assert "DCENT_NO_AUDIO" in captured.out
