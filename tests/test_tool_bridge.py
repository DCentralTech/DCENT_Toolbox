"""Top-level Tool Bridge tests: registry shape + public API contract."""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.tui.tools import (
    ArgSpec,
    ArgType,
    Risk,
    ToolResult,
    ToolSpec,
    list_tools,
    run_tool,
    stream_tool,
)


# ---------------------------------------------------------------------------
# Registry contract
# ---------------------------------------------------------------------------


def test_list_tools_returns_specs() -> None:
    tools = list_tools()
    assert tools, "registry must contain at least one ToolSpec"
    assert all(isinstance(t, ToolSpec) for t in tools)


def test_registry_has_expected_count() -> None:
    # Wave-1 contract: ~30 ToolSpec entries. We landed at 37.
    # Wave-4 splices push past 40; wave-5b adds 14 (fleet/BitAxe/diag).
    # Wave-7 follow-up closes the remaining CLI parity gaps (BMU/PVT,
    # lab backup, advanced SD-card, changelog/import/profile helpers).
    # Supremacy S2 adds 9 wizard ToolSpecs (BMU + SD + SSH enabler +
    # NAND backup + 5 persona wizards) + verify-mining → 93+.
    tools = list_tools()
    assert 30 <= len(tools) <= 120, f"unexpected tool count {len(tools)}"


def test_every_tool_name_is_unique() -> None:
    names = [t.name for t in list_tools()]
    assert len(names) == len(set(names))


def test_every_tool_has_valid_risk() -> None:
    valid = {"read", "write", "destructive", "lab"}
    for t in list_tools():
        assert t.risk in valid, f"{t.name} has invalid risk={t.risk}"


def test_every_tool_has_a_title_and_description() -> None:
    for t in list_tools():
        assert t.title, f"{t.name} has no title"
        assert t.description, f"{t.name} has no description"


def test_arg_specs_have_valid_types() -> None:
    valid = {"str", "int", "float", "bool", "path", "ip", "cidr", "choice", "secret"}
    for tool in list_tools():
        for arg in tool.args:
            assert arg.type in valid, f"{tool.name}.{arg.name} type={arg.type} invalid"


def test_required_tools_are_present() -> None:
    names = {t.name for t in list_tools()}
    # the project docs baseline 23 commands. Multi-verb ones split.
    expected = {
        "scan", "detect", "info", "pools-get", "pools-set",
        "config-get", "config-set", "reboot", "flash", "flash-usb",
        "flash-list-ports", "unlock", "execute", "password", "audit",
        "audit-firmware", "clean", "harden",
        "fingerprint", "fan-get", "fan-set", "fan-auto",
        "tune-get", "tune-set", "tune-profile", "diagnose",
        "probe", "eeprom", "backup-save", "backup-restore",
        "backup-nand", "install", "unpack-analyze", "unpack-extract",
        "sdcard-build", "sdcard-validate", "sdcard-guide",
        "build", "package-inspect",
        "stats-snapshot", "achievements", "creature", "build-flash",
        "ota-check", "changelog",
        "import-profile-preview", "import-profile-apply",
        "import-profile-dump-source",
        "extract-bmu", "verify-bmu", "decrypt-bmu-s21",
        "pvt-show", "pvt-validate",
        "backup-amlogic-backup", "backup-amlogic-readback",
        "backup-amlogic-restore", "backup-amlogic-write",
        "backup-baseline", "backup-rollback", "backup-prepare-lab",
        "sdcard-am2-build", "sdcard-am2-drill",
        "sdcard-am3-bb-validate", "sdcard-am3-bb-stage",
    }
    missing = expected - names
    assert not missing, f"missing tools: {missing}"


def test_list_tools_is_deterministic() -> None:
    first = [t.name for t in list_tools()]
    second = [t.name for t in list_tools()]
    assert first == second
    # Sorted by (category, name).
    categories_seen: list[str] = []
    for tool in list_tools():
        if not categories_seen or categories_seen[-1] != tool.category:
            categories_seen.append(tool.category)
    # No category should appear twice in sequence breaks.
    assert len(categories_seen) == len(set(categories_seen))


# ---------------------------------------------------------------------------
# run_tool error paths
# ---------------------------------------------------------------------------


def test_run_tool_unknown_name_raises() -> None:
    async def go() -> None:
        with pytest.raises(KeyError):
            await run_tool("nope", [], {})

    asyncio.run(go())


# ---------------------------------------------------------------------------
# Sensitive arg flagging
# ---------------------------------------------------------------------------


def test_sensitive_args_are_flagged() -> None:
    # pools-set has pool_pass; harden has new_password; clean has set_password
    sensitive_pairs = []
    for tool in list_tools():
        for arg in tool.args:
            if arg.sensitive:
                sensitive_pairs.append((tool.name, arg.name))
    # Expect at least one credential-style arg to be flagged.
    assert any(arg in {"pool_pass", "new_password", "set_password"} for _, arg in sensitive_pairs)


# ---------------------------------------------------------------------------
# CE-350: sdcard-am2-build must fail closed on a missing/rejected AM2 builder
# ---------------------------------------------------------------------------


def test_sdcard_am2_build_rejected_arg_fails_closed() -> None:
    """A path-traversal build arg run through the REAL CLI handler must make
    the wrapper report ok=False / failed with a fail-closed marker.

    Note: run_am2_build checks script existence before arg rejection, so
    depending on the checkout layout either "refusing build arg" (arg
    rejected) or "am2 sd builder not found" (script absent) fires first —
    both are fail-closed markers, and neither may claim success."""
    from dcent_toolbox.tui.tools.wrappers.extras import (
        _SDCARD_AM2_FAILCLOSED_MARKERS,
        _run_sdcard_am2_build,
    )

    res = asyncio.run(_run_sdcard_am2_build(
        targets=[], args={"build_args": "../etc/passwd"},
        plan_only=False, on_log=None,
    ))
    assert res.ok is False
    assert res.proof_ladder_state == "failed"
    assert res.device_contact == "none"
    lowered = res.raw_output.lower()
    assert any(m in lowered for m in _SDCARD_AM2_FAILCLOSED_MARKERS)


def test_sdcard_am2_build_missing_builder_fails_closed(monkeypatch) -> None:
    """A missing builder script emits only a plain-text error line (no JSON
    success field); the wrapper must fail closed on it."""
    from rich.console import Console

    from dcent_toolbox.cli.commands import sdcard as cli_sdcard
    from dcent_toolbox.tui.tools.wrappers.extras import _run_sdcard_am2_build

    def fake_run_am2_build(ns):
        Console().print("[red]AM2 SD builder not found: /nope/build_sd_s19pro.sh[/red]")

    monkeypatch.setattr(cli_sdcard, "run_am2_build", fake_run_am2_build)
    res = asyncio.run(_run_sdcard_am2_build(
        targets=[], args={"build_args": ""},
        plan_only=False, on_log=None,
    ))
    assert res.ok is False
    assert res.proof_ladder_state == "failed"
    assert res.device_contact == "none"


def test_sdcard_am2_build_quiet_success_stays_ok(monkeypatch) -> None:
    """A quiet successful build (returncode 0, no stdout) must NOT be a false
    negative — empty output means success."""
    from dcent_toolbox.cli.commands import sdcard as cli_sdcard
    from dcent_toolbox.tui.tools.wrappers.extras import _run_sdcard_am2_build

    def fake_run_am2_build(ns):
        pass  # quiet success: nothing printed

    monkeypatch.setattr(cli_sdcard, "run_am2_build", fake_run_am2_build)
    res = asyncio.run(_run_sdcard_am2_build(
        targets=[], args={"build_args": ""},
        plan_only=False, on_log=None,
    ))
    assert res.ok is True
    assert res.proof_ladder_state == "local_artifact_only"
