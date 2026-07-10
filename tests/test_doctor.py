"""Tests for ``dcent doctor`` orchestrator + CLI plumbing.

Doctor's contract:

* Never crashes — every sub-check exception becomes a
  ``status=error`` row; the report is always emitted.
* Partial-result tolerant — SSH timeout on every check still
  produces a usable report.
* Mode=quick skips credentials + vnish_probe.
* JSON output is valid JSON; Markdown contains the expected section
  headers; the suggested-next-commands footer is present.

Every test mocks every transport / upstream helper. No network calls.
"""

from __future__ import annotations

import argparse
import asyncio
import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Optional
from unittest.mock import AsyncMock, patch

import pytest

from dcent_toolbox.core import doctor as doctor_mod
from dcent_toolbox.core.doctor import (
    CheckStatus,
    DoctorCheckResult,
    DoctorReport,
    run_doctor,
    run_doctor_batch,
)
from dcent_toolbox.core.doctor_renderer import (
    render_json,
    render_markdown,
)


# ---------------------------------------------------------------------------
# Fakes for upstream helpers
# ---------------------------------------------------------------------------


class _FakeMinerState:
    def __init__(
        self,
        firmware_type: str = "stock",
        firmware_version: str = "1.0",
        model: str = "S19j Pro",
        soc: str = "Zynq",
        arch: str = "armv7l",
        kernel_version: str = "5.4.0",
        mac: str = "aa:bb:cc:dd:ee:ff",
        mtd_count: int = 3,
        has_ubi: bool = False,
        tmp_free_kb: int = 100000,
        ram_mb: int = 256,
        dspic_probe: Optional[dict[str, str]] = None,
        dspic_ack: Optional[dict[str, str]] = None,
        dspic_framed: Optional[dict[str, str]] = None,
    ) -> None:
        self.firmware_type = firmware_type
        self.firmware_version = firmware_version
        self.model = model
        self.soc = soc
        self.arch = arch
        self.kernel_version = kernel_version
        self.mac = mac
        self.mtd_count = mtd_count
        self.has_ubi = has_ubi
        self.tmp_free_kb = tmp_free_kb
        self.ram_mb = ram_mb
        self.dspic_probe = dspic_probe or {}
        self.dspic_ack = dspic_ack or {}
        self.dspic_framed = dspic_framed or {}


class _FakePreflightCheck:
    """Mirror the real ``preflight.PreflightCheck`` shape — use the
    real ``Severity`` enum so the orchestrator's ``f.severity == BLOCKER``
    comparisons succeed."""

    def __init__(self, severity_value: str, label: str, detail: str = ""):
        from dcent_toolbox.core.preflight import Severity
        self.severity = Severity(severity_value)
        self.label = label
        self.detail = detail


class _FakeBoardFingerprint:
    def __init__(
        self,
        ip: str = "10.0.0.1",
        board_type_value: str = "zynq",
        board_variant: str = "C55",
        soc: str = "Zynq-7010",
        exploits: Optional[list] = None,
    ) -> None:
        self.ip = ip
        self.board_type = type(
            "_BT", (), {"value": board_type_value}
        )()
        self.board_variant = board_variant
        self.soc = soc
        self.exploits = exploits or []

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "board_type": self.board_type.value,
            "board_variant": self.board_variant,
            "soc": self.soc,
            "exploits": [],
        }


class _FakeMiningProofCheck:
    def __init__(self, outcome_value: str = "pass") -> None:
        self.outcome = type(
            "_O", (), {"value": outcome_value}
        )()


class _FakeMiningProofVerification:
    def __init__(self, status_value: str = "proven") -> None:
        self.status = type("_S", (), {"value": status_value})()
        # Carry attribute used by the orchestrator's mapping.
        self.checks = [_FakeMiningProofCheck("pass")] * 3

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "checks": [{"outcome": c.outcome.value} for c in self.checks],
        }


class _FakeCredentialResult:
    def __init__(self, n_ssh: int = 0, n_http: int = 0, n_digest: int = 0):
        self.ssh_creds = [("root", "x")] * n_ssh
        self.http_creds = [("root", "x")] * n_http
        self.http_digest_creds = [("root", "x")] * n_digest

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": "10.0.0.1",
            "ssh": [{"user": "root", "pass": "x"}] * len(self.ssh_creds),
            "http_basic": [{"user": "root", "pass": "x"}] * len(self.http_creds),
            "http_digest": [
                {"user": "root", "pass": "x"}
            ] * len(self.http_digest_creds),
        }


class _FakeAuditFinding:
    def __init__(self, severity: str = "CRITICAL"):
        self.severity = severity
        self.id = "DCENT-2026-TEST"
        self.title = "test finding"

    def to_dict(self) -> dict[str, Any]:
        return {"severity": self.severity, "id": self.id}


class _FakeAuditReport:
    def __init__(self, n_critical: int = 0, n_high: int = 0):
        self.ip = "10.0.0.1"
        self.firmware = "vnish"
        self.findings = (
            [_FakeAuditFinding("CRITICAL")] * n_critical
            + [_FakeAuditFinding("HIGH")] * n_high
        )

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "firmware": self.firmware,
            "findings": [f.to_dict() for f in self.findings],
        }


# ---------------------------------------------------------------------------
# Patch helpers
# ---------------------------------------------------------------------------


def _patch_happy(
    *,
    firmware_type: str = "dcentos",
    board_family: str = "am1",
    vnish: bool = False,
    n_ssh_creds: int = 1,
    fail_preflight: bool = False,
    raise_preflight: bool = False,
    no_state_text: bool = False,
    bitaxe: bool = False,
):
    """Build a contextmanager that swaps every external dependency
    used by ``run_doctor`` with a deterministic fake.

    The Phase-0 HTTP Bitaxe probe is mocked too: by default it returns a
    fast non-Bitaxe verdict so the SSH/Antminer happy-path runs (no real
    network call / no 3s timeout). Pass ``bitaxe=True`` to drive the ESP
    short-circuit branch.
    """

    state = _FakeMinerState(firmware_type=firmware_type, model="S19j Pro")
    findings: list[_FakePreflightCheck] = []
    if fail_preflight:
        findings.append(_FakePreflightCheck("blocker", "test", "test blocker"))

    async def fake_gather(*a, **kw):
        if raise_preflight:
            raise RuntimeError("boom")
        if no_state_text:
            return None
        return state

    def fake_run_preflight(state, rootfs_size):
        return findings

    def fake_detect_family(state):
        return board_family

    async def fake_fingerprint(*a, **kw):
        if vnish:
            return _FakeBoardFingerprint(board_type_value="zynq")
        return _FakeBoardFingerprint()

    async def fake_ssh_command(ip, user, pwd, cmd, timeout=20.0):
        if "state.json" in cmd:
            return '{"unique_chip_replies": 60, "chains_active": 3}'
        if "s99verify.json" in cmd:
            return json.dumps({"version": 2, "all_passed": True, "checks": []})
        return ""

    def fake_get_credentials(firmware, password=None):
        return [("root", "root")]

    async def fake_test_credentials(miner, **kw):
        return _FakeCredentialResult(n_ssh=n_ssh_creds)

    async def fake_audit_miner(miner, password=None):
        if vnish:
            return _FakeAuditReport(n_critical=1, n_high=2)
        return _FakeAuditReport()

    def fake_inspect_amlogic(miner, artifact_dir):
        return ("none", "no artifact for this miner")

    async def fake_probe_bitaxe(ip, timeout=3.0):
        from dcent_toolbox.cli.commands.install import BitaxeProbeResult

        if bitaxe:
            return BitaxeProbeResult(
                True,
                "test-bitaxe",
                board_target="bitaxe-gamma",
                device_model="gamma",
            )
        return BitaxeProbeResult(False, "test-not-bitaxe")

    return patch(
        "dcent_toolbox.cli.commands.install._probe_bitaxe",
        new=AsyncMock(side_effect=fake_probe_bitaxe),
    ), patch.multiple(
        "dcent_toolbox.core.preflight",
        gather_miner_state=AsyncMock(side_effect=fake_gather),
        run_preflight_checks=fake_run_preflight,
        detect_board_family=fake_detect_family,
    ), patch.multiple(
        "dcent_toolbox.exploits.board_fingerprint",
        fingerprint_board=AsyncMock(side_effect=fake_fingerprint),
    ), patch(
        "dcent_toolbox.transport.ssh.ssh_command",
        new=AsyncMock(side_effect=fake_ssh_command),
    ), patch(
        "dcent_toolbox.core.credentials.get_credentials",
        side_effect=fake_get_credentials,
    ), patch(
        "dcent_toolbox.exploits.password_crack.test_credentials",
        new=AsyncMock(side_effect=fake_test_credentials),
    ), patch(
        "dcent_toolbox.exploits.vnish_security_audit.audit_miner",
        new=AsyncMock(side_effect=fake_audit_miner),
    ), patch(
        "dcent_toolbox.exploits.firmware_backup.inspect_amlogic_artifact_state",
        side_effect=fake_inspect_amlogic,
    )


def _run_with_patches(coro_fn, *args, **kw):
    """Apply the happy-path patches and run ``coro_fn`` to completion."""
    patches = _patch_happy(**kw)
    # Enter all patches.
    entered = []
    try:
        for p in patches:
            entered.append(p.__enter__())
        return asyncio.run(coro_fn(*args))
    finally:
        for p in reversed(entered):
            try:
                p  # no-op; we'll exit via the patch object
            except Exception:
                pass
        for p in reversed(patches):
            try:
                p.__exit__(None, None, None)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_help_returns_zero():
    """``dcent doctor --help`` should exit with code 0."""
    from dcent_toolbox.cli.app import main

    with pytest.raises(SystemExit) as exc:
        with redirect_stdout(io.StringIO()):
            main(["doctor", "--help"])
    assert exc.value.code == 0


def test_help_describes_orchestrator():
    """The help text mentions the orchestrator scope."""
    from dcent_toolbox.cli.commands import doctor

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    doctor.register(sub)
    buf = io.StringIO()
    parser.parse_args(["doctor", "--help"]) if False else None  # noqa
    # Direct help string via the parser introspection:
    subparsers_actions = [
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    ]
    assert subparsers_actions, "subparsers not registered"
    spa = subparsers_actions[0]
    assert "doctor" in spa.choices
    help_text = spa.choices["doctor"].format_help()
    lowered = help_text.lower()
    assert (
        "first-pass" in lowered
        or "first-step" in lowered
        or "orchestrator" in lowered
        or "diagnostic" in lowered
    )
    assert "--quick" in help_text
    assert "--full" in help_text
    assert "--credentials" in help_text
    assert "--deep" in help_text
    assert "--json" in help_text
    assert "--markdown" in help_text


def test_happy_path_no_blockers():
    """All checks pass → severity_counts.blocker == 0."""
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="full"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)

    assert isinstance(report, DoctorReport)
    assert report.target_ip == "10.0.0.1"
    assert report.severity_counts.blocker == 0
    # We still expect at least preflight + fingerprint + verify_mining.
    names = {c.name for c in report.checks}
    assert {"preflight", "fingerprint", "verify_mining"}.issubset(names)
    assert report.suggested_next_commands  # footer is load-bearing


def test_ssh_timeout_does_not_crash():
    """If every SSH attempt fails, the report still classifies the
    target — every check becomes status=error and the orchestrator
    exits cleanly."""
    patches = _patch_happy(raise_preflight=True)
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="full"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)

    assert isinstance(report, DoctorReport)
    # Preflight should have errored.
    preflight = next(c for c in report.checks if c.name == "preflight")
    assert preflight.status == CheckStatus.ERROR
    # Doctor never crashes — we have a report.
    assert report.suggested_next_commands


def test_preflight_unreachable_yields_unlock_suggestion():
    """When preflight cannot gather state at all, we suggest
    `dcent unlock` (handled inside _check_preflight)."""
    patches = _patch_happy(no_state_text=True)
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="full"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)

    assert any(
        "unlock" in cmd for cmd in report.suggested_next_commands
    ), report.suggested_next_commands


def test_quick_mode_skips_credentials_and_vnish_probe():
    """``--quick`` mode skips the credential matrix and the deep VNish
    probe; the report should reflect SKIPPED rows."""
    patches = _patch_happy(vnish=False)
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="quick"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)

    # `credentials` should be a SKIPPED row (mode=quick, no opt-in).
    creds = next(c for c in report.checks if c.name == "credentials")
    assert creds.status == CheckStatus.SKIPPED
    # `vnish_probe` is always skipped in this fixture (not VNish).
    probe = next(c for c in report.checks if c.name == "vnish_probe")
    assert probe.status == CheckStatus.SKIPPED


def test_credentials_opt_in_runs_even_in_quick_mode():
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(
            run_doctor("10.0.0.1", mode="quick", credentials=True)
        )
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)

    creds = next(c for c in report.checks if c.name == "credentials")
    assert creds.status != CheckStatus.SKIPPED


def test_json_output_is_valid_json():
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="full"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    out = render_json(report)
    parsed = json.loads(out)
    assert parsed["target_ip"] == "10.0.0.1"
    assert "checks" in parsed
    assert "suggested_next_commands" in parsed
    assert "severity_counts" in parsed


def test_json_output_for_batch_is_valid_json():
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        reports = asyncio.run(
            run_doctor_batch(
                ["10.0.0.1", "10.0.0.2"], mode="quick", concurrency=2
            )
        )
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    out = render_json(reports)
    parsed = json.loads(out)
    assert "reports" in parsed
    assert len(parsed["reports"]) == 2


def test_markdown_output_has_expected_section_headers():
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="full"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    md = render_markdown(report)
    assert "# dcent doctor — 10.0.0.1" in md
    assert "## Checks" in md
    assert "## Suggested next commands" in md


def test_suggested_next_commands_nonempty_when_blockers_present():
    """Preflight blocker -> we expect non-trivial suggestions."""
    patches = _patch_happy(fail_preflight=True)
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="full"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    assert report.severity_counts.blocker >= 1
    assert report.suggested_next_commands


def test_dspic_fw_86_yields_pic_recovery_suggestion():
    """Doctor must surface `pic-recovery dspic-jump-to-app` when
    preflight evidence shows a downgraded dsPIC (fw=0x86)."""
    # Build a minimal report by hand and exercise _derive_suggested_commands.
    preflight_check = DoctorCheckResult(
        name="preflight",
        status=CheckStatus.BLOCKER,
        summary="dsPIC fw=0x86",
        evidence={
            "board_family": "am2",
            "firmware_type": "braiinsos",
            "dspic_probe": {"0x21": "0x86"},
        },
    )
    fingerprint_check = DoctorCheckResult(
        name="fingerprint",
        status=CheckStatus.PASS,
        summary="zynq",
        evidence={"exploits": []},
    )
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [preflight_check, fingerprint_check]
    )
    assert any(
        "pic-recovery" in cmd and "0x21" in cmd for cmd in suggestions
    ), suggestions


def test_vnish_findings_yield_clean_suggestion():
    """Doctor's vnish_audit BLOCKER finding -> suggested `dcent clean`."""
    audit_check = DoctorCheckResult(
        name="vnish_audit",
        status=CheckStatus.BLOCKER,
        summary="1 critical finding",
        evidence={},
    )
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [audit_check]
    )
    assert any("dcent clean 10.0.0.1" in cmd for cmd in suggestions)


def test_no_credentials_yields_password_and_unlock():
    """Credential check warning -> suggested `dcent password` and `dcent unlock`."""
    creds_check = DoctorCheckResult(
        name="credentials",
        status=CheckStatus.WARNING,
        summary="no working credentials found",
        evidence={},
    )
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [creds_check]
    )
    joined = " ".join(suggestions)
    assert "password" in joined
    assert "unlock" in joined


def test_esp_target_yields_esp_next_commands_not_ssh_noise():
    """A Bitaxe/ESP target must short-circuit the SSH diagnostics and emit
    the ESP next-commands rail — NOT the unlock/password SSH noise an
    Antminer target gets (the canonical-first-step ESP-blind gap)."""
    report = _run_with_patches(run_doctor, "10.0.0.1", bitaxe=True)

    # Classified as a Bitaxe/ESP device.
    assert report.firmware == "bitaxe"
    assert report.board_family == "esp32-bitaxe"

    # The esp_probe ran and detected a Bitaxe.
    esp = next((c for c in report.checks if c.name == "esp_probe"), None)
    assert esp is not None
    assert esp.evidence.get("is_bitaxe") is True

    # The SSH/Antminer checks were skipped (not run as auth-failed noise).
    by_name = {c.name: c for c in report.checks}
    for ssh_name in ("preflight", "fingerprint", "credentials", "verify_mining"):
        assert by_name[ssh_name].status == CheckStatus.SKIPPED

    cmds = report.suggested_next_commands
    joined = " ".join(cmds)
    # ESP rail present.
    assert any("dcent install 10.0.0.1 -f" in c and "--dry-run" in c for c in cmds)
    assert "gamma" in joined  # board hint flowed through from the probe
    assert any("dcent flash --list-ports" in c for c in cmds)
    assert any("Ctrl+Shift+A" in c for c in cmds)
    # NOT the Antminer SSH-unlock noise.
    assert "dcent unlock" not in joined
    assert "dcent password" not in joined


def test_non_esp_target_runs_ssh_path_with_esp_probe_skipped():
    """A non-Bitaxe target keeps the normal SSH flow; the esp_probe row is
    present but SKIPPED so the report shows it was attempted."""
    report = _run_with_patches(run_doctor, "10.0.0.1")
    esp = next((c for c in report.checks if c.name == "esp_probe"), None)
    assert esp is not None
    assert esp.status == CheckStatus.SKIPPED
    # The SSH checks still ran (preflight present and not SKIPPED-by-ESP).
    preflight = next((c for c in report.checks if c.name == "preflight"), None)
    assert preflight is not None
    assert preflight.status != CheckStatus.SKIPPED


def test_report_to_dict_roundtrips_through_json():
    report = DoctorReport(target_ip="1.2.3.4", mode="quick")
    report.checks.append(
        DoctorCheckResult(
            name="preflight",
            status=CheckStatus.PASS,
            summary="ok",
            evidence={"x": 1},
        )
    )
    encoded = json.dumps(report.to_dict())
    parsed = json.loads(encoded)
    assert parsed["target_ip"] == "1.2.3.4"
    assert parsed["checks"][0]["status"] == "pass"


def test_run_doctor_batch_runs_targets_in_parallel():
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        reports = asyncio.run(
            run_doctor_batch(
                ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
                mode="quick",
                concurrency=3,
            )
        )
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    assert len(reports) == 3
    ips = {r.target_ip for r in reports}
    assert ips == {"10.0.0.1", "10.0.0.2", "10.0.0.3"}


def test_cli_run_writes_to_output_path(tmp_path):
    """``--output`` writes the rendered report to disk; explicit
    ``--markdown`` overrides format inference."""
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    out = tmp_path / "report.md"
    try:
        from dcent_toolbox.cli.commands import doctor as doctor_cmd

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers()
        doctor_cmd.register(sub)
        args = parser.parse_args(
            [
                "doctor",
                "10.0.0.1",
                "--quick",
                "--markdown",
                "--output",
                str(out),
            ]
        )
        with pytest.raises(SystemExit) as exc:
            with redirect_stdout(io.StringIO()):
                doctor_cmd.run(args)
        # Exit code 0 because no blockers in happy path.
        assert exc.value.code == 0
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    body = out.read_text(encoding="utf-8")
    assert "# dcent doctor" in body
    assert "## Suggested next commands" in body


def test_cli_run_json_to_stdout():
    patches = _patch_happy()
    entered = [p.__enter__() for p in patches]
    try:
        from dcent_toolbox.cli.commands import doctor as doctor_cmd

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers()
        doctor_cmd.register(sub)
        args = parser.parse_args(
            [
                "doctor",
                "10.0.0.1",
                "--quick",
                "--json",
            ]
        )
        buf = io.StringIO()
        with pytest.raises(SystemExit) as exc:
            with redirect_stdout(buf):
                doctor_cmd.run(args)
        assert exc.value.code == 0
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    out = buf.getvalue()
    assert out.strip(), "expected JSON on stdout"
    parsed = json.loads(out)
    assert parsed["target_ip"] == "10.0.0.1"


def test_cli_run_no_targets_exits_with_error():
    """If the input file is empty, doctor exits non-zero (no targets)."""
    from dcent_toolbox.cli.commands import doctor as doctor_cmd

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    doctor_cmd.register(sub)
    # Empty file produces zero targets after parsing.
    import tempfile

    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".txt", delete=False
    ) as f:
        f.write("\n# only comments here\n\n")
        fname = f.name
    args = parser.parse_args(["doctor", fname])
    with pytest.raises(SystemExit) as exc:
        with redirect_stdout(io.StringIO()):
            doctor_cmd.run(args)
    assert exc.value.code != 0
    Path(fname).unlink(missing_ok=True)


def test_expand_targets_handles_cidr_and_file(tmp_path):
    from dcent_toolbox.cli.commands import doctor as doctor_cmd

    list_path = tmp_path / "miners.txt"
    list_path.write_text("10.0.0.1\n# comment\n10.0.0.2,extra\n")
    targets = doctor_cmd._expand_targets([str(list_path), "192.168.1.5"])
    assert "10.0.0.1" in targets
    assert "10.0.0.2" in targets
    assert "192.168.1.5" in targets


def test_command_is_registered_in_init():
    """Doctor must be wired into ``cli/commands/__init__`` COMMANDS list."""
    from dcent_toolbox.cli.commands import COMMANDS
    from dcent_toolbox.cli.commands import doctor as doctor_cmd

    assert doctor_cmd in COMMANDS


# ---------------------------------------------------------------------------
# V2-M3 — firmware-keyed "what's next" footer
# ---------------------------------------------------------------------------


def _healthy_preflight(firmware_type: str, board_family: str = "am2"):
    """A passing preflight check carrying the firmware/board evidence
    that ``run_doctor`` would have derived (no schema change — these
    fields already exist in the preflight evidence dict)."""
    return DoctorCheckResult(
        name="preflight",
        status=CheckStatus.PASS,
        summary=f"{board_family} / {firmware_type} — 0 blocker",
        evidence={
            "board_family": board_family,
            "firmware_type": firmware_type,
            "dspic_probe": {},
        },
    )


@pytest.mark.parametrize("firmware", ["braiinsos", "luxos", "vnish"])
def test_healthy_nonstock_firmware_yields_install_explain(firmware):
    """A healthy BraiinsOS+/LuxOS/VNish unit must get an
    `dcent install <ip> --explain` next step, not just the generic
    info/fingerprint closers (V2-M3)."""
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [_healthy_preflight(firmware)]
    )
    assert "dcent install --list-routes --explain 10.0.0.1" in suggestions, suggestions
    # Generic closers still present, and AFTER the firmware step.
    assert "dcent info 10.0.0.1" in suggestions
    assert "dcent fingerprint 10.0.0.1" in suggestions
    assert suggestions.index(
        "dcent install --list-routes --explain 10.0.0.1"
    ) < suggestions.index("dcent info 10.0.0.1")


def test_healthy_stock_firmware_yields_unlock_then_install():
    """A healthy stock-Bitmain unit must get the unlock path before the
    install path (V2-M3)."""
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [_healthy_preflight("stock", board_family="am1")]
    )
    assert "dcent unlock 10.0.0.1" in suggestions, suggestions
    assert "dcent install --list-routes --explain 10.0.0.1" in suggestions, suggestions
    assert suggestions.index("dcent unlock 10.0.0.1") < suggestions.index(
        "dcent install --list-routes --explain 10.0.0.1"
    )


def test_luxos_am3_bb_yields_route_specific_hint():
    """A LuxOS am3-bb report must surface the route-specific
    uninstall-then-SD hint (V2-M3)."""
    suggestions = doctor_mod._derive_suggested_commands(
        "192.168.1.79",
        [_healthy_preflight("luxos", board_family="am3-bb")],
    )
    assert any(
        "luxos-am3-bb-uninstall-then-stock-sd_first_boot" in cmd
        for cmd in suggestions
    ), suggestions
    # Generic --explain still appended too.
    assert "dcent install --list-routes --explain 192.168.1.79" in suggestions


def test_dcentos_firmware_gets_no_install_or_unlock_suggestion():
    """DCENT_OS is our own firmware — the firmware-keyed branch must
    NOT push install/unlock for it (only the generic closers)."""
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [_healthy_preflight("dcentos")]
    )
    assert not any("--explain" in cmd for cmd in suggestions), suggestions
    assert "dcent unlock 10.0.0.1" not in suggestions
    # Generic closers still there.
    assert "dcent info 10.0.0.1" in suggestions


def test_errored_preflight_skips_firmware_footer():
    """When preflight errored we cannot trust the firmware label — the
    firmware-keyed footer must NOT fire (conservative)."""
    errored = DoctorCheckResult(
        name="preflight",
        status=CheckStatus.ERROR,
        summary="preflight raised RuntimeError: boom",
        evidence={},
        error="RuntimeError: boom",
    )
    suggestions = doctor_mod._derive_suggested_commands(
        "10.0.0.1", [errored]
    )
    assert not any("--explain" in cmd for cmd in suggestions), suggestions


def test_healthy_braiinsos_via_full_run_doctor_emits_install_explain():
    """End-to-end: a healthy BraiinsOS unit through run_doctor surfaces
    the install --explain next step in the report footer (V2-M3)."""
    patches = _patch_happy(firmware_type="braiinsos", board_family="am2")
    entered = [p.__enter__() for p in patches]
    try:
        report = asyncio.run(run_doctor("10.0.0.1", mode="quick"))
    finally:
        for p in reversed(patches):
            p.__exit__(None, None, None)
    assert report.firmware == "braiinsos"
    assert any(
        cmd == "dcent install --list-routes --explain 10.0.0.1"
        for cmd in report.suggested_next_commands
    ), report.suggested_next_commands
