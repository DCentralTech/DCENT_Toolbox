"""Tests for `dcent diagnose` CLI structured output and proof scope.

Read-only multi-check hardware diagnostics. Honest distinctions:
- target_observed_all_passed — every check succeeded.
- target_observed_diagnostics_with_failures — at least one check failed.
- target_observed_no_diagnostics — target reachable but zero checks ran
  (SSH unavailable; the report has no results).
- target_unreachable — exception during the run.
- not_target_contacted — `--dry-run`.

Same shape as the previous read-only-multi-check fixes (audit, clean,
harden) but with diagnose-specific honest semantics: the
`no_diagnostics` outcome is its own observable state, distinct from
both "all passed" and "had failures".
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import diagnose
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import FirmwareType, Miner


class _FakeCheck:
    def __init__(self, name: str, success: bool, command: str = "echo", output: str = ""):
        self.name = name
        self.success = success
        self.command = command
        self.output = output


class _FakeReport:
    """Mirrors DiagReport's public interface."""

    def __init__(self, miner: Miner, results: list[_FakeCheck]):
        self.miner = miner
        self.results = results
        self.ssh_user = "root"
        self.ssh_password = ""

    @property
    def passed(self) -> bool:
        return all(r.success for r in self.results) if self.results else False

    def to_dict(self) -> dict:
        return {
            "ip": self.miner.ip,
            "model": self.miner.model,
            "firmware": self.miner.firmware.value if self.miner.firmware else "",
            "results": [
                {"name": r.name, "command": r.command, "output": r.output, "success": r.success}
                for r in self.results
            ],
        }


def _diagnose_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        report=None,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_proof_scope_target_observed_all_passed_when_every_check_succeeds():
    miner = Miner(ip="192.168.1.10")
    report = _FakeReport(miner, [
        _FakeCheck("temps", True),
        _FakeCheck("fans", True),
    ])
    assert diagnose._proof_scope_from_report(report) == "target_observed_all_passed"
    assert diagnose._diagnose_state_from_report(report) == "all_passed"


def test_proof_scope_target_observed_failures_when_some_checks_fail():
    miner = Miner(ip="192.168.1.10")
    report = _FakeReport(miner, [
        _FakeCheck("temps", True),
        _FakeCheck("fans", False),
    ])
    assert diagnose._proof_scope_from_report(report) == "target_observed_diagnostics_with_failures"
    assert diagnose._diagnose_state_from_report(report) == "failures_present"


def test_proof_scope_target_observed_no_diagnostics_when_zero_checks_ran():
    """Distinct from 'all passed' (which requires at least one check) and
    from 'failures present'. Zero results means SSH was unavailable so
    the diagnostic command set could not run.
    """
    miner = Miner(ip="192.168.1.10")
    report = _FakeReport(miner, [])
    assert diagnose._proof_scope_from_report(report) == "target_observed_no_diagnostics"
    assert diagnose._diagnose_state_from_report(report) == "no_results"


def test_proof_scope_target_unreachable_for_none_report():
    assert diagnose._proof_scope_from_report(None) == "target_unreachable"
    assert diagnose._diagnose_state_from_report(None) == "failed"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(diagnose, "get_targets", lambda args: [])

    diagnose.run(_diagnose_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(diagnose, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_run(*args, **kwargs):
        raise AssertionError("run_diagnostics must not run during --dry-run")

    monkeypatch.setattr(diagnose, "detect_firmware", fail_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fail_run)

    diagnose.run(_diagnose_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["diagnose_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["success"] is True
        assert row["checks_total"] == 0
        # Caveat about transient readings.
        assert "transient readings" in row["detail"]


def test_run_all_passed_emits_target_observed_all_passed(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    miner.firmware = FirmwareType.BRAIINSOS
    monkeypatch.setattr(diagnose, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_run(miner, password=None):
        return _FakeReport(miner, [
            _FakeCheck("temps", True),
            _FakeCheck("fans", True),
            _FakeCheck("nand", True),
        ])

    monkeypatch.setattr(diagnose, "detect_firmware", fake_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fake_run)

    diagnose.run(_diagnose_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["diagnose_state"] == "all_passed"
    assert row["proof_scope"] == "target_observed_all_passed"
    assert row["checks_passed"] == 3
    assert row["checks_total"] == 3
    assert row["model"] == "Antminer S19"
    assert row["firmware"] == "braiinsos"
    # Full per-check report is in the envelope.
    assert "report" in row
    assert len(row["report"]["results"]) == 3


def test_run_failures_present_emits_distinct_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(diagnose, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_run(miner, password=None):
        return _FakeReport(miner, [
            _FakeCheck("temps", True),
            _FakeCheck("fans", False),
        ])

    monkeypatch.setattr(diagnose, "detect_firmware", fake_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fake_run)

    diagnose.run(_diagnose_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    # Failures present is NOT a success — but DISTINCT from no_results.
    assert row["success"] is False
    assert row["diagnose_state"] == "failures_present"
    assert row["proof_scope"] == "target_observed_diagnostics_with_failures"
    assert row["checks_passed"] == 1
    assert row["checks_total"] == 2
    assert "1/2" in row["detail"]


def test_run_no_results_emits_target_observed_no_diagnostics(capsys, monkeypatch):
    """SSH unavailable case — target reachable but zero checks could run.
    Must be DISTINCT from `all_passed` (which requires at least one
    successful check) AND from `target_unreachable` (which means an
    exception was raised).
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(diagnose, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_run(miner, password=None):
        # Empty results — the real `run_diagnostics` returns this when
        # SSH port 22 is closed.
        return _FakeReport(miner, [])

    monkeypatch.setattr(diagnose, "detect_firmware", fake_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fake_run)

    diagnose.run(_diagnose_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["diagnose_state"] == "no_results"
    assert row["proof_scope"] == "target_observed_no_diagnostics"
    assert row["checks_passed"] == 0
    assert row["checks_total"] == 0
    assert "SSH unavailable" in row["detail"]


def test_run_target_unreachable_emits_failure_row_without_report(capsys, monkeypatch):
    """Exception during diagnose must NOT silently drop the target.
    Same regression class as the audit / clean / harden / fingerprint /
    eeprom / password / info / detect fixes from previous waves.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(diagnose, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_run(miner, password=None):
        raise RuntimeError("SSH timeout")

    monkeypatch.setattr(diagnose, "detect_firmware", fake_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fake_run)

    diagnose.run(_diagnose_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["diagnose_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "SSH timeout" in row["detail"]
    assert "report" not in row


def test_run_csv_mode_emits_csv_with_check_count_columns(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    miner.firmware = FirmwareType.STOCK_BITMAIN
    monkeypatch.setattr(diagnose, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_run(miner, password=None):
        return _FakeReport(miner, [
            _FakeCheck("temps", True),
            _FakeCheck("fans", True),
        ])

    monkeypatch.setattr(diagnose, "detect_firmware", fake_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fake_run)

    diagnose.run(_diagnose_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["diagnose_state"] == "all_passed"
    assert row["proof_scope"] == "target_observed_all_passed"
    assert row["checks_passed"] == "2"
    assert row["checks_total"] == "2"
    assert row["model"] == "Antminer S19"
    assert row["firmware"] == "stock"


def test_run_mixed_results_csv_distinguishes_all_outcomes(capsys, monkeypatch):
    """Mixed batch covering all four observable outcomes:
    all_passed / failures_present / no_results / failed.
    Each must get a distinct proof_scope.
    """
    miners = [
        Miner(ip="192.168.1.10"),
        Miner(ip="192.168.1.11"),
        Miner(ip="192.168.1.12"),
        Miner(ip="192.168.1.13"),
    ]
    monkeypatch.setattr(diagnose, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        return None

    async def fake_run(miner, password=None):
        if miner.ip == "192.168.1.10":
            return _FakeReport(miner, [_FakeCheck("temps", True)])
        if miner.ip == "192.168.1.11":
            return _FakeReport(miner, [_FakeCheck("fans", False)])
        if miner.ip == "192.168.1.12":
            return _FakeReport(miner, [])
        raise RuntimeError("conn refused")

    monkeypatch.setattr(diagnose, "detect_firmware", fake_detect)
    monkeypatch.setattr(diagnose, "run_diagnostics", fake_run)

    diagnose.run(_diagnose_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 4
    by_ip = {row["ip"]: row for row in parsed}
    assert by_ip["192.168.1.10"]["proof_scope"] == "target_observed_all_passed"
    assert by_ip["192.168.1.11"]["proof_scope"] == "target_observed_diagnostics_with_failures"
    assert by_ip["192.168.1.12"]["proof_scope"] == "target_observed_no_diagnostics"
    assert by_ip["192.168.1.13"]["proof_scope"] == "target_unreachable"


# ---------------------------------------------------------------------------
# S5-2: assess_fans — dead-fan detection. `dead_fans` was declared, penalized in
# health_score, and emitted in to_dict but NEVER assigned, so a seized fan scored
# a clean 100. Pure helper, unit-tested directly.
# ---------------------------------------------------------------------------

from dcent_toolbox.diagnostics.deep_diag import assess_fans  # noqa: E402


def test_assess_fans_flags_zero_rpm_while_others_spin():
    dead, msg = assess_fans([1500, 0, 1500], fan_pwm_pct=50)
    assert dead == 1
    assert msg is not None and "0 RPM" in msg


def test_assess_fans_flags_all_zero_when_pwm_commanded_on():
    dead, msg = assess_fans([0, 0], fan_pwm_pct=60)
    assert dead == 2
    assert msg is not None


def test_assess_fans_idle_at_pwm_zero_is_not_a_fault():
    # PWM 0 with all fans idle -> expected, not a dead fan (no false hit).
    dead, msg = assess_fans([0, 0], fan_pwm_pct=0)
    assert dead == 0
    assert msg is None


def test_assess_fans_no_tach_returns_zero_none():
    # Empty list -> caller raises a warning; helper returns (0, None).
    dead, msg = assess_fans([], fan_pwm_pct=50)
    assert dead == 0
    assert msg is None


def test_assess_fans_all_spinning_is_clean():
    dead, msg = assess_fans([1500, 1600, 1550], fan_pwm_pct=50)
    assert dead == 0
    assert msg is None


def test_assess_fans_unknown_pwm_is_none_safe():
    # PWM unread (None, e.g. a non-Zynq board / failed devmem) must not crash
    # and is NOT a commanded-on signal: all-zero with unknown PWM is
    # indeterminate (0, None) — but spinning peers still prove a 0-RPM channel
    # is dead regardless of PWM.
    assert assess_fans([0, 0], fan_pwm_pct=None) == (0, None)
    dead, msg = assess_fans([1500, 0, 1500], fan_pwm_pct=None)
    assert dead == 1
    assert msg is not None and "0 RPM" in msg


def _diag_ssh(overrides):
    """Async ssh_command double for run_deep_diagnostics — 'echo OK' auths, then
    first matching override substring wins, else '' (an unreadable probe)."""
    async def fake(ip, user, pwd, cmd, timeout=10.0):
        if "echo OK" in cmd:
            return "OK"
        for needle, val in overrides.items():
            if needle in cmd:
                return val
        return ""
    return fake


def test_deep_diag_unread_soc_temp_not_scored_healthy(monkeypatch):
    """A non-Zynq board whose SoC die temp cannot be read must report
    soc_temp_c as None (not a fabricated 0C), raise no false over-temp pass,
    surface a 'thermal health could not be verified' warning, and not score a
    clean 100 (regression: 0.0 default silently passed the 85C gate)."""
    import asyncio
    from dcent_toolbox.diagnostics import deep_diag as dd
    from dcent_toolbox.core.miner import FirmwareType, Miner

    monkeypatch.setattr(dd, "ssh_command", _diag_ssh({
        "soc_id": "amlogic,g12b",   # non-Zynq → Zynq XADC block skipped
        "fan*_input": "3000\n3100",  # fans readable + spinning (isolate temp)
    }))
    miner = Miner(ip="10.0.0.9", firmware=FirmwareType.STOCK_BITMAIN)
    miner.ports_open = [22]

    result = asyncio.run(dd.run_deep_diagnostics(miner))
    assert result.soc_temp_c is None
    assert not any("over-temperature" in f for f in result.failures)
    assert any("thermal health could not be verified" in w for w in result.warnings)
    assert result.health_score < 100


def test_deep_diag_seized_fan_bank_unknown_pwm_flagged(monkeypatch):
    """A non-Zynq board with every fan at 0 RPM and an unread PWM must NOT
    score a clean 0-dead; the seized-vs-idle ambiguity is surfaced as a
    warning (regression: unread PWM defaulted to 0 → all-idle → dead=0)."""
    import asyncio
    from dcent_toolbox.diagnostics import deep_diag as dd
    from dcent_toolbox.core.miner import FirmwareType, Miner

    monkeypatch.setattr(dd, "ssh_command", _diag_ssh({
        "soc_id": "amlogic,g12b",
        "fan*_input": "0\n0\n0\n0",
    }))
    miner = Miner(ip="10.0.0.9", firmware=FirmwareType.STOCK_BITMAIN)
    miner.ports_open = [22]

    result = asyncio.run(dd.run_deep_diagnostics(miner))
    assert result.fan_pwm_pct is None
    assert result.dead_fans == 0  # not falsely counted as dead...
    assert any("fan health unconfirmed" in w for w in result.warnings)  # ...but flagged
