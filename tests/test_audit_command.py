"""Tests for `dcent audit` CLI structured output and proof scope.

Audit is read-only — different proof-state semantics from the other
write commands. Cleanly distinguishes:
- `target_observed_clean` — audit completed; ZERO findings.
- `target_observed_findings_present` — at least one finding.
- `target_unreachable` — op raised.
- `not_target_contacted` — `--dry-run/--plan` only.

A 'clean' audit is NOT a guarantee of security — it is the limit of what
the documented detection rules cover. The detail strings call this out
explicitly so automation cannot promote 'clean' to 'verified secure'.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import audit
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


class _FakeFinding:
    def __init__(self, id: str, severity: str, title: str, remediation: str = "fix it"):
        self.id = id
        self.severity = severity
        self.title = title
        self.description = ""
        self.evidence = ""
        self.remediation = remediation

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


class _FakeReport:
    def __init__(self, ip: str, findings: list[_FakeFinding], firmware: str = "vnish"):
        self.ip = ip
        self.firmware = firmware
        self.findings = findings

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "firmware": self.firmware,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total": len(self.findings),
                "critical": self.critical_count,
                "high": self.high_count,
            },
        }


def _audit_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper-level coverage
# ---------------------------------------------------------------------------


def test_proof_scope_target_observed_clean_when_no_findings():
    report = _FakeReport("192.168.1.10", findings=[])
    assert audit._proof_scope_from_report(report) == "target_observed_clean"
    assert audit._audit_state_from_report(report) == "clean"


def test_proof_scope_target_observed_findings_present_when_findings_exist():
    report = _FakeReport("192.168.1.10", findings=[
        _FakeFinding("DCENT-2026-001", "CRITICAL", "Backdoor SSH key"),
    ])
    assert audit._proof_scope_from_report(report) == "target_observed_findings_present"
    assert audit._audit_state_from_report(report) == "findings_present"


def test_proof_scope_target_unreachable_when_report_is_none():
    assert audit._proof_scope_from_report(None) == "target_unreachable"
    assert audit._audit_state_from_report(None) == "failed"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(audit, "get_targets", lambda args: [])

    audit.run(_audit_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(audit, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_audit(*args, **kwargs):
        raise AssertionError("audit_miner must not run during --dry-run")

    monkeypatch.setattr(audit, "detect_firmware", fail_detect)
    monkeypatch.setattr(audit, "audit_miner", fail_audit)

    audit.run(_audit_args(dry_run=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["audit_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["findings_total"] == 0
        assert row["findings_critical"] == 0
        assert row["findings_high"] == 0
        assert row["success"] is True
        assert "absence of findings is not absence of issues" in row["detail"]


def test_run_clean_audit_emits_target_observed_clean_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(audit, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_audit(miner, password=None):
        return _FakeReport(miner.ip, findings=[], firmware="dcentos")

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", fake_audit)

    audit.run(_audit_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["audit_state"] == "clean"
    assert row["proof_scope"] == "target_observed_clean"
    assert row["findings_total"] == 0
    assert row["findings_critical"] == 0
    assert row["findings_high"] == 0
    assert row["firmware"] == "dcentos"
    assert row["detail"] == "No detected findings"
    # Even on a 'clean' audit, the report is still in the envelope.
    assert "report" in row


def test_run_findings_present_emits_target_observed_findings_present_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(audit, "get_targets", lambda args: [miner])

    findings = [
        _FakeFinding("DCENT-2026-001", "CRITICAL", "Backdoor SSH key", "remove key"),
        _FakeFinding("DCENT-2026-002", "HIGH", "Phone home", "kill process"),
        _FakeFinding("DCENT-2026-003", "MEDIUM", "Devfee config", "remove pool"),
    ]

    async def fake_detect(miner, password=None):
        return None

    async def fake_audit(miner, password=None):
        return _FakeReport(miner.ip, findings=findings, firmware="vnish")

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", fake_audit)

    audit.run(_audit_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["audit_state"] == "findings_present"
    assert row["proof_scope"] == "target_observed_findings_present"
    assert row["findings_total"] == 3
    assert row["findings_critical"] == 1
    assert row["findings_high"] == 1
    assert row["firmware"] == "vnish"
    # Detail must include the caveat that absence is not absence of issues.
    assert "caveat" in row["detail"]
    # Full report under each row for automation that needs the finding details.
    assert len(row["report"]["findings"]) == 3
    assert row["report"]["findings"][0]["id"] == "DCENT-2026-001"


def test_run_target_unreachable_emits_failure_row(capsys, monkeypatch):
    """SSH exception during audit must NOT silently drop the target.

    Same regression class as the clean.py / harden.py fixes from the
    previous waves — the original `for r in results if r.data` filter
    dropped failed targets entirely from JSON output.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(audit, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_audit(miner, password=None):
        raise RuntimeError("SSH timeout")

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", fake_audit)

    audit.run(_audit_args())

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["audit_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "SSH timeout" in row["detail"]
    # No 'report' field on a target_unreachable row.
    assert "report" not in row


def test_run_csv_mode_emits_csv_with_finding_counts(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(audit, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_audit(miner, password=None):
        return _FakeReport(miner.ip, findings=[
            _FakeFinding("DCENT-2026-001", "CRITICAL", "Backdoor"),
            _FakeFinding("DCENT-2026-002", "HIGH", "Phone home"),
            _FakeFinding("DCENT-2026-003", "LOW", "Verbose logging"),
        ], firmware="vnish")

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", fake_audit)

    audit.run(_audit_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["audit_state"] == "findings_present"
    assert row["proof_scope"] == "target_observed_findings_present"
    assert row["findings_total"] == "3"
    assert row["findings_critical"] == "1"
    assert row["findings_high"] == "1"
    assert row["firmware"] == "vnish"


def test_run_table_mode_keeps_legacy_panel_output(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(audit, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_audit(miner, password=None):
        return _FakeReport(miner.ip, findings=[
            _FakeFinding("DCENT-2026-001", "CRITICAL", "Backdoor SSH key"),
        ], firmware="vnish")

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", fake_audit)

    audit.run(_audit_args(output_format="table"))

    out = capsys.readouterr().out
    assert "Security Audit" in out
    assert "DCENT-2026-001" in out
    assert "CRITICAL" in out
    # Table output also surfaces the proof scope summary.
    assert "target_observed_findings_present" in out


def test_run_table_mode_clean_audit_says_no_issues_with_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(audit, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_audit(miner, password=None):
        return _FakeReport(miner.ip, findings=[], firmware="dcentos")

    monkeypatch.setattr(audit, "detect_firmware", fake_detect)
    monkeypatch.setattr(audit, "audit_miner", fake_audit)

    audit.run(_audit_args(output_format="table"))

    out = capsys.readouterr().out
    assert "192.168.1.10" in out
    assert "No security issues found" in out
    assert "target_observed_clean" in out
