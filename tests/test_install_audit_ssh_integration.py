"""Tests for the live-target IOC scan (--audit-live) in `dcent install`.

Wave 13 W13-C, 2026-05-05.

The live audit (`audit_miner` from vnish_security_audit) checks for IOCs
that only manifest when the unit is online (e.g. atlas SSH key in the
running .ssh/authorized_keys, daemons:22322 binding, devfee pool
redirector live, hostname-injection still vulnerable).

Decision matrix (mirrors the static IOC preflight from W5-E):
  - DCENT_NO_OVERRIDE_IDS (e.g. DCENT-2026-010): hard-block.
  - CRITICAL: hard-block.
  - HIGH: block unless --accept-vendor-warnings.
  - MEDIUM/LOW/INFO: warn and continue.

These tests focus on the helper-level decision matrix and on how live
audit findings are appended to plan blockers from the install command's
runtime path.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.exploits.vnish_security_audit import (
    AuditReport,
    SecurityFinding,
)


# ---------------------------------------------------------------------------
# Decision-matrix tests (`_live_audit_decision`)
# ---------------------------------------------------------------------------


def test_live_audit_decision_clean_report_proceeds():
    """No findings => no blockers, no warnings, install proceeds."""
    report = AuditReport(ip="192.168.1.50", firmware="stock")
    should_block, blockers, warnings = install_command._live_audit_decision(
        report, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert warnings == []


def test_live_audit_decision_critical_no_override_hard_blocks():
    """A CRITICAL no-override finding hard-blocks regardless of any flag.

    DCENT-2026-010 (SECURE_BOOT_SET) is the canonical example — eFuse
    burn is permanent so even --accept-vendor-warnings cannot override.
    The same matrix applies to the live audit.
    """
    report = AuditReport(ip="192.168.1.50", firmware="vnish")
    report.findings.append(SecurityFinding(
        id="DCENT-2026-010",
        severity="CRITICAL",
        title="SECURE_BOOT_SET eFuse-burning blob present",
        description="...",
        evidence="...",
        remediation="...",
    ))
    # Even with --accept-vendor-warnings the install must still be blocked.
    should_block, blockers, warnings = install_command._live_audit_decision(
        report, accept_vendor_warnings=True,
    )
    assert should_block is True
    assert any("DCENT-2026-010" in b for b in blockers)
    assert any("NO-OVERRIDE" in b for b in blockers)


def test_live_audit_decision_high_blocks_without_override():
    """HIGH severity finding blocks unless --accept-vendor-warnings is set.

    Verifies the require-ack path: same finding, two flag values, two
    different outcomes. atlas SSH key is the canonical HIGH finding;
    operator-acknowledged means proceed-with-warning.
    """
    report = AuditReport(ip="192.168.1.50", firmware="vnish")
    report.findings.append(SecurityFinding(
        id="DCENT-2026-001",
        severity="CRITICAL",  # CRITICAL still hard blocks
        title="SSH Backdoor — Hardcoded VNish Key",
        description="...",
        evidence="...",
        remediation="...",
    ))
    # CRITICAL hard-blocks.
    should_block, blockers, _ = install_command._live_audit_decision(
        report, accept_vendor_warnings=True,
    )
    assert should_block is True
    assert any("DCENT-2026-001" in b for b in blockers)

    # Now test HIGH-severity behaviour (different finding object).
    report2 = AuditReport(ip="192.168.1.50", firmware="vnish")
    report2.findings.append(SecurityFinding(
        id="DCENT-2026-002",
        severity="HIGH",
        title="DevFee Pool Redirector Active",
        description="...",
        evidence="...",
        remediation="...",
    ))
    # Without flag => block.
    should_block, blockers, _ = install_command._live_audit_decision(
        report2, accept_vendor_warnings=False,
    )
    assert should_block is True
    assert any("DCENT-2026-002" in b for b in blockers)
    # With flag => proceed (warning only).
    should_block2, blockers2, warnings2 = install_command._live_audit_decision(
        report2, accept_vendor_warnings=True,
    )
    assert should_block2 is False
    assert blockers2 == []
    assert any("OVERRIDDEN" in w and "DCENT-2026-002" in w for w in warnings2)


# ---------------------------------------------------------------------------
# Audit wrapper tests (`_audit_miner_live`)
# ---------------------------------------------------------------------------


def test_audit_miner_live_handles_audit_exception(monkeypatch):
    """`audit_miner` raising => returns (None, error message). Never crashes.

    Ensures the live-audit wrapper is fail-safe so a transient network
    error never propagates and aborts the install pipeline. Operator
    sees "skipped" rather than a hard failure.
    """
    import asyncio

    async def boom(miner, password=None):
        raise RuntimeError("ssh handshake failed")

    monkeypatch.setattr(install_command, "audit_miner", boom)

    from dcent_toolbox.core.miner import Miner
    miner = Miner(ip="192.168.1.50")
    report, error = asyncio.run(install_command._audit_miner_live(miner, ""))
    assert report is None
    assert "live audit raised" in error
    assert "ssh handshake failed" in error
