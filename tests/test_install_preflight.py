"""Tests for the vendor-IOC install preflight added 2026-05-04 (W5-E).

These tests focus on the decision matrix that translates static IOC
findings (DCENT-2026-008..015) into install BLOCK / PROCEED outcomes:

  Severity   Default behavior                       --accept-vendor-warnings
  --------   ------------------------------------   -------------------------
  CRITICAL   BLOCK install (no override)            BLOCK still
  HIGH       BLOCK install                          PROCEED (warn)
  MEDIUM     PROCEED (warn)                         PROCEED (warn)
  LOW        PROCEED (info)                         PROCEED (info)

DCENT-2026-010 (SECURE_BOOT_SET) is hard-coded as un-overrideable inside
DCENT_NO_OVERRIDE_IDS — even with the flag, that specific finding hard
blocks because the eFuse burn is irreversible.

 for the
prior-art pattern (`--accept-degraded-hardware` for fw=0x86 dsPIC).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import install as install_command
from dcent_toolbox.exploits import vnish_security_audit


# ---------------------------------------------------------------------------
# Fixture helpers (mirror test_firmware_audit.py shape but kept local so
# this module is reproducible in isolation).
# ---------------------------------------------------------------------------


def _monorepo_root() -> Path:
    """Resolve the private monorepo root from an env var, or skip.

    The real-blob fixtures only exist inside the development monorepo; a
    public/standalone checkout has no such tree, so default to skip rather
    than hard-code an operator-specific absolute path.
    """
    root = os.environ.get("DCENT_TEST_MONOREPO_ROOT")
    if not root:
        pytest.skip(
            "set DCENT_TEST_MONOREPO_ROOT to the monorepo root to run this "
            "real-extraction-backed fixture test"
        )
    return Path(root)


def _make_secure_boot_set_blob_real(root: Path) -> Path:
    """Drop the canonical 1024-byte SECURE_BOOT_SET blob from extractions tree.

    Skips the test if the canonical blob isn't present in the working
    tree (CI / lite checkouts).
    """
    real = (
        _monorepo_root()
        / "research/extractions/unlock-packs/all/"
        "vnish-2024-unlock-pack/Amlogic_S21/SECURE_BOOT_SET"
    )
    if not real.exists():
        pytest.skip("real SECURE_BOOT_SET fixture not in extractions tree")
    target_dir = root / "Amlogic_S21"
    target_dir.mkdir(parents=True, exist_ok=True)
    target = target_dir / "SECURE_BOOT_SET"
    target.write_bytes(real.read_bytes())
    return target


def _make_atlas_authorized_keys_high(root: Path) -> Path:
    """Drop a HIGH-severity atlas SSH key fixture (DCENT-2026-009)."""
    sshdir = root / "root" / ".ssh"
    sshdir.mkdir(parents=True, exist_ok=True)
    keys = sshdir / "authorized_keys"
    keys.write_text(
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDFakeBodyForTesting= "
        "atlas@anthill.farm\n"
    )
    return keys


def _make_dtu_endpoint_binary_medium(root: Path) -> Path:
    """Drop a MEDIUM-severity Innosilicon DTU endpoint fixture (DCENT-2026-013)."""
    bin_dir = root / "usr" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / "bmminer"
    target.write_bytes(
        b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 32
        + b"DTU upstream endpoint: 39.104.179.132:20001 (default)"
        + b"\x00" * 16
    )
    return target


def _make_amlogic_s21_low_fixture(root: Path) -> Path:
    """Drop a LOW-severity stock Amlogic S21 fixture (DCENT-2026-015)."""
    aml = root / "Amlogic_S21"
    aml.mkdir(parents=True, exist_ok=True)
    (aml / "boot.img").write_bytes(b"AMLOGIC_BOOT_IMG_PLACEHOLDER")
    return aml


# ---------------------------------------------------------------------------
# Decision-matrix unit tests (no CLI; just `_ioc_preflight_decision`)
# ---------------------------------------------------------------------------


def _build_report_with_findings(severities: list[str], ids: list[str] | None = None):
    """Helper to build an AuditReport with synthetic findings of given severities."""
    rep = vnish_security_audit.AuditReport(ip="<firmware_artifact>", firmware="test")
    if ids is None:
        ids = [f"DCENT-2026-99{i}" for i in range(len(severities))]
    for sev, fid in zip(severities, ids):
        rep.findings.append(vnish_security_audit.SecurityFinding(
            id=fid,
            severity=sev,
            title=f"synthetic-{sev}",
            description="(test fixture)",
        ))
    return rep


def test_decision_no_findings_does_not_block():
    rep = _build_report_with_findings([])
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert warnings == []


def test_decision_critical_blocks_without_override_flag():
    rep = _build_report_with_findings(["CRITICAL"])
    should_block, blockers, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is True
    assert any("CRITICAL" in b for b in blockers)


def test_decision_critical_blocks_even_with_override_flag():
    """CRITICAL severity has no override path."""
    rep = _build_report_with_findings(["CRITICAL"])
    should_block, blockers, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block is True
    assert any("CRITICAL" in b for b in blockers)


def test_decision_secure_boot_set_010_no_override():
    """DCENT-2026-010 (HIGH or otherwise) is hard-coded un-overrideable."""
    rep = _build_report_with_findings(
        ["CRITICAL"], ids=["DCENT-2026-010"],
    )
    should_block, blockers, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block is True
    assert any("NO-OVERRIDE" in b for b in blockers)
    assert any("DCENT-2026-010" in b for b in blockers)


def test_decision_high_blocks_without_flag():
    rep = _build_report_with_findings(["HIGH"])
    should_block, _, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is True


def test_decision_high_proceeds_with_flag():
    rep = _build_report_with_findings(["HIGH"])
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block is False
    assert blockers == []
    assert any("OVERRIDDEN" in w for w in warnings)


def test_decision_medium_only_proceeds_without_flag():
    rep = _build_report_with_findings(["MEDIUM"])
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert len(warnings) == 1


def test_decision_low_only_proceeds_without_flag():
    rep = _build_report_with_findings(["LOW"])
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert len(warnings) == 1


def test_decision_mixed_high_and_medium_blocks_without_flag():
    rep = _build_report_with_findings(["HIGH", "MEDIUM"])
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is True
    assert len(blockers) == 1  # HIGH
    assert len(warnings) == 1  # MEDIUM


def test_decision_mixed_high_and_medium_proceeds_with_flag():
    rep = _build_report_with_findings(["HIGH", "MEDIUM"])
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block is False
    assert blockers == []
    assert len(warnings) == 2  # HIGH (overridden) + MEDIUM


def test_decision_none_report_does_not_block():
    """If audit returned None (e.g. squashfs we couldn't introspect), do
    not block — honest answer is 'audit not attempted', not 'clean'."""
    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        None, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert warnings == []


# ---------------------------------------------------------------------------
# End-to-end fixture tests (audit_firmware_path + decision)
# ---------------------------------------------------------------------------


def test_install_blocks_on_secure_boot_set_no_override_path(tmp_path: Path):
    """Real SECURE_BOOT_SET blob => CRITICAL DCENT-2026-010 => BLOCK regardless of flag."""
    _make_secure_boot_set_blob_real(tmp_path)
    rep, err = install_command._ioc_audit_firmware_path(str(tmp_path))
    assert err == ""
    assert rep is not None
    assert any(f.id == "DCENT-2026-010" for f in rep.findings)

    should_block_default, _, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    should_block_with_flag, blockers, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block_default is True
    assert should_block_with_flag is True
    assert any("DCENT-2026-010" in b and "NO-OVERRIDE" in b for b in blockers)


def test_install_blocks_on_high_without_flag(tmp_path: Path):
    """Atlas SSH key (HIGH) => BLOCK without --accept-vendor-warnings."""
    _make_atlas_authorized_keys_high(tmp_path)
    rep, err = install_command._ioc_audit_firmware_path(str(tmp_path))
    assert err == ""
    assert rep is not None
    assert any(f.id == "DCENT-2026-009" for f in rep.findings)

    should_block, blockers, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is True
    assert any("DCENT-2026-009" in b and "HIGH" in b for b in blockers)


def test_install_proceeds_on_high_with_flag(tmp_path: Path):
    """Same atlas SSH fixture + --accept-vendor-warnings => PROCEED with warning."""
    _make_atlas_authorized_keys_high(tmp_path)
    rep, err = install_command._ioc_audit_firmware_path(str(tmp_path))
    assert err == ""
    assert rep is not None

    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block is False
    assert blockers == []
    assert any(
        "DCENT-2026-009" in w and "OVERRIDDEN" in w for w in warnings
    )


def test_install_proceeds_on_medium_only(tmp_path: Path):
    """Innosilicon DTU endpoint (MEDIUM) => PROCEED with warning regardless of flag."""
    _make_dtu_endpoint_binary_medium(tmp_path)
    rep, err = install_command._ioc_audit_firmware_path(str(tmp_path))
    assert err == ""
    assert rep is not None
    assert any(f.id == "DCENT-2026-013" for f in rep.findings)

    should_block_default, blockers_default, warnings_default = (
        install_command._ioc_preflight_decision(rep, accept_vendor_warnings=False)
    )
    should_block_flag, _, _ = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=True,
    )
    assert should_block_default is False
    assert should_block_flag is False
    assert blockers_default == []
    assert any("DCENT-2026-013" in w and "MEDIUM" in w for w in warnings_default)


def test_install_proceeds_on_low_amlogic_s21(tmp_path: Path):
    """LOW-severity DCENT-2026-015 (informational unsigned Amlogic S21) => PROCEED."""
    _make_amlogic_s21_low_fixture(tmp_path)
    rep, err = install_command._ioc_audit_firmware_path(str(tmp_path))
    assert err == ""
    assert rep is not None
    assert any(f.id == "DCENT-2026-015" for f in rep.findings)

    should_block, blockers, warnings = install_command._ioc_preflight_decision(
        rep, accept_vendor_warnings=False,
    )
    assert should_block is False
    assert blockers == []
    assert any("DCENT-2026-015" in w and "LOW" in w for w in warnings)


# ---------------------------------------------------------------------------
# `_ioc_audit_firmware_path` helper boundary cases
# ---------------------------------------------------------------------------


def test_audit_firmware_path_missing_returns_error(tmp_path: Path):
    bogus = str(tmp_path / "does-not-exist")
    rep, err = install_command._ioc_audit_firmware_path(bogus)
    assert rep is None
    assert "does not exist" in err


def test_audit_firmware_path_clean_dir_returns_clean_report(tmp_path: Path):
    rep, err = install_command._ioc_audit_firmware_path(str(tmp_path))
    assert err == ""
    assert rep is not None
    assert rep.findings == []


def test_audit_firmware_path_squashfs_blob_returns_none_no_error(tmp_path: Path):
    """Single .squashfs file = audit not attempted, but no error.

    We don't extract squashfs in-process, so the honest answer is
    `(None, "")` — neither 'audit failed' nor 'audit clean'. The
    decision helper treats `None` as 'do not block'.
    """
    blob = tmp_path / "rootfs.squashfs"
    blob.write_bytes(b"hsqs" + b"\x00" * 60)  # squashfs magic + padding
    rep, err = install_command._ioc_audit_firmware_path(str(blob))
    assert rep is None
    assert err == ""


def test_audit_firmware_path_corrupt_tarball_returns_error(tmp_path: Path):
    bad = tmp_path / "garbage.tar.gz"
    bad.write_bytes(b"not a real tarball, just garbage bytes")
    rep, err = install_command._ioc_audit_firmware_path(str(bad)) or (None, "")
    assert rep is None
    assert err  # non-empty error string


# ---------------------------------------------------------------------------
# CLI argparse: --accept-vendor-warnings is registered
# ---------------------------------------------------------------------------


def test_install_argparse_has_accept_vendor_warnings_flag():
    """The new flag must appear on the install subparser without breaking sibling flags."""
    import argparse
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    install_command.register(sub)
    # Parse a representative invocation that uses the new flag.
    ns = parser.parse_args([
        "install",
        "192.168.1.10",
        "--accept-vendor-warnings",
    ])
    assert getattr(ns, "accept_vendor_warnings", False) is True
    # Default should be False when the flag is omitted.
    ns2 = parser.parse_args(["install", "192.168.1.10"])
    assert getattr(ns2, "accept_vendor_warnings", False) is False
    # Sibling flag remains intact.
    ns3 = parser.parse_args([
        "install",
        "192.168.1.10",
        "--accept-degraded-hardware",
    ])
    assert getattr(ns3, "accept_degraded_hardware", False) is True


def test_no_override_constant_includes_secure_boot_set():
    """Regression guard: DCENT-2026-010 must remain in DCENT_NO_OVERRIDE_IDS."""
    assert "DCENT-2026-010" in install_command.DCENT_NO_OVERRIDE_IDS
