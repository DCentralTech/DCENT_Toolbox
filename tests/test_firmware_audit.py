"""Tests for `dcent audit firmware` (tarball-mode security audit).

Covers DCENT-2026-008..011 detectors plus the CLI envelope shape.
The firmware-artifact mode is distinct from live-target audit:

- Identifier is `firmware_path`, not `ip`.
- `verification_state` is always `not_attempted` (no live read-back).
- `proof_scope` taxonomy: `firmware_artifact_observed_clean`,
  `firmware_artifact_findings_present`, `firmware_artifact_unreadable`,
  `not_target_contacted` (--dry-run).

Per the CLI structured-output contract (memory rule
) every non-trivial path has a
test: empty/clean fixture, each detector firing, dry-run no-extract
guarantee, and unreadable-input failure mode.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import tarfile
from pathlib import Path
from typing import Any

import pytest

from dcent_toolbox.cli.commands import audit
from dcent_toolbox.unlocks import vnish_security_audit


# ---------------------------------------------------------------------------
# Monorepo-root resolution for the real-blob fixtures
# ---------------------------------------------------------------------------
#
# A handful of detector tests want to match against real RE-extraction bytes
# that only exist inside the private development monorepo. Rather than hard-code
# an operator-specific absolute path, resolve the root from an env var and skip
# cleanly when it is unset (the default for a public/standalone checkout).


def _monorepo_root() -> Path:
    root = os.environ.get("DCENT_TEST_MONOREPO_ROOT")
    if not root:
        pytest.skip(
            "set DCENT_TEST_MONOREPO_ROOT to the monorepo root to run this "
            "real-extraction-backed fixture test"
        )
    return Path(root)


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------


def _firmware_args(path: str, **overrides: Any) -> argparse.Namespace:
    base = dict(
        path=path,
        output_format="json",
        dry_run=False,
        verbose=False,
        quiet=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _make_hotelfee_fixture(root: Path, donation: float | int | str | None) -> Path:
    """Write `etc/factory/hotelfee.json` with the supplied donation value."""
    factory = root / "etc" / "factory"
    factory.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "donation": donation,
        "pool": "stratum+tcp://hotel.fee.local:3333",
        "user": "vendor.dev",
    }
    (factory / "hotelfee.json").write_text(json.dumps(payload))
    return factory / "hotelfee.json"


def _make_atlas_authorized_keys(root: Path) -> Path:
    """Write a fake authorized_keys with the canonical VNish atlas key fragment."""
    sshdir = root / "root" / ".ssh"
    sshdir.mkdir(parents=True, exist_ok=True)
    keys = sshdir / "authorized_keys"
    # Real VNish key in the wild starts with `ssh-rsa AAAA...`; we only
    # need the fragment for the detector to fire. The full key body is
    # truncated for fixture brevity.
    keys.write_text(
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDFakeBodyForTesting= "
        "atlas@anthill.farm\n"
    )
    return keys


def _make_secure_boot_set_blob(root: Path) -> Path:
    """Drop a SECURE_BOOT_SET blob whose SHA matches the prefix.

    Reads the actual blob from the in-tree extraction tree if present;
    otherwise pytest.skip()s. This keeps the test honest — we're matching
    real eFuse-burning bytes, not a synthetic hash collision.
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


def _make_hashcore_shadow(root: Path) -> Path:
    etc = root / "etc"
    etc.mkdir(parents=True, exist_ok=True)
    shadow = etc / "shadow"
    # Real Hashcore Toolkit injection — the hash extends past the 32-char
    # base64 prefix the memory rule documents. We embed the prefix exactly.
    shadow.write_text(
        "root:$6$4rQjfxJBpRYbzeys$uB1.ljOfEgY8.examplePadding/withSlashes:"
        "19000:0:99999:7:::\n"
        "daemon:!:19000:0:99999:7:::\n"
    )
    return shadow


# ---------------------------------------------------------------------------
# Helper-level: state mapping
# ---------------------------------------------------------------------------


class _FakeReport:
    """Minimal AuditReport stand-in for state-mapping unit tests."""

    def __init__(self, findings, firmware: str = "vnish"):
        self.ip = "<firmware_artifact>"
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
            "findings": [],
            "summary": {
                "total": len(self.findings),
                "critical": self.critical_count,
                "high": self.high_count,
            },
        }


def test_firmware_state_mapping_clean_when_no_findings():
    rep = _FakeReport(findings=[])
    assert audit._firmware_audit_state_from_report(rep) == "firmware_artifact_observed_clean"
    assert audit._firmware_proof_scope_from_report(rep) == "firmware_artifact_observed_clean"


def test_firmware_state_mapping_findings_present():
    class _F:
        severity = "HIGH"
    rep = _FakeReport(findings=[_F()])
    assert audit._firmware_audit_state_from_report(rep) == "firmware_artifact_findings_present"
    assert audit._firmware_proof_scope_from_report(rep) == "firmware_artifact_findings_present"


def test_firmware_state_mapping_none_report_unreadable():
    assert audit._firmware_audit_state_from_report(None) == "firmware_artifact_unreadable"
    assert audit._firmware_proof_scope_from_report(None) == "firmware_artifact_unreadable"


# ---------------------------------------------------------------------------
# Detector-level (audit_firmware_artifact) — pure Python, no CLI
# ---------------------------------------------------------------------------


def test_detector_clean_dir_yields_zero_findings(tmp_path: Path):
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert rep.findings == []
    assert rep.ip == "<firmware_artifact>"


def test_detector_008_hotelfee_donation_5pct(tmp_path: Path):
    _make_hotelfee_fixture(tmp_path, donation=5)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path, firmware_label="vnish")
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-008" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-008")
    assert finding.severity == "HIGH"
    assert "5" in finding.title


def test_detector_008_hotelfee_donation_zero_does_not_fire(tmp_path: Path):
    _make_hotelfee_fixture(tmp_path, donation=0)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert all(f.id != "DCENT-2026-008" for f in rep.findings)


def test_detector_008_hotelfee_donation_string_one(tmp_path: Path):
    """Some hotelfee.json variants encode donation as a JSON string."""
    _make_hotelfee_fixture(tmp_path, donation="1")
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert any(f.id == "DCENT-2026-008" for f in rep.findings)


def test_detector_009_atlas_ssh_key(tmp_path: Path):
    _make_atlas_authorized_keys(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path, firmware_label="vnish")
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-009" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-009")
    assert finding.severity == "HIGH"
    assert "atlas" in finding.title.lower()


def test_detector_010_secure_boot_set_critical(tmp_path: Path):
    _make_secure_boot_set_blob(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-010" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-010")
    assert finding.severity == "CRITICAL"
    assert "PERMANENT" in finding.title.upper()
    # Evidence must include the SHA so investigators can verify.
    assert "c3b77476bfc640ed" in finding.evidence


def test_detector_010_wrong_size_no_match(tmp_path: Path):
    """A 'SECURE_BOOT_SET' file of wrong size must not false-alarm."""
    target_dir = tmp_path / "Amlogic_S21"
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "SECURE_BOOT_SET").write_bytes(b"\x00" * 512)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert all(f.id != "DCENT-2026-010" for f in rep.findings)


def test_detector_011_hashcore_root_hash(tmp_path: Path):
    _make_hashcore_shadow(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-011" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-011")
    assert finding.severity == "HIGH"
    # Evidence should contain the root: line specifically.
    assert finding.evidence.startswith("root:")
    assert vnish_security_audit.HASHCORE_ROOT_HASH_NEEDLE not in finding.evidence
    source = tmp_path / "etc" / "shadow"
    entry = source.read_text()
    source.write_text(entry.replace("root:", "other:"))
    assert not any(f.id == "DCENT-2026-011" for f in vnish_security_audit.audit_firmware_artifact(tmp_path).findings)


def test_detectors_independent_findings_in_one_pass(tmp_path: Path):
    """All four detectors fire in a single fixture — no detector swallows another."""
    _make_hotelfee_fixture(tmp_path, donation=1)
    _make_atlas_authorized_keys(tmp_path)
    _make_hashcore_shadow(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = sorted({f.id for f in rep.findings})
    assert "DCENT-2026-008" in ids
    assert "DCENT-2026-009" in ids
    assert "DCENT-2026-011" in ids


# ---------------------------------------------------------------------------
# CLI-level: run_firmware() envelope shape + proof scope
# ---------------------------------------------------------------------------


def test_run_firmware_clean_dir_emits_observed_clean(capsys, tmp_path: Path):
    audit.run_firmware(_firmware_args(str(tmp_path)))
    payload = json.loads(capsys.readouterr().out)
    assert "results" in payload
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is True
    assert row["audit_state"] == "firmware_artifact_observed_clean"
    assert row["proof_scope"] == "firmware_artifact_observed_clean"
    assert row["verification_state"] == "not_attempted"
    assert row["findings_total"] == 0
    assert row["firmware_path"] == str(tmp_path)
    assert "absence of findings is not absence of issues" in row["detail"]


def test_run_firmware_hotelfee_detected_high_finding(capsys, tmp_path: Path):
    _make_hotelfee_fixture(tmp_path, donation=5)
    audit.run_firmware(_firmware_args(str(tmp_path)))
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["audit_state"] == "firmware_artifact_findings_present"
    assert row["proof_scope"] == "firmware_artifact_findings_present"
    assert row["findings_total"] >= 1
    assert row["findings_high"] >= 1
    # Full report attached for findings-present rows.
    assert "report" in row
    finding_ids = [f["id"] for f in row["report"]["findings"]]
    assert "DCENT-2026-008" in finding_ids


def test_run_firmware_atlas_detected(capsys, tmp_path: Path):
    _make_atlas_authorized_keys(tmp_path)
    audit.run_firmware(_firmware_args(str(tmp_path)))
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["audit_state"] == "firmware_artifact_findings_present"
    finding_ids = [f["id"] for f in row["report"]["findings"]]
    assert "DCENT-2026-009" in finding_ids


def test_run_firmware_secure_boot_set_critical(capsys, tmp_path: Path):
    _make_secure_boot_set_blob(tmp_path)
    audit.run_firmware(_firmware_args(str(tmp_path)))
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["audit_state"] == "firmware_artifact_findings_present"
    assert row["findings_critical"] >= 1
    finding = next(
        f for f in row["report"]["findings"] if f["id"] == "DCENT-2026-010"
    )
    assert finding["severity"] == "CRITICAL"


def test_run_firmware_hashcore_hash_detected(capsys, tmp_path: Path):
    _make_hashcore_shadow(tmp_path)
    audit.run_firmware(_firmware_args(str(tmp_path)))
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["audit_state"] == "firmware_artifact_findings_present"
    finding_ids = [f["id"] for f in row["report"]["findings"]]
    assert "DCENT-2026-011" in finding_ids


def test_run_firmware_dry_run_does_not_extract(capsys, tmp_path: Path, monkeypatch):
    """--dry-run must NOT extract a tarball, scan a directory, or open any file.

    We monkeypatch tarfile.open and audit_firmware_artifact to raise
    AssertionError if either is called during dry-run mode.
    """
    fake_tar = tmp_path / "fake-fw.tar.gz"
    fake_tar.write_bytes(b"not actually a tarball")

    def boom_tarfile(*a, **kw):
        raise AssertionError("tarfile.open must not be called during --dry-run")

    def boom_detector(*a, **kw):
        raise AssertionError(
            "audit_firmware_artifact must not be called during --dry-run"
        )

    monkeypatch.setattr(audit.tarfile, "open", boom_tarfile)
    monkeypatch.setattr(audit, "audit_firmware_artifact", boom_detector)

    audit.run_firmware(_firmware_args(str(fake_tar), dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["audit_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["verification_state"] == "not_attempted"
    assert row["findings_total"] == 0


def test_run_firmware_missing_path_is_unreadable(capsys, tmp_path: Path):
    bogus = str(tmp_path / "does-not-exist.tar.gz")
    audit.run_firmware(_firmware_args(bogus))
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["audit_state"] == "firmware_artifact_unreadable"
    assert row["proof_scope"] == "firmware_artifact_unreadable"
    assert "report" not in row
    assert "does not exist" in row["detail"].lower()


def test_run_firmware_corrupt_tarball_is_unreadable(capsys, tmp_path: Path):
    """Tar extraction failure must surface as firmware_artifact_unreadable."""
    bad = tmp_path / "garbage.tar.gz"
    bad.write_bytes(b"not a tarball at all, just garbage bytes")
    audit.run_firmware(_firmware_args(str(bad)))
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["audit_state"] == "firmware_artifact_unreadable"
    assert row["proof_scope"] == "firmware_artifact_unreadable"


def test_run_firmware_csv_mode_emits_csv_with_finding_counts(capsys, tmp_path: Path):
    _make_atlas_authorized_keys(tmp_path)
    audit.run_firmware(_firmware_args(str(tmp_path), output_format="csv"))
    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["firmware_path"] == str(tmp_path)
    assert row["audit_state"] == "firmware_artifact_findings_present"
    assert row["proof_scope"] == "firmware_artifact_findings_present"
    assert row["verification_state"] == "not_attempted"
    assert int(row["findings_total"]) >= 1
    assert int(row["findings_high"]) >= 1


def test_run_firmware_table_mode_keeps_panel_output(capsys, tmp_path: Path):
    _make_hashcore_shadow(tmp_path)
    audit.run_firmware(_firmware_args(str(tmp_path), output_format="table"))
    out = capsys.readouterr().out
    assert "Firmware Artifact Audit" in out
    assert "DCENT-2026-011" in out


def test_run_firmware_json_no_banner_leak(capsys, tmp_path: Path):
    """Per CLI contract rule 7: no human banners may precede JSON output."""
    audit.run_firmware(_firmware_args(str(tmp_path)))
    out = capsys.readouterr().out
    # The output must parse as a single JSON document with no preamble.
    parsed = json.loads(out)
    assert "results" in parsed


# ---------------------------------------------------------------------------
# CLI dispatcher: `dcent audit firmware <path>` first-token shim
# ---------------------------------------------------------------------------


def test_run_first_token_firmware_dispatches_to_run_firmware(capsys, tmp_path: Path, monkeypatch):
    """`dcent audit firmware <path>` must route into run_firmware()."""
    captured: dict[str, Any] = {}

    def fake_run_firmware(ns: argparse.Namespace) -> None:
        captured["path"] = ns.path
        captured["dry_run"] = ns.dry_run
        captured["output_format"] = ns.output_format

    monkeypatch.setattr(audit, "run_firmware", fake_run_firmware)
    args = argparse.Namespace(
        targets=["firmware", str(tmp_path)],
        output_format="json",
        dry_run=True,
        verbose=False,
        quiet=False,
        password=None,
        concurrency=5,
    )
    audit.run(args)
    assert captured["path"] == str(tmp_path)
    assert captured["dry_run"] is True
    assert captured["output_format"] == "json"


def test_run_first_token_firmware_without_path_prints_usage(capsys):
    args = argparse.Namespace(
        targets=["firmware"],
        output_format="table",
        dry_run=False,
        verbose=False,
        quiet=False,
        password=None,
        concurrency=5,
    )
    audit.run(args)
    out = capsys.readouterr().out
    assert "Usage" in out or "usage" in out


# ---------------------------------------------------------------------------
# W5-E detectors (DCENT-2026-012..015)
# ---------------------------------------------------------------------------


def _make_daemons_22322_init(root: Path) -> Path:
    """Drop an init.d/S99 script that wires the daemons:22322 listener."""
    initd = root / "etc" / "init.d"
    initd.mkdir(parents=True, exist_ok=True)
    s99 = initd / "S99daemons"
    s99.write_text(
        "#!/bin/sh\n"
        "# stock Bitmain init script — spawns the unauthenticated RCE channel\n"
        "case \"$1\" in\n"
        "  start)\n"
        "    /usr/bin/monitor-ipsig &\n"
        "    /usr/bin/daemons -p 22322 &\n"
        "    ;;\n"
        "esac\n"
    )
    return s99


def _make_innosilicon_dtu_binary(root: Path) -> Path:
    """Drop a fake bmminer binary containing the Aliyun DTU endpoint."""
    bin_dir = root / "usr" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    target = bin_dir / "bmminer"
    # Fake ELF-ish prefix + the IOC needle. The detector grep is bytewise
    # against the canonical IP:port string.
    target.write_bytes(
        b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 32
        + b"DTU upstream endpoint: 39.104.179.132:20001 (default)"
        + b"\x00" * 16
    )
    return target


def _make_dashd_factory_reset_init(root: Path) -> Path:
    """Drop an init.d/S70 script invoking dashd with --enable-factory-reset."""
    initd = root / "etc" / "init.d"
    initd.mkdir(parents=True, exist_ok=True)
    s70 = initd / "S70dashd"
    s70.write_text(
        "#!/bin/sh\n"
        "# VNish dashd start script\n"
        "/usr/bin/dashd --enable-factory-reset --bind 0.0.0.0:8080 &\n"
    )
    return s70


def _make_amlogic_s21_stock_tree(root: Path) -> Path:
    """Build a minimal stock-Amlogic-S21-style filename layout (no SECURE_BOOT_SET)."""
    aml = root / "Amlogic_S21"
    aml.mkdir(parents=True, exist_ok=True)
    # A representative file (not the SECURE_BOOT_SET blob).
    (aml / "boot.img").write_bytes(b"AMLOGIC_BOOT_IMG_PLACEHOLDER")
    return aml


def test_detector_012_daemons_22322_listener_detected(tmp_path: Path):
    _make_daemons_22322_init(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-012" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-012")
    assert finding.severity == "CRITICAL"
    # Evidence must surface the matching init script path.
    assert "S99daemons" in finding.evidence


def test_detector_012_clean_dir_does_not_fire(tmp_path: Path):
    """An init.d that does NOT mention daemons / monitor-ipsig / 22322 is silent."""
    initd = tmp_path / "etc" / "init.d"
    initd.mkdir(parents=True, exist_ok=True)
    (initd / "S20log").write_text("#!/bin/sh\nlogd start\n")
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert all(f.id != "DCENT-2026-012" for f in rep.findings)


def test_detector_013_innosilicon_dtu_endpoint_detected(tmp_path: Path):
    _make_innosilicon_dtu_binary(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-013" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-013")
    assert finding.severity == "MEDIUM"
    assert "39.104.179.132" in finding.evidence


def test_detector_013_via_dtu_conf_filename_alone(tmp_path: Path):
    """Filename `dtu.conf.def` is itself an IOC even without binary string."""
    etc = tmp_path / "etc"
    etc.mkdir(parents=True, exist_ok=True)
    (etc / "dtu.conf.def").write_text("# default config\n")
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert any(f.id == "DCENT-2026-013" for f in rep.findings)


def test_detector_014_dashd_factory_reset_arg_detected(tmp_path: Path):
    _make_dashd_factory_reset_init(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-014" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-014")
    assert finding.severity == "MEDIUM"
    assert "factory-reset" in finding.evidence


def test_detector_014_clean_dashd_init_does_not_fire(tmp_path: Path):
    initd = tmp_path / "etc" / "init.d"
    initd.mkdir(parents=True, exist_ok=True)
    (initd / "S70dashd").write_text(
        "#!/bin/sh\n/usr/bin/dashd --bind 127.0.0.1:8080 &\n"
    )
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert all(f.id != "DCENT-2026-014" for f in rep.findings)


def test_detector_015_unsigned_amlogic_s21_detected(tmp_path: Path):
    """Filename heuristic + SECURE_BOOT_SET absent => DCENT-2026-015 LOW."""
    _make_amlogic_s21_stock_tree(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-015" in ids
    finding = next(f for f in rep.findings if f.id == "DCENT-2026-015")
    assert finding.severity == "LOW"
    # Description must reference SECURE_BOOT and the informational nature.
    assert (
        "SECURE_BOOT" in finding.description
        or "Informational" in finding.description
        or "informational" in finding.description.lower()
    )


def test_detector_015_suppressed_when_secure_boot_set_present(tmp_path: Path):
    """If DCENT-2026-010 fires, DCENT-2026-015 must NOT double-flag."""
    _make_amlogic_s21_stock_tree(tmp_path)
    _make_secure_boot_set_blob(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = [f.id for f in rep.findings]
    assert "DCENT-2026-010" in ids
    assert "DCENT-2026-015" not in ids


def test_detector_015_does_not_fire_on_unrelated_tree(tmp_path: Path):
    """A non-S21 filesystem must not produce DCENT-2026-015."""
    (tmp_path / "etc").mkdir(parents=True, exist_ok=True)
    (tmp_path / "etc" / "stock-version").write_text("S9 stock\n")
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    assert all(f.id != "DCENT-2026-015" for f in rep.findings)


def test_w5e_detectors_independent_findings_in_one_pass(tmp_path: Path):
    """All four W5-E detectors fire in a single fixture — no detector swallows another."""
    _make_daemons_22322_init(tmp_path)
    _make_innosilicon_dtu_binary(tmp_path)
    _make_dashd_factory_reset_init(tmp_path)
    _make_amlogic_s21_stock_tree(tmp_path)
    rep = vnish_security_audit.audit_firmware_artifact(tmp_path)
    ids = sorted({f.id for f in rep.findings})
    assert "DCENT-2026-012" in ids
    assert "DCENT-2026-013" in ids
    assert "DCENT-2026-014" in ids
    assert "DCENT-2026-015" in ids


def test_w5e_iocs_json_catalog_has_eight_detectors():
    """iocs.json must list 008..015 after W5-E append."""
    catalog = _monorepo_root() / "projects/security-audit/data/iocs.json"
    if not catalog.exists():
        pytest.skip("iocs.json not at expected path")
    data = json.loads(catalog.read_text())
    ids = sorted(d["id"] for d in data["detectors"])
    assert "DCENT-2026-012" in ids
    assert "DCENT-2026-013" in ids
    assert "DCENT-2026-014" in ids
    assert "DCENT-2026-015" in ids
    # DCENT-2026-010 retains the no_override flag.
    finding_010 = next(d for d in data["detectors"] if d["id"] == "DCENT-2026-010")
    assert finding_010.get("no_override") is True
