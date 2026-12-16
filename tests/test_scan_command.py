"""Tests for `dcent scan` CLI structured output and proof scope.

Scan has a different shape from the per-target read-only commands —
the JSON envelope is top-level shaped (scan_state, proof_scope, range,
miners_found, results) rather than `{"results": [...]}`. Per-target
proof scope distinguishes:

- target_observed_firmware_detected — firmware fingerprint matched.
- target_observed_firmware_unknown — port-open but no signature match.
- target_observed_ports_only — `--no-identify` mode; only ports were
  probed, no firmware fingerprint attempted.

Top-level scan states:
- dry_run_ready — `--dry-run`.
- scan_completed — scan ran (zero miners is still a success).
- scan_failed — scan raised an exception.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import scan
from dcent_toolbox.core.miner import FirmwareType, Miner


def _scan_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        range="192.168.1.0/24",
        timeout=1.0,
        concurrency=50,
        no_identify=False,
        dry_run=False,
        output_format="json",
        no_arp=False,
        neighbors=False,
        from_arp=None,
        listen=0.0,
        capabilities=False,
        use_asic_rs=False,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_per_target_proof_scope_firmware_detected_when_identify_and_firmware_known():
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.STOCK_BITMAIN
    assert scan._per_target_proof_scope(miner, identify=True) == "target_observed_firmware_detected"


def test_per_target_proof_scope_firmware_unknown_when_identify_but_no_match():
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.UNKNOWN
    assert scan._per_target_proof_scope(miner, identify=True) == "target_observed_firmware_unknown"


def test_per_target_proof_scope_ports_only_when_no_identify():
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.STOCK_BITMAIN
    # Even with firmware accidentally set, --no-identify means we promised
    # NOT to do firmware identification, so the proof scope must say so.
    assert scan._per_target_proof_scope(miner, identify=False) == "target_observed_ports_only"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_dry_run_emits_dry_run_ready_envelope_without_contacting_network(capsys, monkeypatch):
    def fail_scan(*args, **kwargs):
        raise AssertionError("scan_network must not run during --dry-run")

    monkeypatch.setattr(scan, "scan_network", fail_scan)

    scan.run(_scan_args(dry_run=True, range="10.0.0.0/24"))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload["scan_state"] == "dry_run_ready"
    assert payload["proof_scope"] == "not_target_contacted"
    assert payload["range"] == "10.0.0.0/24"
    assert payload["miners_found"] == 0
    assert payload["results"] == []
    assert "10.0.0.0/24" in payload["detail"]
    # Caveat about hosts coming and going.
    assert "moment of probe" in payload["detail"]


def test_run_dry_run_with_no_identify_says_without_firmware_identification(capsys, monkeypatch):
    def fail_scan(*args, **kwargs):
        raise AssertionError("scan_network must not run during --dry-run")

    monkeypatch.setattr(scan, "scan_network", fail_scan)

    scan.run(_scan_args(dry_run=True, no_identify=True))

    payload = json.loads(capsys.readouterr().out)
    assert "WITHOUT HTTP firmware identification" in payload["detail"]


def test_run_plan_from_arp_emits_vendor_hints_not_identity(capsys, monkeypatch):
    from pathlib import Path

    def fail_scan(*args, **kwargs):
        raise AssertionError("scan_network must not run during --plan --from-arp")

    monkeypatch.setattr(scan, "scan_network", fail_scan)
    monkeypatch.setattr(scan, "scan_hosts", fail_scan)
    arp = Path(__file__).resolve().parent / "fixtures" / "arp_neighbors.txt"
    scan.run(
        _scan_args(
            dry_run=True,
            range=None,
            neighbors=True,
            from_arp=str(arp),
        )
    )
    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_state"] == "dry_run_ready"
    assert payload["proof_scope"] == "not_target_contacted"
    disc = payload["discovery"]
    by_ip = {row["ip"]: row for row in disc["candidates"]}
    assert by_ip["203.0.113.25"]["vendor_hint"] == "bitmain"
    assert by_ip["203.0.113.25"]["board_target"] == ""
    assert by_ip["203.0.113.36"]["vendor_hint"] == "xilinx"
    assert by_ip["203.0.113.36"]["board_target"] == ""
    assert by_ip["203.0.113.1"]["vendor_hint"] == ""
    dumped = json.dumps(payload)
    assert "--yes" not in dumped
    assert "https://github.com" not in dumped


def test_run_scan_completed_with_miners_found(capsys, monkeypatch):
    found_miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    found_miners[0].firmware = FirmwareType.STOCK_BITMAIN
    found_miners[0].model = "Antminer S19"
    found_miners[1].firmware = FirmwareType.UNKNOWN

    async def fake_scan(range_spec, timeout=1.0, concurrency=50, identify=True):
        assert range_spec == "192.168.1.0/24"
        return found_miners

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args())

    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_state"] == "scan_completed"
    assert payload["proof_scope"] == "network_observed"
    assert payload["range"] == "192.168.1.0/24"
    assert payload["miners_found"] == 2
    assert len(payload["results"]) == 2
    by_ip = {row["ip"]: row for row in payload["results"]}
    assert by_ip["192.168.1.10"]["proof_scope"] == "target_observed_firmware_detected"
    assert by_ip["192.168.1.10"]["firmware"] == "stock"
    assert by_ip["192.168.1.10"]["model"] == "Antminer S19"
    assert by_ip["192.168.1.11"]["proof_scope"] == "target_observed_firmware_unknown"
    # Each result row carries the full miner payload under `miner`.
    assert "miner" in by_ip["192.168.1.10"]
    assert by_ip["192.168.1.10"]["miner"]["ip"] == "192.168.1.10"


def test_run_scan_completed_with_no_miners_is_still_completed(capsys, monkeypatch):
    """Zero miners is NOT a scan failure — the scan ran cleanly, the
    network just had no responding hosts. Automation must be able to
    distinguish 'scanned cleanly, found nothing' from 'scan crashed'.
    """
    async def fake_scan(*args, **kwargs):
        return []

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args())

    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_state"] == "scan_completed"
    assert payload["proof_scope"] == "network_observed"
    assert payload["miners_found"] == 0
    assert payload["results"] == []
    # `error` field is only set on scan_failed.
    assert "error" not in payload


def test_run_scan_no_identify_emits_ports_only_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.STOCK_BITMAIN  # simulating accidental set
    miner.ports_open = [22, 80]

    async def fake_scan(range_spec, timeout=1.0, concurrency=50, identify=True):
        assert identify is False
        return [miner]

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args(no_identify=True))

    payload = json.loads(capsys.readouterr().out)
    assert payload["miners_found"] == 1
    row = payload["results"][0]
    # --no-identify mode must always report ports_only, not firmware_detected.
    assert row["proof_scope"] == "target_observed_ports_only"


def test_run_scan_failed_emits_scan_failed_envelope_with_error(capsys, monkeypatch):
    """Scan exception must NOT silently fall through. Top-level
    scan_state=scan_failed plus the exception message in `error`.
    """
    async def fake_scan(*args, **kwargs):
        raise RuntimeError("invalid CIDR")

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args(range="not-a-cidr"))

    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_state"] == "scan_failed"
    assert payload["proof_scope"] == "network_unreachable"
    assert payload["range"] == "not-a-cidr"
    assert payload["miners_found"] == 0
    assert payload["results"] == []
    assert payload["error"] == "invalid CIDR"


def test_run_csv_mode_emits_csv_with_per_target_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.STOCK_BITMAIN
    miner.model = "Antminer S19"
    miner.ports_open = [22, 80]

    async def fake_scan(*args, **kwargs):
        return [miner]

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["firmware"] == "stock"
    assert row["model"] == "Antminer S19"
    assert row["proof_scope"] == "target_observed_firmware_detected"
    assert "22" in row["ports_open"]


def test_run_csv_mode_with_no_miners_emits_header_only(capsys, monkeypatch):
    async def fake_scan(*args, **kwargs):
        return []

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args(output_format="csv"))

    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "ip" in lines[0]


def test_resolve_scan_range_uses_explicit_range():
    assert scan.resolve_scan_range("203.0.113.0/24") == "203.0.113.0/24"
    assert scan.resolve_scan_range("  203.0.113.0/24  ") == "203.0.113.0/24"


def test_resolve_scan_range_empty_uses_local_default_cidr(monkeypatch):
    from dcent_toolbox.cli.commands import scan as scan_mod

    monkeypatch.setattr(scan_mod, "local_default_cidr", lambda: "10.61.168.0/24")
    assert scan.resolve_scan_range(None) == "10.61.168.0/24"
    assert scan.resolve_scan_range("") == "10.61.168.0/24"
    assert scan.resolve_scan_range("   ") == "10.61.168.0/24"


def test_run_default_range_is_local_cidr_not_hardcoded_home_lan(capsys, monkeypatch):
    from dcent_toolbox.cli.commands import scan as scan_mod

    monkeypatch.setattr(scan_mod, "local_default_cidr", lambda: "203.0.113.0/24")

    def fail_scan(*args, **kwargs):
        raise AssertionError("scan_network must not run during --dry-run")

    monkeypatch.setattr(scan, "scan_network", fail_scan)
    scan.run(_scan_args(dry_run=True, range=None, no_arp=True))
    payload = json.loads(capsys.readouterr().out)
    assert payload["range"] == "203.0.113.0/24"
    assert payload["range"] != "192.168.1.0/24"


def test_run_capabilities_does_not_guess_s19j_pro_control_board(capsys, monkeypatch):
    from dcent_toolbox.core.detector import _sync_platform_basics
    from dcent_toolbox.core.miner import MinerMake, PlatformProfile

    miner = Miner(
        ip="203.0.113.25",
        make=MinerMake.BITMAIN,
        model="Antminer S19j Pro",
        firmware=FirmwareType.STOCK_BITMAIN,
        ports_open=[80, 4028],
        platform=PlatformProfile(),
    )
    _sync_platform_basics(miner)

    async def fake_scan(*args, **kwargs):
        return [miner]

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(capabilities=True))
    payload = json.loads(capsys.readouterr().out)
    cap = payload["results"][0]["capability"]
    assert cap["status"] == "ambiguous"
    assert cap["identity"]["board_target"] == ""
    assert "--yes" not in (cap.get("next_action") or {}).get("command", "")


def test_run_table_mode_keeps_legacy_table_output_for_found_miners(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.firmware = FirmwareType.STOCK_BITMAIN
    miner.model = "Antminer S19"

    async def fake_scan(*args, **kwargs):
        return [miner]

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args(output_format="table"))

    out = capsys.readouterr().out
    assert "192.168.1.10" in out
    # Existing format_miners_table output preserved.


def test_run_table_mode_no_miners_says_no_miners_found(capsys, monkeypatch):
    async def fake_scan(*args, **kwargs):
        return []

    monkeypatch.setattr(scan, "scan_network", fake_scan)

    scan.run(_scan_args(output_format="table"))

    out = capsys.readouterr().out
    assert "No miners found" in out
