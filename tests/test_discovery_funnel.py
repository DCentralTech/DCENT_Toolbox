"""Regression pins for the discovery funnel (2026-05-22).

`dcent doctor <ip>` is the canonical first step for any miner, but that
promise was previously only enforced in `--help` text. `scan`, `detect`,
`fingerprint`, and `info` now emit a `Next: dcent doctor <ip>` hint in
TABLE mode — and must keep `--json` / `--csv` output machine-clean (no
hint leaking into structured envelopes).

The shared helper is `cli.common.print_doctor_next_step`.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from rich.console import Console

from dcent_toolbox.cli import common
from dcent_toolbox.cli.commands import scan
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# Shared helper unit behavior
# ---------------------------------------------------------------------------


def test_helper_single_ip_names_the_ip(capsys):
    console = Console(force_terminal=False, width=200)
    common.print_doctor_next_step(console, ["192.168.1.10"])
    out = capsys.readouterr().out
    assert "dcent doctor 192.168.1.10" in out
    assert "canonical first step" in out


def test_helper_multi_ip_uses_placeholder(capsys):
    console = Console(force_terminal=False, width=200)
    common.print_doctor_next_step(console, ["192.168.1.10", "192.168.1.11"])
    out = capsys.readouterr().out
    assert "dcent doctor <ip>" in out


def test_helper_empty_prints_nothing(capsys):
    console = Console(force_terminal=False, width=200)
    common.print_doctor_next_step(console, [])
    assert capsys.readouterr().out == ""


def test_helper_skips_blank_ips(capsys):
    console = Console(force_terminal=False, width=200)
    common.print_doctor_next_step(console, ["", None])  # type: ignore[list-item]
    assert capsys.readouterr().out == ""


# ---------------------------------------------------------------------------
# scan: table emits the hint; json/csv stay clean
# ---------------------------------------------------------------------------


def _scan_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        range="192.168.1.0/24",
        no_identify=False,
        dry_run=False,
        timeout=1.0,
        concurrency=10,
        use_asic_rs=False,
        output_format="table",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _stock_miner(ip="192.168.1.10"):
    m = Miner(ip=ip)
    m.firmware = FirmwareType.STOCK_BITMAIN
    m.model = "Antminer S19"
    return m


def test_scan_table_emits_doctor_hint(capsys, monkeypatch):
    async def fake_scan(*a, **k):
        return [_stock_miner()]

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(output_format="table"))
    out = capsys.readouterr().out
    assert "dcent doctor" in out


def test_scan_json_has_no_doctor_hint(capsys, monkeypatch):
    async def fake_scan(*a, **k):
        return [_stock_miner()]

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(output_format="json"))
    out = capsys.readouterr().out
    # Valid JSON, and no funnel hint contaminating the envelope.
    payload = json.loads(out)
    assert payload["miners_found"] == 1
    assert "dcent doctor" not in out


def test_scan_csv_has_no_doctor_hint(capsys, monkeypatch):
    async def fake_scan(*a, **k):
        return [_stock_miner()]

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(output_format="csv"))
    out = capsys.readouterr().out
    assert "dcent doctor" not in out


def test_scan_table_no_miners_no_funnel(capsys, monkeypatch):
    # The discovery-funnel line (the one that says "of any miner above")
    # MUST NOT fire when zero miners are found — there's nothing to
    # triage. A separate `no_miners_found` next-step hint may mention
    # `dcent doctor <ip>` for the known-IP case; that one is intentional.
    async def fake_scan(*a, **k):
        return []

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(output_format="table"))
    out = capsys.readouterr().out
    assert "canonical first step" not in out
    assert "of any miner above" not in out
