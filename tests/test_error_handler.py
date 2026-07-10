"""Regression pins for the next-step-hint catalog (2026-05-22).

The catalog itself is `NEXT_STEP_HINTS` in
`dcent_toolbox.cli.error_handler`; emitters live at each command's
table-mode failure print site (commands NEVER raise — they emit the
hint themselves so the catalog can't drift into dead code, and JSON/CSV
stays machine-clean).
"""

from __future__ import annotations

import argparse
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import scan
from dcent_toolbox.cli.error_handler import (
    NEXT_STEP_HINTS,
    next_step_hint,
)
from dcent_toolbox.core.miner import FirmwareType, Miner


# ---------------------------------------------------------------------------
# Catalog lookup contract
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cmd,error_kind,must_include",
    [
        # Pre-existing entries — pinned so they can't silently disappear.
        ("install", "ssh_unavailable", "dcent unlock"),
        ("verify-mining", "unverifiable", "dcent doctor"),
        ("unlock", "all_methods_failed", "dcent fingerprint"),
        ("fingerprint", "ssh_unavailable", "dcent unlock"),
        ("flash", "upload_rejected", "dcent install"),
        # 2026-05-22 multi-agent-review additions, wired to live emitters.
        ("scan", "no_miners_found", "--range"),
        ("backup", "auth_failed", "dcent unlock"),
        ("eeprom", "decrypt_failed", "dcent fingerprint"),
        ("password", "all_creds_failed", "dcent unlock"),
        ("sdcard", "device_not_found", "dcent sdcard guide"),
    ],
)
def test_catalog_entry_resolves_with_expected_substring(
    cmd, error_kind, must_include
):
    hint = next_step_hint(cmd, error_kind=error_kind)
    assert hint is not None, f"missing catalog entry for ({cmd}, {error_kind})"
    assert must_include in hint, (
        f"({cmd},{error_kind}) → {hint!r} should contain {must_include!r}"
    )


def test_unknown_pair_returns_none():
    assert next_step_hint("doctor", error_kind="bogus_kind") is None
    assert next_step_hint(None, error_kind="x") is None
    assert next_step_hint("scan", error_kind=None) is None


def test_catalog_only_uses_canonical_voice():
    # Every hint should be operator-actionable: start with "try", "list",
    # or similar verb; never overclaim ("we'll fix this", "guaranteed").
    BANNED = {"guaranteed", "will fix", "always works"}
    for (cmd, kind), hint in NEXT_STEP_HINTS.items():
        low = hint.lower()
        for word in BANNED:
            assert word not in low, (
                f"({cmd},{kind}) hint contains banned overclaim: {word!r}"
            )


# ---------------------------------------------------------------------------
# Integration: hint emitted in table mode, NOT in JSON/CSV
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


def test_scan_no_miners_table_emits_hint(capsys, monkeypatch):
    async def fake_scan(*a, **k):
        return []

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(output_format="table"))
    out = capsys.readouterr().out
    assert "No miners found" in out
    assert "hint:" in out  # the dim hint line landed
    assert "--range" in out  # canonical scan/no_miners_found copy


def test_scan_no_miners_json_does_not_emit_hint(capsys, monkeypatch):
    async def fake_scan(*a, **k):
        return []

    monkeypatch.setattr(scan, "scan_network", fake_scan)
    scan.run(_scan_args(output_format="json"))
    out = capsys.readouterr().out
    # Valid JSON, machine-clean (no hint contamination).
    payload = json.loads(out)
    assert payload["miners_found"] == 0
    assert "hint:" not in out
