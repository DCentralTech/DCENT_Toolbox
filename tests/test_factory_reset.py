"""Supremacy S5.6 — `dcent factory-reset` double-gate + blocklist tests."""

from __future__ import annotations

import argparse
import asyncio

import pytest

from dcent_toolbox.cli.commands import factory_reset as fr_cmd
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import FirmwareType, Miner


# --- Acknowledgment phrase ----------------------------------------------


def test_expected_acknowledge_phrase_includes_ip():
    assert (
        fr_cmd.expected_acknowledge_phrase("192.168.1.10")
        == "FACTORY RESET 192.168.1.10"
    )


def test_acknowledge_phrase_match_strict_case_sensitive():
    assert fr_cmd.acknowledge_phrase_matches(
        "FACTORY RESET 192.168.1.10", "192.168.1.10",
    )
    # Wrong case
    assert not fr_cmd.acknowledge_phrase_matches(
        "factory reset 192.168.1.10", "192.168.1.10",
    )
    # Wrong IP
    assert not fr_cmd.acknowledge_phrase_matches(
        "FACTORY RESET 10.0.0.1", "192.168.1.10",
    )
    # Empty
    assert not fr_cmd.acknowledge_phrase_matches(None, "192.168.1.10")
    assert not fr_cmd.acknowledge_phrase_matches("", "192.168.1.10")


def test_acknowledge_phrase_allows_trailing_whitespace():
    assert fr_cmd.acknowledge_phrase_matches(
        "  FACTORY RESET 192.168.1.10  ", "192.168.1.10",
    )


# --- Method dispatch ----------------------------------------------------


@pytest.mark.parametrize(
    "firmware,expected",
    [
        (FirmwareType.DCENTOS, "dcentos-rest"),
        (FirmwareType.BRAIINSOS, "braiinsos-sysupgrade-restore-defaults"),
        (FirmwareType.LUXOS, "luxos-uninstall"),
        (FirmwareType.STOCK_BITMAIN, "stock-bitmain-factory-reset"),
        (FirmwareType.UNKNOWN, "unsupported"),
    ],
)
def test_select_method_maps_firmware(firmware, expected):
    assert fr_cmd.select_method(firmware) == expected


# --- Retired / evidence-gap classification ------------------------------


def test_retired_target_blocked_by_default():
    state, reason = fr_cmd._classify_target(
        "192.168.1.74",
        accept_retired=False,
        accept_evidence_gap=False,
    )
    assert state == fr_cmd.RESET_STATE_BLOCKED_RETIRED
    assert "retired" in reason.lower()


def test_retired_139_also_blocked():
    state, _ = fr_cmd._classify_target(
        "192.168.1.139",
        accept_retired=False,
        accept_evidence_gap=False,
    )
    assert state == fr_cmd.RESET_STATE_BLOCKED_RETIRED


def test_retired_target_passes_with_accept_retired():
    state, _ = fr_cmd._classify_target(
        "192.168.1.74",
        accept_retired=True,
        accept_evidence_gap=False,
    )
    assert state is None


def test_evidence_gap_target_blocked_by_default():
    state, reason = fr_cmd._classify_target(
        "192.168.1.78",
        accept_retired=False,
        accept_evidence_gap=False,
    )
    assert state == fr_cmd.RESET_STATE_BLOCKED_EVIDENCE_GAP
    assert "evidence-gap" in reason.lower()


def test_evidence_gap_target_passes_with_accept_flag():
    state, _ = fr_cmd._classify_target(
        "192.168.1.78",
        accept_retired=False,
        accept_evidence_gap=True,
    )
    assert state is None


def test_random_ip_is_allowed_by_classification():
    state, _ = fr_cmd._classify_target(
        "10.0.0.42",
        accept_retired=False,
        accept_evidence_gap=False,
    )
    assert state is None


# --- CLI gate behavior --------------------------------------------------


def _build_args(**overrides):
    args = argparse.Namespace(
        targets=["10.0.0.42"],
        acknowledge=None,
        accept_evidence_gap_target=False,
        accept_retired_target=False,
        dry_run=False,
        yes=False,
        output_format="json",
        password=None,
        concurrency=1,
    )
    for k, v in overrides.items():
        setattr(args, k, v)
    return args


def test_dry_run_does_not_require_acknowledgment(capsys):
    fr_cmd.run(_build_args(dry_run=True))
    captured = capsys.readouterr()
    assert "dry_run_ready" in captured.out


def test_missing_yes_blocks_execution(capsys, monkeypatch):
    # phrase OK, --yes missing
    monkeypatch.setattr(
        "sys.stdin.isatty", lambda: False,
    )
    args = _build_args(
        acknowledge="FACTORY RESET 10.0.0.42",
        yes=False,
    )
    fr_cmd.run(args)
    captured = capsys.readouterr()
    assert "confirmation_required" in captured.out
    assert "--yes" in captured.out


def test_missing_acknowledgment_blocks_execution(capsys, monkeypatch):
    # --yes OK, phrase missing
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    args = _build_args(yes=True, acknowledge=None)
    fr_cmd.run(args)
    captured = capsys.readouterr()
    assert "confirmation_required" in captured.out
    assert "FACTORY RESET 10.0.0.42" in captured.out


def test_wrong_acknowledgment_phrase_blocks_execution(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    args = _build_args(yes=True, acknowledge="factory reset 10.0.0.42")
    fr_cmd.run(args)
    captured = capsys.readouterr()
    assert "confirmation_required" in captured.out


def test_retired_target_refused_without_override(capsys):
    args = _build_args(
        targets=["192.168.1.74"],
        acknowledge="FACTORY RESET 192.168.1.74",
        yes=True,
    )
    fr_cmd.run(args)
    captured = capsys.readouterr()
    assert "blocked_retired" in captured.out


def test_evidence_gap_target_refused_without_override(capsys):
    args = _build_args(
        targets=["192.168.1.78"],
        acknowledge="FACTORY RESET 192.168.1.78",
        yes=True,
    )
    fr_cmd.run(args)
    captured = capsys.readouterr()
    assert "blocked_evidence_gap" in captured.out


def test_multi_target_invocation_refused(capsys):
    args = _build_args(targets=["10.0.0.1", "10.0.0.2"])
    fr_cmd.run(args)
    captured = capsys.readouterr()
    assert "refuses multi-target" in captured.out


# --- reset_one happy path (mocked) --------------------------------------


def test_reset_one_routes_through_issue_reset(monkeypatch):
    miner = Miner(ip="10.0.0.42", firmware=FirmwareType.DCENTOS)
    seen = {}

    async def fake_detect(m, password=None):
        m.firmware = FirmwareType.DCENTOS

    async def fake_issue(m, *, password=None):
        seen["ip"] = m.ip
        seen["password"] = password
        return True, "ssh root@10.0.0.42: curl factory-reset"

    monkeypatch.setattr(fr_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(fr_cmd, "issue_reset", fake_issue)

    result = asyncio.run(fr_cmd.reset_one(miner, password="secret"))
    assert result.success
    assert seen["ip"] == "10.0.0.42"
    assert seen["password"] == "secret"
    assert result.data["method"] == "dcentos-rest"
