"""Tests for `dcent reboot` CLI command structured output and confirmation gate.

Covers:
- `_reboot_row` honest proof scope mapping (command_acknowledged vs failed,
  with verification_state always `not_attempted`).
- `_print_reboot_rows` JSON / CSV / table emission.
- `run`:
  - empty target list emits a valid empty envelope in structured modes.
  - `--dry-run` emits dry_run_ready rows without contacting miners.
  - missing `--yes` in JSON/CSV mode emits a confirmation_required row and
    does NOT call the blocking `input()` (which would hang automation).
  - successful reboot path emits `command_sent` rows with
    `reboot_command_acknowledged` proof scope.
  - failed reboot path emits `failed` rows with `reboot_command_failed`
    proof scope.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import reboot
from dcent_toolbox.core.miner import Miner


# ---------------------------------------------------------------------------
# Helper-level coverage
# ---------------------------------------------------------------------------


def test_reboot_row_command_sent_uses_acknowledged_proof_scope():
    row = reboot._reboot_row(
        ip="192.168.1.10",
        success=True,
        reboot_state=reboot.REBOOT_STATE_COMMAND_SENT,
        proof_scope=reboot.PROOF_SCOPE_REBOOT_COMMAND_ACKNOWLEDGED,
        confirmation_state=reboot.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="Reboot sent. Command acknowledged; reboot and post-reboot health require follow-up verification.",
    )

    # Reboot semantics — the command being sent is NOT proof of reboot.
    assert row["success"] is True
    assert row["reboot_state"] == "command_sent"
    assert row["proof_scope"] == "reboot_command_acknowledged"
    # Verification is always not_attempted: this command never probes post-reboot
    # reachability or version observation.
    assert row["verification_state"] == "not_attempted"
    assert row["proof_ladder_state"] == "command_sent"
    assert row["confirmation_state"] == "acknowledged_yes"
    assert "follow-up verification" in row["detail"]


def test_reboot_row_failure_uses_failed_proof_scope():
    row = reboot._reboot_row(
        ip="192.168.1.11",
        success=False,
        reboot_state=reboot.REBOOT_STATE_FAILED,
        proof_scope=reboot.PROOF_SCOPE_REBOOT_COMMAND_FAILED,
        confirmation_state=reboot.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="HTTP 401 Unauthorized",
    )

    assert row["success"] is False
    assert row["reboot_state"] == "failed"
    assert row["proof_scope"] == "reboot_command_failed"
    assert row["proof_ladder_state"] == "failed"


def test_print_reboot_rows_emits_valid_json_envelope(capsys):
    rows = [reboot._reboot_row(
        ip="192.168.1.10",
        success=True,
        reboot_state=reboot.REBOOT_STATE_COMMAND_SENT,
        proof_scope=reboot.PROOF_SCOPE_REBOOT_COMMAND_ACKNOWLEDGED,
        confirmation_state=reboot.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="Reboot sent",
    )]

    reboot._print_reboot_rows(reboot.Console(), rows, fmt="json")

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload == {"results": rows}


def test_print_reboot_rows_emits_csv_with_header_and_one_row(capsys):
    rows = [reboot._reboot_row(
        ip="192.168.1.10",
        success=True,
        reboot_state=reboot.REBOOT_STATE_COMMAND_SENT,
        proof_scope=reboot.PROOF_SCOPE_REBOOT_COMMAND_ACKNOWLEDGED,
        confirmation_state=reboot.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="Reboot sent",
    )]

    reboot._print_reboot_rows(reboot.Console(), rows, fmt="csv")

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    assert parsed[0]["ip"] == "192.168.1.10"
    assert parsed[0]["reboot_state"] == "command_sent"
    assert parsed[0]["proof_scope"] == "reboot_command_acknowledged"
    assert parsed[0]["verification_state"] == "not_attempted"


# ---------------------------------------------------------------------------
# run() coverage — covering the actual automation contract surface
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(reboot, "get_targets", lambda args: [])
    args = argparse.Namespace(output_format="json", dry_run=False)

    reboot.run(args)

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_no_targets_emits_csv_header_only(capsys, monkeypatch):
    monkeypatch.setattr(reboot, "get_targets", lambda args: [])
    args = argparse.Namespace(output_format="csv", dry_run=False)

    reboot.run(args)

    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "ip" in lines[0]
    assert "reboot_state" in lines[0]


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_targets(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(reboot, "get_targets", lambda args: miners)

    # Any call to detect_firmware or get_backend should fail loudly — dry-run
    # must not contact targets.
    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(reboot, "detect_firmware", fail_detect)
    monkeypatch.setattr(reboot, "get_backend", lambda miner: pytest.fail("backend selection during dry-run"))

    args = argparse.Namespace(output_format="json", dry_run=True)
    reboot.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["reboot_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["confirmation_state"] == "not_required_dry_run"
        assert row["verification_state"] == "not_attempted"
        assert row["success"] is True


def test_run_missing_yes_in_json_mode_does_not_block_on_input(capsys, monkeypatch):
    """The previous code called blocking `input()` even in JSON/CSV mode,
    which would hang any automation pipeline. JSON/CSV must emit a
    confirmation_required row and return immediately.
    """
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(reboot, "get_targets", lambda args: miners)

    def fail_input(*args, **kwargs):
        raise AssertionError("input() must not block in structured output modes")

    monkeypatch.setattr("builtins.input", fail_input)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run before confirmation")

    monkeypatch.setattr(reboot, "detect_firmware", fail_detect)

    args = argparse.Namespace(output_format="json", dry_run=False, yes=False)

    reboot.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["reboot_state"] == "confirmation_required"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["confirmation_state"] == "required"
    assert row["success"] is False
    assert "--yes" in row["detail"]


def test_run_success_path_emits_command_sent_rows(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(reboot, "get_targets", lambda args: miners)

    detect_calls: list[str] = []

    async def fake_detect(miner, password=None):
        detect_calls.append(miner.ip)

    class _FakeBackend:
        async def reboot(self, miner):
            return True

    monkeypatch.setattr(reboot, "detect_firmware", fake_detect)
    monkeypatch.setattr(reboot, "get_backend", lambda miner: _FakeBackend())

    args = argparse.Namespace(output_format="json", dry_run=False, yes=True, concurrency=1)

    reboot.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert detect_calls == ["192.168.1.10"]
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is True
    assert row["reboot_state"] == "command_sent"
    assert row["proof_scope"] == "reboot_command_acknowledged"
    assert row["confirmation_state"] == "acknowledged_yes"
    # Honest detail — "command acknowledged" not "rebooted".
    assert "Command acknowledged" in row["detail"]
    assert "follow-up verification" in row["detail"]


def test_run_failure_path_emits_failed_rows(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(reboot, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        return None

    class _MixedBackend:
        async def reboot(self, miner):
            if miner.ip == "192.168.1.10":
                raise RuntimeError("HTTP 401 Unauthorized")
            return False  # explicit failure (returns False rather than raising)

    monkeypatch.setattr(reboot, "detect_firmware", fake_detect)
    monkeypatch.setattr(reboot, "get_backend", lambda miner: _MixedBackend())

    args = argparse.Namespace(output_format="json", dry_run=False, yes=True, concurrency=2)

    reboot.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    by_ip = {row["ip"]: row for row in payload["results"]}
    assert set(by_ip) == {"192.168.1.10", "192.168.1.11"}
    for row in by_ip.values():
        assert row["success"] is False
        assert row["reboot_state"] == "failed"
        assert row["proof_scope"] == "reboot_command_failed"
    assert "401" in by_ip["192.168.1.10"]["detail"]


def test_run_table_mode_keeps_legacy_console_input(capsys, monkeypatch):
    """Table mode must still call input() — no behavior change for humans."""
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(reboot, "get_targets", lambda args: miners)

    captured: list[str] = []

    def fake_input(prompt=""):
        captured.append(prompt)
        return "n"  # decline

    monkeypatch.setattr("builtins.input", fake_input)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("declined confirmation must abort before detect_firmware")

    monkeypatch.setattr(reboot, "detect_firmware", fail_detect)

    args = argparse.Namespace(output_format="table", dry_run=False, yes=False)
    reboot.run(args)

    assert captured  # input() WAS called, exactly the legacy path
    out = capsys.readouterr().out
    assert "Cancelled" in out
