"""Tests for `dcent unlock` CLI structured output and proof state taxonomy.

Covers:
- helper-level proof scope mapping for the four observable outcomes:
  ssh_pre_existing (port 22 was already open),
  ssh_enabled_via_unlock (an exploit method succeeded and port 22 is open),
  failed (all methods failed),
  target_unreachable (port 80 closed),
- empty-target envelope handling,
- dry-run / auto-method plan rows without contacting targets,
- missing `--yes` emits confirmation_required rows,
- end-to-end run() with mocked transport: pre-existing SSH path, successful
  unlock path with method tracking, all-methods-failed path,
  target-unreachable path,
- CSV output shape.

Honest contract: SSH port 22 being open after the unlock attempt IS proof
of unlock success. Web upload acceptance alone is NOT.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import unlock
from dcent_toolbox.core.miner import Miner


# ---------------------------------------------------------------------------
# Helper-level coverage
# ---------------------------------------------------------------------------


def test_unlock_row_ssh_pre_existing_uses_already_open_proof_scope():
    row = unlock._unlock_row(
        ip="192.168.1.10",
        success=True,
        unlock_state=unlock.UNLOCK_STATE_SSH_PRE_EXISTING,
        proof_scope=unlock.PROOF_SCOPE_SSH_ALREADY_OPEN,
        confirmation_state=unlock.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="SSH already enabled",
        method_used="pre_existing",
    )

    assert row["success"] is True
    assert row["unlock_state"] == "ssh_pre_existing"
    assert row["proof_scope"] == "ssh_already_open"
    assert row["proof_ladder_state"] == "ssh_pre_existing"
    assert row["method_used"] == "pre_existing"


def test_unlock_row_ssh_enabled_via_unlock_uses_opened_proof_scope():
    row = unlock._unlock_row(
        ip="192.168.1.11",
        success=True,
        unlock_state=unlock.UNLOCK_STATE_SSH_ENABLED_VIA_UNLOCK,
        proof_scope=unlock.PROOF_SCOPE_SSH_OPENED_VIA_UNLOCK,
        confirmation_state=unlock.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        method_used="ping",
        ssh_user_hint="root",
        ssh_password_hint="admin",
        detail="Unlock successful (ping injection). SSH port 22 verified open after unlock.",
    )

    assert row["success"] is True
    assert row["unlock_state"] == "ssh_enabled_via_unlock"
    assert row["proof_scope"] == "ssh_opened_via_unlock"
    assert row["method_used"] == "ping"
    # SSH cred hints — only valid when we just dropped the SSH enabler payload.
    assert row["ssh_user_hint"] == "root"
    assert row["ssh_password_hint"] == "admin"


def test_unlock_row_target_unreachable_uses_target_unreachable_proof_scope():
    row = unlock._unlock_row(
        ip="192.168.1.99",
        success=False,
        unlock_state=unlock.UNLOCK_STATE_TARGET_UNREACHABLE,
        proof_scope=unlock.PROOF_SCOPE_TARGET_UNREACHABLE,
        confirmation_state=unlock.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="HTTP port 80 not reachable",
    )

    assert row["success"] is False
    assert row["unlock_state"] == "target_unreachable"
    assert row["proof_scope"] == "target_unreachable"


def test_unlock_row_failed_all_methods_uses_failed_proof_scope():
    row = unlock._unlock_row(
        ip="192.168.1.50",
        success=False,
        unlock_state=unlock.UNLOCK_STATE_FAILED,
        proof_scope=unlock.PROOF_SCOPE_UNLOCK_FAILED_ALL_METHODS,
        confirmation_state=unlock.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        detail="All 5 bypass methods failed.",
    )

    assert row["success"] is False
    assert row["unlock_state"] == "failed"
    assert row["proof_scope"] == "unlock_failed_all_methods"


def test_print_unlock_rows_emits_valid_json_envelope(capsys):
    rows = [unlock._unlock_row(
        ip="192.168.1.10",
        success=True,
        unlock_state=unlock.UNLOCK_STATE_SSH_ENABLED_VIA_UNLOCK,
        proof_scope=unlock.PROOF_SCOPE_SSH_OPENED_VIA_UNLOCK,
        confirmation_state=unlock.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        method_used="pre-july",
        detail="Unlock successful (pre-July method).",
    )]

    unlock._print_unlock_rows(unlock.Console(), rows, fmt="json")

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert payload == {"results": rows}


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(unlock, "get_targets", lambda args: [])
    args = argparse.Namespace(output_format="json", dry_run=False, method="ping")

    unlock.run(args)

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_targets(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fail_check_port(*args, **kwargs):
        raise AssertionError("check_port must not run during --dry-run")

    monkeypatch.setattr(unlock, "check_port", fail_check_port)

    args = argparse.Namespace(output_format="json", dry_run=True, method="ping")
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["unlock_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["confirmation_state"] == "not_required_dry_run"
        assert row["method_used"] == "ping"
        assert row["success"] is True


def test_run_auto_method_is_plan_only_even_without_dry_run(capsys, monkeypatch):
    """Auto method must be plan-only by design — no contact, no upload."""
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fail_check_port(*args, **kwargs):
        raise AssertionError("auto-method plan must not contact targets")

    monkeypatch.setattr(unlock, "check_port", fail_check_port)

    args = argparse.Namespace(output_format="json", dry_run=False, method="auto", yes=True)
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["unlock_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    # Auto plans don't pin a method.
    assert row["method_used"] == ""
    assert "Choose an explicit --method" in row["detail"]


def test_run_missing_yes_in_explicit_method_mode_emits_confirmation_required(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fail_check_port(*args, **kwargs):
        raise AssertionError("targets must not be contacted before confirmation")

    monkeypatch.setattr(unlock, "check_port", fail_check_port)

    args = argparse.Namespace(output_format="json", dry_run=False, method="ping", yes=False)
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["unlock_state"] == "confirmation_required"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["confirmation_state"] == "required"
    assert row["method_used"] == "ping"
    assert row["success"] is False


def test_run_target_unreachable_emits_target_unreachable_row(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fake_check_port(ip, port, timeout=3.0):
        return False  # nothing reachable

    monkeypatch.setattr(unlock, "check_port", fake_check_port)

    args = argparse.Namespace(
        output_format="json", dry_run=False, method="ping", yes=True, concurrency=1
    )
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["unlock_state"] == "target_unreachable"
    assert row["proof_scope"] == "target_unreachable"
    assert row["method_used"] == ""


def test_run_pre_existing_ssh_emits_already_open_proof_scope(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fake_check_port(ip, port, timeout=3.0):
        return True  # both 80 and 22 open

    monkeypatch.setattr(unlock, "check_port", fake_check_port)

    args = argparse.Namespace(
        output_format="json", dry_run=False, method="ping", yes=True, concurrency=1
    )
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["unlock_state"] == "ssh_pre_existing"
    assert row["proof_scope"] == "ssh_already_open"
    assert row["method_used"] == "pre_existing"
    # No ssh creds hint for pre-existing SSH — we don't know what creds apply.
    assert row["ssh_user_hint"] == ""
    assert row["ssh_password_hint"] == ""
    assert "no exploit payload was uploaded" in row["detail"]


def test_run_successful_ping_unlock_emits_opened_via_unlock(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    port_calls: list[tuple[str, int]] = []

    async def fake_check_port(ip, port, timeout=3.0):
        port_calls.append((ip, port))
        # Initial port-80 check passes, initial port-22 check fails (locked).
        # After ping injection runs, port-22 polling passes.
        if port == 80:
            return True
        if port == 22:
            # First call: no SSH yet; subsequent calls (post-injection): open.
            return port_calls.count((ip, 22)) > 1
        return False

    async def fake_ping_unlock(ip, username="root", password="root"):
        return True, "ping injection accepted"

    async def fail_other(*args, **kwargs):
        raise AssertionError("non-ping methods should not be tried for explicit method=ping")

    monkeypatch.setattr(unlock, "check_port", fake_check_port)
    monkeypatch.setattr(unlock, "enable_ssh_via_ping", fake_ping_unlock)
    monkeypatch.setattr(unlock, "enable_ssh_via_config_restore", fail_other)
    monkeypatch.setattr(unlock, "enable_ssh_via_hostname", fail_other)
    monkeypatch.setattr(unlock, "_try_pre_july_bypass", fail_other)
    monkeypatch.setattr(unlock, "_try_july2019_bypass", fail_other)
    # Avoid sleeps slowing the test.
    monkeypatch.setattr("dcent_toolbox.cli.commands.unlock.asyncio.sleep", _instant_sleep)

    args = argparse.Namespace(
        output_format="json", dry_run=False, method="ping", yes=True,
        concurrency=1, show_secrets=True, password_out=None,
    )
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["unlock_state"] == "ssh_enabled_via_unlock"
    assert row["proof_scope"] == "ssh_opened_via_unlock"
    assert row["method_used"] == "ping"
    assert row["ssh_user_hint"] == "root"
    # SEC-1: --show-secrets surfaces the hint cleartext.
    assert row["ssh_password_hint"] == "admin"
    assert "ping injection" in row["detail"]
    assert "verified open after unlock" in row["detail"]


def test_run_successful_unlock_redacts_password_hint_by_default(capsys, monkeypatch):
    """SEC-1: the SSH password hint is redacted unless --show-secrets."""
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    port_calls = {"n": 0}

    async def fake_check_port(ip, port, timeout=3.0):
        if port == 80:
            return True
        # SSH closed before unlock, open after.
        port_calls["n"] += 1
        return port_calls["n"] > 1

    async def fake_ping_unlock(ip, username="root", password="root"):
        return True, "ping injection accepted"

    async def fail_other(*args, **kwargs):
        raise AssertionError("non-ping methods should not be tried")

    monkeypatch.setattr(unlock, "check_port", fake_check_port)
    monkeypatch.setattr(unlock, "enable_ssh_via_ping", fake_ping_unlock)
    monkeypatch.setattr(unlock, "enable_ssh_via_config_restore", fail_other)
    monkeypatch.setattr(unlock, "enable_ssh_via_hostname", fail_other)
    monkeypatch.setattr(unlock, "_try_pre_july_bypass", fail_other)
    monkeypatch.setattr(unlock, "_try_july2019_bypass", fail_other)
    monkeypatch.setattr("dcent_toolbox.cli.commands.unlock.asyncio.sleep", _instant_sleep)

    args = argparse.Namespace(
        output_format="json", dry_run=False, method="ping", yes=True,
        concurrency=1, show_secrets=False, password_out=None,
    )
    unlock.run(args)

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["unlock_state"] == "ssh_enabled_via_unlock"
    assert row["ssh_user_hint"] == "root"
    assert row["ssh_password_hint"] == "<redacted>"


def test_run_all_methods_fail_emits_failed_all_methods_proof_scope(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fake_check_port(ip, port, timeout=3.0):
        return port == 80  # only HTTP, never SSH

    async def fake_method_fail(ip, **kwargs):
        return False, "rejected"

    async def fake_bypass_fail(ip, password):
        return False

    monkeypatch.setattr(unlock, "check_port", fake_check_port)
    monkeypatch.setattr(unlock, "enable_ssh_via_config_restore", fake_method_fail)
    monkeypatch.setattr(unlock, "enable_ssh_via_ping", fake_method_fail)
    monkeypatch.setattr(unlock, "enable_ssh_via_hostname", fake_method_fail)
    monkeypatch.setattr(unlock, "_try_pre_july_bypass", fake_bypass_fail)
    monkeypatch.setattr(unlock, "_try_july2019_bypass", fake_bypass_fail)
    monkeypatch.setattr("dcent_toolbox.cli.commands.unlock.asyncio.sleep", _instant_sleep)

    args = argparse.Namespace(
        output_format="json", dry_run=False, method="ping", yes=True, concurrency=1
    )
    unlock.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["unlock_state"] == "failed"
    assert row["proof_scope"] == "unlock_failed_all_methods"
    assert "All 5 bypass methods failed" in row["detail"]


def test_run_csv_mode_emits_csv_with_header_and_data_row(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(unlock, "get_targets", lambda args: miners)

    async def fake_check_port(ip, port, timeout=3.0):
        return True

    monkeypatch.setattr(unlock, "check_port", fake_check_port)

    args = argparse.Namespace(
        output_format="csv", dry_run=False, method="ping", yes=True, concurrency=1
    )
    unlock.run(args)

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["unlock_state"] == "ssh_pre_existing"
    assert row["proof_scope"] == "ssh_already_open"


# ---------------------------------------------------------------------------
# Test helpers
# ---------------------------------------------------------------------------


async def _instant_sleep(seconds: float) -> None:
    return None
