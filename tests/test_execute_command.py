"""Tests for `dcent execute` CLI structured output and confirmation gate.

Mirrors the patterns established for `dcent reboot` (loop 5):
- helper-level proof scope mapping (payload_upload_accepted / failed /
  target_unreachable, with verification_state always not_attempted),
- empty-target envelope handling,
- script-not-found top-level error in structured form,
- dry-run no-contact guarantee,
- no-blocking-input regression in JSON mode (the legacy `input("Continue?
  [y/N]")` would hang automation),
- success/failure rows.

The honest contract for `dcent execute`: web upload accepted is NOT proof
that the script ran. Verification of script execution is outside scope.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import execute
from dcent_toolbox.core.miner import Miner


# ---------------------------------------------------------------------------
# Helper-level coverage
# ---------------------------------------------------------------------------


def test_execute_row_payload_uploaded_uses_upload_accepted_proof_scope():
    row = execute._execute_row(
        ip="192.168.1.10",
        success=True,
        execute_state=execute.EXECUTE_STATE_PAYLOAD_UPLOADED,
        proof_scope=execute.PROOF_SCOPE_PAYLOAD_UPLOAD_ACCEPTED,
        confirmation_state=execute.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        script="hello.sh",
        detail="Payload uploaded. Web upload accepted; script execution and side effects require follow-up verification.",
    )

    assert row["success"] is True
    assert row["execute_state"] == "payload_uploaded"
    assert row["proof_ladder_state"] == "payload_uploaded"
    assert row["proof_scope"] == "payload_upload_accepted"
    # Always not_attempted — this command never probes script execution.
    assert row["verification_state"] == "not_attempted"
    assert row["script"] == "hello.sh"
    assert "follow-up verification" in row["detail"]


def test_execute_row_failure_uses_failed_proof_scope():
    row = execute._execute_row(
        ip="192.168.1.11",
        success=False,
        execute_state=execute.EXECUTE_STATE_FAILED,
        proof_scope=execute.PROOF_SCOPE_PAYLOAD_UPLOAD_FAILED,
        confirmation_state=execute.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        script="hello.sh",
        detail="HTTP 401",
    )

    assert row["success"] is False
    assert row["execute_state"] == "failed"
    assert row["proof_scope"] == "payload_upload_failed"


# ---------------------------------------------------------------------------
# run() coverage — automation contract surface
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch, tmp_path):
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    monkeypatch.setattr(execute, "get_targets", lambda args: [])
    args = argparse.Namespace(output_format="json", dry_run=False, script=str(script))

    execute.run(args)

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_missing_script_emits_structured_error_in_json_mode(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(execute, "get_targets", lambda args: [miner])
    args = argparse.Namespace(output_format="json", dry_run=False, script="/nonexistent.sh")

    execute.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["execute_state"] == "failed"
    assert "Script not found" in row["detail"]


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_targets(capsys, monkeypatch, tmp_path):
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(execute, "get_targets", lambda args: miners)

    async def fail_check_port(*args, **kwargs):
        raise AssertionError("check_port must not run during --dry-run")

    monkeypatch.setattr(execute, "check_port", fail_check_port)

    async def fail_upload(*args, **kwargs):
        raise AssertionError("web_upload_bytes must not run during --dry-run")

    monkeypatch.setattr(execute, "web_upload_bytes", fail_upload)

    args = argparse.Namespace(output_format="json", dry_run=False, script=str(script))
    args.dry_run = True

    execute.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["execute_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["confirmation_state"] == "not_required_dry_run"
        assert row["verification_state"] == "not_attempted"
        assert row["script"] == "hello.sh"
        assert row["success"] is True


def test_run_missing_yes_in_json_mode_does_not_block_on_input(capsys, monkeypatch, tmp_path):
    """Identical class of regression to `dcent reboot` — JSON/CSV mode must
    emit confirmation_required and return rather than calling blocking
    `input()`. Automation pipelines using `--output-format json` would
    otherwise hang waiting for stdin.
    """
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(execute, "get_targets", lambda args: miners)

    def fail_input(*args, **kwargs):
        raise AssertionError("input() must not block in structured output modes")

    monkeypatch.setattr("builtins.input", fail_input)

    async def fail_upload(*args, **kwargs):
        raise AssertionError("web_upload_bytes must not run before confirmation")

    monkeypatch.setattr(execute, "web_upload_bytes", fail_upload)

    args = argparse.Namespace(
        output_format="json", dry_run=False, yes=False, script=str(script)
    )
    execute.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["execute_state"] == "confirmation_required"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["confirmation_state"] == "required"
    assert row["success"] is False
    assert "--yes" in row["detail"]
    assert "arbitrary code" in row["detail"]


def test_run_success_path_emits_payload_uploaded_rows(capsys, monkeypatch, tmp_path):
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(execute, "get_targets", lambda args: miners)

    async def fake_check_port(ip, port, timeout=3.0):
        return True

    upload_calls: list[str] = []

    async def fake_upload(ip, data, name, password=None, timeout=60.0):
        upload_calls.append(ip)
        return True, "Upload accepted"

    monkeypatch.setattr(execute, "check_port", fake_check_port)
    monkeypatch.setattr(execute, "web_upload_bytes", fake_upload)

    args = argparse.Namespace(
        output_format="json", dry_run=False, yes=True, script=str(script), concurrency=1
    )
    execute.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert upload_calls == ["192.168.1.10"]
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is True
    assert row["execute_state"] == "payload_uploaded"
    assert row["proof_scope"] == "payload_upload_accepted"
    assert row["confirmation_state"] == "acknowledged_yes"
    # Honest detail — "Web upload accepted" not "script executed".
    assert "Web upload accepted" in row["detail"]
    assert "follow-up verification" in row["detail"]


def test_run_failure_paths_distinguish_unreachable_from_upload_failure(capsys, monkeypatch, tmp_path):
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    miners = [
        Miner(ip="192.168.1.10"),  # unreachable
        Miner(ip="192.168.1.11"),  # reachable but upload fails
    ]
    monkeypatch.setattr(execute, "get_targets", lambda args: miners)

    async def fake_check_port(ip, port, timeout=3.0):
        return ip != "192.168.1.10"

    async def fake_upload(ip, data, name, password=None, timeout=60.0):
        return False, "HTTP 401 Unauthorized"

    monkeypatch.setattr(execute, "check_port", fake_check_port)
    monkeypatch.setattr(execute, "web_upload_bytes", fake_upload)

    args = argparse.Namespace(
        output_format="json", dry_run=False, yes=True, script=str(script), concurrency=2
    )
    execute.run(args)

    out = capsys.readouterr().out
    payload = json.loads(out)
    by_ip = {row["ip"]: row for row in payload["results"]}

    unreachable = by_ip["192.168.1.10"]
    assert unreachable["success"] is False
    assert unreachable["execute_state"] == "failed"
    assert unreachable["proof_scope"] == "target_unreachable"

    upload_failed = by_ip["192.168.1.11"]
    assert upload_failed["success"] is False
    assert upload_failed["execute_state"] == "failed"
    assert upload_failed["proof_scope"] == "payload_upload_failed"
    assert "401" in upload_failed["detail"]


def test_run_csv_mode_emits_csv_with_header_and_data_rows(capsys, monkeypatch, tmp_path):
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(execute, "get_targets", lambda args: [miner])

    async def fake_check_port(ip, port, timeout=3.0):
        return True

    async def fake_upload(ip, data, name, password=None, timeout=60.0):
        return True, "Upload accepted"

    monkeypatch.setattr(execute, "check_port", fake_check_port)
    monkeypatch.setattr(execute, "web_upload_bytes", fake_upload)

    args = argparse.Namespace(
        output_format="csv", dry_run=False, yes=True, script=str(script), concurrency=1
    )
    execute.run(args)

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["execute_state"] == "payload_uploaded"
    assert row["proof_scope"] == "payload_upload_accepted"
    assert row["script"] == "hello.sh"
    assert row["confirmation_state"] == "acknowledged_yes"


def test_run_table_mode_keeps_legacy_console_input(capsys, monkeypatch, tmp_path):
    """Table mode must still call input() — preserve legacy behavior for humans."""
    script = tmp_path / "hello.sh"
    script.write_text("#!/bin/sh\necho hi\n")
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(execute, "get_targets", lambda args: [miner])

    captured: list[str] = []

    def fake_input(prompt=""):
        captured.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", fake_input)

    async def fail_upload(*args, **kwargs):
        raise AssertionError("declined confirmation must abort before upload")

    monkeypatch.setattr(execute, "web_upload_bytes", fail_upload)

    args = argparse.Namespace(
        output_format="table", dry_run=False, yes=False, script=str(script)
    )
    execute.run(args)

    assert captured  # input() WAS called
    out = capsys.readouterr().out
    assert "Cancelled" in out
