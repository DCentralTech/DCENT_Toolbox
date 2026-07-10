"""Tests for `dcent harden` CLI structured output and proof scope.

Same shape as test_clean_command.py — harden has multiple per-target
actions and reports a per-target proof scope summarizing the multi-action
outcome. Adds harden-specific coverage for the `new_password` field
which automation needs to capture for credential rotation.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import harden
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


class _FakeReport:
    """Mirrors HardenResult's public interface."""

    def __init__(
        self,
        ip: str,
        actions: list[dict],
        firmware: str = "stock",
        new_password: str = "",
        errors: list[str] | None = None,
    ):
        self.ip = ip
        self.firmware = firmware
        self.new_password = new_password
        self.actions = actions
        self.errors = errors or []

    @property
    def success_count(self) -> int:
        return sum(1 for a in self.actions if a.get("success"))

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "firmware": self.firmware,
            "new_password": self.new_password,
            "actions": self.actions,
            "errors": self.errors,
            "summary": {"hardened": self.success_count, "total": len(self.actions)},
        }


def _harden_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        new_password=None,
        no_password_change=False,
        no_firewall=False,
        no_telemetry=False,
        dry_run=False,
        # Write-path tests authorise by default; the confirmation gate
        # (added 2026-05-22) is exercised explicitly with yes=False below.
        yes=True,
        output_format="json",
        # SEC-1 (2026-06-02): secrets are redacted by default; legacy
        # tests that assert cleartext set show_secrets=True explicitly.
        show_secrets=False,
        password_out=None,
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper-level coverage: proof scope and state mapping
# ---------------------------------------------------------------------------


def test_proof_scope_target_modified_when_all_actions_succeed():
    report = _FakeReport("192.168.1.10", actions=[
        {"action": "change_password", "success": True, "detail": ""},
        {"action": "firewall", "success": True, "detail": ""},
    ])
    assert harden._proof_scope_from_report(report) == "target_modified"


def test_proof_scope_target_modified_partial_when_some_actions_fail():
    report = _FakeReport("192.168.1.10", actions=[
        {"action": "change_password", "success": True, "detail": ""},
        {"action": "firewall", "success": False, "detail": "iptables not found"},
    ])
    assert harden._proof_scope_from_report(report) == "target_modified_partial"


def test_proof_scope_target_unmodified_when_no_actions_succeed():
    report = _FakeReport("192.168.1.10", actions=[
        {"action": "change_password", "success": False, "detail": "perm denied"},
    ])
    assert harden._proof_scope_from_report(report) == "target_unmodified"


def test_proof_scope_target_unreachable_when_report_is_none():
    assert harden._proof_scope_from_report(None) == "target_unreachable"


def test_harden_state_mapping_matches_proof_scope_semantics():
    full = _FakeReport("192.168.1.10", actions=[
        {"action": "x", "success": True, "detail": ""},
    ])
    partial = _FakeReport("192.168.1.10", actions=[
        {"action": "x", "success": True, "detail": ""},
        {"action": "y", "success": False, "detail": ""},
    ])
    none_succeeded = _FakeReport("192.168.1.10", actions=[
        {"action": "x", "success": False, "detail": ""},
    ])
    assert harden._harden_state_from_report(full) == "completed"
    assert harden._harden_state_from_report(partial) == "partial"
    assert harden._harden_state_from_report(none_succeeded) == "unmodified"
    assert harden._harden_state_from_report(None) == "failed"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(harden, "get_targets", lambda args: [])

    harden.run(_harden_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(harden, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_harden(*args, **kwargs):
        raise AssertionError("harden_miner must not run during --dry-run")

    monkeypatch.setattr(harden, "detect_firmware", fail_detect)
    monkeypatch.setattr(harden, "harden_miner", fail_harden)

    harden.run(_harden_args(dry_run=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["harden_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["verification_state"] == "not_attempted"
        assert row["actions_total"] >= 3  # default password + telemetry + firewall
        assert row["new_password"] == ""  # never expose plan-only passwords
        assert row["success"] is True
        assert "generate and set random root password" in row["detail"]
        assert "no filesystem changes" in row["detail"]


def test_run_dry_run_with_explicit_new_password_describes_custom_password(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(harden, "get_targets", lambda args: miners)

    harden.run(_harden_args(dry_run=True, new_password="explicit-pw"))

    out = capsys.readouterr().out
    row = json.loads(out)["results"][0]
    assert "set custom root password" in row["detail"]
    # Plan must NOT echo the new password into the row's detail/new_password.
    assert row["new_password"] == ""
    assert "explicit-pw" not in row["detail"]


def test_run_dry_run_with_all_skip_flags_lists_no_actions(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(harden, "get_targets", lambda args: miners)

    harden.run(_harden_args(
        dry_run=True,
        no_password_change=True,
        no_telemetry=True,
        no_firewall=True,
    ))

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["actions_total"] == 0
    assert "no actions selected" in row["detail"]


def test_run_success_full_emits_target_modified_and_captures_new_password(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(
            miner.ip,
            firmware="vnish",
            new_password="GeneratedPw123ABC",
            actions=[
                {"action": "change_password", "success": True, "detail": "set"},
                {"action": "disable_telemetry", "success": True, "detail": "killed"},
                {"action": "firewall", "success": True, "detail": "rules applied"},
            ],
        )

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    # SEC-1: default output redacts the password; --show-secrets opts in.
    harden.run(_harden_args(show_secrets=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["harden_state"] == "completed"
    assert row["proof_scope"] == "target_modified"
    assert row["actions_succeeded"] == 3
    assert row["actions_total"] == 3
    assert row["firmware"] == "vnish"
    # With --show-secrets, automation still gets the new password.
    assert row["new_password"] == "GeneratedPw123ABC"
    # Full report should also be in the envelope.
    assert "report" in row
    assert row["report"]["new_password"] == "GeneratedPw123ABC"


def test_run_success_redacts_new_password_by_default(capsys, monkeypatch):
    """SEC-1: without --show-secrets the new password is redacted in JSON."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(
            miner.ip,
            firmware="vnish",
            new_password="GeneratedPw123ABC",
            actions=[{"action": "change_password", "success": True, "detail": "set"}],
        )

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args())  # show_secrets=False by default

    out = capsys.readouterr().out
    assert "GeneratedPw123ABC" not in out  # cleartext never reaches stdout
    row = json.loads(out)["results"][0]
    assert row["new_password"] == "<redacted>"
    # The embedded report copy is redacted too — no leak path.
    assert row["report"]["new_password"] == "<redacted>"


def test_run_password_out_writes_0600_file_and_redacts_stdout(
    capsys, monkeypatch, tmp_path
):
    """SEC-1: --password-out captures the secret to a 0600 file; stdout redacts."""
    import os
    import stat

    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(
            miner.ip,
            firmware="vnish",
            new_password="FileCapturedPw99",
            actions=[{"action": "change_password", "success": True, "detail": "set"}],
        )

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    out_file = tmp_path / "secrets.txt"
    harden.run(_harden_args(password_out=str(out_file)))

    out = capsys.readouterr().out
    # The cleartext password is NOT in stdout.
    assert "FileCapturedPw99" not in out
    row = json.loads(out)["results"][0]
    assert row["new_password"] == "<redacted>"
    # But it IS in the locked file.
    contents = out_file.read_text()
    assert "FileCapturedPw99" in contents
    assert "192.168.1.10" in contents
    # File is owner-only (0600). On POSIX the mode bits are exact; on
    # Windows os.chmod is advisory, so only assert the owner-read bit there.
    mode = stat.S_IMODE(os.stat(out_file).st_mode)
    if os.name == "posix":
        assert mode == 0o600, oct(mode)


def test_run_partial_emits_target_modified_partial_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(miner.ip, firmware="stock", new_password="abc", actions=[
            {"action": "change_password", "success": True, "detail": "set"},
            {"action": "firewall", "success": False, "detail": "iptables not found"},
        ])

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args(show_secrets=True))

    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["success"] is True  # partial still counts as success
    assert row["harden_state"] == "partial"
    assert row["proof_scope"] == "target_modified_partial"
    assert row["new_password"] == "abc"


def test_run_target_unreachable_emits_failure_row_with_no_password(capsys, monkeypatch):
    """SSH exception during harden must NOT silently drop the target.

    Same regression class as the clean.py fix from the previous wave —
    the original `for r in results if r.data` filter dropped failed
    targets entirely from JSON output.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        raise RuntimeError("HTTP 401 Unauthorized")

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args())

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["harden_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "401" in row["detail"]
    # No new_password leaked when nothing actually ran.
    assert row["new_password"] == ""
    # No 'report' field on a target_unreachable row.
    assert "report" not in row


def test_run_csv_mode_emits_csv_with_new_password_column(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(miner.ip, firmware="braiinsos", new_password="csvPw456", actions=[
            {"action": "change_password", "success": True, "detail": "set"},
        ])

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args(output_format="csv", show_secrets=True))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["harden_state"] == "completed"
    assert row["proof_scope"] == "target_modified"
    assert row["new_password"] == "csvPw456"
    assert row["firmware"] == "braiinsos"


def test_run_csv_mode_redacts_new_password_by_default(capsys, monkeypatch):
    """SEC-1: CSV --csv consumers get a redacted column by default."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(miner.ip, firmware="braiinsos", new_password="csvPw456", actions=[
            {"action": "change_password", "success": True, "detail": "set"},
        ])

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args(output_format="csv"))

    out = capsys.readouterr().out
    assert "csvPw456" not in out
    row = list(csv.DictReader(io.StringIO(out)))[0]
    assert row["new_password"] == "<redacted>"


def test_run_table_mode_keeps_legacy_panel_output(capsys, monkeypatch):
    """Table mode preserves the rich Panel + Table layout for humans."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(miner.ip, firmware="stock", new_password="HumanReadable99", actions=[
            {"action": "change_password", "success": True, "detail": "set"},
        ])

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args(output_format="table", show_secrets=True))

    out = capsys.readouterr().out
    assert "Security Hardening" in out
    assert "192.168.1.10" in out
    # Table output surfaces the new password to the human only with
    # --show-secrets (SEC-1).
    assert "HumanReadable99" in out
    # Table output now also includes the proof scope summary.
    assert "target_modified" in out


def test_run_table_mode_redacts_password_by_default(capsys, monkeypatch):
    """SEC-1: table mode hides the new password unless --show-secrets."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(harden, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_harden(miner, **kwargs):
        return _FakeReport(miner.ip, firmware="stock", new_password="HumanReadable99", actions=[
            {"action": "change_password", "success": True, "detail": "set"},
        ])

    monkeypatch.setattr(harden, "detect_firmware", fake_detect)
    monkeypatch.setattr(harden, "harden_miner", fake_harden)

    harden.run(_harden_args(output_format="table"))

    out = capsys.readouterr().out
    assert "HumanReadable99" not in out
    assert "<redacted>" in out
    # The hint points the operator at the opt-in paths.
    assert "--show-secrets" in out or "--password-out" in out


# ── confirmation-gate regression pins (2026-05-22) ──────────────────────────
# `harden` rotates the root password + applies firewall/telemetry changes.
# Without --yes a JSON/CSV caller must get `confirmation_required` and NO
# write, mirroring the canonical flash/install gate.

def test_run_without_yes_json_emits_confirmation_required_no_write(
    capsys, monkeypatch
):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(harden, "get_targets", lambda args: miners)

    async def fail_harden(*args, **kwargs):
        raise AssertionError("harden_miner must not run without --yes")

    monkeypatch.setattr(harden, "harden_miner", fail_harden)

    harden.run(_harden_args(yes=False, output_format="json"))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["harden_state"] == "confirmation_required"
    assert row["proof_scope"] == "confirmation_required"
    assert row["proof_ladder_state"] == "confirmation_required"
    assert row["new_password"] == ""


def test_run_without_yes_csv_emits_confirmation_required_no_write(
    capsys, monkeypatch
):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(harden, "get_targets", lambda args: miners)

    async def fail_harden(*args, **kwargs):
        raise AssertionError("harden_miner must not run without --yes")

    monkeypatch.setattr(harden, "harden_miner", fail_harden)

    harden.run(_harden_args(yes=False, output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    assert parsed[0]["harden_state"] == "confirmation_required"
