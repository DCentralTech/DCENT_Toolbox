"""Tests for `dcent clean` CLI structured output and proof scope.

Same shape as the loop-5..9 fixes for reboot/execute/unlock/pools/fleet.
clean differs from those commands in that it has multiple per-target
actions (remove backdoor, kill phone-home, clear blacklist, block devfee,
set password) and reports a per-action status. The CLI must surface a
honest per-target proof scope summarizing those:

- target_modified — every cleanup action succeeded.
- target_modified_partial — at least one succeeded; at least one failed.
- target_unmodified — every action that ran failed.
- target_unreachable — clean did not complete at all (exception in op).
- not_target_contacted — `--dry-run/--plan` only.

verification_state is always not_attempted: clean does not verify
post-reboot persistence (ramdisk firmware reverts on reboot).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import clean
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner


# ---------------------------------------------------------------------------
# Helpers used by tests
# ---------------------------------------------------------------------------


class _FakeReport:
    """Minimal CleanResult-shaped object for unit tests.

    Mirrors `dcent_toolbox.exploits.vnish_cleaner.CleanResult`'s public
    interface (ip, actions, errors, success_count, total_count, to_dict)
    so we can drive the CLI without invoking the real cleaner.
    """

    def __init__(self, ip: str, actions: list[dict], errors: list[str] | None = None):
        self.ip = ip
        self.actions = actions
        self.errors = errors or []

    @property
    def success_count(self) -> int:
        return sum(1 for a in self.actions if a.get("success"))

    @property
    def total_count(self) -> int:
        return len(self.actions)

    def to_dict(self) -> dict:
        return {
            "ip": self.ip,
            "actions": self.actions,
            "errors": self.errors,
            "summary": {"cleaned": self.success_count, "total": self.total_count},
        }


def _clean_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        no_backdoor=False,
        no_phone_home=False,
        no_blacklist=False,
        no_devfee=False,
        set_password=None,
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper-level coverage: proof scope mapping
# ---------------------------------------------------------------------------


def test_proof_scope_target_modified_when_all_actions_succeed():
    report = _FakeReport("192.168.1.10", actions=[
        {"action": "remove_backdoor", "success": True, "detail": "removed"},
        {"action": "kill_phone_home", "success": True, "detail": "killed"},
    ])
    assert clean._proof_scope_from_report(report) == "target_modified"


def test_proof_scope_target_modified_partial_when_some_actions_fail():
    report = _FakeReport("192.168.1.10", actions=[
        {"action": "remove_backdoor", "success": True, "detail": "removed"},
        {"action": "kill_phone_home", "success": False, "detail": "not found"},
    ])
    assert clean._proof_scope_from_report(report) == "target_modified_partial"


def test_proof_scope_target_unmodified_when_no_actions_succeed():
    report = _FakeReport("192.168.1.10", actions=[
        {"action": "remove_backdoor", "success": False, "detail": "permission denied"},
        {"action": "kill_phone_home", "success": False, "detail": "permission denied"},
    ])
    # Zero successes — even though we tried to modify, nothing actually changed.
    assert clean._proof_scope_from_report(report) == "target_unmodified"


def test_proof_scope_target_unreachable_when_report_is_none():
    assert clean._proof_scope_from_report(None) == "target_unreachable"


def test_proof_scope_target_unmodified_when_report_has_no_actions():
    report = _FakeReport("192.168.1.10", actions=[])
    assert clean._proof_scope_from_report(report) == "target_unmodified"


def test_clean_state_mapping_matches_proof_scope_semantics():
    full = _FakeReport("192.168.1.10", actions=[
        {"action": "x", "success": True, "detail": ""},
    ])
    partial = _FakeReport("192.168.1.10", actions=[
        {"action": "x", "success": True, "detail": ""},
        {"action": "y", "success": False, "detail": ""},
    ])
    none = _FakeReport("192.168.1.10", actions=[
        {"action": "x", "success": False, "detail": ""},
    ])
    assert clean._clean_state_from_report(full) == "completed"
    assert clean._clean_state_from_report(partial) == "partial"
    assert clean._clean_state_from_report(none) == "unmodified"
    assert clean._clean_state_from_report(None) == "failed"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(clean, "get_targets", lambda args: [])

    clean.run(_clean_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(clean, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    async def fail_clean(*args, **kwargs):
        raise AssertionError("clean_miner must not run during --dry-run")

    monkeypatch.setattr(clean, "detect_firmware", fail_detect)
    monkeypatch.setattr(clean, "clean_miner", fail_clean)

    clean.run(_clean_args(dry_run=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["clean_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["verification_state"] == "not_attempted"
        assert row["actions_total"] >= 4  # all four default actions
        assert row["success"] is True
        assert "remove SSH backdoor" in row["detail"]
        assert "no filesystem changes" in row["detail"]


def test_run_dry_run_with_all_skip_flags_lists_no_actions(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(clean, "get_targets", lambda args: miners)

    clean.run(_clean_args(
        dry_run=True,
        no_backdoor=True,
        no_phone_home=True,
        no_blacklist=True,
        no_devfee=True,
    ))

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["actions_total"] == 0
    assert "no actions selected" in row["detail"]


def test_run_success_full_emits_target_modified_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(clean, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_clean(miner, **kwargs):
        return _FakeReport(miner.ip, actions=[
            {"action": "remove_backdoor", "success": True, "detail": "key removed"},
            {"action": "kill_phone_home", "success": True, "detail": "killed"},
            {"action": "clear_blacklist", "success": True, "detail": "cleared"},
            {"action": "block_devfee", "success": True, "detail": "iptables rule added"},
        ])

    monkeypatch.setattr(clean, "detect_firmware", fake_detect)
    monkeypatch.setattr(clean, "clean_miner", fake_clean)

    clean.run(_clean_args())

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["clean_state"] == "completed"
    assert row["proof_scope"] == "target_modified"
    assert row["actions_succeeded"] == 4
    assert row["actions_total"] == 4
    # JSON envelope also includes the full report under each row.
    assert "report" in row
    assert row["report"]["summary"] == {"cleaned": 4, "total": 4}


def test_run_success_partial_emits_target_modified_partial_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(clean, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_clean(miner, **kwargs):
        return _FakeReport(miner.ip, actions=[
            {"action": "remove_backdoor", "success": True, "detail": "key removed"},
            {"action": "kill_phone_home", "success": False, "detail": "process not found"},
        ])

    monkeypatch.setattr(clean, "detect_firmware", fake_detect)
    monkeypatch.setattr(clean, "clean_miner", fake_clean)

    clean.run(_clean_args())

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is True  # partial is still success
    assert row["clean_state"] == "partial"
    assert row["proof_scope"] == "target_modified_partial"
    assert row["actions_succeeded"] == 1
    assert row["actions_total"] == 2


def test_run_all_actions_failed_emits_target_unmodified_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(clean, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_clean(miner, **kwargs):
        return _FakeReport(miner.ip, actions=[
            {"action": "remove_backdoor", "success": False, "detail": "permission denied"},
            {"action": "kill_phone_home", "success": False, "detail": "permission denied"},
        ])

    monkeypatch.setattr(clean, "detect_firmware", fake_detect)
    monkeypatch.setattr(clean, "clean_miner", fake_clean)

    clean.run(_clean_args())

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["clean_state"] == "unmodified"
    assert row["proof_scope"] == "target_unmodified"
    assert row["actions_succeeded"] == 0


def test_run_target_unreachable_emits_target_unreachable_proof_scope(capsys, monkeypatch):
    """When clean_miner raises an exception, the row reports target_unreachable.

    Before this rewrite, the JSON output would silently drop the failed
    target (the old `for r in results if r.data` filter), giving
    automation no signal at all.
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(clean, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_clean(miner, **kwargs):
        raise RuntimeError("HTTP 401 Unauthorized")

    monkeypatch.setattr(clean, "detect_firmware", fake_detect)
    monkeypatch.setattr(clean, "clean_miner", fake_clean)

    clean.run(_clean_args())

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["clean_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "401" in row["detail"]
    # No 'report' field for a failed target — there was no CleanResult.
    assert "report" not in row


def test_run_csv_mode_emits_csv_with_header_and_data_row(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(clean, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_clean(miner, **kwargs):
        return _FakeReport(miner.ip, actions=[
            {"action": "remove_backdoor", "success": True, "detail": "removed"},
        ])

    monkeypatch.setattr(clean, "detect_firmware", fake_detect)
    monkeypatch.setattr(clean, "clean_miner", fake_clean)

    clean.run(_clean_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["clean_state"] == "completed"
    assert row["proof_scope"] == "target_modified"
    assert row["actions_succeeded"] == "1"
    assert row["actions_total"] == "1"


def test_run_table_mode_keeps_legacy_panel_output(capsys, monkeypatch):
    """Table mode must still emit the existing rich Panel + Table for humans."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(clean, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    async def fake_clean(miner, **kwargs):
        return _FakeReport(miner.ip, actions=[
            {"action": "remove_backdoor", "success": True, "detail": "removed"},
        ])

    monkeypatch.setattr(clean, "detect_firmware", fake_detect)
    monkeypatch.setattr(clean, "clean_miner", fake_clean)

    clean.run(_clean_args(output_format="table"))

    out = capsys.readouterr().out
    assert "VNish Cleaner" in out
    assert "192.168.1.10" in out
    # Table output now also surfaces the proof scope summary.
    assert "target_modified" in out
