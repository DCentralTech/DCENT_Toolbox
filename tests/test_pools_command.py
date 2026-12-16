"""Tests for `dcent pools` CLI structured output and confirmation gate.

Same shape as the loop-5/6/7 fixes for reboot/execute/unlock:
- helper-level proof scope mapping for both `pools get` and `pools set`,
- empty-target envelope handling,
- pools get JSON includes the structured pools list,
- pools set: dry-run no-contact guarantee, no-blocking-input regression in
  JSON mode, success/failure paths with honest proof scope, table-mode
  legacy preservation.

Honest contract for `pools set`: backend.set_pools returning True is
`config_write_acknowledged` — NOT proof that the miner is actively mining
against the new pools. That verification is deliberately outside scope.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import pools
from dcent_toolbox.core.batch import BatchResult
from dcent_toolbox.core.miner import Miner, PoolConfig


# ---------------------------------------------------------------------------
# pools get helper coverage
# ---------------------------------------------------------------------------


def test_pools_get_row_success_uses_target_observed_proof_scope():
    miner = Miner(ip="192.168.1.10")
    pool_list = [
        PoolConfig(url="stratum+tcp://pool.example:3333", worker="bc1q.x", password="x"),
        PoolConfig(url="stratum+tcp://backup.example:3333", worker="bc1q.y", password="x"),
    ]
    result = BatchResult(miner=miner, success=True, data=pool_list)

    row = pools._pools_get_row(result)

    assert row["success"] is True
    assert row["pool_count"] == 2
    assert row["primary_url"] == "stratum+tcp://pool.example:3333"
    assert row["primary_worker"] == "bc1q.x"
    assert row["proof_scope"] == "target_observed"
    assert row["detail"] == "2 pool(s) read"


def test_pools_get_row_failure_uses_target_unreachable_proof_scope():
    miner = Miner(ip="192.168.1.99")
    result = BatchResult(miner=miner, success=False, error="HTTP not reachable")

    row = pools._pools_get_row(result)

    assert row["success"] is False
    assert row["pool_count"] == 0
    assert row["primary_url"] == ""
    assert row["primary_worker"] == ""
    assert row["proof_scope"] == "target_unreachable"
    assert "HTTP not reachable" in row["detail"]


def test_print_pools_get_emits_unified_json_envelope_with_pools_list(capsys):
    miner = Miner(ip="192.168.1.10")
    pool_list = [
        PoolConfig(url="stratum+tcp://pool.example:3333", worker="bc1q.x", password="x"),
    ]
    result = BatchResult(miner=miner, success=True, data=pool_list)

    pools._print_pools_get(pools.Console(), [result], fmt="json")

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "results" in payload
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["ip"] == "192.168.1.10"
    assert row["proof_scope"] == "target_observed"
    # JSON mode includes the full pools list (not just the count).
    assert row["pools"] == [pool_list[0].to_dict()]


def test_run_get_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(pools, "get_targets", lambda args: [])
    args = argparse.Namespace(
        output_format="json", pools_action="get", targets=[],
    )

    pools.run(args)

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_get_plan_does_not_contact_miners(capsys, monkeypatch):
    from dcent_toolbox.core.miner import Miner

    def _fail_detect(*_a, **_k):
        raise AssertionError("detect_firmware must not run on pools get --plan")

    monkeypatch.setattr(pools, "get_targets", lambda args: [Miner(ip="203.0.113.20")])
    monkeypatch.setattr(pools, "detect_firmware", _fail_detect)
    args = argparse.Namespace(
        output_format="json",
        pools_action="get",
        targets=["203.0.113.20"],
        dry_run=True,
    )
    pools.run(args)
    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["proof_scope"] == "not_target_contacted"
    assert row["pools_state"] == "dry_run_ready"
    assert row["pools"] == []


# ---------------------------------------------------------------------------
# pools set helper coverage
# ---------------------------------------------------------------------------


def test_pools_set_row_config_written_uses_acknowledged_proof_scope():
    row = pools._pools_set_row(
        ip="192.168.1.10",
        success=True,
        pools_state=pools.POOLS_SET_STATE_CONFIG_WRITTEN,
        proof_scope=pools.POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED,
        confirmation_state=pools.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        primary_url="stratum+tcp://pool.example:3333",
        primary_worker="bc1q.x",
        detail="Pools updated. Backend acknowledged.",
    )

    assert row["pools_state"] == "config_written"
    assert row["proof_ladder_state"] == "config_written"
    assert row["proof_scope"] == "config_write_acknowledged"
    assert row["verification_state"] == "not_attempted"
    assert row["primary_url"] == "stratum+tcp://pool.example:3333"


def test_pools_set_row_failure_distinguishes_unreachable_from_write_failed():
    write_failed = pools._pools_set_row(
        ip="192.168.1.10",
        success=False,
        pools_state=pools.POOLS_SET_STATE_FAILED,
        proof_scope=pools.POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED,
        confirmation_state=pools.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        primary_url="stratum+tcp://pool.example:3333",
        primary_worker="bc1q.x",
        detail="backend rejected write",
    )
    target_unreachable = pools._pools_set_row(
        ip="192.168.1.11",
        success=False,
        pools_state=pools.POOLS_SET_STATE_FAILED,
        proof_scope=pools.POOLS_SET_PROOF_SCOPE_TARGET_UNREACHABLE,
        confirmation_state=pools.CONFIRMATION_STATE_ACKNOWLEDGED_YES,
        primary_url="stratum+tcp://pool.example:3333",
        primary_worker="bc1q.x",
        detail="HTTP not reachable",
    )

    assert write_failed["proof_scope"] == "config_write_failed"
    assert target_unreachable["proof_scope"] == "target_unreachable"


# ---------------------------------------------------------------------------
# pools set run() coverage
# ---------------------------------------------------------------------------


def _set_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        output_format="json",
        pools_action="set",
        url="stratum+tcp://pool.example:3333",
        worker="bc1q.x",
        pool_pass="x",
        url2=None,
        worker2=None,
        dry_run=False,
        yes=False,
        targets=[],
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def test_run_set_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(pools, "get_targets", lambda args: [])

    pools.run(_set_args(yes=True))

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_set_dry_run_emits_dry_run_ready_rows_without_contacting_targets(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(pools, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(pools, "detect_firmware", fail_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: pytest.fail("backend selection during dry-run"))

    pools.run(_set_args(dry_run=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["pools_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["confirmation_state"] == "not_required_dry_run"
        assert row["verification_state"] == "not_attempted"
        assert row["primary_url"] == "stratum+tcp://pool.example:3333"
        assert row["primary_worker"] == "bc1q.x"


def test_run_set_dry_run_includes_backup_pool_in_count(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(pools, "get_targets", lambda args: miners)

    pools.run(_set_args(
        dry_run=True,
        url2="stratum+tcp://backup.example:3333",
        worker2="bc1q.y",
    ))

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert "would write 2 pool(s)" in row["detail"]


def test_run_set_missing_yes_in_json_mode_does_not_block_on_input(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(pools, "get_targets", lambda args: miners)

    def fail_input(*args, **kwargs):
        raise AssertionError("input() must not block in structured output modes")

    monkeypatch.setattr("builtins.input", fail_input)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run before confirmation")

    monkeypatch.setattr(pools, "detect_firmware", fail_detect)

    pools.run(_set_args(yes=False))

    out = capsys.readouterr().out
    payload = json.loads(out)
    row = payload["results"][0]
    assert row["pools_state"] == "confirmation_required"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["confirmation_state"] == "required"
    assert row["success"] is False
    assert "--yes" in row["detail"]


def test_run_set_success_path_emits_config_written_with_acknowledged_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(pools, "get_targets", lambda args: [miner])

    detect_calls: list[str] = []

    async def fake_detect(miner, password=None):
        detect_calls.append(miner.ip)

    class _FakeBackend:
        async def set_pools(self, miner, pool_list):
            assert pool_list[0].url == "stratum+tcp://pool.example:3333"
            return True

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _FakeBackend())

    pools.run(_set_args(yes=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert detect_calls == ["192.168.1.10"]
    row = payload["results"][0]
    assert row["success"] is True
    assert row["pools_state"] == "config_written"
    assert row["proof_scope"] == "config_write_acknowledged"
    assert row["confirmation_state"] == "acknowledged_yes"
    # Honest detail — backend acknowledged the write, active mining is unproven.
    assert "Backend acknowledged" in row["detail"]
    assert "follow-up verification" in row["detail"]


def test_run_set_failure_path_distinguishes_unreachable_from_write_failed(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(pools, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        return None

    class _FailBackend:
        def __init__(self, mode: str):
            self.mode = mode

        async def set_pools(self, miner, pool_list):
            if self.mode == "raise":
                raise RuntimeError("HTTP not reachable")
            return False

    def get_backend(miner):
        return _FailBackend("raise" if miner.ip == "192.168.1.10" else "false")

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", get_backend)

    pools.run(_set_args(yes=True))

    out = capsys.readouterr().out
    payload = json.loads(out)
    by_ip = {row["ip"]: row for row in payload["results"]}

    unreachable = by_ip["192.168.1.10"]
    assert unreachable["success"] is False
    assert unreachable["proof_scope"] == "target_unreachable"
    assert "HTTP not reachable" in unreachable["detail"]

    write_failed = by_ip["192.168.1.11"]
    assert write_failed["success"] is False
    assert write_failed["proof_scope"] == "config_write_failed"


def test_run_set_csv_mode_emits_csv_with_header_and_data_row(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(pools, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _OkBackend:
        async def set_pools(self, miner, pool_list):
            return True

    monkeypatch.setattr(pools, "detect_firmware", fake_detect)
    monkeypatch.setattr(pools, "get_backend", lambda miner: _OkBackend())

    pools.run(_set_args(output_format="csv", yes=True))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["pools_state"] == "config_written"
    assert row["proof_scope"] == "config_write_acknowledged"
    assert row["primary_url"] == "stratum+tcp://pool.example:3333"


def test_run_set_table_mode_keeps_legacy_console_input(capsys, monkeypatch):
    """Table mode must still call input() — preserve legacy interactive flow."""
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(pools, "get_targets", lambda args: [miner])

    captured: list[str] = []

    def fake_input(prompt=""):
        captured.append(prompt)
        return "n"

    monkeypatch.setattr("builtins.input", fake_input)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("declined confirmation must abort before detect_firmware")

    monkeypatch.setattr(pools, "detect_firmware", fail_detect)

    pools.run(_set_args(output_format="table", yes=False))

    assert captured  # input() WAS called
    out = capsys.readouterr().out
    assert "Cancelled" in out
