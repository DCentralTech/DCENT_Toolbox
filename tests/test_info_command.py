"""Tests for `dcent info` CLI structured output and proof scope.

Read-only fleet status. Honest distinctions:
- target_observed_info_collected — backend returned info AND status AND
  pools without raising.
- target_unreachable — at least one backend call raised.
- not_target_contacted — `--dry-run`.

The previous JSON output emitted a bare array of `m.to_dict()` for every
miner regardless of success/failure, with no `success` field — automation
could not distinguish "got info" from "info failed". The fix wraps the
result list in a `{"results": [...]}` envelope and only attaches the full
`miner` payload when info was actually collected (so partial / stale data
doesn't get surfaced under `miner.*` for failed reads).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import info
from dcent_toolbox.core.miner import Miner


def _info_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        targets=["192.168.1.10"],
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# Helper coverage
# ---------------------------------------------------------------------------


def test_info_row_collected_uses_info_collected_proof_scope():
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    row = info._info_row(
        miner=miner,
        success=True,
        info_state=info.INFO_STATE_COLLECTED,
        proof_scope=info.INFO_PROOF_TARGET_OBSERVED_INFO_COLLECTED,
        detail="Read backend info.",
    )
    assert row["info_state"] == "info_collected"
    assert row["proof_ladder_state"] == "info_collected"
    assert row["proof_scope"] == "target_observed_info_collected"
    assert row["model"] == "Antminer S19"


def test_info_row_failed_uses_target_unreachable_proof_scope():
    miner = Miner(ip="192.168.1.99")
    row = info._info_row(
        miner=miner,
        success=False,
        info_state=info.INFO_STATE_FAILED,
        proof_scope=info.INFO_PROOF_TARGET_UNREACHABLE,
        detail="HTTP not reachable",
    )
    assert row["success"] is False
    assert row["info_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"


# ---------------------------------------------------------------------------
# run() coverage
# ---------------------------------------------------------------------------


def test_run_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(info, "get_targets", lambda args: [])

    info.run(_info_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_dry_run_emits_dry_run_ready_rows_without_contacting_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    monkeypatch.setattr(info, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(info, "detect_firmware", fail_detect)
    monkeypatch.setattr(info, "get_backend", lambda miner: pytest.fail("no backend during dry-run"))

    info.run(_info_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    assert {row["ip"] for row in payload["results"]} == {"192.168.1.10", "192.168.1.11"}
    for row in payload["results"]:
        assert row["info_state"] == "dry_run_ready"
        assert row["proof_scope"] == "not_target_contacted"
        assert row["success"] is True
        # Caveat that hashrate/temps are stateful.
        assert "stateful" in row["detail"]
        # Dry-run row must NOT carry a `miner` payload — nothing was read.
        assert "miner" not in row


def test_run_info_collected_emits_target_observed_info_collected_with_full_miner(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    monkeypatch.setattr(info, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def get_info(self, miner):
            miner.firmware_version = "BraiinsOS 22.08.1"
            miner.hostname = "antminer-1"

        async def get_status(self, miner):
            return None

        async def get_pools(self, miner):
            return []

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _FakeBackend())

    info.run(_info_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["info_state"] == "info_collected"
    assert row["proof_scope"] == "target_observed_info_collected"
    assert row["model"] == "Antminer S19"
    assert row["firmware_version"] == "BraiinsOS 22.08.1"
    assert row["hostname"] == "antminer-1"
    assert "stateful" in row["detail"]
    # Full miner payload attached when info_state == info_collected.
    assert "miner" in row
    assert row["miner"]["ip"] == "192.168.1.10"


def test_run_target_unreachable_emits_failure_row_without_partial_miner_payload(capsys, monkeypatch):
    """Failed reads must NOT surface partial / stale miner data under
    `miner.*` in the JSON envelope. Before this fix, the bare-array JSON
    output included `m.to_dict()` for every result regardless of success
    — automation reading `pools` / `status` could not tell whether the
    empty values were real or just unread.
    """
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    monkeypatch.setattr(info, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _RaisingBackend:
        async def get_info(self, miner):
            raise RuntimeError("HTTP 401 Unauthorized")

        async def get_status(self, miner):
            raise AssertionError("get_status must not run after get_info raised")

        async def get_pools(self, miner):
            raise AssertionError("get_pools must not run after get_info raised")

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _RaisingBackend())

    info.run(_info_args())

    payload = json.loads(capsys.readouterr().out)
    assert len(payload["results"]) == 1
    row = payload["results"][0]
    assert row["success"] is False
    assert row["info_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "401" in row["detail"]
    # Top-level fields still present (helpful for triage) — but NOT the
    # full miner payload, because reads failed mid-flight.
    assert row["model"] == "Antminer S19"
    assert "miner" not in row


def test_run_csv_mode_emits_csv_with_proof_scope_column(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    monkeypatch.setattr(info, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def get_info(self, miner):
            miner.firmware_version = "BraiinsOS 22.08.1"

        async def get_status(self, miner):
            return None

        async def get_pools(self, miner):
            return []

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _FakeBackend())

    info.run(_info_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["ip"] == "192.168.1.10"
    assert row["info_state"] == "info_collected"
    assert row["proof_scope"] == "target_observed_info_collected"
    assert row["model"] == "Antminer S19"
    assert row["firmware_version"] == "BraiinsOS 22.08.1"


def test_run_table_mode_keeps_legacy_table_output_for_successful_reads(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    miner.model = "Antminer S19"
    monkeypatch.setattr(info, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def get_info(self, miner):
            return None

        async def get_status(self, miner):
            return None

        async def get_pools(self, miner):
            return []

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _FakeBackend())

    info.run(_info_args(output_format="table"))

    out = capsys.readouterr().out
    assert "192.168.1.10" in out


def test_run_mixed_results_csv_includes_both_success_and_failure_rows(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10"), Miner(ip="192.168.1.11")]
    miners[0].model = "Antminer S19"
    miners[1].model = "Antminer S21"
    monkeypatch.setattr(info, "get_targets", lambda args: miners)

    async def fake_detect(miner, password=None):
        return None

    class _MixedBackend:
        async def get_info(self, miner):
            if miner.ip == "192.168.1.11":
                raise RuntimeError("conn refused")

        async def get_status(self, miner):
            return None

        async def get_pools(self, miner):
            return []

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: _MixedBackend())

    info.run(_info_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 2
    by_ip = {row["ip"]: row for row in parsed}
    assert by_ip["192.168.1.10"]["info_state"] == "info_collected"
    assert by_ip["192.168.1.10"]["proof_scope"] == "target_observed_info_collected"
    assert by_ip["192.168.1.11"]["info_state"] == "failed"
    assert by_ip["192.168.1.11"]["proof_scope"] == "target_unreachable"
    assert "conn refused" in by_ip["192.168.1.11"]["detail"]
