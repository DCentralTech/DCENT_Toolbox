"""Tests for `dcent config` CLI structured output and proof scope.

Two subcommands. Honest distinctions:

`config get`:
- target_observed_value — backend returned a value.
- target_observed_value_not_found — backend responded but the key is
  not set (DISTINCT from target_unreachable).
- target_unreachable — exception during the read.
- not_target_contacted — `--dry-run`.

`config set`:
- config_write_acknowledged — backend confirmed.
- config_write_failed — backend explicitly rejected.
- config_write_unsupported — backend raised NotImplementedError
  (the key isn't writable on this firmware).
- target_unreachable — exception during the write.
- not_target_contacted — `--dry-run`.

verification_state is always not_attempted for `config set` because
the command never re-reads the key after the write.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import config
from dcent_toolbox.core.miner import Miner


def _get_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        config_action="get",
        targets=["192.168.1.10"],
        key="network.hostname",
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _set_args(**overrides: Any) -> argparse.Namespace:
    base = dict(
        config_action="set",
        targets=["192.168.1.10"],
        key="network.hostname",
        value="antminer-1",
        dry_run=False,
        output_format="json",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


# ---------------------------------------------------------------------------
# config get
# ---------------------------------------------------------------------------


def test_run_get_no_targets_emits_empty_json_envelope(capsys, monkeypatch):
    monkeypatch.setattr(config, "get_targets", lambda args: [])

    config.run(_get_args())

    out = capsys.readouterr().out
    assert json.loads(out) == {"results": []}


def test_run_get_dry_run_does_not_contact_miners(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(config, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(config, "detect_firmware", fail_detect)
    monkeypatch.setattr(
        config, "get_backend",
        lambda m: pytest.fail("backend must not run during --dry-run"),
    )

    config.run(_get_args(dry_run=True))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["config_get_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["key"] == "network.hostname"
    assert "stateful" in row["detail"]


def test_run_get_value_read_emits_target_observed_value_proof_scope(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def get_config(self, miner, key):
            assert key == "network.hostname"
            return "antminer-living-room"

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["config_get_state"] == "value_read"
    assert row["proof_scope"] == "target_observed_value"
    assert row["key"] == "network.hostname"
    assert row["value"] == "antminer-living-room"


def test_run_get_value_not_found_distinct_from_target_unreachable(capsys, monkeypatch):
    """Backend responded but key=None — key is not set on this miner.
    DISTINCT from `target_unreachable` (which means the read raised).
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def get_config(self, miner, key):
            return None  # key not set

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["config_get_state"] == "value_not_found"
    assert row["proof_scope"] == "target_observed_value_not_found"
    assert row["value"] == ""
    assert "key 'network.hostname' is not set" in row["detail"]


def test_run_get_target_unreachable_emits_target_unreachable(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _RaisingBackend:
        async def get_config(self, miner, key):
            raise RuntimeError("SSH timeout")

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _RaisingBackend())

    config.run(_get_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["config_get_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "SSH timeout" in row["detail"]


def test_run_get_csv_mode(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def get_config(self, miner, key):
            return "value-XYZ"

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_get_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["config_get_state"] == "value_read"
    assert row["proof_scope"] == "target_observed_value"
    assert row["value"] == "value-XYZ"


# ---------------------------------------------------------------------------
# config set
# ---------------------------------------------------------------------------


def test_run_set_dry_run_does_not_write(capsys, monkeypatch):
    miners = [Miner(ip="192.168.1.10")]
    monkeypatch.setattr(config, "get_targets", lambda args: miners)

    async def fail_detect(*args, **kwargs):
        raise AssertionError("detect_firmware must not run during --dry-run")

    monkeypatch.setattr(config, "detect_firmware", fail_detect)

    config.run(_set_args(dry_run=True, key="auth.metricsRequireAuth", value="true"))

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["config_set_state"] == "dry_run_ready"
    assert row["proof_scope"] == "not_target_contacted"
    assert row["key"] == "auth.metricsRequireAuth"
    assert row["requested_value"] == "true"
    # Caveat about service restart.
    assert "service restart" in row["detail"]


def test_run_set_acknowledged_uses_not_attempted_verification(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def set_config(self, miner, key, value):
            assert key == "network.hostname"
            assert value == "antminer-1"
            return True

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_set_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["config_set_state"] == "command_acknowledged"
    assert row["proof_scope"] == "config_write_acknowledged"
    # CRITICAL — automation cannot promote ACK to "value is in effect".
    assert row["verification_state"] == "not_attempted"
    assert "Live value NOT read back" in row["detail"]


def test_run_set_rejected_emits_command_failed(capsys, monkeypatch):
    """Backend returned False (without raising) — the write was
    explicitly rejected. DISTINCT from `command_unsupported` (the
    backend doesn't support that key at all) and `target_unreachable`
    (an exception was raised).
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def set_config(self, miner, key, value):
            return False

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_set_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["config_set_state"] == "command_failed"
    assert row["proof_scope"] == "config_write_failed"
    assert "rejected" in row["detail"]


def test_run_set_unsupported_emits_command_unsupported(capsys, monkeypatch):
    """NotImplementedError means the backend doesn't support writing
    that key. Distinct from a backend that returned False (rejected the
    specific value).
    """
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def set_config(self, miner, key, value):
            raise NotImplementedError(f"backend cannot write {key}")

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_set_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["config_set_state"] == "command_unsupported"
    assert row["proof_scope"] == "config_write_unsupported"
    assert "does not support" in row["detail"]


def test_run_set_target_unreachable_for_other_exceptions(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        raise RuntimeError("conn refused")

    monkeypatch.setattr(config, "detect_firmware", fake_detect)

    config.run(_set_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["config_set_state"] == "failed"
    assert row["proof_scope"] == "target_unreachable"
    assert "conn refused" in row["detail"]


def test_run_set_csv_mode(capsys, monkeypatch):
    miner = Miner(ip="192.168.1.10")
    monkeypatch.setattr(config, "get_targets", lambda args: [miner])

    async def fake_detect(miner, password=None):
        return None

    class _FakeBackend:
        async def set_config(self, miner, key, value):
            return True

    monkeypatch.setattr(config, "detect_firmware", fake_detect)
    monkeypatch.setattr(config, "get_backend", lambda m: _FakeBackend())

    config.run(_set_args(output_format="csv"))

    out = capsys.readouterr().out
    parsed = list(csv.DictReader(io.StringIO(out)))
    assert len(parsed) == 1
    row = parsed[0]
    assert row["config_set_state"] == "command_acknowledged"
    assert row["proof_scope"] == "config_write_acknowledged"
    assert row["verification_state"] == "not_attempted"
    assert row["key"] == "network.hostname"
    assert row["requested_value"] == "antminer-1"
