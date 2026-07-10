"""Tests for the dcentrald [autotune.power_target] config writer.

Supremacy S4-03. All offline — `apply_power_target` is exercised with
the SSH transport monkeypatched, so no miner is contacted.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core.miner import Miner, FirmwareType
from dcent_toolbox.exploits import power_target_config as ptc


# ---------------------------------------------------------------------------
# _render_block
# ---------------------------------------------------------------------------


def test_render_block_enabled():
    block = ptc._render_block(enabled=True, target_watts=900, home_mode=True)
    assert "[autotune.power_target]" in block
    assert "enabled = true" in block
    assert "target_watts = 900" in block
    assert "home_mode = true" in block
    assert "kp = 2.0" in block
    assert "ki = 0.05" in block
    assert "slew_rate_mhz = 5" in block
    assert "tick_seconds = 30" in block


def test_render_block_disabled():
    block = ptc._render_block(enabled=False, target_watts=0, home_mode=False)
    assert "enabled = false" in block
    assert "target_watts = 0" in block
    assert "home_mode = false" in block


# ---------------------------------------------------------------------------
# _validate (client-side caps)
# ---------------------------------------------------------------------------


def test_validate_accepts_sane_inputs():
    assert ptc._validate(900, 5, 30) is None
    assert ptc._validate(0, 5, 30) is None  # 0 = disable


def test_validate_rejects_negative_target():
    assert "must be >= 0" in ptc._validate(-1, 5, 30)


def test_validate_rejects_oversized_target():
    assert "exceeds CLI cap" in ptc._validate(99_999, 5, 30)


def test_validate_rejects_zero_slew():
    assert "must be > 0" in ptc._validate(900, 0, 30)


def test_validate_rejects_oversized_slew():
    assert "exceeds CLI cap" in ptc._validate(900, 999, 30)


def test_validate_rejects_short_tick():
    assert "below CLI floor" in ptc._validate(900, 5, 1)


# ---------------------------------------------------------------------------
# apply_power_target — firmware gating + write path
# ---------------------------------------------------------------------------


def test_refuses_non_dcentos_firmware(monkeypatch):
    miner = Miner(ip="192.168.1.50", firmware=FirmwareType.LUXOS)

    async def _boom(*a, **k):  # pragma: no cover - must not be called
        raise AssertionError("ssh_command must not run on non-DCENT_OS")

    monkeypatch.setattr(ptc, "ssh_command", _boom)
    res = asyncio.run(ptc.apply_power_target(miner, 900))
    assert res.success is False
    assert "DCENT_OS-only" in res.message


def test_validation_failure_short_circuits_before_ssh(monkeypatch):
    miner = Miner(ip="192.168.1.50", firmware=FirmwareType.DCENTOS)

    async def _boom(*a, **k):  # pragma: no cover
        raise AssertionError("ssh_command must not run on a validation failure")

    monkeypatch.setattr(ptc, "ssh_command", _boom)
    res = asyncio.run(ptc.apply_power_target(miner, -5))
    assert res.success is False
    assert "must be >= 0" in res.message


def test_successful_write_reports_restart_needed(monkeypatch):
    miner = Miner(ip="192.168.1.50", firmware=FirmwareType.DCENTOS)
    captured = {}

    async def _fake_ssh(ip, user, pwd, cmd, timeout=10.0):
        captured["ip"] = ip
        captured["cmd"] = cmd
        return "OK"

    monkeypatch.setattr(ptc, "ssh_command", _fake_ssh)
    res = asyncio.run(
        ptc.apply_power_target(miner, 850, home_mode=True)
    )
    assert res.success is True
    assert res.target_watts == 850
    assert res.home_mode is True
    assert res.needs_restart is True
    # The rendered block + idempotent awk script reached the miner.
    assert "[autotune.power_target]" in captured["cmd"]
    assert "target_watts = 850" in captured["cmd"]
    assert "home_mode = true" in captured["cmd"]
    assert captured["ip"] == "192.168.1.50"


def test_zero_target_writes_disabled(monkeypatch):
    miner = Miner(ip="192.168.1.50", firmware=FirmwareType.DCENTOS)

    async def _fake_ssh(ip, user, pwd, cmd, timeout=10.0):
        assert "enabled = false" in cmd
        assert "target_watts = 0" in cmd
        return "OK"

    monkeypatch.setattr(ptc, "ssh_command", _fake_ssh)
    res = asyncio.run(ptc.apply_power_target(miner, 0))
    assert res.success is True
    assert res.target_watts == 0


def test_ssh_failure_reported(monkeypatch):
    miner = Miner(ip="192.168.1.50", firmware=FirmwareType.DCENTOS)

    async def _fake_ssh(ip, user, pwd, cmd, timeout=10.0):
        return None

    monkeypatch.setattr(ptc, "ssh_command", _fake_ssh)
    res = asyncio.run(ptc.apply_power_target(miner, 900))
    assert res.success is False
    assert "SSH command failed" in res.message


def test_update_script_is_idempotent_shape():
    # The generated script must handle: no file, file w/o section, file
    # w/ section. We only assert the three branches are present.
    block = ptc._render_block(enabled=True, target_watts=700, home_mode=False)
    script = ptc._build_update_script(block)
    assert 'if [ ! -f "$CFG" ]' in script
    assert "grep -q '^\\[autotune.power_target\\]'" in script
    assert "awk -v BLOCK=" in script
    # No Python on the miner, no sed multiline.
    assert "python" not in script
