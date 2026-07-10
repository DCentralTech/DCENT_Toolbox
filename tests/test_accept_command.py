# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent accept` CLI: registration, dry-run, exit contract, mocked live gate."""

from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.cli.commands import accept as accept_cmd
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, MinerStatus, PlatformProfile


def _args(targets, **kw):
    ns = argparse.Namespace(targets=list(targets), dry_run=False, output_format="table")
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


def test_command_is_registered():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    accept_cmd.register(sub)
    assert "accept" in sub.choices


def test_dry_run_does_not_contact(capsys):
    rc = accept_cmd.run(_args(["10.0.0.5"], dry_run=True, output_format="json"))
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["state"] == "dry_run_ready"


def test_no_targets_exits_1():
    rc = accept_cmd.run(_args([], output_format="json"))
    assert rc == 1


def _patch_probe(monkeypatch, *, firmware, status):
    async def fake_detect(miner, password=None):
        miner.firmware = firmware
        miner.platform = PlatformProfile(board_family="esp32-s3", firmware_family="bitaxe")
        miner.ports_open = [80]
        return miner

    class _Backend:
        async def get_status(self, miner):
            return status

    monkeypatch.setattr(accept_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(accept_cmd, "get_backend", lambda miner: _Backend())


def test_live_pass_exits_0(monkeypatch, capsys):
    _patch_probe(
        monkeypatch,
        firmware=FirmwareType.BITAXE,
        status=MinerStatus(hashrate_ghs=1200.0, accepted=50, temps=[55.0], fan_speeds=[4800]),
    )
    rc = accept_cmd.run(_args(["10.0.0.5"], output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["verdict"] == "pass"
    assert rc == 0


def test_live_fail_exits_2(monkeypatch, capsys):
    _patch_probe(
        monkeypatch,
        firmware=FirmwareType.BITAXE,
        status=MinerStatus(hashrate_ghs=0.0, temps=[40.0]),  # not hashing
    )
    rc = accept_cmd.run(_args(["10.0.0.5"], output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["verdict"] == "fail"
    assert rc == 2


def test_csv_surfaces_unreachable_targets(monkeypatch, capsys):
    # One reachable (PASS), one dead IP — CSV must show BOTH (parity with json).
    reachable_ip, dead_ip = "10.0.0.5", "10.0.0.9"

    async def fake_detect(miner, password=None):
        if miner.ip == reachable_ip:
            miner.firmware = FirmwareType.BITAXE
            miner.platform = PlatformProfile(board_family="esp32-s3")
            miner.ports_open = [80]
        return miner

    class _Backend:
        async def get_status(self, miner):
            if miner.ip == reachable_ip:
                return MinerStatus(hashrate_ghs=1200.0, temps=[55.0], fan_speeds=[4800])
            return MinerStatus()

    monkeypatch.setattr(accept_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(accept_cmd, "get_backend", lambda miner: _Backend())
    accept_cmd.run(_args([reachable_ip, dead_ip], output_format="csv"))
    csv_out = capsys.readouterr().out
    assert dead_ip in csv_out
    assert "unreachable" in csv_out
    assert reachable_ip in csv_out


def test_unreachable_exits_1(monkeypatch, capsys):
    async def fake_detect(miner, password=None):
        # stays UNKNOWN, no ports — unreachable
        return miner

    class _Backend:
        async def get_status(self, miner):
            return MinerStatus()

    monkeypatch.setattr(accept_cmd, "detect_firmware", fake_detect)
    monkeypatch.setattr(accept_cmd, "get_backend", lambda miner: _Backend())
    rc = accept_cmd.run(_args(["10.0.0.5"], output_format="json"))
    out = json.loads(capsys.readouterr().out)
    assert out["results"] == []
    assert "10.0.0.5" in out["unreachable"]
    assert rc == 1
