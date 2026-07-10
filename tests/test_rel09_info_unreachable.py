# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-09: `dcent info` must fail closed on an UNREACHABLE host.

The stock/BraiinsOS/VNish/BitAxe backends swallow connection failures and
return empty defaults, so ``info_op`` returning without raising is NOT
proof the host was reached. Before the fix, a dead IP reported
``success: true`` / ``target_observed_info_collected`` with an empty
payload. Now it requires positive evidence (identified firmware, an open
port, a populated identity/telemetry field) before claiming success.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

import pytest

from dcent_toolbox.cli.commands import info
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerStatus


def _info_args(**overrides: Any) -> argparse.Namespace:
    base = dict(targets=["10.9.9.9"], dry_run=False, output_format="json")
    base.update(overrides)
    return argparse.Namespace(**base)


def _wire(monkeypatch, miner, backend):
    monkeypatch.setattr(info, "get_targets", lambda args: [miner])

    async def fake_detect(m, password=None):
        return None

    monkeypatch.setattr(info, "detect_firmware", fake_detect)
    monkeypatch.setattr(info, "get_backend", lambda m: backend)


class _DeadBackend:
    """Backend that never raises but observes nothing (empty defaults)."""

    async def get_info(self, miner):
        return None

    async def get_status(self, miner):
        return None

    async def get_pools(self, miner):
        return []


def test_info_dead_host_fails_closed_json(capsys, monkeypatch):
    # Fresh miner with NOTHING populated — simulates a dead IP the backends
    # returned empty defaults for.
    miner = Miner(ip="10.9.9.9")
    _wire(monkeypatch, miner, _DeadBackend())

    info.run(_info_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is False
    assert row["info_state"] == info.INFO_STATE_FAILED
    assert row["proof_scope"] == info.INFO_PROOF_TARGET_UNREACHABLE
    # No full miner payload attached for a failed read.
    assert "miner" not in row


def test_info_reachable_host_still_succeeds(capsys, monkeypatch):
    """The reachable path must NOT regress: any positive signal → success."""
    miner = Miner(ip="10.9.9.9")

    class _LiveBackend:
        async def get_info(self, miner):
            miner.firmware = FirmwareType.STOCK_BITMAIN
            miner.firmware_version = "1.0"

        async def get_status(self, miner):
            return MinerStatus(hashrate_ghs=13000.0, uptime=3600)

        async def get_pools(self, miner):
            return []

    _wire(monkeypatch, miner, _LiveBackend())

    info.run(_info_args())

    payload = json.loads(capsys.readouterr().out)
    row = payload["results"][0]
    assert row["success"] is True
    assert row["info_state"] == info.INFO_STATE_COLLECTED
    assert row["proof_scope"] == info.INFO_PROOF_TARGET_OBSERVED_INFO_COLLECTED
    assert "miner" in row


def test_has_positive_evidence_helper():
    # Empty miner → no evidence.
    assert info._has_positive_evidence(Miner(ip="1.1.1.1")) is False
    # Any single signal flips it True.
    m_fw = Miner(ip="1.1.1.1", firmware=FirmwareType.BRAIINSOS)
    assert info._has_positive_evidence(m_fw) is True
    m_port = Miner(ip="1.1.1.1")
    m_port.ports_open = [22]
    assert info._has_positive_evidence(m_port) is True
    m_host = Miner(ip="1.1.1.1")
    m_host.hostname = "antminer"
    assert info._has_positive_evidence(m_host) is True
    m_stat = Miner(ip="1.1.1.1")
    m_stat.status = MinerStatus(hashrate_ghs=1.0)
    assert info._has_positive_evidence(m_stat) is True
    # A zeroed status is NOT evidence.
    m_zero = Miner(ip="1.1.1.1")
    m_zero.status = MinerStatus()
    assert info._has_positive_evidence(m_zero) is False
