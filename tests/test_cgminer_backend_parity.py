# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Per-backend characterization: every CGMiner-family backend that was routed
through ``backends/_cgminer_shape`` produces the SAME MinerStatus from a shared
golden reply. These lock the behavior across the shape-dedup refactor and catch
any future unit regression at the backend boundary (not just in the helper).
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core.miner import FirmwareType, Miner

_GHS = 13500.0            # 13.5 TH/s device, expressed in GH/s
_BOARDS = 3
_PER_BOARD_MHS = _GHS * 1000.0 / _BOARDS


def _run(coro):
    return asyncio.run(coro)


def _summary_reply() -> dict:
    return {
        "STATUS": [{"STATUS": "S"}],
        "SUMMARY": [{
            "GHS 5s": _GHS,
            "Accepted": 1234,
            "Rejected": 5,
            "Hardware Errors": 7,
            "Elapsed": 86400,
        }],
        "id": 1,
    }


def _devs_reply() -> dict:
    return {
        "STATUS": [{"STATUS": "S"}],
        "DEVS": [
            {"ASC": i, "MHS 5s": _PER_BOARD_MHS, "Temperature": 60.0 + i}
            for i in range(_BOARDS)
        ],
        "id": 1,
    }


def _assert_expected_status(status, miner):
    assert status.hashrate_ghs == _GHS                 # GH/s read verbatim
    assert status.accepted == 1234
    assert status.rejected == 5
    assert status.hw_errors == 7
    assert status.uptime == 86400
    assert len(miner.boards) == _BOARDS
    total = sum(b["hashrate_ghs"] for b in miner.boards)
    assert abs(total - _GHS) < 1.0                     # boards sum to device GH/s
    assert sorted(status.temps) == [60.0, 61.0, 62.0]


# ── stock Antminer ──────────────────────────────────────────────────────────
def test_stock_antminer_status_parity(monkeypatch):
    from dcent_toolbox.backends import stock_antminer

    async def fake_summary(ip, *a, **k):
        return _summary_reply()

    async def fake_devs(ip, *a, **k):
        return _devs_reply()

    monkeypatch.setattr(stock_antminer, "get_summary", fake_summary)
    monkeypatch.setattr(stock_antminer, "get_devs", fake_devs)

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.STOCK_BITMAIN)
    status = _run(stock_antminer.StockAntminerBackend().get_status(miner))
    _assert_expected_status(status, miner)


# ── BraiinsOS ───────────────────────────────────────────────────────────────
def test_braiinsos_status_parity(monkeypatch):
    from dcent_toolbox.backends import braiinsos

    async def fake_summary(ip, *a, **k):
        return _summary_reply()

    async def fake_devs(ip, *a, **k):
        return _devs_reply()

    monkeypatch.setattr(braiinsos, "get_summary", fake_summary)
    monkeypatch.setattr(braiinsos, "get_devs", fake_devs)

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.BRAIINSOS)
    status = _run(braiinsos.BraiinsOSBackend().get_status(miner))
    _assert_expected_status(status, miner)


# ── LuxOS (bespoke board loop, shared summary + section extractors) ─────────
def test_luxos_status_parity(monkeypatch):
    from dcent_toolbox.backends.luxos import LuxOSBackend

    replies = {"summary": _summary_reply(), "devs": _devs_reply()}

    async def fake_api(self, miner, command, *a, **k):
        return replies.get(command)

    monkeypatch.setattr(LuxOSBackend, "_api_command", fake_api)

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.LUXOS)
    status = _run(LuxOSBackend().get_status(miner))
    _assert_expected_status(status, miner)


# ── generic cgminer fallback (read-only) ────────────────────────────────────
def test_generic_cgminer_status_parity(monkeypatch):
    import dcent_toolbox.transport.cgminer_api as api
    from dcent_toolbox.backends import GenericCgminerBackend

    async def fake_summary(ip, *a, **k):
        return _summary_reply()

    monkeypatch.setattr(api, "get_summary", fake_summary)

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.UNKNOWN)
    status = _run(GenericCgminerBackend().get_status(miner))
    # generic is summary-only (no DEVS fetch) but the shared contract still holds
    assert status.hashrate_ghs == _GHS
    assert status.accepted == 1234
    assert status.rejected == 5
    assert status.uptime == 86400


# ── warmup edge is honored end-to-end (GHS 5s = 0 → MH/s window) ────────────
def test_stock_warmup_reports_mhs_not_zero(monkeypatch):
    from dcent_toolbox.backends import stock_antminer

    warmup = {"SUMMARY": [{"GHS 5s": 0.0, "MHS av": _GHS * 1000.0}], "id": 1}

    async def fake_summary(ip, *a, **k):
        return warmup

    async def fake_devs(ip, *a, **k):
        return {"DEVS": [], "id": 1}

    monkeypatch.setattr(stock_antminer, "get_summary", fake_summary)
    monkeypatch.setattr(stock_antminer, "get_devs", fake_devs)

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.STOCK_BITMAIN)
    status = _run(stock_antminer.StockAntminerBackend().get_status(miner))
    assert status.hashrate_ghs == _GHS
