# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Cross-backend CGMiner hashrate UNIT consistency (regression pin).

The bitaxe 1000x hashrate bug (AxeOS GH/s misread as MH/s) showed how a single
wrong unit divisor silently corrupts telemetry. The CGMiner/BTMiner backends
share the same coercion contract — ``GHS *`` fields are already GH/s, ``MHS *``
fields are MH/s and divide by 1000 — but each implements it separately. This
pins that contract so a future edit can't reintroduce a 1000x error in the
CGMiner path (add a /1000 to a GHS field, or drop it from an MHS field).
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core.miner import FirmwareType, Miner

_EXPECTED_GHS = 13500.0  # a ~13.5 TH/s S9-class device


def _run(coro):
    return asyncio.run(coro)


def _summary(**fields) -> dict:
    return {"STATUS": [{"STATUS": "S"}], "SUMMARY": [fields], "id": 1}


def _devs(per_board_mhs: float, boards: int = 3, temp: float = 60.0) -> dict:
    return {
        "STATUS": [{"STATUS": "S"}],
        "DEVS": [
            {"ASC": i, "MHS 5s": per_board_mhs, "Temperature": temp}
            for i in range(boards)
        ],
        "id": 1,
    }


# ── BTMiner (WhatsMiner) pure normalizer ────────────────────────────────────
def test_btminer_normalizes_ghs_and_mhs_to_ghs():
    from dcent_toolbox.backends.whatsminer import WhatsMinerBackend

    norm = WhatsMinerBackend._summary_hashrate_ghs
    # GHS keys are already GH/s
    assert norm({"GHS 5s": _EXPECTED_GHS}) == _EXPECTED_GHS
    # MHS keys and HS RT are MH/s → /1000
    assert norm({"MHS av": _EXPECTED_GHS * 1000.0}) == _EXPECTED_GHS
    assert norm({"HS RT": _EXPECTED_GHS * 1000.0}) == _EXPECTED_GHS
    # GHS wins over MHS when both present
    assert norm({"GHS 5s": _EXPECTED_GHS, "MHS av": 999.0}) == _EXPECTED_GHS


# ── standard get_summary-based backends ─────────────────────────────────────
@pytest.mark.parametrize("module_name", ["stock_antminer", "braiinsos"])
def test_standard_backend_reads_ghs_as_ghs_and_mhs_devs_as_ghs(monkeypatch, module_name):
    import importlib

    mod = importlib.import_module(f"dcent_toolbox.backends.{module_name}")
    backend_cls = next(
        getattr(mod, n) for n in dir(mod)
        if n.endswith("Backend") and n != "MinerBackend"
    )

    async def fake_summary(ip, *a, **k):
        return _summary(**{"GHS 5s": _EXPECTED_GHS, "Accepted": 10, "Rejected": 0})

    async def fake_devs(ip, *a, **k):
        # per-board MH/s so the three boards sum to the device GH/s
        return _devs(per_board_mhs=_EXPECTED_GHS * 1000.0 / 3.0)

    monkeypatch.setattr(mod, "get_summary", fake_summary)
    monkeypatch.setattr(mod, "get_devs", fake_devs)

    miner = Miner(ip="127.0.0.1", firmware=FirmwareType.STOCK_BITMAIN)
    status = _run(backend_cls().get_status(miner))
    # GHS 5s read verbatim as GH/s (no accidental /1000)
    assert status.hashrate_ghs == _EXPECTED_GHS
    # DEVS MHS 5s divided by 1000 → per-board GH/s summing to the device rate
    if miner.boards:
        total = sum(b.get("hashrate_ghs", 0) for b in miner.boards)
        assert abs(total - _EXPECTED_GHS) < 1.0


def test_a_ghs_field_is_never_divided_by_1000():
    # Guard the exact bitaxe-class mistake in the CGMiner path: a GHS field
    # passed through must stay GH/s, not become MH/s.
    from dcent_toolbox.backends.whatsminer import WhatsMinerBackend

    # 500 GH/s reported as GHS must NOT come back as 0.5
    assert WhatsMinerBackend._summary_hashrate_ghs({"GHS 5s": 500.0}) == 500.0
