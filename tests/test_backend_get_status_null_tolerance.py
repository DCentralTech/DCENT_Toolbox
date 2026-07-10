# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Null-tolerance tests for the BitAxe + DCENTos ``get_status`` read paths.

A real early-boot / not-yet-hashing AxeOS or dcentrald unit can answer
``/api/system/info`` (AxeOS) or ``/api/status`` (dcentrald) with the numeric
fields *present but null* (``{"hashRate": null, "temp": null, ...}``). Before
the defensive-coercion fix, the raw ``float()`` / ``int()`` calls raised an
uncaught ``TypeError`` on those nulls — crashing the PRIMARY status read
(``dcent info`` / the TUI live source / ``dcent serve /metrics``).

These tests mirror the WhatsMiner null-tolerance contract: an all-null payload
must degrade to ``MinerStatus`` defaults (0.0 / 0 / empty lists), and a valid
payload must still parse correctly (no regression). All network is mocked at
the ``http_get_json`` module seam — no socket is opened.
"""

from __future__ import annotations

import asyncio

from dcent_toolbox.backends import bitaxe as bitaxe_mod
from dcent_toolbox.backends import dcentos as dcentos_mod
from dcent_toolbox.backends.bitaxe import BitAxeBackend
from dcent_toolbox.backends.dcentos import DCENTosBackend
from dcent_toolbox.core.miner import FirmwareType, Miner


def _run(coro):
    return asyncio.run(coro)


def _miner(ip="192.168.1.50", firmware=FirmwareType.BITAXE):
    return Miner(ip=ip, firmware=firmware)


# ---------------------------------------------------------------------------
# BitAxe (AxeOS /api/system/info)
# ---------------------------------------------------------------------------

# Every numeric field present but null — a real not-yet-hashing AxeOS state.
_BITAXE_ALL_NULL = {
    "hashRate": None,
    "sharesAccepted": None,
    "sharesRejected": None,
    "uptimeSeconds": None,
    "power": None,
    "temp": None,
    "fanrpm": None,
    "fanSpeed": None,
}


def test_bitaxe_get_status_all_null_fields_degrades_to_defaults(monkeypatch):
    async def fake_get_json(url, timeout=5.0, headers=None):
        assert url.endswith("/api/system/info")
        return dict(_BITAXE_ALL_NULL)

    monkeypatch.setattr(bitaxe_mod, "http_get_json", fake_get_json)

    status = _run(BitAxeBackend().get_status(_miner()))
    # Defaults, not a crash.
    assert status.hashrate_ghs == 0.0
    assert status.accepted == 0
    assert status.rejected == 0
    assert status.uptime == 0
    assert status.power_w == 0.0
    assert status.temps == []        # null temp not appended (temp <= 0)
    assert status.fan_speeds == []   # null fanrpm/fanSpeed not appended


def test_bitaxe_get_status_garbage_strings_degrade_to_defaults(monkeypatch):
    async def fake_get_json(url, timeout=5.0, headers=None):
        return {
            "hashRate": "n/a",
            "sharesAccepted": "oops",
            "sharesRejected": None,
            "uptimeSeconds": "",
            "power": "bad",
            "temp": "junk",
            "fanrpm": "spin",
        }

    monkeypatch.setattr(bitaxe_mod, "http_get_json", fake_get_json)

    status = _run(BitAxeBackend().get_status(_miner()))
    assert status.hashrate_ghs == 0.0
    assert status.accepted == 0
    assert status.rejected == 0
    assert status.uptime == 0
    assert status.power_w == 0.0
    assert status.temps == []
    assert status.fan_speeds == []


def test_bitaxe_get_status_valid_payload_parses(monkeypatch):
    async def fake_get_json(url, timeout=5.0, headers=None):
        return {
            "hashRate": 1200.0,       # GH/s on the wire (a ~1.2 TH/s Gamma)
            "sharesAccepted": 42,
            "sharesRejected": 1,
            "uptimeSeconds": 3600,
            "power": 14.5,
            "temp": 55.2,
            "fanrpm": 4800,
        }

    monkeypatch.setattr(bitaxe_mod, "http_get_json", fake_get_json)

    status = _run(BitAxeBackend().get_status(_miner()))
    assert status.hashrate_ghs == 1200.0  # read as GH/s directly, no /1000
    assert status.accepted == 42
    assert status.rejected == 1
    assert status.uptime == 3600
    assert status.power_w == 14.5
    assert status.temps == [55.2]
    assert status.fan_speeds == [4800]


def test_bitaxe_get_status_fanrpm_null_falls_back_to_fanspeed(monkeypatch):
    """Present-but-null fanrpm must fall through to fanSpeed, not raise."""
    async def fake_get_json(url, timeout=5.0, headers=None):
        return {"hashRate": 1000.0, "fanrpm": None, "fanSpeed": 95}

    monkeypatch.setattr(bitaxe_mod, "http_get_json", fake_get_json)

    status = _run(BitAxeBackend().get_status(_miner()))
    assert status.fan_speeds == [95]


# ---------------------------------------------------------------------------
# DCENTos (dcentrald /api/status)
# ---------------------------------------------------------------------------

_DCENTOS_ALL_NULL = {
    "hashrate_ghs": None,
    "accepted": None,
    "rejected": None,
    "hw_errors": None,
    "uptime": None,
    "power_w": None,
    "temps": None,
    "fan_speeds": None,
}


def _dcentos_json_factory(status_body):
    """Build a fake http_get_json that answers auth-status (no password) and
    the /api/status read with ``status_body``."""

    async def fake_get_json(url, timeout=5.0, headers=None):
        if url.endswith("/api/auth/status"):
            return {}  # no password set → plain headers, no bearer flow
        if url.endswith("/api/status"):
            return dict(status_body)
        return None

    return fake_get_json


def test_dcentos_get_status_all_null_fields_degrades_to_defaults(monkeypatch):
    monkeypatch.setattr(
        dcentos_mod, "http_get_json", _dcentos_json_factory(_DCENTOS_ALL_NULL),
    )

    status = _run(DCENTosBackend().get_status(_miner(firmware=FirmwareType.DCENTOS)))
    assert status.hashrate_ghs == 0.0
    assert status.accepted == 0
    assert status.rejected == 0
    assert status.hw_errors == 0
    assert status.uptime == 0
    assert status.power_w == 0.0
    # null lists collapse to [] (the existing `or []` contract, A2a-6).
    assert status.temps == []
    assert status.fan_speeds == []


def test_dcentos_get_status_garbage_strings_degrade_to_defaults(monkeypatch):
    body = {
        "hashrate_ghs": "n/a",
        "accepted": "oops",
        "rejected": None,
        "hw_errors": "",
        "uptime": "bad",
        "power_w": "junk",
    }
    monkeypatch.setattr(
        dcentos_mod, "http_get_json", _dcentos_json_factory(body),
    )

    status = _run(DCENTosBackend().get_status(_miner(firmware=FirmwareType.DCENTOS)))
    assert status.hashrate_ghs == 0.0
    assert status.accepted == 0
    assert status.rejected == 0
    assert status.hw_errors == 0
    assert status.uptime == 0
    assert status.power_w == 0.0


def test_dcentos_get_status_valid_payload_parses(monkeypatch):
    body = {
        "hashrate_ghs": 13500.0,
        "accepted": 120,
        "rejected": 3,
        "hw_errors": 7,
        "uptime": 7200,
        "power_w": 3250.0,
        "temps": [62.0, 64.5],
        "fan_speeds": [4200, 4300],
    }
    monkeypatch.setattr(
        dcentos_mod, "http_get_json", _dcentos_json_factory(body),
    )

    status = _run(DCENTosBackend().get_status(_miner(firmware=FirmwareType.DCENTOS)))
    assert status.hashrate_ghs == 13500.0
    assert status.accepted == 120
    assert status.rejected == 3
    assert status.hw_errors == 7
    assert status.uptime == 7200
    assert status.power_w == 3250.0
    assert status.temps == [62.0, 64.5]
    assert status.fan_speeds == [4200, 4300]
