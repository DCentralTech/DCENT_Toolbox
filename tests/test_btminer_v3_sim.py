# SPDX-License-Identifier: GPL-3.0-only
"""NF-09: loopback WhatsMiner BTMiner **V3** (:4433 length-prefixed) simulator.

Drives the REAL :class:`WhatsMinerV3Backend` end-to-end over a real loopback
socket (no monkeypatched transport), proving the 4-byte-LE length framing,
coherent read replies, and fail-closed ``set.*`` writes at the wire. The V3
profile is a STANDALONE factory (:func:`whatsminer_v3_profile`), not a seeded
default, so the strict auto-parametrized default-profile tests are untouched.

Loopback 127.0.0.1 binds are always permitted by the conftest REL-40 guard, so
no ``@pytest.mark.allow_socket`` is needed. The backend reads
``WHATSMINER_V3_PORT`` (module global) at connect time and carries no per-call
port arg, so the end-to-end tests monkeypatch that global and restore it in a
``finally`` (same idiom as tests/test_whatsminer_v3.py).
"""

from __future__ import annotations

import asyncio

from dcent_toolbox.backends.whatsminer import OUTCOME_API_NOT_ALLOWED
from dcent_toolbox.backends.whatsminer_v3 import (
    WhatsMinerV3Backend,
    fw_ver_is_v3,
    is_v3_device_info_reply,
)
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.simulators import MockMinerDevice, whatsminer_v3_profile


def _run(coro):
    return asyncio.run(coro)


def _v3_miner(*, owner_password: str = "") -> Miner:
    return Miner(
        ip="127.0.0.1",
        firmware=FirmwareType.STOCK_WHATSMINER,
        owner_password=owner_password,
    )


# ---------------------------------------------------------------------------
# Pure profile / reply builder (no socket)
# ---------------------------------------------------------------------------
def test_v3_profile_speaks_only_v3_transport():
    p = whatsminer_v3_profile()
    assert p.speaks_btminer_v3 is True
    assert p.speaks_cgminer is False
    assert p.speaks_btminer is False
    assert p.speaks_axeos is False
    assert p.speaks_ssh is False
    assert fw_ver_is_v3(p.firmware_version) is True


def test_v3_reply_device_info_is_coherent():
    p = whatsminer_v3_profile()
    r = p.btminer_v3_reply({"cmd": "get.device.info", "param": None})
    assert r["code"] == 0
    assert r["msg"]["salt"]
    assert r["msg"]["version"]["fw_ver"] == p.firmware_version
    assert r["msg"]["miner"]["type"] == p.model
    assert is_v3_device_info_reply(r) is True


def test_v3_reply_write_fails_closed():
    p = whatsminer_v3_profile()
    r = p.btminer_v3_reply(
        {"cmd": "set.miner.power", "param": 3200, "ts": 1, "token": "x", "account": "super"}
    )
    assert r["code"] != 0
    assert "write-api-not-enabled" in r["msg"]
    # An unknown read verb also fails closed (never a phantom success).
    r2 = p.btminer_v3_reply({"cmd": "get.bogus.unknown", "param": None})
    assert r2["code"] != 0


# ---------------------------------------------------------------------------
# End-to-end over a real loopback V3 socket (real backend, real framing)
# ---------------------------------------------------------------------------
def test_send_framed_roundtrip_over_v3_sim():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        async with MockMinerDevice(whatsminer_v3_profile()) as dev:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = dev.btminer_v3_port
            try:
                return await WhatsMinerV3Backend().get_device_info(_v3_miner())
            finally:
                mod.WHATSMINER_V3_PORT = orig

    msg = _run(scenario())
    assert isinstance(msg, dict)
    assert msg["salt"] == "SIMV3SALT"
    assert msg["version"]["fw_ver"].startswith("2025")


def test_v3_backend_get_info_over_sim():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        async with MockMinerDevice(whatsminer_v3_profile()) as dev:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = dev.btminer_v3_port
            try:
                return await WhatsMinerV3Backend().get_info(_v3_miner())
            finally:
                mod.WHATSMINER_V3_PORT = orig

    miner = _run(scenario())
    assert miner.model == "WhatsMiner M60S"
    assert miner.firmware_version == "20250115.22.REL"
    assert miner.mac == "aa:bb:cc:dd:ee:ff"  # set from the network block


def test_v3_backend_get_status_is_zero_hash_over_sim():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        async with MockMinerDevice(whatsminer_v3_profile()) as dev:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = dev.btminer_v3_port
            try:
                return await WhatsMinerV3Backend().get_status(_v3_miner())
            finally:
                mod.WHATSMINER_V3_PORT = orig

    status = _run(scenario())
    # Research-preview posture: no phantom hashrate / accepted shares.
    assert status.hashrate_ghs == 0.0
    assert status.accepted == 0


def test_v3_backend_write_denied_at_wire_over_sim():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        async with MockMinerDevice(whatsminer_v3_profile()) as dev:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = dev.btminer_v3_port
            try:
                # NON-default password so _exec_privileged does NOT short-circuit
                # before opening a socket — the SERVER itself must refuse the write.
                miner = _v3_miner(owner_password="dcent-nondefault-pw")
                return await WhatsMinerV3Backend().set_power_watts_op(miner, 3200)
            finally:
                mod.WHATSMINER_V3_PORT = orig

    out = _run(scenario())
    assert out.status == OUTCOME_API_NOT_ALLOWED
    assert out.ok is False
    assert out.device_contact is True


def test_mock_device_v3_open_ports_and_isolation():
    async def scenario():
        async with MockMinerDevice(whatsminer_v3_profile()) as dev:
            return {
                "v3_port": dev.btminer_v3_port,
                "open_ports": list(dev.open_ports),
                "v3_host": dev.btminer_v3_host,
                "cgminer_host": dev.cgminer_host,
                "btminer_host": dev.btminer_host,
                "http_base": dev.http_base,
                "ssh_session": dev.ssh_session,
            }

    r = _run(scenario())
    assert r["v3_port"] in r["open_ports"]
    assert r["v3_host"] == "127.0.0.1"
    # A V3-only device speaks nothing else.
    assert r["cgminer_host"] is None
    assert r["btminer_host"] is None
    assert r["http_base"] is None
    assert r["ssh_session"] is None
