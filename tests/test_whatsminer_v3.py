# SPDX-License-Identifier: GPL-3.0-only
"""Offline tests for the WhatsMiner BTMiner **V3** backend (length-prefixed :4433).

All socket IO is exercised in-process against an ephemeral asyncio server; no
live miner is contacted. Token derivation is pinned against the documented
formula. Write fail-closed paths never open a socket.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json

from dcent_toolbox.backends import get_backend
from dcent_toolbox.backends.whatsminer import (
    OUTCOME_API_NOT_ALLOWED,
    OUTCOME_AUTH_DENIED,
    WhatsMinerBackend,
)
from dcent_toolbox.backends.whatsminer_v3 import (
    WHATSMINER_V3_TRANSPORT,
    WhatsMinerV3Backend,
    compute_v3_token,
    fw_ver_is_v3,
    is_v3_device_info_reply,
    select_whatsminer_backend,
)
from dcent_toolbox.core.miner import FirmwareType, Miner


def _run(coro):
    return asyncio.run(coro)


def _miner(ip="192.168.1.60", *, owner_password="", fw="", transports=None):
    m = Miner(ip=ip, firmware=FirmwareType.STOCK_WHATSMINER, owner_password=owner_password)
    if fw:
        m.firmware_version = fw
    for t in transports or []:
        m.platform.transports.append(t)
    return m


# ---------------------------------------------------------------------------
# Pure token / version helpers
# ---------------------------------------------------------------------------
def test_compute_v3_token_matches_documented_formula():
    cmd, pw, salt, ts = "get.miner.status", "s3cret", "SALTVALUE", 1751000000
    expected = base64.b64encode(
        hashlib.sha256(f"{cmd}{pw}{salt}{ts}".encode("utf-8")).digest()
    ).decode("ascii")[:8]
    assert compute_v3_token(cmd, pw, salt, ts) == expected
    assert len(compute_v3_token(cmd, pw, salt, ts)) == 8


def test_fw_ver_is_v3_threshold():
    assert fw_ver_is_v3("20250115.22.REL") is True
    assert fw_ver_is_v3("20241130.19.REL") is False  # == 202412, not strictly >
    assert fw_ver_is_v3("20250101") is True
    assert fw_ver_is_v3("") is False
    assert fw_ver_is_v3(None) is False
    assert fw_ver_is_v3("H6.garbage") is False  # non-date prefix → never V3


def test_is_v3_device_info_reply_positive_and_negative():
    assert is_v3_device_info_reply({"code": 0, "msg": {"salt": "abc", "system": {}}}) is True
    # The V2 4028 {"STATUS","Msg"} shape must NOT be mistaken for V3.
    assert is_v3_device_info_reply({"STATUS": "S", "Msg": {"fw_ver": "x"}}) is False
    assert is_v3_device_info_reply(None) is False
    assert is_v3_device_info_reply({"code": 0, "msg": "not-a-dict"}) is False


# ---------------------------------------------------------------------------
# Backend selection / routing
# ---------------------------------------------------------------------------
def test_select_whatsminer_backend_by_transport_tag():
    assert isinstance(
        select_whatsminer_backend(_miner(transports=[WHATSMINER_V3_TRANSPORT])),
        WhatsMinerV3Backend,
    )
    assert isinstance(select_whatsminer_backend(_miner()), WhatsMinerBackend)


def test_select_whatsminer_backend_by_fw_ver():
    assert isinstance(select_whatsminer_backend(_miner(fw="20250115.22")), WhatsMinerV3Backend)
    assert isinstance(select_whatsminer_backend(_miner(fw="20240115.10")), WhatsMinerBackend)


def test_get_backend_routes_v3_tagged_whatsminer_to_v3():
    assert isinstance(get_backend(_miner(transports=[WHATSMINER_V3_TRANSPORT])), WhatsMinerV3Backend)
    # A plain WhatsMiner still resolves to the V2 backend.
    assert isinstance(get_backend(_miner()), WhatsMinerBackend)


# ---------------------------------------------------------------------------
# Fail-closed writes (never contact the miner)
# ---------------------------------------------------------------------------
def test_write_fails_closed_on_default_password():
    out = _run(WhatsMinerV3Backend()._exec_privileged(_miner(owner_password="super"), "set.miner.power", 3200))
    assert out.status == OUTCOME_API_NOT_ALLOWED
    assert out.device_contact is False
    assert out.ok is False


def test_write_fails_closed_without_password():
    out = _run(WhatsMinerV3Backend()._exec_privileged(_miner(owner_password=""), "set.system.reboot"))
    assert out.status == OUTCOME_AUTH_DENIED
    assert out.device_contact is False


# ---------------------------------------------------------------------------
# Length-prefixed framing round-trip against an in-process server
# ---------------------------------------------------------------------------
def test_send_framed_roundtrip_parses_device_info():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        reply = {
            "code": 0, "when": 1, "desc": "ok",
            "msg": {
                "salt": "SLT",
                "version": {"fw_ver": "20250115.22.REL"},
                "miner": {"type": "M60S"},
                "network": {"mac": "AA:BB:CC:00:11:22"},
            },
        }

        async def handle(reader, writer):
            hdr = await reader.readexactly(4)
            n = int.from_bytes(hdr, "little")
            body = await reader.readexactly(n)
            req = json.loads(body)
            rsp = json.dumps(reply if req.get("cmd") == "get.device.info" else {"code": 1}).encode()
            writer.write(len(rsp).to_bytes(4, "little") + rsp)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = port
            try:
                return await WhatsMinerV3Backend().get_device_info(_miner(ip="127.0.0.1"))
            finally:
                mod.WHATSMINER_V3_PORT = orig

    msg = _run(scenario())
    assert isinstance(msg, dict)
    assert msg.get("salt") == "SLT"
    assert msg["version"]["fw_ver"] == "20250115.22.REL"


# ---------------------------------------------------------------------------
# B9 V3 protocol hardening & read telemetry parity
# ---------------------------------------------------------------------------

def test_v3_set_config_op_non_integer_and_bool_fail_closed():
    from dcent_toolbox.backends.whatsminer import OUTCOME_UNSUPPORTED

    backend = WhatsMinerV3Backend()
    miner = _miner(owner_password="nondefault")
    out = _run(backend.set_config_op(miner, "power_watts", "abc"))
    assert out.status == OUTCOME_UNSUPPORTED and not out.ok and not out.device_contact
    out_bool = _run(backend.set_power_watts_op(miner, True))  # type: ignore[arg-type]
    assert out_bool.status == OUTCOME_UNSUPPORTED and not out_bool.device_contact


def test_v3_set_pools_op_rejects_empty_or_control_char_fields():
    from dcent_toolbox.backends.whatsminer import OUTCOME_UNSUPPORTED
    from dcent_toolbox.core.miner import PoolConfig

    backend = WhatsMinerV3Backend()
    miner = _miner(owner_password="nondefault")
    for bad in (
        PoolConfig(url="", worker="w1", password="x"),
        PoolConfig(url="stratum+tcp://a:3333", worker="   ", password="x"),
        PoolConfig(url="stratum+tcp://a:3333\r\n", worker="w1", password="x"),
    ):
        out = _run(backend.set_pools_op(miner, [bad]))
        assert out.status == OUTCOME_UNSUPPORTED and not out.device_contact


def test_v3_read_telemetry_psu_errors_and_edevs():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        async def handle(reader, writer):
            hdr = await reader.readexactly(4)
            req = json.loads(await reader.readexactly(int.from_bytes(hdr, "little")))
            cmd, param = req.get("cmd"), req.get("param")
            if cmd == "get.device.info":
                reply = {"code": 0, "msg": {"salt": "S", "power": {"type": "P221B", "vin": 220}}}
            elif cmd == "get.miner.status" and param == "error_code":
                reply = {"code": 0, "msg": {"error-code": [{"code": 541, "reason": "slot-temp"}]}}
            elif cmd == "get.miner.status" and param == "edevs":
                reply = {"code": 0, "msg": {"edevs": [
                    {"slot": 0, "pcb-sn": "K32A317-2401 E BINVE4-197804B", "chip-num": 215},
                    {"slot": 1, "pcb-sn": "K88A318-2353 C BINVE4-197804B", "chip-num": 215},
                    {"slot": 2, "pcb-sn": "K55A312-2351 C BINVE4-197804B", "chip-num": 215},
                ]}}
            else:
                reply = {"code": 1}
            raw = json.dumps(reply).encode()
            writer.write(len(raw).to_bytes(4, "little") + raw)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = port
            try:
                b = WhatsMinerV3Backend()
                m = _miner(ip="127.0.0.1")
                return (await b.get_psu(m), await b.get_error_code(m), await b.get_edevs(m))
            finally:
                mod.WHATSMINER_V3_PORT = orig

    psu, errors, edevs = _run(scenario())
    assert psu == {"type": "P221B", "vin": 220}
    assert errors == [{"code": 541, "reason": "slot-temp"}]
    assert len(edevs) == 3 and edevs[0]["chip-num"] == 215


def test_v3_send_framed_rejects_non_dict_json():
    import dcent_toolbox.backends.whatsminer_v3 as mod

    async def scenario():
        async def handle(reader, writer):
            hdr = await reader.readexactly(4)
            await reader.readexactly(int.from_bytes(hdr, "little"))
            raw = b"[1,2,3]"
            writer.write(len(raw).to_bytes(4, "little") + raw)
            await writer.drain()
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server:
            orig = mod.WHATSMINER_V3_PORT
            mod.WHATSMINER_V3_PORT = port
            try:
                return await WhatsMinerV3Backend()._send_framed("127.0.0.1", {"cmd": "get.device.info"})
            finally:
                mod.WHATSMINER_V3_PORT = orig

    assert _run(scenario()) is None
