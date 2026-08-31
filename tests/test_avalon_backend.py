"""Offline tests for the Canaan / Avalon CGMiner-API backend.

Everything here is mocked — no live miner is contacted. Reads patch the
``transport.cgminer_api`` verb functions; writes patch
``asyncio.open_connection`` so we exercise the real pipe-line encoder +
STATUS-envelope parser end to end without a socket.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from dcent_toolbox.backends import avalon
from dcent_toolbox.backends.avalon import (
    OP_API_NOT_ALLOWED,
    OP_SUCCESS,
    OP_UNREACHABLE,
    OP_UNSUPPORTED,
    AvalonBackend,
    OpOutcome,
    encode_led,
    encode_reboot,
    encode_setpool,
    encode_workmode,
)
from dcent_toolbox.core.miner import (
    FirmwareType,
    Miner,
    MinerMake,
    PoolConfig,
)


def _miner() -> Miner:
    return Miner(
        ip="192.168.1.200",
        make=MinerMake.CANAAN,
        firmware=FirmwareType.STOCK_CANAAN,
        ports_open=[4028],
    )


# ---------------------------------------------------------------------------
# Fake socket plumbing for the write path (asyncio.open_connection).
# ---------------------------------------------------------------------------
class _FakeReader:
    def __init__(self, payload: bytes):
        self._payload = payload
        self._sent = False

    async def read(self, _n: int) -> bytes:
        if self._sent:
            return b""
        self._sent = True
        return self._payload


class _FakeWriter:
    def __init__(self, sink: list[bytes]):
        self._sink = sink

    def write(self, data: bytes) -> None:
        self._sink.append(data)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


def _patch_open_connection(monkeypatch, *, reply: bytes | None, refuse: bool = False):
    """Install a fake ``asyncio.open_connection`` and return the write-sink."""
    sink: list[bytes] = []

    async def fake_open_connection(ip, port):
        if refuse:
            raise OSError("connection refused")
        return _FakeReader(reply if reply is not None else b""), _FakeWriter(sink)

    monkeypatch.setattr(avalon.asyncio, "open_connection", fake_open_connection)
    return sink


def _status_json(code: int, msg: str = "", letter: str = "S") -> bytes:
    return json.dumps({"STATUS": [{"STATUS": letter, "Code": code, "Msg": msg}], "id": 1}).encode()


# ---------------------------------------------------------------------------
# Encoders mirror the Rust ascset.rs reference vocabulary.
# ---------------------------------------------------------------------------
def test_encoders_match_ascset_rs_reference():
    assert encode_reboot() == "ascset|0,reboot,0"
    assert encode_led(True) == "ascset|0,led,1-1"
    assert encode_led(False) == "ascset|0,led,1-0"
    assert encode_workmode(1) == "ascset|0,workmode,1"
    assert (
        encode_setpool(
            "root",
            "root",
            "stratum+tcp://solo.ckpool.org:3333",
            "bc1q.test",
            "x",
        )
        == "ascset|0,setpool,root,root,stratum+tcp://solo.ckpool.org:3333,bc1q.test,x"
    )


def test_backend_registered_for_stock_canaan():
    # Import triggers registration; verify the backend resolves for Canaan.
    from dcent_toolbox.backends import _BACKENDS  # noqa: PLC0415

    assert _BACKENDS.get(FirmwareType.STOCK_CANAAN) is AvalonBackend


# ---------------------------------------------------------------------------
# OpOutcome semantics.
# ---------------------------------------------------------------------------
def test_op_outcome_bool_and_ok():
    good = OpOutcome(status=OP_SUCCESS)
    bad = OpOutcome(status=OP_UNREACHABLE)
    assert good.ok is True and bool(good) is True
    assert bad.ok is False and bool(bad) is False
    assert good.to_dict()["status"] == OP_SUCCESS


def test_op_status_vocabulary_is_the_task_named_set():
    assert set(avalon.OP_STATUSES) == {
        "success",
        "auth-denied",
        "api-not-allowed",
        "unreachable",
        "unsupported",
    }


# ---------------------------------------------------------------------------
# Reads.
# ---------------------------------------------------------------------------
def test_get_info_parses_prod_model_mac(monkeypatch):
    async def fake_version(ip, port=4028, timeout=5.0):
        return {
            "VERSION": [
                {
                    "PROD": "AvalonMiner 1066",
                    "MODEL": "1066",
                    "VERSION": "20121401_aef7d21",
                    "MAC": "aa:bb:cc:dd:ee:ff",
                }
            ]
        }

    monkeypatch.setattr(avalon, "get_version", fake_version)

    miner = _miner()
    out = asyncio.run(AvalonBackend().get_info(miner))
    assert out.make == MinerMake.CANAAN
    assert out.model == "AvalonMiner 1066"
    assert out.firmware_version == "20121401_aef7d21"
    assert out.mac == "aa:bb:cc:dd:ee:ff"


def test_get_status_parses_summary_and_stats_telemetry(monkeypatch):
    async def fake_summary(ip, port=4028, timeout=5.0):
        return {
            "SUMMARY": [
                {
                    "MHS av": 31000000,  # 31 PH/s-ish in MHS → 31000 GH/s
                    "Accepted": 1200,
                    "Rejected": 3,
                    "Hardware Errors": 7,
                    "Elapsed": 86400,
                }
            ]
        }

    async def fake_stats(ip, port=4028, timeout=5.0):
        return {
            "STATS": [
                {
                    "STATS": 0,
                    "ID": "AVA100",
                    "MM ID0": (
                        "Ver[8311] DNA[01] Elapsed[86400] TMax[78] Temp[42] "
                        "Fan1[3120] Fan2[3180] PS[0 1220 1210 50 3450 1230] "
                        "MGHS[15500.5]"
                    ),
                }
            ]
        }

    monkeypatch.setattr(avalon, "get_summary", fake_summary)
    monkeypatch.setattr(avalon, "get_stats", fake_stats)

    status = asyncio.run(AvalonBackend().get_status(_miner()))
    assert status.hashrate_ghs == pytest.approx(31000.0)
    assert status.accepted == 1200
    assert status.rejected == 3
    assert status.hw_errors == 7
    assert status.uptime == 86400
    assert status.temps == [78.0]
    assert status.fan_speeds == [3120, 3180]
    assert status.power_w == pytest.approx(3450.0)


def test_parse_bracketed_handles_multi_token_and_adjacent_keys():
    parsed = AvalonBackend._parse_bracketed("TMax[78] PS[0 1 2 3 4 5] Fan1[3120]")
    assert parsed["TMax"] == ["78"]
    assert parsed["PS"] == ["0", "1", "2", "3", "4", "5"]
    assert parsed["Fan1"] == ["3120"]


def test_get_pools_parses_cgminer_pools(monkeypatch):
    async def fake_pools(ip, port=4028, timeout=5.0):
        return {
            "POOLS": [
                {"URL": "stratum+tcp://a:3333", "User": "w.a", "Pass": "x"},
                {"URL": "stratum+tcp://b:3333", "User": "w.b", "Pass": "y"},
            ]
        }

    monkeypatch.setattr(avalon, "api_get_pools", fake_pools)

    pools = asyncio.run(AvalonBackend().get_pools(_miner()))
    assert pools == [
        PoolConfig(url="stratum+tcp://a:3333", worker="w.a", password="x"),
        PoolConfig(url="stratum+tcp://b:3333", worker="w.b", password="y"),
    ]


def test_get_pools_empty_on_no_reply(monkeypatch):
    async def fake_pools(ip, port=4028, timeout=5.0):
        return None

    monkeypatch.setattr(avalon, "api_get_pools", fake_pools)
    assert asyncio.run(AvalonBackend().get_pools(_miner())) == []


def test_get_logs_raises_not_implemented():
    with pytest.raises(NotImplementedError):
        asyncio.run(AvalonBackend().get_logs(_miner()))


def test_get_config_workmode_reads_back(monkeypatch):
    _patch_open_connection(
        monkeypatch,
        reply=_status_json(ASCSET_OK := 119, msg="ASC 0 set info: workmode[1]"),
    )
    value = asyncio.run(AvalonBackend().get_config(_miner(), "workmode"))
    assert value == "1"


def test_get_config_unknown_key_returns_none(monkeypatch):
    assert asyncio.run(AvalonBackend().get_config(_miner(), "no_such_key")) is None


# ---------------------------------------------------------------------------
# Writes — each op + each structured-outcome variant.
# ---------------------------------------------------------------------------
def test_set_pools_op_success_sends_setpool_pipe(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "ASC set OK"))
    pools = [PoolConfig(url="stratum+tcp://pool:3333", worker="worker.1", password="pw")]

    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))

    assert outcome.status == OP_SUCCESS
    assert outcome.device_contact is True
    assert outcome.op == "set_pools"
    # The exact pipe line was written, mirroring ascset.rs.
    assert sink and sink[0] == (b"ascset|0,setpool,root,root,stratum+tcp://pool:3333,worker.1,pw\n")


def test_set_pools_op_empty_pools_is_unsupported(monkeypatch):
    # No socket should be opened.
    def boom(*a, **k):  # pragma: no cover - must not be called
        raise AssertionError("open_connection should not be called")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), []))
    assert outcome.status == OP_UNSUPPORTED


def test_set_pools_op_unreachable(monkeypatch):
    _patch_open_connection(monkeypatch, reply=None, refuse=True)
    pools = [PoolConfig(url="u", worker="w", password="p")]
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))
    assert outcome.status == OP_UNREACHABLE
    assert outcome.device_contact is False


def test_set_pools_op_ascset_error_is_api_not_allowed(monkeypatch):
    _patch_open_connection(monkeypatch, reply=_status_json(120, "Ascset error", letter="E"))
    pools = [PoolConfig(url="u", worker="w", password="p")]
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))
    assert outcome.status == OP_API_NOT_ALLOWED
    assert outcome.device_contact is True


def test_reboot_op_success_on_dropped_connection(monkeypatch):
    # Reboot drops the connection — no reply bytes — but is still a success.
    sink = _patch_open_connection(monkeypatch, reply=b"")
    outcome = asyncio.run(AvalonBackend().reboot_op(_miner()))
    assert outcome.status == OP_SUCCESS
    assert outcome.device_contact is True
    assert sink and sink[0] == b"ascset|0,reboot,0\n"


def test_reboot_op_unreachable(monkeypatch):
    _patch_open_connection(monkeypatch, reply=None, refuse=True)
    outcome = asyncio.run(AvalonBackend().reboot_op(_miner()))
    assert outcome.status == OP_UNREACHABLE


def test_set_led_op_success(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "LED[1]"))
    outcome = asyncio.run(AvalonBackend().set_led_op(_miner(), True))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,led,1-1\n"


def test_set_workmode_op_success(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "workmode[1]"))
    outcome = asyncio.run(AvalonBackend().set_workmode_op(_miner(), 1))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,workmode,1\n"


def test_set_frequency_op_is_unsupported_not_raw_worklevel(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("per-MHz frequency must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_frequency_op(_miner(), 600))
    assert outcome.status == OP_UNSUPPORTED
    assert outcome.device_contact is False
    assert "per-MHz frequency" in outcome.message


def test_set_hashpower_op_success(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "PS off"))
    outcome = asyncio.run(AvalonBackend().set_hashpower_op(_miner(), 0))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,hashpower,0\n"


def test_set_voltage_op_is_unsupported(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("voltage must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_voltage_op(_miner(), 1250))
    assert outcome.status == OP_UNSUPPORTED
    assert outcome.device_contact is False


def test_set_fan_op_is_unsupported(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("fan must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_fan_op(_miner(), 80))
    assert outcome.status == OP_UNSUPPORTED


# ---------------------------------------------------------------------------
# set_config_op dispatch + plain-envelope fallback.
# ---------------------------------------------------------------------------
def test_set_config_op_dispatches_workmode(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "workmode[0]"))
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "workmode", "0"))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,workmode,0\n"


def test_set_config_op_dispatches_explicit_worklevel_index(monkeypatch):
    sink = _patch_open_connection(monkeypatch, reply=_status_json(119, "worklevel[3]"))
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "worklevel", "3"))
    assert outcome.status == OP_SUCCESS
    assert sink[0] == b"ascset|0,worklevel,3\n"


def test_set_config_op_frequency_is_unsupported_not_raw_worklevel(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("frequency config must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "frequency_mhz", "600"))
    assert outcome.status == OP_UNSUPPORTED
    assert outcome.device_contact is False


def test_set_config_op_unknown_key_is_unsupported(monkeypatch):
    def boom(*a, **k):  # pragma: no cover
        raise AssertionError("unknown key must not contact the miner")

    monkeypatch.setattr(avalon.asyncio, "open_connection", boom)
    outcome = asyncio.run(AvalonBackend().set_config_op(_miner(), "bogus", "1"))
    assert outcome.status == OP_UNSUPPORTED


def test_plain_status_envelope_parses_to_success(monkeypatch):
    plain = b"STATUS=S,When=1,Code=119,Msg=ASC 0 set OK,Description=cgminer|"
    _patch_open_connection(monkeypatch, reply=plain)
    outcome = asyncio.run(AvalonBackend().set_led_op(_miner(), False))
    assert outcome.status == OP_SUCCESS
    assert outcome.device_contact is True


def test_reachable_but_garbage_reply_is_api_not_allowed(monkeypatch):
    _patch_open_connection(monkeypatch, reply=b"not a status envelope at all")
    pools = [PoolConfig(url="u", worker="w", password="p")]
    outcome = asyncio.run(AvalonBackend().set_pools_op(_miner(), pools))
    assert outcome.status == OP_API_NOT_ALLOWED
    assert outcome.device_contact is True


# ---------------------------------------------------------------------------
# Protocol bool shims keep working for existing bool call sites.
# ---------------------------------------------------------------------------
def test_protocol_bool_shims(monkeypatch):
    _patch_open_connection(monkeypatch, reply=_status_json(119, "OK"))
    backend = AvalonBackend()
    miner = _miner()
    pools = [PoolConfig(url="u", worker="w", password="p")]
    assert asyncio.run(backend.set_pools(miner, pools)) is True
    assert asyncio.run(backend.set_config(miner, "workmode", "1")) is True


def test_protocol_bool_shim_false_on_unreachable(monkeypatch):
    _patch_open_connection(monkeypatch, reply=None, refuse=True)
    backend = AvalonBackend()
    pools = [PoolConfig(url="u", worker="w", password="p")]
    assert asyncio.run(backend.set_pools(_miner(), pools)) is False
