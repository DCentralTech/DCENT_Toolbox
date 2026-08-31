"""Unit tests for the BT-2 privileged-write CGMiner transport.

Covers, for every new write command:

* the exact JSON request encoding put on the wire (``{"command":...,
  "parameter":...}``), including the ascset pipe-tail parameter, and
* the STATUS-reply parser mapping replies to a structured
  :class:`CgResult` (success / permission-denied / api-error /
  transport-error / bad-response), and
* the error distinction: a *device refusal* (api-error /
  permission-denied) is never confused with an *unreachable miner*
  (transport-error).

No live miner is contacted — ``asyncio.open_connection`` is replaced with
an in-memory fake reader/writer pair. Tests use ``asyncio.run`` directly
(same style as ``test_scanner_accuracy``), so they are robust to the
Windows SelectorEventLoop policy pinned in ``conftest``.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from dcent_toolbox.transport import cgminer_api
from dcent_toolbox.transport.cgminer_api import (
    CgResult,
    CgStatus,
    add_pool,
    ascset,
    ascset_parameter,
    cgminer_write,
    disable_pool,
    enable_pool,
    parse_status_reply,
    remove_pool,
    restart,
    switch_pool,
)


# --------------------------------------------------------------------------- #
# Fake socket transport                                                        #
# --------------------------------------------------------------------------- #
class _FakeWriter:
    def __init__(self) -> None:
        self.sent = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        self.sent += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class _FakeReader:
    """Feeds the canned reply in one chunk, then EOF."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._done = False

    async def read(self, _n: int) -> bytes:
        if self._done:
            return b""
        self._done = True
        return self._payload


class _HangingReader:
    """Never returns data — forces the read timeout path."""

    async def read(self, _n: int) -> bytes:
        await asyncio.sleep(3600)
        return b""


def _patch_connection(monkeypatch, *, payload=None, reader=None, raise_on_connect=None):
    """Install a fake ``asyncio.open_connection`` and capture the writer.

    Returns a dict that, after the call, holds ``writer`` so tests can
    inspect the bytes that were sent.
    """
    captured: dict[str, _FakeWriter] = {}

    async def _fake_open_connection(ip, port):
        if raise_on_connect is not None:
            raise raise_on_connect
        writer = _FakeWriter()
        captured["writer"] = writer
        captured["ip"] = ip
        captured["port"] = port
        rdr = reader if reader is not None else _FakeReader(payload or b"")
        return rdr, writer

    monkeypatch.setattr(cgminer_api.asyncio, "open_connection", _fake_open_connection)
    return captured


def _status_reply(letter="S", code=22, msg="ok", *, payload_key=None, extra=None):
    obj = {"STATUS": "...", "id": 1}
    status = {"STATUS": letter, "When": 1, "Code": code, "Msg": msg, "Description": "cgminer"}
    obj["STATUS"] = [status]
    if extra:
        status.update(extra)
    if payload_key:
        obj[payload_key] = []
    return json.dumps(obj).encode()


# --------------------------------------------------------------------------- #
# Request-encoding tests                                                        #
# --------------------------------------------------------------------------- #
def test_add_pool_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S", 55, "Added pool 3"))
    res = asyncio.run(add_pool("10.0.0.5", "stratum+tcp://pool.example:3333", "wrk", "x"))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {
        "command": "addpool",
        "parameter": "stratum+tcp://pool.example:3333,wrk,x",
    }
    assert res.ok and res.status is CgStatus.SUCCESS


def test_switch_pool_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S", 90, "Switching"))
    asyncio.run(switch_pool("10.0.0.5", 2))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {"command": "switchpool", "parameter": "2"}


def test_remove_pool_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S", 68, "Removed"))
    asyncio.run(remove_pool("10.0.0.5", 1))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {"command": "removepool", "parameter": "1"}


def test_enable_pool_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S", 47, "Enabled"))
    asyncio.run(enable_pool("10.0.0.5", 0))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {"command": "enablepool", "parameter": "0"}


def test_disable_pool_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S", 48, "Disabled"))
    asyncio.run(disable_pool("10.0.0.5", 0))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {"command": "disablepool", "parameter": "0"}


def test_restart_request_encoding_has_no_parameter(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S", 0, "restarting"))
    asyncio.run(restart("10.0.0.5"))
    sent = json.loads(cap["writer"].sent.decode())
    # restart takes no parameter — it must NOT appear in the request.
    assert sent == {"command": "restart"}
    assert "parameter" not in sent


def test_ascset_setpool_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("I", 119, "ASC 0 set OK"))
    asyncio.run(
        ascset(
            "10.0.0.5",
            "setpool",
            "root",
            "root",
            "stratum+tcp://solo.ckpool.org:3333",
            "bc1q.t",
            "x",
        )
    )
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {
        "command": "ascset",
        "parameter": ("0,setpool,root,root,stratum+tcp://solo.ckpool.org:3333,bc1q.t,x"),
    }


def test_ascset_reboot_request_encoding(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("I", 119, "ASC 0 set OK"))
    asyncio.run(ascset("10.0.0.5", "reboot", "0"))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {"command": "ascset", "parameter": "0,reboot,0"}


def test_ascset_board_index_is_honoured(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("I", 119, "ASC 1 set OK"))
    asyncio.run(ascset("10.0.0.5", "led", "1-1", board=1))
    sent = json.loads(cap["writer"].sent.decode())
    assert sent == {"command": "ascset", "parameter": "1,led,1-1"}


def test_ascset_parameter_mirrors_rust_encode():
    # Mirrors dcent-avalon-proto/src/ascset.rs encode() (minus the `ascset|`
    # token, which becomes the JSON command verb).
    assert ascset_parameter("reboot", "0") == "0,reboot,0"
    assert ascset_parameter("led", "1-1") == "0,led,1-1"
    assert ascset_parameter("workmode", "1") == "0,workmode,1"
    assert ascset_parameter("hashpower", "0") == "0,hashpower,0"
    assert (
        ascset_parameter("setpool", "root", "root", "stratum+tcp://x:3333", "w", "p")
        == "0,setpool,root,root,stratum+tcp://x:3333,w,p"
    )


# --------------------------------------------------------------------------- #
# STATUS-reply parsing tests                                                    #
# --------------------------------------------------------------------------- #
def test_parse_success_letter_s():
    reply = {"STATUS": [{"STATUS": "S", "Code": 119, "Msg": "ASC 0 set OK"}]}
    res = parse_status_reply(reply, command="ascset")
    assert res.status is CgStatus.SUCCESS
    assert res.ok is True
    assert res.code == 119
    assert res.status_letter == "S"
    assert res.command == "ascset"
    assert "ASC 0 set OK" in res.message


def test_parse_success_letters_i_and_w_count_as_success():
    for letter in ("I", "W"):
        reply = {"STATUS": [{"STATUS": letter, "Code": 1, "Msg": "noted"}]}
        res = parse_status_reply(reply)
        assert res.status is CgStatus.SUCCESS, letter
        assert res.ok is True


def test_parse_generic_error_letter_e_is_api_error():
    reply = {"STATUS": [{"STATUS": "E", "Code": 120, "Msg": "ASC 0 set failed"}]}
    res = parse_status_reply(reply, command="ascset")
    assert res.status is CgStatus.API_ERROR
    assert res.ok is False
    assert res.code == 120
    assert res.status_letter == "E"


def test_parse_fatal_letter_f_is_api_error():
    reply = {"STATUS": [{"STATUS": "F", "Code": 14, "Msg": "invalid command"}]}
    res = parse_status_reply(reply)
    assert res.status is CgStatus.API_ERROR
    assert res.ok is False


def test_parse_access_denied_code_45_is_permission_denied():
    reply = {"STATUS": [{"STATUS": "E", "Code": 45, "Msg": "Access denied to 'addpool' command"}]}
    res = parse_status_reply(reply, command="addpool")
    assert res.status is CgStatus.PERMISSION_DENIED
    assert res.ok is False
    assert res.code == 45


@pytest.mark.parametrize(
    "msg",
    [
        "API not allowed",
        "Command must be privileged",
        "API is read-only",
        "permission denied",
    ],
)
def test_parse_permission_phrases_classify_as_permission_denied(msg):
    # Even when the numeric code isn't 45, privilege wording is detected.
    reply = {"STATUS": [{"STATUS": "E", "Code": 999, "Msg": msg}]}
    res = parse_status_reply(reply)
    assert res.status is CgStatus.PERMISSION_DENIED, msg


def test_parse_single_status_dict_shape():
    # Some forks emit STATUS as a single object, not a list.
    reply = {"STATUS": {"STATUS": "S", "Code": 22, "Msg": "ok"}}
    res = parse_status_reply(reply)
    assert res.status is CgStatus.SUCCESS


def test_parse_multi_status_error_wins():
    # A multi-status reply where ANY sub-status is E/F must be an error.
    reply = {
        "STATUS": [
            {"STATUS": "S", "Code": 22, "Msg": "first ok"},
            {"STATUS": "E", "Code": 120, "Msg": "second failed"},
        ]
    }
    res = parse_status_reply(reply)
    assert res.status is CgStatus.API_ERROR
    assert res.status_letter == "E"


def test_parse_multi_status_uses_error_code_not_later_success_code():
    reply = {
        "STATUS": [
            {"STATUS": "E", "Code": 45, "Msg": "blocked"},
            {"STATUS": "S", "Code": 22, "Msg": "summary ok"},
        ]
    }
    res = parse_status_reply(reply, command="ascset")
    assert res.status is CgStatus.PERMISSION_DENIED
    assert res.status_letter == "E"
    assert res.code == 45
    assert "summary ok" not in res.message


def test_parse_no_status_object_is_bad_response():
    res = parse_status_reply({"VERSION": [{"CGMiner": "1.0"}]}, command="version")
    assert res.status is CgStatus.BAD_RESPONSE


def test_parse_none_reply_is_bad_response():
    res = parse_status_reply(None, command="addpool")
    assert res.status is CgStatus.BAD_RESPONSE


def test_parse_string_code_is_coerced():
    reply = {"STATUS": [{"STATUS": "E", "Code": "45", "Msg": "Access denied"}]}
    res = parse_status_reply(reply)
    assert res.code == 45
    assert res.status is CgStatus.PERMISSION_DENIED


# --------------------------------------------------------------------------- #
# Error distinction: device-refusal vs unreachable-miner                       #
# --------------------------------------------------------------------------- #
def test_connect_refused_is_transport_error(monkeypatch):
    _patch_connection(monkeypatch, raise_on_connect=ConnectionRefusedError())
    res = asyncio.run(add_pool("10.0.0.5", "url", "w", "p"))
    assert res.status is CgStatus.TRANSPORT_ERROR
    assert res.ok is False
    # Transport failure must NOT be mis-reported as a device api-error.
    assert res.status is not CgStatus.API_ERROR


def test_connect_timeout_is_transport_error(monkeypatch):
    _patch_connection(monkeypatch, raise_on_connect=asyncio.TimeoutError())
    res = asyncio.run(cgminer_write("10.0.0.5", "restart"))
    assert res.status is CgStatus.TRANSPORT_ERROR


def test_read_timeout_is_transport_error(monkeypatch):
    _patch_connection(monkeypatch, reader=_HangingReader())
    res = asyncio.run(switch_pool("10.0.0.5", 0, timeout=0.05))
    assert res.status is CgStatus.TRANSPORT_ERROR
    assert "timed out" in res.message.lower()


def test_empty_reply_is_transport_error(monkeypatch):
    # Socket opened, closed immediately with no data.
    _patch_connection(monkeypatch, payload=b"")
    res = asyncio.run(restart("10.0.0.5"))
    assert res.status is CgStatus.TRANSPORT_ERROR


def test_non_json_reply_is_bad_response(monkeypatch):
    _patch_connection(monkeypatch, payload=b"not json at all")
    res = asyncio.run(add_pool("10.0.0.5", "url", "w", "p"))
    assert res.status is CgStatus.BAD_RESPONSE


def test_trailing_nul_bytes_are_stripped(monkeypatch):
    payload = _status_reply("S", 55, "Added pool 0") + b"\x00\x00\x00"
    _patch_connection(monkeypatch, payload=payload)
    res = asyncio.run(add_pool("10.0.0.5", "url", "w", "p"))
    assert res.status is CgStatus.SUCCESS


def test_device_refusal_vs_unreachable_are_distinct(monkeypatch):
    # api-error (miner reachable, command refused)
    _patch_connection(monkeypatch, payload=_status_reply("E", 120, "ascset error"))
    refused = asyncio.run(ascset("10.0.0.5", "workmode", "1"))
    # transport-error (miner unreachable)
    _patch_connection(monkeypatch, raise_on_connect=OSError("no route to host"))
    unreachable = asyncio.run(ascset("10.0.0.5", "workmode", "1"))

    assert refused.status is CgStatus.API_ERROR
    assert unreachable.status is CgStatus.TRANSPORT_ERROR
    assert refused.status is not unreachable.status
    assert refused.ok is False and unreachable.ok is False


def test_writer_is_closed_on_success(monkeypatch):
    cap = _patch_connection(monkeypatch, payload=_status_reply("S"))
    asyncio.run(add_pool("10.0.0.5", "url", "w", "p"))
    assert cap["writer"].closed is True


# --------------------------------------------------------------------------- #
# CgResult shape                                                                #
# --------------------------------------------------------------------------- #
def test_cgresult_is_frozen():
    res = CgResult(status=CgStatus.SUCCESS)
    with pytest.raises(Exception):
        res.status = CgStatus.API_ERROR  # type: ignore[misc]


def test_cgstatus_values_are_stable_strings():
    # These are surfaced in JSON / proof-ladder envelopes — pin them.
    assert CgStatus.SUCCESS.value == "success"
    assert CgStatus.PERMISSION_DENIED.value == "permission-denied"
    assert CgStatus.API_ERROR.value == "api-error"
    assert CgStatus.TRANSPORT_ERROR.value == "transport-error"
    assert CgStatus.BAD_RESPONSE.value == "bad-response"


# --------------------------------------------------------------------------- #
# Read path is unchanged (byte-compat regression pin)                          #
# --------------------------------------------------------------------------- #
def test_read_path_still_returns_dict(monkeypatch):
    _patch_connection(
        monkeypatch,
        payload=json.dumps({"VERSION": [{"CGMiner": "1.0"}], "id": 1}).encode(),
    )
    out = asyncio.run(cgminer_api.get_version("10.0.0.5"))
    assert out == {"VERSION": [{"CGMiner": "1.0"}], "id": 1}


def test_read_path_returns_none_on_connect_failure(monkeypatch):
    _patch_connection(monkeypatch, raise_on_connect=ConnectionRefusedError())
    out = asyncio.run(cgminer_api.get_summary("10.0.0.5"))
    assert out is None
