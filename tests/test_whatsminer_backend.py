"""Offline tests for the WhatsMiner (MicroBT) BTMiner-V2 backend.

All socket + crypto IO is exercised in-process. The transport is stubbed by
monkeypatching ``WhatsMinerBackend._send_raw`` / ``_api_command`` so no live
miner is contacted. Token derivation is pinned against a known vector
(derived from the live ``get_token`` sample in the WhatsMiner M60S RE doc and
cross-checked against passlib's ``md5_crypt`` during development).
"""

from __future__ import annotations

import asyncio
import base64
import json

import pytest

from dcent_toolbox.backends.whatsminer import (
    OUTCOME_API_NOT_ALLOWED,
    OUTCOME_AUTH_DENIED,
    OUTCOME_SUCCESS,
    OUTCOME_UNREACHABLE,
    OUTCOME_UNSUPPORTED,
    OpOutcome,
    WhatsMinerBackend,
    WhatsMinerToken,
    _aes_ecb_encrypt,
    md5_crypt,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake, PoolConfig


def _run(coro):
    return asyncio.run(coro)


def _miner(ip="192.168.1.50", *, owner_password="", credentials=None):
    return Miner(
        ip=ip,
        firmware=FirmwareType.STOCK_WHATSMINER,
        owner_password=owner_password,
        credentials=credentials,
    )


# ---------------------------------------------------------------------------
# md5_crypt + token derivation (pinned vectors)
# ---------------------------------------------------------------------------

def test_md5_crypt_matches_known_vectors():
    # $1$ modular crypt strings (independently verified against passlib).
    assert md5_crypt("password", "abcdefgh") == \
        "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"
    assert md5_crypt("", "salt1234") == \
        "$1$salt1234$V2SAUNwQsj4HLBzTlIIiU1"
    # Salt is capped at 8 chars (BTMiner salts are <= 8).
    assert md5_crypt("admin", "/kUS6ish").startswith("$1$/kUS6ish$")


def test_derive_token_pinned_vector():
    """Token derivation from the live RE-doc get_token sample.

    get_token → {time:7693, salt:/kUS6ish, newsalt:IikPj5YH}, admin pw 'admin'.
    """
    backend = WhatsMinerBackend()
    token = backend._derive_token(
        {"time": "7693", "salt": "/kUS6ish", "newsalt": "IikPj5YH"},
        "admin",
    )
    assert isinstance(token, WhatsMinerToken)
    # AES-256 → 32-byte key.
    assert len(token.aes_key) == 32
    assert token.aes_key.hex() == (
        "412eb49363f577926c91424d015efbd4399a295dbd865ffadb2ec11adbbc989f"
    )
    assert token.sign == "o7IG.uP3tlA2Ivkm2gzRE/"
    assert token.time == "7693"


def test_hash_part_extracts_fourth_field():
    s = "$1$/kUS6ish$5Bh4awyD38PdVdwuoNK6x/"
    assert WhatsMinerBackend._hash_part(s) == "5Bh4awyD38PdVdwuoNK6x/"


# ---------------------------------------------------------------------------
# AES-256-ECB envelope shape (null-padding, base64, sign+token injected)
# ---------------------------------------------------------------------------

def test_build_enc_payload_roundtrips_and_injects_sign():
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    token = WhatsMinerToken(
        aes_key=bytes.fromhex(
            "412eb49363f577926c91424d015efbd4399a295dbd865ffadb2ec11adbbc989f"
        ),
        sign="o7IG.uP3tlA2Ivkm2gzRE/",
        time="7693",
        salt="/kUS6ish",
        newsalt="IikPj5YH",
    )
    env = WhatsMinerBackend._build_enc_payload(token, {"cmd": "reboot"})
    assert env["enc"] == 1
    ciphertext = base64.b64decode(env["data"])
    # NULL-padded to a 16-byte boundary.
    assert len(ciphertext) % 16 == 0

    decryptor = Cipher(algorithms.AES(token.aes_key), modes.ECB()).decryptor()
    plain = (decryptor.update(ciphertext) + decryptor.finalize()).rstrip(b"\x00")
    body = json.loads(plain)
    assert body["cmd"] == "reboot"
    assert body["sign"] == token.sign
    assert body["token"] == "7693"


def test_aes_ecb_null_pads_to_block():
    key = b"\x00" * 32
    ct = _aes_ecb_encrypt(key, b"abc")
    assert len(ct) == 16  # padded up to one block
    ct2 = _aes_ecb_encrypt(key, b"0123456789abcdef")  # exactly one block
    assert len(ct2) == 16


# ---------------------------------------------------------------------------
# Read path — hashrate unit handling against real BTMiner summary keys
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("summary,expected_ghs", [
    ({"MHS av": 185000}, 185.0),          # MH/s → GH/s
    ({"MHS 5s": 92000}, 92.0),
    ({"HS RT": 185121}, 185.121),         # HS RT is MH/s on BTMiner
    ({"GHS 5s": 185.0}, 185.0),           # already GH/s — no /1000
    ({"GHS av": 100.5, "MHS av": 999}, 100.5),  # prefer GH/s key
    ({}, 0.0),
])
def test_summary_hashrate_unit_handling(summary, expected_ghs):
    assert WhatsMinerBackend._summary_hashrate_ghs(summary) == pytest.approx(expected_ghs)


def test_get_status_parses_real_summary(monkeypatch):
    backend = WhatsMinerBackend()
    real_summary = {
        "STATUS": "S",
        "Msg": {
            "Elapsed": 72083, "MHS av": 185000, "HS RT": 185121,
            "Power": 96.49, "Uptime": 72083, "Env Temp": 27.687,
            "Fan Speed In": 1435, "Fan Speed Out": 1435,
            "Chip Temp Max": 0, "Accepted": 12, "Rejected": 1,
            "Hardware Errors": 3,
        },
    }

    async def fake_api(self, ip, cmd, timeout=5.0):
        assert cmd == {"cmd": "summary"}
        return real_summary

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    status = _run(backend.get_status(_miner()))
    assert status.hashrate_ghs == pytest.approx(185.0)
    assert status.power_w == pytest.approx(96.49)
    assert status.uptime == 72083
    assert status.accepted == 12 and status.rejected == 1 and status.hw_errors == 3
    assert 27.687 in status.temps
    assert status.fan_speeds == [1435, 1435]


def test_get_info_sets_make_and_model(monkeypatch):
    backend = WhatsMinerBackend()
    replies = {
        "get_version": {"STATUS": "S", "Msg": {
            "api_ver": "2.2.2", "fw_ver": "20251121.18.Rel2",
            "platform": "H616", "miner_type": "M60S_VK10",
        }},
        "get_miner_info": {"STATUS": "S", "Msg": {
            "mac": "CE:01:19:00:8F:FE", "hostname": "WhatsMiner",
        }},
    }

    async def fake_api(self, ip, cmd, timeout=5.0):
        return replies.get(cmd["cmd"])

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    miner = _run(backend.get_info(_miner()))
    assert miner.make == MinerMake.MICROBT
    assert miner.model == "M60S_VK10"
    assert miner.firmware_version == "20251121.18.Rel2"
    assert miner.mac == "CE:01:19:00:8F:FE"
    assert miner.hostname == "WhatsMiner"


def test_get_pools_parses_cgminer_shape(monkeypatch):
    backend = WhatsMinerBackend()

    async def fake_api(self, ip, cmd, timeout=5.0):
        return {"STATUS": "S", "Msg": [
            {"URL": "stratum+tcp://pool:3333", "User": "wkr.1", "Pass": "x"},
        ]}

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    pools = _run(backend.get_pools(_miner()))
    assert len(pools) == 1
    assert pools[0].url == "stratum+tcp://pool:3333"
    assert pools[0].worker == "wkr.1"


def test_get_psu_and_error_code(monkeypatch):
    backend = WhatsMinerBackend()
    replies = {
        "get_psu": {"STATUS": "S", "Msg": {"name": "P221B", "vin": "20850"}},
        "get_error_code": {"STATUS": "S", "Msg": {
            "error_code": [{"541": "2026-04-09 12:11:26"}],
        }},
    }

    async def fake_api(self, ip, cmd, timeout=5.0):
        return replies.get(cmd["cmd"])

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    psu = _run(backend.get_psu(_miner()))
    assert psu["name"] == "P221B"
    codes = _run(backend.get_error_code(_miner()))
    assert codes == [{"541": "2026-04-09 12:11:26"}]


# ---------------------------------------------------------------------------
# Write path — request shapes via a capturing transport stub
# ---------------------------------------------------------------------------

class _CaptureTransport:
    """Records the encrypted payload sent and decrypts it for inspection."""

    def __init__(self, *, token_reply=None, write_reply=None):
        self.token_reply = token_reply or {
            "STATUS": "S",
            "Msg": {"time": "7693", "salt": "/kUS6ish", "newsalt": "IikPj5YH"},
        }
        self.write_reply = write_reply or {"STATUS": "S", "Msg": "ok"}
        self.sent_envelopes = []
        self.token = None

    def install(self, monkeypatch, backend_cls=WhatsMinerBackend):
        outer = self

        async def fake_api(self, ip, cmd, timeout=5.0):
            # plaintext reads — only get_token in the write flow
            if cmd.get("cmd") == "get_token":
                return outer.token_reply
            return None

        async def fake_send_raw(self, ip, payload, timeout=5.0):
            if payload.get("enc") == 1:
                outer.sent_envelopes.append(payload)
                return outer.write_reply
            return None

        monkeypatch.setattr(backend_cls, "_api_command", fake_api)
        monkeypatch.setattr(backend_cls, "_send_raw", fake_send_raw)

    def last_decrypted(self):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        assert self.sent_envelopes, "no encrypted envelope captured"
        token = WhatsMinerBackend()._derive_token(
            self.token_reply["Msg"], "passwd",
        )
        ct = base64.b64decode(self.sent_envelopes[-1]["data"])
        dec = Cipher(algorithms.AES(token.aes_key), modes.ECB()).decryptor()
        plain = (dec.update(ct) + dec.finalize()).rstrip(b"\x00")
        return json.loads(plain)


def test_set_pools_op_request_shape(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")  # <=8 bytes, non-default
    pools = [
        PoolConfig(url="stratum+tcp://a:3333", worker="w1", password="x"),
        PoolConfig(url="stratum+tcp://b:3333", worker="w2", password=""),
    ]
    outcome = _run(backend.set_pools_op(miner, pools))
    assert outcome.status == OUTCOME_SUCCESS and outcome.ok
    body = cap.last_decrypted()
    assert body["cmd"] == "update_pools"
    assert body["pool1"] == "stratum+tcp://a:3333"
    assert body["worker1"] == "w1" and body["passwd1"] == "x"
    assert body["pool2"] == "stratum+tcp://b:3333"
    assert body["passwd2"] == "x"  # empty pw → default 'x'
    assert body["sign"] and body["token"] == "7693"


def test_reboot_op_request_shape(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    outcome = _run(WhatsMinerBackend().reboot_op(_miner(owner_password="passwd")))
    assert outcome.ok
    assert cap.last_decrypted()["cmd"] == "reboot"


def test_power_modes_and_pct_request_shapes(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")

    _run(backend.set_power_mode_op(miner, "low"))
    assert cap.last_decrypted()["cmd"] == "set_low_power"
    _run(backend.set_power_mode_op(miner, "normal"))
    assert cap.last_decrypted()["cmd"] == "set_normal_power"
    _run(backend.set_power_mode_op(miner, "high"))
    assert cap.last_decrypted()["cmd"] == "set_high_power"

    _run(backend.set_power_pct_op(miner, 80))
    body = cap.last_decrypted()
    assert body["cmd"] == "set_power_pct" and body["percent"] == "80"


def test_power_off_on_and_factory_reset_shapes(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")

    _run(backend.power_off_op(miner))
    body = cap.last_decrypted()
    assert body["cmd"] == "power_off" and body["respbefore"] == "true"
    _run(backend.power_on_op(miner))
    assert cap.last_decrypted()["cmd"] == "power_on"
    _run(backend.factory_reset_op(miner))
    assert cap.last_decrypted()["cmd"] == "factory_reset"


def test_set_target_freq_and_net_config_and_led_shapes(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")

    _run(backend.set_target_freq_op(miner, -10))
    body = cap.last_decrypted()
    assert body["cmd"] == "set_target_freq" and body["percent"] == "-10"

    _run(backend.net_config_op(miner, dhcp=True))
    assert cap.last_decrypted()["param"] == "dhcp"

    _run(backend.net_config_op(
        miner, dhcp=False, ip="10.0.0.5", mask="255.255.255.0", gate="10.0.0.1",
    ))
    body = cap.last_decrypted()
    assert body["cmd"] == "net_config" and body["ip"] == "10.0.0.5"

    _run(backend.set_led_op(miner, auto=True))
    assert cap.last_decrypted()["param"] == "auto"


def test_set_config_op_routes_known_keys(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")

    _run(backend.set_config_op(miner, "power_pct", "75"))
    assert cap.last_decrypted()["cmd"] == "set_power_pct"
    _run(backend.set_config_op(miner, "power_mode", "low"))
    assert cap.last_decrypted()["cmd"] == "set_low_power"


# ---------------------------------------------------------------------------
# Out-of-range / unsupported validation (no device contact)
# ---------------------------------------------------------------------------

def test_set_power_pct_out_of_range_fails_closed():
    out = _run(WhatsMinerBackend().set_power_pct_op(_miner(owner_password="passwd"), 150))
    assert out.status == OUTCOME_UNSUPPORTED and not out.ok
    assert not out.device_contact


def test_set_target_freq_out_of_range_fails_closed():
    out = _run(WhatsMinerBackend().set_target_freq_op(_miner(owner_password="passwd"), 500))
    assert out.status == OUTCOME_UNSUPPORTED


def test_unknown_power_mode_unsupported():
    out = _run(WhatsMinerBackend().set_power_mode_op(_miner(owner_password="passwd"), "turbo"))
    assert out.status == OUTCOME_UNSUPPORTED


def test_set_config_op_unknown_key_unsupported():
    out = _run(WhatsMinerBackend().set_config_op(_miner(owner_password="passwd"), "fan_speed", "60"))
    assert out.status == OUTCOME_UNSUPPORTED
    assert "not mapped" in out.message


def test_set_pools_op_empty_unsupported():
    out = _run(WhatsMinerBackend().set_pools_op(_miner(owner_password="passwd"), []))
    assert out.status == OUTCOME_UNSUPPORTED


# ---------------------------------------------------------------------------
# Structured failure outcomes — the load-bearing "why" paths
# ---------------------------------------------------------------------------

def test_default_pw_write_api_disabled_is_api_not_allowed(monkeypatch):
    """The default-pw precondition: daemon returns 'can't access write cmd'."""
    async def fake_api(self, ip, cmd, timeout=5.0):
        if cmd.get("cmd") == "get_token":
            return {"STATUS": "S", "Msg": {
                "time": "7693", "salt": "/kUS6ish", "newsalt": "IikPj5YH",
            }}
        return None

    async def fake_send_raw(self, ip, payload, timeout=5.0):
        # Daemon refuses the write — write API not enabled on default pw.
        return {"STATUS": "E", "Msg": "can't access write cmd"}

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    monkeypatch.setattr(WhatsMinerBackend, "_send_raw", fake_send_raw)

    out = _run(WhatsMinerBackend().reboot_op(_miner(owner_password="admin")))
    assert out.status == OUTCOME_API_NOT_ALLOWED and not out.ok
    assert "WhatsMiner Tool" in out.message  # precondition surfaced
    assert "8 byte" in out.message or "8-byte" in out.message


def test_no_admin_password_is_auth_denied():
    """No password at all → auth-denied, NO device contact."""
    out = _run(WhatsMinerBackend().reboot_op(_miner()))  # no owner_password
    assert out.status == OUTCOME_AUTH_DENIED and not out.ok
    assert out.device_contact is False
    assert "WhatsMiner Tool" in out.message


def test_overlong_password_is_auth_denied():
    """A >8-byte password can't be the real write-API pw → fail closed."""
    out = _run(WhatsMinerBackend().reboot_op(_miner(owner_password="waytoolongpassword")))
    assert out.status == OUTCOME_AUTH_DENIED and not out.ok
    assert out.device_contact is False
    assert "8-byte" in out.message


def test_token_fetch_failure_is_unreachable(monkeypatch):
    async def fake_api(self, ip, cmd, timeout=5.0):
        return None  # daemon never answers get_token

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    out = _run(WhatsMinerBackend().reboot_op(_miner(owner_password="passwd")))
    assert out.status == OUTCOME_UNREACHABLE and not out.ok
    assert out.device_contact is True


def test_credentials_tuple_supplies_admin_password(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    # credentials = (user, password); the password field is the admin pw.
    miner = _miner(credentials=("admin", "passwd"))
    out = _run(WhatsMinerBackend().reboot_op(miner))
    assert out.ok
    assert cap.last_decrypted()["cmd"] == "reboot"


def test_classify_reply_token_error_is_auth_denied():
    out = WhatsMinerBackend._classify_reply(
        {"STATUS": "E", "Msg": "token check failed"}, "reboot",
    )
    assert out.status == OUTCOME_AUTH_DENIED


def test_classify_reply_status_i_is_not_write_success():
    out = WhatsMinerBackend._classify_reply(
        {"STATUS": "I", "Msg": "informational only"}, "reboot",
    )
    assert out.status == OUTCOME_API_NOT_ALLOWED
    assert out.ok is False


def test_classify_reply_none_is_unreachable():
    out = WhatsMinerBackend._classify_reply(None, "reboot")
    assert out.status == OUTCOME_UNREACHABLE and out.device_contact


def test_op_outcome_bool_and_dict():
    ok = OpOutcome(status=OUTCOME_SUCCESS, message="ok", command="reboot")
    assert bool(ok) is True and ok.ok is True
    bad = OpOutcome(status=OUTCOME_AUTH_DENIED, message="nope")
    assert bool(bad) is False
    d = ok.to_dict()
    assert d["status"] == "success" and d["ok"] is True and d["vendor"] == "microbt"


# ---------------------------------------------------------------------------
# Protocol bool shims delegate to structured outcomes (no regression)
# ---------------------------------------------------------------------------

def test_bool_shims_return_outcome_ok(monkeypatch):
    cap = _CaptureTransport()
    cap.install(monkeypatch)
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")
    assert _run(backend.reboot(miner)) is True
    assert _run(backend.set_pools(
        miner, [PoolConfig(url="stratum+tcp://a:3333", worker="w", password="x")],
    )) is True


def test_bool_shim_set_pools_returns_false_on_failure():
    # No password → set_pools (bool shim) must be False, not raise.
    backend = WhatsMinerBackend()
    assert _run(backend.set_pools(
        _miner(), [PoolConfig(url="stratum+tcp://a:3333", worker="w", password="x")],
    )) is False


def test_set_config_bool_shim_unknown_key_false():
    assert _run(WhatsMinerBackend().set_config(
        _miner(owner_password="passwd"), "nonsense", "1",
    )) is False


# ---------------------------------------------------------------------------
# Backend is registered for STOCK_WHATSMINER and never mis-routes
# ---------------------------------------------------------------------------

def test_backend_registered_for_whatsminer():
    from dcent_toolbox.backends import get_backend
    backend = get_backend(_miner())
    assert isinstance(backend, WhatsMinerBackend)


# ---------------------------------------------------------------------------
# _send_raw response-size cap — a hostile/never-closing daemon must not be
# read unboundedly (mirrors cgminer_api.py's MAX_RESPONSE_SIZE bound).
# ---------------------------------------------------------------------------

class _BoundlessReader:
    """Fake StreamReader that would yield far more than MAX_RESPONSE_SIZE.

    Counts ``read`` calls so a test can prove the loop stopped at the cap
    instead of draining every chunk. Returns EOF only after ``max_chunks``
    so a *missing* cap fails the assertion cleanly instead of hanging forever.
    """

    def __init__(self, chunk=b"x" * 4096, max_chunks=600):
        self.chunk = chunk
        self.max_chunks = max_chunks
        self.calls = 0

    async def read(self, n):
        self.calls += 1
        if self.calls > self.max_chunks:
            return b""
        return self.chunk


class _FakeWriter:
    def write(self, data):
        pass

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


def test_send_raw_caps_response_at_max_response_size(monkeypatch):
    from dcent_toolbox.backends import whatsminer as wm

    reader = _BoundlessReader(max_chunks=600)
    writer = _FakeWriter()

    async def fake_open_connection(ip, port):
        return reader, writer

    monkeypatch.setattr(wm.asyncio, "open_connection", fake_open_connection)

    result = _run(WhatsMinerBackend()._send_raw("10.0.0.1", {"cmd": "summary"}))

    # The read loop must stop once it reaches MAX_RESPONSE_SIZE — NOT drain all
    # 600 chunks (which an unbounded `while True:` loop would).
    max_reads = wm.MAX_RESPONSE_SIZE // 4096 + 2
    assert reader.calls <= max_reads
    assert reader.calls < reader.max_chunks  # proves it stopped early
    # Bounded data still flows through the parser (non-JSON → wrapped dict).
    assert isinstance(result, dict)


# ---------------------------------------------------------------------------
# B9 protocol hardening regressions (no unhandled ValueError / token refusal)
# ---------------------------------------------------------------------------

def test_set_config_op_non_integer_and_bool_fail_closed():
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")
    for key in ("power_pct", "target_freq"):
        out = _run(backend.set_config_op(miner, key, "not-a-number"))
        assert out.status == OUTCOME_UNSUPPORTED and not out.ok and not out.device_contact
    assert _run(backend.set_power_pct_op(miner, True)).status == OUTCOME_UNSUPPORTED  # type: ignore[arg-type]
    assert _run(backend.set_target_freq_op(miner, False)).status == OUTCOME_UNSUPPORTED  # type: ignore[arg-type]


def test_get_token_write_disabled_is_classified_api_not_allowed(monkeypatch):
    async def fake_api(self, ip, cmd, timeout=5.0):
        return {"STATUS": "E", "Msg": "can't access write cmd"}

    monkeypatch.setattr(WhatsMinerBackend, "_api_command", fake_api)
    out = _run(WhatsMinerBackend().reboot_op(_miner(owner_password="admin")))
    assert out.status == OUTCOME_API_NOT_ALLOWED and not out.ok
    assert "WhatsMiner Tool" in out.message


def test_set_pools_op_rejects_empty_or_control_char_fields():
    backend = WhatsMinerBackend()
    miner = _miner(owner_password="passwd")
    for bad in (
        PoolConfig(url="", worker="w1", password="x"),
        PoolConfig(url="stratum+tcp://a:3333", worker="", password="x"),
        PoolConfig(url="stratum+tcp://a:3333\n", worker="w1", password="x"),
        PoolConfig(url="stratum+tcp://a:3333", worker="w1\x00", password="x"),
    ):
        out = _run(backend.set_pools_op(miner, [bad]))
        assert out.status == OUTCOME_UNSUPPORTED and not out.device_contact


def test_send_raw_wraps_non_dict_json_reply(monkeypatch):
    from dcent_toolbox.backends import whatsminer as wm

    class _ListReader:
        def __init__(self):
            self.sent = False

        async def read(self, n):
            if self.sent:
                return b""
            self.sent = True
            return b"[1, 2, 3]"

    async def fake_open(ip, port):
        return _ListReader(), _FakeWriter()

    monkeypatch.setattr(wm.asyncio, "open_connection", fake_open)
    res = _run(WhatsMinerBackend()._send_raw("10.0.0.1", {"cmd": "summary"}))
    assert isinstance(res, dict) and res["STATUS"] == "E"
