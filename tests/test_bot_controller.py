"""Tests for the SAFE Telegram chat-ops bot (``core.bot``).

Everything is mocked — no real Telegram API, no backends, no miners. The
focus is the SECURITY model:

* OFF by default (no config / missing pieces → not runnable).
* Allowlist enforcement (non-allowlisted chats get a silent ``None`` reply
  and are logged; allowlisted chats are answered).
* Read commands work (status / miners / info / metrics / help) via an
  injected status provider.
* Destructive commands are REFUSED when control is disabled; when enabled
  they require an in-chat typed confirmation token before the op executes,
  and execute exactly once after the right token.
* Secret redaction: a bot token never appears in any outbound reply.
* Config loading from a mapping/file + env, with env override.
* The long-poll loop dispatches updates, acks offsets, and stays silent for
  non-allowlisted chats.
"""

from __future__ import annotations

import asyncio
import textwrap
from pathlib import Path

import pytest

from dcent_toolbox.core.bot import (
    BotConfig,
    BotController,
    DESTRUCTIVE_COMMANDS,
    READ_COMMANDS,
    load_bot_config,
)
from dcent_toolbox.core.bot.controller import parse_command
from dcent_toolbox.core.bot.telegram import (
    TelegramBotAPI,
    TelegramTransportUnavailable,
    extract_message,
    run_long_poll,
)


# ---------------------------------------------------------------------------
# Fixtures / helpers
# ---------------------------------------------------------------------------

SAMPLE_STATUS = {
    "fleet": {
        "total": 2,
        "online": 1,
        "hashrate_ghs": 104.2,
        "power_w": 3200.0,
        "shares_accepted": 50,
        "shares_rejected": 1,
    },
    "miners": [
        {
            "ip": "192.168.1.10",
            "model": "S19j Pro",
            "firmware": "braiinsos",
            "online": True,
            "hashrate_ghs": 104.2,
            "temp_max_c": 62.0,
            "power_w": 3200.0,
            "accepted": 50,
            "rejected": 1,
            "pool": "stratum+tcp://pool.example:3333",
        },
        {
            "ip": "192.168.1.11",
            "model": "S9",
            "firmware": "dcentos",
            "online": False,
            "hashrate_ghs": 0.0,
        },
    ],
}

TOKEN = "123456:AAFAKEbotTOKENvalue"


def _status_provider(payload=SAMPLE_STATUS):
    async def _p():
        return payload

    return _p


def _read_only_config():
    return BotConfig(
        enabled=True,
        bot_token=TOKEN,
        allowed_chat_ids=("999",),
        control_enabled=False,
    )


def _control_config(allowed_ops=()):
    return BotConfig(
        enabled=True,
        bot_token=TOKEN,
        allowed_chat_ids=("999",),
        control_enabled=True,
        allowed_ops=allowed_ops,
        confirm_ttl_s=120.0,
    )


def _handle(controller, chat_id, text):
    return asyncio.run(controller.handle(chat_id, text))


# ---------------------------------------------------------------------------
# Off-by-default
# ---------------------------------------------------------------------------


def test_empty_config_is_not_runnable():
    cfg = BotConfig()
    assert cfg.enabled is False
    assert cfg.is_runnable() is False
    assert cfg.control_enabled is False


def test_config_without_allowlist_is_not_runnable():
    cfg = BotConfig(enabled=True, bot_token=TOKEN, allowed_chat_ids=())
    assert cfg.is_runnable() is False


def test_config_without_token_is_not_runnable():
    cfg = BotConfig(enabled=True, bot_token="", allowed_chat_ids=("1",))
    assert cfg.is_runnable() is False


def test_fully_configured_is_runnable():
    assert _read_only_config().is_runnable() is True


def test_load_bot_config_empty_env_is_off(tmp_path):
    # No file, no env → disabled (OFF by default).
    cfg = load_bot_config(config_path=tmp_path / "nope.yaml", env={})
    assert cfg.enabled is False
    assert cfg.is_runnable() is False


# ---------------------------------------------------------------------------
# Allowlist enforcement
# ---------------------------------------------------------------------------


def test_non_allowlisted_chat_gets_silent_reply():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "555", "/status")
    assert reply.text is None  # silent — no reply, no error
    assert bool(reply) is False


def test_non_allowlisted_chat_logged(caplog):
    c = BotController(_read_only_config(), status_provider=_status_provider())
    with caplog.at_level("WARNING"):
        _handle(c, "555", "/status")
    assert any("non-allowlisted" in r.message for r in caplog.records)


def test_allowlisted_chat_is_answered():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/status")
    assert reply.text is not None
    assert "Fleet:" in reply.text


def test_allowlist_matches_int_and_str_chat_ids():
    cfg = BotConfig(enabled=True, bot_token=TOKEN, allowed_chat_ids=(999,))
    c = BotController(cfg, status_provider=_status_provider())
    # Inbound numeric chat id, allowlist stored as int — must still match.
    assert _handle(c, 999, "/status").text is not None
    assert _handle(c, "999", "/status").text is not None


# ---------------------------------------------------------------------------
# Read commands
# ---------------------------------------------------------------------------


def test_help_lists_read_commands_and_marks_control_disabled():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/help")
    assert "status" in reply.text
    assert "DISABLED" in reply.text


def test_status_command_formats_fleet_line():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/status")
    assert "1/2 online" in reply.text
    assert "104.2 GH/s" in reply.text


def test_miners_command_lists_each_miner():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "miners")
    assert "192.168.1.10" in reply.text
    assert "192.168.1.11" in reply.text
    assert "DOWN" in reply.text


def test_info_command_requires_ip():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/info")
    assert "Usage: info" in reply.text


def test_info_command_returns_miner_detail():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/info 192.168.1.10")
    assert "S19j Pro" in reply.text
    assert "braiinsos" in reply.text


def test_metrics_command_summary():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/metrics")
    assert "miners_total:" in reply.text
    assert "hashrate_ghs:" in reply.text


def test_read_command_survives_status_provider_error():
    async def _boom():
        raise RuntimeError("backend down")

    c = BotController(_read_only_config(), status_provider=_boom)
    reply = _handle(c, "999", "/status")
    assert reply.text is not None
    assert "Could not read" in reply.text


def test_unknown_command_gets_help_nudge():
    c = BotController(_read_only_config(), status_provider=_status_provider())
    reply = _handle(c, "999", "/frobnicate")
    assert "Unknown command" in reply.text


# ---------------------------------------------------------------------------
# Destructive: refused without control
# ---------------------------------------------------------------------------


def test_destructive_refused_when_control_disabled():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    c = BotController(
        _read_only_config(), status_provider=_status_provider(), op_executor=_exec
    )
    reply = _handle(c, "999", "/reboot 192.168.1.10")
    assert "DISABLED" in reply.text
    assert calls == []  # never executed


def test_destructive_refused_when_op_not_in_allowlist():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    # control on, but only 'curtail' permitted — reboot must be refused.
    c = BotController(
        _control_config(allowed_ops=("curtail",)),
        status_provider=_status_provider(),
        op_executor=_exec,
    )
    reply = _handle(c, "999", "/reboot 192.168.1.10")
    assert "not in the allowed" in reply.text
    assert calls == []


# ---------------------------------------------------------------------------
# Destructive: confirm flow
# ---------------------------------------------------------------------------


def test_destructive_requires_confirm_before_executing():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True, "status": "reboot-acknowledged"}

    c = BotController(
        _control_config(),
        status_provider=_status_provider(),
        op_executor=_exec,
        token_factory=lambda: "CAFE",
    )
    # Step 1: command → confirmation challenge, NO execution.
    reply = _handle(c, "999", "/reboot 192.168.1.10")
    assert "CONFIRM REQUIRED" in reply.text
    assert "confirm CAFE" in reply.text
    assert calls == []  # not executed yet


def test_destructive_executes_after_correct_confirm():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True, "status": "reboot-acknowledged"}

    c = BotController(
        _control_config(),
        status_provider=_status_provider(),
        op_executor=_exec,
        token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/reboot 192.168.1.10")
    reply = _handle(c, "999", "confirm CAFE")
    assert calls == [("reboot", "192.168.1.10")]
    assert "reboot on 192.168.1.10" in reply.text


def test_confirm_wrong_token_does_not_execute():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    c = BotController(
        _control_config(),
        status_provider=_status_provider(),
        op_executor=_exec,
        token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/curtail 192.168.1.10")
    reply = _handle(c, "999", "confirm WRONG")
    assert calls == []
    assert "does not match" in reply.text


def test_confirm_token_is_single_use():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    c = BotController(
        _control_config(),
        status_provider=_status_provider(),
        op_executor=_exec,
        token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/curtail 192.168.1.10")
    _handle(c, "999", "confirm CAFE")  # executes once
    reply = _handle(c, "999", "confirm CAFE")  # replay → nothing pending
    assert calls == [("curtail", "192.168.1.10")]
    assert "Nothing to confirm" in reply.text


def test_confirm_expires():
    t = {"v": 1000.0}

    def _now():
        return t["v"]

    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    c = BotController(
        _control_config(),
        status_provider=_status_provider(),
        op_executor=_exec,
        now=_now,
        token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/sleep 192.168.1.10")
    t["v"] = 1000.0 + 200.0  # past the 120s TTL
    reply = _handle(c, "999", "confirm CAFE")
    assert calls == []
    assert "expired" in reply.text


def test_cancel_clears_pending_confirm():
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    c = BotController(
        _control_config(),
        status_provider=_status_provider(),
        op_executor=_exec,
        token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/curtail 192.168.1.10")
    cancel = _handle(c, "999", "cancel")
    assert "Cancelled" in cancel.text
    after = _handle(c, "999", "confirm CAFE")
    assert calls == []
    assert "Nothing to confirm" in after.text


def test_destructive_requires_target_ip():
    c = BotController(
        _control_config(), status_provider=_status_provider(),
        op_executor=_status_provider(),
    )
    reply = _handle(c, "999", "/curtail")
    assert "Usage: curtail" in reply.text


def test_confirm_rechecks_config_gate_at_execution():
    # control flips OFF between request and confirm → stale token refused.
    calls = []

    async def _exec(op, ip):
        calls.append((op, ip))
        return {"success": True}

    cfg = _control_config()
    c = BotController(
        cfg, status_provider=_status_provider(), op_executor=_exec,
        token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/curtail 192.168.1.10")
    cfg.control_enabled = False  # operator disabled control
    reply = _handle(c, "999", "confirm CAFE")
    assert calls == []
    assert "no longer permitted" in reply.text


def test_op_executor_failure_is_reported_not_raised():
    async def _exec(op, ip):
        raise RuntimeError("network blew up")

    c = BotController(
        _control_config(), status_provider=_status_provider(),
        op_executor=_exec, token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/wake 192.168.1.10")
    reply = _handle(c, "999", "confirm CAFE")
    assert "failed" in reply.text


def test_no_op_executor_refuses_at_confirm():
    c = BotController(
        _control_config(), status_provider=_status_provider(),
        op_executor=None, token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/reboot 192.168.1.10")
    reply = _handle(c, "999", "confirm CAFE")
    assert "No control executor" in reply.text


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------


def test_token_never_echoed_in_replies():
    # An op_executor that maliciously tries to leak the token in its detail.
    async def _leaky(op, ip):
        return {"success": True, "detail": f"token was {TOKEN}"}

    c = BotController(
        _control_config(), status_provider=_status_provider(),
        op_executor=_leaky, token_factory=lambda: "CAFE",
    )
    _handle(c, "999", "/reboot 192.168.1.10")
    reply = _handle(c, "999", "confirm CAFE")
    assert TOKEN not in reply.text
    assert "<redacted>" in reply.text


def test_status_text_runs_through_redaction():
    # A status payload that smuggles the token into a model string.
    payload = {
        "fleet": {"total": 1, "online": 1, "hashrate_ghs": 1, "power_w": 1,
                  "shares_accepted": 0, "shares_rejected": 0},
        "miners": [{"ip": "1.2.3.4", "model": TOKEN, "online": True,
                    "hashrate_ghs": 1.0}],
    }
    c = BotController(_read_only_config(), status_provider=_status_provider(payload))
    reply = _handle(c, "999", "/miners")
    assert TOKEN not in reply.text


# ---------------------------------------------------------------------------
# Command parsing
# ---------------------------------------------------------------------------


def test_parse_command_strips_slash_and_group_mention():
    cmd = parse_command("/status@MyFleetBot", "999")
    assert cmd.verb == "status"
    assert cmd.chat_id == "999"


def test_parse_command_bare_word():
    cmd = parse_command("miners", "999")
    assert cmd.verb == "miners"
    assert cmd.is_read


def test_parse_command_args():
    cmd = parse_command("/curtail 192.168.1.5 now", "999")
    assert cmd.verb == "curtail"
    assert cmd.args == ("192.168.1.5", "now")
    assert cmd.is_destructive


def test_parse_command_empty_is_none():
    assert parse_command("   ", "999") is None


def test_read_and_destructive_sets_are_disjoint():
    assert not (set(READ_COMMANDS) & set(DESTRUCTIVE_COMMANDS))


# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------


def test_load_bot_config_from_file(tmp_path):
    p = tmp_path / "bot.yaml"
    p.write_text(
        textwrap.dedent(
            """
            bot:
              bot_token: "111:AAA"
              allowed_chat_ids: ["100", "200"]
              control_enabled: true
              allowed_ops: ["curtail", "wake"]
            """
        ).strip(),
        encoding="utf-8",
    )
    cfg = load_bot_config(config_path=p, env={})
    assert cfg.bot_token == "111:AAA"
    assert cfg.allowed_chat_ids == ("100", "200")
    assert cfg.control_enabled is True
    assert cfg.allowed_ops == ("curtail", "wake")
    assert cfg.enabled is True  # token+chats present → enabled
    assert cfg.is_runnable() is True


def test_load_bot_config_env_overrides_file(tmp_path):
    p = tmp_path / "bot.yaml"
    p.write_text(
        "bot:\n  bot_token: file-token\n  allowed_chat_ids: ['1']\n",
        encoding="utf-8",
    )
    cfg = load_bot_config(
        config_path=p,
        env={
            "DCENT_BOT_TOKEN": "env-token",
            "DCENT_BOT_ALLOWED_CHATS": "42,43",
            "DCENT_BOT_CONTROL": "1",
        },
    )
    assert cfg.bot_token == "env-token"
    assert cfg.allowed_chat_ids == ("42", "43")
    assert cfg.control_enabled is True


def test_load_bot_config_env_only(tmp_path):
    cfg = load_bot_config(
        config_path=tmp_path / "absent.yaml",
        env={"DCENT_BOT_TOKEN": "t", "DCENT_BOT_ALLOWED_CHATS": "7"},
    )
    assert cfg.enabled is True
    assert cfg.is_runnable() is True
    assert cfg.control_enabled is False  # not enabled unless asked


def test_load_bot_config_malformed_file_degrades(tmp_path):
    p = tmp_path / "bot.yaml"
    p.write_text(":\n  not valid: [unterminated", encoding="utf-8")
    # Must not raise; degrades to env-only (here, empty env → OFF).
    cfg = load_bot_config(config_path=p, env={})
    assert cfg.is_runnable() is False


def test_secrets_includes_token():
    cfg = _read_only_config()
    assert TOKEN in cfg.secrets()


# ---------------------------------------------------------------------------
# Telegram transport (mocked) + long-poll loop
# ---------------------------------------------------------------------------


def test_telegram_api_requires_token():
    with pytest.raises(TelegramTransportUnavailable):
        TelegramBotAPI("")


def test_telegram_send_message_redacts_token():
    sent = {}

    async def _req(method, params):
        sent["method"] = method
        sent["params"] = dict(params)
        return {"ok": True}

    api = TelegramBotAPI(TOKEN, request=_req)
    ok = asyncio.run(api.send_message("999", f"leaking {TOKEN} here"))
    assert ok is True
    assert sent["method"] == "sendMessage"
    assert TOKEN not in sent["params"]["text"]
    assert "<redacted>" in sent["params"]["text"]


def test_telegram_get_updates_returns_result_list():
    async def _req(method, params):
        return {"ok": True, "result": [{"update_id": 1}, {"update_id": 2}]}

    api = TelegramBotAPI(TOKEN, request=_req)
    updates = asyncio.run(api.get_updates(offset=None, timeout_s=0))
    assert len(updates) == 2


def test_telegram_get_updates_not_ok_returns_empty():
    async def _req(method, params):
        return {"ok": False, "description": "bad token"}

    api = TelegramBotAPI(TOKEN, request=_req)
    assert asyncio.run(api.get_updates()) == []


def test_telegram_request_error_does_not_crash_get_updates():
    async def _req(method, params):
        raise RuntimeError("boom")

    api = TelegramBotAPI(TOKEN, request=_req)
    assert asyncio.run(api.get_updates()) == []


def test_extract_message_plain_text():
    upd = {"update_id": 5, "message": {"chat": {"id": 999}, "text": "/status"}}
    assert extract_message(upd) == ("999", "/status")


def test_extract_message_ignores_non_text():
    assert extract_message({"update_id": 5, "message": {"chat": {"id": 1}}}) is None
    assert extract_message({"update_id": 5}) is None
    assert extract_message({"callback_query": {}}) is None


def test_long_poll_dispatches_and_acks_offset():
    # A fake API that yields one update then nothing, capturing offsets + sends.
    calls = {"get": [], "sent": []}
    queue = [[{"update_id": 10, "message": {"chat": {"id": 999}, "text": "/status"}}]]

    class _FakeAPI:
        async def get_updates(self, *, offset=None, timeout_s=30):
            calls["get"].append(offset)
            return queue.pop(0) if queue else []

        async def send_message(self, chat_id, text):
            calls["sent"].append((str(chat_id), text))
            return True

    c = BotController(_read_only_config(), status_provider=_status_provider())
    asyncio.run(
        run_long_poll(_FakeAPI(), c.handle, poll_timeout_s=0, max_iterations=2)
    )
    # First poll offset=None, second poll offset=11 (acked update_id+1).
    assert calls["get"][0] is None
    assert calls["get"][1] == 11
    assert len(calls["sent"]) == 1
    assert calls["sent"][0][0] == "999"
    assert "Fleet:" in calls["sent"][0][1]


def test_long_poll_stays_silent_for_non_allowlisted_chat():
    calls = {"sent": []}
    queue = [[{"update_id": 1, "message": {"chat": {"id": 555}, "text": "/status"}}]]

    class _FakeAPI:
        async def get_updates(self, *, offset=None, timeout_s=30):
            return queue.pop(0) if queue else []

        async def send_message(self, chat_id, text):
            calls["sent"].append((chat_id, text))
            return True

    c = BotController(_read_only_config(), status_provider=_status_provider())
    asyncio.run(
        run_long_poll(_FakeAPI(), c.handle, poll_timeout_s=0, max_iterations=2)
    )
    assert calls["sent"] == []  # non-allowlisted → never sent anything


def test_long_poll_survives_bad_update():
    logs = []
    queue = [[{"update_id": 1, "message": "not-a-dict"}]]

    class _FakeAPI:
        async def get_updates(self, *, offset=None, timeout_s=30):
            return queue.pop(0) if queue else []

        async def send_message(self, chat_id, text):
            return True

    c = BotController(_read_only_config(), status_provider=_status_provider())
    # extract_message returns None for a malformed message → loop just skips.
    asyncio.run(
        run_long_poll(
            _FakeAPI(), c.handle, poll_timeout_s=0, max_iterations=1,
            on_log=logs.append,
        )
    )
    # No crash; nothing actionable.
    assert queue == []
