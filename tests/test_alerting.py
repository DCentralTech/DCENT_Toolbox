"""Tests for ``core.alerting`` — multi-channel notification sinks.

Coverage (no real network / SMTP — every transport is mocked):

* Each sink formats + posts correctly (webhook / discord / telegram / email)
* Secret redaction in SinkResult.detail/error (Telegram token, SMTP password)
* Fail-soft: a transport error becomes ok=False, never raises
* The AlertDispatcher fans out to every sink + survives a bad sink
* Config loading from a mapping + from DCENT_NOTIFY_* / DCENT_ALERT_* env
* End-to-end: a fired rule trigger dispatches to the configured sinks via
  the engine's ``alert_dispatcher`` hook (no trigger-evaluation changes)
"""

from __future__ import annotations

import asyncio
import textwrap
from pathlib import Path

import pytest

from dcent_toolbox.core.alerting import (
    Alert,
    AlertDispatcher,
    EmailSink,
    NotificationSink,
    SinkResult,
    TelegramSink,
    WebhookSink,
    alert_from_rule_fire,
    build_dispatcher,
    load_sinks,
    load_sinks_from_env,
    load_sinks_from_mapping,
)
from dcent_toolbox.core.rules import (
    Action,
    Engine,
    EvaluationContext,
    Rule,
    TargetFilter,
    Trigger,
)


# ---------------------------------------------------------------------------
# Mock transports
# ---------------------------------------------------------------------------


class RecordingHttp:
    """Mock async http_post seam — records calls, returns a chosen status."""

    def __init__(self, status: int = 200):
        self.status = status
        self.calls: list[tuple[str, dict, dict]] = []

    async def __call__(self, url: str, body: dict, headers: dict) -> int:
        self.calls.append((url, body, headers))
        return self.status


class FailingHttp:
    """Mock async http_post seam that raises (transport failure)."""

    def __init__(self, exc: Exception):
        self.exc = exc

    async def __call__(self, url: str, body: dict, headers: dict) -> int:
        raise self.exc


class RecordingSmtp:
    """Mock sync smtp_send seam — records the kwargs it was called with."""

    def __init__(self, raise_exc: Exception | None = None):
        self.raise_exc = raise_exc
        self.calls: list[dict] = []

    def __call__(self, **kwargs) -> None:
        self.calls.append(kwargs)
        if self.raise_exc is not None:
            raise self.raise_exc


def _sample_alert(**overrides) -> Alert:
    base = dict(
        rule_id="hot-room",
        rule_name="Room too hot",
        trigger_type="temperature_threshold",
        reason="192.168.1.5 peak=95.0 greater_than 90 for 60s",
        ip="192.168.1.5",
        severity="critical",
    )
    base.update(overrides)
    return Alert(**base)


# ---------------------------------------------------------------------------
# WebhookSink
# ---------------------------------------------------------------------------


def test_webhook_sink_posts_json_body():
    http = RecordingHttp(200)
    sink = WebhookSink("https://hooks.example.com/x", http_post=http)
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is True
    assert result.sink == "webhook"
    assert len(http.calls) == 1
    url, body, _headers = http.calls[0]
    assert url == "https://hooks.example.com/x"
    # structured body carries rule context + a rendered text field
    assert body["rule_id"] == "hot-room"
    assert body["ip"] == "192.168.1.5"
    assert body["severity"] == "critical"
    assert "text" in body and "Room too hot" in body["text"]


def test_discord_sink_uses_content_field():
    http = RecordingHttp(204)
    sink = WebhookSink("https://discord.com/api/webhooks/abc", discord=True, http_post=http)
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is True
    assert result.sink == "discord"
    _url, body, _ = http.calls[0]
    assert set(body.keys()) == {"content"}
    assert "Room too hot" in body["content"]


def test_webhook_sink_non_2xx_is_failure():
    http = RecordingHttp(500)
    sink = WebhookSink("https://hooks.example.com/x", http_post=http)
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is False
    assert "500" in (result.error or "")


def test_webhook_sink_transport_error_is_failsoft():
    http = FailingHttp(ConnectionError("connection refused"))
    sink = WebhookSink("https://hooks.example.com/x", http_post=http)
    # send() must NOT raise
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is False
    assert "connection refused" in (result.error or "")


def test_webhook_sink_requires_url():
    with pytest.raises(ValueError):
        WebhookSink("")


# ---------------------------------------------------------------------------
# TelegramSink
# ---------------------------------------------------------------------------


def test_telegram_sink_posts_to_bot_api():
    http = RecordingHttp(200)
    sink = TelegramSink("123456:SECRETTOKEN", "987654", http_post=http)
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is True
    url, body, _ = http.calls[0]
    assert url == "https://api.telegram.org/bot123456:SECRETTOKEN/sendMessage"
    assert body["chat_id"] == "987654"
    assert "Room too hot" in body["text"]


def test_telegram_sink_redacts_token_in_error():
    # A non-2xx surfaces a detail string; the URL token must be redacted.
    http = RecordingHttp(401)
    sink = TelegramSink("123456:SUPERSECRET", "987654", http_post=http)
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is False
    assert "SUPERSECRET" not in (result.error or "")


def test_telegram_sink_redacts_token_on_transport_error():
    http = FailingHttp(RuntimeError("POST https://api.telegram.org/bot123:SUPERSECRET/x boom"))
    sink = TelegramSink("123:SUPERSECRET", "987", http_post=http)
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is False
    assert "SUPERSECRET" not in (result.error or "")
    # structural /bot<redacted> redaction kicked in
    assert "<redacted>" in (result.error or "")


def test_telegram_sink_requires_token_and_chat():
    with pytest.raises(ValueError):
        TelegramSink("", "chat")
    with pytest.raises(ValueError):
        TelegramSink("tok", "")


# ---------------------------------------------------------------------------
# EmailSink
# ---------------------------------------------------------------------------


def test_email_sink_sends_via_smtp():
    smtp = RecordingSmtp()
    sink = EmailSink(
        "smtp.example.com",
        "ops@example.com",
        smtp_port=587,
        security="starttls",
        username="me",
        password="hunter2",
        smtp_send=smtp,
    )
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is True
    assert len(smtp.calls) == 1
    kw = smtp.calls[0]
    assert kw["host"] == "smtp.example.com"
    assert kw["to_addr"] == "ops@example.com"
    assert kw["security"] == "starttls"
    assert "Room too hot" in kw["body"]


def test_email_sink_redacts_password_in_error():
    smtp = RecordingSmtp(raise_exc=RuntimeError("auth failed for user me pw=hunter2"))
    sink = EmailSink(
        "smtp.example.com",
        "ops@example.com",
        username="me",
        password="hunter2",
        smtp_send=smtp,
    )
    result = asyncio.run(sink.send(_sample_alert()))
    assert result.ok is False
    assert "hunter2" not in (result.error or "")
    assert "<redacted>" in (result.error or "")


def test_email_sink_transport_error_is_failsoft():
    smtp = RecordingSmtp(raise_exc=OSError("no route to host"))
    sink = EmailSink("smtp.example.com", "ops@example.com", smtp_send=smtp)
    result = asyncio.run(sink.send(_sample_alert()))  # must not raise
    assert result.ok is False
    assert "no route to host" in (result.error or "")


def test_email_sink_validates_config():
    with pytest.raises(ValueError):
        EmailSink("", "ops@example.com")
    with pytest.raises(ValueError):
        EmailSink("smtp.example.com", "")
    with pytest.raises(ValueError):
        EmailSink("smtp.example.com", "ops@example.com", smtp_port=70000)
    with pytest.raises(ValueError):
        EmailSink("smtp.example.com", "ops@example.com", security="nope")


# ---------------------------------------------------------------------------
# AlertDispatcher
# ---------------------------------------------------------------------------


def test_dispatcher_fans_out_to_all_sinks():
    h1 = RecordingHttp(200)
    h2 = RecordingHttp(200)
    smtp = RecordingSmtp()
    disp = AlertDispatcher(
        [
            WebhookSink("https://a/x", http_post=h1),
            TelegramSink("123:T", "9", http_post=h2),
            EmailSink("smtp.x", "o@x", smtp_send=smtp),
        ]
    )
    assert len(disp) == 3
    assert bool(disp) is True
    results = asyncio.run(disp.dispatch(_sample_alert()))
    assert len(results) == 3
    assert all(r.ok for r in results)
    assert len(h1.calls) == 1 and len(h2.calls) == 1 and len(smtp.calls) == 1


def test_dispatcher_is_failsoft_one_bad_sink_does_not_block_others():
    good = RecordingHttp(200)
    bad = FailingHttp(ConnectionError("down"))
    disp = AlertDispatcher(
        [
            WebhookSink("https://good/x", http_post=good),
            WebhookSink("https://bad/x", http_post=bad),
        ]
    )
    results = asyncio.run(disp.dispatch(_sample_alert()))
    assert len(results) == 2
    oks = {r.ok for r in results}
    assert oks == {True, False}
    # the good sink still delivered
    assert len(good.calls) == 1


def test_empty_dispatcher_is_silent_noop():
    disp = AlertDispatcher([])
    assert bool(disp) is False
    assert asyncio.run(disp.dispatch(_sample_alert())) == []


def test_dispatcher_survives_sink_raising_from_send():
    class ExplodingSink(NotificationSink):
        name = "boom"

        async def _deliver(self, alert):  # pragma: no cover — never reached
            return "x"

        async def send(self, alert):  # override to raise outside the guard
            raise RuntimeError("kaboom")

    disp = AlertDispatcher([ExplodingSink()])
    results = asyncio.run(disp.dispatch(_sample_alert()))
    assert len(results) == 1
    assert results[0].ok is False
    assert "kaboom" in (results[0].error or "")


# ---------------------------------------------------------------------------
# alert_from_rule_fire
# ---------------------------------------------------------------------------


def _temp_rule() -> Rule:
    return Rule(
        id="hot-room",
        name="Room too hot",
        trigger=Trigger(type="temperature_threshold", params={"threshold": 90.0, "condition": "greater_than"}),
        action=Action(type="notify_webhook", params={"url": "https://x", "message": "hot"}),
        cooldown_s=0,
    )


def test_alert_from_rule_fire_extracts_context():
    rule = _temp_rule()
    from dcent_toolbox.core.rules.engine import TriggerEvaluation

    ev = TriggerEvaluation(matched=True, matched_targets=[{"ip": "10.0.0.9"}], reason="too hot")
    alert = alert_from_rule_fire(rule, ev, results=[])
    assert alert.rule_id == "hot-room"
    assert alert.rule_name == "Room too hot"
    assert alert.trigger_type == "temperature_threshold"
    assert alert.ip == "10.0.0.9"
    assert alert.reason == "too hot"


# ---------------------------------------------------------------------------
# Config loading — mapping
# ---------------------------------------------------------------------------


def test_load_sinks_from_mapping_all_types():
    doc = {
        "sinks": [
            {"type": "telegram", "bot_token": "1:T", "chat_id": "9"},
            {"type": "email", "smtp_host": "smtp.x", "to_addr": "o@x", "username": "u", "password": "p"},
            {"type": "webhook", "url": "https://a/x"},
            {"type": "discord", "url": "https://discord/x"},
        ]
    }
    sinks = load_sinks_from_mapping(doc)
    assert [s.name for s in sinks] == ["telegram", "email", "webhook", "discord"]


def test_load_sinks_from_mapping_skips_bad_entries():
    doc = {
        "sinks": [
            {"type": "telegram"},  # missing token/chat → skipped
            {"type": "nonsense"},  # unknown type → skipped
            {"type": "webhook", "url": "https://ok/x"},  # valid
            "not-a-mapping",  # ignored
        ]
    }
    sinks = load_sinks_from_mapping(doc)
    assert len(sinks) == 1
    assert sinks[0].name == "webhook"


def test_load_sinks_from_mapping_empty():
    assert load_sinks_from_mapping(None) == []
    assert load_sinks_from_mapping({}) == []
    assert load_sinks_from_mapping({"sinks": "x"}) == []


# ---------------------------------------------------------------------------
# Config loading — env
# ---------------------------------------------------------------------------


def test_load_sinks_from_env_telegram_and_webhook():
    env = {
        "DCENT_NOTIFY_TG_TOKEN": "1:TOK",
        "DCENT_NOTIFY_TG_CHAT": "9",
        "DCENT_ALERT_WEBHOOK_URL": "https://hooks/x",
        "DCENT_ALERT_DISCORD_URL": "https://discord/x",
    }
    sinks = load_sinks_from_env(env)
    names = [s.name for s in sinks]
    assert "telegram" in names and "webhook" in names and "discord" in names


def test_load_sinks_from_env_email():
    env = {
        "DCENT_ALERT_EMAIL_HOST": "smtp.x",
        "DCENT_ALERT_EMAIL_TO": "o@x",
        "DCENT_ALERT_EMAIL_PORT": "465",
        "DCENT_ALERT_EMAIL_SECURITY": "ssl",
        "DCENT_NOTIFY_SMTP_USER": "u",
        "DCENT_NOTIFY_SMTP_PASS": "p",
    }
    sinks = load_sinks_from_env(env)
    assert len(sinks) == 1
    es = sinks[0]
    assert isinstance(es, EmailSink)
    assert es.smtp_port == 465 and es.security == "ssl"


def test_load_sinks_from_env_partial_telegram_skipped():
    # token without chat → no sink
    assert load_sinks_from_env({"DCENT_NOTIFY_TG_TOKEN": "1:T"}) == []
    assert load_sinks_from_env({}) == []


def test_load_sinks_file_plus_env(tmp_path: Path, monkeypatch):
    cfg = tmp_path / "alerting.yaml"
    cfg.write_text(
        textwrap.dedent(
            """\
            sinks:
              - type: webhook
                url: https://file-hook/x
            """
        ),
        encoding="utf-8",
    )
    env = {"DCENT_NOTIFY_TG_TOKEN": "1:T", "DCENT_NOTIFY_TG_CHAT": "9"}
    sinks = load_sinks(config_path=cfg, env=env)
    names = [s.name for s in sinks]
    # file sink first, then env sink
    assert names == ["webhook", "telegram"]


def test_load_sinks_missing_file_and_env_is_empty(tmp_path: Path):
    sinks = load_sinks(config_path=tmp_path / "nope.yaml", env={})
    assert sinks == []


def test_build_dispatcher_from_env_only():
    disp = build_dispatcher(env={"DCENT_ALERT_WEBHOOK_URL": "https://x/y"})
    assert isinstance(disp, AlertDispatcher)
    assert len(disp) == 1


def test_load_sinks_corrupt_file_does_not_raise(tmp_path: Path):
    cfg = tmp_path / "alerting.yaml"
    cfg.write_text(": : : not valid : yaml : [", encoding="utf-8")
    # Must fail-soft to env-only (empty here), never raise.
    sinks = load_sinks(config_path=cfg, env={})
    assert sinks == []


# ---------------------------------------------------------------------------
# End-to-end: a fired rule dispatches to configured sinks via Engine hook
# ---------------------------------------------------------------------------


def test_fired_rule_dispatches_to_sinks_via_engine_hook():
    """The load-bearing wiring test: when a rule's trigger matches and the
    engine fires, the configured notification sinks receive the alert —
    without any change to trigger-evaluation logic."""

    http = RecordingHttp(200)
    smtp = RecordingSmtp()
    dispatcher = AlertDispatcher(
        [
            WebhookSink("https://hook/x", http_post=http),
            EmailSink("smtp.x", "o@x", smtp_send=smtp),
        ]
    )
    engine = Engine(alert_dispatcher=dispatcher)

    rule = Rule(
        id="hot-room",
        name="Room too hot",
        trigger=Trigger(
            type="temperature_threshold",
            params={"threshold": 90.0, "condition": "greater_than", "duration_s": 0},
        ),
        # action is notify_webhook but the alert fan-out is INDEPENDENT of it
        action=Action(type="reboot", params={}, target_filter=TargetFilter()),
        cooldown_s=0,
    )
    # synthetic over-threshold target in ctx.targets (no telemetry needed)
    ctx = EvaluationContext(targets=[{"ip": "192.168.1.5", "temps": [95.0]}])

    results = asyncio.run(engine.evaluate_and_fire(rule, ctx))
    evaluation, action_results = results
    assert evaluation.matched is True

    # both sinks were notified about the fire
    assert len(http.calls) == 1
    assert len(smtp.calls) == 1
    _url, body, _ = http.calls[0]
    assert body["rule_id"] == "hot-room"
    assert body["ip"] == "192.168.1.5"
    assert "greater_than" in body["text"]


def test_engine_without_dispatcher_does_not_alert():
    # No alert_dispatcher → no fan-out, fire still works.
    engine = Engine()
    rule = Rule(
        id="hot-room",
        name="hot",
        trigger=Trigger(
            type="temperature_threshold",
            params={"threshold": 90.0, "condition": "greater_than", "duration_s": 0},
        ),
        action=Action(type="reboot", params={}, target_filter=TargetFilter()),
        cooldown_s=0,
    )
    ctx = EvaluationContext(targets=[{"ip": "10.0.0.1", "temps": [99.0]}])
    ev, _ = asyncio.run(engine.evaluate_and_fire(rule, ctx))
    assert ev.matched is True  # no exception, no alerting


def test_engine_bad_dispatcher_does_not_crash_fire():
    """A dispatcher that raises must not crash the rule fire (fail-soft)."""

    class CrashingDispatcher:
        async def dispatch_rule_fire(self, rule, evaluation=None, results=None):
            raise RuntimeError("dispatcher exploded")

    engine = Engine(alert_dispatcher=CrashingDispatcher())
    rule = Rule(
        id="hot-room",
        name="hot",
        trigger=Trigger(
            type="temperature_threshold",
            params={"threshold": 90.0, "condition": "greater_than", "duration_s": 0},
        ),
        action=Action(type="reboot", params={}, target_filter=TargetFilter()),
        cooldown_s=0,
    )
    ctx = EvaluationContext(targets=[{"ip": "10.0.0.1", "temps": [99.0]}])
    ev, _ = asyncio.run(engine.evaluate_and_fire(rule, ctx))
    assert ev.matched is True  # the fire survived the crashing dispatcher
