# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Multi-channel alerting transports for the ``dcent rules`` engine.

The rules engine (``core.rules.engine``) decides *when* a trigger fires;
this module decides *where the alert goes*. It provides a small
``NotificationSink`` abstraction with three concrete transports —

* :class:`TelegramSink`  — Telegram Bot API ``sendMessage`` (bot token + chat id)
* :class:`EmailSink`     — SMTP (STARTTLS / SSL / plain) via stdlib ``smtplib``
* :class:`WebhookSink`   — generic HTTP ``POST`` of a JSON body

— plus an :class:`AlertDispatcher` that fans a single :class:`Alert` out
to every configured sink. The dispatcher is the object the rules engine
calls when a trigger fires (see ``Engine.fire``'s ``alert_dispatcher``
hook): each sink delivers independently, a broken sink **logs and is
skipped** (never crashes the engine), and every secret (Telegram bot
token, SMTP password) is redacted before it reaches a log line.

Design contract
---------------
* **Config from ``~/.dcent`` OR env.** :func:`load_sinks` builds the sink
  list from ``~/.dcent/alerting.yaml`` first, then layers in
  ``DCENT_NOTIFY_*`` / ``DCENT_ALERT_*`` environment variables (env wins
  on conflict, matching the rest of the toolbox). No config and no env →
  an empty sink list → the dispatcher is a silent no-op.
* **Optional deps only, lazily.** Webhook/Telegram delivery uses the
  toolbox's core ``httpx`` (already required) imported *inside* the send
  path. Email uses stdlib ``smtplib``. ``PyYAML`` is preferred for config
  but the engine's stdlib YAML fallback is reused when it is absent — so
  importing this module never pulls a new required dependency.
* **Fail-soft.** Every transport error is caught and turned into a
  :class:`SinkResult` with ``ok=False`` + a redacted ``error``. The
  dispatcher never raises.
* **Redaction.** :func:`dcent_toolbox.core.rules.engine.redact_secrets`
  is reused so the secret-scrubbing logic lives in exactly one place.

The engine already ships ``notify_*`` *action types*; this module is the
host-side counterpart that lets a single fired rule notify a set of
operator-configured channels regardless of the rule's own action — the
"the engine has triggers but no sinks today" gap.
"""

from __future__ import annotations

import abc
import asyncio
import functools
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Sequence

from dcent_toolbox.core.rules.engine import redact_secrets

__all__ = [
    "Alert",
    "AlertDispatcher",
    "EmailSink",
    "NotificationSink",
    "SinkResult",
    "TelegramSink",
    "WebhookSink",
    "alert_from_rule_fire",
    "build_dispatcher",
    "default_alerting_config_path",
    "load_sinks",
    "load_sinks_from_env",
    "load_sinks_from_mapping",
]

logger = logging.getLogger("dcent_toolbox.alerting")

# Type seams for tests (mock without a network / SMTP server).
HttpPost = Callable[[str, dict, dict], Awaitable[int]]
#   (host, port, security, username, password, from_addr, to_addr,
#    subject, body) -> None  (raises on failure)
SmtpSend = Callable[..., None]


# ---------------------------------------------------------------------------
# Alert payload
# ---------------------------------------------------------------------------


@dataclass
class Alert:
    """A single notification payload produced by a fired rule.

    Sink-agnostic: each sink formats this into its own wire shape. ``ip``
    is the target the rule fired against (empty for fleet/cron rules).
    ``extra`` carries arbitrary structured context for the webhook body.
    """

    rule_id: str
    rule_name: str = ""
    trigger_type: str = ""
    reason: str = ""
    ip: str = ""
    severity: str = "info"
    extra: dict[str, Any] = field(default_factory=dict)

    def title(self) -> str:
        who = self.ip or "(fleet)"
        return f"[{self.severity.upper()}] {self.rule_name or self.rule_id} — {who}"

    def text(self) -> str:
        """Plain-text rendering used by Telegram / email / webhook message."""
        lines = [
            f"Rule:    {self.rule_id}" + (f" ({self.rule_name})" if self.rule_name else ""),
            f"Trigger: {self.trigger_type or '(unknown)'}",
            f"Target:  {self.ip or '(fleet)'}",
            f"Severity:{self.severity}",
        ]
        if self.reason:
            lines.append("")
            lines.append(self.reason)
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "trigger_type": self.trigger_type,
            "reason": self.reason,
            "ip": self.ip,
            "severity": self.severity,
        }
        if self.extra:
            out["extra"] = dict(self.extra)
        return out


def alert_from_rule_fire(
    rule: Any,
    evaluation: Any = None,
    results: Optional[Sequence[Any]] = None,
    *,
    target: Optional[Mapping[str, Any]] = None,
    severity: str = "warning",
) -> Alert:
    """Build an :class:`Alert` from a rule-fire (``Rule`` + evaluation).

    Duck-typed so it works with the engine's ``Rule`` / ``TriggerEvaluation``
    without importing them at module top (avoids a heavy import for a
    simple struct). ``target`` overrides the IP when a per-target alert is
    desired; otherwise the first matched target / first result IP is used.
    """

    ip = ""
    if target is not None:
        ip = str(target.get("ip", ""))
    elif results:
        ip = str(getattr(results[0], "target_ip", "") or "")
    elif evaluation is not None:
        matched = getattr(evaluation, "matched_targets", None) or []
        if matched:
            ip = str(matched[0].get("ip", ""))

    reason = getattr(evaluation, "reason", "") if evaluation is not None else ""
    extra: dict[str, Any] = {}
    if results:
        extra["results"] = [
            r.to_dict() if hasattr(r, "to_dict") else dict(r) for r in results
        ]

    return Alert(
        rule_id=str(getattr(rule, "id", "")),
        rule_name=str(getattr(rule, "name", "") or ""),
        trigger_type=str(getattr(getattr(rule, "trigger", None), "type", "") or ""),
        reason=reason,
        ip=ip,
        severity=severity,
        extra=extra,
    )


# ---------------------------------------------------------------------------
# Sink result
# ---------------------------------------------------------------------------


@dataclass
class SinkResult:
    """Per-sink delivery outcome. Secrets are already redacted in fields."""

    sink: str
    ok: bool
    detail: str = ""
    error: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {"sink": self.sink, "ok": self.ok, "detail": self.detail, "error": self.error}


# ---------------------------------------------------------------------------
# Sink abstraction
# ---------------------------------------------------------------------------


class NotificationSink(abc.ABC):
    """A single outbound alert channel.

    Subclasses implement :meth:`_deliver` (which MAY raise). The public
    :meth:`send` wraps it so a transport failure becomes a redacted
    :class:`SinkResult` rather than an exception — this is what keeps the
    dispatcher (and therefore the rules engine) fail-soft.
    """

    #: Human-readable channel name, used in logs + SinkResult.sink.
    name: str = "sink"

    #: Secret literals to scrub from any log line / SinkResult this sink
    #: produces (e.g. an SMTP password that smtplib might echo). Telegram
    #: tokens are also handled structurally by ``redact_secrets``.
    def secrets(self) -> list[str]:
        return []

    @abc.abstractmethod
    async def _deliver(self, alert: Alert) -> str:
        """Deliver ``alert``; return a short detail string. MAY raise."""

    async def send(self, alert: Alert) -> SinkResult:
        try:
            detail = await self._deliver(alert)
            return SinkResult(
                sink=self.name,
                ok=True,
                detail=redact_secrets(detail, self.secrets()) or "",
            )
        except Exception as exc:  # fail-soft: never propagate to the engine
            err = redact_secrets(str(exc), self.secrets()) or f"{type(exc).__name__}"
            logger.warning("alert sink %s failed: %s", self.name, err)
            return SinkResult(sink=self.name, ok=False, error=err)


# ---------------------------------------------------------------------------
# HTTP POST helper (shared by webhook + telegram)
# ---------------------------------------------------------------------------


async def _http_post_json(
    url: str,
    body: dict[str, Any],
    headers: Optional[dict[str, str]] = None,
    *,
    http_post: Optional[HttpPost] = None,
    timeout: float = 10.0,
) -> int:
    """POST ``body`` as JSON; return the HTTP status code. Raises on error.

    ``http_post`` is the test seam (mock the network). When absent, falls
    back to the toolbox's core ``httpx`` (imported lazily so this module
    has no import-time network dependency).
    """

    if http_post is not None:
        return int(await http_post(url, body, headers or {}))

    import httpx  # lazy: core dep, but keep import out of module load

    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(url, json=body, headers=headers or {})
        return int(resp.status_code)


# ---------------------------------------------------------------------------
# Webhook sink
# ---------------------------------------------------------------------------


class WebhookSink(NotificationSink):
    """Generic webhook — POST a JSON body to ``url``.

    Body shape::

        {"rule_id", "rule_name", "trigger_type", "reason", "ip",
         "severity", "text", ...extra}

    Discord-compatible mode (``discord=True``) instead posts
    ``{"content": "<title>\\n<text>"}`` so a plain Discord webhook URL
    works without a transform.
    """

    name = "webhook"

    def __init__(
        self,
        url: str,
        *,
        discord: bool = False,
        headers: Optional[Mapping[str, str]] = None,
        http_post: Optional[HttpPost] = None,
        name: Optional[str] = None,
    ) -> None:
        if not url:
            raise ValueError("WebhookSink requires a non-empty url")
        self.url = str(url)
        self.discord = bool(discord)
        self.headers = dict(headers or {})
        self._http_post = http_post
        self.name = name or ("discord" if discord else "webhook")

    async def _deliver(self, alert: Alert) -> str:
        if self.discord:
            body: dict[str, Any] = {"content": f"{alert.title()}\n{alert.text()}"}
        else:
            body = alert.to_dict()
            body["text"] = alert.text()
        status = await _http_post_json(
            self.url, body, self.headers, http_post=self._http_post
        )
        if not (200 <= status < 300):
            raise RuntimeError(f"POST {self.url} -> HTTP {status}")
        return f"POST {self.url} -> {status}"


# ---------------------------------------------------------------------------
# Telegram sink
# ---------------------------------------------------------------------------


class TelegramSink(NotificationSink):
    """Telegram Bot API ``sendMessage`` (bot token + chat id)."""

    name = "telegram"

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        *,
        http_post: Optional[HttpPost] = None,
    ) -> None:
        if not bot_token or not chat_id:
            raise ValueError("TelegramSink requires bot_token and chat_id")
        self.bot_token = str(bot_token)
        self.chat_id = str(chat_id)
        self._http_post = http_post

    def secrets(self) -> list[str]:
        return [self.bot_token]

    async def _deliver(self, alert: Alert) -> str:
        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        body = {"chat_id": self.chat_id, "text": f"{alert.title()}\n{alert.text()}"}
        status = await _http_post_json(url, body, http_post=self._http_post)
        if not (200 <= status < 300):
            # redact_secrets also strips the /bot<token> structurally.
            raise RuntimeError(f"telegram sendMessage -> HTTP {status}")
        return f"telegram chat {self.chat_id} -> {status}"


# ---------------------------------------------------------------------------
# Email sink
# ---------------------------------------------------------------------------


def _default_smtp_send(
    *,
    host: str,
    port: int,
    security: str,
    username: str,
    password: str,
    from_addr: str,
    to_addr: str,
    subject: str,
    body: str,
    timeout: float = 15.0,
) -> None:
    """Real SMTP delivery (stdlib only). Raises on any failure.

    ``security`` is one of ``starttls`` / ``ssl`` / ``none``. The password
    is never returned or logged here.
    """

    import smtplib
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject or "DCENT_OS rule alert"
    msg.set_content(body)

    if security == "ssl":
        smtp: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=timeout)
    else:
        smtp = smtplib.SMTP(host, port, timeout=timeout)
    try:
        smtp.ehlo()
        if security == "starttls":
            smtp.starttls()
            smtp.ehlo()
        if username:
            smtp.login(username, password)
        smtp.send_message(msg)
    finally:
        try:
            smtp.quit()
        except Exception:  # pragma: no cover — best-effort socket close
            pass


class EmailSink(NotificationSink):
    """SMTP email sink (STARTTLS / SSL / plain)."""

    name = "email"

    def __init__(
        self,
        smtp_host: str,
        to_addr: str,
        *,
        smtp_port: int = 587,
        security: str = "starttls",
        username: str = "",
        password: str = "",
        from_addr: str = "",
        subject: str = "",
        smtp_send: Optional[SmtpSend] = None,
    ) -> None:
        if not smtp_host or not to_addr:
            raise ValueError("EmailSink requires smtp_host and to_addr")
        port = int(smtp_port)
        if not (1 <= port <= 65535):
            raise ValueError("EmailSink smtp_port must be in [1, 65535]")
        sec = str(security).lower()
        if sec not in ("starttls", "ssl", "none"):
            raise ValueError("EmailSink security must be starttls|ssl|none")
        self.smtp_host = str(smtp_host)
        self.smtp_port = port
        self.security = sec
        self.username = str(username or "")
        self.password = str(password or "")
        self.from_addr = str(from_addr or username or "dcent@localhost")
        self.to_addr = str(to_addr)
        self.subject = str(subject or "")
        self._smtp_send = smtp_send or _default_smtp_send

    def secrets(self) -> list[str]:
        return [self.password] if self.password else []

    async def _deliver(self, alert: Alert) -> str:
        subject = self.subject or alert.title()
        send = functools.partial(
            self._smtp_send,
            host=self.smtp_host,
            port=self.smtp_port,
            security=self.security,
            username=self.username,
            password=self.password,
            from_addr=self.from_addr,
            to_addr=self.to_addr,
            subject=subject,
            body=alert.text(),
        )
        # smtplib is blocking — run it off the event loop so a slow MX
        # never stalls the scheduler tick.
        await asyncio.get_running_loop().run_in_executor(None, send)
        return f"SMTP {self.smtp_host}:{self.smtp_port} ({self.security}) -> {self.to_addr}"


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------


class AlertDispatcher:
    """Fan a single :class:`Alert` out to every configured sink.

    This is the object the rules engine calls when a trigger fires. It is
    fail-soft by construction: each sink's :meth:`NotificationSink.send`
    already swallows transport errors into a :class:`SinkResult`, and the
    dispatcher additionally guards against a misbehaving sink raising from
    anywhere unexpected. :meth:`dispatch` never raises and always returns
    one :class:`SinkResult` per sink.
    """

    def __init__(self, sinks: Optional[Iterable[NotificationSink]] = None) -> None:
        self.sinks: list[NotificationSink] = list(sinks or [])

    def __bool__(self) -> bool:
        return bool(self.sinks)

    def __len__(self) -> int:
        return len(self.sinks)

    def add(self, sink: NotificationSink) -> None:
        self.sinks.append(sink)

    async def dispatch(self, alert: Alert) -> list[SinkResult]:
        """Deliver ``alert`` to every sink concurrently. Never raises."""

        if not self.sinks:
            return []

        async def _one(sink: NotificationSink) -> SinkResult:
            try:
                return await sink.send(alert)
            except Exception as exc:  # pragma: no cover — send() is already guarded
                err = redact_secrets(str(exc), sink.secrets()) or type(exc).__name__
                logger.warning("alert sink %s raised: %s", sink.name, err)
                return SinkResult(sink=sink.name, ok=False, error=err)

        return list(await asyncio.gather(*(_one(s) for s in self.sinks)))

    async def dispatch_rule_fire(
        self,
        rule: Any,
        evaluation: Any = None,
        results: Optional[Sequence[Any]] = None,
        *,
        severity: str = "warning",
    ) -> list[SinkResult]:
        """Build an :class:`Alert` from a rule fire and dispatch it.

        Signature is the engine sink-hook seam: ``Engine.fire`` calls this
        after the per-target action dispatch loop.
        """

        alert = alert_from_rule_fire(rule, evaluation, results, severity=severity)
        return await self.dispatch(alert)


# ---------------------------------------------------------------------------
# Config loading (~/.dcent/alerting.yaml + DCENT_NOTIFY_* / DCENT_ALERT_* env)
# ---------------------------------------------------------------------------

DEFAULT_ALERTING_FILENAME = "alerting.yaml"


def default_alerting_config_path() -> Path:
    home = os.environ.get("DCENT_HOME") or os.path.expanduser("~")
    return Path(home) / ".dcent" / DEFAULT_ALERTING_FILENAME


def load_sinks_from_mapping(
    doc: Optional[Mapping[str, Any]],
    *,
    http_post: Optional[HttpPost] = None,
    smtp_send: Optional[SmtpSend] = None,
) -> list[NotificationSink]:
    """Build sinks from a parsed config mapping.

    Accepted shapes::

        sinks:
          - type: telegram
            bot_token: "123:abc"
            chat_id: "456"
          - type: email
            smtp_host: smtp.example.com
            to_addr: ops@example.com
            username: ...
            password: ...
          - type: webhook
            url: https://hooks.example.com/...
          - type: discord
            url: https://discord.com/api/webhooks/...

    A malformed sink entry is skipped (logged) rather than aborting the
    whole config — one bad channel must not silence the others.
    """

    if not doc:
        return []
    raw_sinks = doc.get("sinks") if isinstance(doc, Mapping) else None
    if raw_sinks is None and isinstance(doc, Mapping):
        # Allow a bare list at root too.
        raw_sinks = doc.get("alerts")
    if not isinstance(raw_sinks, list):
        return []

    sinks: list[NotificationSink] = []
    for entry in raw_sinks:
        if not isinstance(entry, Mapping):
            continue
        stype = str(entry.get("type", "")).lower().strip()
        try:
            if stype == "telegram":
                sinks.append(
                    TelegramSink(
                        bot_token=str(entry.get("bot_token", "")),
                        chat_id=str(entry.get("chat_id", "")),
                        http_post=http_post,
                    )
                )
            elif stype == "email":
                sinks.append(
                    EmailSink(
                        smtp_host=str(entry.get("smtp_host", "")),
                        to_addr=str(entry.get("to_addr", "")),
                        smtp_port=int(entry.get("smtp_port", 587)),
                        security=str(entry.get("security", "starttls")),
                        username=str(entry.get("username", "") or ""),
                        password=str(entry.get("password", "") or ""),
                        from_addr=str(entry.get("from_addr", "") or ""),
                        subject=str(entry.get("subject", "") or ""),
                        smtp_send=smtp_send,
                    )
                )
            elif stype in ("webhook", "discord"):
                sinks.append(
                    WebhookSink(
                        url=str(entry.get("url", "")),
                        discord=(stype == "discord"),
                        headers=entry.get("headers") or {},
                        http_post=http_post,
                    )
                )
            else:
                logger.warning("alerting config: unknown sink type %r — skipped", stype)
        except Exception as exc:
            logger.warning("alerting config: bad %s sink skipped: %s", stype or "?", exc)
    return sinks


def load_sinks_from_env(
    env: Optional[Mapping[str, str]] = None,
    *,
    http_post: Optional[HttpPost] = None,
    smtp_send: Optional[SmtpSend] = None,
) -> list[NotificationSink]:
    """Build sinks from ``DCENT_NOTIFY_*`` / ``DCENT_ALERT_*`` env vars.

    Recognised variables (all optional):

    * ``DCENT_NOTIFY_TG_TOKEN`` + ``DCENT_NOTIFY_TG_CHAT`` → Telegram
    * ``DCENT_ALERT_WEBHOOK_URL``                          → webhook
    * ``DCENT_ALERT_DISCORD_URL``                          → discord webhook
    * ``DCENT_ALERT_EMAIL_HOST`` + ``DCENT_ALERT_EMAIL_TO`` → email,
      with ``DCENT_ALERT_EMAIL_PORT`` / ``DCENT_ALERT_EMAIL_SECURITY`` /
      ``DCENT_NOTIFY_SMTP_USER`` / ``DCENT_NOTIFY_SMTP_PASS`` /
      ``DCENT_ALERT_EMAIL_FROM``.

    Reuses the existing ``DCENT_NOTIFY_*`` names (Telegram + SMTP creds)
    that ``dcent rules test-notify`` already documents, so an operator's
    existing env keeps working.
    """

    e = dict(env) if env is not None else dict(os.environ)
    sinks: list[NotificationSink] = []

    tg_token = e.get("DCENT_NOTIFY_TG_TOKEN")
    tg_chat = e.get("DCENT_NOTIFY_TG_CHAT")
    if tg_token and tg_chat:
        try:
            sinks.append(TelegramSink(tg_token, tg_chat, http_post=http_post))
        except Exception as exc:
            logger.warning("alerting env: bad telegram sink skipped: %s", exc)

    webhook_url = e.get("DCENT_ALERT_WEBHOOK_URL")
    if webhook_url:
        try:
            sinks.append(WebhookSink(webhook_url, http_post=http_post))
        except Exception as exc:
            logger.warning("alerting env: bad webhook sink skipped: %s", exc)

    discord_url = e.get("DCENT_ALERT_DISCORD_URL")
    if discord_url:
        try:
            sinks.append(WebhookSink(discord_url, discord=True, http_post=http_post))
        except Exception as exc:
            logger.warning("alerting env: bad discord sink skipped: %s", exc)

    email_host = e.get("DCENT_ALERT_EMAIL_HOST")
    email_to = e.get("DCENT_ALERT_EMAIL_TO")
    if email_host and email_to:
        try:
            sinks.append(
                EmailSink(
                    smtp_host=email_host,
                    to_addr=email_to,
                    smtp_port=int(e.get("DCENT_ALERT_EMAIL_PORT", "587") or 587),
                    security=e.get("DCENT_ALERT_EMAIL_SECURITY", "starttls") or "starttls",
                    username=e.get("DCENT_NOTIFY_SMTP_USER", "") or "",
                    password=e.get("DCENT_NOTIFY_SMTP_PASS", "") or "",
                    from_addr=e.get("DCENT_ALERT_EMAIL_FROM", "") or "",
                    smtp_send=smtp_send,
                )
            )
        except Exception as exc:
            logger.warning("alerting env: bad email sink skipped: %s", exc)

    return sinks


def load_sinks(
    *,
    config_path: Optional[os.PathLike] = None,
    env: Optional[Mapping[str, str]] = None,
    http_post: Optional[HttpPost] = None,
    smtp_send: Optional[SmtpSend] = None,
) -> list[NotificationSink]:
    """Load sinks from ``~/.dcent/alerting.yaml`` then layer in env vars.

    File sinks come first; env sinks are appended (env wins by being
    additive — an operator who sets both gets both, which is the
    least-surprising behaviour for a notify fan-out). Missing file +
    missing env → ``[]`` (the dispatcher becomes a silent no-op).
    """

    sinks: list[NotificationSink] = []

    path = Path(config_path) if config_path else default_alerting_config_path()
    try:
        if path.exists():
            text = path.read_text(encoding="utf-8")
            if text.strip():
                # Reuse the engine's YAML loader (PyYAML or stdlib fallback)
                # so we never add a required dependency.
                from dcent_toolbox.core.rules.engine import _load_yaml_text

                doc = _load_yaml_text(text)
                if isinstance(doc, Mapping):
                    sinks.extend(
                        load_sinks_from_mapping(
                            doc, http_post=http_post, smtp_send=smtp_send
                        )
                    )
    except Exception as exc:  # config must never crash the caller
        logger.warning("alerting config %s could not be loaded: %s", path, exc)

    sinks.extend(load_sinks_from_env(env, http_post=http_post, smtp_send=smtp_send))
    return sinks


def build_dispatcher(
    *,
    config_path: Optional[os.PathLike] = None,
    env: Optional[Mapping[str, str]] = None,
    http_post: Optional[HttpPost] = None,
    smtp_send: Optional[SmtpSend] = None,
) -> AlertDispatcher:
    """Convenience: :func:`load_sinks` + wrap in an :class:`AlertDispatcher`."""

    return AlertDispatcher(
        load_sinks(
            config_path=config_path,
            env=env,
            http_post=http_post,
            smtp_send=smtp_send,
        )
    )
