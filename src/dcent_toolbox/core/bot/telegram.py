# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Telegram Bot API transport — long-polling, no inbound port.

This module is the *only* place that touches the Telegram network. It
deliberately uses **long-polling** (``getUpdates``) rather than a webhook
so the bot opens no listening port — it reaches *out* to Telegram, which
is the safer posture for a tool an operator runs behind a home router.

Dependency posture
-------------------
The transport uses the toolbox's core ``httpx`` (already a required dep),
imported lazily inside the send/poll path. If ``httpx`` is somehow
unavailable, :class:`TelegramBotAPI` construction raises
:class:`TelegramTransportUnavailable` with a clear message pointing at
the ``[bot]`` extra — it never imports at module load, so importing this
module is always safe (clean-wheel-smoke friendly).

Testability
-----------
:class:`TelegramBotAPI` takes an injectable ``request`` seam
(``(method, params) -> json-dict``) so unit tests mock the entire
Telegram API with no network. The default seam is built lazily from
``httpx`` only when no seam is injected.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Awaitable, Callable, Mapping, Optional

from dcent_toolbox.core.rules.engine import redact_secrets

logger = logging.getLogger("dcent_toolbox.bot.telegram")

# request(method_name, params) -> parsed JSON dict (the Telegram envelope)
TelegramRequest = Callable[[str, Mapping[str, Any]], Awaitable[Mapping[str, Any]]]


class TelegramTransportUnavailable(RuntimeError):
    """Raised when the Telegram transport cannot be constructed.

    Carries a clear, actionable message (e.g. ``httpx`` missing) so the
    CLI can degrade with guidance rather than a stack trace.
    """


class TelegramBotAPI:
    """Minimal async Telegram Bot API client (getUpdates + sendMessage)."""

    def __init__(
        self,
        bot_token: str,
        *,
        request: Optional[TelegramRequest] = None,
        api_base: str = "https://api.telegram.org",
        timeout_s: float = 65.0,
    ) -> None:
        if not bot_token:
            raise TelegramTransportUnavailable("Telegram bot token is required.")
        self._token = str(bot_token)
        self._api_base = api_base.rstrip("/")
        self._timeout_s = float(timeout_s)
        self._request = request or self._build_default_request()

    # -- secret hygiene ----------------------------------------------------

    def _secrets(self) -> list[str]:
        return [self._token]

    def _scrub(self, text: str) -> str:
        return redact_secrets(text, self._secrets()) or ""

    # -- default httpx-backed request seam --------------------------------

    def _build_default_request(self) -> TelegramRequest:
        try:
            import httpx  # noqa: F401  (presence check; imported in closure)
        except Exception as exc:  # pragma: no cover — exercised via no-httpx test
            raise TelegramTransportUnavailable(
                "The Telegram bot transport needs 'httpx' (a core dependency). "
                "Install it with: pip install 'dcent-toolbox[bot]'"
            ) from exc

        token = self._token
        api_base = self._api_base
        timeout_s = self._timeout_s

        async def _do(method: str, params: Mapping[str, Any]) -> Mapping[str, Any]:
            import httpx

            url = f"{api_base}/bot{token}/{method}"
            async with httpx.AsyncClient(timeout=timeout_s) as client:
                resp = await client.post(url, json=dict(params))
                # Telegram always returns JSON with an "ok" envelope.
                try:
                    data = resp.json()
                except Exception:
                    data = {}
                if resp.status_code >= 400 or not isinstance(data, Mapping):
                    raise RuntimeError(
                        f"Telegram {method} -> HTTP {resp.status_code}"
                    )
                return data

        return _do

    # -- API methods -------------------------------------------------------

    async def get_updates(
        self, *, offset: Optional[int] = None, timeout_s: int = 30
    ) -> list[dict[str, Any]]:
        """Long-poll for updates. Returns the ``result`` list (possibly empty)."""
        params: dict[str, Any] = {"timeout": int(timeout_s)}
        if offset is not None:
            params["offset"] = int(offset)
        try:
            data = await self._request("getUpdates", params)
        except Exception as exc:  # never crash the loop on a transient error
            logger.warning("getUpdates failed: %s", self._scrub(str(exc)))
            return []
        if not data.get("ok"):
            logger.warning("getUpdates not ok: %s", self._scrub(str(data.get("description", ""))))
            return []
        result = data.get("result")
        return list(result) if isinstance(result, list) else []

    async def send_message(self, chat_id: Any, text: str) -> bool:
        """Send a plain-text message. Text is redacted before the wire."""
        safe = self._scrub(text)
        params = {"chat_id": chat_id, "text": safe, "disable_web_page_preview": True}
        try:
            data = await self._request("sendMessage", params)
        except Exception as exc:
            logger.warning("sendMessage failed: %s", self._scrub(str(exc)))
            return False
        return bool(data.get("ok"))


def extract_message(update: Mapping[str, Any]) -> Optional[tuple[str, str]]:
    """Pull ``(chat_id, text)`` from a Telegram update, or ``None``.

    Handles the common ``message`` shape (and ``edited_message``). Returns
    ``None`` for updates we don't act on (callbacks, channel posts without
    text, etc.) — the bot only responds to plain text messages.
    """
    msg = update.get("message") or update.get("edited_message")
    if not isinstance(msg, Mapping):
        return None
    chat = msg.get("chat")
    if not isinstance(chat, Mapping):
        return None
    chat_id = chat.get("id")
    text = msg.get("text")
    if chat_id is None or not isinstance(text, str):
        return None
    return str(chat_id), text


async def run_long_poll(
    api: TelegramBotAPI,
    handler: Callable[[Any, str], Awaitable[Any]],
    *,
    poll_timeout_s: int = 30,
    stop_event: Optional[asyncio.Event] = None,
    max_iterations: Optional[int] = None,
    on_log: Optional[Callable[[str], None]] = None,
) -> None:
    """Drive the bot: poll for updates, dispatch to ``handler``, reply.

    ``handler(chat_id, text)`` returns a reply object with ``.chat_id`` +
    ``.text`` (a :class:`~dcent_toolbox.core.bot.controller.BotReply`); a
    ``None`` text means stay silent (e.g. a non-allowlisted chat). The
    loop is bounded for tests via ``stop_event`` / ``max_iterations`` and
    never crashes on a single bad update.
    """
    stop_event = stop_event or asyncio.Event()
    offset: Optional[int] = None
    iterations = 0

    def _log(msg: str) -> None:
        if on_log is not None:
            on_log(msg)

    while not stop_event.is_set():
        if max_iterations is not None and iterations >= max_iterations:
            break
        iterations += 1
        updates = await api.get_updates(offset=offset, timeout_s=poll_timeout_s)
        for update in updates:
            try:
                update_id = update.get("update_id")
                if isinstance(update_id, int):
                    offset = update_id + 1  # ack: never re-receive this update
                extracted = extract_message(update)
                if extracted is None:
                    continue
                chat_id, text = extracted
                reply = await handler(chat_id, text)
                if reply is not None and getattr(reply, "text", None) is not None:
                    await api.send_message(reply.chat_id, reply.text)
            except Exception as exc:  # one bad update never kills the loop
                _log(f"update handling error: {exc}")
                logger.warning("bot loop: update error: %s", exc)


__all__ = [
    "TelegramBotAPI",
    "TelegramRequest",
    "TelegramTransportUnavailable",
    "extract_message",
    "run_long_poll",
]
