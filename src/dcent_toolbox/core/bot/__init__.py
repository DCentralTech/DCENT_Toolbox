# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Telegram chat-ops bot — SAFE inbound fleet control (W12).

This package adds an *inbound* control surface to the toolbox: a Telegram
bot that lets an allowlisted operator query the fleet (and, when control
is explicitly enabled, run a small set of destructive ops) from chat —
over the **existing** backends + the W10 ``dcent serve`` status surface.

It is the counterpart to ``core.alerting.TelegramSink`` (which only
*sends* alerts). The hard safety model lives in :mod:`controller`:

* **OFF by default.** ``dcent bot run`` requires an explicit config
  (bot token + a non-empty chat-ID allowlist). With no config the bot
  never starts.
* **Allowlist.** Only messages from an allowlisted ``chat_id`` are
  answered; everything else is ignored and logged (never replied to —
  so the bot can't be used as a reflector / oracle by a stranger).
* **Read-only by default.** ``status`` / ``miners`` / ``info`` /
  ``metrics`` / ``help`` are the default capability. DESTRUCTIVE ops
  (reboot / curtail / sleep / wake / pdu-off / install / …) are
  DISABLED unless ``control_enabled=True`` in config **and** each call
  is confirmed in-chat with a typed confirmation token that reuses the
  same ``--yes`` / proof-ladder discipline the CLI uses.
* **Never echoes secrets.** Every outbound line is run through the
  rules-engine ``redact_secrets`` (the same scrubber the audit log and
  alerting use) plus the SEC-1 redaction sentinel, so a bot token,
  SMTP password, or miner password can never reach a chat.
* **No inbound port.** Transport is Telegram long-polling (``getUpdates``)
  over the toolbox's core ``httpx`` — no webhook server, so the bot
  opens nothing.

Heavy / optional deps stay optional: ``httpx`` is a core dep but the
transport import is lazy and degrades with a clear message if absent
(the ``[bot]`` extra documents the requirement for clarity). Nothing
in this package is imported at CLI ``register()`` time.
"""

from __future__ import annotations

from dcent_toolbox.core.bot.controller import (
    BotCommand,
    BotConfig,
    BotController,
    BotReply,
    DESTRUCTIVE_COMMANDS,
    READ_COMMANDS,
    load_bot_config,
)
from dcent_toolbox.core.bot.telegram import (
    TelegramBotAPI,
    TelegramTransportUnavailable,
    run_long_poll,
)

__all__ = [
    "BotCommand",
    "BotConfig",
    "BotController",
    "BotReply",
    "DESTRUCTIVE_COMMANDS",
    "READ_COMMANDS",
    "TelegramBotAPI",
    "TelegramTransportUnavailable",
    "load_bot_config",
    "run_long_poll",
]
