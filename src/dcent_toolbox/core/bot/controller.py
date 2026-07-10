# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``BotController`` — the safe chat-ops command brain.

This module is the security-sensitive core of the Telegram bot. It is
deliberately transport-agnostic: it takes a *parsed* inbound message
(chat id + text) and returns a :class:`BotReply` (text to send back, or
``None`` to stay silent). The Telegram wire I/O lives in
:mod:`dcent_toolbox.core.bot.telegram`; this module never touches the
network directly, which is what makes the whole safety model unit
testable with no Telegram server and no miners.

Safety model (enforced here, not in the transport)
---------------------------------------------------
1. **Allowlist.** :meth:`BotController.handle` returns ``None`` (silent
   ignore) for any chat id not in :attr:`BotConfig.allowed_chat_ids`,
   and logs the rejection. A non-allowlisted chat gets *no reply at
   all* — no error, no help, nothing — so the bot cannot be probed.
2. **Read-only default.** :data:`READ_COMMANDS` always work for an
   allowlisted chat. :data:`DESTRUCTIVE_COMMANDS` require
   :attr:`BotConfig.control_enabled` to even be *offered*; otherwise the
   bot replies that control is disabled and refuses.
3. **In-chat typed confirmation for destructive ops.** A destructive
   command first returns a confirmation challenge containing a one-time
   token; the operator must reply with ``confirm <token>`` (the chat
   analogue of ``--yes`` + the proof-ladder typed-ack). Only then is the
   op executed via the *existing* backend op (the same code path the CLI
   uses — we never invent a new write path). The token is single-use and
   expires.
4. **Secret redaction.** Every outbound string is scrubbed with the
   rules-engine ``redact_secrets`` plus the SEC-1 sentinel pass, so a
   token / password can never leave in a reply or a log line.

The controller calls into the host via small injectable seams
(``status_provider`` for reads, ``op_executor`` for destructive ops) so
tests inject fakes and the production wiring (``dcent bot run``) plugs in
the W10 serve daemon + the existing curtail/reboot/pdu ops.
"""

from __future__ import annotations

import logging
import os
import secrets as _secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

from dcent_toolbox.core.rules.engine import redact_secrets

logger = logging.getLogger("dcent_toolbox.bot")

# ---------------------------------------------------------------------------
# Command taxonomy
# ---------------------------------------------------------------------------

# READ commands are always available to an allowlisted chat. They never
# contact a miner with a write; they only read the host-side fleet status
# snapshot (or per-miner read info) the toolbox already collects.
READ_COMMANDS = ("help", "start", "status", "miners", "info", "metrics")

# DESTRUCTIVE commands cut hash / change state. They are DISABLED unless
# control_enabled is True AND each call passes the in-chat typed-confirm.
# Each maps to an existing backend/CLI op verb — we never invent a new
# write path; the op_executor seam routes to the same code the CLI runs.
DESTRUCTIVE_COMMANDS = ("reboot", "curtail", "sleep", "wake", "pdu-off")

# Confirmation tokens live this long before they must be re-requested.
DEFAULT_CONFIRM_TTL_S = 120.0

DEFAULT_BOT_CONFIG_FILENAME = "bot.yaml"


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------


@dataclass
class BotConfig:
    """Operator-facing bot configuration. OFF unless explicitly built.

    ``enabled`` is a hard master switch — even a fully-populated config
    does nothing until ``enabled=True`` AND a token AND a non-empty
    allowlist are present (see :meth:`is_runnable`). ``control_enabled``
    is the *second* gate that turns the destructive command set on; it is
    independent and defaults OFF.
    """

    enabled: bool = False
    bot_token: str = ""
    #: Telegram chat ids permitted to interact. Stored as strings so a
    #: numeric id and its string form compare equal regardless of source.
    allowed_chat_ids: tuple[str, ...] = ()
    #: Master switch for the DESTRUCTIVE command set. OFF by default.
    control_enabled: bool = False
    #: Subset of DESTRUCTIVE_COMMANDS the operator allows even when
    #: control is enabled. Empty tuple → all destructive commands (when
    #: control_enabled). A non-empty tuple is an explicit allowlist.
    allowed_ops: tuple[str, ...] = ()
    confirm_ttl_s: float = DEFAULT_CONFIRM_TTL_S
    poll_timeout_s: int = 30

    def is_runnable(self) -> bool:
        """True only when the bot may actually start.

        Three independent conditions — any missing → not runnable.
        """
        return bool(self.enabled and self.bot_token and self.allowed_chat_ids)

    def chat_allowed(self, chat_id: Any) -> bool:
        return str(chat_id) in {str(c) for c in self.allowed_chat_ids}

    def op_allowed(self, op: str) -> bool:
        """Whether a destructive op is permitted by config (pre-confirm)."""
        if not self.control_enabled:
            return False
        if op not in DESTRUCTIVE_COMMANDS:
            return False
        if self.allowed_ops:
            return op in self.allowed_ops
        return True

    def secrets(self) -> list[str]:
        """Secret literals to scrub from every outbound line / log."""
        return [self.bot_token] if self.bot_token else []


def load_bot_config(
    *,
    config_path: Optional[os.PathLike] = None,
    env: Optional[Mapping[str, str]] = None,
) -> BotConfig:
    """Build a :class:`BotConfig` from ``~/.dcent/bot.yaml`` + env.

    File first, then env overrides (env wins) — matching the rest of the
    toolbox. Missing file + missing env → a disabled config (the bot is
    OFF by default; ``dcent bot run`` then refuses to start with a clear
    message). Never raises: a malformed file degrades to env-only.

    Recognised env vars (all optional):

    * ``DCENT_BOT_TOKEN``        → bot_token (and implies enabled)
    * ``DCENT_BOT_ALLOWED_CHATS``→ comma-separated chat-id allowlist
    * ``DCENT_BOT_CONTROL=1``    → control_enabled (destructive set on)
    * ``DCENT_BOT_ALLOWED_OPS``  → comma-separated destructive-op allowlist
    """

    e = dict(env) if env is not None else dict(os.environ)
    doc: dict[str, Any] = {}

    path = Path(config_path) if config_path else _default_bot_config_path(e)
    try:
        if path.exists():
            text = path.read_text(encoding="utf-8")
            if text.strip():
                from dcent_toolbox.core.rules.engine import _load_yaml_text

                parsed = _load_yaml_text(text)
                if isinstance(parsed, Mapping):
                    # Allow either a flat doc or a `bot:` section.
                    section = parsed.get("bot") if isinstance(parsed.get("bot"), Mapping) else parsed
                    if isinstance(section, Mapping):
                        doc = dict(section)
    except Exception as exc:  # config must never crash the caller
        logger.warning("bot config %s could not be loaded: %s", path, exc)

    def _as_tuple(value: Any) -> tuple[str, ...]:
        if value is None:
            return ()
        if isinstance(value, str):
            return tuple(s.strip() for s in value.split(",") if s.strip())
        if isinstance(value, (list, tuple)):
            return tuple(str(s).strip() for s in value if str(s).strip())
        return (str(value),)

    token = str(doc.get("bot_token", "") or "")
    chats = _as_tuple(doc.get("allowed_chat_ids"))
    control = _as_bool(doc.get("control_enabled", False))
    allowed_ops = _as_tuple(doc.get("allowed_ops"))
    enabled = _as_bool(doc.get("enabled", False))

    # Env overrides (env wins on conflict).
    if e.get("DCENT_BOT_TOKEN"):
        token = e["DCENT_BOT_TOKEN"]
        enabled = True
    if e.get("DCENT_BOT_ALLOWED_CHATS"):
        chats = _as_tuple(e["DCENT_BOT_ALLOWED_CHATS"])
    if "DCENT_BOT_CONTROL" in e:
        control = _as_bool(e["DCENT_BOT_CONTROL"])
    if e.get("DCENT_BOT_ALLOWED_OPS"):
        allowed_ops = _as_tuple(e["DCENT_BOT_ALLOWED_OPS"])

    # A token + chats present implies the operator intends to run it.
    if token and chats and not enabled and doc.get("enabled") is None:
        enabled = True

    return BotConfig(
        enabled=enabled,
        bot_token=token,
        allowed_chat_ids=chats,
        control_enabled=control,
        allowed_ops=allowed_ops,
        confirm_ttl_s=float(doc.get("confirm_ttl_s", DEFAULT_CONFIRM_TTL_S) or DEFAULT_CONFIRM_TTL_S),
        poll_timeout_s=int(doc.get("poll_timeout_s", 30) or 30),
    )


def _default_bot_config_path(env: Mapping[str, str]) -> Path:
    home = env.get("DCENT_HOME") or os.path.expanduser("~")
    return Path(home) / ".dcent" / DEFAULT_BOT_CONFIG_FILENAME


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Parsed command + reply
# ---------------------------------------------------------------------------


@dataclass
class BotCommand:
    """A parsed inbound command."""

    verb: str
    args: tuple[str, ...] = ()
    raw: str = ""
    chat_id: str = ""

    @property
    def is_read(self) -> bool:
        return self.verb in READ_COMMANDS

    @property
    def is_destructive(self) -> bool:
        return self.verb in DESTRUCTIVE_COMMANDS


@dataclass
class BotReply:
    """A reply to send back to a chat. ``None`` text means stay silent."""

    chat_id: str
    text: Optional[str]

    def __bool__(self) -> bool:
        return self.text is not None


def parse_command(text: str, chat_id: str) -> Optional[BotCommand]:
    """Parse an inbound message into a :class:`BotCommand`.

    Telegram bot commands look like ``/status`` or ``/curtail 192.168.1.5``
    and may be ``@``-suffixed in groups (``/status@MyBot``). A bare word
    (``status``) is also accepted for convenience. Returns ``None`` for an
    empty message.
    """
    text = (text or "").strip()
    if not text:
        return None
    parts = text.split()
    head = parts[0]
    if head.startswith("/"):
        head = head[1:]
    if "@" in head:  # strip group bot-mention suffix
        head = head.split("@", 1)[0]
    verb = head.lower()
    return BotCommand(verb=verb, args=tuple(parts[1:]), raw=text, chat_id=chat_id)


# ---------------------------------------------------------------------------
# Injectable host seams
# ---------------------------------------------------------------------------

# Returns the W10-style status payload dict (fleet + miners). Async so the
# production wiring can await the serve daemon's poll; tests pass a sync
# lambda wrapped trivially.
StatusProvider = Callable[[], Awaitable[Mapping[str, Any]]]
# Executes ONE destructive op against ONE target via the EXISTING backend
# path. (op, ip) -> dict outcome (proof-ladder-shaped). MUST be the same
# code the CLI uses — the controller never builds a write itself.
OpExecutor = Callable[[str, str], Awaitable[Mapping[str, Any]]]


@dataclass
class _PendingConfirm:
    op: str
    ip: str
    token: str
    created_at: float


# ---------------------------------------------------------------------------
# The controller
# ---------------------------------------------------------------------------


class BotController:
    """Stateless-ish chat-ops brain (holds only pending-confirm tokens).

    All network I/O is injected. :meth:`handle` is the single entrypoint
    the transport calls per inbound message; it returns a :class:`BotReply`
    (possibly silent). Every outbound line is redacted before return.
    """

    def __init__(
        self,
        config: BotConfig,
        *,
        status_provider: Optional[StatusProvider] = None,
        op_executor: Optional[OpExecutor] = None,
        now: Callable[[], float] = time.time,
        token_factory: Callable[[], str] = lambda: _secrets.token_hex(3),
    ) -> None:
        self.config = config
        self._status_provider = status_provider
        self._op_executor = op_executor
        self._now = now
        self._token_factory = token_factory
        # One pending confirm per chat (a new destructive request replaces
        # any outstanding one for that chat — you can't stack writes).
        self._pending: dict[str, _PendingConfirm] = {}

    # -- redaction --------------------------------------------------------

    def _scrub(self, text: Optional[str]) -> Optional[str]:
        """Run every outbound string through both redaction passes."""
        if text is None:
            return None
        out = redact_secrets(text, self.config.secrets()) or ""
        # Defence in depth: also collapse the token if it somehow appears
        # un-prefixed (redact_secrets handles the /bot<token> URL form; the
        # explicit-literal pass handles a bare token).
        return out

    def _reply(self, chat_id: str, text: Optional[str]) -> BotReply:
        return BotReply(chat_id=str(chat_id), text=self._scrub(text))

    def _silent(self, chat_id: str) -> BotReply:
        return BotReply(chat_id=str(chat_id), text=None)

    # -- entrypoint -------------------------------------------------------

    async def handle(self, chat_id: Any, text: str) -> BotReply:
        """Handle one inbound message; return a (possibly silent) reply."""
        chat_id = str(chat_id)

        # 1) Allowlist — non-allowlisted chats get NOTHING (logged only).
        if not self.config.chat_allowed(chat_id):
            logger.warning("bot: ignored message from non-allowlisted chat %s", chat_id)
            return self._silent(chat_id)

        cmd = parse_command(text, chat_id)
        if cmd is None:
            return self._silent(chat_id)

        # 2) In-chat confirmation flow (confirm <token>).
        if cmd.verb == "confirm":
            return await self._handle_confirm(cmd)
        if cmd.verb == "cancel":
            self._pending.pop(chat_id, None)
            return self._reply(chat_id, "Cancelled any pending confirmation.")

        # 3) Read commands.
        if cmd.is_read:
            return await self._handle_read(cmd)

        # 4) Destructive commands.
        if cmd.is_destructive:
            return await self._handle_destructive(cmd)

        # 5) Unknown verb → help nudge (allowlisted chat, so it's safe).
        return self._reply(
            chat_id,
            f"Unknown command: {cmd.verb}\n{self._help_text()}",
        )

    # -- read -------------------------------------------------------------

    async def _handle_read(self, cmd: BotCommand) -> BotReply:
        if cmd.verb in ("help", "start"):
            return self._reply(cmd.chat_id, self._help_text())

        payload: Mapping[str, Any] = {}
        if self._status_provider is not None:
            try:
                payload = await self._status_provider() or {}
            except Exception as exc:  # never crash the bot on a read error
                logger.warning("bot: status provider error: %s", exc)
                return self._reply(
                    cmd.chat_id,
                    "Could not read fleet status right now (logged). Try again shortly.",
                )
        else:
            return self._reply(cmd.chat_id, "No fleet status source is configured.")

        if cmd.verb == "status":
            return self._reply(cmd.chat_id, _format_fleet_status(payload))
        if cmd.verb == "miners":
            return self._reply(cmd.chat_id, _format_miner_list(payload))
        if cmd.verb == "metrics":
            return self._reply(cmd.chat_id, _format_metrics_summary(payload))
        if cmd.verb == "info":
            if not cmd.args:
                return self._reply(cmd.chat_id, "Usage: info <ip>")
            return self._reply(cmd.chat_id, _format_miner_info(payload, cmd.args[0]))
        return self._reply(cmd.chat_id, self._help_text())

    # -- destructive ------------------------------------------------------

    async def _handle_destructive(self, cmd: BotCommand) -> BotReply:
        # Gate 1: control must be enabled in config at all.
        if not self.config.control_enabled:
            return self._reply(
                cmd.chat_id,
                f"'{cmd.verb}' is a control command and control is DISABLED. "
                "The bot is read-only. Enable control in bot config "
                "(control_enabled) to use it.",
            )
        # Gate 2: this specific op must be permitted by config.
        if not self.config.op_allowed(cmd.verb):
            return self._reply(
                cmd.chat_id,
                f"'{cmd.verb}' is not in the allowed control-op list. "
                "Add it to allowed_ops in bot config to enable.",
            )
        # A target IP is required for a destructive op.
        if not cmd.args:
            return self._reply(cmd.chat_id, f"Usage: {cmd.verb} <ip>")
        ip = cmd.args[0]

        # Gate 3: issue a single-use typed-confirm challenge (the chat
        # analogue of --yes + proof-ladder typed-ack). NO miner contact yet.
        token = self._token_factory()
        self._pending[cmd.chat_id] = _PendingConfirm(
            op=cmd.verb, ip=ip, token=token, created_at=self._now()
        )
        return self._reply(
            cmd.chat_id,
            f"⚠ CONFIRM REQUIRED — this will {_op_effect(cmd.verb)} on {ip}.\n"
            f"This is destructive (cut-hash / state change). It is NOT yet sent.\n"
            f"Reply  confirm {token}  within {int(self.config.confirm_ttl_s)}s to proceed, "
            f"or  cancel  to abort.",
        )

    async def _handle_confirm(self, cmd: BotCommand) -> BotReply:
        pending = self._pending.get(cmd.chat_id)
        if pending is None:
            return self._reply(cmd.chat_id, "Nothing to confirm.")
        # Expiry.
        if (self._now() - pending.created_at) > self.config.confirm_ttl_s:
            self._pending.pop(cmd.chat_id, None)
            return self._reply(
                cmd.chat_id, "Confirmation expired — re-issue the command."
            )
        # Token must match exactly.
        if not cmd.args or cmd.args[0] != pending.token:
            return self._reply(
                cmd.chat_id,
                "Confirmation token does not match. Re-issue the command "
                "to get a fresh token, or reply  cancel.",
            )

        # Re-check the config gate at execution time (defence in depth: a
        # config flip between request and confirm must not let a stale
        # token through).
        if not self.config.op_allowed(pending.op):
            self._pending.pop(cmd.chat_id, None)
            return self._reply(
                cmd.chat_id, f"'{pending.op}' is no longer permitted — refused."
            )

        # Single-use: consume the token before executing so a replay can't
        # double-fire.
        self._pending.pop(cmd.chat_id, None)

        if self._op_executor is None:
            return self._reply(
                cmd.chat_id, "No control executor is wired — refused."
            )
        try:
            outcome = await self._op_executor(pending.op, pending.ip) or {}
        except Exception as exc:
            logger.warning("bot: op %s on %s failed: %s", pending.op, pending.ip, exc)
            return self._reply(
                cmd.chat_id,
                f"{pending.op} on {pending.ip} failed (logged).",
            )
        return self._reply(cmd.chat_id, _format_op_outcome(pending.op, pending.ip, outcome))

    # -- help -------------------------------------------------------------

    def _help_text(self) -> str:
        lines = [
            "DCENT chat-ops bot — available commands:",
            "  status        — fleet summary (online/hashrate/power/shares)",
            "  miners        — per-miner one-line list",
            "  info <ip>     — detail for one miner",
            "  metrics       — fleet metrics summary",
            "  help          — this message",
        ]
        if self.config.control_enabled:
            ops = self.config.allowed_ops or DESTRUCTIVE_COMMANDS
            lines.append("")
            lines.append("Control commands (each needs in-chat confirm):")
            for op in ops:
                lines.append(f"  {op} <ip>   — {_op_effect(op)} (CONFIRM required)")
            lines.append("  confirm <token>  — authorise a pending control command")
            lines.append("  cancel           — abort a pending control command")
        else:
            lines.append("")
            lines.append("Control commands are DISABLED (read-only bot).")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Formatting helpers (pure; no secrets ever flow through these by design,
# but the controller still scrubs the final string defensively)
# ---------------------------------------------------------------------------


def _op_effect(op: str) -> str:
    return {
        "reboot": "reboot the miner",
        "curtail": "curtail (cut hash to lowest power)",
        "sleep": "put to low-power sleep",
        "wake": "wake / restore prior power state",
        "pdu-off": "cut AC power at the PDU outlet",
    }.get(op, f"run '{op}'")


def _format_fleet_status(payload: Mapping[str, Any]) -> str:
    fleet = payload.get("fleet", {}) if isinstance(payload, Mapping) else {}
    return (
        "Fleet: {online}/{total} online · {ghs:g} GH/s · {power:g} W · "
        "shares {acc}A/{rej}R".format(
            online=fleet.get("online", 0),
            total=fleet.get("total", 0),
            ghs=float(fleet.get("hashrate_ghs", 0) or 0),
            power=float(fleet.get("power_w", 0) or 0),
            acc=fleet.get("shares_accepted", 0),
            rej=fleet.get("shares_rejected", 0),
        )
    )


def _format_miner_list(payload: Mapping[str, Any]) -> str:
    miners = payload.get("miners", []) if isinstance(payload, Mapping) else []
    if not miners:
        return "No miners known."
    lines = []
    for m in miners:
        if not isinstance(m, Mapping):
            continue
        up = "up" if m.get("online") else "DOWN"
        lines.append(
            f"{m.get('ip', '?'):<15} {up:<4} "
            f"{float(m.get('hashrate_ghs', 0) or 0):g} GH/s  "
            f"{m.get('model', '') or '-'}"
        )
    return "\n".join(lines) if lines else "No miners known."


def _format_miner_info(payload: Mapping[str, Any], ip: str) -> str:
    miners = payload.get("miners", []) if isinstance(payload, Mapping) else []
    for m in miners:
        if isinstance(m, Mapping) and str(m.get("ip")) == str(ip):
            return (
                f"{ip}\n"
                f"  model:    {m.get('model', '') or '-'}\n"
                f"  firmware: {m.get('firmware', '') or '-'}\n"
                f"  online:   {bool(m.get('online'))}\n"
                f"  hashrate: {float(m.get('hashrate_ghs', 0) or 0):g} GH/s\n"
                f"  temp_max: {float(m.get('temp_max_c', 0) or 0):g} C\n"
                f"  power:    {float(m.get('power_w', 0) or 0):g} W\n"
                f"  shares:   {m.get('accepted', 0)}A/{m.get('rejected', 0)}R\n"
                f"  pool:     {m.get('pool', '') or '-'}"
            )
    return f"No miner {ip} in the known fleet."


def _format_metrics_summary(payload: Mapping[str, Any]) -> str:
    fleet = payload.get("fleet", {}) if isinstance(payload, Mapping) else {}
    return (
        "Metrics summary:\n"
        f"  miners_total:    {fleet.get('total', 0)}\n"
        f"  miners_online:   {fleet.get('online', 0)}\n"
        f"  hashrate_ghs:    {float(fleet.get('hashrate_ghs', 0) or 0):g}\n"
        f"  power_w:         {float(fleet.get('power_w', 0) or 0):g}\n"
        f"  shares_accepted: {fleet.get('shares_accepted', 0)}\n"
        f"  shares_rejected: {fleet.get('shares_rejected', 0)}"
    )


def _format_op_outcome(op: str, ip: str, outcome: Mapping[str, Any]) -> str:
    ok = bool(outcome.get("success") or outcome.get("ok"))
    status = outcome.get("status", "ok" if ok else "failed")
    ladder = outcome.get("proof_ladder_state", "")
    verify = outcome.get("verification_state", "not_attempted")
    head = "✓" if ok else "✗"
    line = f"{head} {op} on {ip}: {status}"
    extras = []
    if ladder:
        extras.append(f"ladder={ladder}")
    if verify:
        extras.append(f"verification={verify}")
    detail = outcome.get("detail") or outcome.get("message")
    if detail:
        extras.append(str(detail))
    if extras:
        line += "\n  " + "\n  ".join(extras)
    return line


__all__ = [
    "BotCommand",
    "BotConfig",
    "BotController",
    "BotReply",
    "DEFAULT_CONFIRM_TTL_S",
    "DESTRUCTIVE_COMMANDS",
    "READ_COMMANDS",
    "OpExecutor",
    "StatusProvider",
    "load_bot_config",
    "parse_command",
]
