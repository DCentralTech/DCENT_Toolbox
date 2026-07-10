# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent bot`` — SAFE Telegram chat-ops controller.

A Telegram bot that lets an allowlisted operator query (and, when control
is explicitly enabled, command) the fleet from chat — over the EXISTING
backends + the W10 ``dcent serve`` status surface. This is the inbound
counterpart to ``dcent serve``'s Telegram *alert* sink.

HARD SAFETY MODEL (enforced in :mod:`dcent_toolbox.core.bot.controller`):

* **OFF by default.** ``dcent bot run`` refuses to start without an
  explicit config (token + non-empty chat-ID allowlist). No flags, no
  config → it prints how to configure and exits non-destructively.
* **Allowlist.** Only allowlisted chats are answered; all others are
  ignored and logged.
* **Read-only default.** ``status`` / ``miners`` / ``info`` / ``metrics``
  are the default capability. DESTRUCTIVE ops (reboot / curtail / sleep /
  wake / pdu-off) are DISABLED unless ``control_enabled`` is set in config
  AND each one is confirmed in-chat with a typed token (the chat analogue
  of ``--yes`` + the proof-ladder typed-ack) — and they run via the SAME
  backend ops the CLI uses.
* **Secrets never echoed.** Every outbound line is redacted.
* **No inbound port.** Long-polling only.

Transport (``httpx``) is a core dep but imported lazily; the ``[bot]``
extra documents it. ``register()`` imports only argparse.
"""

from __future__ import annotations

import argparse


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "bot",
        help="SAFE Telegram chat-ops bot (read-only by default; OFF unless configured)",
        description=(
            "Run a Telegram bot for chat-ops over your fleet. OFF by default: "
            "requires a bot token + a chat-ID allowlist (config file or env). "
            "Read-only by default; destructive control is a separate opt-in and "
            "every destructive command requires an in-chat typed confirmation."
        ),
    )
    sub = p.add_subparsers(dest="bot_cmd")

    run_p = sub.add_parser(
        "run",
        help="Start the long-polling bot (requires explicit config)",
        description=(
            "Start the Telegram bot via long-polling (no inbound port). "
            "Refuses to start unless a bot token and a non-empty chat-ID "
            "allowlist are configured."
        ),
    )
    run_p.add_argument(
        "--targets",
        default="",
        metavar="IP[,IP...]",
        help="Fixed fleet to report on (skips discovery). Recommended for the bot.",
    )
    run_p.add_argument(
        "--scan",
        default="192.168.1.0/24",
        metavar="CIDR",
        help="Discovery range when no --targets given (default: 192.168.1.0/24)",
    )
    run_p.add_argument(
        "--poll-concurrency",
        type=int,
        default=4,
        help="Max concurrent backend polls when refreshing status (default: 4)",
    )
    run_p.set_defaults(func=run)

    status_p = sub.add_parser(
        "status",
        help="Show the bot configuration (redacted) without starting it",
        description="Print the resolved bot config (token redacted) and whether it is runnable.",
    )
    status_p.set_defaults(func=show_status)

    p.set_defaults(func=_default)


def _default(args: argparse.Namespace) -> None:
    import sys

    from rich.console import Console

    # Standardized group-command contract: no subcommand -> print the
    # group help/usage and exit 2 (usage error), matching `dcent asic`.
    Console().print(
        "[yellow]Usage:[/yellow] dcent bot run   (start the bot)   |   "
        "dcent bot status   (show config)\n"
        "The bot is OFF by default — configure ~/.dcent/bot.yaml or set "
        "DCENT_BOT_TOKEN + DCENT_BOT_ALLOWED_CHATS first."
    )
    sys.exit(2)


def _parse_targets(raw: str) -> list[str]:
    return [t.strip() for t in (raw or "").split(",") if t.strip()]


def show_status(args: argparse.Namespace) -> None:
    import json

    from rich.console import Console

    from dcent_toolbox.cli.commands._secret_output import REDACTED_SENTINEL
    from dcent_toolbox.core.bot.controller import load_bot_config

    console = Console()
    fmt = getattr(args, "output_format", "table")
    cfg = load_bot_config()

    info = {
        "enabled": cfg.enabled,
        "runnable": cfg.is_runnable(),
        "bot_token": REDACTED_SENTINEL if cfg.bot_token else "",
        "allowed_chat_ids": list(cfg.allowed_chat_ids),
        "control_enabled": cfg.control_enabled,
        "allowed_ops": list(cfg.allowed_ops),
        "confirm_ttl_s": cfg.confirm_ttl_s,
    }
    if fmt == "json":
        print(json.dumps(info, indent=2))
        return
    console.print("[bold]dcent bot — configuration[/bold]")
    console.print(f"  enabled:          {info['enabled']}")
    console.print(f"  runnable:         {info['runnable']}")
    console.print(f"  bot_token:        {info['bot_token'] or '(none)'}")
    console.print(f"  allowed_chat_ids: {info['allowed_chat_ids'] or '(none — bot will refuse)'}")
    console.print(
        f"  control_enabled:  {info['control_enabled']}"
        + ("" if info["control_enabled"] else "  [dim](read-only)[/dim]")
    )
    console.print(f"  allowed_ops:      {info['allowed_ops'] or '(all destructive, if control on)'}")
    if not info["runnable"]:
        console.print(
            "\n[yellow]Not runnable.[/yellow] Provide a token and a non-empty "
            "chat-ID allowlist via ~/.dcent/bot.yaml or DCENT_BOT_TOKEN + "
            "DCENT_BOT_ALLOWED_CHATS."
        )


def run(args: argparse.Namespace) -> None:
    # Heavy imports live here so `register()` never drags in the backend /
    # serve / telegram stack (clean-wheel-smoke posture).
    import asyncio

    from rich.console import Console

    from dcent_toolbox.core.bot.controller import BotController, load_bot_config
    from dcent_toolbox.core.bot.telegram import (
        TelegramBotAPI,
        TelegramTransportUnavailable,
        run_long_poll,
    )

    console = Console()
    cfg = load_bot_config()

    # OFF by default — refuse to start without explicit config.
    if not cfg.is_runnable():
        console.print(
            "[red]dcent bot is OFF.[/red] It will not start without a bot token "
            "and a non-empty chat-ID allowlist.\n"
            "Configure ~/.dcent/bot.yaml (bot_token, allowed_chat_ids, optional "
            "control_enabled) or set DCENT_BOT_TOKEN + DCENT_BOT_ALLOWED_CHATS, "
            "then run `dcent bot run`.\n"
            "See `dcent bot status` for the resolved config."
        )
        return

    # Build the Telegram transport (degrade clearly if httpx is missing).
    try:
        api = TelegramBotAPI(cfg.bot_token, timeout_s=cfg.poll_timeout_s + 5)
    except TelegramTransportUnavailable as exc:
        console.print(f"[red]{exc}[/red]")
        return

    # Production seams: reads from the W10 serve daemon (one poll cycle per
    # read request), destructive ops via the existing backend op paths.
    daemon = _build_serve_daemon(args)
    op_executor = _build_op_executor()

    async def _status_provider():
        # Run a single discover+poll cycle and hand the controller the same
        # status payload `dcent serve --once` / GET /status produces.
        return await daemon.run_once()

    controller = BotController(
        cfg,
        status_provider=_status_provider,
        op_executor=op_executor,
    )

    console.print(
        f"[bold green]dcent bot[/bold green] starting (long-poll) — "
        f"{len(cfg.allowed_chat_ids)} allowlisted chat(s), "
        f"control={'ON' if cfg.control_enabled else 'OFF (read-only)'}.\n"
        "  No inbound port is opened. Ctrl+C to stop."
    )

    async def _serve() -> None:
        stop = asyncio.Event()
        await run_long_poll(
            api,
            controller.handle,
            poll_timeout_s=cfg.poll_timeout_s,
            stop_event=stop,
            on_log=lambda m: console.print(f"[dim]bot:[/dim] {m}"),
        )

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        console.print("\n[yellow]dcent bot stopped[/yellow]")


def _build_serve_daemon(args: argparse.Namespace):
    """Build a W10 ServeDaemon configured for the bot's read surface."""
    from dcent_toolbox.core.serve.daemon import ServeConfig, ServeDaemon

    cfg = ServeConfig(
        scan_network=getattr(args, "scan", "192.168.1.0/24"),
        targets=_parse_targets(getattr(args, "targets", "")),
        backend_concurrency=int(getattr(args, "poll_concurrency", 4)),
        # The bot never needs the HTTP exporter or the rules scheduler — it
        # only calls run_once() for a status payload.
        enable_rules=False,
    )
    return ServeDaemon(cfg)


def _build_op_executor():
    """Route a destructive bot op to the EXISTING backend/CLI op path.

    Returns an ``async (op, ip) -> dict`` executor. Each op reuses the same
    code the CLI command uses — the bot never invents a write path. The
    in-chat typed-confirm in the controller is the gate; this executor only
    runs *after* that gate has passed.
    """

    async def _execute(op: str, ip: str) -> dict:
        from dcent_toolbox.core.detector import detect_firmware
        from dcent_toolbox.core.miner import Miner

        miner = Miner(ip=ip)
        try:
            await detect_firmware(miner)
        except Exception as exc:
            return {
                "success": False,
                "status": "unreachable",
                "detail": f"detection failed: {exc}",
                "verification_state": "not_attempted",
            }

        if op in ("curtail", "sleep", "wake"):
            from dcent_toolbox.core.curtail import execute_curtail

            outcome = await execute_curtail(miner, op)
            return {
                "success": bool(getattr(outcome, "ok", False)),
                "status": getattr(outcome, "status", ""),
                "proof_ladder_state": getattr(outcome, "proof_ladder_state", ""),
                "verification_state": getattr(outcome, "verification_state", "not_attempted"),
                "detail": getattr(outcome, "message", ""),
            }

        if op == "reboot":
            from dcent_toolbox.backends import get_backend

            backend = get_backend(miner)
            try:
                ok = bool(await backend.reboot(miner))
            except NotImplementedError as exc:
                return {"success": False, "status": "unsupported", "detail": str(exc)}
            except Exception as exc:
                return {"success": False, "status": "failed", "detail": str(exc)}
            return {
                "success": ok,
                "status": "reboot-acknowledged" if ok else "failed",
                "verification_state": "not_attempted",
                "detail": "Backend acknowledged the reboot (not verified back).",
            }

        if op == "pdu-off":
            # PDU control is outlet-addressed, not IP-addressed, and needs an
            # operator-configured outlet mapping. Refuse honestly rather than
            # guess an outlet from an IP.
            return {
                "success": False,
                "status": "unsupported-from-chat",
                "detail": (
                    "pdu-off needs an operator-configured outlet mapping; run "
                    "`dcent pdu off <outlet>` from the CLI."
                ),
            }

        return {"success": False, "status": "unknown-op", "detail": f"unknown op {op}"}

    return _execute
