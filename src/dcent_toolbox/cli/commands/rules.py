# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent rules` — YAML-driven automation engine: trigger+action rules with local SQLite audit log.

Subcommands::

    dcent rules list                          # show registered rules
    dcent rules add <yaml-file>               # register a new rule
    dcent rules remove <rule-id>              # remove a rule
    dcent rules enable <rule-id>              # flip enabled=true
    dcent rules disable <rule-id>             # flip enabled=false
    dcent rules audit-log [--limit N] [--rule-id ID] [--format ...]
    dcent rules run-once <rule-id>            # manually fire a rule
    dcent rules test-notify <channel> ...     # send a one-off test notification

Local-only. No cloud tether. Rules live at ``~/.dcent/rules.yaml``;
the audit log lives at ``~/.dcent/rules-audit.db``. Rule actions that
touch live miners go through the existing safety gates — the engine
NEVER sets ``--accept-degraded-hardware`` style overrides on the
operator's behalf.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys
import time
from pathlib import Path
from typing import Any, Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.rules import (
    AuditLog,
    Engine,
    EvaluationContext,
    Rule,
    RuleStorage,
    RuleValidationError,
    SCHEMA_VERSION,
    Scheduler,
    load_rule_from_mapping,
    load_rules_yaml,
    send_test_notification,
)


# ---------------------------------------------------------------------------
# argparse wiring
# ---------------------------------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "rules",
        help="YAML-driven automation engine (triggers + actions + audit log)",
        description=(
            "YAML-driven automation engine. "
            "Define rules in YAML (temperature / share-rate / pool / chain / "
            "accepted-share / cron triggers; reboot / set-pool / set-freq / "
            "set-fan / notify / pause-mining actions). Every rule fire is "
            "recorded in the local SQLite audit log. 100%% local — no cloud."
        ),
    )
    sub = p.add_subparsers(dest="rules_action")

    # list
    p_list = sub.add_parser("list", help="List registered rules")
    # Unified format contract: ``--format`` writes the same
    # ``output_format`` destination the global ``--json`` / ``--csv``
    # use, and ``--yaml`` is the command-specific store_const alias
    # (the pattern memory.py / doctor.py use). csv is a real flat-row
    # export of the rule table.
    p_list.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json", "yaml", "csv"),
        default="table",
        help="Output format (default: table)",
    )
    p_list.add_argument(
        "--yaml", dest="output_format", action="store_const", const="yaml",
        help="Output as YAML",
    )

    # add
    p_add = sub.add_parser("add", help="Register a rule from a YAML file")
    p_add.add_argument("yaml_file", help="Path to a YAML file containing one or more rules")
    p_add.add_argument(
        "--replace",
        action="store_true",
        help="Allow overwriting an existing rule with the same id",
    )

    # remove
    p_rm = sub.add_parser("remove", help="Remove a rule by id")
    p_rm.add_argument("rule_id")

    # enable / disable
    sub.add_parser("enable", help="Enable a rule").add_argument("rule_id")
    sub.add_parser("disable", help="Disable a rule").add_argument("rule_id")

    # audit-log
    p_audit = sub.add_parser("audit-log", help="Query the rule-fire audit log")
    p_audit.add_argument("--limit", type=int, default=50, help="Max rows (default 50)")
    p_audit.add_argument("--rule-id", default=None, help="Filter to a specific rule id")
    # Unified format contract: ``--format`` shares ``output_format`` with
    # the global ``--json`` / ``--csv``. The audit log is a flat row set,
    # so csv is a real export.
    p_audit.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json", "csv"),
        default="table",
        help="Output format (default: table)",
    )

    # run-once
    p_run = sub.add_parser(
        "run-once",
        help="Manually fire a rule (testing; bypasses cooldown)",
    )
    p_run.add_argument("rule_id")
    p_run.add_argument(
        "--respect-cooldown",
        action="store_true",
        help="Honor the rule's cooldown_s instead of bypassing it",
    )

    # test-notify — the local equivalent of the dashboard
    # /api/config/<channel>/test endpoint. Sends ONE notification.
    p_test = sub.add_parser(
        "test-notify",
        help="Send a one-off test notification (webhook/discord/telegram/email)",
        description=(
            "Verify a notification channel WITHOUT registering a rule. "
            "Secrets are read from flags or env (DCENT_NOTIFY_*) and are "
            "never echoed back or written to the audit log."
        ),
    )
    p_test.add_argument(
        "channel",
        choices=("webhook", "discord", "telegram", "email"),
        help="Notification channel to test",
    )
    p_test.add_argument("--url", help="webhook/discord URL")
    p_test.add_argument("--bot-token", help="telegram bot token (or DCENT_NOTIFY_TG_TOKEN)")
    p_test.add_argument("--chat-id", help="telegram chat id (or DCENT_NOTIFY_TG_CHAT)")
    p_test.add_argument("--smtp-host", help="email: SMTP host")
    p_test.add_argument("--smtp-port", type=int, default=587, help="email: SMTP port (default 587)")
    p_test.add_argument(
        "--security",
        choices=("starttls", "ssl", "none"),
        default="starttls",
        help="email: transport security (default starttls)",
    )
    p_test.add_argument("--username", help="email: SMTP username (or DCENT_NOTIFY_SMTP_USER)")
    p_test.add_argument("--password", help="email: SMTP password (or DCENT_NOTIFY_SMTP_PASS)")
    p_test.add_argument("--from-addr", help="email: From address")
    p_test.add_argument("--to-addr", help="email: To address")
    p_test.add_argument("--message", default=None, help="Override the test message body")

    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> int:
    console = Console()
    action = getattr(args, "rules_action", None)
    if not action:
        console.print(
            "[yellow]Usage: dcent rules "
            "{list|add|remove|enable|disable|audit-log|run-once|test-notify}[/yellow]"
        )
        return 1

    handlers = {
        "list": _run_list,
        "add": _run_add,
        "remove": _run_remove,
        "enable": lambda a, c: _run_toggle(a, c, enabled=True),
        "disable": lambda a, c: _run_toggle(a, c, enabled=False),
        "audit-log": _run_audit_log,
        "run-once": _run_once,
        "test-notify": _run_test_notify,
    }
    handler = handlers[action]
    return int(handler(args, console) or 0)


# ---------------------------------------------------------------------------
# list
# ---------------------------------------------------------------------------


def _resolve_format(args: argparse.Namespace, default: str = "table") -> str:
    """Resolve the effective output format (global + per-command share dest)."""
    return getattr(args, "output_format", default) or default


def _emit_csv_rows(rows: list[dict[str, Any]], fieldnames: list[str]) -> None:
    """Write a list of dict rows as CSV to stdout."""
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {k: ("" if row.get(k) is None else row.get(k)) for k in fieldnames}
        )
    sys.stdout.write(out.getvalue())


def _run_list(args: argparse.Namespace, console: Console) -> int:
    storage = RuleStorage()
    rules = storage.load()
    fmt = _resolve_format(args)

    if fmt == "json":
        payload = {"schema_version": SCHEMA_VERSION, "rules": [r.to_dict() for r in rules]}
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0
    if fmt == "yaml":
        # Reuse the storage serializer
        from dcent_toolbox.core.rules.storage import _serialize_yaml

        sys.stdout.write(
            _serialize_yaml({"schema_version": SCHEMA_VERSION, "rules": [r.to_dict() for r in rules]})
        )
        return 0
    if fmt == "csv":
        rows = [{
            "id": r.id,
            "name": r.name,
            "trigger": r.trigger.type,
            "action": r.action.type,
            "enabled": r.enabled,
            "cooldown_s": r.cooldown_s,
            "last_fired_at": r.last_fired_at or "",
        } for r in rules]
        _emit_csv_rows(
            rows,
            ["id", "name", "trigger", "action",
             "enabled", "cooldown_s", "last_fired_at"],
        )
        return 0

    table = Table(
        title=f"dcent rules ({len(rules)})",
        show_lines=False,
    )
    table.add_column("ID", style="bold")
    table.add_column("Name")
    table.add_column("Trigger", style="cyan")
    table.add_column("Action", style="magenta")
    table.add_column("Enabled", no_wrap=True)
    table.add_column("Cooldown", no_wrap=True)
    table.add_column("Last fired", no_wrap=True)

    audit = _try_load_audit()
    for rule in rules:
        last = "—"
        if audit is not None:
            rec = audit.last_fired_for(rule.id)
            if rec is not None:
                last = rec.fired_at
        elif rule.last_fired_at:
            last = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(rule.last_fired_at))
        enabled_cell = "[green]yes[/green]" if rule.enabled else "[dim]no[/dim]"
        table.add_row(
            rule.id,
            rule.name,
            rule.trigger.type,
            rule.action.type,
            enabled_cell,
            f"{rule.cooldown_s}s",
            last,
        )
    console.print(table)
    if not rules:
        console.print("[dim]No rules registered. Add one with `dcent rules add <yaml-file>`.[/dim]")
    return 0


def _try_load_audit() -> Optional[AuditLog]:
    try:
        return AuditLog()
    except Exception:  # pragma: no cover — defensive (e.g. read-only homedir in CI)
        return None


# ---------------------------------------------------------------------------
# add / remove / toggle
# ---------------------------------------------------------------------------


def _run_add(args: argparse.Namespace, console: Console) -> int:
    path = Path(args.yaml_file).expanduser()
    if not path.exists():
        console.print(f"[red]YAML file not found: {path}[/red]")
        return 2
    text = path.read_text(encoding="utf-8")
    try:
        rules = load_rules_yaml(text)
    except RuleValidationError as exc:
        console.print(f"[red]Rule validation error: {exc}[/red]")
        return 3
    if not rules:
        console.print("[yellow]No rules found in YAML file.[/yellow]")
        return 0

    storage = RuleStorage()
    existing = storage.load()
    existing_ids = {r.id for r in existing}
    added: list[str] = []
    replaced: list[str] = []
    for rule in rules:
        if rule.id in existing_ids:
            if not args.replace:
                console.print(
                    f"[red]rule id {rule.id!r} already exists — use --replace to overwrite[/red]"
                )
                return 4
            for i, r in enumerate(existing):
                if r.id == rule.id:
                    existing[i] = rule
                    replaced.append(rule.id)
                    break
        else:
            existing.append(rule)
            existing_ids.add(rule.id)
            added.append(rule.id)

    storage.save(existing)
    if added:
        console.print(f"[green]Added {len(added)} rule(s): {', '.join(added)}[/green]")
    if replaced:
        console.print(f"[yellow]Replaced {len(replaced)} rule(s): {', '.join(replaced)}[/yellow]")
    return 0


def _run_remove(args: argparse.Namespace, console: Console) -> int:
    storage = RuleStorage()
    if storage.remove(args.rule_id):
        console.print(f"[green]Removed rule {args.rule_id!r}[/green]")
        return 0
    console.print(f"[red]Rule not found: {args.rule_id!r}[/red]")
    return 1


def _run_toggle(args: argparse.Namespace, console: Console, *, enabled: bool) -> int:
    storage = RuleStorage()
    rule = storage.set_enabled(args.rule_id, enabled)
    if rule is None:
        console.print(f"[red]Rule not found: {args.rule_id!r}[/red]")
        return 1
    state = "enabled" if enabled else "disabled"
    console.print(f"[green]{state.title()} rule {rule.id!r}[/green]")
    return 0


# ---------------------------------------------------------------------------
# audit-log
# ---------------------------------------------------------------------------


def _run_audit_log(args: argparse.Namespace, console: Console) -> int:
    audit = AuditLog()
    rows = audit.query(rule_id=args.rule_id, limit=args.limit)
    fmt = _resolve_format(args)

    if fmt == "json":
        sys.stdout.write(json.dumps([r.to_dict() for r in rows], indent=2) + "\n")
        return 0
    if fmt == "csv":
        csv_rows = [{
            "id": r.id,
            "fired_at": r.fired_at,
            "rule_id": r.rule_id,
            "target_ip": r.target_ip or "",
            "action_type": r.action_type or "",
            "action_result": r.action_result or "",
            "error": r.error or "",
        } for r in rows]
        _emit_csv_rows(
            csv_rows,
            ["id", "fired_at", "rule_id", "target_ip",
             "action_type", "action_result", "error"],
        )
        return 0

    table = Table(title=f"rule_fires (last {len(rows)})", show_lines=False)
    table.add_column("#", style="dim", no_wrap=True)
    table.add_column("Fired at", no_wrap=True)
    table.add_column("Rule", style="bold")
    table.add_column("Target", style="cyan")
    table.add_column("Action", style="magenta")
    table.add_column("Result", no_wrap=True)
    table.add_column("Error")

    for r in rows:
        result_style = {
            "success": "green",
            "failed": "red",
            "safety_blocked": "yellow",
        }.get(r.action_result or "", "")
        result_cell = (
            f"[{result_style}]{r.action_result}[/{result_style}]" if result_style else (r.action_result or "")
        )
        table.add_row(
            str(r.id),
            r.fired_at,
            r.rule_id,
            r.target_ip or "—",
            r.action_type or "—",
            result_cell,
            (r.error or "")[:80],
        )
    console.print(table)
    if not rows:
        console.print(f"[dim]No audit entries. ({audit.db_path})[/dim]")
    return 0


# ---------------------------------------------------------------------------
# run-once
# ---------------------------------------------------------------------------


def _run_once(args: argparse.Namespace, console: Console) -> int:
    storage = RuleStorage()
    rule = storage.get(args.rule_id)
    if rule is None:
        console.print(f"[red]Rule not found: {args.rule_id!r}[/red]")
        return 1

    audit = _try_load_audit()
    engine = Engine(audit_log=audit)
    scheduler = Scheduler(
        storage=storage,
        engine=engine,
        context_provider=_default_context_provider,
    )

    try:
        rule_loaded, evaluation, results = asyncio.run(
            scheduler.tick_once(
                args.rule_id,
                ignore_cooldown=not args.respect_cooldown,
            )
        )
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted[/yellow]")
        return 130

    if rule_loaded is None:
        console.print(f"[red]Rule not found: {args.rule_id!r}[/red]")
        return 1

    console.print(
        f"[bold]Rule:[/bold] {rule_loaded.id} ({rule_loaded.name})"
    )
    console.print(f"[bold]Trigger:[/bold] {rule_loaded.trigger.type}")
    console.print(f"[bold]Action:[/bold] {rule_loaded.action.type}")
    console.print(
        f"[bold]Evaluation:[/bold] matched={evaluation.matched} — {evaluation.reason or '(no reason)'}"
    )

    if not results:
        console.print("[dim]No actions fired.[/dim]")
        return 0

    table = Table(title=f"action fires ({len(results)})", show_lines=False)
    table.add_column("Target IP", style="cyan")
    table.add_column("Action", style="magenta")
    table.add_column("Success", no_wrap=True)
    table.add_column("Detail")
    for res in results:
        sym = "[green]ok[/green]" if res.success else ("[yellow]blocked[/yellow]" if res.safety_blocked else "[red]fail[/red]")
        detail = res.detail or res.error or ""
        table.add_row(res.target_ip, res.action_type, sym, detail[:80])
    console.print(table)
    return 0 if all(r.success or r.safety_blocked for r in results) else 1


# ---------------------------------------------------------------------------
# test-notify
# ---------------------------------------------------------------------------


def _run_test_notify(args: argparse.Namespace, console: Console) -> int:
    import os

    from dcent_toolbox.core.rules import RuleValidationError as _RVE

    channel = args.channel
    params: dict = {}
    if channel in ("webhook", "discord"):
        if not args.url:
            console.print(f"[red]{channel} test requires --url[/red]")
            return 2
        params["url"] = args.url
    elif channel == "telegram":
        token = args.bot_token or os.environ.get("DCENT_NOTIFY_TG_TOKEN")
        chat = args.chat_id or os.environ.get("DCENT_NOTIFY_TG_CHAT")
        if not token or not chat:
            console.print(
                "[red]telegram test requires --bot-token/--chat-id "
                "(or DCENT_NOTIFY_TG_TOKEN / DCENT_NOTIFY_TG_CHAT)[/red]"
            )
            return 2
        params["bot_token"] = token
        params["chat_id"] = chat
    elif channel == "email":
        if not args.smtp_host or not args.to_addr:
            console.print("[red]email test requires --smtp-host and --to-addr[/red]")
            return 2
        params["smtp_host"] = args.smtp_host
        params["smtp_port"] = args.smtp_port
        params["security"] = args.security
        params["to_addr"] = args.to_addr
        if args.from_addr:
            params["from_addr"] = args.from_addr
        user = args.username or os.environ.get("DCENT_NOTIFY_SMTP_USER")
        pw = args.password or os.environ.get("DCENT_NOTIFY_SMTP_PASS")
        if user:
            params["username"] = user
        if pw:
            params["password"] = pw

    kwargs = {}
    if args.message:
        kwargs["message"] = args.message

    try:
        result = asyncio.run(send_test_notification(channel, params, **kwargs))
    except _RVE as exc:
        console.print(f"[red]Notification config invalid: {exc}[/red]")
        return 3
    except KeyboardInterrupt:
        console.print("[yellow]Interrupted[/yellow]")
        return 130

    # ActionResult already has secrets redacted by the dispatcher.
    if result.success:
        console.print(
            f"[green]OK[/green] {channel} test sent — {result.detail or '(delivered)'}"
        )
        return 0
    console.print(
        f"[red]FAILED[/red] {channel} test — {result.error or result.detail or 'unknown error'}"
    )
    return 1


def _default_context_provider() -> EvaluationContext:
    """A no-target context for the CLI run-once path.

    Tests inject their own provider. The CLI does NOT auto-scan the
    network — that would surprise an operator who typed `dcent rules
    run-once` and is the kind of cloud-tether thing we're avoiding.
    For targeted live execution, wire `target_filter.ips` into the
    rule itself and the rule's own action dispatcher.
    """

    return EvaluationContext(targets=[])
