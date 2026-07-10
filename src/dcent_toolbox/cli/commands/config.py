# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""config command - read and set miner configuration.

Two subcommands:
- `config get <key>` — read-only.
- `config set <key> <value>` — DESTRUCTIVE; mutates miner config.

`config get`:
- target_observed_value — backend returned a value for the key.
- target_observed_value_not_found — backend responded but the key
  doesn't exist (DISTINCT from `target_unreachable`).
- target_unreachable — exception during the read.
- not_target_contacted — `--dry-run`.

`config set`:
- config_write_acknowledged — backend confirmed the write.
- config_write_failed — backend explicitly rejected the write.
- config_write_unsupported — the backend does not support writing
  that key (NotImplementedError).
- target_unreachable — exception during the write.
- not_target_contacted — `--dry-run`.

Note: `verification_state` is always `not_attempted` for `config set`
because the command never re-reads the key after the write — backend
ACK is not proof that the new value is in effect on the miner.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.backends import get_backend


# --- config get ---
CONFIG_GET_STATE_DRY_RUN_READY = "dry_run_ready"
CONFIG_GET_STATE_VALUE_READ = "value_read"
CONFIG_GET_STATE_VALUE_NOT_FOUND = "value_not_found"
CONFIG_GET_STATE_FAILED = "failed"

CONFIG_GET_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
CONFIG_GET_PROOF_TARGET_OBSERVED_VALUE = "target_observed_value"
CONFIG_GET_PROOF_TARGET_OBSERVED_VALUE_NOT_FOUND = "target_observed_value_not_found"
CONFIG_GET_PROOF_TARGET_UNREACHABLE = "target_unreachable"

# --- config set ---
CONFIG_SET_STATE_DRY_RUN_READY = "dry_run_ready"
CONFIG_SET_STATE_COMMAND_ACKNOWLEDGED = "command_acknowledged"
CONFIG_SET_STATE_COMMAND_FAILED = "command_failed"
CONFIG_SET_STATE_COMMAND_UNSUPPORTED = "command_unsupported"
CONFIG_SET_STATE_FAILED = "failed"

CONFIG_SET_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
CONFIG_SET_PROOF_CONFIG_WRITE_ACKNOWLEDGED = "config_write_acknowledged"
CONFIG_SET_PROOF_CONFIG_WRITE_FAILED = "config_write_failed"
CONFIG_SET_PROOF_CONFIG_WRITE_UNSUPPORTED = "config_write_unsupported"
CONFIG_SET_PROOF_TARGET_UNREACHABLE = "target_unreachable"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

CONFIG_GET_OBSERVATION_CAVEAT = (
    "config values reflect the moment of read; some keys are stateful "
    "and may differ on next read"
)
CONFIG_SET_OBSERVATION_CAVEAT = (
    "config write acknowledged means the backend wrote the config; the "
    "command does NOT read back the key, and some changes need a service "
    "restart to take effect"
)

_GET_FIELDNAMES = (
    "ip",
    "success",
    "config_get_state",
    "proof_ladder_state",
    "proof_scope",
    "key",
    "value",
    "detail",
)

_SET_FIELDNAMES = (
    "ip",
    "success",
    "config_set_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "key",
    "requested_value",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "config",
        help="Read or set miner configuration",
        description=(
            "Two config subcommands. `config get` is read-only and reports "
            "target_observed_value / target_observed_value_not_found / "
            "target_unreachable. `config set` is a write command that "
            "reports config_write_acknowledged / config_write_failed / "
            "config_write_unsupported / target_unreachable. "
            "verification_state is always not_attempted because the command "
            "never re-reads the key after the write."
        ),
    )
    sub = p.add_subparsers(dest="config_action")

    p_get = sub.add_parser("get", help="Read a config value")
    p_get.add_argument("targets", nargs="+", help="Target IPs")
    p_get.add_argument(
        "key",
        help=(
            "Config key to read (supports shared dot paths like "
            "network.hostname or mining.frequencyMhz)"
        ),
    )
    p_get.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not contact miners",
    )

    p_set = sub.add_parser("set", help="Set a config value")
    p_set.add_argument("targets", nargs="+", help="Target IPs")
    p_set.add_argument(
        "key",
        help=(
            "Config key to set (supports shared dot paths like "
            "auth.metricsRequireAuth)"
        ),
    )
    p_set.add_argument("value", help="Value to set")
    p_set.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show plan only; do not write config",
    )

    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()

    if not hasattr(args, "config_action") or not args.config_action:
        # Standardized group-command contract: no subcommand -> print the
        # group help/usage and exit 2 (usage error), matching `dcent asic`.
        console.print("[yellow]Usage: dcent config get|set <targets> <key> [value][/yellow]")
        sys.exit(2)

    if args.config_action == "get":
        _run_get(args, console)
    elif args.config_action == "set":
        _run_set(args, console)


# ---------------------------------------------------------------------------
# config get
# ---------------------------------------------------------------------------


def _config_get_row(
    *,
    ip: str,
    success: bool,
    config_get_state: str,
    proof_scope: str,
    key: str,
    value,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "config_get_state": config_get_state,
        "proof_ladder_state": config_get_state,
        "proof_scope": proof_scope,
        "key": key,
        "value": value if value is not None else "",
        "detail": detail,
    }


def _print_config_get_rows(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for row in rows:
        ip = row["ip"]
        state = row["config_get_state"]
        if state == CONFIG_GET_STATE_VALUE_READ:
            console.print(f"  {ip}: {row['key']} = [cyan]{row['value']}[/cyan]")
        elif state == CONFIG_GET_STATE_DRY_RUN_READY:
            console.print(f"  {ip}: [yellow]{state}[/yellow] - {row['detail']}")
        else:
            console.print(f"  [red]{ip}: {row['detail']}[/red]")


def _empty_envelope_get(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _run_get(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    miners = get_targets(args)

    if not miners:
        if structured:
            _empty_envelope_get(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    key = args.key

    if dry_run:
        rows = [
            _config_get_row(
                ip=miner.ip,
                success=True,
                config_get_state=CONFIG_GET_STATE_DRY_RUN_READY,
                proof_scope=CONFIG_GET_PROOF_NOT_TARGET_CONTACTED,
                key=key,
                value=None,
                detail=(
                    f"Plan only; would read config key '{key}' via the firmware-"
                    "appropriate backend. No miner contact. "
                    f"Caveat on execute: {CONFIG_GET_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        _print_config_get_rows(console, rows, fmt=fmt)
        return

    password = getattr(args, "password", None)

    async def get_config_op(miner):
        try:
            await detect_firmware(miner, password=password)
            backend = get_backend(miner)
            value = await backend.get_config(miner, key)
            return BatchResult(miner=miner, success=value is not None, data=value)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, get_config_op, label="Reading config",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        # Distinguish three observable read outcomes:
        # 1) exception: target_unreachable.
        # 2) value=None (key missing): target_observed_value_not_found.
        # 3) value present: target_observed_value.
        if r.error and r.data is None:
            rows.append(_config_get_row(
                ip=r.miner.ip,
                success=False,
                config_get_state=CONFIG_GET_STATE_FAILED,
                proof_scope=CONFIG_GET_PROOF_TARGET_UNREACHABLE,
                key=key,
                value=None,
                detail=r.error,
            ))
            continue
        if r.data is None:
            rows.append(_config_get_row(
                ip=r.miner.ip,
                success=False,
                config_get_state=CONFIG_GET_STATE_VALUE_NOT_FOUND,
                proof_scope=CONFIG_GET_PROOF_TARGET_OBSERVED_VALUE_NOT_FOUND,
                key=key,
                value=None,
                detail=(
                    f"Backend responded but key '{key}' is not set. "
                    f"Caveat: {CONFIG_GET_OBSERVATION_CAVEAT}."
                ),
            ))
            continue
        rows.append(_config_get_row(
            ip=r.miner.ip,
            success=True,
            config_get_state=CONFIG_GET_STATE_VALUE_READ,
            proof_scope=CONFIG_GET_PROOF_TARGET_OBSERVED_VALUE,
            key=key,
            value=r.data,
            detail=(
                f"Read config key '{key}'. "
                f"Caveat: {CONFIG_GET_OBSERVATION_CAVEAT}."
            ),
        ))

    _print_config_get_rows(console, rows, fmt=fmt)


# ---------------------------------------------------------------------------
# config set
# ---------------------------------------------------------------------------


def _config_set_row(
    *,
    ip: str,
    success: bool,
    config_set_state: str,
    proof_scope: str,
    key: str,
    requested_value: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "config_set_state": config_set_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "proof_ladder_state": config_set_state,
        "proof_scope": proof_scope,
        "key": key,
        "requested_value": requested_value,
        "detail": detail,
    }


def _print_config_set_rows(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_SET_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for row in rows:
        ip = row["ip"]
        state = row["config_set_state"]
        if state == CONFIG_SET_STATE_COMMAND_ACKNOWLEDGED:
            console.print(f"  {ip}: [green]OK[/green] - {row['detail']}")
        elif state == CONFIG_SET_STATE_DRY_RUN_READY:
            console.print(f"  {ip}: [yellow]{state}[/yellow] - {row['detail']}")
        else:
            console.print(f"  [red]{ip}: {row['detail']}[/red]")


def _empty_envelope_set(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_SET_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _run_set(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    miners = get_targets(args)

    if not miners:
        if structured:
            _empty_envelope_set(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    key = args.key
    value = args.value

    if dry_run:
        rows = [
            _config_set_row(
                ip=miner.ip,
                success=True,
                config_set_state=CONFIG_SET_STATE_DRY_RUN_READY,
                proof_scope=CONFIG_SET_PROOF_NOT_TARGET_CONTACTED,
                key=key,
                requested_value=value,
                detail=(
                    f"Plan only; would set config key '{key}' = '{value}'. "
                    "No miner contact, no config write. "
                    f"Caveat on execute: {CONFIG_SET_OBSERVATION_CAVEAT}."
                ),
            )
            for miner in miners
        ]
        _print_config_set_rows(console, rows, fmt=fmt)
        return

    password = getattr(args, "password", None)

    async def set_config_op(miner):
        try:
            await detect_firmware(miner, password=password)
            backend = get_backend(miner)
            success = await backend.set_config(miner, key, value)
            return BatchResult(miner=miner, success=success)
        except NotImplementedError:
            return BatchResult(
                miner=miner, success=False, error="Not supported",
                data={"_unsupported": True},
            )
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, set_config_op, label="Setting config",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        unsupported = isinstance(r.data, dict) and r.data.get("_unsupported")
        if r.success:
            rows.append(_config_set_row(
                ip=r.miner.ip,
                success=True,
                config_set_state=CONFIG_SET_STATE_COMMAND_ACKNOWLEDGED,
                proof_scope=CONFIG_SET_PROOF_CONFIG_WRITE_ACKNOWLEDGED,
                key=key,
                requested_value=value,
                detail=(
                    f"Backend wrote '{key}' = '{value}'. Live value NOT read "
                    f"back. Caveat: {CONFIG_SET_OBSERVATION_CAVEAT}."
                ),
            ))
            continue
        if unsupported:
            rows.append(_config_set_row(
                ip=r.miner.ip,
                success=False,
                config_set_state=CONFIG_SET_STATE_COMMAND_UNSUPPORTED,
                proof_scope=CONFIG_SET_PROOF_CONFIG_WRITE_UNSUPPORTED,
                key=key,
                requested_value=value,
                detail=(
                    f"Backend does not support setting key '{key}'. "
                    "Re-check the firmware backend's writable key list."
                ),
            ))
            continue
        if r.error:
            rows.append(_config_set_row(
                ip=r.miner.ip,
                success=False,
                config_set_state=CONFIG_SET_STATE_FAILED,
                proof_scope=CONFIG_SET_PROOF_TARGET_UNREACHABLE,
                key=key,
                requested_value=value,
                detail=r.error,
            ))
            continue
        # Backend returned False without raising: explicit rejection.
        rows.append(_config_set_row(
            ip=r.miner.ip,
            success=False,
            config_set_state=CONFIG_SET_STATE_COMMAND_FAILED,
            proof_scope=CONFIG_SET_PROOF_CONFIG_WRITE_FAILED,
            key=key,
            requested_value=value,
            detail="Backend rejected the write",
        ))

    _print_config_set_rows(console, rows, fmt=fmt)
