# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""pools command - read and set pool configuration.

`pools get` reads the live pool configuration via the firmware-appropriate
backend. Successful reads carry `proof_scope=target_observed`; failures carry
`target_unreachable`.

`pools set` writes new pool configuration. Backend acknowledgement (success
return) is recorded as `proof_scope=config_write_acknowledged`. The new pool
config may not be active yet (some backends require restart) — verification
that the miner is actually mining against the new pools is deliberately
outside this command's scope.

`pools import` reads a CSV file and applies pool config to one or many
miners. `pools export` pulls current pool config from miners and writes
CSV. Same proof-ladder vocabulary as `pools get`/`pools set`. CSV schema is
versioned via a `# dcent pool csv schema=1` header comment; the importer
also accepts unversioned CSVs (missing comment) with a warning emitted.

CSV schema v1: `target,pool_url,worker,password,priority`
    target   — target miner IP (e.g. `192.168.1.10`). Required.
    pool_url — Stratum pool URL. Required.
    worker   — worker name. Required.
    password — pool password. Optional; defaults to `x`.
    priority — 0=primary, 1=failover-1, 2=failover-2. Required.

CSV writer obfuscates passwords by default (`***`). `--include-passwords`
opt-in toggles the writer to emit the real password. The reader FAILS
CLOSED on the `***` redaction marker by default: re-importing a CSV that
was exported without `--include-passwords` would silently overwrite each
miner's real pool password with the default `x`, so a redaction marker is
rejected. Pass `--allow-redacted-passwords` (importer) /
`allow_redacted_passwords=True` (`parse_pool_csv`) to opt back into the
legacy "treat `***` as default `x`" behaviour. An empty password stays a
documented schema-optional default (`x`); only the `***` marker fails
closed.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.cli.output import format_pools_table
from dcent_toolbox.core.miner import POOL_PASSWORD_REDACTION_MARKER, Miner, PoolConfig
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.pool_groups import (
    PoolGroup,
    PoolGroupStrategy,
    PoolGroupStore,
    PoolGroupStoreError,
    default_store_path,
    materialize_group,
    parse_pool_spec,
    serialize_for_firmware,
)
from dcent_toolbox.backends import get_backend


POOLS_GET_PROOF_SCOPE_TARGET_OBSERVED = "target_observed"
POOLS_GET_PROOF_SCOPE_TARGET_UNREACHABLE = "target_unreachable"
POOLS_GET_PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
POOLS_GET_STATE_DRY_RUN_READY = "dry_run_ready"

POOLS_SET_STATE_DRY_RUN_READY = "dry_run_ready"
POOLS_SET_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
POOLS_SET_STATE_CONFIG_WRITTEN = "config_written"
POOLS_SET_STATE_FAILED = "failed"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED = "config_write_acknowledged"
POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED = "config_write_failed"
POOLS_SET_PROOF_SCOPE_TARGET_UNREACHABLE = "target_unreachable"

POOLS_SET_UNPROVEN = (
    "miner restart, active mining against new pools, accepted-share proof, "
    "rollback if config push fails mid-write"
)

_GET_FIELDNAMES = (
    "ip",
    "success",
    "pool_count",
    "primary_url",
    "primary_worker",
    "proof_scope",
    "detail",
)

_SET_FIELDNAMES = (
    "ip",
    "success",
    "pools_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "primary_url",
    "primary_worker",
    "detail",
)

# ---------------------------------------------------------------------------
# pools import / export — CSV bulk pool config
# ---------------------------------------------------------------------------

POOL_CSV_SCHEMA_VERSION = 1
POOL_CSV_SCHEMA_HEADER = f"# dcent pool csv schema={POOL_CSV_SCHEMA_VERSION}"
POOL_CSV_FIELDS = ("target", "pool_url", "worker", "password", "priority")
POOL_CSV_PRIORITY_MAX = 2  # 0=primary, 1=failover-1, 2=failover-2
POOL_CSV_PASSWORD_REDACTED = POOL_PASSWORD_REDACTION_MARKER
POOL_CSV_DEFAULT_PASSWORD = "x"

POOLS_IMPORT_STATE_PARSED = "parsed"
POOLS_IMPORT_STATE_PARSE_FAILED = "parse_failed"
POOLS_IMPORT_STATE_DRY_RUN_READY = "dry_run_ready"
POOLS_IMPORT_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
POOLS_IMPORT_STATE_CONFIG_WRITTEN = "config_written"
POOLS_IMPORT_STATE_FAILED = "failed"

POOLS_EXPORT_STATE_TARGET_OBSERVED = "target_observed"
POOLS_EXPORT_STATE_TARGET_UNREACHABLE = "target_unreachable"
POOLS_EXPORT_STATE_WRITTEN = "csv_written"
POOLS_EXPORT_STATE_EMPTY = "empty"

_IMPORT_FIELDNAMES = (
    "ip",
    "success",
    "pools_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "pool_count",
    "primary_url",
    "primary_worker",
    "detail",
)

_EXPORT_FIELDNAMES = (
    "ip",
    "success",
    "pools_state",
    "proof_ladder_state",
    "proof_scope",
    "pool_count",
    "detail",
)


class PoolCsvError(ValueError):
    """Raised when a pool CSV file fails schema validation."""


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "pools",
        help="Read or set pool configuration",
        description=(
            "Read or write pool configuration on miners. `pools get` reports "
            "live pools with target_observed proof scope on success. `pools "
            "set` reports config_write_acknowledged on backend success — but "
            "active mining against the new pools and accepted-share proof are "
            "deliberately outside scope."
        ),
    )
    sub = p.add_subparsers(dest="pools_action")

    # pools get
    p_get = sub.add_parser("get", help="Read current pool configuration")
    p_get.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p_get.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show pools-get plan only; do not contact miners",
    )

    # pools set
    p_set = sub.add_parser("set", help="Set pool configuration")
    p_set.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p_set.add_argument("--url", required=True, help="Pool URL (stratum+tcp://...)")
    p_set.add_argument("--worker", required=True, help="Worker name")
    p_set.add_argument("--pass", dest="pool_pass", default="x", help="Pool password (default: x)")
    p_set.add_argument("--url2", default=None, help="Backup pool URL")
    p_set.add_argument("--worker2", default=None, help="Backup worker name")
    p_set.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show pools-set plan only; do not contact miners or write config",
    )

    # pools import — bulk apply pool config from CSV
    p_import = sub.add_parser(
        "import",
        help="Import pool configuration from a CSV file",
        description=(
            "Read pools from CSV and apply to one or many miners. CSV schema "
            "v1: 'target,pool_url,worker,password,priority' (priority "
            "0=primary, 1=failover-1, 2=failover-2). Multiple rows per target "
            "are grouped by priority and applied as a single ordered pool "
            "list. Reports proof scope per-target: target_observed on "
            "config_write_acknowledged success, target_unreachable on "
            "transport failure."
        ),
    )
    p_import.add_argument("csv_file", help="CSV file to import")
    p_import.add_argument(
        "--targets", default=None,
        help=(
            "Optional override: comma-separated IPs / CIDR / range / CSV-file. "
            "When provided, only rows whose 'target' matches one of these "
            "miners are applied. Default: apply every target referenced in "
            "the CSV."
        ),
    )
    p_import.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Parse + plan only; do not contact miners or write config",
    )
    p_import.add_argument(
        "--allow-redacted-passwords",
        action="store_true",
        help=("Accept the '***' redaction marker as the default pool "
              "password 'x' instead of failing closed. Default: refuse "
              "(a redacted CSV re-import would overwrite real pool passwords)."),
    )

    # pools export — pull current pool config and write CSV
    p_export = sub.add_parser(
        "export",
        help="Export current pool configuration to a CSV file",
        description=(
            "Pull current pool configuration from one or many miners and "
            "write a versioned CSV. By default, pool passwords are "
            "obfuscated with '***'; pass --include-passwords to emit "
            "real passwords (security caveat: CSVs are typically "
            "checked into VCS or shared)."
        ),
    )
    p_export.add_argument(
        "ip", help="Miner IP, CIDR range, comma-separated list, or CSV file",
    )
    p_export.add_argument(
        "--output", "-o", default=None,
        help="Output CSV path (default: stdout)",
    )
    p_export.add_argument(
        "--include-passwords",
        action="store_true",
        help=(
            "Include pool passwords in the exported CSV (default: "
            "obfuscated with '***')"
        ),
    )

    # pools group — named pool bundles with failover / round-robin / quota
    # strategy.
    p_group = sub.add_parser(
        "group",
        help="Manage named PoolGroups (failover / round-robin / quota)",
        description=(
            "Define and apply named pool bundles. A PoolGroup names a list "
            "of pools and a strategy (failover, round-robin, quota). "
            "`pools group set` resolves the group on the wire as a priority-"
            "ordered Stratum V1 pool list; non-failover strategies degrade "
            "with a warning on firmware that doesn't natively support them "
            "(stock Bitmain falls back to failover)."
        ),
    )
    group_sub = p_group.add_subparsers(dest="pools_group_action")

    p_group_list = group_sub.add_parser(
        "list",
        help="List declared pool-group strategies (purely informational)",
    )
    p_group_list.set_defaults(_pools_group_action="list")

    p_group_set = group_sub.add_parser(
        "set",
        help="Apply a named PoolGroup to one or more miners",
    )
    p_group_set.add_argument("targets", nargs="+", help="Target IPs / CIDR / CSV")
    p_group_set.add_argument(
        "--name", required=True,
        help="Group name (e.g. 'home-public-pool', 'heater-pps')",
    )
    p_group_set.add_argument(
        "--pools", required=True,
        help=(
            "Comma-separated pool list — 'url1|worker1[|pass1],"
            "url2|worker2[|pass2],...'. Position = priority (first is "
            "primary). Password defaults to 'x'."
        ),
    )
    p_group_set.add_argument(
        "--strategy",
        default=PoolGroupStrategy.FAILOVER.value,
        choices=[s.value for s in PoolGroupStrategy],
        help="Failover (default), round-robin, or quota",
    )
    p_group_set.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Resolve the group on the wire but do not contact miners",
    )
    p_group_set.set_defaults(_pools_group_action="set")

    # pools group define — persist a named group to ~/.dcent/pool_groups.json
    p_group_define = group_sub.add_parser(
        "define",
        help="Save a named PoolGroup to the local store (no miner contact)",
        description=(
            "Persist a named pool group to ~/.dcent/pool_groups.json so it "
            "can be applied by name later. Local-only; never contacts a "
            "miner. Re-defining an existing name overwrites it."
        ),
    )
    p_group_define.add_argument(
        "--name", required=True, help="Group name to save under",
    )
    p_group_define.add_argument(
        "--pools", required=True,
        help=(
            "Comma-separated pool list — 'url1|worker1[|pass1],...'. "
            "Position = priority (first is primary). Password defaults to 'x'."
        ),
    )
    p_group_define.add_argument(
        "--strategy",
        default=PoolGroupStrategy.FAILOVER.value,
        choices=[s.value for s in PoolGroupStrategy],
        help="Failover (default), round-robin, or quota",
    )
    p_group_define.set_defaults(_pools_group_action="define")

    # pools group apply — apply a stored named group to miners
    p_group_apply = group_sub.add_parser(
        "apply",
        help="Apply a stored named PoolGroup to one or more miners",
        description=(
            "Resolve a named group from the local store and write its pools "
            "(priority/intra-group order mapped onto each vendor's pool slots) "
            "to the targets. Requires --yes to write; --dry-run/--plan shows "
            "the plan without contacting miners."
        ),
    )
    p_group_apply.add_argument("targets", nargs="+", help="Target IPs / CIDR / CSV")
    p_group_apply.add_argument(
        "--name", required=True, help="Stored group name to apply",
    )
    p_group_apply.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show the apply plan but do not contact miners",
    )
    p_group_apply.set_defaults(_pools_group_action="apply")

    # pools group remove — delete a stored named group
    p_group_remove = group_sub.add_parser(
        "remove",
        help="Delete a stored named PoolGroup (local-only)",
    )
    p_group_remove.add_argument("--name", required=True, help="Group name to delete")
    p_group_remove.set_defaults(_pools_group_action="remove")

    # pools group export — dump the whole store to JSON
    p_group_export = group_sub.add_parser(
        "export",
        help="Export all stored PoolGroups to JSON (stdout or --output)",
    )
    p_group_export.add_argument(
        "--output", "-o", default=None,
        help="Output JSON path (default: stdout)",
    )
    p_group_export.set_defaults(_pools_group_action="export")

    # pools group import — merge groups from an exported JSON file
    p_group_import = group_sub.add_parser(
        "import",
        help="Import PoolGroups from an exported JSON file (local-only)",
    )
    p_group_import.add_argument("json_file", help="Exported pool-groups JSON file")
    p_group_import.add_argument(
        "--no-overwrite",
        action="store_true",
        help="Refuse to overwrite an existing group name (default: overwrite)",
    )
    p_group_import.set_defaults(_pools_group_action="import")

    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()

    if not hasattr(args, "pools_action") or not args.pools_action:
        # Standardized group-command contract: no subcommand -> print the
        # group help/usage and exit 2 (usage error), matching `dcent asic`.
        console.print(
            "[yellow]Usage: dcent pools get|set|import|export <targets>[/yellow]"
        )
        sys.exit(2)

    if args.pools_action == "get":
        _run_get(args, console)
    elif args.pools_action == "set":
        _run_set(args, console)
    elif args.pools_action == "import":
        _run_import(args, console)
    elif args.pools_action == "export":
        _run_export(args, console)
    elif args.pools_action == "group":
        _run_group(args, console)


# ---------------------------------------------------------------------------
# pools get
# ---------------------------------------------------------------------------


def _pools_get_row(result: BatchResult) -> dict[str, object]:
    pools = result.data if isinstance(result.data, list) else []
    primary = pools[0] if pools else None
    return {
        "ip": result.miner.ip,
        "success": result.success,
        "pool_count": len(pools),
        "primary_url": primary.url if primary else "",
        "primary_worker": primary.worker if primary else "",
        "proof_scope": (
            POOLS_GET_PROOF_SCOPE_TARGET_OBSERVED if result.success
            else POOLS_GET_PROOF_SCOPE_TARGET_UNREACHABLE
        ),
        "detail": (
            f"{len(pools)} pool(s) read" if result.success
            else (result.error or "No pools found")
        ),
    }


def _print_pools_get(console: Console, results: list[BatchResult], *, fmt: str) -> None:
    if fmt == "json":
        rows = []
        for r in results:
            row = _pools_get_row(r)
            row["pools"] = [p.to_dict() for p in r.data] if isinstance(r.data, list) else []
            rows.append(row)
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        rows = [_pools_get_row(r) for r in results]
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r in results:
        if r.success and r.data:
            format_pools_table(r.miner, r.data, console)
        else:
            console.print(f"[red]{r.miner.ip}: {r.error or 'No pools found'}[/red]")


def _run_get(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    miners = get_targets(args)
    if not miners:
        if fmt == "json":
            print(json.dumps({"results": []}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
            writer.writeheader()
            print(out.getvalue().rstrip())
            return
        console.print("[red]No targets specified[/red]")
        return

    if getattr(args, "dry_run", False):
        rows = [
            {
                "ip": miner.ip,
                "success": True,
                "pool_count": 0,
                "primary_url": "",
                "primary_worker": "",
                "pools": [],
                "pools_state": POOLS_GET_STATE_DRY_RUN_READY,
                "proof_scope": POOLS_GET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                "detail": "Plan only; would detect firmware then read pools. No miner contact.",
            }
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_GET_FIELDNAMES)
            writer.writeheader()
            writer.writerows(
                {k: row.get(k, "") for k in _GET_FIELDNAMES} for row in rows
            )
            print(out.getvalue().rstrip())
            return
        console.print(
            f"[yellow]Plan:[/yellow] would read pools on {len(miners)} target(s) "
            "(no SSH/HTTP)"
        )
        return

    password = getattr(args, "password", None)

    async def get_pools_op(miner):
        await detect_firmware(miner, password=password)
        try:
            backend = get_backend(miner)
            pools = await backend.get_pools(miner)
            miner.pools = pools
            return BatchResult(miner=miner, success=True, data=pools)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, get_pools_op, label="Reading pools",
        show_progress=(fmt == "table"),
    ))

    _print_pools_get(console, results, fmt=fmt)


# ---------------------------------------------------------------------------
# pools set
# ---------------------------------------------------------------------------


def _pools_set_row(
    *,
    ip: str,
    success: bool,
    pools_state: str,
    proof_scope: str,
    confirmation_state: str,
    primary_url: str,
    primary_worker: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "pools_state": pools_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "proof_ladder_state": pools_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "primary_url": primary_url,
        "primary_worker": primary_worker,
        "detail": detail,
    }


def _print_pools_set(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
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
        state = row.get("pools_state")
        ip = row.get("ip", "")
        if state == POOLS_SET_STATE_CONFIG_WRITTEN:
            console.print(f"  {ip}: [green]OK[/green] - {row.get('detail', '')}")
        elif state in (POOLS_SET_STATE_DRY_RUN_READY, POOLS_SET_STATE_CONFIRMATION_REQUIRED):
            console.print(f"  {ip}: [yellow]{state}[/yellow] - {row.get('detail', '')}")
        else:
            console.print(f"  {ip}: [red]FAIL[/red] - {row.get('detail', '')}")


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

    password = getattr(args, "password", None)
    yes = getattr(args, "yes", False)

    pools = [PoolConfig(url=args.url, worker=args.worker, password=args.pool_pass)]
    if args.url2:
        pools.append(PoolConfig(
            url=args.url2,
            worker=args.worker2 or args.worker,
            password=args.pool_pass,
        ))
    primary_url = pools[0].url
    primary_worker = pools[0].worker

    if dry_run:
        rows = [
            _pools_set_row(
                ip=miner.ip,
                success=True,
                pools_state=POOLS_SET_STATE_DRY_RUN_READY,
                proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                primary_url=primary_url,
                primary_worker=primary_worker,
                detail=(
                    f"Plan only; would write {len(pools)} pool(s) to {miner.ip}. "
                    f"No miner contact, no config write. "
                    f"Proof pending after execute: {POOLS_SET_UNPROVEN}."
                ),
            )
            for miner in miners
        ]
        _print_pools_set(console, rows, fmt=fmt)
        return

    if not yes:
        if structured:
            rows = [
                _pools_set_row(
                    ip=miner.ip,
                    success=False,
                    pools_state=POOLS_SET_STATE_CONFIRMATION_REQUIRED,
                    proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                    confirmation_state=CONFIRMATION_STATE_REQUIRED,
                    primary_url=primary_url,
                    primary_worker=primary_worker,
                    detail=(
                        "Pools set requires --yes after reviewing the plan. "
                        "Pool changes interrupt mining; rerun with --dry-run/--plan first."
                    ),
                )
                for miner in miners
            ]
            _print_pools_set(console, rows, fmt=fmt)
            return
        console.print(f"\n[bold]Setting pools on {len(miners)} miner(s):[/bold]")
        for p in pools:
            console.print(f"  {p.url} / {p.worker}")
        console.print()
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def set_pools_op(miner):
        await detect_firmware(miner, password=password)
        try:
            backend = get_backend(miner)
            success = await backend.set_pools(miner, pools)
            return BatchResult(
                miner=miner,
                success=success,
                message="Pools updated" if success else "Failed to set pools",
                data={
                    "proof_scope": (
                        POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED if success
                        else POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                    ),
                },
            )
        except Exception as e:
            return BatchResult(
                miner=miner,
                success=False,
                error=str(e),
                data={"proof_scope": POOLS_SET_PROOF_SCOPE_TARGET_UNREACHABLE},
            )

    results = asyncio.run(run_batch(
        miners, set_pools_op, label="Setting pools",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        if r.success:
            rows.append(_pools_set_row(
                ip=r.miner.ip,
                success=True,
                pools_state=POOLS_SET_STATE_CONFIG_WRITTEN,
                proof_scope=data.get(
                    "proof_scope", POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED
                ),
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                primary_url=primary_url,
                primary_worker=primary_worker,
                detail=(
                    f"{r.message or 'Pools updated'}. "
                    "Backend acknowledged the write; active mining and accepted-share "
                    "proof against the new pools require follow-up verification."
                ),
            ))
        else:
            rows.append(_pools_set_row(
                ip=r.miner.ip,
                success=False,
                pools_state=POOLS_SET_STATE_FAILED,
                proof_scope=data.get(
                    "proof_scope", POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                ),
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                primary_url=primary_url,
                primary_worker=primary_worker,
                detail=r.error or r.message or "Failed to set pools",
            ))

    _print_pools_set(console, rows, fmt=fmt)


# ---------------------------------------------------------------------------
# CSV schema parsing / writing
# ---------------------------------------------------------------------------


def _strip_schema_comments(lines: Iterable[str]) -> tuple[list[str], int | None]:
    """Strip leading `# dcent pool csv schema=N` comment lines.

    Returns the residual lines plus the detected schema version (or None
    when no schema comment was found). Only comments at the top of the
    file are recognised — once a non-comment line is seen, comments are
    treated as data.
    """
    out: list[str] = []
    schema_version: int | None = None
    in_header = True
    for line in lines:
        if in_header:
            stripped = line.lstrip()
            if not stripped.strip():
                # blank header line — skip
                continue
            if stripped.startswith("#"):
                # parse `# dcent pool csv schema=N`
                if "schema=" in stripped:
                    try:
                        value = stripped.split("schema=", 1)[1].strip()
                        # take leading int chars
                        digits = ""
                        for ch in value:
                            if ch.isdigit():
                                digits += ch
                            else:
                                break
                        if digits:
                            schema_version = int(digits)
                    except (IndexError, ValueError):
                        pass
                continue
            in_header = False
        out.append(line)
    return out, schema_version


def parse_pool_csv(
    csv_text: str,
    *,
    strict_schema: bool = False,
    allow_redacted_passwords: bool = False,
) -> tuple[dict[str, list[PoolConfig]], list[str]]:
    """Parse pool CSV text into `{target_ip: [PoolConfig, ...]}`.

    Returns the parsed mapping plus a list of human-readable warnings.
    Pools per target are sorted by `priority` ascending (0=primary).
    Raises `PoolCsvError` on hard parse errors (missing columns,
    malformed priority, duplicate priority per target).
    """
    warnings: list[str] = []
    raw_lines = csv_text.splitlines(keepends=True)
    stripped_lines, schema_version = _strip_schema_comments(raw_lines)

    if schema_version is None:
        warnings.append(
            "CSV is missing the `# dcent pool csv schema=N` header — "
            "assuming schema v1; future schema changes may break this file."
        )
    elif schema_version != POOL_CSV_SCHEMA_VERSION:
        msg = (
            f"CSV declares schema v{schema_version}; this toolbox "
            f"supports v{POOL_CSV_SCHEMA_VERSION}."
        )
        if strict_schema:
            raise PoolCsvError(msg)
        warnings.append(msg + " Attempting best-effort import anyway.")

    if not stripped_lines:
        return {}, warnings

    reader = csv.DictReader(io.StringIO("".join(stripped_lines)))
    if not reader.fieldnames:
        raise PoolCsvError(
            "CSV file has no header row. Expected: "
            + ",".join(POOL_CSV_FIELDS)
        )

    fieldnames_norm = {f.strip().lower() for f in reader.fieldnames}
    required = {"target", "pool_url", "worker", "priority"}
    missing = required - fieldnames_norm
    if missing:
        raise PoolCsvError(
            f"CSV is missing required column(s): {', '.join(sorted(missing))}. "
            f"Expected: {','.join(POOL_CSV_FIELDS)}"
        )

    by_target: dict[str, dict[int, PoolConfig]] = defaultdict(dict)

    for idx, row in enumerate(reader, start=1):
        target = (row.get("target") or "").strip()
        pool_url = (row.get("pool_url") or "").strip()
        worker = (row.get("worker") or "").strip()
        password = (row.get("password") or "").strip()
        priority_raw = (row.get("priority") or "").strip()

        if not target:
            warnings.append(f"row {idx}: missing 'target', skipped")
            continue
        if not pool_url:
            warnings.append(f"row {idx}: missing 'pool_url' for {target}, skipped")
            continue
        if not worker:
            warnings.append(f"row {idx}: missing 'worker' for {target}, skipped")
            continue
        if not priority_raw:
            warnings.append(
                f"row {idx}: missing 'priority' for {target}, skipped"
            )
            continue

        try:
            priority = int(priority_raw)
        except ValueError:
            raise PoolCsvError(
                f"row {idx}: priority '{priority_raw}' is not an integer "
                f"(expected 0..{POOL_CSV_PRIORITY_MAX})"
            )
        if priority < 0 or priority > POOL_CSV_PRIORITY_MAX:
            raise PoolCsvError(
                f"row {idx}: priority {priority} out of range "
                f"(expected 0..{POOL_CSV_PRIORITY_MAX})"
            )

        # A redaction marker means a real password was stripped on export
        # (no --include-passwords). Fail closed rather than silently
        # substituting the default `x` and clobbering the miner's real pool
        # password. --allow-redacted-passwords opts back into legacy default-x.
        if password == POOL_CSV_PASSWORD_REDACTED and not allow_redacted_passwords:
            raise PoolCsvError(
                f"row {idx}: password for target {target} is the redaction "
                f"marker '{POOL_CSV_PASSWORD_REDACTED}' (CSV exported without "
                f"--include-passwords). Re-importing would overwrite the miner's "
                f"real pool password with the default '{POOL_CSV_DEFAULT_PASSWORD}'. "
                f"Re-export with --include-passwords, edit in the real password, "
                f"or pass --allow-redacted-passwords to accept "
                f"'{POOL_CSV_DEFAULT_PASSWORD}'."
            )
        # Empty (schema-optional) or opted-in redaction → default `x`.
        if not password or password == POOL_CSV_PASSWORD_REDACTED:
            password = POOL_CSV_DEFAULT_PASSWORD

        if priority in by_target[target]:
            raise PoolCsvError(
                f"row {idx}: duplicate priority {priority} for target {target}"
            )

        by_target[target][priority] = PoolConfig(
            url=pool_url, worker=worker, password=password,
        )

    # Materialise sorted lists.
    out: dict[str, list[PoolConfig]] = {}
    for target, pools in by_target.items():
        out[target] = [pools[p] for p in sorted(pools)]
    return out, warnings


def serialize_pool_csv(
    rows: Iterable[tuple[str, PoolConfig, int]],
    *,
    include_passwords: bool = False,
    include_schema_header: bool = True,
) -> str:
    """Serialize `(target, PoolConfig, priority)` rows into CSV text.

    By default passwords are obfuscated with `***`. Pass
    `include_passwords=True` to emit the real password. When
    `include_schema_header=True` (default), the output begins with the
    `# dcent pool csv schema=N` comment.
    """
    buf = io.StringIO()
    if include_schema_header:
        buf.write(POOL_CSV_SCHEMA_HEADER + "\n")
    writer = csv.DictWriter(buf, fieldnames=POOL_CSV_FIELDS, lineterminator="\n")
    writer.writeheader()
    for target, pool, priority in rows:
        writer.writerow({
            "target": target,
            "pool_url": pool.url,
            "worker": pool.worker,
            "password": (
                pool.password if include_passwords
                else POOL_CSV_PASSWORD_REDACTED
            ),
            "priority": priority,
        })
    return buf.getvalue()


# ---------------------------------------------------------------------------
# pools import
# ---------------------------------------------------------------------------


def _pools_import_row(
    *,
    ip: str,
    success: bool,
    pools_state: str,
    proof_scope: str,
    confirmation_state: str,
    pool_count: int,
    primary_url: str,
    primary_worker: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "pools_state": pools_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "proof_ladder_state": pools_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "pool_count": pool_count,
        "primary_url": primary_url,
        "primary_worker": primary_worker,
        "detail": detail,
    }


def _print_pools_import(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
    warnings: list[str] | None = None,
) -> None:
    payload_warnings = list(warnings or [])
    if fmt == "json":
        print(json.dumps(
            {"results": rows, "warnings": payload_warnings},
            indent=2,
        ))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_IMPORT_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in _IMPORT_FIELDNAMES})
        print(out.getvalue().rstrip())
        return
    for warning in payload_warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")
    for row in rows:
        state = row.get("pools_state")
        ip = row.get("ip", "")
        n = row.get("pool_count", 0)
        if state == POOLS_IMPORT_STATE_CONFIG_WRITTEN:
            console.print(
                f"  {ip}: [green]OK[/green] - {n} pool(s) written. "
                f"{row.get('detail', '')}"
            )
        elif state == POOLS_IMPORT_STATE_DRY_RUN_READY:
            console.print(
                f"  {ip}: [yellow]dry-run[/yellow] - would write {n} pool(s). "
                f"{row.get('detail', '')}"
            )
        elif state == POOLS_IMPORT_STATE_CONFIRMATION_REQUIRED:
            console.print(
                f"  {ip}: [yellow]confirmation_required[/yellow] - "
                f"{row.get('detail', '')}"
            )
        else:
            console.print(
                f"  {ip}: [red]FAIL[/red] - {row.get('detail', '')}"
            )


def _empty_envelope_import(
    fmt: str,
    *,
    warnings: list[str] | None = None,
) -> None:
    payload_warnings = list(warnings or [])
    if fmt == "json":
        print(json.dumps(
            {"results": [], "warnings": payload_warnings},
            indent=2,
        ))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_IMPORT_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _resolve_import_targets(
    args: argparse.Namespace,
    csv_targets: list[str],
) -> list[Miner]:
    """Resolve the miner list for `pools import`.

    When `--targets` is supplied, it overrides the CSV's target column —
    only miners that appear in BOTH the CSV and the override are kept.
    When `--targets` is empty, every CSV target becomes a Miner.
    """
    if not args.targets:
        return [Miner(ip=t) for t in csv_targets]

    # Reuse the existing target resolver via a fake Namespace.
    from dcent_toolbox.utils.targets import resolve_targets
    override_targets = [
        t.strip() for t in args.targets.split(",") if t.strip()
    ]
    resolved = resolve_targets(override_targets)
    csv_set = set(csv_targets)
    return [m for m in resolved if m.ip in csv_set]


def _run_import(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    yes = getattr(args, "yes", False)
    password_global = getattr(args, "password", None)

    csv_path = Path(args.csv_file)
    if not csv_path.exists():
        msg = f"CSV file not found: {csv_path}"
        if structured:
            _empty_envelope_import(fmt, warnings=[msg])
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        csv_text = csv_path.read_text(encoding="utf-8-sig")
    except OSError as e:
        msg = f"Failed to read CSV: {e}"
        if structured:
            _empty_envelope_import(fmt, warnings=[msg])
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        parsed, warnings = parse_pool_csv(
            csv_text,
            allow_redacted_passwords=getattr(
                args, "allow_redacted_passwords", False
            ),
        )
    except PoolCsvError as e:
        msg = f"CSV parse error: {e}"
        if structured:
            _empty_envelope_import(fmt, warnings=[msg])
        else:
            console.print(f"[red]{msg}[/red]")
        return

    if not parsed:
        msg = "CSV contained no valid pool rows"
        if structured:
            _empty_envelope_import(fmt, warnings=warnings + [msg])
        else:
            for warning in warnings:
                console.print(f"[yellow]warning:[/yellow] {warning}")
            console.print(f"[yellow]{msg}[/yellow]")
        return

    csv_targets = sorted(parsed.keys())
    miners = _resolve_import_targets(args, csv_targets)

    if not miners:
        msg = (
            "No miners resolved from --targets / CSV intersection — "
            "nothing to apply."
        )
        if structured:
            _empty_envelope_import(fmt, warnings=warnings + [msg])
        else:
            for warning in warnings:
                console.print(f"[yellow]warning:[/yellow] {warning}")
            console.print(f"[yellow]{msg}[/yellow]")
        return

    # Build per-target pool plan.
    plan: dict[str, list[PoolConfig]] = {
        miner.ip: parsed[miner.ip] for miner in miners if miner.ip in parsed
    }

    if dry_run:
        rows = []
        for miner in miners:
            pool_list = plan.get(miner.ip, [])
            primary = pool_list[0] if pool_list else None
            rows.append(_pools_import_row(
                ip=miner.ip,
                success=True,
                pools_state=POOLS_IMPORT_STATE_DRY_RUN_READY,
                proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                pool_count=len(pool_list),
                primary_url=primary.url if primary else "",
                primary_worker=primary.worker if primary else "",
                detail=(
                    f"Plan only; would write {len(pool_list)} pool(s) to "
                    f"{miner.ip}. No miner contact, no config write. "
                    f"Proof pending after execute: {POOLS_SET_UNPROVEN}."
                ),
            ))
        _print_pools_import(console, rows, fmt=fmt, warnings=warnings)
        return

    if not yes:
        if structured:
            rows = []
            for miner in miners:
                pool_list = plan.get(miner.ip, [])
                primary = pool_list[0] if pool_list else None
                rows.append(_pools_import_row(
                    ip=miner.ip,
                    success=False,
                    pools_state=POOLS_IMPORT_STATE_CONFIRMATION_REQUIRED,
                    proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                    confirmation_state=CONFIRMATION_STATE_REQUIRED,
                    pool_count=len(pool_list),
                    primary_url=primary.url if primary else "",
                    primary_worker=primary.worker if primary else "",
                    detail=(
                        "Pools import requires --yes after reviewing the plan. "
                        "Pool changes interrupt mining; rerun with --dry-run/--plan first."
                    ),
                ))
            _print_pools_import(console, rows, fmt=fmt, warnings=warnings)
            return

        for warning in warnings:
            console.print(f"[yellow]warning:[/yellow] {warning}")
        console.print(
            f"\n[bold]Importing pool config to {len(miners)} miner(s) "
            f"from {csv_path}:[/bold]"
        )
        for miner in miners:
            pool_list = plan.get(miner.ip, [])
            primary = pool_list[0] if pool_list else None
            primary_str = (
                f"{primary.url} / {primary.worker}" if primary else "(none)"
            )
            console.print(
                f"  {miner.ip}: {len(pool_list)} pool(s), primary = {primary_str}"
            )
        console.print()
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def import_op(miner):
        pool_list = plan.get(miner.ip, [])
        if not pool_list:
            return BatchResult(
                miner=miner,
                success=False,
                error=f"No CSV rows matched target {miner.ip}",
                data={"proof_scope": POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED},
            )
        await detect_firmware(miner, password=password_global)
        try:
            backend = get_backend(miner)
            success = await backend.set_pools(miner, pool_list)
            return BatchResult(
                miner=miner,
                success=success,
                message="Pools imported" if success else "Failed to import pools",
                data={
                    "pool_list": pool_list,
                    "proof_scope": (
                        POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED if success
                        else POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                    ),
                },
            )
        except Exception as e:
            return BatchResult(
                miner=miner,
                success=False,
                error=str(e),
                data={
                    "pool_list": pool_list,
                    "proof_scope": POOLS_SET_PROOF_SCOPE_TARGET_UNREACHABLE,
                },
            )

    results = asyncio.run(run_batch(
        miners, import_op, label="Importing pools",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        pool_list = data.get("pool_list", [])
        primary = pool_list[0] if pool_list else None
        if r.success:
            rows.append(_pools_import_row(
                ip=r.miner.ip,
                success=True,
                pools_state=POOLS_IMPORT_STATE_CONFIG_WRITTEN,
                proof_scope=data.get(
                    "proof_scope", POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED
                ),
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                pool_count=len(pool_list),
                primary_url=primary.url if primary else "",
                primary_worker=primary.worker if primary else "",
                detail=(
                    f"{r.message or 'Pools imported'}. "
                    "Backend acknowledged the write; active mining and accepted-share "
                    "proof against the new pools require follow-up verification."
                ),
            ))
        else:
            rows.append(_pools_import_row(
                ip=r.miner.ip,
                success=False,
                pools_state=POOLS_IMPORT_STATE_FAILED,
                proof_scope=data.get(
                    "proof_scope", POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                ),
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                pool_count=len(pool_list),
                primary_url=primary.url if primary else "",
                primary_worker=primary.worker if primary else "",
                detail=r.error or r.message or "Failed to import pools",
            ))

    _print_pools_import(console, rows, fmt=fmt, warnings=warnings)


# ---------------------------------------------------------------------------
# pools export
# ---------------------------------------------------------------------------


def _pools_export_row(
    *,
    ip: str,
    success: bool,
    pools_state: str,
    proof_scope: str,
    pool_count: int,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "pools_state": pools_state,
        "proof_ladder_state": pools_state,
        "proof_scope": proof_scope,
        "pool_count": pool_count,
        "detail": detail,
    }


def _print_pools_export(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
    csv_path: str | None = None,
    csv_text: str | None = None,
) -> None:
    if fmt == "json":
        payload = {
            "results": rows,
            "csv_path": csv_path,
        }
        if csv_path is None:
            payload["csv_text"] = csv_text or ""
        print(json.dumps(payload, indent=2))
        return
    if fmt == "csv":
        # In CSV-output mode, emit the per-miner status table — NOT
        # the pool CSV itself (that always goes to --output / stdout).
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_EXPORT_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in _EXPORT_FIELDNAMES})
        print(out.getvalue().rstrip())
        return
    for row in rows:
        state = row.get("pools_state")
        ip = row.get("ip", "")
        n = row.get("pool_count", 0)
        if state == POOLS_EXPORT_STATE_TARGET_OBSERVED:
            console.print(
                f"  {ip}: [green]OK[/green] - {n} pool(s) exported"
            )
        else:
            console.print(
                f"  {ip}: [red]FAIL[/red] - {row.get('detail', '')}"
            )


def _resolve_export_targets(arg_value: str) -> list[Miner]:
    """Resolve the export `ip` positional into Miner list.

    Accepts a single IP, CIDR, range, comma-separated list, or CSV
    file path. Mirrors `dcent pools get` target shape.
    """
    from dcent_toolbox.utils.targets import resolve_targets
    pieces = [p.strip() for p in arg_value.split(",") if p.strip()]
    return resolve_targets(pieces)


def _run_export(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    include_passwords = getattr(args, "include_passwords", False)
    password_global = getattr(args, "password", None)
    output_path = getattr(args, "output", None)

    miners = _resolve_export_targets(args.ip)
    if not miners:
        if fmt == "json":
            print(json.dumps({"results": [], "csv_path": output_path}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_EXPORT_FIELDNAMES)
            writer.writeheader()
            print(out.getvalue().rstrip())
            return
        console.print("[red]No targets specified[/red]")
        return

    async def export_op(miner):
        await detect_firmware(miner, password=password_global)
        try:
            backend = get_backend(miner)
            pools = await backend.get_pools(miner)
            miner.pools = pools
            return BatchResult(miner=miner, success=True, data=pools)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, export_op, label="Reading pools",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    csv_rows: list[tuple[str, PoolConfig, int]] = []
    for r in results:
        pools = r.data if isinstance(r.data, list) else []
        if r.success:
            for idx, pool in enumerate(pools):
                if idx > POOL_CSV_PRIORITY_MAX:
                    break  # CSV schema only supports priorities 0..2
                csv_rows.append((r.miner.ip, pool, idx))
            rows.append(_pools_export_row(
                ip=r.miner.ip,
                success=True,
                pools_state=POOLS_EXPORT_STATE_TARGET_OBSERVED,
                proof_scope=POOLS_GET_PROOF_SCOPE_TARGET_OBSERVED,
                pool_count=len(pools),
                detail=f"{len(pools)} pool(s) read",
            ))
        else:
            rows.append(_pools_export_row(
                ip=r.miner.ip,
                success=False,
                pools_state=POOLS_EXPORT_STATE_TARGET_UNREACHABLE,
                proof_scope=POOLS_GET_PROOF_SCOPE_TARGET_UNREACHABLE,
                pool_count=0,
                detail=r.error or "Target unreachable",
            ))

    csv_text = serialize_pool_csv(
        csv_rows, include_passwords=include_passwords,
    )

    csv_path_str: str | None = None
    if output_path:
        try:
            Path(output_path).write_text(csv_text, encoding="utf-8")
            csv_path_str = str(output_path)
        except OSError as e:
            msg = f"Failed to write CSV to {output_path}: {e}"
            if fmt in ("json", "csv"):
                rows.append(_pools_export_row(
                    ip="(write)",
                    success=False,
                    pools_state=POOLS_EXPORT_STATE_TARGET_UNREACHABLE,
                    proof_scope="csv_write_failed",
                    pool_count=0,
                    detail=msg,
                ))
            else:
                console.print(f"[red]{msg}[/red]")

    if fmt == "table":
        _print_pools_export(console, rows, fmt=fmt)
        if csv_path_str:
            console.print(
                f"\n[green]Wrote {len(csv_rows)} pool row(s) to "
                f"{csv_path_str}[/green]"
            )
            if not include_passwords:
                console.print(
                    "[dim]passwords obfuscated with '***'; pass "
                    "--include-passwords to emit real passwords[/dim]"
                )
        elif csv_rows:
            console.print()
            sys.stdout.write(csv_text)
            sys.stdout.flush()
            if not include_passwords:
                console.print(
                    "[dim]passwords obfuscated with '***'; pass "
                    "--include-passwords to emit real passwords[/dim]"
                )
    else:
        _print_pools_export(
            console, rows, fmt=fmt,
            csv_path=csv_path_str,
            csv_text=csv_text if not csv_path_str else None,
        )


# ---------------------------------------------------------------------------
# pools group
# ---------------------------------------------------------------------------


_GROUP_FIELDNAMES = (
    "ip",
    "success",
    "group_name",
    "declared_strategy",
    "applied_strategy",
    "pool_count",
    "pools_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "primary_url",
    "primary_worker",
    "detail",
)


def _run_group(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    action = getattr(args, "_pools_group_action", None)

    if action == "list":
        _run_group_list(args, console, fmt=fmt)
        return
    if action == "set":
        _run_group_set(args, console)
        return
    if action == "define":
        _run_group_define(args, console)
        return
    if action == "apply":
        _run_group_apply(args, console)
        return
    if action == "remove":
        _run_group_remove(args, console)
        return
    if action == "export":
        _run_group_export(args, console)
        return
    if action == "import":
        _run_group_import(args, console)
        return

    console.print(
        "[yellow]Usage: dcent pools group "
        "list | define | apply | remove | export | import | set[/yellow]"
    )


def _load_store(console: Console) -> PoolGroupStore | None:
    """Load the persistent pool-group store, reporting errors gracefully."""
    try:
        return PoolGroupStore.load()
    except PoolGroupStoreError as exc:
        console.print(
            f"[red]Pool-group store error: {exc}[/red]\n"
            f"[dim]store path: {default_store_path()}[/dim]"
        )
        return None


def _run_group_list(args: argparse.Namespace, console: Console, *, fmt: str) -> None:
    """`pools group list` reports the strategy catalogue + stored groups.

    The strategy matrix documents which strategies degrade on which
    firmware. The stored-groups section lists every named group saved in
    ``~/.dcent/pool_groups.json``.
    """
    rows = [
        {
            "strategy": PoolGroupStrategy.FAILOVER.value,
            "supported_on": "all firmware",
            "summary": "Priority-ordered fallback (Stratum V1 standard).",
        },
        {
            "strategy": PoolGroupStrategy.ROUND_ROBIN.value,
            "supported_on": "braiinsos, dcentos, luxos",
            "summary": "Rotate active pool periodically; degrades to failover elsewhere.",
        },
        {
            "strategy": PoolGroupStrategy.QUOTA.value,
            "supported_on": "braiinsos, dcentos, luxos",
            "summary": "Share-quota split; degrades to failover elsewhere.",
        },
    ]

    store = _load_store(console)
    stored = []
    if store is not None:
        for name in store.names():
            grp = store.get(name)
            if grp is None:
                continue
            stored.append({
                "name": name,
                "strategy": grp.strategy.value,
                "pool_count": len(grp.entries),
                "primary_url": grp.entries[0].url if grp.entries else "",
            })

    if fmt == "json":
        print(json.dumps(
            {"strategies": rows, "stored_groups": stored}, indent=2,
        ))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(
            out, fieldnames=["strategy", "supported_on", "summary"],
        )
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    console.print("[bold]PoolGroup strategies[/bold]")
    for row in rows:
        console.print(
            f"  [cyan]{row['strategy']}[/cyan] — supported on "
            f"[green]{row['supported_on']}[/green]: {row['summary']}"
        )
    console.print(
        f"\n[bold]Stored groups[/bold] [dim]({default_store_path()})[/dim]"
    )
    if not stored:
        console.print("  [dim]·· no groups defined ··[/dim]")
    for g in stored:
        primary = g["primary_url"] or "(empty)"
        console.print(
            f"  [magenta]{g['name']}[/magenta] — {g['strategy']}, "
            f"{g['pool_count']} pool(s), primary={primary}"
        )


def _pools_group_row(
    *,
    ip: str,
    success: bool,
    group_name: str,
    declared: str,
    applied: str,
    pool_count: int,
    pools_state: str,
    proof_scope: str,
    confirmation_state: str,
    primary_url: str,
    primary_worker: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "group_name": group_name,
        "declared_strategy": declared,
        "applied_strategy": applied,
        "pool_count": pool_count,
        "pools_state": pools_state,
        "proof_ladder_state": pools_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "primary_url": primary_url,
        "primary_worker": primary_worker,
        "detail": detail,
    }


def _print_pools_group(
    console: Console,
    rows: list[dict[str, object]],
    *,
    fmt: str,
    warnings: list[str] | None = None,
) -> None:
    payload_warnings = list(warnings or [])
    if fmt == "json":
        print(json.dumps(
            {"results": rows, "warnings": payload_warnings},
            indent=2,
        ))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_GROUP_FIELDNAMES)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in _GROUP_FIELDNAMES})
        print(out.getvalue().rstrip())
        return
    for warning in payload_warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")
    for row in rows:
        state = row.get("pools_state")
        ip = row.get("ip", "")
        if state == POOLS_SET_STATE_CONFIG_WRITTEN:
            console.print(
                f"  {ip}: [green]OK[/green] - group '{row.get('group_name')}' "
                f"({row.get('applied_strategy')}, {row.get('pool_count')} pool(s)) - "
                f"{row.get('detail', '')}"
            )
        elif state in (
            POOLS_SET_STATE_DRY_RUN_READY,
            POOLS_SET_STATE_CONFIRMATION_REQUIRED,
        ):
            console.print(
                f"  {ip}: [yellow]{state}[/yellow] - group "
                f"'{row.get('group_name')}' "
                f"({row.get('applied_strategy')}, {row.get('pool_count')} pool(s)) - "
                f"{row.get('detail', '')}"
            )
        else:
            console.print(
                f"  {ip}: [red]FAIL[/red] - {row.get('detail', '')}"
            )


def _run_group_set(args: argparse.Namespace, console: Console) -> None:
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    yes = getattr(args, "yes", False)
    password_global = getattr(args, "password", None)

    try:
        entries = parse_pool_spec(args.pools)
    except ValueError as exc:
        msg = f"Bad --pools spec: {exc}"
        if structured:
            if fmt == "json":
                print(json.dumps(
                    {"results": [], "warnings": [msg]}, indent=2,
                ))
            else:
                out = io.StringIO()
                writer = csv.DictWriter(out, fieldnames=_GROUP_FIELDNAMES)
                writer.writeheader()
                print(out.getvalue().rstrip())
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        strategy = PoolGroupStrategy(args.strategy)
    except ValueError as exc:
        console.print(f"[red]Bad --strategy: {exc}[/red]")
        return

    group = PoolGroup(
        name=args.name,
        entries=entries,
        strategy=strategy,
    )

    miners = get_targets(args)
    if not miners:
        if structured:
            if fmt == "json":
                print(json.dumps({"results": [], "warnings": []}, indent=2))
            else:
                out = io.StringIO()
                writer = csv.DictWriter(out, fieldnames=_GROUP_FIELDNAMES)
                writer.writeheader()
                print(out.getvalue().rstrip())
            return
        console.print("[red]No targets specified[/red]")
        return

    primary = entries[0] if entries else None
    primary_url = primary.url if primary else ""
    primary_worker = primary.worker if primary else ""

    if dry_run:
        rows = []
        all_warnings: list[str] = []
        for miner in miners:
            # Without contacting the miner we don't know firmware; report
            # the conservative case (firmware-agnostic) so the operator
            # sees the worst-case degradation.
            serialized = serialize_for_firmware(group, firmware=None)
            for w in serialized.warnings:
                if w not in all_warnings:
                    all_warnings.append(w)
            rows.append(_pools_group_row(
                ip=miner.ip,
                success=True,
                group_name=group.name,
                declared=serialized.declared_strategy.value,
                applied=serialized.applied_strategy.value,
                pool_count=len(serialized.pool_configs),
                pools_state=POOLS_SET_STATE_DRY_RUN_READY,
                proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                primary_url=primary_url,
                primary_worker=primary_worker,
                detail=(
                    f"Plan only; would write {len(serialized.pool_configs)} "
                    f"pool(s) to {miner.ip}. No miner contact, no config "
                    f"write. Proof pending after execute: {POOLS_SET_UNPROVEN}."
                ),
            ))
        _print_pools_group(console, rows, fmt=fmt, warnings=all_warnings)
        return

    if not yes:
        if structured:
            rows = []
            for miner in miners:
                rows.append(_pools_group_row(
                    ip=miner.ip,
                    success=False,
                    group_name=group.name,
                    declared=group.strategy.value,
                    applied=group.strategy.value,
                    pool_count=len(entries),
                    pools_state=POOLS_SET_STATE_CONFIRMATION_REQUIRED,
                    proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                    confirmation_state=CONFIRMATION_STATE_REQUIRED,
                    primary_url=primary_url,
                    primary_worker=primary_worker,
                    detail=(
                        "Pools group set requires --yes after reviewing the "
                        "plan. Pool changes interrupt mining; rerun with "
                        "--dry-run/--plan first."
                    ),
                ))
            _print_pools_group(console, rows, fmt=fmt)
            return
        console.print(
            f"\n[bold]Applying pool group '{group.name}' "
            f"({group.strategy.value}) to {len(miners)} miner(s):[/bold]"
        )
        for entry in entries:
            console.print(
                f"  prio {entry.priority}: {entry.url} / {entry.worker}"
            )
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def group_apply_op(miner: Miner) -> BatchResult:
        await detect_firmware(miner, password=password_global)
        try:
            serialized = serialize_for_firmware(
                group, firmware=miner.firmware.value if miner.firmware else None,
            )
            backend = get_backend(miner)
            success = await backend.set_pools(miner, serialized.pool_configs)
            return BatchResult(
                miner=miner,
                success=success,
                message=(
                    f"Group '{group.name}' applied"
                    if success else "Group apply failed"
                ),
                data={
                    "serialized": serialized,
                    "proof_scope": (
                        POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED if success
                        else POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                    ),
                },
            )
        except Exception as e:
            return BatchResult(
                miner=miner,
                success=False,
                error=str(e),
                data={
                    "proof_scope": POOLS_SET_PROOF_SCOPE_TARGET_UNREACHABLE,
                },
            )

    results = asyncio.run(run_batch(
        miners, group_apply_op, label="Applying pool group",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    all_warnings: list[str] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        serialized = data.get("serialized")
        applied = (
            serialized.applied_strategy.value if serialized
            else group.strategy.value
        )
        pool_count = (
            len(serialized.pool_configs) if serialized else len(entries)
        )
        if serialized:
            for w in serialized.warnings:
                if w not in all_warnings:
                    all_warnings.append(w)
        rows.append(_pools_group_row(
            ip=r.miner.ip,
            success=r.success,
            group_name=group.name,
            declared=group.strategy.value,
            applied=applied,
            pool_count=pool_count,
            pools_state=(
                POOLS_SET_STATE_CONFIG_WRITTEN if r.success
                else POOLS_SET_STATE_FAILED
            ),
            proof_scope=data.get(
                "proof_scope",
                (
                    POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED if r.success
                    else POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                ),
            ),
            confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            primary_url=primary_url,
            primary_worker=primary_worker,
            detail=(
                f"{r.message or 'Group applied'}. "
                "Backend acknowledged the write; active mining + accepted-share "
                "proof against the new pools require follow-up verification."
            ) if r.success else (r.error or r.message or "Group apply failed"),
        ))

    _print_pools_group(console, rows, fmt=fmt, warnings=all_warnings)


# ---------------------------------------------------------------------------
# pools group define / apply / remove / export / import
# ---------------------------------------------------------------------------


def _run_group_define(args: argparse.Namespace, console: Console) -> None:
    """Persist a named group to ``~/.dcent/pool_groups.json``. Local-only."""
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")

    try:
        entries = parse_pool_spec(args.pools)
    except ValueError as exc:
        msg = f"Bad --pools spec: {exc}"
        if structured:
            print(json.dumps({"result": "error", "detail": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        strategy = PoolGroupStrategy(args.strategy)
    except ValueError as exc:
        console.print(f"[red]Bad --strategy: {exc}[/red]")
        return

    group = PoolGroup(name=args.name, entries=entries, strategy=strategy)

    store = _load_store(console)
    if store is None:
        return
    try:
        store.define(group)
        path = store.save()
    except (PoolGroupStoreError, OSError) as exc:
        msg = f"Failed to save group: {exc}"
        if structured:
            print(json.dumps({"result": "error", "detail": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    payload = {
        "result": "defined",
        "group_name": group.name,
        "strategy": group.strategy.value,
        "pool_count": len(entries),
        "store_path": str(path),
        "device_contact": "none",
    }
    if structured:
        if fmt == "json":
            print(json.dumps(payload, indent=2))
        else:
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=list(payload.keys()))
            writer.writeheader()
            writer.writerow(payload)
            print(out.getvalue().rstrip())
        return
    console.print(
        f"[green]Saved group '{group.name}'[/green] "
        f"({group.strategy.value}, {len(entries)} pool(s)) to {path}"
    )


def _run_group_apply(args: argparse.Namespace, console: Console) -> None:
    """Apply a stored named group to miners. --yes gated; writes pools."""
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    yes = getattr(args, "yes", False)
    password_global = getattr(args, "password", None)

    store = _load_store(console)
    if store is None:
        return
    group = store.get(args.name)
    if group is None:
        msg = (
            f"No stored group named '{args.name}'. "
            f"Define one with `dcent pools group define --name {args.name} "
            f"--pools ...`. Known: {', '.join(store.names()) or '(none)'}"
        )
        if structured:
            print(json.dumps({"results": [], "warnings": [msg]}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    entries = sorted(group.entries, key=lambda e: (e.priority, e.url))
    primary = entries[0] if entries else None
    primary_url = primary.url if primary else ""
    primary_worker = primary.worker if primary else ""

    miners = get_targets(args)
    if not miners:
        if structured:
            print(json.dumps({"results": [], "warnings": []}, indent=2))
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        rows = []
        all_warnings: list[str] = []
        for miner in miners:
            # Firmware unknown without contact; report conservative cap.
            mat = materialize_group(group, firmware=None)
            for w in mat.warnings:
                if w not in all_warnings:
                    all_warnings.append(w)
            rows.append(_pools_group_row(
                ip=miner.ip,
                success=True,
                group_name=group.name,
                declared=group.strategy.value,
                applied=group.strategy.value,
                pool_count=len(mat.pool_configs),
                pools_state=POOLS_SET_STATE_DRY_RUN_READY,
                proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                primary_url=primary_url,
                primary_worker=primary_worker,
                detail=(
                    f"Plan only; would write {len(mat.pool_configs)} pool(s) "
                    f"to {miner.ip} (cap {mat.pool_cap}). No miner contact, "
                    f"no config write. Proof pending after execute: {POOLS_SET_UNPROVEN}."
                ),
            ))
        _print_pools_group(console, rows, fmt=fmt, warnings=all_warnings)
        return

    if not yes:
        if structured:
            rows = []
            for miner in miners:
                rows.append(_pools_group_row(
                    ip=miner.ip,
                    success=False,
                    group_name=group.name,
                    declared=group.strategy.value,
                    applied=group.strategy.value,
                    pool_count=len(entries),
                    pools_state=POOLS_SET_STATE_CONFIRMATION_REQUIRED,
                    proof_scope=POOLS_SET_PROOF_SCOPE_NOT_TARGET_CONTACTED,
                    confirmation_state=CONFIRMATION_STATE_REQUIRED,
                    primary_url=primary_url,
                    primary_worker=primary_worker,
                    detail=(
                        "Pools group apply requires --yes after reviewing the "
                        "plan. Pool changes interrupt mining; rerun with "
                        "--dry-run/--plan first."
                    ),
                ))
            _print_pools_group(console, rows, fmt=fmt)
            return
        console.print(
            f"\n[bold]Applying stored group '{group.name}' "
            f"({group.strategy.value}) to {len(miners)} miner(s):[/bold]"
        )
        for entry in entries:
            console.print(
                f"  prio {entry.priority}: {entry.url} / {entry.worker}"
            )
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    async def group_apply_op(miner: Miner) -> BatchResult:
        await detect_firmware(miner, password=password_global)
        try:
            fw = miner.firmware.value if miner.firmware else None
            mat = materialize_group(group, firmware=fw)
            backend = get_backend(miner)
            success = await backend.set_pools(miner, mat.pool_configs)
            return BatchResult(
                miner=miner,
                success=success,
                message=(
                    f"Group '{group.name}' applied"
                    if success else "Group apply failed"
                ),
                data={
                    "materialized": mat,
                    "proof_scope": (
                        POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED if success
                        else POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                    ),
                },
            )
        except Exception as e:
            return BatchResult(
                miner=miner,
                success=False,
                error=str(e),
                data={"proof_scope": POOLS_SET_PROOF_SCOPE_TARGET_UNREACHABLE},
            )

    results = asyncio.run(run_batch(
        miners, group_apply_op, label="Applying pool group",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    all_warnings: list[str] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        mat = data.get("materialized")
        pool_count = len(mat.pool_configs) if mat else len(entries)
        if mat:
            for w in mat.warnings:
                if w not in all_warnings:
                    all_warnings.append(w)
        rows.append(_pools_group_row(
            ip=r.miner.ip,
            success=r.success,
            group_name=group.name,
            declared=group.strategy.value,
            applied=group.strategy.value,
            pool_count=pool_count,
            pools_state=(
                POOLS_SET_STATE_CONFIG_WRITTEN if r.success
                else POOLS_SET_STATE_FAILED
            ),
            proof_scope=data.get(
                "proof_scope",
                (
                    POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_ACKNOWLEDGED if r.success
                    else POOLS_SET_PROOF_SCOPE_CONFIG_WRITE_FAILED
                ),
            ),
            confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
            primary_url=primary_url,
            primary_worker=primary_worker,
            detail=(
                f"{r.message or 'Group applied'}. "
                "Backend acknowledged the write; active mining + accepted-share "
                "proof against the new pools require follow-up verification."
            ) if r.success else (r.error or r.message or "Group apply failed"),
        ))

    _print_pools_group(console, rows, fmt=fmt, warnings=all_warnings)


def _run_group_remove(args: argparse.Namespace, console: Console) -> None:
    """Delete a stored named group. Local-only."""
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")

    store = _load_store(console)
    if store is None:
        return
    existed = store.remove(args.name)
    if existed:
        try:
            path = store.save()
        except OSError as exc:
            msg = f"Failed to persist removal: {exc}"
            if structured:
                print(json.dumps({"result": "error", "detail": msg}, indent=2))
            else:
                console.print(f"[red]{msg}[/red]")
            return
        result = "removed"
        detail = f"Deleted group '{args.name}' from {path}"
    else:
        result = "not_found"
        detail = f"No stored group named '{args.name}'"

    if structured:
        print(json.dumps(
            {"result": result, "group_name": args.name, "detail": detail,
             "device_contact": "none"},
            indent=2,
        ))
        return
    if existed:
        console.print(f"[green]{detail}[/green]")
    else:
        console.print(f"[yellow]{detail}[/yellow]")


def _run_group_export(args: argparse.Namespace, console: Console) -> None:
    """Export all stored groups to JSON (stdout or --output). Local-only."""
    fmt = getattr(args, "output_format", "table")
    output_path = getattr(args, "output", None)

    store = _load_store(console)
    if store is None:
        return
    payload = store.export_dict()
    text = json.dumps(payload, indent=2) + "\n"

    if output_path:
        try:
            Path(output_path).write_text(text, encoding="utf-8")
        except OSError as exc:
            msg = f"Failed to write {output_path}: {exc}"
            if fmt in ("json", "csv"):
                print(json.dumps({"result": "error", "detail": msg}, indent=2))
            else:
                console.print(f"[red]{msg}[/red]")
            return
        if fmt in ("json", "csv"):
            print(json.dumps(
                {"result": "exported", "group_count": len(store.names()),
                 "output": str(output_path)},
                indent=2,
            ))
        else:
            console.print(
                f"[green]Exported {len(store.names())} group(s) to "
                f"{output_path}[/green]"
            )
        return

    # No --output: emit the JSON document directly to stdout.
    sys.stdout.write(text)
    sys.stdout.flush()


def _run_group_import(args: argparse.Namespace, console: Console) -> None:
    """Merge groups from an exported JSON file into the store. Local-only."""
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    overwrite = not getattr(args, "no_overwrite", False)

    json_path = Path(args.json_file)
    if not json_path.exists():
        msg = f"Import file not found: {json_path}"
        if structured:
            print(json.dumps({"result": "error", "detail": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        msg = f"Failed to read import JSON: {exc}"
        if structured:
            print(json.dumps({"result": "error", "detail": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    store = _load_store(console)
    if store is None:
        return
    try:
        imported = store.import_dict(data, overwrite=overwrite)
        path = store.save()
    except (PoolGroupStoreError, OSError) as exc:
        msg = f"Import failed: {exc}"
        if structured:
            print(json.dumps({"result": "error", "detail": msg}, indent=2))
        else:
            console.print(f"[red]{msg}[/red]")
        return

    if structured:
        print(json.dumps(
            {"result": "imported", "imported": imported,
             "group_count": len(imported), "store_path": str(path),
             "device_contact": "none"},
            indent=2,
        ))
        return
    console.print(
        f"[green]Imported {len(imported)} group(s)[/green] "
        f"({', '.join(imported) or 'none'}) into {path}"
    )
