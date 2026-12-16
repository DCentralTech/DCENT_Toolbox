# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""clean command - remove VNish backdoors, phone-home, and surveillance.

Mutates miner filesystem to remove the VNish backdoor SSH key, kill the
monitor-ipsig phone-home, clear the pool blacklist, and block devfee
domains. Reports per-action `success` plus a per-target `proof_scope`:
- target_modified — every cleanup action succeeded.
- target_modified_partial — at least one action succeeded; at least one
  failed.
- target_unmodified — every action that ran failed (the file is still
  intact, but the cleanup did not.)
- target_unreachable — clean did not complete at all (exception).
- not_target_contacted — `--dry-run/--plan` only.

Note: changes may revert on reboot for ramdisk firmware; this command
deliberately does not verify post-reboot persistence.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import sys

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.unlocks.vnish_cleaner import clean_miner, validate_replacement_password


CLEAN_STATE_DRY_RUN_READY = "dry_run_ready"
CLEAN_STATE_COMPLETED = "completed"
CLEAN_STATE_PARTIAL = "partial"
CLEAN_STATE_UNMODIFIED = "unmodified"
CLEAN_STATE_FAILED = "failed"

CLEAN_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
CLEAN_PROOF_TARGET_MODIFIED = "target_modified"
CLEAN_PROOF_TARGET_MODIFIED_PARTIAL = "target_modified_partial"
CLEAN_PROOF_TARGET_UNMODIFIED = "target_unmodified"
CLEAN_PROOF_TARGET_UNREACHABLE = "target_unreachable"

CLEAN_VERIFICATION_NOT_ATTEMPTED = "not_attempted"

CLEAN_UNPROVEN = (
    "post-reboot persistence (ramdisk firmware reverts on reboot), miner "
    "health, mining proof"
)

_FIELDNAMES = (
    "ip",
    "success",
    "clean_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "actions_succeeded",
    "actions_total",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "clean",
        help="Remove VNish backdoors, phone-home telemetry, and kill switches",
        description=(
            "Remove the VNish backdoor SSH key, kill monitor-ipsig phone-home, "
            "clear the pool blacklist, and block devfee domains. Reports a "
            "per-target proof scope (target_modified, target_modified_partial, "
            "target_unmodified, target_unreachable, or not_target_contacted "
            "for dry-run). Does NOT verify post-reboot persistence — ramdisk "
            "firmware may revert on reboot."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--no-backdoor", action="store_true",
        help="Skip SSH backdoor removal",
    )
    p.add_argument(
        "--no-phone-home", action="store_true",
        help="Skip monitor-ipsig removal",
    )
    p.add_argument(
        "--no-blacklist", action="store_true",
        help="Skip blacklist clearing",
    )
    p.add_argument(
        "--no-devfee", action="store_true",
        help="Skip devfee blocking",
    )
    p.add_argument(
        "--set-password",
        help="Set a new root password (fixes empty password vulnerability)",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show clean plan only; do not contact miners or modify anything",
    )
    p.set_defaults(func=run)


def _proof_scope_from_report(report) -> str:
    if report is None:
        return CLEAN_PROOF_TARGET_UNREACHABLE
    succeeded = report.success_count
    total = report.total_count
    if total == 0:
        return CLEAN_PROOF_TARGET_UNMODIFIED
    if succeeded == total:
        return CLEAN_PROOF_TARGET_MODIFIED
    if succeeded == 0:
        return CLEAN_PROOF_TARGET_UNMODIFIED
    return CLEAN_PROOF_TARGET_MODIFIED_PARTIAL


def _clean_state_from_report(report) -> str:
    if report is None:
        return CLEAN_STATE_FAILED
    succeeded = report.success_count
    total = report.total_count
    if total == 0 or succeeded == 0:
        return CLEAN_STATE_UNMODIFIED
    if succeeded == total:
        return CLEAN_STATE_COMPLETED
    return CLEAN_STATE_PARTIAL


def _clean_row(
    *,
    ip: str,
    success: bool,
    clean_state: str,
    proof_scope: str,
    actions_succeeded: int,
    actions_total: int,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "clean_state": clean_state,
        "verification_state": CLEAN_VERIFICATION_NOT_ATTEMPTED,
        "proof_ladder_state": clean_state,
        "proof_scope": proof_scope,
        "actions_succeeded": actions_succeeded,
        "actions_total": actions_total,
        "detail": detail,
    }


def _print_clean_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
        # JSON envelope keeps the per-row clean_state/proof_scope summary AND
        # the full actions/errors lists for each report.
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if result.data is not None:
                payload["report"] = result.data.to_dict()
            envelope_results.append(payload)
        print(json.dumps({"results": envelope_results}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    for r, row in zip(results, rows):
        if not r.data:
            console.print(f"  [red]{r.miner.ip}: {row.get('detail', 'Clean failed')}[/red]")
            continue
        report = r.data
        console.print(Panel(
            f"[bold]{report.ip}[/bold] - "
            f"[green]{report.success_count}/{report.total_count} actions successful[/green] "
            f"(proof_scope: {row['proof_scope']})",
            title="[bold]VNish Cleaner[/bold]",
        ))
        if report.actions:
            table = Table(show_header=True)
            table.add_column("Action", width=25)
            table.add_column("Status", width=10)
            table.add_column("Detail")
            for action in report.actions:
                status = "[green]OK[/green]" if action["success"] else "[red]FAIL[/red]"
                table.add_row(action["action"], status, action["detail"])
            console.print(table)
        if report.errors:
            for err in report.errors:
                console.print(f"  [red]Error: {err}[/red]")
        console.print()


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def run(args: argparse.Namespace) -> None:
    if args.set_password is not None:
        try:
            validate_replacement_password(args.set_password)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            raise SystemExit(2) from exc
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        actions = []
        if not args.no_backdoor:
            actions.append("remove SSH backdoor")
        if not args.no_phone_home:
            actions.append("kill monitor-ipsig phone-home")
        if not args.no_blacklist:
            actions.append("clear pool blacklist")
        if not args.no_devfee:
            actions.append("block devfee domains")
        if args.set_password:
            actions.append("set new root password")
        action_summary = ", ".join(actions) if actions else "no actions selected"
        rows = [
            _clean_row(
                ip=miner.ip,
                success=True,
                clean_state=CLEAN_STATE_DRY_RUN_READY,
                proof_scope=CLEAN_PROOF_NOT_TARGET_CONTACTED,
                actions_succeeded=0,
                actions_total=len(actions),
                detail=(
                    f"Plan only; would attempt {len(actions)} action(s): {action_summary}. "
                    f"No miner contact, no SSH commands, no filesystem changes. "
                    f"Proof pending after execute: {CLEAN_UNPROVEN}."
                ),
            )
            for miner in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": rows}, indent=2))
            return
        if fmt == "csv":
            out = io.StringIO()
            writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            print(out.getvalue().rstrip())
            return
        for row in rows:
            console.print(f"  {row['ip']}: [yellow]{row['clean_state']}[/yellow] - {row['detail']}")
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def clean_op(miner):
        try:
            await detect_firmware(miner, password=password)
            result = await clean_miner(
                miner,
                password=password,
                remove_backdoor=not args.no_backdoor,
                kill_phone_home=not args.no_phone_home,
                clear_blacklist=not args.no_blacklist,
                block_devfee=not args.no_devfee,
                set_password=args.set_password,
            )
            return BatchResult(miner=miner, success=True, data=result)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, clean_op, concurrency=concurrency, label="Cleaning miners",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        report = r.data
        proof_scope = _proof_scope_from_report(report)
        clean_state = _clean_state_from_report(report)
        if report is None:
            rows.append(_clean_row(
                ip=r.miner.ip,
                success=False,
                clean_state=clean_state,
                proof_scope=proof_scope,
                actions_succeeded=0,
                actions_total=0,
                detail=r.error or "Clean failed",
            ))
            continue
        rows.append(_clean_row(
            ip=r.miner.ip,
            success=clean_state in (CLEAN_STATE_COMPLETED, CLEAN_STATE_PARTIAL),
            clean_state=clean_state,
            proof_scope=proof_scope,
            actions_succeeded=report.success_count,
            actions_total=report.total_count,
            detail=(
                f"{report.success_count}/{report.total_count} actions succeeded. "
                f"Proof pending: {CLEAN_UNPROVEN}."
            ),
        ))

    _print_clean_rows(console, results, rows, fmt=fmt)
