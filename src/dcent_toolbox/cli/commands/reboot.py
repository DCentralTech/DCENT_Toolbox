# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""reboot command - reboot miners.

Sends a reboot command via the firmware-appropriate backend (HTTP for
stock/VNish/BraiinsOS/DCENT_OS/LuxOS, etc.). The command being sent is
NOT proof that the miner actually rebooted — proof of reboot requires
post-reboot reachability or version observation, which this command
deliberately does not perform.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.backends import get_backend


REBOOT_STATE_DRY_RUN_READY = "dry_run_ready"
REBOOT_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
REBOOT_STATE_COMMAND_SENT = "command_sent"
REBOOT_STATE_FAILED = "failed"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_SCOPE_REBOOT_COMMAND_ACKNOWLEDGED = "reboot_command_acknowledged"
PROOF_SCOPE_REBOOT_COMMAND_FAILED = "reboot_command_failed"

REBOOT_UNPROVEN = (
    "actual reboot, post-reboot reachability, expected firmware version, "
    "thermal safety, accepted-share proof"
)

_FIELDNAMES = (
    "ip",
    "success",
    "reboot_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "reboot",
        help="Reboot miners",
        description=(
            "Send a reboot command to one or more miners and report the proof "
            "ladder explicitly: dry_run_ready, confirmation_required, "
            "command_sent, failed. The command being acknowledged is NOT proof "
            "of reboot — post-reboot reachability and version observation are "
            "outside this command's scope. Use `dcent ota check` or `dcent "
            "detect` after reboot to observe target identity."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show reboot plan only; do not contact miners",
    )
    p.set_defaults(func=run)


def _reboot_row(
    *,
    ip: str,
    success: bool,
    reboot_state: str,
    proof_scope: str,
    confirmation_state: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "reboot_state": reboot_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "proof_ladder_state": reboot_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "detail": detail,
    }


def _print_reboot_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": rows}, indent=2))
        return
    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(output.getvalue().rstrip())
        return
    for row in rows:
        if row.get("reboot_state") == REBOOT_STATE_COMMAND_SENT:
            status = "[green]OK[/green]"
        elif row.get("reboot_state") in (REBOOT_STATE_DRY_RUN_READY, REBOOT_STATE_CONFIRMATION_REQUIRED):
            status = f"[yellow]{row['reboot_state']}[/yellow]"
        else:
            status = "[red]FAIL[/red]"
        console.print(f"  {row.get('ip', '')}: {status} - {row.get('detail', '')}")


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(output.getvalue().rstrip())


def run(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)
    structured = fmt in ("json", "csv")

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    password = getattr(args, "password", None)
    yes = getattr(args, "yes", False)

    if dry_run:
        rows = [
            _reboot_row(
                ip=miner.ip,
                success=True,
                reboot_state=REBOOT_STATE_DRY_RUN_READY,
                proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                detail=(
                    "Reboot plan only; no miner contact, no reboot command sent. "
                    f"Proof pending after execute: {REBOOT_UNPROVEN}."
                ),
            )
            for miner in miners
        ]
        _print_reboot_rows(console, rows, fmt=fmt)
        return

    if not yes:
        if structured:
            rows = [
                _reboot_row(
                    ip=miner.ip,
                    success=False,
                    reboot_state=REBOOT_STATE_CONFIRMATION_REQUIRED,
                    proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                    confirmation_state=CONFIRMATION_STATE_REQUIRED,
                    detail=(
                        "Reboot execution requires --yes after reviewing the plan. "
                        "Reboot interrupts mining; rerun with --dry-run/--plan first if needed."
                    ),
                )
                for miner in miners
            ]
            _print_reboot_rows(console, rows, fmt=fmt)
            return
        console.print(f"\n[bold yellow]Rebooting {len(miners)} miner(s)[/bold yellow]\n")
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    concurrency = getattr(args, "concurrency", 10)

    async def reboot_op(miner):
        await detect_firmware(miner, password=password)
        try:
            backend = get_backend(miner)
            success = await backend.reboot(miner)
            return BatchResult(
                miner=miner, success=success,
                message="Reboot sent" if success else "Reboot failed",
            )
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, reboot_op, concurrency=concurrency, label="Rebooting",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        if r.success:
            rows.append(_reboot_row(
                ip=r.miner.ip,
                success=True,
                reboot_state=REBOOT_STATE_COMMAND_SENT,
                proof_scope=PROOF_SCOPE_REBOOT_COMMAND_ACKNOWLEDGED,
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                detail=(
                    f"{r.message or 'Reboot sent'}. "
                    "Command acknowledged; reboot and post-reboot health require follow-up verification."
                ),
            ))
        else:
            rows.append(_reboot_row(
                ip=r.miner.ip,
                success=False,
                reboot_state=REBOOT_STATE_FAILED,
                proof_scope=PROOF_SCOPE_REBOOT_COMMAND_FAILED,
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                detail=r.error or r.message or "Reboot failed",
            ))

    _print_reboot_rows(console, rows, fmt=fmt)

    if fmt == "table":
        success_count = sum(1 for r in results if r.success)
        console.print(f"\n[bold]{success_count}/{len(results)} reboot commands sent[/bold]")
