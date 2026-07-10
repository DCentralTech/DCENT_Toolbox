# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""execute command - run custom scripts on miners via web upload.

Wraps the script in a tar.gz payload and pushes it to the stock Bitmain
upgrade CGI, which extracts and runs it as root. The web upload being
accepted is NOT proof that the script ran successfully — only that the
payload landed on the device. Verification of script execution is
deliberately outside this command's scope.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
from pathlib import Path

from rich.console import Console

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.exploits.custom_payload import build_custom_payload
from dcent_toolbox.transport.web_upload import web_upload_bytes
from dcent_toolbox.utils.network import check_port


EXECUTE_STATE_DRY_RUN_READY = "dry_run_ready"
EXECUTE_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
EXECUTE_STATE_PAYLOAD_UPLOADED = "payload_uploaded"
EXECUTE_STATE_FAILED = "failed"

VERIFICATION_STATE_NOT_ATTEMPTED = "not_attempted"

CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"
CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"

PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_SCOPE_PAYLOAD_UPLOAD_ACCEPTED = "payload_upload_accepted"
PROOF_SCOPE_PAYLOAD_UPLOAD_FAILED = "payload_upload_failed"
PROOF_SCOPE_TARGET_UNREACHABLE = "target_unreachable"

EXECUTE_UNPROVEN = (
    "script execution, side effects on miner, persistence, "
    "post-execution miner health"
)

_FIELDNAMES = (
    "ip",
    "success",
    "execute_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "script",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "execute",
        help="Run custom script on miners via web upload",
        description=(
            "Upload a script as a tar.gz payload to the stock Bitmain upgrade "
            "CGI which extracts and runs it as root. Reports the proof ladder "
            "explicitly: dry_run_ready, confirmation_required, payload_uploaded, "
            "failed. Web upload acceptance is NOT proof that the script ran — "
            "only that the payload landed on the device. Verification of "
            "script execution is deliberately outside this command's scope."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--script", "-s", required=True,
        help="Script file to execute on the miner",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show execute plan only; do not contact miners or upload anything",
    )
    p.set_defaults(func=run)


def _execute_row(
    *,
    ip: str,
    success: bool,
    execute_state: str,
    proof_scope: str,
    confirmation_state: str,
    script: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "execute_state": execute_state,
        "verification_state": VERIFICATION_STATE_NOT_ATTEMPTED,
        "proof_ladder_state": execute_state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "script": script,
        "detail": detail,
    }


def _print_execute_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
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
        if row.get("execute_state") == EXECUTE_STATE_PAYLOAD_UPLOADED:
            status = "[green]OK[/green]"
        elif row.get("execute_state") in (EXECUTE_STATE_DRY_RUN_READY, EXECUTE_STATE_CONFIRMATION_REQUIRED):
            status = f"[yellow]{row['execute_state']}[/yellow]"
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


def _emit_top_level_error(
    console: Console,
    *,
    fmt: str,
    detail: str,
) -> None:
    """Emit a single failure row for top-level input/validation errors."""
    if fmt in ("json", "csv"):
        rows = [_execute_row(
            ip="",
            success=False,
            execute_state=EXECUTE_STATE_FAILED,
            proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            script="",
            detail=detail,
        )]
        _print_execute_rows(console, rows, fmt=fmt)
        return
    console.print(f"[red]{detail}[/red]")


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

    script_path = Path(args.script)
    script_name = script_path.name
    if not script_path.exists():
        _emit_top_level_error(
            console,
            fmt=fmt,
            detail=f"Script not found: {args.script}",
        )
        return

    try:
        script_content = script_path.read_text()
    except (UnicodeDecodeError, OSError) as exc:
        # A2b-05: a binary / non-UTF-8 / unreadable --script must fail closed with
        # a clean error, not a raw traceback.
        _emit_top_level_error(
            console,
            fmt=fmt,
            detail=f"Could not read script file {args.script}: {exc}",
        )
        return
    password = getattr(args, "password", None)
    yes = getattr(args, "yes", False)

    if dry_run:
        rows = [
            _execute_row(
                ip=miner.ip,
                success=True,
                execute_state=EXECUTE_STATE_DRY_RUN_READY,
                proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
                script=script_name,
                detail=(
                    f"Plan only; payload will be {len(script_content)} bytes wrapped in tar.gz. "
                    f"No miner contact, no upload, no execution. "
                    f"Proof pending after execute: {EXECUTE_UNPROVEN}."
                ),
            )
            for miner in miners
        ]
        _print_execute_rows(console, rows, fmt=fmt)
        return

    if not yes:
        if structured:
            rows = [
                _execute_row(
                    ip=miner.ip,
                    success=False,
                    execute_state=EXECUTE_STATE_CONFIRMATION_REQUIRED,
                    proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
                    confirmation_state=CONFIRMATION_STATE_REQUIRED,
                    script=script_name,
                    detail=(
                        "Execute requires --yes after reviewing the plan. "
                        "Custom payload runs arbitrary code on the miner as root."
                    ),
                )
                for miner in miners
            ]
            _print_execute_rows(console, rows, fmt=fmt)
            return
        console.print(f"\n[bold yellow]Executing {script_name} on {len(miners)} miner(s)[/bold yellow]")
        console.print("[yellow]This runs arbitrary code on the miner as root![/yellow]\n")
        confirm = input("Continue? [y/N] ")
        if confirm.lower() not in ("y", "yes"):
            console.print("[yellow]Cancelled[/yellow]")
            return

    payload_data = build_custom_payload(script_content)
    concurrency = getattr(args, "concurrency", 5)

    async def execute_op(miner):
        ip = miner.ip

        if not await check_port(ip, 80):
            return BatchResult(
                miner=miner,
                success=False,
                error="HTTP not reachable",
                data={"proof_scope": PROOF_SCOPE_TARGET_UNREACHABLE},
            )

        success, msg = await web_upload_bytes(
            ip, payload_data, "dcentos-custom.tar.gz",
            password=password or "root", timeout=60.0,
        )
        return BatchResult(
            miner=miner,
            success=success,
            message=msg,
            data={
                "proof_scope": (
                    PROOF_SCOPE_PAYLOAD_UPLOAD_ACCEPTED if success
                    else PROOF_SCOPE_PAYLOAD_UPLOAD_FAILED
                ),
            },
        )

    results = asyncio.run(run_batch(
        miners, execute_op, concurrency=concurrency, label="Executing",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        if r.success:
            rows.append(_execute_row(
                ip=r.miner.ip,
                success=True,
                execute_state=EXECUTE_STATE_PAYLOAD_UPLOADED,
                proof_scope=data.get("proof_scope", PROOF_SCOPE_PAYLOAD_UPLOAD_ACCEPTED),
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                script=script_name,
                detail=(
                    f"{r.message or 'Payload uploaded'}. "
                    "Web upload accepted; script execution and side effects require follow-up verification."
                ),
            ))
        else:
            rows.append(_execute_row(
                ip=r.miner.ip,
                success=False,
                execute_state=EXECUTE_STATE_FAILED,
                proof_scope=data.get("proof_scope", PROOF_SCOPE_PAYLOAD_UPLOAD_FAILED),
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                script=script_name,
                detail=r.error or r.message or "Execute failed",
            ))

    _print_execute_rows(console, rows, fmt=fmt)

    if fmt == "table":
        success_count = sum(1 for r in results if r.success)
        console.print(f"\n[bold]{success_count}/{len(results)} payloads uploaded[/bold]")
