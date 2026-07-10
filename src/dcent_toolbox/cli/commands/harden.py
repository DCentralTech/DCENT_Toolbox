# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""harden command - one-command security lockdown for miners.

Applies security hardening (root password change, SSH key cleanup,
telemetry disable, API restriction, iptables firewall) and reports a
honest per-target proof scope summarizing the multi-action outcome:
- target_modified — every hardening action succeeded.
- target_modified_partial — at least one succeeded; at least one failed.
- target_unmodified — every action that ran failed.
- target_unreachable — harden did not complete at all (exception).
- not_target_contacted — `--dry-run/--plan` only.

Note: changes may revert on reboot for ramdisk firmware. The newly
generated `new_password` (if any) is REDACTED from JSON / CSV / table
output by default (SEC-1). Use `--password-out FILE` to capture it to a
0600 owner-only file, or `--show-secrets` to opt back in to inlining it.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
    get_targets,
)
from dcent_toolbox.cli.commands._secret_output import (
    add_secret_output_args,
    redact_secret,
    show_secrets_enabled,
    write_password_file,
)
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.exploits.miner_hardener import harden_miner


HARDEN_STATE_DRY_RUN_READY = "dry_run_ready"
HARDEN_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
HARDEN_STATE_COMPLETED = "completed"
HARDEN_STATE_PARTIAL = "partial"
HARDEN_STATE_UNMODIFIED = "unmodified"
HARDEN_STATE_FAILED = "failed"

HARDEN_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
HARDEN_PROOF_CONFIRMATION_REQUIRED = "confirmation_required"
HARDEN_PROOF_TARGET_MODIFIED = "target_modified"
HARDEN_PROOF_TARGET_MODIFIED_PARTIAL = "target_modified_partial"
HARDEN_PROOF_TARGET_UNMODIFIED = "target_unmodified"
HARDEN_PROOF_TARGET_UNREACHABLE = "target_unreachable"

HARDEN_VERIFICATION_NOT_ATTEMPTED = "not_attempted"

HARDEN_UNPROVEN = (
    "post-reboot persistence (ramdisk firmware reverts on reboot), miner "
    "health, mining proof"
)

_FIELDNAMES = (
    "ip",
    "success",
    "harden_state",
    "verification_state",
    "proof_ladder_state",
    "proof_scope",
    "actions_succeeded",
    "actions_total",
    "new_password",
    "firmware",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "harden",
        help="Security lockdown - change passwords, remove keys, apply firewall",
        description=(
            "Apply security hardening to miners and report a honest per-target "
            "proof scope (target_modified, target_modified_partial, "
            "target_unmodified, target_unreachable, or not_target_contacted "
            "for dry-run). Does NOT verify post-reboot persistence — ramdisk "
            "firmware may revert on reboot. Newly-generated root passwords "
            "are REDACTED from JSON/CSV/table output by default; use "
            "--password-out FILE (0600) to capture them or --show-secrets "
            "to inline them."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--new-password",
        help="Set specific root password (random 16-char if omitted)",
    )
    p.add_argument(
        "--no-password-change", action="store_true",
        help="Skip password change",
    )
    p.add_argument(
        "--no-firewall", action="store_true",
        help="Skip iptables firewall rules",
    )
    p.add_argument(
        "--no-telemetry", action="store_true",
        help="Skip telemetry/phone-home disabling",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show harden plan only; do not contact miners or modify anything",
    )
    add_secret_output_args(p)
    p.set_defaults(func=run)


def _proof_scope_from_report(report) -> str:
    if report is None:
        return HARDEN_PROOF_TARGET_UNREACHABLE
    succeeded = report.success_count
    total = len(report.actions)
    if total == 0:
        return HARDEN_PROOF_TARGET_UNMODIFIED
    if succeeded == total:
        return HARDEN_PROOF_TARGET_MODIFIED
    if succeeded == 0:
        return HARDEN_PROOF_TARGET_UNMODIFIED
    return HARDEN_PROOF_TARGET_MODIFIED_PARTIAL


def _harden_state_from_report(report) -> str:
    if report is None:
        return HARDEN_STATE_FAILED
    succeeded = report.success_count
    total = len(report.actions)
    if total == 0 or succeeded == 0:
        return HARDEN_STATE_UNMODIFIED
    if succeeded == total:
        return HARDEN_STATE_COMPLETED
    return HARDEN_STATE_PARTIAL


def _harden_row(
    *,
    ip: str,
    success: bool,
    harden_state: str,
    proof_scope: str,
    actions_succeeded: int,
    actions_total: int,
    new_password: str,
    firmware: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "harden_state": harden_state,
        "verification_state": HARDEN_VERIFICATION_NOT_ATTEMPTED,
        "proof_ladder_state": harden_state,
        "proof_scope": proof_scope,
        "actions_succeeded": actions_succeeded,
        "actions_total": actions_total,
        "new_password": new_password,
        "firmware": firmware,
        "detail": detail,
    }


def _redact_report_password(report_dict: dict, *, show: bool) -> dict:
    """Return a copy of a HardenResult.to_dict() with new_password redacted.

    The full report embedded in the JSON envelope carries new_password as
    its own key; redact it there too so --show-secrets is the only path to
    the cleartext value.
    """
    payload = dict(report_dict)
    if "new_password" in payload:
        payload["new_password"] = redact_secret(
            str(payload.get("new_password") or ""), show=show
        )
    return payload


def _print_harden_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
    show_secrets: bool,
) -> None:
    if fmt == "json":
        envelope_results = []
        for result, row in zip(results, rows):
            payload = dict(row)
            if result.data is not None:
                payload["report"] = _redact_report_password(
                    result.data.to_dict(), show=show_secrets
                )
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
            console.print(f"  [red]{r.miner.ip}: {row.get('detail', 'Hardening failed')}[/red]")
            continue
        report = r.data
        console.print(Panel(
            f"[bold]{report.ip}[/bold] ({report.firmware}) - "
            f"[green]{report.success_count}/{len(report.actions)} hardened[/green] "
            f"(proof_scope: {row['proof_scope']})",
            title="[bold]Security Hardening[/bold]",
        ))
        if report.new_password:
            shown = redact_secret(report.new_password, show=show_secrets)
            console.print(f"  [yellow]New root password: {shown}[/yellow]")
            if show_secrets:
                console.print("  [dim]Save this! May revert on reboot (ramdisk firmware).[/dim]")
            else:
                console.print(
                    "  [dim]Redacted — pass --show-secrets to display, or "
                    "--password-out FILE to write it to a 0600 file.[/dim]"
                )
        if report.actions:
            table = Table(show_header=True)
            table.add_column("Action", width=25)
            table.add_column("Status", width=10)
            table.add_column("Detail")
            for action in report.actions:
                status = "[green]OK[/green]" if action["success"] else "[red]FAIL[/red]"
                table.add_row(action["action"], status, action["detail"])
            console.print(table)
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


def _emit_harden_confirmation_required(miners, *, fmt: str) -> None:
    """Emit a fail-closed ``confirmation_required`` envelope for JSON/CSV.

    A structured caller that omits ``--yes`` gets a
    ``confirmation_required`` row and NO write. ``harden`` rotates the
    root password + applies firewall/telemetry changes, so ``--yes`` is
    never bypassed for machine-readable output.
    """
    rows = [
        _harden_row(
            ip=miner.ip,
            success=False,
            harden_state=HARDEN_STATE_CONFIRMATION_REQUIRED,
            proof_scope=HARDEN_PROOF_CONFIRMATION_REQUIRED,
            actions_succeeded=0,
            actions_total=0,
            new_password="",
            firmware="",
            detail=(
                "Hardening requires --yes after reviewing the dry-run plan. "
                "It rotates the root password and applies firewall/telemetry "
                "changes. No miner contact, no changes made."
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


def run(args: argparse.Namespace) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)
    show_secrets = show_secrets_enabled(args)
    password_out = getattr(args, "password_out", None)

    if not miners:
        if structured:
            _empty_envelope(fmt)
            return
        console.print("[red]No targets specified[/red]")
        return

    if dry_run:
        actions = []
        if not args.no_password_change:
            actions.append(
                "set custom root password" if args.new_password
                else "generate and set random root password"
            )
        if not args.no_telemetry:
            actions.append("disable telemetry/phone-home")
        if not args.no_firewall:
            actions.append("apply iptables firewall rules")
        action_summary = ", ".join(actions) if actions else "no actions selected"
        rows = [
            _harden_row(
                ip=miner.ip,
                success=True,
                harden_state=HARDEN_STATE_DRY_RUN_READY,
                proof_scope=HARDEN_PROOF_NOT_TARGET_CONTACTED,
                actions_succeeded=0,
                actions_total=len(actions),
                new_password="",
                firmware="",
                detail=(
                    f"Plan only; would attempt {len(actions)} action(s): {action_summary}. "
                    "No miner contact, no SSH commands, no filesystem changes. "
                    f"Proof pending after execute: {HARDEN_UNPROVEN}."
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
            console.print(f"  {row['ip']}: [yellow]{row['harden_state']}[/yellow] - {row['detail']}")
        return

    gate = confirmation_gate(
        args,
        action=f"Hardening {len(miners)} miner(s)",
        warning=(
            "This rotates the root password and applies firewall/telemetry "
            "changes. Save the generated password — losing it can lock you "
            "out of the miner."
        ),
        console=console,
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        _emit_harden_confirmation_required(miners, fmt=fmt)
        return
    if gate == CONFIRM_CANCELLED:
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def harden_op(miner):
        try:
            await detect_firmware(miner, password=password)
            result = await harden_miner(
                miner,
                password=password,
                new_password=args.new_password,
                change_password=not args.no_password_change,
                disable_telemetry=not args.no_telemetry,
                firewall=not args.no_firewall,
            )
            return BatchResult(miner=miner, success=True, data=result)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, harden_op, concurrency=concurrency, label="Hardening miners",
        show_progress=(fmt == "table"),
    ))

    rows = []
    secrets_for_file: list[tuple[str, str]] = []  # (ip, new_password)
    for r in results:
        report = r.data
        proof_scope = _proof_scope_from_report(report)
        harden_state = _harden_state_from_report(report)
        if report is None:
            rows.append(_harden_row(
                ip=r.miner.ip,
                success=False,
                harden_state=harden_state,
                proof_scope=proof_scope,
                actions_succeeded=0,
                actions_total=0,
                new_password="",
                firmware="",
                detail=r.error or "Hardening failed",
            ))
            continue
        real_password = report.new_password or ""
        if real_password:
            secrets_for_file.append((r.miner.ip, real_password))
        rows.append(_harden_row(
            ip=r.miner.ip,
            success=harden_state in (HARDEN_STATE_COMPLETED, HARDEN_STATE_PARTIAL),
            harden_state=harden_state,
            proof_scope=proof_scope,
            actions_succeeded=report.success_count,
            actions_total=len(report.actions),
            # SEC-1: redact the new password from row output unless the
            # operator opted in. The cleartext is routed to --password-out.
            new_password=redact_secret(real_password, show=show_secrets),
            firmware=report.firmware or "",
            detail=(
                f"{report.success_count}/{len(report.actions)} actions succeeded. "
                f"Proof pending: {HARDEN_UNPROVEN}."
            ),
        ))

    # SEC-1: write recovered/generated secrets to a 0600 file before
    # rendering, so the secret never has to appear on stdout.
    if password_out and secrets_for_file:
        payload = "".join(
            f"{ip}\tnew_password\t{pw}\n" for ip, pw in secrets_for_file
        )
        written = write_password_file(password_out, payload)
        if not structured:
            console.print(
                f"[green]Wrote {len(secrets_for_file)} secret(s) to "
                f"{written} (mode 0600).[/green]"
            )

    _print_harden_rows(console, results, rows, fmt=fmt, show_secrets=show_secrets)
