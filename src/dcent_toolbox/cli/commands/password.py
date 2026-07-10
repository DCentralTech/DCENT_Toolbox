# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""password command - test and recover miner credentials.

Read-only credential probe: tests the documented default-credential lists
plus any operator-supplied `--extra` passwords against SSH, HTTP-Basic,
and HTTP-Digest endpoints. Reports a per-target proof scope:

- target_observed_credentials_recovered — at least one credential matched.
- target_observed_no_credentials — every tested credential rejected (the
  miner is reachable but not vulnerable to the default password list).
- target_unreachable — op raised an exception.
- not_target_contacted — `--dry-run/--plan` only.

Note: `target_observed_no_credentials` means the documented default and
extra-supplied passwords did NOT work — it does NOT mean the miner has
no credentials, only that the brute-force list is exhausted. A real
custom password is still possible.

SEC-1: recovered passwords are REDACTED from JSON / CSV / table output by
default (usernames are kept). Use `--password-out FILE` to capture the
full `user:pass` strings to a 0600 owner-only file, or `--show-secrets`
to inline them.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.cli.error_handler import next_step_hint
from dcent_toolbox.cli.commands._secret_output import (
    REDACTED_SENTINEL,
    add_secret_output_args,
    redact_secret,
    show_secrets_enabled,
    write_password_file,
)
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.exploits.password_crack import test_credentials


PASSWORD_STATE_DRY_RUN_READY = "dry_run_ready"
PASSWORD_STATE_RECOVERED = "credentials_recovered"
PASSWORD_STATE_NO_CREDENTIALS = "no_credentials_found"
PASSWORD_STATE_FAILED = "failed"

# The fine-grained password_state above is command-specific; proof_ladder_state
# must stay in the canonical RALPH 9H vocabulary so automation reading the
# ladder rung gets a known token. `dry_run_ready` is already canonical; every
# post-contact outcome (recovered / no-creds / failed) is a read-only probe
# that only ever reaches `execution_attempted_only`. Same split as curtail.py.
_CANONICAL_LADDER_BY_STATE = {
    PASSWORD_STATE_DRY_RUN_READY: "dry_run_ready",
    PASSWORD_STATE_RECOVERED: "execution_attempted_only",
    PASSWORD_STATE_NO_CREDENTIALS: "execution_attempted_only",
    PASSWORD_STATE_FAILED: "execution_attempted_only",
}


def _canonical_ladder_for(password_state: str) -> str:
    """Map a fine-grained password_state to its canonical proof-ladder rung."""
    return _CANONICAL_LADDER_BY_STATE.get(password_state, "execution_attempted_only")

PASSWORD_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
PASSWORD_PROOF_TARGET_OBSERVED_CREDENTIALS_RECOVERED = "target_observed_credentials_recovered"
PASSWORD_PROOF_TARGET_OBSERVED_NO_CREDENTIALS = "target_observed_no_credentials"
PASSWORD_PROOF_TARGET_UNREACHABLE = "target_unreachable"

PASSWORD_OBSERVATION_CAVEAT = (
    "no_credentials means the documented defaults plus any --extra entries "
    "were rejected; it does not prove the miner has no credentials"
)

_FIELDNAMES = (
    "ip",
    "success",
    "password_state",
    "proof_ladder_state",
    "proof_scope",
    "ssh_count",
    "http_basic_count",
    "http_digest_count",
    "first_ssh",
    "first_http_basic",
    "first_http_digest",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "password",
        help="Test/recover miner credentials",
        description=(
            "Test default and operator-supplied credentials against SSH / "
            "HTTP-Basic / HTTP-Digest. Reports a per-target proof scope: "
            "target_observed_credentials_recovered (at least one matched), "
            "target_observed_no_credentials (every tested credential "
            "rejected — but a real custom password is still possible), "
            "target_unreachable, or not_target_contacted (--dry-run)."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs")
    p.add_argument(
        "--extra", action="append", default=[],
        help="Extra passwords to try (can specify multiple)",
    )
    p.add_argument(
        "--ssh-only", action="store_true",
        help="Only test SSH credentials",
    )
    p.add_argument(
        "--http-only", action="store_true",
        help="Only test HTTP credentials",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show password plan only; do not contact miners",
    )
    add_secret_output_args(p)
    p.set_defaults(func=run)


def _password_row(
    *,
    ip: str,
    success: bool,
    password_state: str,
    proof_scope: str,
    ssh_count: int,
    http_basic_count: int,
    http_digest_count: int,
    first_ssh: str,
    first_http_basic: str,
    first_http_digest: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "password_state": password_state,
        "proof_ladder_state": _canonical_ladder_for(password_state),
        "proof_scope": proof_scope,
        "ssh_count": ssh_count,
        "http_basic_count": http_basic_count,
        "http_digest_count": http_digest_count,
        "first_ssh": first_ssh,
        "first_http_basic": first_http_basic,
        "first_http_digest": first_http_digest,
        "detail": detail,
    }


def _redact_report_creds(report_dict: dict, *, show: bool) -> dict:
    """Redact the `pass` field of every recovered credential in a report.

    CredentialResult.to_dict() returns lists of {"user": ..., "pass": ...}
    under ssh / http_basic / http_digest. We keep the username (useful,
    low-sensitivity) and redact the password unless --show-secrets.
    """
    if show:
        return report_dict
    payload = dict(report_dict)
    for key in ("ssh", "http_basic", "http_digest"):
        creds = payload.get(key)
        if isinstance(creds, list):
            payload[key] = [
                {**c, "pass": redact_secret(str(c.get("pass") or ""), show=False)}
                if isinstance(c, dict) else c
                for c in creds
            ]
    return payload


def _print_password_rows(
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
                payload["report"] = _redact_report_creds(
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
    table = Table(title="Credential Recovery Results")
    table.add_column("IP", style="cyan")
    table.add_column("SSH")
    table.add_column("HTTP Digest")
    table.add_column("HTTP Basic")
    table.add_column("Proof Scope")
    table.add_column("Status")

    def _cred(pair_list) -> str:
        if not pair_list:
            return "-"
        user, pw = pair_list[0]
        return f"{user}:{redact_secret(str(pw), show=show_secrets)}"

    for r, row in zip(results, rows):
        if not r.data:
            table.add_row(r.miner.ip, "-", "-", "-", row["proof_scope"], "[red]Failed[/red]")
            continue
        d = r.data
        ssh = _cred(d.ssh_creds)
        digest = _cred(d.http_digest_creds)
        basic = _cred(d.http_creds)
        status = "[green]Found[/green]" if d.has_any else "[red]None[/red]"
        table.add_row(r.miner.ip, ssh, digest, basic, row["proof_scope"], status)
    console.print(table)
    found = sum(1 for r in results if r.data and r.data.has_any)
    console.print(f"\n[bold]{found}/{len(results)} miners with recovered credentials[/bold]")
    if results and found == 0:
        hint = next_step_hint("password", error_kind="all_creds_failed")
        if hint:
            console.print(f"[dim]hint:[/dim] {hint}")


def _empty_envelope(fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())


def _redact_user_pass(user: str, pw: str, *, show: bool) -> str:
    """Format a `user:pass` string, redacting only the password part."""
    return f"{user}:{redact_secret(str(pw), show=show)}"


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

    extra = args.extra or []
    test_ssh = not getattr(args, "http_only", False)
    test_http = not getattr(args, "ssh_only", False)

    if dry_run:
        modes = []
        if test_ssh:
            modes.append("SSH")
        if test_http:
            modes.append("HTTP-Basic + HTTP-Digest")
        mode_summary = " and ".join(modes) if modes else "no transports selected"
        rows = [
            _password_row(
                ip=miner.ip,
                success=True,
                password_state=PASSWORD_STATE_DRY_RUN_READY,
                proof_scope=PASSWORD_PROOF_NOT_TARGET_CONTACTED,
                ssh_count=0,
                http_basic_count=0,
                http_digest_count=0,
                first_ssh="",
                first_http_basic="",
                first_http_digest="",
                detail=(
                    f"Plan only; would test {mode_summary} against the documented "
                    f"default credential list plus {len(extra)} --extra entries. "
                    "No miner contact, no auth probe. "
                    f"Caveat on execute: {PASSWORD_OBSERVATION_CAVEAT}."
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
            console.print(f"  {row['ip']}: [yellow]{row['password_state']}[/yellow] - {row['detail']}")
        return

    async def password_op(miner):
        try:
            result = await test_credentials(
                miner,
                extra_passwords=extra,
                test_ssh=test_ssh,
                test_http=test_http,
            )
            return BatchResult(
                miner=miner,
                success=result.has_any,
                data=result,
            )
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, password_op, concurrency=5, label="Testing credentials",
        show_progress=(fmt == "table"),
    ))

    rows = []
    secrets_for_file: list[str] = []
    for r in results:
        d = r.data
        if d is None:
            rows.append(_password_row(
                ip=r.miner.ip,
                success=False,
                password_state=PASSWORD_STATE_FAILED,
                proof_scope=PASSWORD_PROOF_TARGET_UNREACHABLE,
                ssh_count=0,
                http_basic_count=0,
                http_digest_count=0,
                first_ssh="",
                first_http_basic="",
                first_http_digest="",
                detail=r.error or "Credential test failed",
            ))
            continue
        # SEC-1: row fields keep the username but redact the password unless
        # --show-secrets. Cleartext goes only to --password-out.
        first_ssh = (
            _redact_user_pass(d.ssh_creds[0][0], d.ssh_creds[0][1], show=show_secrets)
            if d.ssh_creds else ""
        )
        first_http_basic = (
            _redact_user_pass(d.http_creds[0][0], d.http_creds[0][1], show=show_secrets)
            if d.http_creds else ""
        )
        first_http_digest = (
            _redact_user_pass(
                d.http_digest_creds[0][0], d.http_digest_creds[0][1], show=show_secrets
            )
            if d.http_digest_creds else ""
        )
        if password_out:
            for u, pw in d.ssh_creds:
                secrets_for_file.append(f"{r.miner.ip}\tssh\t{u}:{pw}")
            for u, pw in d.http_creds:
                secrets_for_file.append(f"{r.miner.ip}\thttp_basic\t{u}:{pw}")
            for u, pw in d.http_digest_creds:
                secrets_for_file.append(f"{r.miner.ip}\thttp_digest\t{u}:{pw}")
        if d.has_any:
            rows.append(_password_row(
                ip=r.miner.ip,
                success=True,
                password_state=PASSWORD_STATE_RECOVERED,
                proof_scope=PASSWORD_PROOF_TARGET_OBSERVED_CREDENTIALS_RECOVERED,
                ssh_count=len(d.ssh_creds),
                http_basic_count=len(d.http_creds),
                http_digest_count=len(d.http_digest_creds),
                first_ssh=first_ssh,
                first_http_basic=first_http_basic,
                first_http_digest=first_http_digest,
                detail=(
                    f"Recovered {len(d.ssh_creds)} SSH + "
                    f"{len(d.http_creds)} HTTP-Basic + "
                    f"{len(d.http_digest_creds)} HTTP-Digest credential(s)."
                ),
            ))
        else:
            rows.append(_password_row(
                ip=r.miner.ip,
                success=False,
                password_state=PASSWORD_STATE_NO_CREDENTIALS,
                proof_scope=PASSWORD_PROOF_TARGET_OBSERVED_NO_CREDENTIALS,
                ssh_count=0,
                http_basic_count=0,
                http_digest_count=0,
                first_ssh="",
                first_http_basic="",
                first_http_digest="",
                detail=(
                    "No credentials matched the tested list. "
                    f"Caveat: {PASSWORD_OBSERVATION_CAVEAT}."
                ),
            ))

    # SEC-1: write recovered credentials to a 0600 file before rendering.
    if password_out and secrets_for_file:
        payload = "\n".join(secrets_for_file) + "\n"
        written = write_password_file(password_out, payload)
        if not structured:
            console.print(
                f"[green]Wrote {len(secrets_for_file)} credential(s) to "
                f"{written} (mode 0600).[/green]"
            )

    _print_password_rows(console, results, rows, fmt=fmt, show_secrets=show_secrets)
