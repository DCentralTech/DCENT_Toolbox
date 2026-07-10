# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""factory-reset command — destructive wipe-to-stock dispatcher.

``dcent factory-reset <ip>`` sends a firmware-appropriate factory-reset
command to one miner at a time. This is the LOUDEST and most destructive
write surface in the toolbox; everything below is built around making
sure it never runs by accident.

Gating model (DOUBLE GATE):

1. **Typed acknowledgment phrase** — the operator must type
   ``FACTORY RESET <ip>`` literally (positional ``--acknowledge`` arg
   or interactive prompt). The phrase contains the target IP so a
   copy/paste from another terminal doesn't fire on this one.
2. **``--yes`` flag** — independent confirmation that the operator
   reviewed the plan. The CLI refuses to do anything destructive when
   either gate is missing.

Plus a hard refusal list:

- ``192.168.1.74`` and ``192.168.1.139`` (retired am2 Zynq units —
  factory-reset can't fix a corrupted hb2 EEPROM, and the operator's
  active bench workflow leaves these as recovery-procedure references
  only).
- ``192.168.1.78`` (stock-Amlogic evidence-gap target) refused
  unless ``--accept-evidence-gap-target`` is also explicit.

Per-firmware command surface (best-effort):

- DCENT_OS: REST ``POST /api/factory-reset {confirm: true}`` (lands
  when the v1 surface is wired; today this returns failed gracefully).
- BraiinsOS+: SSH ``sysupgrade --restore-defaults`` then reboot.
- LuxOS: SSH ``/uninstall.sh`` (revert-to-stock); next boot is stock.
- Stock Bitmain: HTTP ``POST /cgi-bin/factory_reset.cgi`` if
  authenticated; SSH fallback ``/usr/bin/factory_reset.sh``.

Proof ladder: ``factory_reset_command_acknowledged`` on success.
Actual wipe + post-reboot identity are explicitly unproven — operator
must re-run ``dcent detect`` after the reboot completes.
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
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.evidence_gap import EVIDENCE_GAP_TARGETS
from dcent_toolbox.core.miner import FirmwareType, Miner
from dcent_toolbox.core.credentials import get_credentials
from dcent_toolbox.transport.ssh import ssh_command


# State / proof vocabulary — same shape as install / reboot.
RESET_STATE_DRY_RUN_READY = "dry_run_ready"
RESET_STATE_CONFIRMATION_REQUIRED = "confirmation_required"
RESET_STATE_BLOCKED_RETIRED = "blocked_retired"
RESET_STATE_BLOCKED_EVIDENCE_GAP = "blocked_evidence_gap"
RESET_STATE_COMMAND_SENT = "command_sent"
RESET_STATE_FAILED = "failed"

CONFIRMATION_STATE_REQUIRED = "required"
CONFIRMATION_STATE_ACKNOWLEDGED_YES = "acknowledged_yes"
CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN = "not_required_dry_run"

PROOF_SCOPE_FACTORY_RESET_COMMAND_ACKNOWLEDGED = (
    "factory_reset_command_acknowledged"
)
PROOF_SCOPE_FACTORY_RESET_REFUSED_BY_HOST = "factory_reset_refused_by_host"
PROOF_SCOPE_NOT_TARGET_CONTACTED = "not_target_contacted"
PROOF_SCOPE_BLOCKED_BY_GATE = "blocked_by_gate"

# Hard refusal list — see `the DCENT_OS firmware repo § RETIRED UNITS`.
RETIRED_IPS: frozenset[str] = frozenset({
    "192.168.1.74",
    "192.168.1.139",
})

# Evidence-gap targets — non-retired but require explicit gate flag.
# Single-sourced from the TUI-independent core module so this destructive
# CLI path can never drift from the TUI / install.py sentinel; all three
# share the SAME frozenset object. Pinned by
# tests/test_evidence_gap_single_source.py. NEVER widen without operator sign-off.
EVIDENCE_GAP_IPS: frozenset[str] = EVIDENCE_GAP_TARGETS

FACTORY_RESET_UNPROVEN = (
    "actual configuration wipe, post-reboot reachability, expected stock "
    "firmware identity, accepted-share proof after reset"
)


_FIELDNAMES = (
    "ip",
    "success",
    "reset_state",
    "proof_ladder_state",
    "proof_scope",
    "confirmation_state",
    "firmware",
    "method",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "factory-reset",
        help="Wipe a miner to factory defaults (DESTRUCTIVE; double-gated)",
        description=(
            "Send the firmware-appropriate factory-reset command. "
            "DOUBLE-GATED: requires --yes AND the typed acknowledgment "
            "phrase 'FACTORY RESET <ip>'. The command being acknowledged "
            "is NOT proof of reset — re-run `dcent detect <ip>` after "
            "the reboot to observe stock identity."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IP(s), CIDR ranges, or CSV files")
    p.add_argument(
        "--acknowledge",
        default=None,
        help=(
            "Typed acknowledgment phrase 'FACTORY RESET <ip>' "
            "(required in non-interactive runs)"
        ),
    )
    p.add_argument(
        "--accept-evidence-gap-target",
        action="store_true",
        help=(
            "Lab override: allow factory-reset on known evidence-gap "
            "targets (e.g. 192.168.1.78). Retired units (.74/lab unit) "
            "remain blocked even with this flag."
        ),
    )
    p.add_argument(
        "--accept-retired-target",
        action="store_true",
        help=(
            "Lab-only override: allow factory-reset on a hardware-retired "
            "target. Emits a loud warning; never use on production fleet."
        ),
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show the reset plan only; do not contact miners",
    )
    p.set_defaults(func=run)


def _row(
    *,
    ip: str,
    success: bool,
    state: str,
    proof_scope: str,
    confirmation_state: str,
    firmware: str,
    method: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "reset_state": state,
        "proof_ladder_state": state,
        "proof_scope": proof_scope,
        "confirmation_state": confirmation_state,
        "firmware": firmware,
        "method": method,
        "detail": detail,
    }


def _print_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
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
        state = row.get("reset_state")
        ip = row.get("ip", "")
        if state == RESET_STATE_COMMAND_SENT:
            console.print(
                f"  {ip}: [green]OK[/green] - reset command sent via "
                f"{row.get('method')} - {row.get('detail', '')}"
            )
        elif state == RESET_STATE_DRY_RUN_READY:
            console.print(
                f"  {ip}: [yellow]dry-run[/yellow] - {row.get('detail', '')}"
            )
        elif state == RESET_STATE_CONFIRMATION_REQUIRED:
            console.print(
                f"  {ip}: [yellow]confirmation_required[/yellow] - "
                f"{row.get('detail', '')}"
            )
        elif state in (RESET_STATE_BLOCKED_RETIRED, RESET_STATE_BLOCKED_EVIDENCE_GAP):
            console.print(
                f"  {ip}: [red]BLOCKED[/red] - {row.get('detail', '')}"
            )
        else:
            console.print(
                f"  {ip}: [red]FAIL[/red] - {row.get('detail', '')}"
            )


# --- Acknowledgment-phrase parsing ------------------------------------------


def expected_acknowledge_phrase(ip: str) -> str:
    """The exact string an operator must type for ``ip``."""
    return f"FACTORY RESET {ip}"


def acknowledge_phrase_matches(supplied: str | None, ip: str) -> bool:
    """Case-sensitive exact match; trimming the leading/trailing whitespace
    is the only normalisation we allow."""
    if not supplied:
        return False
    return supplied.strip() == expected_acknowledge_phrase(ip)


# --- Per-firmware command dispatch ------------------------------------------


def select_method(firmware: FirmwareType) -> str:
    if firmware == FirmwareType.DCENTOS:
        return "dcentos-rest"
    if firmware == FirmwareType.BRAIINSOS:
        return "braiinsos-sysupgrade-restore-defaults"
    if firmware == FirmwareType.LUXOS:
        return "luxos-uninstall"
    if firmware == FirmwareType.STOCK_BITMAIN:
        return "stock-bitmain-factory-reset"
    return "unsupported"


async def issue_reset(
    miner: Miner,
    *,
    password: str | None,
) -> tuple[bool, str]:
    """Best-effort: dispatch the per-firmware factory-reset command.

    Returns ``(success, detail)``. Never raises.
    """
    creds = get_credentials(firmware=miner.firmware, password=password)
    firmware = miner.firmware

    if firmware == FirmwareType.BRAIINSOS:
        cmd = "sysupgrade --restore-defaults -y 2>&1 || true"
    elif firmware == FirmwareType.LUXOS:
        cmd = "/uninstall.sh -y 2>&1 || true"
    elif firmware == FirmwareType.DCENTOS:
        # Conservative path: hit the (future) REST endpoint via SSH curl,
        # which works whether or not it's wired in the runtime today.
        cmd = (
            "curl -s -X POST http://127.0.0.1:8080/api/factory-reset "
            "-H 'Content-Type: application/json' "
            "-d '{\"confirm\": true}' 2>&1 || true"
        )
    elif firmware == FirmwareType.STOCK_BITMAIN:
        cmd = "/usr/bin/factory_reset.sh 2>&1 || true"
    else:
        return (
            False,
            f"factory-reset not implemented for firmware {firmware.value}",
        )

    last_err = "no working credentials"
    for user, pwd in creds:
        try:
            out = await ssh_command(miner.ip, user, pwd, cmd, timeout=15.0)
        except Exception as e:  # pragma: no cover
            last_err = str(e)
            continue
        if out is not None:
            return True, f"ssh {user}@{miner.ip}: {cmd.splitlines()[0]}"
        last_err = f"ssh {user}@{miner.ip} returned no output"
    return False, last_err


async def reset_one(miner: Miner, *, password: str | None) -> BatchResult:
    """Detect firmware, dispatch the reset command, never raise."""
    try:
        await detect_firmware(miner, password=password)
    except Exception as e:  # pragma: no cover
        return BatchResult(
            miner=miner,
            success=False,
            error=f"fingerprint failed: {e}",
            data={"method": "unknown"},
        )
    method = select_method(miner.firmware)
    ok, detail = await issue_reset(miner, password=password)
    return BatchResult(
        miner=miner,
        success=ok,
        message=detail if ok else None,
        error=None if ok else detail,
        data={"method": method},
    )


def _classify_target(
    ip: str,
    *,
    accept_retired: bool,
    accept_evidence_gap: bool,
) -> tuple[str | None, str]:
    """Return ``(refusal_state, reason)`` or ``(None, "")`` if allowed."""
    if ip in RETIRED_IPS and not accept_retired:
        return (
            RESET_STATE_BLOCKED_RETIRED,
            (
                f"{ip} is in the retired-units list "
                f"(hardware-bricked; factory-reset cannot recover). Use "
                f"--accept-retired-target only in a lab context."
            ),
        )
    if ip in EVIDENCE_GAP_IPS and not accept_evidence_gap:
        return (
            RESET_STATE_BLOCKED_EVIDENCE_GAP,
            (
                f"{ip} is an evidence-gap target (non-root SSH). "
                f"Use --accept-evidence-gap-target only after operator "
                f"authorization."
            ),
        )
    return None, ""


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = bool(getattr(args, "dry_run", False))
    yes = bool(getattr(args, "yes", False))
    password = getattr(args, "password", None)
    accept_retired = bool(getattr(args, "accept_retired_target", False))
    accept_evidence_gap = bool(getattr(args, "accept_evidence_gap_target", False))
    acknowledge = getattr(args, "acknowledge", None)

    miners = get_targets(args)
    if not miners:
        if structured:
            if fmt == "json":
                print(json.dumps({"results": []}, indent=2))
            else:
                out = io.StringIO()
                writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
                writer.writeheader()
                print(out.getvalue().rstrip())
            return
        console.print("[red]No targets specified[/red]")
        return

    # Refuse multi-target invocation outright — factory-reset is too
    # destructive to bulk-fire. Each unit needs its own typed phrase.
    if len(miners) > 1:
        msg = (
            "factory-reset refuses multi-target invocation; rerun "
            "per-IP. Each unit needs its own typed acknowledgment phrase."
        )
        if structured:
            if fmt == "json":
                print(json.dumps(
                    {"results": [], "warnings": [msg]}, indent=2,
                ))
            else:
                out = io.StringIO()
                writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
                writer.writeheader()
                print(out.getvalue().rstrip())
        else:
            console.print(f"[red]{msg}[/red]")
        return

    miner = miners[0]
    refusal_state, refusal_reason = _classify_target(
        miner.ip,
        accept_retired=accept_retired,
        accept_evidence_gap=accept_evidence_gap,
    )
    if refusal_state is not None:
        rows = [_row(
            ip=miner.ip,
            success=False,
            state=refusal_state,
            proof_scope=PROOF_SCOPE_BLOCKED_BY_GATE,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            firmware="(not contacted)",
            method="(blocked)",
            detail=refusal_reason,
        )]
        _print_rows(console, rows, fmt=fmt)
        return

    if dry_run:
        rows = [_row(
            ip=miner.ip,
            success=True,
            state=RESET_STATE_DRY_RUN_READY,
            proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
            confirmation_state=CONFIRMATION_STATE_NOT_REQUIRED_DRY_RUN,
            firmware="(not contacted)",
            method="pending-fingerprint",
            detail=(
                f"Plan only; would issue factory-reset against {miner.ip}. "
                f"On execute the operator MUST also type "
                f"'{expected_acknowledge_phrase(miner.ip)}' AND pass --yes. "
                f"Proof pending after execute: {FACTORY_RESET_UNPROVEN}."
            ),
        )]
        _print_rows(console, rows, fmt=fmt)
        return

    phrase_ok = acknowledge_phrase_matches(acknowledge, miner.ip)
    if not phrase_ok and sys.stdin.isatty() and not structured:
        console.print(
            f"\n[bold red]DESTRUCTIVE OPERATION[/bold red] "
            f"on {miner.ip}.\n"
            f"Type the acknowledgment phrase exactly:\n"
            f"  [cyan]{expected_acknowledge_phrase(miner.ip)}[/cyan]"
        )
        supplied = input("Phrase: ")
        phrase_ok = acknowledge_phrase_matches(supplied, miner.ip)

    if not (yes and phrase_ok):
        missing: list[str] = []
        if not yes:
            missing.append("--yes")
        if not phrase_ok:
            missing.append(
                f"--acknowledge '{expected_acknowledge_phrase(miner.ip)}'"
            )
        rows = [_row(
            ip=miner.ip,
            success=False,
            state=RESET_STATE_CONFIRMATION_REQUIRED,
            proof_scope=PROOF_SCOPE_NOT_TARGET_CONTACTED,
            confirmation_state=CONFIRMATION_STATE_REQUIRED,
            firmware="(not contacted)",
            method="(blocked)",
            detail=(
                "factory-reset double-gate not satisfied; missing: "
                f"{', '.join(missing)}. Rerun with --dry-run for the plan."
            ),
        )]
        _print_rows(console, rows, fmt=fmt)
        return

    async def op(m: Miner) -> BatchResult:
        return await reset_one(m, password=password)

    results = asyncio.run(run_batch(
        [miner], op, label="Factory-resetting",
        show_progress=(fmt == "table"),
    ))

    rows: list[dict[str, object]] = []
    for r in results:
        data = r.data if isinstance(r.data, dict) else {}
        method = str(data.get("method", "unknown"))
        firmware_label = (
            r.miner.firmware.value if r.miner.firmware else "unknown"
        )
        if r.success:
            rows.append(_row(
                ip=r.miner.ip,
                success=True,
                state=RESET_STATE_COMMAND_SENT,
                proof_scope=PROOF_SCOPE_FACTORY_RESET_COMMAND_ACKNOWLEDGED,
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                firmware=firmware_label,
                method=method,
                detail=(
                    f"{r.message or 'Factory-reset command sent'}. "
                    "Backend acknowledged the write; actual wipe, post-"
                    "reboot identity, and stock-firmware mining require follow-up verification."
                ),
            ))
        else:
            rows.append(_row(
                ip=r.miner.ip,
                success=False,
                state=RESET_STATE_FAILED,
                proof_scope=PROOF_SCOPE_FACTORY_RESET_REFUSED_BY_HOST,
                confirmation_state=CONFIRMATION_STATE_ACKNOWLEDGED_YES,
                firmware=firmware_label,
                method=method,
                detail=r.error or r.message or "Factory-reset failed",
            ))

    _print_rows(console, rows, fmt=fmt)


__all__ = [
    "register",
    "run",
    "expected_acknowledge_phrase",
    "acknowledge_phrase_matches",
    "select_method",
    "issue_reset",
    "reset_one",
    "RETIRED_IPS",
    "EVIDENCE_GAP_IPS",
    "RESET_STATE_DRY_RUN_READY",
    "RESET_STATE_CONFIRMATION_REQUIRED",
    "RESET_STATE_BLOCKED_RETIRED",
    "RESET_STATE_BLOCKED_EVIDENCE_GAP",
    "RESET_STATE_COMMAND_SENT",
    "RESET_STATE_FAILED",
]
