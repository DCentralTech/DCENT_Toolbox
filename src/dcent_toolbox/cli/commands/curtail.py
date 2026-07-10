# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""curtail / sleep / wake — grid/demand-response power control.

Three sibling subcommands (each registered as a top-level verb):

* ``dcent curtail <targets>`` — drop the unit to lowest power / cut hash
  *fast* (the strongest cut-hash a vendor supports). Records the pre-curtail
  state so ``wake`` can restore it.
* ``dcent sleep <targets>`` — low-power idle (a softer curtail, intended to
  be held and later woken). Records pre-sleep state.
* ``dcent wake <targets>`` — restore the operating state recorded at
  curtail/sleep time (or the vendor "resume / normal power" op when there is
  no recorded state).

Power semantics + honesty contract
-----------------------------------
curtail/sleep are POWER-AFFECTING (they cut hash). They inherit the
destructive-write discipline used by ``fan set`` / ``pools``:

* ``--dry-run`` / ``--plan`` is implicit-default-friendly: the command never
  contacts a miner in plan mode.
* execution requires ``--yes``; JSON/CSV without ``--yes`` fails closed with a
  ``confirmation_required`` envelope and NO miner contact.
* per-target STRUCTURED outcome rows (``success`` / ``auth-denied`` /
  ``unreachable`` / ``unsupported`` / ``failed``) — never a bare bool; a
  vendor that lacks the op reports ``unsupported`` honestly.
* ``verification_state`` is always ``not_attempted``: backend ACK means the
  command was acknowledged, not that low power was verified (we do not read
  the live power draw back).

Home-unit safety: curtail/sleep REDUCE power — they never spin fans up — so
they are the safe, encouraged action on a home/space-heater unit (cut hash
before noise). This command never raises fan PWM.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console
from rich.table import Table

from dcent_toolbox.cli.common import (
    CONFIRM_CANCELLED,
    CONFIRM_NEEDS_CONFIRMATION,
    confirmation_gate,
    get_targets,
)
from dcent_toolbox.core.batch import BatchResult, run_batch
from dcent_toolbox.core.curtail import (
    CURTAIL_CONFIRMATION_REQUIRED,
    CURTAIL_DRY_RUN,
    CURTAIL_SUCCESS,
    CurtailOutcome,
    VERB_CURTAIL,
    VERB_SLEEP,
    VERB_WAKE,
    canonical_ladder_for,
    execute_curtail,
)
from dcent_toolbox.core.detector import detect_firmware


_FIELDNAMES = (
    "ip",
    "verb",
    "success",
    "status",
    "proof_ladder_state",
    "verification_state",
    "firmware",
    "op",
    "device_contact",
    "restored_from",
    "detail",
)

_VERB_DESC = {
    VERB_CURTAIL: (
        "Curtail: drop each target to lowest power / cut hash fast "
        "(grid/demand-response). Records pre-curtail state for `wake`."
    ),
    VERB_SLEEP: (
        "Sleep: put each target into low-power idle. Records pre-sleep "
        "state for `wake`."
    ),
    VERB_WAKE: (
        "Wake: restore each target's recorded pre-curtail/sleep operating "
        "state (or vendor resume/normal-power op when none is recorded)."
    ),
}

_OBSERVATION_CAVEAT = (
    "backend ACK means the power command was acknowledged; the live power "
    "draw is not read back here, and the state may revert on reboot or when "
    "vendor auto-control re-engages"
)


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register the curtail / sleep / wake verbs."""
    for verb in (VERB_CURTAIL, VERB_SLEEP, VERB_WAKE):
        p = subparsers.add_parser(
            verb,
            help=_VERB_DESC[verb].split(":", 1)[0]
            + (
                " miners (grid/demand-response cut-hash)"
                if verb != VERB_WAKE
                else " curtailed/slept miners (restore prior state)"
            ),
            description=_VERB_DESC[verb],
        )
        p.add_argument(
            "targets",
            nargs="+",
            help="Target IPs, CIDR ranges, or CSV files",
        )
        p.add_argument(
            "--dry-run",
            "--plan",
            action="store_true",
            help="Show plan only; do not contact miners",
        )
        p.set_defaults(func=_make_runner(verb))


def _make_runner(verb: str):
    def _runner(args: argparse.Namespace) -> None:
        _run_verb(args, verb)

    return _runner


# ---------------------------------------------------------------------------
# Row builders + emitters
# ---------------------------------------------------------------------------
def _row_from_outcome(outcome: CurtailOutcome, detail: str) -> dict[str, object]:
    return {
        "ip": outcome.ip,
        "verb": outcome.verb,
        "success": outcome.ok,
        "status": outcome.status,
        "proof_ladder_state": outcome.proof_ladder_state,
        "verification_state": outcome.verification_state,
        "firmware": outcome.firmware,
        "op": outcome.op,
        "device_contact": outcome.device_contact,
        "restored_from": outcome.restored_from,
        "detail": detail,
    }


def _pre_contact_row(
    *, ip: str, verb: str, status: str, detail: str
) -> dict[str, object]:
    """A fail-closed row for dry-run / confirmation-required (no contact)."""
    return {
        "ip": ip,
        "verb": verb,
        "success": False,
        "status": status,
        "proof_ladder_state": canonical_ladder_for(status),
        "verification_state": "not_attempted",
        "firmware": "",
        "op": "",
        "device_contact": False,
        "restored_from": "",
        "detail": detail,
    }


def _emit_rows(rows: list[dict[str, object]], fmt: str, console: Console) -> None:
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
    table = Table(show_header=True, title=f"{rows[0]['verb'] if rows else ''}".title())
    table.add_column("IP", width=16)
    table.add_column("Status")
    table.add_column("Firmware")
    table.add_column("Op")
    table.add_column("Detail")
    for row in rows:
        status = str(row["status"])
        if status == CURTAIL_SUCCESS:
            color = "green"
        elif status in (CURTAIL_DRY_RUN, CURTAIL_CONFIRMATION_REQUIRED):
            color = "yellow"
        else:
            color = "red"
        table.add_row(
            str(row["ip"]),
            f"[{color}]{status}[/{color}]",
            str(row["firmware"]) or "-",
            str(row["op"]) or "-",
            str(row["detail"]),
        )
    console.print(table)


def _emit_empty(fmt: str, console: Console) -> None:
    if fmt == "json":
        print(json.dumps({"results": []}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        print(out.getvalue().rstrip())
        return
    console.print("[red]No targets specified[/red]")


# ---------------------------------------------------------------------------
# Run
# ---------------------------------------------------------------------------
def _run_verb(args: argparse.Namespace, verb: str) -> None:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        _emit_empty(fmt, console)
        return

    # --- dry-run / plan: never contact a miner --------------------------
    if dry_run:
        action = "restore prior operating state on" if verb == VERB_WAKE else (
            "curtail (cut hash to lowest power) on" if verb == VERB_CURTAIL
            else "put to low-power sleep"
        )
        rows = [
            _pre_contact_row(
                ip=m.ip,
                verb=verb,
                status=CURTAIL_DRY_RUN,
                detail=(
                    f"Plan only; would {action} {m.ip} via the detected "
                    f"vendor's power op. No miner contact, no power change. "
                    f"Caveat on execute: {_OBSERVATION_CAVEAT}."
                ),
            )
            for m in miners
        ]
        _emit_rows(rows, fmt, console)
        return

    # --- confirmation gate (curtail/sleep/wake all state-changing) ------
    if verb == VERB_WAKE:
        gate_action = f"Waking {len(miners)} miner(s) (restore prior operating state)"
        gate_warning = "This resumes hashing / restores power on the target(s)."
    else:
        verb_word = "Curtailing" if verb == VERB_CURTAIL else "Sleeping"
        gate_action = (
            f"{verb_word} {len(miners)} miner(s) "
            f"(cut hash to {'lowest power' if verb == VERB_CURTAIL else 'low-power idle'})"
        )
        gate_warning = (
            "This cuts hash power on the target(s). Pools/clients lose the "
            "hashrate until you `dcent wake` them."
        )

    gate = confirmation_gate(
        args, action=gate_action, warning=gate_warning, console=console
    )
    if gate == CONFIRM_NEEDS_CONFIRMATION:
        rows = [
            _pre_contact_row(
                ip=m.ip,
                verb=verb,
                status=CURTAIL_CONFIRMATION_REQUIRED,
                detail=(
                    f"{verb} requires --yes after reviewing the dry-run plan. "
                    "No miner contact, no power change."
                ),
            )
            for m in miners
        ]
        _emit_rows(rows, fmt, console)
        return
    if gate == CONFIRM_CANCELLED:
        return

    if not structured:
        console.print(f"[bold]{gate_action}[/bold]\n")

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 10)

    async def _op(miner) -> BatchResult:
        try:
            await detect_firmware(miner, password=password)
            outcome = await execute_curtail(miner, verb)
            return BatchResult(miner=miner, success=outcome.ok, data=outcome)
        except Exception as exc:  # detection or dispatch failure
            failed = CurtailOutcome(
                ip=miner.ip,
                verb=verb,
                status="unreachable",
                firmware=(
                    miner.firmware.value
                    if hasattr(miner.firmware, "value")
                    else str(miner.firmware)
                ),
                message=str(exc),
            )
            return BatchResult(miner=miner, success=False, data=failed, error=str(exc))

    results = asyncio.run(
        run_batch(
            miners,
            _op,
            concurrency=concurrency,
            label=f"{verb.title()}ing miners",
            show_progress=(fmt == "table"),
        )
    )

    rows: list[dict[str, object]] = []
    for r in results:
        outcome = r.data if isinstance(r.data, CurtailOutcome) else None
        if outcome is None:
            outcome = CurtailOutcome(
                ip=r.miner.ip,
                verb=verb,
                status="unreachable",
                message=r.error or f"{verb} failed",
            )
        detail = outcome.message or _default_detail(outcome)
        rows.append(_row_from_outcome(outcome, detail))

    _emit_rows(rows, fmt, console)


def _default_detail(outcome: CurtailOutcome) -> str:
    if outcome.ok:
        suffix = (
            f" Restored from '{outcome.restored_from}'."
            if outcome.verb == VERB_WAKE and outcome.restored_from
            else ""
        )
        return (
            f"{outcome.verb} acknowledged via {outcome.op}.{suffix} "
            f"Caveat: {_OBSERVATION_CAVEAT}."
        )
    return f"{outcome.verb} {outcome.status}."
