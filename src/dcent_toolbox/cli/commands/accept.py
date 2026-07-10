# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""accept command — one PASS/FAIL acceptance verdict per target.

Read-only "connect → run → PASS/FAIL" gate. For each target it detects the
firmware, reads live telemetry through the vendor backend, and folds it into a
single verdict via :mod:`dcent_toolbox.core.acceptance` (which the TUI, serve
and recover paths share). Never writes, never reboots — a health gate you can
put in a script:

    dcent accept 10.0.0.5 && echo "deploy"     # exit 0 only if it passes

Exit contract:
- 0 — every reached target passed (PASS or WARN; WARN is a caution, not a block)
- 2 — at least one reached target FAILED the gate
- 1 — no target could be reached, or no targets resolved

The live-telemetry dimension (hashing / thermals / cooling / shares) is always
collected. Deeper artifacts (hardware health score, anomaly scan, mining proof)
are composed automatically when present; this command does not yet SSH-collect
them (that is a separate, heavier read).
"""

# proof-ladder-positive-test: skip — accept is a strictly READ-ONLY health gate.
# The only `success=True` here is the batch-orchestrator's "collection op did not
# raise" flag (identical to the read-only info/detect/scan commands); the actual
# operator-facing outcome is the PASS/WARN/FAIL acceptance verdict, not a
# proof-ladder write envelope (which exists to stop over-claiming on write ops).

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.backends import get_backend
from dcent_toolbox.cli.common import get_targets
from dcent_toolbox.core.acceptance import (
    AcceptanceInputs,
    AcceptanceStatus,
    run_acceptance,
)
from dcent_toolbox.core.batch import BatchResult, run_batch
from dcent_toolbox.core.detector import detect_firmware

_VERDICT_STYLE = {
    "pass": "bold green",
    "warn": "yellow",
    "fail": "bold red",
    "skip": "dim",
    "unknown": "dim",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "accept",
        help="Run a PASS/FAIL acceptance gate on a miner",
        description=(
            "Read-only acceptance gate: detect firmware, read live telemetry, "
            "and fold it into one PASS/FAIL verdict. Exit 0 = all reached "
            "targets passed, 2 = a target failed, 1 = none reachable."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show the acceptance plan only; do not contact miners",
    )
    p.set_defaults(func=run)


def _collect_inputs(miner) -> AcceptanceInputs:
    """Build the (live-telemetry) acceptance inputs from a probed miner."""
    platform = getattr(miner, "platform", None)
    board_family = getattr(platform, "board_family", "") if platform else ""
    board_target = getattr(platform, "board_target", "") if platform else ""
    firmware = miner.firmware.value if getattr(miner, "firmware", None) else ""
    return AcceptanceInputs(
        target=miner.ip,
        board_family=board_family,
        board_target=board_target,
        firmware=firmware,
        miner_status=getattr(miner, "status", None),
    )


def _render_table(console: Console, reports: list) -> None:
    for report in reports:
        style = _VERDICT_STYLE.get(report.verdict.value, "white")
        console.print(
            f"\n[{style}]{report.target}: {report.verdict.value.upper()}[/{style}] "
            f"([dim]{report.profile}[/dim])"
        )
        for check in report.checks:
            cstyle = _VERDICT_STYLE.get(check.status.value, "white")
            console.print(
                f"  [{cstyle}]{check.status.value:<5}[/{cstyle}] "
                f"{check.title}: {check.detail}"
            )


def _csv_rows(reports: list) -> list:
    rows = []
    for report in reports:
        for check in report.checks:
            rows.append({
                "target": report.target,
                "verdict": report.verdict.value,
                "profile": report.profile,
                "check": check.id,
                "check_status": check.status.value,
                "detail": check.detail,
            })
    return rows


_CSV_FIELDS = ("target", "verdict", "profile", "check", "check_status", "detail")


def run(args: argparse.Namespace) -> int:
    console = Console()
    miners = get_targets(args)
    fmt = getattr(args, "output_format", "table")
    dry_run = getattr(args, "dry_run", False)

    if not miners:
        if fmt == "json":
            print(json.dumps({"results": []}, indent=2))
        elif fmt == "csv":
            out = io.StringIO()
            csv.DictWriter(out, fieldnames=_CSV_FIELDS).writeheader()
            print(out.getvalue().rstrip())
        else:
            console.print("[red]No targets specified[/red]")
        return 1

    if dry_run:
        plan = [
            {"target": m.ip, "state": "dry_run_ready",
             "detail": "Would detect firmware, read live telemetry, and grade a "
                       "PASS/FAIL acceptance verdict. No miner contact."}
            for m in miners
        ]
        if fmt == "json":
            print(json.dumps({"results": plan}, indent=2))
        elif fmt == "csv":
            out = io.StringIO()
            w = csv.DictWriter(out, fieldnames=("target", "state", "detail"))
            w.writeheader()
            w.writerows(plan)
            print(out.getvalue().rstrip())
        else:
            for row in plan:
                console.print(f"  {row['target']}: [yellow]{row['state']}[/yellow] - {row['detail']}")
        return 0

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 10)

    async def accept_op(miner):
        await detect_firmware(miner, password=password)
        try:
            backend = get_backend(miner)
            miner.status = await backend.get_status(miner)
        except Exception as e:  # noqa: BLE001 — one bad target must not abort the batch
            return BatchResult(miner=miner, success=False, error=str(e))
        return BatchResult(miner=miner, success=True)

    results = asyncio.run(run_batch(
        miners, accept_op, concurrency=concurrency, label="Acceptance",
        show_progress=(fmt == "table"),
    ))

    reports = []
    unreachable = []
    for r in results:
        status = getattr(r.miner, "status", None)
        # A backend that swallowed a connection failure hands back an all-zero
        # MinerStatus; treat "no signal at all + firmware unknown" as unreachable
        # rather than grading a phantom device.
        from dcent_toolbox.core.miner import FirmwareType

        reachable = r.success and (
            getattr(r.miner, "firmware", None) not in (None, FirmwareType.UNKNOWN)
            or getattr(r.miner, "ports_open", None)
        )
        if not reachable:
            unreachable.append(r.miner.ip)
            continue
        reports.append(run_acceptance(_collect_inputs(r.miner)))

    if fmt == "json":
        print(json.dumps({
            "results": [rep.to_dict() for rep in reports],
            "unreachable": unreachable,
        }, indent=2))
    elif fmt == "csv":
        out = io.StringIO()
        w = csv.DictWriter(out, fieldnames=_CSV_FIELDS)
        w.writeheader()
        w.writerows(_csv_rows(reports))
        # Surface unreachable targets in CSV too (parity with json/table) so a
        # requested-vs-reported diff is possible from the CSV alone.
        for ip in unreachable:
            w.writerow({
                "target": ip, "verdict": "unreachable", "profile": "",
                "check": "reachable", "check_status": "unreachable",
                "detail": "no telemetry could be collected",
            })
        print(out.getvalue().rstrip())
    else:
        _render_table(console, reports)
        for ip in unreachable:
            console.print(f"  [red]{ip}: unreachable — no telemetry collected[/red]")

    if not reports:
        return 1  # nothing reachable
    if any(rep.verdict is AcceptanceStatus.FAIL for rep in reports):
        return 2  # at least one reached target failed the gate
    return 0
