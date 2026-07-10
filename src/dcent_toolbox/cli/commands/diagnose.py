# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""diagnose command - run hardware diagnostics on miners.

Read-only hardware diagnostics over SSH: runs a set of probe commands
(temps, fans, NAND, FPGA, kernel, etc.) and reports per-check pass/fail.
Reports a per-target proof scope summarizing the multi-check outcome:

- target_observed_all_passed — every diagnostic check succeeded.
- target_observed_diagnostics_with_failures — at least one check failed.
- target_observed_no_diagnostics — target reached but no checks ran
  (SSH unavailable; the report has zero results).
- target_unreachable — exception during the run.
- not_target_contacted — `--dry-run/--plan` only.

Note: diagnostic results reflect the moment of probe; transient readings
(temps, fans, hashrate-derived fields) can change between runs.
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
from dcent_toolbox.core.detector import detect_firmware
from dcent_toolbox.core.batch import run_batch, BatchResult
from dcent_toolbox.diagnostics.hardware import run_diagnostics
from dcent_toolbox.diagnostics.health_report import (
    print_report, save_report_json, print_summary_table,
)


DIAGNOSE_STATE_DRY_RUN_READY = "dry_run_ready"
DIAGNOSE_STATE_ALL_PASSED = "all_passed"
DIAGNOSE_STATE_FAILURES_PRESENT = "failures_present"
DIAGNOSE_STATE_NO_RESULTS = "no_results"
DIAGNOSE_STATE_FAILED = "failed"

DIAGNOSE_PROOF_NOT_TARGET_CONTACTED = "not_target_contacted"
DIAGNOSE_PROOF_TARGET_OBSERVED_ALL_PASSED = "target_observed_all_passed"
DIAGNOSE_PROOF_TARGET_OBSERVED_DIAGNOSTICS_WITH_FAILURES = "target_observed_diagnostics_with_failures"
DIAGNOSE_PROOF_TARGET_OBSERVED_NO_DIAGNOSTICS = "target_observed_no_diagnostics"
DIAGNOSE_PROOF_TARGET_UNREACHABLE = "target_unreachable"

DIAGNOSE_OBSERVATION_CAVEAT = (
    "results reflect the moment of probe; transient readings (temps, fans, "
    "hashrate-derived fields) can change between runs"
)

_FIELDNAMES = (
    "ip",
    "success",
    "diagnose_state",
    "proof_ladder_state",
    "proof_scope",
    "checks_passed",
    "checks_total",
    "model",
    "firmware",
    "detail",
)


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "diagnose",
        help="Run hardware diagnostics via SSH",
        description=(
            "Read-only hardware diagnostics. Reports a per-target proof "
            "scope: target_observed_all_passed, "
            "target_observed_diagnostics_with_failures, "
            "target_observed_no_diagnostics (SSH unavailable; zero checks "
            "ran), target_unreachable, or not_target_contacted (--dry-run). "
            "Results reflect the moment of probe — transient readings can "
            "change between runs."
        ),
    )
    p.add_argument("targets", nargs="+", help="Target IPs, CIDR ranges, or CSV files")
    p.add_argument(
        "--report", "-r", default=None,
        help="Save report to JSON file",
    )
    p.add_argument(
        "--dry-run", "--plan",
        action="store_true",
        help="Show diagnose plan only; do not contact miners",
    )
    p.set_defaults(func=run)


def _diagnose_state_from_report(report) -> str:
    if report is None:
        return DIAGNOSE_STATE_FAILED
    total = len(report.results)
    if total == 0:
        return DIAGNOSE_STATE_NO_RESULTS
    passed = sum(1 for r in report.results if r.success)
    if passed == total:
        return DIAGNOSE_STATE_ALL_PASSED
    return DIAGNOSE_STATE_FAILURES_PRESENT


def _proof_scope_from_report(report) -> str:
    if report is None:
        return DIAGNOSE_PROOF_TARGET_UNREACHABLE
    total = len(report.results)
    if total == 0:
        return DIAGNOSE_PROOF_TARGET_OBSERVED_NO_DIAGNOSTICS
    passed = sum(1 for r in report.results if r.success)
    if passed == total:
        return DIAGNOSE_PROOF_TARGET_OBSERVED_ALL_PASSED
    return DIAGNOSE_PROOF_TARGET_OBSERVED_DIAGNOSTICS_WITH_FAILURES


def _diagnose_row(
    *,
    ip: str,
    success: bool,
    diagnose_state: str,
    proof_scope: str,
    checks_passed: int,
    checks_total: int,
    model: str,
    firmware: str,
    detail: str,
) -> dict[str, object]:
    return {
        "ip": ip,
        "success": success,
        "diagnose_state": diagnose_state,
        "proof_ladder_state": diagnose_state,
        "proof_scope": proof_scope,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "model": model,
        "firmware": firmware,
        "detail": detail,
    }


def _print_diagnose_rows(
    console: Console,
    results: list[BatchResult],
    rows: list[dict[str, object]],
    *,
    fmt: str,
) -> None:
    if fmt == "json":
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
    reports_with_data = [r.data for r in results if r.data is not None]
    if len(reports_with_data) == 1:
        print_report(reports_with_data[0], console)
    elif len(reports_with_data) > 1:
        for report in reports_with_data:
            print_report(report, console)
            console.print()
        print_summary_table(reports_with_data, console)
    for r, row in zip(results, rows):
        if row["diagnose_state"] == DIAGNOSE_STATE_FAILED:
            console.print(f"  [red]{r.miner.ip}: {row['detail']}[/red]")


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
        rows = [
            _diagnose_row(
                ip=miner.ip,
                success=True,
                diagnose_state=DIAGNOSE_STATE_DRY_RUN_READY,
                proof_scope=DIAGNOSE_PROOF_NOT_TARGET_CONTACTED,
                checks_passed=0,
                checks_total=0,
                model="",
                firmware="",
                detail=(
                    "Plan only; would detect firmware and run the documented "
                    "diagnostic command set over SSH. No miner contact, no "
                    f"SSH commands. Caveat on execute: {DIAGNOSE_OBSERVATION_CAVEAT}."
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
            console.print(f"  {row['ip']}: [yellow]{row['diagnose_state']}[/yellow] - {row['detail']}")
        return

    password = getattr(args, "password", None)
    concurrency = getattr(args, "concurrency", 5)

    async def diagnose_op(miner):
        try:
            await detect_firmware(miner, password=password)
            report = await run_diagnostics(miner, password=password)
            return BatchResult(miner=miner, success=report.passed, data=report)
        except Exception as e:
            return BatchResult(miner=miner, success=False, error=str(e))

    results = asyncio.run(run_batch(
        miners, diagnose_op, concurrency=concurrency, label="Diagnosing",
        show_progress=(fmt == "table"),
    ))

    rows = []
    for r in results:
        report = r.data
        diagnose_state = _diagnose_state_from_report(report)
        proof_scope = _proof_scope_from_report(report)
        if report is None:
            rows.append(_diagnose_row(
                ip=r.miner.ip,
                success=False,
                diagnose_state=diagnose_state,
                proof_scope=proof_scope,
                checks_passed=0,
                checks_total=0,
                model="",
                firmware="",
                detail=r.error or "Diagnose failed",
            ))
            continue
        passed = sum(1 for c in report.results if c.success)
        total = len(report.results)
        if total == 0:
            detail = (
                "Target reachable but no diagnostic checks ran (SSH unavailable). "
                f"Caveat: {DIAGNOSE_OBSERVATION_CAVEAT}."
            )
        elif passed == total:
            detail = (
                f"All {total} diagnostic checks passed. "
                f"Caveat: {DIAGNOSE_OBSERVATION_CAVEAT}."
            )
        else:
            detail = (
                f"{passed}/{total} diagnostic checks passed; "
                f"{total - passed} failed. "
                f"Caveat: {DIAGNOSE_OBSERVATION_CAVEAT}."
            )
        rows.append(_diagnose_row(
            ip=r.miner.ip,
            success=(diagnose_state == DIAGNOSE_STATE_ALL_PASSED),
            diagnose_state=diagnose_state,
            proof_scope=proof_scope,
            checks_passed=passed,
            checks_total=total,
            model=r.miner.model or "",
            firmware=r.miner.firmware.value if r.miner.firmware else "",
            detail=detail,
        ))

    _print_diagnose_rows(console, results, rows, fmt=fmt)

    # Save report if requested (table mode only — structured modes already
    # carry the full per-check report under each row's `report` field)
    reports_with_data = [r.data for r in results if r.data is not None]
    if args.report and reports_with_data and fmt == "table":
        if len(reports_with_data) == 1:
            save_report_json(reports_with_data[0], args.report)
        else:
            path = Path(args.report)
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "w") as f:
                json.dump([r.to_dict() for r in reports_with_data], f, indent=2)
        console.print(f"\n[dim]Report saved to {args.report}[/dim]")
