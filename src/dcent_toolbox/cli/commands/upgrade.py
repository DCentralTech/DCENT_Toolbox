# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""`dcent upgrade` AutoUpgrade scheduler CLI.

Four subcommands:

- `dcent upgrade schedule <pkg> --targets <ip|cidr|range>
  --window HH:MM-HH:MM [--jitter-minutes N] [--max-concurrent N]`
  — register a new upgrade job. Per-target fire times are uniform-
  random inside the window, jitter is bounded by `±N` minutes, the
  `max_concurrent` cap is honoured at run-time.

- `dcent upgrade status` — list jobs + per-target state (pending /
  in_progress / done / failed / rolled_back).

- `dcent upgrade cancel [--target <ip>] [--job-id <id>]` — cancel
  pending entries for a given target or whole job. Done/in_progress
  entries are left alone.

- `dcent upgrade run-due` — execute every pending target whose
  `fire_time_iso <= now`, capped by `max_concurrent` per job. Idempotent
  — running it twice with no time advance picks up zero extra targets
  on the second pass. Per-target execution delegates to
  [`upgrade.executor.run_upgrade_target`] which REUSES
  `core/installer.py` — never reimplements a flash path, never
  bypasses install safety gates.

Persisted at `~/.dcent/upgrade-schedule.json`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from typing import Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.install_package import InstallPackage
from dcent_toolbox.core.upgrade import (
    DEFAULT_SCHEDULE_PATH,
    ScheduleStore,
    UpgradeState,
)
from dcent_toolbox.core.upgrade.executor import run_due_targets
from dcent_toolbox.utils.targets import resolve_targets


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "upgrade",
        help="AutoUpgrade scheduler — randomized fleet upgrades inside a window",
        description=(
            "Schedule fleet-wide DCENT_OS upgrades with uniform-random "
            "fire times inside a time-of-day window, capped by "
            "max_concurrent. Reuses dcent install for the actual flash "
            "— never reimplements a flash path, never bypasses install "
            "safety gates. State persisted at "
            f"{DEFAULT_SCHEDULE_PATH}."
        ),
    )
    sub = p.add_subparsers(dest="upgrade_action", help="Upgrade action")

    # ----- schedule --------------------------------------------------
    sched = sub.add_parser(
        "schedule",
        help="Schedule a new upgrade job",
    )
    sched.add_argument("pkg", help="Path to DCENT_OS sysupgrade package")
    sched.add_argument(
        "--targets", required=True,
        help="Target list: IP, CIDR, range, CSV file, or comma-separated mix",
    )
    sched.add_argument(
        "--window", required=True,
        help='Time-of-day window "HH:MM-HH:MM" (local time)',
    )
    sched.add_argument(
        "--jitter-minutes", type=int, default=0,
        help="Per-target jitter, ±N minutes (default 0)",
    )
    sched.add_argument(
        "--max-concurrent", type=int, default=1,
        help="Max simultaneous in-flight upgrades per job (default 1)",
    )
    sched.set_defaults(func=run_schedule)

    # ----- status ----------------------------------------------------
    st = sub.add_parser("status", help="Show scheduled jobs + per-target state")
    st.set_defaults(func=run_status)

    # ----- cancel ----------------------------------------------------
    cancel = sub.add_parser(
        "cancel",
        help="Cancel a job or a single target's pending entries",
    )
    cancel.add_argument("--target", help="Cancel pending entries for this IP")
    cancel.add_argument("--job-id", help="Cancel an entire job by job_id")
    cancel.set_defaults(func=run_cancel)

    # ----- run-due ---------------------------------------------------
    runner = sub.add_parser(
        "run-due",
        help="Execute every pending target whose fire time has passed",
    )
    runner.set_defaults(func=run_run_due)

    p.set_defaults(func=lambda args: p.print_help())


# ---------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------


def _parse_window(window: str) -> tuple[str, str]:
    # Split on the LAST hyphen only — HH:MM contains no hyphen, so the
    # final hyphen is the start/end separator. A naive split("-") breaks
    # on the colon-free assumption and yields 4 parts for "09:00-17:30".
    parts = window.rsplit("-", 1)
    if len(parts) != 2:
        raise argparse.ArgumentTypeError(
            f"--window must be HH:MM-HH:MM, got {window!r}"
        )
    start, end = parts[0].strip(), parts[1].strip()
    for part in (start, end):
        if not re.fullmatch(r"\d{2}:\d{2}", part):
            raise argparse.ArgumentTypeError(
                f"--window must be HH:MM-HH:MM, got {window!r}"
            )
    return start, end


def _structured_output(args: argparse.Namespace) -> Optional[str]:
    fmt = getattr(args, "output_format", "table")
    return fmt if fmt in ("json", "csv") else None


def run_schedule(args: argparse.Namespace) -> None:
    console = Console()
    try:
        win_start, win_end = _parse_window(args.window)
    except argparse.ArgumentTypeError as e:
        console.print(f"[red]{e}[/red]")
        sys.exit(2)
    targets = [m.ip for m in resolve_targets([args.targets])]
    if not targets:
        console.print("[red]No targets resolved from --targets[/red]")
        sys.exit(2)
    store = ScheduleStore()
    try:
        job = store.add_job(
            pkg_path=args.pkg,
            targets=targets,
            window_start=win_start,
            window_end=win_end,
            jitter_minutes=args.jitter_minutes,
            max_concurrent=args.max_concurrent,
        )
    except ValueError as e:
        console.print(f"[red]{e}[/red]")
        sys.exit(2)
    fmt = _structured_output(args)
    if fmt == "json":
        print(json.dumps({
            "job_id": job.job_id,
            "pkg_path": job.pkg_path,
            "window": f"{job.window_start}-{job.window_end}",
            "jitter_minutes": job.jitter_minutes,
            "max_concurrent": job.max_concurrent,
            "targets": [t.to_dict() for t in job.targets],
        }, indent=2))
        return
    console.print(
        f"[green]Scheduled job {job.job_id}[/green]\n"
        f"  Package: {job.pkg_path}\n"
        f"  Window:  {job.window_start}-{job.window_end}\n"
        f"  Jitter:  ±{job.jitter_minutes} min\n"
        f"  Max concurrent: {job.max_concurrent}\n"
        f"  Targets:        {len(job.targets)}"
    )
    for t in job.targets:
        console.print(f"    {t.ip}: fire @ {t.fire_time_iso}")


def run_status(args: argparse.Namespace) -> None:
    console = Console()
    store = ScheduleStore()
    schedule = store.load()
    fmt = _structured_output(args)
    if fmt == "json":
        print(json.dumps(schedule.to_dict(), indent=2))
        return
    if not schedule.jobs:
        console.print("[yellow]No scheduled upgrade jobs.[/yellow]")
        return
    for job in schedule.jobs:
        console.print(
            f"\n[bold]Job {job.job_id}[/bold]  pkg={job.pkg_path}  "
            f"window={job.window_start}-{job.window_end}  "
            f"max_concurrent={job.max_concurrent}"
        )
        table = Table(show_header=True)
        table.add_column("IP", width=16)
        table.add_column("State", width=12)
        table.add_column("Fire time")
        table.add_column("Detail / Error")
        for t in job.targets:
            detail = t.error or t.detail
            table.add_row(t.ip, t.state.value, t.fire_time_iso, detail)
        console.print(table)


def run_cancel(args: argparse.Namespace) -> None:
    console = Console()
    store = ScheduleStore()
    cancelled = 0
    if args.job_id:
        ok = store.cancel_job(args.job_id)
        if not ok:
            console.print(f"[red]No job with id {args.job_id}[/red]")
            sys.exit(1)
        console.print(f"[green]Cancelled pending targets for job {args.job_id}[/green]")
        return
    if args.target:
        cancelled = store.cancel_target(args.target)
        console.print(
            f"[green]Cancelled {cancelled} pending entries for "
            f"{args.target}[/green]"
        )
        return
    console.print("[red]Specify --target <ip> or --job-id <id>[/red]")
    sys.exit(2)


def run_run_due(args: argparse.Namespace) -> None:
    console = Console()
    password = getattr(args, "password", None) or ""
    fired = asyncio.run(run_due_targets(password=password))
    fmt = _structured_output(args)
    if fmt == "json":
        print(json.dumps([
            {"job_id": j, "ip": ip, "state": s.value}
            for (j, ip, s) in fired
        ], indent=2))
        return
    if not fired:
        console.print("[yellow]No targets due to fire.[/yellow]")
        return
    table = Table(title="Upgrades fired", show_header=True)
    table.add_column("Job ID", width=36)
    table.add_column("IP", width=16)
    table.add_column("Final state")
    for j, ip, s in fired:
        table.add_row(j, ip, s.value)
    console.print(table)
