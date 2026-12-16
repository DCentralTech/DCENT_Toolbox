# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent preflight [target]`` — check you're ready to install, in plain language.

The average-user complement to ``dcent doctor``: before any install step it
checks (1) your computer (Python, OS, SSH library), (2) your miner's model
against the generated support matrix (installable vs engine-beta vs
management-only — honest, generated, never hand-claimed), and (3) that the
miner answers on the ports an install needs. Output is PASS / FIX / WARN /
INFO rows with "what to do next" guidance — no stack traces.

Runs with no target for a local-only "is my computer ready" pass. Read-only;
never mutates anything, on your machine or the miner.

Output formats: rich table (default), ``--json`` (automation), ``--markdown``
(support bundle). Exit codes: 0 clean, 1 warning, 2 something needs fixing.
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Optional

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.install_preflight import (
    InstallPreflightReport,
    PreflightStatus,
    run_install_preflight,
)

_STATUS_STYLES = {
    PreflightStatus.PASS: ("PASS", "green"),
    PreflightStatus.FIX: ("FIX ", "red"),
    PreflightStatus.WARN: ("WARN", "yellow"),
    PreflightStatus.INFO: ("INFO", "cyan"),
}


def register(subparsers: argparse._SubParsersAction) -> None:
    """argparse register hook — wired in by ``cli/commands/__init__.py``."""
    p = subparsers.add_parser(
        "preflight",
        help=(
            "Check you are ready to install DCENT_OS: your computer, your "
            "miner's model support, and reachability (plain-language PASS/FIX)"
        ),
        description=(
            "Run BEFORE installing. Checks the local environment (Python "
            "3.9+, OS, SSH library), resolves your miner model against the "
            "generated DCENT_OS support matrix (installable / engine-beta / "
            "management-only), optionally judges the first-install route "
            "from the firmware the miner runs today, and TCP-probes the "
            "ports an install needs. Every non-PASS row says what to do "
            "next. Read-only; no device mutation. Without a target it "
            "checks only your computer."
        ),
    )
    p.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Miner IP or hostname (optional — omit for a computer-only check).",
    )
    p.add_argument(
        "--model",
        default=None,
        help=(
            'Miner model or board target to look up, e.g. "S9", "S19j Pro", '
            '"am1-s9". When omitted, only the environment + reachability '
            "checks run."
        ),
    )
    p.add_argument(
        "--origin",
        dest="origin",
        default=None,
        help=(
            "Firmware the miner runs today (stock, braiinsos, vnish, luxos, "
            "dcentos) — lets preflight explain the first-install route "
            "from that starting point."
        ),
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=2.0,
        help="Per-port TCP probe timeout in seconds (default 2).",
    )
    fmt_group = p.add_mutually_exclusive_group()
    fmt_group.add_argument(
        "--json",
        dest="pf_format",
        action="store_const",
        const="json",
        help="Emit JSON.",
    )
    fmt_group.add_argument(
        "--markdown",
        dest="pf_format",
        action="store_const",
        const="markdown",
        help="Emit Markdown.",
    )
    p.set_defaults(pf_format=None)
    p.set_defaults(func=run)


def _render_rich(report: InstallPreflightReport, console: Console) -> None:
    title = "DCENT install preflight"
    if report.target:
        title += f" — {report.target}"
    elif report.model:
        title += f" — {report.model}"
    table = Table(title=title, title_justify="left", show_lines=False)
    table.add_column("Status", style="bold", width=6)
    table.add_column("Check", style="bold")
    table.add_column("What we found / what to do next", overflow="fold")
    for check in report.checks:
        label, style = _STATUS_STYLES[check.status]
        body = check.summary
        if check.guidance:
            body += f"\n→ {check.guidance}"
        if check.next_command:
            body += f"\n  next: {check.next_command}"
        table.add_row(f"[{style}]{label}[/{style}]", check.name, body)
    console.print(table)
    counts = report.counts
    console.print(
        f"  [green]{counts['pass']} pass[/green] · "
        f"[red]{counts['fix']} fix[/red] · "
        f"[yellow]{counts['warn']} warn[/yellow] · "
        f"[cyan]{counts['info']} info[/cyan]"
    )
    if counts["fix"]:
        console.print(
            "[red]Fix the FIX rows above before installing.[/red] "
            "Nothing was changed on any device."
        )
    elif counts["warn"]:
        console.print(
            "[yellow]Warnings above — safe to explore, read them before "
            "you flash.[/yellow] Nothing was changed on any device."
        )
    else:
        console.print(
            "[green]Ready for the next step:[/green] "
            "`dcent install <ip> --image <model>` (plan first; it only "
            "writes with --yes). See docs/QUICKSTART.md for the walkthrough."
        )


def _render_markdown(report: InstallPreflightReport) -> str:
    lines = ["# dcent preflight", ""]
    if report.target:
        lines.append(f"- target: `{report.target}`")
    if report.model:
        lines.append(f"- model: `{report.model}`")
    if report.origin:
        lines.append(f"- origin firmware: `{report.origin}`")
    if report.support_tier:
        lines.append(f"- support tier: **{report.support_tier}**")
    lines += ["", "| Status | Check | Finding / next step |", "|---|---|---|"]
    for check in report.checks:
        body = check.summary.replace("|", "\\|")
        if check.guidance:
            body += " — " + check.guidance.replace("|", "\\|")
        lines.append(f"| {check.status.value.upper()} | {check.name} | {body} |")
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace) -> None:
    console = Console()
    target: Optional[str] = (getattr(args, "target", None) or "").strip() or None
    model: str = (getattr(args, "model", None) or "").strip()
    origin: str = (getattr(args, "origin", None) or "").strip()
    timeout = float(getattr(args, "timeout", 2.0) or 2.0)

    report = asyncio.run(
        run_install_preflight(
            target=target or "",
            model=model,
            origin=origin,
            timeout=timeout,
        )
    )

    fmt = getattr(args, "pf_format", None)
    if fmt is None:
        global_fmt = getattr(args, "output_format", "table")
        if global_fmt == "json":
            fmt = "json"
    if fmt == "json":
        print(report.to_json())
    elif fmt == "markdown":
        print(_render_markdown(report))
    else:
        _render_rich(report, console)
    raise SystemExit(report.exit_code)
