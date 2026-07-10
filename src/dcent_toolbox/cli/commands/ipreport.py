# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""ipreport command — catch the control board's IP Report button.

`dcent ipreport [--duration 60]` listens for the UDP broadcast a miner's
control board sends when its physical **IP Report** button is pressed, and
prints the unit's IP (and MAC when present). This is the headless
equivalent of the vendor "IP Reporter" desktop tools — the fastest way to
find a freshly-racked miner whose address you don't know, with no network
scan.

By default it binds the Bitmain/DCENT_OS ports (14235 + 14237). Pass
``--vendors`` (a comma-separated list of vendor names and/or raw port
numbers) or ``--all`` to also catch IceRiver, WhatsMiner, Goldshell,
Sealminer, Elphapex, Auradine, iPollo, and HiveGPU broadcasts.

Listen-only: this command never sends a packet to a miner. The datagram's
source address is the miner's IP, so the result is authoritative.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json

from rich.console import Console

from dcent_toolbox.core.ip_reporter import (
    IP_REPORT_PORT,
    VENDOR_PORTS,
    IpReport,
    listen_for_ip_reports,
    resolve_vendor_ports,
)

_FIELDNAMES = ("ip", "mac", "model", "firmware", "vendor", "source", "received_at")


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "ipreport",
        help="Listen for a miner's IP Report button (UDP, multi-vendor)",
        description=(
            "Listen for the UDP broadcast a miner's control board sends "
            "when its physical IP Report button is pressed, and print the "
            "unit's IP + MAC. Headless equivalent of the vendor 'IP "
            "Reporter' tools. Defaults to Bitmain/DCENT_OS (14235 + "
            "14237); use --vendors or --all for IceRiver / WhatsMiner / "
            "Goldshell / Sealminer / Elphapex / Auradine / iPollo / "
            "HiveGPU. Listen-only — never contacts a miner. Press the "
            "button on the miner now, then watch here."
        ),
    )
    p.add_argument(
        "--duration", type=float, default=60.0,
        help="How long to listen, in seconds (default: 60)",
    )
    p.add_argument(
        "--port", type=int, default=None,
        help=(
            "Single UDP port to listen on (default: Bitmain/DCENT_OS "
            f"{IP_REPORT_PORT} + 14237). Overridden by --vendors/--all."
        ),
    )
    p.add_argument(
        "--vendors", type=str, default=None,
        metavar="LIST",
        help=(
            "Comma-separated vendor names and/or raw port numbers to bind "
            "(e.g. 'whatsminer,goldshell,18650'). Known vendors: "
            + ", ".join(sorted(set(VENDOR_PORTS)))
        ),
    )
    p.add_argument(
        "--all", dest="all_vendors", action="store_true",
        help="Bind every known vendor IP-report port.",
    )
    p.add_argument(
        "--once", action="store_true",
        help="Stop after the first report instead of waiting the full duration",
    )
    p.set_defaults(func=run)


def _row(report: IpReport) -> dict[str, object]:
    return {
        "ip": report.ip,
        "mac": report.mac or "",
        "model": report.model or "",
        "firmware": report.firmware or "",
        "vendor": report.vendor or report.source,
        "source": report.source,
        "received_at": report.received_at,
    }


def _fmt_unit(row: dict[str, object]) -> str:
    extra = []
    if row.get("vendor"):
        extra.append(str(row["vendor"]))
    if row.get("model"):
        extra.append(str(row["model"]))
    if row.get("firmware"):
        extra.append(str(row["firmware"]))
    if row.get("mac"):
        extra.append(f"mac={row['mac']}")
    tail = ("  " + " · ".join(extra)) if extra else ""
    return f"[bold cyan]{row['ip']}[/bold cyan]{tail}"


def _print_rows(console: Console, rows: list[dict[str, object]], *, fmt: str) -> None:
    if fmt == "json":
        print(json.dumps({"reports": rows}, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)
        print(out.getvalue().rstrip())
        return
    if not rows:
        console.print(
            "[yellow]No IP-report broadcasts received.[/yellow] "
            "Did you press the IP Report button on the control board?"
        )
        return
    console.print(f"[green]Caught {len(rows)} unit(s):[/green]")
    for row in rows:
        console.print("  " + _fmt_unit(row))


def run(args: argparse.Namespace) -> None:
    console = Console()
    fmt = getattr(args, "output_format", "table")
    structured = fmt in ("json", "csv")
    duration = max(0.0, float(getattr(args, "duration", 60.0)))
    once = bool(getattr(args, "once", False))

    # Resolve the vendor selection to a concrete tuple of UDP ports. --all
    # wins, then --vendors, then an explicit --port, else Bitmain + DCENT.
    try:
        ports = resolve_vendor_ports(
            getattr(args, "vendors", None),
            all_vendors=bool(getattr(args, "all_vendors", False)),
            port=getattr(args, "port", None),
        )
    except ValueError as e:
        if structured:
            if fmt == "json":
                print(json.dumps({"reports": [], "error": str(e)}, indent=2))
        else:
            console.print(f"[red]{e}[/red]")
        return

    ports_label = ", ".join(str(p) for p in ports)

    if not structured:
        console.print(
            f"[bold]Listening on UDP {ports_label} for IP-report broadcasts "
            f"({duration:.0f}s)…[/bold]\n"
            "Press the [bold]IP Report[/bold] button on the miner's control "
            "board now. Ctrl+C to stop early."
        )

    # In --once mode we still cap the wait at `duration`; the listener
    # returns as soon as it has a report when we poll it ourselves.
    found: list[IpReport] = []

    def _on_report(report: IpReport) -> None:
        found.append(report)
        if not structured:
            console.print("  " + _fmt_unit(_row(report)) + "  ← IP report")

    async def _listen() -> list[IpReport]:
        if once:
            # Poll in short slices so we can stop right after the first hit.
            deadline = asyncio.get_running_loop().time() + duration
            collected: list[IpReport] = []

            def _sink(report: IpReport) -> None:
                _on_report(report)
                collected.append(report)

            while asyncio.get_running_loop().time() < deadline and not collected:
                slice_s = min(2.0, deadline - asyncio.get_running_loop().time())
                if slice_s <= 0:
                    break
                await listen_for_ip_reports(
                    slice_s, ports=ports, on_report=_sink
                )
            return collected
        return await listen_for_ip_reports(
            duration, ports=ports, on_report=_on_report
        )

    try:
        reports = asyncio.run(_listen())
    except KeyboardInterrupt:
        reports = found
    except OSError as e:
        msg = f"Could not listen on UDP {ports_label}: {e}"
        if structured:
            print(json.dumps({"reports": [], "error": msg}, indent=2)
                  if fmt == "json" else "")
        else:
            console.print(f"[red]{msg}[/red]")
        return

    rows = [_row(r) for r in reports]
    _print_rows(console, rows, fmt=fmt)


__all__ = ["register", "run"]
