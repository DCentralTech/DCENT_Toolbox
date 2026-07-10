# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""monitor command — serial log viewer with colorized output."""

from __future__ import annotations

import argparse
import re
import sys
import time
from datetime import datetime

from rich.console import Console


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("monitor", help="Serial log viewer (ESP32 / ASIC debug)")
    p.add_argument("port", help="Serial port (e.g., COM3, /dev/ttyUSB0)")
    p.add_argument(
        "--baud", "-b", type=int, default=115200,
        help="Baud rate (default: 115200)",
    )
    p.add_argument(
        "--filter", "-f", dest="filter_pattern",
        help="Regex pattern to highlight/filter lines",
    )
    p.add_argument(
        "--timestamp", "-T", action="store_true",
        help="Prepend timestamp to each line",
    )
    p.set_defaults(func=run)


LOG_LEVEL_STYLES = {
    "ERROR": "bold red",
    "FATAL": "bold red",
    "PANIC": "bold red",
    "WARN": "yellow",
    "WARNING": "yellow",
    "INFO": "green",
    "DEBUG": "dim",
    "TRACE": "dim italic",
}

LOG_LEVEL_RE = re.compile(
    r"\b(ERROR|FATAL|PANIC|WARN(?:ING)?|INFO|DEBUG|TRACE)\b", re.IGNORECASE
)


def _colorize_line(line: str) -> str:
    match = LOG_LEVEL_RE.search(line)
    if match:
        level = match.group(1).upper()
        if level == "WARNING":
            level = "WARN"
        style = LOG_LEVEL_STYLES.get(level, "")
        if style:
            return f"[{style}]{line}[/{style}]"
    return line


def run(args: argparse.Namespace) -> None:
    console = Console(highlight=False)

    try:
        import serial
    except ImportError:
        console.print(
            "[red]pyserial is required for serial monitoring.[/red]\n"
            "Install it from the source checkout with: [bold]pip install -e \".[esp]\"[/bold]"
        )
        sys.exit(1)

    filter_re = None
    if args.filter_pattern:
        try:
            filter_re = re.compile(args.filter_pattern, re.IGNORECASE)
        except re.error as e:
            console.print(f"[red]Invalid filter regex: {e}[/red]")
            sys.exit(1)

    console.print(f"[bold cyan]Serial Monitor[/bold cyan] — {args.port} @ {args.baud} baud")
    if filter_re:
        console.print(f"[dim]Filter: {args.filter_pattern}[/dim]")
    console.print("[dim]Press Ctrl+C to exit[/dim]\n")

    try:
        ser = serial.Serial(args.port, args.baud, timeout=0.1)
    except serial.SerialException as e:
        console.print(f"[red]Failed to open {args.port}: {e}[/red]")
        sys.exit(1)

    lines_received = 0
    lines_matched = 0
    start_time = time.monotonic()

    try:
        while True:
            try:
                raw = ser.readline()
            except serial.SerialException as e:
                console.print(f"\n[red]Serial error: {e}[/red]")
                break

            if not raw:
                continue

            try:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
            except (UnicodeDecodeError, AttributeError):
                # Fallback: raw isn't bytes or decode failed despite errors='replace'
                # (shouldn't happen with pyserial, but avoids a silent crash).
                line = raw.hex()

            if not line:
                continue

            lines_received += 1

            if filter_re:
                if not filter_re.search(line):
                    continue
                lines_matched += 1

            prefix = ""
            if args.timestamp:
                prefix = f"[dim]{datetime.now().strftime('%H:%M:%S.%f')[:-3]}[/dim] "

            colored = _colorize_line(line)
            console.print(f"{prefix}{colored}")

    except KeyboardInterrupt:
        pass
    finally:
        ser.close()
        elapsed = time.monotonic() - start_time
        minutes, seconds = divmod(int(elapsed), 60)
        hours, minutes = divmod(minutes, 60)

        console.print()
        console.print("[bold cyan]Session Summary[/bold cyan]")
        console.print(f"  Lines received: {lines_received}")
        if filter_re:
            console.print(f"  Lines matched:  {lines_matched}")
        if hours:
            console.print(f"  Duration:       {hours}h {minutes}m {seconds}s")
        elif minutes:
            console.print(f"  Duration:       {minutes}m {seconds}s")
        else:
            console.print(f"  Duration:       {seconds}s")
