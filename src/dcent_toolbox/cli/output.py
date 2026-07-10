# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Output formatters — Rich tables, JSON, and CSV."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.miner import Miner


def _join_values(values: list[str]) -> str:
    return ", ".join(values)


def _join_values_csv(values: list[str]) -> str:
    return ";".join(values)


def _board_display(miner: Miner) -> str:
    family = miner.platform.board_family or "unknown"
    target = miner.platform.board_target or "unknown"
    if family == "unknown":
        return target
    if target == "unknown" or target == family:
        return family
    return f"{family}/{target}"


def format_miners_table(miners: list[Miner], console: Console | None = None) -> None:
    """Print miners as a rich table."""
    if console is None:
        console = Console()

    table = Table(title=f"Miners ({len(miners)})")
    table.add_column("IP", style="cyan", no_wrap=True)
    table.add_column("Model")
    table.add_column("Firmware", style="green")
    table.add_column("Version")
    table.add_column("Ports")
    table.add_column("Hostname")

    for m in miners:
        ports = ", ".join(str(p) for p in m.ports_open)
        fw_style = {
            "stock": "yellow",
            "braiinsos": "green",
            "vnish": "magenta",
            "dcentos": "bold cyan",
            "bitaxe": "blue",
        }.get(m.firmware.value, "")

        table.add_row(
            m.ip,
            m.model or "?",
            f"[{fw_style}]{m.firmware.value}[/{fw_style}]" if fw_style else m.firmware.value,
            m.firmware_version or "",
            ports,
            m.hostname or "",
        )

    console.print(table)


def format_miners_json(miners: list[Miner]) -> str:
    """Format miners as JSON string."""
    return json.dumps([m.to_dict() for m in miners], indent=2)


def format_miners_csv(miners: list[Miner]) -> str:
    """Format miners as CSV string."""
    output = io.StringIO()
    fieldnames = ["ip", "make", "model", "firmware", "firmware_version", "ports_open", "hostname", "mac"]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for m in miners:
        writer.writerow({
            "ip": m.ip,
            "make": m.make.value,
            "model": m.model,
            "firmware": m.firmware.value,
            "firmware_version": m.firmware_version,
            "ports_open": ";".join(str(p) for p in m.ports_open),
            "hostname": m.hostname,
            "mac": m.mac,
        })
    return output.getvalue()


def format_detect_table(miners: list[Miner], console: Console | None = None) -> None:
    """Print detection-focused miner output with planner-grade platform facts."""
    if console is None:
        console = Console()

    table = Table(title=f"Detected Miners ({len(miners)})")
    table.add_column("IP", style="cyan", no_wrap=True)
    table.add_column("Model")
    table.add_column("Firmware", style="green")
    table.add_column("Version")
    table.add_column("Confidence")
    table.add_column("Board/Target")
    table.add_column("Transports")

    for miner in miners:
        fw_style = {
            "stock": "yellow",
            "braiinsos": "green",
            "vnish": "magenta",
            "dcentos": "bold cyan",
            "bitaxe": "blue",
        }.get(miner.firmware.value, "")
        transports = _join_values(miner.platform.transports)
        table.add_row(
            miner.ip,
            miner.model or "?",
            f"[{fw_style}]{miner.firmware.value}[/{fw_style}]" if fw_style else miner.firmware.value,
            miner.firmware_version or "",
            miner.platform.detection_confidence,
            _board_display(miner),
            transports,
        )

    console.print(table)


def format_detect_csv(miners: list[Miner]) -> str:
    """Format detect output as CSV with platform metadata."""
    output = io.StringIO()
    fieldnames = [
        "ip",
        "make",
        "model",
        "firmware",
        "firmware_version",
        "detection_confidence",
        "board_family",
        "board_target",
        "transports",
        "capabilities",
        "evidence",
        "ports_open",
        "hostname",
        "mac",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for miner in miners:
        writer.writerow({
            "ip": miner.ip,
            "make": miner.make.value,
            "model": miner.model,
            "firmware": miner.firmware.value,
            "firmware_version": miner.firmware_version,
            "detection_confidence": miner.platform.detection_confidence,
            "board_family": miner.platform.board_family,
            "board_target": miner.platform.board_target,
            "transports": _join_values_csv(miner.platform.transports),
            "capabilities": _join_values_csv(miner.platform.capabilities),
            "evidence": _join_values_csv(miner.platform.evidence),
            "ports_open": _join_values_csv([str(p) for p in miner.ports_open]),
            "hostname": miner.hostname,
            "mac": miner.mac,
        })
    return output.getvalue()


def format_pools_table(miner: Miner, pools: list, console: Console | None = None) -> None:
    """Print pool config as a rich table."""
    if console is None:
        console = Console()

    table = Table(title=f"Pools — {miner.ip}")
    table.add_column("#", justify="right", style="dim")
    table.add_column("URL", style="cyan")
    table.add_column("Worker")
    table.add_column("Password", style="dim")

    for i, pool in enumerate(pools):
        table.add_row(str(i), pool.url, pool.worker, pool.password)

    console.print(table)


def format_status_table(miner: Miner, console: Console | None = None) -> None:
    """Print miner status as a rich panel."""
    if console is None:
        console = Console()

    if not miner.status:
        console.print(f"[yellow]No status data for {miner.ip}[/yellow]")
        return

    s = miner.status
    table = Table(title=f"Status — {miner.ip} ({miner.model})")
    table.add_column("Metric", style="bold")
    table.add_column("Value", style="cyan")

    table.add_row("Hashrate", f"{s.hashrate_ghs:.2f} GH/s")
    table.add_row("Accepted", str(s.accepted))
    table.add_row("Rejected", str(s.rejected))
    table.add_row("HW Errors", str(s.hw_errors))
    table.add_row("Uptime", f"{s.uptime // 3600}h {(s.uptime % 3600) // 60}m")
    if s.power_w:
        table.add_row("Power", f"{s.power_w:.0f} W")
    if s.temps:
        table.add_row("Temps", ", ".join(f"{t:.0f}C" for t in s.temps))
    if s.fan_speeds:
        table.add_row("Fans", ", ".join(f"{f} RPM" for f in s.fan_speeds))

    console.print(table)

    # Boards
    if miner.boards:
        btable = Table(title="Hash Boards")
        btable.add_column("Board", justify="right")
        btable.add_column("Hashrate", style="cyan")
        btable.add_column("Temp")
        for b in miner.boards:
            btable.add_row(
                str(b.get("id", "?")),
                f"{b.get('hashrate_ghs', 0):.2f} GH/s",
                f"{b.get('temp', 0):.0f}C",
            )
        console.print(btable)


def output_result(
    data: Any,
    fmt: str = "table",
    console: Console | None = None,
) -> None:
    """Generic output dispatcher based on format flag."""
    if console is None:
        console = Console()

    if fmt == "json":
        if isinstance(data, list) and data and isinstance(data[0], Miner):
            console.print(format_miners_json(data))
        else:
            console.print(json.dumps(data, indent=2, default=str))
    elif fmt == "csv":
        if isinstance(data, list) and data and isinstance(data[0], Miner):
            console.print(format_miners_csv(data))
        else:
            # CSV serialisation is only defined for list[Miner]; anything else
            # would silently produce empty output, which is worse than failing fast.
            raise ValueError(
                f"csv output not supported for data type {type(data).__name__!r}; "
                "use --format json or --format table instead"
            )
    else:
        if isinstance(data, list) and data and isinstance(data[0], Miner):
            format_miners_table(data, console)
