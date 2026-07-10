# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""stats command - live terminal dashboard for BitAxe/DCENT_axe miners.

Two modes:
- One-shot (default) — single read, structured output supported.
- `--live` — continuously refreshing dashboard, INTERACTIVE; not
  suitable for JSON / CSV (output streams indefinitely until Ctrl+C).

One-shot proof states:
- target_observed_stats — backend returned info; metrics extracted.
- target_unreachable — HTTP fetch failed.

The live mode preserves its existing Rich `Live` UI and is unchanged.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import io
import json
import time
from collections import deque
from typing import Any

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from dcent_toolbox.transport.http import http_get_json


STATS_STATE_TARGET_OBSERVED = "stats_observed"
STATS_STATE_TARGET_UNREACHABLE = "target_unreachable"

STATS_PROOF_TARGET_OBSERVED = "target_observed"
STATS_PROOF_TARGET_UNREACHABLE = "target_unreachable"

STATS_OBSERVATION_CAVEAT = (
    "stats reflect the moment of read; hashrate, temps, fans, and pool "
    "stats are stateful and may differ on next read"
)

_STATS_FIELDNAMES = (
    "ip",
    "success",
    "stats_state",
    "proof_ladder_state",
    "proof_scope",
    "hashrate_mhs",
    "hashrate_ghs",
    "temp_c",
    "vr_temp_c",
    "shares_accepted",
    "shares_rejected",
    "accept_rate_pct",
    "best_diff",
    "power_w",
    "efficiency_jth",
    "fan_rpm",
    "fan_pct",
    "frequency_mhz",
    "voltage_mv",
    "asic_model",
    "firmware_version",
    "hostname",
    "pool_url",
    "pool_worker",
    "uptime_seconds",
    "sats_per_day",
    "network_hashrate_ehs",
    "detail",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

SPARKLINE_CHARS = "▁▂▃▄▅▆▇█"


def _sparkline(values: list[float], width: int = 60) -> str:
    """Build a Unicode sparkline string from a list of values."""
    if not values:
        return ""
    recent = values[-width:]
    lo = min(recent)
    hi = max(recent)
    span = hi - lo if hi != lo else 1.0
    return "".join(
        SPARKLINE_CHARS[min(int((v - lo) / span * (len(SPARKLINE_CHARS) - 1)), len(SPARKLINE_CHARS) - 1)]
        for v in recent
    )


def _human_diff(diff: float) -> str:
    """Format a difficulty value with a human-readable suffix."""
    if diff >= 1e12:
        return f"{diff / 1e12:.2f} T"
    if diff >= 1e9:
        return f"{diff / 1e9:.2f} G"
    if diff >= 1e6:
        return f"{diff / 1e6:.2f} M"
    if diff >= 1e3:
        return f"{diff / 1e3:.2f} k"
    return f"{diff:.0f}"


def _human_uptime(seconds: int) -> str:
    """Format seconds into a human-readable uptime string."""
    if seconds < 60:
        return f"{seconds}s"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m {seconds % 60}s"
    hours = minutes // 60
    remaining_min = minutes % 60
    if hours < 24:
        return f"{hours}h {remaining_min}m"
    days = hours // 24
    remaining_hr = hours % 24
    return f"{days}d {remaining_hr}h {remaining_min}m"


def _temp_color(temp: float) -> str:
    """Return a Rich color name based on temperature."""
    if temp < 55:
        return "green"
    if temp < 65:
        return "yellow"
    return "red"


def _estimate_sats_per_day(hashrate_ghs: float, network_hashrate_ehs: float = 0.0) -> float:
    """Estimate daily sats earned from hashrate.

    Args:
        hashrate_ghs: Miner hashrate in GH/s.
        network_hashrate_ehs: Network hashrate in EH/s.  If 0, uses a
            conservative overestimate fallback (update each major release).

    Returns:
        Estimated satoshis per day.
    """
    if hashrate_ghs <= 0:
        return 0.0
    if network_hashrate_ehs <= 0:
        network_hashrate_ehs = 1000.0  # fallback; biases low — update each major release

    # Convert to same unit (TH/s)
    miner_ths = hashrate_ghs / 1000.0
    network_ths = network_hashrate_ehs * 1e6  # EH → TH

    # 6.25 BTC block reward (halved in 2024), 144 blocks/day
    # Using 3.125 BTC post-2024 halving
    btc_per_day = (miner_ths / network_ths) * 3.125 * 144
    return btc_per_day * 1e8  # satoshis


async def _fetch_network_hashrate() -> float:
    """Fetch current network hashrate from mempool.space (EH/s)."""
    try:
        data = await http_get_json(
            "https://mempool.space/api/v1/mining/hashrate/1d",
            timeout=5.0,
        )
        if data and "currentHashrate" in data:
            return float(data["currentHashrate"]) / 1e18  # H/s → EH/s
        return 0.0
    except Exception:
        return 0.0


# ---------------------------------------------------------------------------
# Data fetching
# ---------------------------------------------------------------------------

async def _fetch_bitaxe_data(ip: str) -> dict[str, Any] | None:
    """Fetch combined system info + config from a BitAxe."""
    info = await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)
    if info is None:
        return None

    # Also fetch config for pool info
    config = await http_get_json(f"http://{ip}/api/system", timeout=3.0)
    if config:
        info["_pool_url"] = config.get("stratumURL", "")
        info["_pool_port"] = config.get("stratumPort", "")
        info["_pool_worker"] = config.get("stratumUser", "")
    return info


# ---------------------------------------------------------------------------
# Rich rendering — one-shot mode
# ---------------------------------------------------------------------------

def _render_oneshot(data: dict[str, Any], ip: str) -> Table:
    """Render a one-shot stats table."""
    table = Table(
        title=f"[bold cyan]BitAxe Stats[/bold cyan] — {ip}",
        show_header=False,
        padding=(0, 2),
        expand=True,
    )
    table.add_column("Field", style="bold", width=20)
    table.add_column("Value")

    # Hashrate
    hr_mhs = float(data.get("hashRate", 0))
    hr_ghs = hr_mhs / 1000.0
    if hr_ghs >= 1.0:
        table.add_row("Hashrate", f"[bold green]{hr_ghs:.2f} GH/s[/bold green]  ({hr_mhs:.0f} MH/s)")
    else:
        table.add_row("Hashrate", f"[bold green]{hr_mhs:.1f} MH/s[/bold green]")

    # Temperature
    temp = float(data.get("temp", 0))
    vr_temp = float(data.get("vrTemp", 0))
    tc = _temp_color(temp)
    temp_str = f"[{tc}]{temp:.1f}C[/{tc}]"
    if vr_temp > 0:
        vrc = _temp_color(vr_temp)
        temp_str += f"  VR: [{vrc}]{vr_temp:.1f}C[/{vrc}]"
    table.add_row("Temperature", temp_str)

    # Shares
    accepted = int(data.get("sharesAccepted", 0))
    rejected = int(data.get("sharesRejected", 0))
    total = accepted + rejected
    rate = (accepted / total * 100) if total > 0 else 0.0
    table.add_row("Shares", f"[green]{accepted}[/green] accepted  [red]{rejected}[/red] rejected  ({rate:.1f}%)")

    # Best difficulty
    best_diff = float(data.get("bestDiff", data.get("bestSessionDiff", 0)))
    best_ever = data.get("bestEver", "")
    diff_str = _human_diff(best_diff)
    if best_ever:
        diff_str += f"  (best ever: {best_ever})"
    table.add_row("Best Difficulty", diff_str)

    # Power & efficiency
    power = float(data.get("power", 0))
    eff = (power / hr_ghs * 1000) if hr_ghs > 0 else 0.0  # J/TH
    table.add_row("Power", f"{power:.1f} W  ({eff:.1f} J/TH)")

    # Uptime
    uptime_s = int(data.get("uptimeSeconds", 0))
    table.add_row("Uptime", _human_uptime(uptime_s))

    # Fan
    fan_rpm = int(data.get("fanrpm", data.get("fanSpeed", 0)))
    fan_pct = int(data.get("fanspeed", 0))
    fan_str = f"{fan_rpm} RPM"
    if fan_pct > 0:
        fan_str += f"  ({fan_pct}%)"
    table.add_row("Fan", fan_str)

    # Frequency & voltage
    freq = float(data.get("frequency", 0))
    voltage = float(data.get("voltage", data.get("coreVoltageActual", 0)))
    core_v = float(data.get("coreVoltageActual", 0))
    fv_str = f"{freq:.0f} MHz"
    if voltage > 0:
        fv_str += f"  {voltage:.0f} mV"
    if core_v > 0 and core_v != voltage:
        fv_str += f"  (actual: {core_v:.0f} mV)"
    table.add_row("Frequency / Voltage", fv_str)

    # ASIC model
    asic_model = data.get("ASICModel", "")
    board_version = data.get("boardVersion", "")
    if asic_model:
        model_str = asic_model
        if board_version:
            model_str += f"  ({board_version})"
        table.add_row("ASIC", model_str)

    # Firmware
    fw_version = data.get("version", "")
    hostname = data.get("hostname", "")
    if fw_version:
        fw_str = fw_version
        if hostname:
            fw_str += f"  ({hostname})"
        table.add_row("Firmware", fw_str)

    # Pool
    pool_url = data.get("_pool_url", "")
    pool_port = data.get("_pool_port", "")
    pool_worker = data.get("_pool_worker", "")
    if pool_url:
        pool_str = f"{pool_url}:{pool_port}" if pool_port else pool_url
        table.add_row("Pool", pool_str)
    if pool_worker:
        table.add_row("Worker", pool_worker)

    # Streak (DCENT_axe specific)
    streak = data.get("streak", data.get("currentStreak", 0))
    if streak and int(streak) > 0:
        table.add_row("Streak", f"[bold yellow]{streak}[/bold yellow]")

    return table


# ---------------------------------------------------------------------------
# Rich rendering — live dashboard
# ---------------------------------------------------------------------------

def _build_live_layout(
    data: dict[str, Any] | None,
    ip: str,
    hr_history: list[float],
    connected: bool,
    session_start: float,
    session_shares_start: int,
    network_hr_ehs: float,
    show_sats: bool,
) -> Layout:
    """Build the full live dashboard layout."""
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )

    # Header
    elapsed = time.time() - session_start
    elapsed_str = _human_uptime(int(elapsed))
    if connected:
        header_text = Text.from_markup(
            f"[bold cyan]  DCENT Stats[/bold cyan] — {ip}  |  "
            f"Session: {elapsed_str}  |  [green]CONNECTED[/green]"
        )
    else:
        header_text = Text.from_markup(
            f"[bold cyan]  DCENT Stats[/bold cyan] — {ip}  |  "
            f"Session: {elapsed_str}  |  [red]DISCONNECTED[/red] (retrying...)"
        )
    layout["header"].update(Panel(header_text, style="bold"))

    if data is None:
        layout["body"].update(Panel("[dim]Waiting for data...[/dim]", title="Status"))
        layout["footer"].update(Panel("[dim]Press Ctrl+C to exit[/dim]"))
        return layout

    # Body — split into left and right columns
    body = Layout()
    body.split_row(
        Layout(name="left", ratio=3),
        Layout(name="right", ratio=2),
    )

    # Left column — hashrate + sparkline + shares
    left = Layout()
    left.split_column(
        Layout(name="hashrate", size=7),
        Layout(name="shares", size=7),
        Layout(name="power", size=5),
    )

    # Hashrate panel
    hr_mhs = float(data.get("hashRate", 0))
    hr_ghs = hr_mhs / 1000.0
    spark = _sparkline(hr_history)
    if hr_ghs >= 1.0:
        hr_str = f"[bold green]{hr_ghs:.2f} GH/s[/bold green]  ({hr_mhs:.0f} MH/s)\n"
    else:
        hr_str = f"[bold green]{hr_mhs:.1f} MH/s[/bold green]\n"

    # Compute avg and peak
    if hr_history:
        avg_ghs = sum(hr_history) / len(hr_history)
        peak_ghs = max(hr_history)
        hr_str += f"Avg: {avg_ghs:.2f} GH/s  Peak: {peak_ghs:.2f} GH/s\n"
    hr_str += f"[dim]{spark}[/dim]"
    left["hashrate"].update(Panel(hr_str, title="[bold]Hashrate[/bold]", border_style="green"))

    # Shares panel
    accepted = int(data.get("sharesAccepted", 0))
    rejected = int(data.get("sharesRejected", 0))
    total = accepted + rejected
    rate = (accepted / total * 100) if total > 0 else 0.0
    session_new = accepted - session_shares_start if accepted >= session_shares_start else accepted

    best_diff = float(data.get("bestDiff", data.get("bestSessionDiff", 0)))
    best_ever = data.get("bestEver", "")

    shares_str = (
        f"[green]{accepted}[/green] accepted  [red]{rejected}[/red] rejected  "
        f"[bold]({rate:.1f}%)[/bold]\n"
        f"Session: +{session_new} shares\n"
        f"Best diff: [bold]{_human_diff(best_diff)}[/bold]"
    )
    if best_ever:
        shares_str += f"  (all-time: {best_ever})"

    # Streak
    streak = data.get("streak", data.get("currentStreak", 0))
    if streak and int(streak) > 0:
        shares_str += f"\n[bold yellow]Streak: {streak}[/bold yellow]"

    left["shares"].update(Panel(shares_str, title="[bold]Shares[/bold]", border_style="cyan"))

    # Power panel
    power = float(data.get("power", 0))
    eff = (power / hr_ghs * 1000) if hr_ghs > 0 else 0.0
    power_str = f"[bold]{power:.1f} W[/bold]  |  {eff:.1f} J/TH"
    left["power"].update(Panel(power_str, title="[bold]Power[/bold]", border_style="blue"))

    body["left"].update(left)

    # Right column — temps, system info, pool, sats
    right_parts = []

    # Temperature
    temp = float(data.get("temp", 0))
    vr_temp = float(data.get("vrTemp", 0))
    tc = _temp_color(temp)
    temp_str = f"[{tc}][bold]{temp:.1f}C[/bold][/{tc}]"
    if vr_temp > 0:
        vrc = _temp_color(vr_temp)
        temp_str += f"  VR: [{vrc}]{vr_temp:.1f}C[/{vrc}]"
    right_parts.append(("Temperature", temp_str, "yellow"))

    # System info
    fan_rpm = int(data.get("fanrpm", data.get("fanSpeed", 0)))
    fan_pct = int(data.get("fanspeed", 0))
    uptime_s = int(data.get("uptimeSeconds", 0))
    freq = float(data.get("frequency", 0))
    voltage = float(data.get("coreVoltageActual", data.get("voltage", 0)))
    asic_model = data.get("ASICModel", "")

    sys_str = (
        f"Fan: {fan_rpm} RPM"
    )
    if fan_pct > 0:
        sys_str += f" ({fan_pct}%)"
    sys_str += (
        f"\nFreq: {freq:.0f} MHz  |  {voltage:.0f} mV"
        f"\nUptime: {_human_uptime(uptime_s)}"
    )
    if asic_model:
        sys_str += f"\nASIC: {asic_model}"
    right_parts.append(("System", sys_str, "magenta"))

    # Pool info
    pool_url = data.get("_pool_url", "")
    pool_port = data.get("_pool_port", "")
    pool_worker = data.get("_pool_worker", "")
    if pool_url:
        pool_str = f"{pool_url}:{pool_port}" if pool_port else pool_url
        if pool_worker:
            pool_str += f"\n{pool_worker}"
        right_parts.append(("Pool", pool_str, "blue"))

    # Sats estimate
    if show_sats and hr_ghs > 0:
        sats = _estimate_sats_per_day(hr_ghs, network_hr_ehs)
        if sats > 0:
            sats_str = f"[bold yellow]~{sats:.0f} sats/day[/bold yellow]"
            if network_hr_ehs > 0:
                sats_str += f"\n[dim]Network: {network_hr_ehs:.0f} EH/s[/dim]"
            else:
                sats_str += "\n[dim](using ~1000 EH/s estimate)[/dim]"
            right_parts.append(("Earnings", sats_str, "yellow"))

    # Build right column
    right = Layout()
    sizes = [5, 6, 4, 4]
    splits = []
    for i, (title, content, color) in enumerate(right_parts):
        name = f"right_{i}"
        size = sizes[i] if i < len(sizes) else 4
        splits.append(Layout(name=name, size=size))
    if splits:
        right.split_column(*splits)
        for i, (title, content, color) in enumerate(right_parts):
            right[f"right_{i}"].update(
                Panel(content, title=f"[bold]{title}[/bold]", border_style=color)
            )
    body["right"].update(right)

    layout["body"].update(body)

    # Footer
    layout["footer"].update(
        Panel("[dim]Press [bold]Ctrl+C[/bold] to exit and see session summary[/dim]")
    )

    return layout


def _print_session_summary(
    console: Console,
    ip: str,
    hr_history: list[float],
    session_start: float,
    shares_start: int,
    shares_end: int,
    rejected_start: int,
    rejected_end: int,
) -> None:
    """Print a summary after the live session ends."""
    console.print()
    elapsed = time.time() - session_start
    elapsed_str = _human_uptime(int(elapsed))

    table = Table(
        title=f"[bold cyan]Session Summary[/bold cyan] — {ip}",
        show_header=False,
        padding=(0, 2),
    )
    table.add_column("Field", style="bold", width=18)
    table.add_column("Value")

    table.add_row("Duration", elapsed_str)

    if hr_history:
        avg = sum(hr_history) / len(hr_history)
        peak = max(hr_history)
        low = min(hr_history)
        table.add_row("Avg Hashrate", f"{avg:.2f} GH/s")
        table.add_row("Peak Hashrate", f"{peak:.2f} GH/s")
        table.add_row("Low Hashrate", f"{low:.2f} GH/s")
        table.add_row("Readings", str(len(hr_history)))

    new_accepted = shares_end - shares_start if shares_end >= shares_start else shares_end
    new_rejected = rejected_end - rejected_start if rejected_end >= rejected_start else rejected_end
    table.add_row("New Shares", f"[green]+{new_accepted}[/green] accepted  [red]+{new_rejected}[/red] rejected")

    console.print(table)
    console.print()


# ---------------------------------------------------------------------------
# Command implementation
# ---------------------------------------------------------------------------

def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "stats",
        help="Live terminal dashboard for BitAxe/DCENT_axe miners",
    )
    p.add_argument("ip", help="Target miner IP address")
    p.add_argument(
        "--live", action="store_true",
        help="Continuously refresh (live dashboard mode)",
    )
    p.add_argument(
        "--interval", type=float, default=1.0,
        help="Refresh interval in seconds (default: 1.0, live mode only)",
    )
    p.add_argument(
        "--no-sats", action="store_true",
        help="Skip sats/day estimate (avoids external API call)",
    )
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()
    ip = args.ip
    live_mode = getattr(args, "live", False)
    interval = getattr(args, "interval", 1.0)
    show_sats = not getattr(args, "no_sats", False)
    fmt = getattr(args, "output_format", "table")

    if live_mode:
        # Live mode is intentionally interactive — not suitable for JSON/CSV
        # streaming. The Rich Live UI stays as-is.
        _run_live(console, ip, interval, show_sats)
    else:
        _run_oneshot(console, ip, show_sats, fmt=fmt)


def _stats_row(
    *,
    ip: str,
    success: bool,
    stats_state: str,
    proof_scope: str,
    data: dict[str, Any] | None,
    net_hr: float,
    show_sats: bool,
    detail: str,
) -> dict[str, object]:
    if data is None:
        return {
            "ip": ip,
            "success": success,
            "stats_state": stats_state,
            "proof_ladder_state": stats_state,
            "proof_scope": proof_scope,
            "hashrate_mhs": "",
            "hashrate_ghs": "",
            "temp_c": "",
            "vr_temp_c": "",
            "shares_accepted": "",
            "shares_rejected": "",
            "accept_rate_pct": "",
            "best_diff": "",
            "power_w": "",
            "efficiency_jth": "",
            "fan_rpm": "",
            "fan_pct": "",
            "frequency_mhz": "",
            "voltage_mv": "",
            "asic_model": "",
            "firmware_version": "",
            "hostname": "",
            "pool_url": "",
            "pool_worker": "",
            "uptime_seconds": "",
            "sats_per_day": "",
            "network_hashrate_ehs": "",
            "detail": detail,
        }
    hr_mhs = float(data.get("hashRate", 0))
    hr_ghs = hr_mhs / 1000.0
    accepted = int(data.get("sharesAccepted", 0))
    rejected = int(data.get("sharesRejected", 0))
    total = accepted + rejected
    accept_rate = (accepted / total * 100) if total > 0 else 0.0
    power = float(data.get("power", 0))
    eff = (power / hr_ghs * 1000) if hr_ghs > 0 else 0.0
    sats = _estimate_sats_per_day(hr_ghs, net_hr) if (show_sats and hr_ghs > 0) else 0.0
    return {
        "ip": ip,
        "success": success,
        "stats_state": stats_state,
        "proof_ladder_state": stats_state,
        "proof_scope": proof_scope,
        "hashrate_mhs": round(hr_mhs, 2),
        "hashrate_ghs": round(hr_ghs, 4),
        "temp_c": float(data.get("temp", 0)),
        "vr_temp_c": float(data.get("vrTemp", 0)),
        "shares_accepted": accepted,
        "shares_rejected": rejected,
        "accept_rate_pct": round(accept_rate, 2),
        "best_diff": float(data.get("bestDiff", data.get("bestSessionDiff", 0))),
        "power_w": round(power, 2),
        "efficiency_jth": round(eff, 2),
        "fan_rpm": int(data.get("fanrpm", data.get("fanSpeed", 0))),
        "fan_pct": int(data.get("fanspeed", 0)),
        "frequency_mhz": float(data.get("frequency", 0)),
        "voltage_mv": float(data.get("coreVoltageActual", data.get("voltage", 0))),
        "asic_model": data.get("ASICModel", "") or "",
        "firmware_version": data.get("version", "") or "",
        "hostname": data.get("hostname", "") or "",
        "pool_url": data.get("_pool_url", "") or "",
        "pool_worker": data.get("_pool_worker", "") or "",
        "uptime_seconds": int(data.get("uptimeSeconds", 0)),
        "sats_per_day": round(sats, 1),
        "network_hashrate_ehs": round(net_hr, 2) if net_hr > 0 else 0.0,
        "detail": detail,
    }


def _print_stats_envelope(
    console: Console,
    *,
    fmt: str,
    row: dict[str, object],
    data: dict[str, Any] | None,
    show_sats: bool,
    net_hr: float,
    ip: str,
) -> None:
    if fmt == "json":
        envelope = {"result": dict(row)}
        if data is not None:
            envelope["result"]["raw"] = data
        print(json.dumps(envelope, indent=2))
        return
    if fmt == "csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=_STATS_FIELDNAMES)
        writer.writeheader()
        writer.writerow(row)
        print(out.getvalue().rstrip())
        return
    if data is None:
        console.print(f"[red]{row['detail']}[/red]")
        return
    table = _render_oneshot(data, ip)
    console.print(table)
    if show_sats:
        hr_ghs = float(data.get("hashRate", 0)) / 1000.0
        sats = _estimate_sats_per_day(hr_ghs, net_hr)
        if sats > 0:
            source = f"Network: {net_hr:.0f} EH/s" if net_hr > 0 else "~1000 EH/s estimate"
            console.print(
                f"\n  [bold yellow]Estimated earnings: ~{sats:.0f} sats/day[/bold yellow]"
                f"  [dim]({source})[/dim]\n"
            )


def _run_oneshot(console: Console, ip: str, show_sats: bool, fmt: str = "table") -> None:
    """One-shot stats display."""

    async def _fetch():
        data = await _fetch_bitaxe_data(ip)
        net_hr = 0.0
        if show_sats:
            net_hr = await _fetch_network_hashrate()
        return data, net_hr

    data, net_hr = asyncio.run(_fetch())

    if data is None:
        row = _stats_row(
            ip=ip,
            success=False,
            stats_state=STATS_STATE_TARGET_UNREACHABLE,
            proof_scope=STATS_PROOF_TARGET_UNREACHABLE,
            data=None,
            net_hr=net_hr,
            show_sats=show_sats,
            detail=f"Could not connect to {ip}",
        )
        _print_stats_envelope(
            console, fmt=fmt, row=row,
            data=None, show_sats=show_sats, net_hr=net_hr, ip=ip,
        )
        return

    row = _stats_row(
        ip=ip,
        success=True,
        stats_state=STATS_STATE_TARGET_OBSERVED,
        proof_scope=STATS_PROOF_TARGET_OBSERVED,
        data=data,
        net_hr=net_hr,
        show_sats=show_sats,
        detail=f"Read stats from {ip}. Caveat: {STATS_OBSERVATION_CAVEAT}.",
    )
    _print_stats_envelope(
        console, fmt=fmt, row=row,
        data=data, show_sats=show_sats, net_hr=net_hr, ip=ip,
    )


def _run_live(console: Console, ip: str, interval: float, show_sats: bool) -> None:
    """Live dashboard mode with Rich Live display."""
    hr_history: deque[float] = deque(maxlen=60)
    session_start = time.time()
    session_shares_start = -1
    session_rejected_start = -1
    last_data: dict[str, Any] | None = None
    connected = False
    network_hr_ehs = 0.0

    # Fetch network hashrate once at startup
    if show_sats:
        try:
            network_hr_ehs = asyncio.run(_fetch_network_hashrate())
        except Exception:
            pass

    async def _poll() -> dict[str, Any] | None:
        return await _fetch_bitaxe_data(ip)

    try:
        with Live(
            _build_live_layout(
                None, ip, list(hr_history), False,
                session_start, 0, network_hr_ehs, show_sats,
            ),
            console=console,
            refresh_per_second=2,
            screen=True,
        ) as live:
            while True:
                try:
                    data = asyncio.run(_poll())
                except Exception:
                    data = None

                if data is not None:
                    connected = True
                    last_data = data

                    # Track hashrate history
                    hr_ghs = float(data.get("hashRate", 0)) / 1000.0
                    hr_history.append(hr_ghs)

                    # Track session shares baseline
                    accepted = int(data.get("sharesAccepted", 0))
                    rejected = int(data.get("sharesRejected", 0))
                    if session_shares_start < 0:
                        session_shares_start = accepted
                        session_rejected_start = rejected
                else:
                    connected = False

                live.update(
                    _build_live_layout(
                        last_data, ip, list(hr_history), connected,
                        session_start,
                        max(session_shares_start, 0),
                        network_hr_ehs, show_sats,
                    )
                )

                time.sleep(interval)

    except KeyboardInterrupt:
        # Session summary on exit
        shares_end = 0
        rejected_end = 0
        if last_data:
            shares_end = int(last_data.get("sharesAccepted", 0))
            rejected_end = int(last_data.get("sharesRejected", 0))

        _print_session_summary(
            console, ip,
            list(hr_history),
            session_start,
            max(session_shares_start, 0),
            shares_end,
            max(session_rejected_start, 0),
            rejected_end,
        )
