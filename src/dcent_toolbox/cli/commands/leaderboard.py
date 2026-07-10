# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""leaderboard command — local fleet leaderboard with rankings."""

from __future__ import annotations

import argparse
import asyncio
import random
from typing import Callable

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from dcent_toolbox.cli.commands.fleet import FleetDevice, discover_fleet


# ---------------------------------------------------------------------------
# Ranking categories
# ---------------------------------------------------------------------------

HASH_LORD_TITLES = [
    "Hash Lord", "SHA Sovereign", "Nonce Crusher", "Block Breaker",
    "The Hashminator", "Proof of Beast", "Mining Monarch",
    "Satoshi's Chosen", "The Golden Nonce", "Gigachad Miner",
]

DIFF_TITLES = [
    "Difficulty Destroyer", "Diff Slayer", "The Lucky One",
    "Lottery Winner", "Fortune's Favorite", "RNG Whisperer",
    "The Improbable", "Chaos Conqueror",
]

STREAK_TITLES = [
    "Iron Streak", "Consistency King", "The Unbroken",
    "Steady Hands", "Zero Rejects", "The Machine",
    "Reliability Champion", "Streak Master",
]

SHARES_TITLES = [
    "Share Factory", "Volume King", "The Grinder",
    "Proof of Work Incarnate", "Nonce After Nonce",
    "The Relentless", "Share Tsunami",
]

EFFICIENCY_TITLES = [
    "Efficiency Expert", "Watt Wizard", "Power Miser",
    "J/TH Champion", "Green Machine", "The Optimizer",
    "Electron Whisperer",
]

UPTIME_TITLES = [
    "The Immortal", "Never Sleeps", "Uptime Champion",
    "Always On", "The Eternal Miner", "Server-Grade",
    "Cockroach Mode", "Unkillable",
]

MEDALS = ["[bold yellow]\U0001f947[/bold yellow]", "[white]\U0001f948[/white]", "[rgb(205,127,50)]\U0001f949[/rgb(205,127,50)]"]


def _rank_label(position: int) -> str:
    """Return medal emoji for top 3, number for rest."""
    if position < len(MEDALS):
        return MEDALS[position]
    return f"  #{position + 1}"


# Category definitions: (key, display_name, sort_fn, format_fn, title_pool)
CATEGORIES: list[tuple[str, str, Callable, Callable, list[str]]] = [
    (
        "hashrate",
        "Highest Hashrate",
        lambda d: d.hashrate_ghs,
        lambda d: d.hashrate_str,
        HASH_LORD_TITLES,
    ),
    (
        "diff",
        "Best Difficulty",
        lambda d: d.best_diff,
        lambda d: d.best_diff_string or f"{d.best_diff:.0f}",
        DIFF_TITLES,
    ),
    (
        "streak",
        "Longest Streak",
        lambda d: d.best_streak,
        lambda d: f"{d.best_streak:,} shares",
        STREAK_TITLES,
    ),
    (
        "shares",
        "Most Shares",
        lambda d: d.shares_accepted,
        lambda d: f"{d.shares_accepted:,}",
        SHARES_TITLES,
    ),
    (
        "efficiency",
        "Most Efficient (J/TH)",
        lambda d: -d.efficiency if d.efficiency > 0 else float("-inf"),  # lower is better, negate for sort
        lambda d: f"{d.efficiency:.1f} J/TH" if d.efficiency > 0 else "N/A",
        EFFICIENCY_TITLES,
    ),
    (
        "uptime",
        "Longest Uptime",
        lambda d: d.uptime_seconds,
        lambda d: d.uptime_str,
        UPTIME_TITLES,
    ),
]

CATEGORY_MAP = {c[0]: c for c in CATEGORIES}


def build_category_panel(
    category_name: str,
    display_name: str,
    devices: list[FleetDevice],
    sort_fn: Callable,
    format_fn: Callable,
    title_pool: list[str],
) -> Panel:
    """Build a Rich panel for a single leaderboard category."""
    # Sort descending (sort_fn already handles inversion for efficiency)
    ranked = sorted(devices, key=sort_fn, reverse=True)

    # Filter out zero-value entries for some categories
    if category_name in ("diff", "streak", "efficiency"):
        ranked = [d for d in ranked if sort_fn(d) > float("-inf") and sort_fn(d) != 0]

    if not ranked:
        return Panel("[dim]No data[/dim]", title=display_name, border_style="dim")

    table = Table(show_header=False, expand=True, box=None, padding=(0, 1))
    table.add_column("Rank", width=6)
    table.add_column("Device", ratio=2)
    table.add_column("Value", justify="right", ratio=1)

    champion_title = random.choice(title_pool)

    for i, device in enumerate(ranked[:10]):
        rank = _rank_label(i)
        name = device.hostname or device.ip
        value = format_fn(device)

        if i == 0:
            # Champion gets special styling + title
            name_text = f"[bold]{name}[/bold] [dim italic]'{champion_title}'[/dim italic]"
            value_text = f"[bold green]{value}[/bold green]"
        elif i < 3:
            name_text = f"[bold]{name}[/bold]"
            value_text = f"[cyan]{value}[/cyan]"
        else:
            name_text = name
            value_text = value

        table.add_row(rank, name_text, value_text)

    return Panel(table, title=f"[bold]{display_name}[/bold]", border_style="cyan")


# ---------------------------------------------------------------------------
# CLI registration
# ---------------------------------------------------------------------------

def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser("leaderboard", help="Fleet leaderboard — rank your miners")
    p.add_argument(
        "--range", "-r", default="192.168.1.0/24",
        help="Network range: CIDR, range, or single IP (default: 192.168.1.0/24)",
    )
    p.add_argument(
        "--category", "-c", default=None,
        choices=[c[0] for c in CATEGORIES],
        help="Show only one category (default: show all)",
    )
    p.add_argument("--timeout", type=float, default=2.0, help="Per-device timeout (default: 2)")
    p.add_argument("--concurrency", type=int, default=50, help="Max concurrent scans (default: 50)")
    p.set_defaults(func=run)


def run(args: argparse.Namespace) -> None:
    console = Console()
    network = getattr(args, "range", "192.168.1.0/24")
    category = getattr(args, "category", None)
    timeout = getattr(args, "timeout", 2.0)
    concurrency = getattr(args, "concurrency", 50)

    fmt = getattr(args, "output_format", "table")

    # Discover fleet
    devices = asyncio.run(discover_fleet(network, timeout=timeout, concurrency=concurrency))

    if not devices:
        console.print("[yellow]No BitAxe/DCENT_axe devices found. Check network range.[/yellow]")
        return

    if fmt == "json":
        import json
        # Build ranked data for all categories
        data = {}
        for key, display, sort_fn, format_fn, _ in CATEGORIES:
            ranked = sorted(devices, key=sort_fn, reverse=True)
            # Mirror build_category_panel's zero/sentinel filter so efficiency's
            # float('-inf') sort key never hits json.dumps (raises ValueError).
            if key in ("diff", "streak", "efficiency"):
                ranked = [d for d in ranked if sort_fn(d) > float("-inf") and sort_fn(d) != 0]
            data[key] = [
                {
                    "rank": i + 1,
                    "hostname": d.hostname,
                    "ip": d.ip,
                    "value": format_fn(d),
                }
                for i, d in enumerate(ranked[:10])
            ]
        print(json.dumps(data, indent=2))
        return

    # Header
    console.print()
    console.print(Panel(
        "[bold]Local Fleet Leaderboard[/bold]\n"
        f"[dim]{len(devices)} devices scanned[/dim]",
        border_style="bold yellow",
    ))
    console.print()

    if category:
        # Single category
        cat = CATEGORY_MAP[category]
        panel = build_category_panel(cat[0], cat[1], devices, cat[2], cat[3], cat[4])
        console.print(panel)
    else:
        # All categories
        for cat in CATEGORIES:
            panel = build_category_panel(cat[0], cat[1], devices, cat[2], cat[3], cat[4])
            console.print(panel)
            console.print()
