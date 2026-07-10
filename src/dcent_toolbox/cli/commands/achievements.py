# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""achievements command — display DCENT_axe achievement board."""

from __future__ import annotations

import argparse
import asyncio
import json
from datetime import datetime, timezone

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from dcent_toolbox.transport.http import http_get_json


# Known DCENT_axe achievements with progress thresholds
KNOWN_ACHIEVEMENTS = {
    "FIRST_HASH": {
        "name": "First Hash",
        "desc": "Mine your first share",
        "threshold": 1,
        "stat": "sharesAccepted",
    },
    "HOUR_MINER": {
        "name": "Hour Miner",
        "desc": "Mine for 1 hour straight",
        "threshold": 3600,
        "stat": "uptimeSeconds",
    },
    "DAY_MINER": {
        "name": "Day Miner",
        "desc": "Mine for 24 hours straight",
        "threshold": 86400,
        "stat": "uptimeSeconds",
    },
    "WEEK_MINER": {
        "name": "Week Miner",
        "desc": "Mine for 7 days straight",
        "threshold": 604800,
        "stat": "uptimeSeconds",
    },
    "DIFF_HUNTER": {
        "name": "Difficulty Hunter",
        "desc": "Find a share above 10k difficulty",
        "threshold": 10000,
        "stat": "bestDiff",
    },
    "STREAK_5": {
        "name": "Hot Streak",
        "desc": "5 shares in a row without rejection",
        "threshold": 5,
        "stat": "bestStreak",
    },
    "STREAK_25": {
        "name": "On Fire",
        "desc": "25 shares in a row",
        "threshold": 25,
        "stat": "bestStreak",
    },
    "CENTURY": {
        "name": "Century Club",
        "desc": "100 accepted shares",
        "threshold": 100,
        "stat": "sharesAccepted",
    },
}


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "achievements",
        help="Display DCENT_axe achievement board",
    )
    p.add_argument("target", help="Target IP address")
    p.add_argument(
        "--json", dest="json_output", action="store_true",
        help="Output as JSON",
    )
    p.set_defaults(func=run)


def _format_timestamp(ts: str | int | float | None) -> str:
    """Format a timestamp for display."""
    if ts is None:
        return ""
    try:
        if isinstance(ts, (int, float)):
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(str(ts))
        return dt.strftime("%Y-%m-%d %H:%M")
    except (ValueError, OSError):
        return str(ts)


def _progress_text(current: float, threshold: float) -> Text:
    """Build a colored progress string like '45/100'."""
    ratio = min(current / threshold, 1.0) if threshold > 0 else 0
    pct = int(ratio * 100)

    if ratio >= 1.0:
        color = "green"
    elif ratio >= 0.5:
        color = "yellow"
    else:
        color = "dim"

    bar_width = 12
    filled = int(ratio * bar_width)
    bar = "[" + "#" * filled + "-" * (bar_width - filled) + "]"

    text = Text()
    text.append(f"{bar} ", style=color)
    text.append(f"{pct}%", style=f"bold {color}")
    return text


def _build_achievement_table(
    achievements: list[dict],
    stats: dict | None = None,
) -> Table:
    """Build a Rich table for the achievement board."""
    table = Table(
        title="Achievement Board",
        show_header=True,
        header_style="bold magenta",
        border_style="bright_cyan",
        title_style="bold bright_yellow",
        pad_edge=True,
    )
    table.add_column("", width=3, justify="center")  # status icon
    table.add_column("Achievement", style="bold", min_width=18)
    table.add_column("Description", min_width=28)
    table.add_column("Progress", min_width=20)
    table.add_column("Unlocked", min_width=16)

    for ach in achievements:
        unlocked = ach.get("unlocked", False)
        icon = Text("[bright_green]done[/bright_green]") if unlocked else Text("[ ]", style="dim")
        name_style = "bold bright_green" if unlocked else "dim"
        name = Text(ach["name"], style=name_style)
        desc = Text(ach["desc"], style="white" if unlocked else "dim")

        # Progress bar
        current = ach.get("current", 0)
        threshold = ach.get("threshold", 1)
        progress = _progress_text(current, threshold)

        # Unlock time
        unlock_time = ""
        if unlocked and ach.get("unlocked_at"):
            unlock_time = _format_timestamp(ach["unlocked_at"])

        # Use markup for the icon column
        icon_str = "[bright_green]\\u2713[/bright_green]" if unlocked else "[dim]\\u2717[/dim]"

        table.add_row(icon_str, name, desc, progress, unlock_time)

    return table


async def _fetch_achievements(ip: str) -> tuple[list[dict] | None, dict | None]:
    """Try to fetch achievements from the DCENT_axe API.

    Returns (achievements_list, system_info_dict).
    Tries /api/achievements first, then falls back to /api/system/info.
    """
    # Try dedicated achievements endpoint
    ach_data = await http_get_json(f"http://{ip}/api/achievements", timeout=5.0)
    if ach_data and isinstance(ach_data, (list, dict)):
        achievements = ach_data if isinstance(ach_data, list) else ach_data.get("achievements")
        if achievements:
            # Also grab system info for stats
            sys_info = await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)
            return achievements, sys_info

    # Fallback: get system info and check for embedded achievements
    sys_info = await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)
    if sys_info:
        embedded = sys_info.get("achievements")
        if embedded and isinstance(embedded, (list, dict)):
            achievements = embedded if isinstance(embedded, list) else None
            return achievements, sys_info

    return None, sys_info


def _infer_achievements(sys_info: dict) -> list[dict]:
    """Infer achievement status from system info stats."""
    results = []

    for key, meta in KNOWN_ACHIEVEMENTS.items():
        stat_key = meta["stat"]
        threshold = meta["threshold"]

        # Try multiple naming conventions
        current = 0
        for candidate in [stat_key, stat_key.lower(), _to_snake(stat_key)]:
            val = sys_info.get(candidate)
            if val is not None:
                try:
                    current = float(val)
                except (ValueError, TypeError):
                    current = 0
                break

        # Also try nested "creature" or "stats" objects
        for nested_key in ["creature", "stats", "mining"]:
            nested = sys_info.get(nested_key)
            if isinstance(nested, dict):
                for candidate in [stat_key, stat_key.lower(), _to_snake(stat_key)]:
                    val = nested.get(candidate)
                    if val is not None:
                        try:
                            current = max(current, float(val))
                        except (ValueError, TypeError):
                            pass

        unlocked = current >= threshold

        results.append({
            "id": key,
            "name": meta["name"],
            "desc": meta["desc"],
            "unlocked": unlocked,
            "unlocked_at": None,
            "current": current,
            "threshold": threshold,
        })

    return results


def _to_snake(name: str) -> str:
    """Convert camelCase to snake_case."""
    import re
    s = re.sub(r"([A-Z])", r"_\1", name).lower().lstrip("_")
    return s


def _normalize_achievements(raw: list[dict]) -> list[dict]:
    """Normalize API achievement data to a consistent format."""
    results = []
    for item in raw:
        ach_id = item.get("id", item.get("key", ""))
        meta = KNOWN_ACHIEVEMENTS.get(ach_id, {})

        results.append({
            "id": ach_id,
            "name": item.get("name", meta.get("name", ach_id)),
            "desc": item.get("description", item.get("desc", meta.get("desc", ""))),
            "unlocked": item.get("unlocked", False),
            "unlocked_at": item.get("unlocked_at", item.get("timestamp")),
            "current": item.get("current", item.get("progress", 0)),
            "threshold": item.get("threshold", meta.get("threshold", 1)),
        })

    return results


def run(args: argparse.Namespace) -> None:
    console = Console()
    ip = args.target

    console.print(f"\n[bold cyan]Fetching achievements from {ip}...[/bold cyan]\n")

    raw_achievements, sys_info = asyncio.run(_fetch_achievements(ip))

    if raw_achievements:
        achievements = _normalize_achievements(raw_achievements)
    elif sys_info:
        console.print(
            "[dim]No /api/achievements endpoint — inferring from mining stats...[/dim]\n"
        )
        achievements = _infer_achievements(sys_info)
    else:
        console.print(f"[red]Could not connect to {ip} — is it a DCENT_axe?[/red]")
        return

    if getattr(args, "json_output", False):
        console.print(json.dumps(achievements, indent=2, default=str))
        return

    # Count unlocked
    unlocked_count = sum(1 for a in achievements if a.get("unlocked"))
    total_count = len(achievements)

    # Header panel
    header = Text()
    header.append("DCENT_axe ", style="bold bright_cyan")
    header.append("Achievement Board\n", style="bold bright_yellow")
    header.append(f"{unlocked_count}/{total_count} unlocked", style="bold bright_green")

    hostname = ""
    if sys_info:
        hostname = sys_info.get("hostname", sys_info.get("deviceModel", ""))
    if hostname:
        header.append(f"  |  {hostname}", style="dim")

    console.print(Panel(header, border_style="bright_cyan", padding=(0, 2)))
    console.print()

    # Achievement table
    table = _build_achievement_table(achievements, sys_info)
    console.print(table)
    console.print()

    # Fun summary
    if unlocked_count == total_count:
        console.print(
            "[bold bright_yellow]*** COMPLETIONIST! All achievements unlocked! ***[/bold bright_yellow]"
        )
    elif unlocked_count == 0:
        console.print("[dim]Start mining to unlock your first achievement![/dim]")
    else:
        # Find the closest to unlocking
        locked = [a for a in achievements if not a.get("unlocked")]
        closest = max(locked, key=lambda a: a["current"] / max(a["threshold"], 1))
        pct = int(100 * closest["current"] / max(closest["threshold"], 1))
        console.print(
            f"[dim]Closest to unlock:[/dim] [bold]{closest['name']}[/bold] [dim]({pct}%)[/dim]"
        )

    console.print()
