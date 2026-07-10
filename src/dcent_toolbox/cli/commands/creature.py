# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""creature command — display ASCII creature based on mining mood."""

from __future__ import annotations

import argparse
import asyncio

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from dcent_toolbox.transport.http import http_get_json


# ──────────────────────────────────────────────────────────────
# ASCII Art Creatures — one per mood, mining-themed
# ──────────────────────────────────────────────────────────────

CREATURE_HAPPY = r"""
        .---.
       /     \
      | ^   ^ |
      |  \~/  |        ___
       \ '-' /    _.--'   `-.
        `---'   /'    ___    \
       /|  |\  |    /'   `\   |
      / |  | \ |   |  ₿ ₿  |  |
     |  |__|  ||    \.___./'  |
     |  [  ]  | \     | |    /
      \  \/  /   `-.__|_|_.-'
       '----'     ⛏ MINING ⛏
"""

CREATURE_EXCITED = r"""
                  *  .  *
        .---.    * * * *
       /  *  \  *  ★  *  *
      | ^   ^ |   * * *
      |  \o/  |  *  .  *
       \ === /        ___
        `---'   _.--'   `-.
       /|★★|\  /'  ★ ___  ★ \
      / | ★| \ |    /'   `\   |
     |  |__|  ||   |  ₿ ₿  |  |
     |  [++]  | \   \.___./   |
      \  \/  /   `-.___|___.-'
       '----'    ★ STREAK! ★
     ⛏ FOUND A GEM! ⛏
"""

CREATURE_SLEEPING = r"""
               z Z z Z
        .---.     z Z
       /     \      z
      | -   - |
      |  ___  |        ___
       \ `=' /    _.--'   `-.
        `---'   /'    ___    \
       /|  |\  |    /'   `\   |
      / |  | \ |   |  . .  |  |
     |  |__|  ||    \.___./'  |
     |  [  ]  | \     | |    /
      \  \/  /   `-.__|_|_.-'
       '----'     ~ sleep ~
"""

CREATURE_HUNGRY = r"""
        .---.
       /     \
      | .   . |
      |  ___  |        ___
       \ '~' /    _.--'   `-.
        `---'   /'    ___    \
       /|  |\  |    /'   `\   |
      / |  | \ |   |  x x  |  |
     |  |__|  ||    \.___./'  |
     |  [  ]  | \     | |    /
      \  \/  /   `-.__|_|_.-'
       '----'    need hashes!
    ...where are the sats?...
"""

CREATURE_OVERHEATED = r"""
      ~ ~ ~ ~ ~ ~
        .---.  ))  ))
       / _ _ \  HOT!!
      | @   @ |
      |  /__\ |        ___
       \ '!!' /   _.--'   `-.
        `---'   /'  ! ___  ! \
       /|~~|\  |    /'   `\   |
      / |~~| \ |   | !! !! |  |
     |  |__|  ||    \.___./   |
     |  [##]  | \    _|_|_   /
      \  \/  /   `-.___|___.-'
       '----'   TOO HOT! COOL ME!
     !!  THERMAL WARNING  !!
"""

CREATURES = {
    "HAPPY": CREATURE_HAPPY,
    "EXCITED": CREATURE_EXCITED,
    "SLEEPING": CREATURE_SLEEPING,
    "HUNGRY": CREATURE_HUNGRY,
    "OVERHEATED": CREATURE_OVERHEATED,
}

MOOD_COLORS = {
    "HAPPY": "bright_green",
    "EXCITED": "bright_yellow",
    "SLEEPING": "bright_blue",
    "HUNGRY": "red",
    "OVERHEATED": "bold bright_red",
}

MOOD_LABELS = {
    "HAPPY": "Happy -- mining along steadily",
    "EXCITED": "Excited -- on a hot streak!",
    "SLEEPING": "Sleeping -- waiting for work...",
    "HUNGRY": "Hungry -- needs better hashrate",
    "OVERHEATED": "OVERHEATED -- cool me down!",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "creature",
        help="Display ASCII mining creature with mood",
    )
    p.add_argument("target", help="Target IP address")
    p.add_argument(
        "--no-color", dest="no_color", action="store_true",
        help="Plain ASCII output without Rich colors",
    )
    p.set_defaults(func=run)


async def _fetch_creature_data(ip: str) -> tuple[dict | None, dict | None]:
    """Fetch creature state and system info.

    Returns (creature_data, system_info).
    """
    # Try dedicated creature endpoint
    creature = await http_get_json(f"http://{ip}/api/creature", timeout=5.0)

    # Always get system info for stats
    sys_info = await http_get_json(f"http://{ip}/api/system/info", timeout=5.0)

    # Check for embedded creature in sys_info
    if not creature and sys_info:
        creature = sys_info.get("creature")
        creature = creature if isinstance(creature, dict) else None

    return creature, sys_info


def _determine_mood(
    creature_data: dict | None,
    sys_info: dict | None,
) -> str:
    """Determine creature mood from available data."""
    # If creature API returns a mood directly, use it
    if creature_data:
        mood = creature_data.get("mood", creature_data.get("state", ""))
        if mood and mood.upper() in CREATURES:
            return mood.upper()

    if not sys_info:
        return "SLEEPING"

    # Infer mood from mining stats
    temp = float(sys_info.get("temp", 0))
    hashrate = float(sys_info.get("hashRate", 0))
    accepted = int(sys_info.get("sharesAccepted", 0))
    rejected = int(sys_info.get("sharesRejected", 0))
    best_diff = float(sys_info.get("bestDiff", sys_info.get("best_diff", 0)))
    uptime = int(sys_info.get("uptimeSeconds", 0))

    # Check streak from various fields
    streak = 0
    for key in ["bestStreak", "best_streak", "currentStreak", "current_streak"]:
        val = sys_info.get(key)
        if val is not None:
            try:
                streak = max(streak, int(val))
            except (ValueError, TypeError):
                pass
    # Also check nested creature object
    nested_creature = sys_info.get("creature")
    if isinstance(nested_creature, dict):
        for key in ["streak", "bestStreak", "best_streak"]:
            val = nested_creature.get(key)
            if val is not None:
                try:
                    streak = max(streak, int(val))
                except (ValueError, TypeError):
                    pass

    # Decision tree
    if temp > 65:
        return "OVERHEATED"
    if hashrate == 0 or (uptime < 5 and accepted == 0):
        return "SLEEPING"
    if rejected > 0 and accepted > 0 and rejected / (accepted + rejected) > 0.1:
        return "HUNGRY"
    if hashrate > 0 and hashrate < 100:
        # Very low hashrate for any miner
        return "HUNGRY"
    if streak > 10 or best_diff > 10000:
        return "EXCITED"
    return "HAPPY"


def _build_stats_text(
    mood: str,
    creature_data: dict | None,
    sys_info: dict | None,
) -> Text:
    """Build the stats display underneath the creature."""
    text = Text()
    color = MOOD_COLORS.get(mood, "white")

    # Creature name
    name = "Unnamed Miner"
    if creature_data:
        name = creature_data.get("name", name)
    if sys_info:
        name = sys_info.get("hostname", name) or name

    text.append("  Name:     ", style="dim")
    text.append(f"{name}\n", style="bold")

    text.append("  Mood:     ", style="dim")
    text.append(f"{MOOD_LABELS.get(mood, mood)}\n", style=color)

    if sys_info:
        hr = float(sys_info.get("hashRate", 0))
        unit = "MH/s"
        if hr > 1000000:
            hr /= 1000000
            unit = "TH/s"
        elif hr > 1000:
            hr /= 1000
            unit = "GH/s"
        text.append("  Hashrate: ", style="dim")
        text.append(f"{hr:.1f} {unit}\n", style="bold bright_white")

        temp = float(sys_info.get("temp", 0))
        temp_color = "bright_green"
        if temp > 65:
            temp_color = "bold bright_red"
        elif temp > 55:
            temp_color = "bright_yellow"
        if temp > 0:
            text.append("  Temp:     ", style="dim")
            text.append(f"{temp:.0f}C\n", style=temp_color)

        accepted = int(sys_info.get("sharesAccepted", 0))
        rejected = int(sys_info.get("sharesRejected", 0))
        text.append("  Shares:   ", style="dim")
        text.append(f"{accepted}", style="bright_green")
        text.append(" accepted", style="dim")
        if rejected > 0:
            text.append(f" / {rejected}", style="bright_red")
            text.append(" rejected", style="dim")
        text.append("\n")

        best_diff = float(sys_info.get("bestDiff", sys_info.get("best_diff", 0)))
        if best_diff > 0:
            text.append("  Best:     ", style="dim")
            if best_diff > 1000000:
                text.append(f"{best_diff / 1000000:.2f}M diff\n", style="bright_yellow")
            elif best_diff > 1000:
                text.append(f"{best_diff / 1000:.1f}k diff\n", style="bright_yellow")
            else:
                text.append(f"{best_diff:.0f} diff\n", style="bright_yellow")

        uptime = int(sys_info.get("uptimeSeconds", 0))
        if uptime > 0:
            days = uptime // 86400
            hours = (uptime % 86400) // 3600
            mins = (uptime % 3600) // 60
            text.append("  Uptime:   ", style="dim")
            parts = []
            if days > 0:
                parts.append(f"{days}d")
            if hours > 0:
                parts.append(f"{hours}h")
            parts.append(f"{mins}m")
            text.append(" ".join(parts) + "\n", style="white")

    return text


def run(args: argparse.Namespace) -> None:
    console = Console(no_color=getattr(args, "no_color", False))
    ip = args.target

    creature_data, sys_info = asyncio.run(_fetch_creature_data(ip))

    if not creature_data and not sys_info:
        console.print(f"[red]Could not connect to {ip} — is it a DCENT_axe?[/red]")
        return

    mood = _determine_mood(creature_data, sys_info)
    art = CREATURES.get(mood, CREATURE_HAPPY)
    color = MOOD_COLORS.get(mood, "white")

    # Build the display
    creature_text = Text()
    creature_text.append(art, style=color)

    stats = _build_stats_text(mood, creature_data, sys_info)

    # Wrap in a panel
    full_content = Text()
    full_content.append_text(creature_text)
    full_content.append("\n")
    full_content.append_text(stats)

    title = Text()
    title.append(" DCENT_axe Creature ", style=f"bold {color}")

    console.print()
    console.print(Panel(
        full_content,
        title=title,
        border_style=color,
        padding=(0, 2),
        expand=False,
    ))
    console.print()
