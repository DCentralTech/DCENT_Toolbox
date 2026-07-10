# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent help <topic>`` — topic-aware structured help.

The flat ``dcent --help`` epilog lists every subcommand alphabetically.
That answers "what's available" but it doesn't answer "which 5 commands
do I need to rescue this bricked miner". This subcommand exposes a
*curated* taxonomy of personas — each topic carries a short summary,
a hand-picked command list, a multi-line workflow example, and links
to related topics.

Local-only: this command never contacts a miner. Output formats:

* ``--format rich`` (default) — Rich panels/tables in the terminal.
* ``--format md``           — plain Markdown (suitable for piping
                              into a docs generator).
* ``--format plain``        — ANSI-free plain text (good for ``less``,
                              CI logs, narrow terminals).
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from dcent_toolbox.cli.help_content import (
    EXPECTED_TOPICS,
    HelpTopic,
    TOPIC_ALIASES,
    TOPIC_REGISTRY,
    aliases_for_topic,
    list_topics,
    resolve_topic_name,
    suggest_topics,
)


# --- registration ----------------------------------------------------


def register(subparsers: argparse._SubParsersAction) -> None:
    """Register ``dcent help [topic] [--format {rich,md,plain}]``."""
    p = subparsers.add_parser(
        "help",
        help="Show topic-aware help (run with no topic to list available topics)",
        description=(
            "Topic-aware structured help. Run `dcent help` with no topic "
            "for the categorized topic list, or `dcent help <topic>` for "
            "a curated workflow + command list. Local-only; never "
            "contacts a miner. Use `dcent --help` for the flat list of "
            "every subcommand."
        ),
    )
    p.add_argument(
        "topic",
        nargs="?",
        default=None,
        help=(
            "Topic name (e.g. recovery, install, unlock, diag, fleet, "
            "re, sdcard, firmware, tuning, security, weapons, "
            "bench, support, getting-started). Omit to list available "
            "topics. Common aliases also work: diagnose, scan, backup, "
            "verify-mining, sd-card-write, space-heater, support-bundle."
        ),
    )
    p.add_argument(
        "--format",
        dest="help_format",
        choices=("rich", "md", "plain"),
        default="rich",
        help="Output format (default: rich; use md for Markdown, plain for ANSI-free).",
    )
    p.set_defaults(func=run)


# --- entrypoint ------------------------------------------------------


def run(args: argparse.Namespace) -> None:
    fmt = getattr(args, "help_format", "rich")
    topic_name = getattr(args, "topic", None)

    # Force plain when output is piped to a file / non-tty unless the
    # operator explicitly asked for rich/md. This keeps `dcent help foo
    # | less` readable.
    if fmt == "rich" and not sys.stdout.isatty():
        fmt = "plain"

    if topic_name is None:
        _print_topic_list(fmt)
        return

    canonical_name, topic = resolve_topic_name(topic_name)
    if topic is None:
        _print_unknown(topic_name, fmt)
        return

    alias = topic_name if canonical_name != topic_name else None
    _print_topic(canonical_name, topic, fmt, alias=alias)


# --- index (no topic) ------------------------------------------------


def _print_topic_list(fmt: str) -> None:
    names = list_topics()
    rows = [
        (
            n,
            TOPIC_REGISTRY[n].title,
            TOPIC_REGISTRY[n].summary,
            aliases_for_topic(n),
        )
        for n in names
    ]

    if fmt == "md":
        print("# dcent help — topic taxonomy\n")
        print(
            "Run `dcent help <topic>` for a curated workflow. "
            "Run `dcent --help` for the flat list of every subcommand.\n"
        )
        print("| Topic | Title | Common aliases |")
        print("| --- | --- | --- |")
        for name, title, _summary, aliases in rows:
            alias_text = ", ".join(f"`{a}`" for a in aliases[:4])
            print(f"| `{name}` | {title} | {alias_text} |")
        print()
        print(
            f"Aliases resolve locally only ({len(TOPIC_ALIASES)} total); "
            "they never contact a miner.\n"
        )
        for name, title, summary, _aliases in rows:
            print(f"## {name}\n\n**{title}**\n\n{summary}\n")
        return

    if fmt == "plain":
        print("dcent help — topic taxonomy")
        print("=" * 40)
        print()
        print(
            "Run `dcent help <topic>` for a curated workflow. "
            "Run `dcent --help` for the flat list of every subcommand."
        )
        print()
        width = max(len(n) for n in names)
        for name, title, _summary, aliases in rows:
            alias_note = f"  aliases: {', '.join(aliases[:4])}" if aliases else ""
            print(f"  {name.ljust(width)}  {title}{alias_note}")
        print()
        print(f"Topics: {' | '.join(names)}")
        print(
            "Common aliases: diagnose | scan | backup | verify-mining | "
            "sd-card-write | space-heater | support-bundle"
        )
        return

    # rich
    console = Console()
    table = Table(
        title="dcent help — topic taxonomy",
        title_style="bold cyan",
        show_lines=False,
        header_style="bold magenta",
    )
    table.add_column("Topic", style="bold green", no_wrap=True)
    table.add_column("Title", style="white")
    table.add_column("Aliases", style="cyan")
    table.add_column("Summary", style="dim white")
    for name, title, summary, aliases in rows:
        # Trim long summaries for the index — full summary appears on
        # the per-topic page.
        short = summary if len(summary) <= 110 else summary[:107] + "..."
        table.add_row(name, title, ", ".join(aliases[:4]), short)
    console.print(table)
    console.print(
        Text.assemble(
            ("\nRun ", "dim"),
            ("dcent help <topic>", "bold green"),
            (" for a curated workflow. Run ", "dim"),
            ("dcent --help", "bold green"),
            (" for the flat list of every subcommand.\n", "dim"),
        )
    )


# --- single topic ----------------------------------------------------


def _format_command_list(commands: list[str]) -> str:
    if not commands:
        return "(none)"
    # Bullet list, one per line.
    return "\n".join(f"  • dcent {c}" for c in commands)


def _print_topic(
    name: str,
    topic: HelpTopic,
    fmt: str,
    *,
    alias: str | None = None,
) -> None:
    if fmt == "md":
        print(f"# dcent help {name}\n")
        if alias:
            print(f"> Alias `{alias}` resolved to `{name}`.\n")
        print(f"**{topic.title}**\n")
        print(f"{topic.summary}\n")
        print("## Commands in this topic\n")
        for c in topic.commands_in_topic:
            print(f"- `dcent {c}`")
        print("\n## Workflow example\n")
        print("```bash")
        print(topic.workflow_example)
        print("```\n")
        if topic.see_also:
            print("## See also\n")
            for s in topic.see_also:
                print(f"- `dcent help {s}`")
            print()
        return

    if fmt == "plain":
        print(f"dcent help {name}")
        print("=" * (len(name) + 11))
        print()
        if alias:
            print(f"Alias {alias!r} resolved to topic {name!r}.")
            print()
        print(topic.title)
        print()
        print(topic.summary)
        print()
        print("Commands in this topic:")
        print(_format_command_list(topic.commands_in_topic))
        print()
        print("Workflow example:")
        print("-" * 17)
        print(topic.workflow_example)
        print()
        if topic.see_also:
            print(f"See also: {' | '.join('dcent help ' + s for s in topic.see_also)}")
        return

    # rich
    console = Console()
    header_text = Text()
    if alias:
        header_text.append("Alias ", style="dim")
        header_text.append(alias, style="bold cyan")
        header_text.append(" resolved to this topic.\n\n", style="dim")
    header_text.append(f"{topic.title}\n\n", style="bold white")
    header_text.append(topic.summary, style="dim white")
    console.print(
        Panel(
            header_text,
            title=f"[bold cyan]dcent help {name}[/bold cyan]",
            border_style="cyan",
        )
    )

    cmd_table = Table(
        title="Commands in this topic",
        title_style="bold green",
        show_header=False,
        box=None,
        pad_edge=False,
    )
    cmd_table.add_column("Command", style="bold green")
    for c in topic.commands_in_topic:
        cmd_table.add_row(f"dcent {c}")
    console.print(cmd_table)
    console.print()

    console.print(
        Panel(
            topic.workflow_example,
            title="[bold yellow]Workflow example[/bold yellow]",
            border_style="yellow",
        )
    )

    if topic.see_also:
        see = Text("See also: ", style="dim")
        for i, s in enumerate(topic.see_also):
            if i:
                see.append(" | ", style="dim")
            see.append(f"dcent help {s}", style="bold green")
        console.print(see)


# --- unknown topic ---------------------------------------------------


def _print_unknown(query: str, fmt: str) -> None:
    suggestions = suggest_topics(query)
    if fmt == "md":
        print(f"# Unknown topic: `{query}`\n")
        if suggestions:
            print("Did you mean:\n")
            for s in suggestions:
                print(f"- `dcent help {s}`")
        else:
            print("Run `dcent help` to see the list of available topics.")
        print()
        return

    if fmt == "plain":
        print(f"Unknown topic: {query}")
        if suggestions:
            print("Did you mean:")
            for s in suggestions:
                print(f"  dcent help {s}")
        else:
            print("Run `dcent help` to see the list of available topics.")
        print(f"\nAll topics: {' | '.join(list_topics())}")
        return

    console = Console()
    console.print(f"[red]Unknown topic:[/red] [bold]{query}[/bold]")
    if suggestions:
        console.print("[dim]Did you mean:[/dim]")
        for s in suggestions:
            console.print(f"  [bold green]dcent help {s}[/bold green]")
    else:
        console.print(
            "[dim]Run [/dim][bold green]dcent help[/bold green]"
            "[dim] to see the list of available topics.[/dim]"
        )
    console.print(f"\n[dim]All topics:[/dim] {' | '.join(list_topics())}")


# --- internal: invariant guard ---------------------------------------


def _assert_personas_covered() -> None:
    """Internal sanity: every persona in EXPECTED_TOPICS has a topic.

    Imported by tests; the CLI never raises this in normal operation.
    """
    missing = [t for t in EXPECTED_TOPICS if t not in TOPIC_REGISTRY]
    if missing:
        raise AssertionError(
            "Help topic registry missing personas: " + ", ".join(missing)
        )
