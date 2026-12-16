# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""``dcent identify`` — "Which Antminer do I have?" question walk.

The step BEFORE ``dcent preflight --model``: for a user holding a miner and
a sticker (or a web UI), this walks cooling → series → model string →
control board → hashboard count, then ranks candidate board targets from
the DCENT_OS hardware registry and authenticated stock boot inputs.
Each candidate carries its support or evidence status and a next step.

Modes:
* interactive (default, on a terminal): rich prompts, plain-language;
* ``--answers cooling=air,series=s19-generation,model=S19j Pro`` — fully
  non-interactive for scripting (also used when stdin is not a TTY with
  ``--answers`` required then);
* ``--json`` / ``--markdown`` output like the other first-touch commands.

Read-only: no network or device contact.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Optional

from rich.console import Console
from rich.prompt import Prompt
from rich.table import Table

from dcent_toolbox.core.identify_miner import (
    SERIES_CHOICES,
    AnswersError,
    identify_from_answers,
    parse_answers,
    run_interactive,
    suggest_next_step,
)

_CONFIDENCE_STYLE = {"high": "green", "medium": "yellow", "low": "cyan"}


def register(subparsers: argparse._SubParsersAction) -> None:
    """argparse register hook — wired in by ``cli/commands/__init__.py``."""
    p = subparsers.add_parser(
        "identify",
        help=(
            "'Which Antminer do I have?' — a short question walk that maps "
            "your answers to board targets with honest support tiers"
        ),
        description=(
            "Answer a few plain questions (cooling, sticker series, exact "
            "model, control board, hashboard count) for Bitcoin Antminers to get the candidate "
            "board targets from the DCENT_OS hardware registry and authenticated "
            "stock boot inputs. Each candidate includes its support or evidence "
            "status and a next step. This read-only command runs offline. "
            "Use --answers for scripting."
        ),
    )
    p.add_argument(
        "--answers",
        default=None,
        help=(
            "Non-interactive answers, comma-separated key=value: "
            "cooling=air|hydro|immersion|unsure, "
            f"series={'|'.join(SERIES_CHOICES)}, "
            "model=<sticker text>, control_board=xilinx|amlogic|beaglebone|"
            "cvitek|stm32|unsure, hashboards=1|2|3|unsure. Any subset."
        ),
    )
    fmt_group = p.add_mutually_exclusive_group()
    fmt_group.add_argument(
        "--json",
        dest="id_format",
        action="store_const",
        const="json",
        help="Emit JSON (scripting).",
    )
    fmt_group.add_argument(
        "--markdown",
        dest="id_format",
        action="store_const",
        const="markdown",
        help="Emit Markdown (support bundle).",
    )
    p.set_defaults(id_format=None)
    p.set_defaults(func=run)


def _rich_ask(prompt: str, choices: list[str]) -> str:
    """Interactive prompt: numbered menu when choices exist, free text else."""
    console = Console()
    if not choices:
        answer = Prompt.ask(f"[bold]{prompt}[/bold]", default="", show_default=False)
        return (answer or "").strip()
    pretty = [c if c != "unsure" else "unsure / skip" for c in choices]
    console.print(f"[bold]{prompt}[/bold]")
    for i, label in enumerate(pretty, start=1):
        console.print(f"  [cyan]{i}[/cyan]. {label}")
    while True:
        raw = Prompt.ask("  Answer (number or name)", default="unsure", show_default=True)
        raw_l = (raw or "").strip().lower()
        if raw_l in choices:
            return raw_l
        if raw_l.isdigit() and 1 <= int(raw_l) <= len(choices):
            return choices[int(raw_l) - 1]
        console.print(
            f"  [red]{raw!r} is not one of the options — try again "
            "(or press Enter for unsure).[/red]"
        )


def _render_rich(result, console: Console) -> None:  # noqa: ANN001 - dataclass
    console.print(
        "[bold]Which Antminer do I have?[/bold] — matching your answers "
        "against the DCENT_OS hardware registry and authenticated stock boot inputs."
    )
    console.print()
    if result.conflict and not result.candidates:
        console.print(f"[red]{result.conflict}[/red]")
        console.print()
        console.print(
            "[cyan]Registry coverage:[/cyan] see the published Antminer "
            "coverage table (ANTMINER-COVERAGE.md in the DCENT_OS repo) for "
            "every board DCENT_OS knows today."
        )
        return

    style = _CONFIDENCE_STYLE.get(result.confidence, "cyan")
    n = len(result.candidates)
    console.print(
        f"Confidence: [{style}]{result.confidence}[/{style}] "
        f"({n} candidate{'s' if n != 1 else ''})"
    )
    if result.confidence == "low":
        console.print(
            "  (broad match — answer the control-board question, or type the "
            "exact sticker model, to narrow it)"
        )
    console.print()
    table = Table(title="Candidates", title_justify="left", show_lines=False)
    table.add_column("#", width=3)
    table.add_column("Likely model", style="bold")
    table.add_column("Board target")
    table.add_column("Control board")
    table.add_column("DCENT_OS support (honest)")
    for i, cand in enumerate(result.candidates[:10], start=1):
        tier_style = {
            "INSTALLABLE": "green",
            "ENGINE-BETA": "yellow",
            "MANAGEMENT-ONLY": "red",
        }.get(cand.tier, "white")
        table.add_row(
            str(i),
            cand.pretty_model,
            cand.board_target,
            cand.platform_label or "—",
            f"[{tier_style}]{cand.support_label}[/{tier_style}]",
        )
    console.print(table)
    console.print()
    top = result.candidates[0]
    console.print(f"[bold]What to check next:[/bold] {suggest_next_step(top)}")
    if result.candidates and len(result.candidates) > 1:
        console.print(
            "To pick between the candidates, run `dcent fingerprint <ip>` "
            "against the powered-on miner — it reads the exact control board."
        )
    if result.hashboard_note:
        console.print(f"[cyan]Note:[/cyan] {result.hashboard_note}")
    console.print(
        "[dim]Support tiers come from the generated registry matrix; this "
        "command never claims installability beyond it.[/dim]"
    )


def _render_markdown(result) -> str:  # noqa: ANN001 - dataclass
    lines = ["# dcent identify", ""]
    for k, v in sorted(result.answers.items()):
        if v:
            lines.append(f"- {k}: `{v}`")
    lines.append(f"- confidence: **{result.confidence}**")
    lines.append("")
    if result.conflict and not result.candidates:
        lines.append(f"**No registry match.** {result.conflict}")
        return "\n".join(lines) + "\n"
    lines += [
        "| # | Likely model | Board target | Control board | Support | Next step |",
        "|---|---|---|---|---|---|",
    ]
    for i, cand in enumerate(result.candidates, start=1):
        nxt = suggest_next_step(cand).replace("|", "\\|")
        lines.append(
            f"| {i} | {cand.pretty_model} | `{cand.board_target}` | "
            f"{cand.platform_label or '—'} | {cand.support_label} | {nxt} |"
        )
    if result.hashboard_note:
        lines.append("")
        lines.append(f"Note: {result.hashboard_note}")
    return "\n".join(lines) + "\n"


def run(args: argparse.Namespace) -> None:
    console = Console()
    answers_raw: Optional[str] = getattr(args, "answers", None)

    if answers_raw is not None:
        try:
            answers = parse_answers(answers_raw)
        except AnswersError as exc:
            console.print(f"[red]--answers problem:[/red] {exc}")
            raise SystemExit(2) from exc
        if not answers:
            console.print(
                "[red]--answers is empty[/red] — give at least one "
                "key=value (e.g. --answers series=s19-generation)."
            )
            raise SystemExit(2)
        result = identify_from_answers(answers)
    else:
        if not sys.stdin.isatty():
            console.print(
                "[red]No --answers given and stdin is not a terminal[/red] — "
                "the interactive walk needs a TTY. Use e.g. "
                "`dcent identify --answers cooling=air,series=s19-generation`."
            )
            raise SystemExit(2)
        console.print(
            "[bold]Let's figure out which Antminer you have.[/bold] I'll ask "
            "a few short questions — look at the miner's sticker, or its web "
            "interface (System/Overview page). 'unsure' is always allowed; "
            "I'll stay honest about what the answers can and cannot tell us."
        )
        console.print()
        result = run_interactive(_rich_ask)

    fmt = getattr(args, "id_format", None)
    if fmt is None:
        global_fmt = getattr(args, "output_format", "table")
        if global_fmt == "json":
            fmt = "json"
    if fmt == "json":
        print(json.dumps(result.to_dict(), indent=2))
    elif fmt == "markdown":
        print(_render_markdown(result))
    else:
        _render_rich(result, console)
    # Identification never fails the process: even a conflict is a valid,
    # honest answer. Exit 0 unless the answers themselves were malformed
    # (handled above with exit 2).
    raise SystemExit(0)
