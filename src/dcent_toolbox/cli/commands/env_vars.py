# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""env-vars command — list DCENT_* environment-variable gates.

Operators repeatedly have to memorize gates like ``DCENT_AM2_SKIP_FAST_UART``,
``DCENT_AM3_BB_DSPIC_EARLY_ENABLE``, ``DCENT_CV1835_EMMC_PROVEN`` etc.
This command surfaces the central :mod:`dcent_toolbox.core.env_registry`
catalogue so they stop reading the project docs to find the right gate.

Examples
--------
    dcent env-vars                              # all gates, table
    dcent env-vars --scope hal                  # hashboard / runtime gates
    dcent env-vars --safety destructive         # only the dangerous ones
    dcent env-vars --currently-set              # only gates set in env
    dcent env-vars --name 'DCENT_AM2_*'         # glob filter
    dcent env-vars --format json | jq           # machine-readable
    dcent env-vars --format md > docs/env.md    # Markdown table
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import io
import json
import os
import sys

from rich.console import Console
from rich.table import Table

from dcent_toolbox.core.env_registry import (
    ENV_GATES,
    EnvGate,
)

_SCOPES = ("core", "install", "tui", "hal", "recovery", "build", "audio", "banner", "all")
_SAFETY_LEVELS = ("safe", "lab", "destructive", "dev-only", "all")
_FORMATS = ("table", "json", "md", "csv")

_SAFETY_STYLE = {
    "safe": "green",
    "lab": "yellow",
    "destructive": "bold red",
    "dev-only": "cyan",
}


def register(subparsers: argparse._SubParsersAction) -> None:
    p = subparsers.add_parser(
        "env-vars",
        help="List DCENT_* environment-variable gates with scope/default/effect/safety",
        description=(
            "List every DCENT_* environment-variable gate recognised by the "
            "toolbox + sibling dcentrald source. Filter by scope, safety, "
            "name pattern, or currently-set state. Output is human-readable "
            "table by default, with Markdown and JSON modes for docs and "
            "automation."
        ),
    )
    p.add_argument(
        "--scope",
        choices=_SCOPES,
        default="all",
        help="Restrict to gates in this subsystem (default: all)",
    )
    p.add_argument(
        "--safety",
        choices=_SAFETY_LEVELS,
        default="all",
        help="Restrict to gates with this safety classification (default: all)",
    )
    p.add_argument(
        "--format",
        choices=_FORMATS,
        default="table",
        help=(
            "Output format (default: table — Rich; md = Markdown table; "
            "json = machine-readable list; csv = flat rows). The global "
            "--json / --csv flags are also honored and override this."
        ),
    )
    p.add_argument(
        "--currently-set",
        action="store_true",
        help="Only show gates that are currently present in os.environ",
    )
    p.add_argument(
        "--name",
        default=None,
        help="Glob pattern to filter gate names (case-insensitive, e.g. 'DCENT_AM2_*')",
    )
    p.set_defaults(func=run)


def filter_gates(
    gates: list[EnvGate] | tuple[EnvGate, ...],
    *,
    scope: str = "all",
    safety: str = "all",
    name: str | None = None,
    currently_set: bool = False,
    env: dict[str, str] | None = None,
) -> list[EnvGate]:
    """Apply the CLI's filter set to a gate list and return matches.

    Pure function — no I/O. ``env`` defaults to ``os.environ`` but can
    be injected for tests.
    """
    if env is None:
        env = dict(os.environ)
    pattern = name.upper() if name else None
    out: list[EnvGate] = []
    for gate in gates:
        if scope != "all" and gate.scope != scope:
            continue
        if safety != "all" and gate.safety != safety:
            continue
        if pattern is not None and not fnmatch.fnmatchcase(gate.name.upper(), pattern):
            continue
        if currently_set and gate.name not in env:
            continue
        out.append(gate)
    return out


def _render_table(console: Console, gates: list[EnvGate]) -> None:
    table = Table(
        title=f"DCENT environment-variable gates ({len(gates)})",
        show_lines=False,
    )
    table.add_column("Name", style="bold", no_wrap=True)
    table.add_column("Scope", style="cyan", no_wrap=True)
    table.add_column("Safety", no_wrap=True)
    table.add_column("Default", no_wrap=True)
    table.add_column("Set?", no_wrap=True)
    table.add_column("Since", no_wrap=True)
    table.add_column("Effect")

    for gate in gates:
        is_set = gate.name in os.environ
        set_marker = "[bold green]yes[/bold green]" if is_set else "[dim]no[/dim]"
        safety_style = _SAFETY_STYLE.get(gate.safety, "")
        safety_cell = f"[{safety_style}]{gate.safety}[/{safety_style}]" if safety_style else gate.safety
        since_cell = gate.since if gate.since else "—"
        table.add_row(
            gate.name,
            gate.scope,
            safety_cell,
            gate.default,
            set_marker,
            since_cell,
            gate.effect,
        )

    console.print(table)


def _render_md(gates: list[EnvGate]) -> str:
    """Render the gate list as a GitHub-flavoured Markdown table."""
    lines = [
        "| Name | Scope | Safety | Default | Since | Effect | Source |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for gate in gates:
        src = gate.referenced_in_file or "—"
        # Escape pipe characters so the row stays parseable.
        effect = gate.effect.replace("|", "\\|")
        default = gate.default.replace("|", "\\|")
        since = (gate.since or "—").replace("|", "\\|")
        lines.append(
            f"| `{gate.name}` | {gate.scope} | {gate.safety} | "
            f"`{default}` | {since} | {effect} | `{src}` |"
        )
    return "\n".join(lines) + "\n"


def _render_json(gates: list[EnvGate]) -> str:
    payload = [
        {
            "name": gate.name,
            "scope": gate.scope,
            "default": gate.default,
            "effect": gate.effect,
            "safety": gate.safety,
            "referenced_in_file": gate.referenced_in_file,
            "since": gate.since,
            "currently_set": gate.name in os.environ,
        }
        for gate in gates
    ]
    return json.dumps(payload, indent=2)


def _render_csv(gates: list[EnvGate]) -> str:
    """Render the gate list as a flat CSV row set (tabular data)."""
    out = io.StringIO()
    fieldnames = [
        "name",
        "scope",
        "safety",
        "default",
        "since",
        "effect",
        "referenced_in_file",
        "currently_set",
    ]
    writer = csv.DictWriter(out, fieldnames=fieldnames)
    writer.writeheader()
    for gate in gates:
        writer.writerow({
            "name": gate.name,
            "scope": gate.scope,
            "safety": gate.safety,
            "default": gate.default,
            "since": gate.since or "",
            "effect": gate.effect,
            "referenced_in_file": gate.referenced_in_file or "",
            "currently_set": gate.name in os.environ,
        })
    return out.getvalue()


def _resolve_output_format(args: argparse.Namespace) -> str:
    """Reconcile the local ``--format`` with the global ``--json``/``--csv``.

    The global flags (dest ``output_format``) share the "never a silent
    table" contract: an explicit ``--json`` / ``--csv`` must win over the
    command-local ``--format`` default so ``dcent env-vars --csv`` is not
    a silent no-op that prints a Rich table. When no global format flag is
    set (default ``table``), the local ``--format`` is authoritative.
    """
    local = getattr(args, "format", "table") or "table"
    global_fmt = getattr(args, "output_format", "table")
    if global_fmt in ("json", "csv"):
        return global_fmt
    return local


def run(args: argparse.Namespace) -> None:
    console = Console()
    gates = filter_gates(
        ENV_GATES,
        scope=args.scope,
        safety=args.safety,
        name=args.name,
        currently_set=args.currently_set,
    )

    fmt = _resolve_output_format(args)
    if fmt == "json":
        sys.stdout.write(_render_json(gates) + "\n")
    elif fmt == "md":
        sys.stdout.write(_render_md(gates))
    elif fmt == "csv":
        sys.stdout.write(_render_csv(gates))
    else:
        _render_table(console, gates)
