# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Shared CLI options and target resolution wiring."""

from __future__ import annotations

import argparse

from dcent_toolbox.core.miner import Miner
from dcent_toolbox.utils.targets import resolve_targets


def add_target_args(parser: argparse.ArgumentParser) -> None:
    """Add standard target arguments to a subparser."""
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "targets", nargs="*", default=[],
        help="Target IPs, CIDR ranges, or CSV files",
    )
    group.add_argument(
        "-t", "--target", action="append", dest="target_list",
        help="Target spec (can be specified multiple times)",
    )


def add_global_args(parser: argparse.ArgumentParser) -> None:
    """Add global options that apply to all commands."""
    parser.add_argument(
        "--json", dest="output_format", action="store_const",
        const="json", default="table",
        help="Output as JSON",
    )
    parser.add_argument(
        "--csv", dest="output_format", action="store_const", const="csv",
        help="Output as CSV",
    )
    parser.add_argument(
        "--concurrency", type=int, default=10,
        help="Max parallel operations (default: 10)",
    )
    parser.add_argument(
        "--timeout", type=float, default=30.0,
        help="Per-operation timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "-p", "--password", default=None,
        help="Default miner password",
    )
    parser.add_argument(
        "-y", "--yes", action="store_true",
        help="Skip confirmation prompts",
    )
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Verbose output",
    )
    parser.add_argument(
        "-q", "--quiet", action="store_true",
        help="Quiet output (warnings/errors only)",
    )


def _add_available_aliases(
    parser: argparse.ArgumentParser,
    option_strings: tuple[str, ...],
    **kwargs,
) -> None:
    """Add the non-conflicting option strings from one logical global arg.

    Subcommands get suppressed defaults so a root-level global such as
    ``dcent --json scan --plan`` is not overwritten by an absent subcommand
    default. If a command already owns ``-p`` or ``--json``, we leave that
    spelling alone and add only any remaining non-conflicting spelling.
    """
    existing = parser._option_string_actions  # argparse has no public lookup.
    available = [opt for opt in option_strings if opt not in existing]
    if not available:
        return
    parser.add_argument(*available, default=argparse.SUPPRESS, **kwargs)


def add_global_arg_aliases(parser: argparse.ArgumentParser) -> None:
    """Allow root global flags to appear after a command/subcommand.

    ``argparse`` only recognises root parser options before the subcommand.
    The public docs and normal CLI muscle memory use forms such as
    ``dcent scan --plan --json`` and ``dcent tune profiles --csv``. These
    aliases preserve the same namespace destinations without changing
    commands that already define a local option with the same spelling.
    """
    _add_available_aliases(
        parser,
        ("--json",),
        dest="output_format",
        action="store_const",
        const="json",
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("--csv",),
        dest="output_format",
        action="store_const",
        const="csv",
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("--concurrency",),
        dest="concurrency",
        type=int,
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("--timeout",),
        dest="timeout",
        type=float,
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("-p", "--password"),
        dest="password",
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("-y", "--yes"),
        dest="yes",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("-v", "--verbose"),
        dest="verbose",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    _add_available_aliases(
        parser,
        ("-q", "--quiet"),
        dest="quiet",
        action="store_true",
        help=argparse.SUPPRESS,
    )


# ----------------------------------------------------------------------
# Shared destructive-write confirmation gate
# ----------------------------------------------------------------------

# Three-way result of :func:`confirmation_gate`. The caller branches on
# these instead of re-deriving the flash/install gate logic per command.
CONFIRM_PROCEED = "proceed"
CONFIRM_NEEDS_CONFIRMATION = "needs_confirmation"
CONFIRM_CANCELLED = "cancelled"


def confirmation_gate(
    args: argparse.Namespace,
    *,
    action: str,
    warning: str | None = None,
    console=None,
) -> str:
    """Shared confirmation gate for destructive live-hardware writes.

    Mirrors the canonical flash/install gate (see
    ``cli/commands/flash.py`` ``run()``): a state-changing write must be
    explicitly authorised. Centralising it means ``fan set``, ``harden``,
    etc. cannot silently drift from the established ``--yes`` convention.

    The caller MUST branch on ``--dry-run`` (which never writes) *before*
    calling this — the gate only governs the real execution path.

    Returns one of:

    * :data:`CONFIRM_PROCEED` — ``--yes`` was passed, or the operator
      confirmed at an interactive prompt. The caller may write.
    * :data:`CONFIRM_NEEDS_CONFIRMATION` — structured (``--json`` /
      ``--csv``) output without ``--yes``. The caller MUST emit its own
      ``confirmation_required`` envelope and MUST NOT write. This keeps
      machine-readable callers fail-closed: ``--yes`` is never bypassed.
    * :data:`CONFIRM_CANCELLED` — interactive operator declined. The
      caller should return without writing.
    """
    fmt = getattr(args, "output_format", "table")
    if getattr(args, "yes", False):
        return CONFIRM_PROCEED
    if fmt in ("json", "csv"):
        return CONFIRM_NEEDS_CONFIRMATION
    if console is None:
        from rich.console import Console

        console = Console()
    console.print(f"\n[bold yellow]{action}[/bold yellow]")
    if warning:
        console.print(f"[yellow]{warning}[/yellow]")
    try:
        confirm = input("Continue? [y/N] ")
    except EOFError:
        confirm = ""
    if confirm.strip().lower() not in ("y", "yes"):
        console.print("[yellow]Cancelled[/yellow]")
        return CONFIRM_CANCELLED
    return CONFIRM_PROCEED


# ----------------------------------------------------------------------
# Discovery funnel — "Next: dcent doctor <ip>"
# ----------------------------------------------------------------------


def print_doctor_next_step(console, ips) -> None:
    """Print the canonical ``dcent doctor`` next-step funnel line.

    ``dcent doctor`` is the canonical first step for any miner, but that
    promise was only enforced in ``--help`` text — the commands an
    operator actually types first (``scan`` / ``detect`` / ``fingerprint``
    / ``info``) emitted no nudge toward it. This prints one dim hint line.

    Table/interactive path ONLY — callers must never invoke it for
    ``--json`` / ``--csv`` output, which stays machine-clean.
    """
    ips = [ip for ip in ips if ip]
    if not ips:
        return
    if len(ips) == 1:
        console.print(
            f"\n[dim]Next:[/dim] dcent doctor {ips[0]}   "
            "[dim]· full read-only triage (the canonical first step)[/dim]"
        )
    else:
        console.print(
            "\n[dim]Next:[/dim] dcent doctor <ip>   "
            "[dim]· full read-only triage of any miner above "
            "(the canonical first step)[/dim]"
        )


def get_targets(args: argparse.Namespace) -> list[Miner]:
    """Resolve targets from parsed args."""
    targets = []
    if hasattr(args, "target_list") and args.target_list:
        targets.extend(args.target_list)
    if hasattr(args, "targets") and args.targets:
        targets.extend(args.targets)
    return resolve_targets(targets)
