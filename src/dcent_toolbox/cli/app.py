# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Main CLI entrypoint — banner, dispatch, global options."""

from __future__ import annotations

import argparse
import os
import sys

from rich.console import Console

from dcent_toolbox import __version__
from dcent_toolbox.cli import banner
from dcent_toolbox.cli.commands import register_all
from dcent_toolbox.cli.common import add_global_args
from dcent_toolbox.cli.error_handler import (
    format_argparse_error,  # noqa: F401 — re-exported for downstream callers
    next_step_hint,
    suggest_command,
)
from dcent_toolbox.utils.logging import setup_logging


def _typed_top_level_command(
    argv: list[str], command_names: list[str]
) -> str | None:
    """Return the first positional token in ``argv`` that looks like an
    attempted top-level command but isn't in ``command_names``.

    Skips global flags (``--json``, ``--quiet``, etc.) and their values.
    Returns ``None`` when nothing looks like a typo'd subcommand.
    """
    # Flags that take a value (rough — we just need to skip the value
    # to avoid mis-classifying it as a command).
    flag_with_value = {
        "-p",
        "--password",
        "--concurrency",
        "--timeout",
    }
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok.startswith("-"):
            # Handle "--flag=value" and "--flag value" forms.
            if "=" not in tok and tok in flag_with_value:
                i += 2
                continue
            i += 1
            continue
        # First non-flag positional. If it's a known command, no
        # typo; if not, this is our candidate.
        if tok in command_names:
            return None
        return tok
    return None


def _collect_command_names(parser: argparse.ArgumentParser) -> list[str]:
    """Introspect ``parser`` and return the registered top-level subcommand
    names. Used by the did-you-mean error handler so the registry never
    drifts from the actual argparse surface.
    """
    names: list[str] = []
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for choice in action.choices.keys():
                names.append(str(choice))
    # Deduplicate while preserving order.
    seen: set[str] = set()
    out: list[str] = []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def main(argv: list[str] | None = None) -> None:
    """Main CLI entrypoint."""
    # Ensure UTF-8 output on Windows
    if sys.platform == "win32":
        os.environ.setdefault("PYTHONIOENCODING", "utf-8")
        for stream in (sys.stdout, sys.stderr):
            reconfigure = getattr(stream, "reconfigure", None)
            if callable(reconfigure):
                try:
                    reconfigure(encoding="utf-8", errors="replace")
                except Exception:
                    pass

    console = Console()

    parser = argparse.ArgumentParser(
        prog="dcent",
        description="DCENTos Toolbox — Open-source Bitcoin miner management CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
For category help, run `dcent help <topic>`.
Topics: recovery | install | unlock | diag | fleet | re | sdcard
      | firmware | tuning | security | weapons | getting-started
      | bench | support

Target specs (any command accepting <targets>):
  Single IP:    192.168.1.100
  CIDR:         192.168.1.0/24
  Range:        192.168.1.100-120
  CSV file:     miners.csv
  Multiple:     -t 192.168.1.0/24 -t 10.0.0.0/24

Quick examples:
  dcent doctor 192.168.1.100                   # CANONICAL FIRST STEP — full triage of any miner
  dcent help recovery                          # narrative for bricked-miner workflow
  dcent scan                                   # neighbour-first discover
  dcent unlock 192.168.1.100 --plan            # dry-run unlock
  dcent install 192.168.1.100 --plan --json    # proof-ladder JSON install plan
  dcent tui                                    # keygen-aesthetic dashboard (R to scan)
  dcent nfo                                    # the scene NFO — greets, install notes, crew

New here? Run `dcent doctor <ip>` first — it is the canonical first step
for every miner (8 read-only checks, never destructive, tells you what
to run next).

Support: https://d-central.tech/fund/
        """,
    )

    add_global_args(parser)
    parser.add_argument(
        "--version",
        action="version",
        version=f"dcent-toolbox {__version__}",
        help="Show the dcent-toolbox version and exit",
    )

    # metavar collapses the ~70-name brace wall in the top-level usage line and
    # in argparse's invalid-choice error, so the NFO-voice did-you-mean hint is
    # what the user actually sees. Per-command `--help` is unaffected.
    subparsers = parser.add_subparsers(
        dest="command", metavar="<command>", help="Command to run"
    )
    register_all(subparsers)

    # Wrap argparse parsing in our error handler so an "invalid choice"
    # (typo'd top-level command) gets the NFO-voice did-you-mean output
    # instead of argparse's terse default. We intercept SystemExit (which
    # argparse raises on error) — banner output is NOT emitted because
    # banner.show() is only reached on a successful parse path below.
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse prints its raw message to stderr BEFORE raising
        # SystemExit. We only enrich the message when the exit code
        # indicates an actual error (== 2) AND the typo'd command is
        # recoverable. Otherwise we re-raise so --help / --version /
        # other clean exits keep their current behaviour.
        if exc.code == 2:
            command_names = _collect_command_names(parser)
            effective_argv = argv if argv is not None else sys.argv[1:]
            typed = _typed_top_level_command(effective_argv, command_names)
            if typed:
                matches = suggest_command(typed, command_names)
                hint_lines: list[str] = []
                hint_lines.append(f"dcent: '{typed}' is not a dcent command.")
                if matches:
                    hint_lines.append(
                        "   did you mean: " + ", ".join(matches)
                    )
                hint_lines.append(
                    "   try:          dcent help    ·    "
                    "dcent --help    ·    dcent help getting-started"
                )
                print("\n" + "\n".join(hint_lines), file=sys.stderr)
        raise

    # Setup logging
    setup_logging(
        verbose=getattr(args, "verbose", False),
        quiet=getattr(args, "quiet", False),
    )

    # Glowing DCENTRAL banner + 15-line boot sequence.
    # banner.show() handles all suppression: --quiet, --json/--csv,
    # NO_COLOR, DCENT_NO_BANNER, non-tty stdout, and pytest.
    banner.show(args, console=console)

    if not args.command:
        parser.print_help()
        # Wave-4 audit MED-2: respect --quiet and machine-readable
        # output formats. The dep-check decoration unconditionally
        # printed even when banner.show() correctly suppressed itself.
        quiet = getattr(args, "quiet", False)
        fmt = getattr(args, "output_format", "table")
        if not quiet and fmt == "table":
            console.print()
            _print_dep_check(console)
        return

    # Dispatch to command
    if hasattr(args, "func"):
        try:
            rc = args.func(args)
        except KeyboardInterrupt:
            console.print("\n[yellow]Interrupted[/yellow]")
            sys.exit(130)
        except Exception as e:
            console.print(f"\n[red]Error: {e}[/red]")
            # Surface a canonical next-step hint when one matches the
            # known (command, error-class) catalog. Plain stderr output;
            # banner/FX are explicitly bypassed because we may be in
            # JSON/CSV mode and must stay machine-readable-friendly.
            error_kind = _classify_dispatch_exception(e)
            hint = next_step_hint(
                getattr(args, "command", None),
                proof_state=None,
                error_kind=error_kind,
            )
            if hint:
                print(f"hint: {hint}", file=sys.stderr)
            if getattr(args, "verbose", False):
                console.print_exception()
            sys.exit(1)
        # REL-10: a command handler MAY return a non-zero int to signal
        # that the operation as a whole FAILED (e.g. `scan` errored, or
        # every target of a read command was unreachable) so that
        # `dcent scan ... || alert` fires correctly. Handlers that return
        # None (the default) OR a bool are treated as success (exit 0) —
        # the machine-readable envelope has already been printed to stdout
        # by the handler regardless of exit code, so JSON/CSV consumers are
        # unaffected. `bool` is excluded because it subclasses `int` and a
        # handler returning True/False is not signalling an exit code.
        # This also (correctly) surfaces the exit codes that
        # `import_profile.run()` already documents itself as returning.
        if isinstance(rc, int) and not isinstance(rc, bool) and rc != 0:
            sys.exit(rc)
        # Cracktro curtain call — parting demoscene card on the same
        # interactive paths the entry banner showed on. The gate fails
        # closed (no card in JSON/CSV/piped/pytest paths). Skipped above
        # on the non-zero exit path so a failed command doesn't emit a
        # celebratory parting card.
        _maybe_show_exit_card(console)
    else:
        parser.print_help()


def _maybe_show_exit_card(console: Console) -> None:
    """Print the cracktro exit card iff the entry banner would show.

    Best-effort and never raises: a parting card must not be able to
    fail a command that already succeeded.
    """
    try:
        from dcent_toolbox.tui.widgets.exit_card import (
            render_exit_card,
            should_show_exit_card,
        )

        if not should_show_exit_card():
            return
        console.print("\n" + render_exit_card(__version__, _git_short_sha()))
    except Exception:  # noqa: BLE001 — exit card is cosmetic; never crash
        return


def _git_short_sha() -> str | None:
    """Best-effort 7-char git short SHA for the exit card. None on failure."""
    import subprocess

    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short=7", "HEAD"],
            capture_output=True,
            text=True,
            timeout=1.0,
            cwd=os.path.dirname(os.path.abspath(__file__)),
        )
        sha = (out.stdout or "").strip()
        return sha or None
    except Exception:  # noqa: BLE001
        return None


def _classify_dispatch_exception(exc: BaseException) -> str | None:
    """Map an unhandled dispatch exception to a known ``error_kind``
    label so :func:`next_step_hint` can return the canonical follow-up.

    Conservative: returns ``None`` when the exception class / message
    doesn't match a known pattern. We never invent kinds; the catalog
    in :mod:`error_handler` is the spec.
    """
    msg = (str(exc) or "").lower()
    name = type(exc).__name__.lower()
    if "ssh" in msg and (
        "unavailable" in msg
        or "refused" in msg
        or "timeout" in msg
        or "unreachable" in msg
    ):
        return "ssh_unavailable"
    if "noauth" in name or "authenticationexception" in name:
        return "ssh_unavailable"
    if "unverifiable" in msg:
        return "unverifiable"
    if "all methods failed" in msg or "all_methods_failed" in msg:
        return "all_methods_failed"
    if "upload" in msg and ("reject" in msg or "denied" in msg):
        return "upload_rejected"
    return None


def _print_dep_check(console: Console) -> None:
    """Print dependency availability check."""
    console.print("[bold]Dependency Check:[/bold]")

    try:
        import httpx  # noqa: F401
        console.print("  httpx:     [green]installed[/green]")
    except ImportError:
        console.print("  httpx:     [red]MISSING (pip install httpx)[/red]")

    try:
        import rich  # noqa: F401
        console.print("  rich:      [green]installed[/green]")
    except ImportError:
        console.print("  rich:      [red]MISSING (pip install rich)[/red]")

    try:
        import paramiko  # noqa: F401
        console.print("  paramiko:  [green]installed[/green] (SSH support)")
    except ImportError:
        console.print("  paramiko:  [yellow]not installed[/yellow] (optional, for SSH)")

    try:
        import grpc  # noqa: F401
        console.print("  grpcio:    [green]installed[/green] (BraiinsOS gRPC)")
    except ImportError:
        console.print("  grpcio:    [yellow]not installed[/yellow] (optional, for BraiinsOS)")

    console.print()


if __name__ == "__main__":
    main()
