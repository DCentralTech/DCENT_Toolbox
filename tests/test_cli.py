"""Smoke tests for the ``dcent`` argparse CLI entrypoint.

History: the original ``test_cli.py`` (and ``test_install.py``) were
committed in ``cf4b0b8f`` already filesystem-corrupted — every byte was
NUL. Every git blob, every stash, and the only commit that ever touched
the files carry the all-zero blob, so the original content is
unrecoverable. ``test_install.py`` was dropped (install is covered by
``test_install_*.py`` — 10 files, ~4.5k lines). This file was rebuilt as
a focused smoke test for ``dcent_toolbox.cli.app`` / ``register_all``,
which no other test file exercises (``test_command_surface.py`` covers
the *TUI* tool surface, not the argparse CLI).

All tests are offline — no network, no SSH, no miner contact. The banner
auto-suppresses under pytest, so ``main()`` is safe to call directly.
"""

from __future__ import annotations

import argparse

import pytest

from dcent_toolbox import __version__
from dcent_toolbox.cli.app import main
from dcent_toolbox.cli.commands import COMMANDS, register_all
from dcent_toolbox.cli.common import add_global_args


# Commands every release must expose. Not the full set — a spot-check so
# an accidental drop of a core command fails loudly without forcing a
# churn on every new command added.
CORE_COMMANDS = {
    "scan", "detect", "info", "pools", "config", "install",
    "flash", "unlock", "audit", "fingerprint", "support", "sdcard",
}


def _registered_choices() -> dict[str, argparse.ArgumentParser]:
    """Build a parser the same way ``main()`` does and return the
    registered subcommand choices."""
    parser = argparse.ArgumentParser(prog="dcent")
    add_global_args(parser)
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)
    return dict(subparsers.choices)


# ---------------------------------------------------------------------------
# Entrypoint behaviour
# ---------------------------------------------------------------------------


def test_main_help_exits_zero():
    """``dcent --help`` prints usage and exits 0."""
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0


def test_main_no_args_prints_help_and_returns():
    """``dcent`` with no command prints help and returns cleanly (no
    exception, no non-zero exit)."""
    # Must not raise — app.py falls through to parser.print_help().
    main([])


def test_unknown_command_exits_two():
    """An unknown subcommand is an argparse usage error (exit 2)."""
    with pytest.raises(SystemExit) as exc:
        main(["definitely-not-a-real-command"])
    assert exc.value.code == 2


# ---------------------------------------------------------------------------
# Command registry
# ---------------------------------------------------------------------------


def test_every_command_module_has_register():
    """Each module in COMMANDS exposes a callable ``register`` — the
    only hard contract ``register_all`` depends on. Dispatch entry
    points vary (top-level ``run`` vs. per-subcommand ``set_defaults``
    on sub-subparsers), so ``run`` is intentionally not asserted."""
    for module in COMMANDS:
        assert callable(getattr(module, "register", None)), (
            f"{module.__name__} is missing a callable register()"
        )


def test_register_all_registers_every_command():
    """``register_all`` produces one subparser per COMMANDS module and
    every core command is present."""
    choices = _registered_choices()
    # Each module registers at least one subcommand.
    assert len(choices) >= len(COMMANDS)
    missing = CORE_COMMANDS - choices.keys()
    assert not missing, f"core commands not registered: {sorted(missing)}"


@pytest.mark.parametrize("command", sorted(_registered_choices()))
def test_subcommand_help_exits_zero(command: str):
    """``dcent <command> --help`` is well-formed for every registered
    command — argparse prints help and exits 0."""
    with pytest.raises(SystemExit) as exc:
        main([command, "--help"])
    assert exc.value.code == 0


# ---------------------------------------------------------------------------
# Global flags + version
# ---------------------------------------------------------------------------


def test_version_is_non_empty_string():
    assert isinstance(__version__, str) and __version__.strip()


@pytest.mark.parametrize("flag", ["--json", "--csv", "--verbose", "--quiet"])
def test_global_flag_parses_with_no_command(flag: str):
    """Global flags parse without a command and don't crash main()."""
    main([flag])
