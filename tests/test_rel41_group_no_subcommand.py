# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-41: group commands with NO subcommand standardize on help + exit 2.

Previously some group parents exited 0 (printed usage and returned) while
`dcent asic` exited 2. They now all print the group help/usage and
``sys.exit(2)`` (a usage error), matching argparse's convention for a
missing required action.
"""

from __future__ import annotations

import argparse
import io
from contextlib import redirect_stderr, redirect_stdout

import pytest


def _dispatch(argv: list[str]) -> tuple[int, str, str]:
    from dcent_toolbox.cli.commands import register_all

    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    register_all(subparsers)

    out, err = io.StringIO(), io.StringIO()
    rc = 0
    try:
        with redirect_stdout(out), redirect_stderr(err):
            args = parser.parse_args(argv)
            func = getattr(args, "func", None)
            if func is None:
                parser.print_help()
                rc = 2
            else:
                func(args)
    except SystemExit as exc:
        rc = int(exc.code) if exc.code is not None else 0
    return rc, out.getvalue(), err.getvalue()


# Every group command listed in REL-41 (asic already exited 2 — pinned here
# so it can't regress the other way).
_GROUP_COMMANDS = [
    "asic",
    "pools",
    "config",
    "fan",
    "tune",
    "stratum",
    "backup",
    "pdu",
    "bot",
]


@pytest.mark.parametrize("cmd", _GROUP_COMMANDS)
def test_group_command_no_subcommand_exits_2_with_help(cmd):
    rc, out, err = _dispatch([cmd])
    assert rc == 2, f"`dcent {cmd}` with no subcommand should exit 2, got {rc}"
    combined = (out + err).strip()
    assert combined, f"`dcent {cmd}` should print help/usage on no subcommand"


def test_fan_no_subcommand_mentions_usage_or_subcommands():
    rc, out, err = _dispatch(["fan"])
    assert rc == 2
    combined = (out + err).lower()
    assert "fan" in combined  # help text names the command


def test_pools_no_subcommand_prints_usage():
    rc, out, err = _dispatch(["pools"])
    assert rc == 2
    assert "usage" in (out + err).lower()
