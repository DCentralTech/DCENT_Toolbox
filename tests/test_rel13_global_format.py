# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""REL-13: env-vars / forensics / stratum must honor the global --json/--csv.

These commands carry a local ``--format`` (dest ``format``) and used to
silently ignore the global ``--json`` / ``--csv`` flags (dest
``output_format``), so e.g. ``dcent env-vars --csv`` printed a Rich table
— violating the documented "never a silent table" contract. Each command
now honors the global format, or emits a clean error when it has no CSV
renderer.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from contextlib import redirect_stderr, redirect_stdout

import pytest

from dcent_toolbox.cli.commands import env_vars, forensics, stratum


def _dispatch(argv: list[str]) -> tuple[int, str, str]:
    """Run the full dcent dispatcher in-process → (rc, stdout, stderr).

    Uses ``register_all`` so the global ``--json`` / ``--csv`` aliases are
    wired onto every subparser, exactly like the shipped CLI.
    """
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
            else:
                func(args)
    except SystemExit as exc:
        rc = int(exc.code) if exc.code is not None else 0
    return rc, out.getvalue(), err.getvalue()


# ---------------------------------------------------------------------------
# env-vars
# ---------------------------------------------------------------------------


def test_env_vars_global_csv_emits_csv_not_table():
    rc, out, err = _dispatch(["env-vars", "--csv"])
    assert rc == 0, err
    rows = list(csv.DictReader(io.StringIO(out)))
    assert rows, "global --csv must produce real CSV rows, not a Rich table"
    assert set(rows[0].keys()) >= {"name", "scope", "safety", "default"}
    # Sanity: a Rich table box char would mean the flag was ignored.
    assert "─" not in out and "┃" not in out


def test_env_vars_global_json_emits_json():
    rc, out, err = _dispatch(["env-vars", "--json"])
    assert rc == 0, err
    payload = json.loads(out)
    assert isinstance(payload, list) and payload


def test_env_vars_local_format_still_works():
    # Regression: existing --format path unchanged when no global flag set.
    rc, out, err = _dispatch(["env-vars", "--format", "md"])
    assert rc == 0, err
    assert "| Name |" in out


def test_env_vars_resolve_prefers_global():
    ns = argparse.Namespace(format="table", output_format="json")
    assert env_vars._resolve_output_format(ns) == "json"
    ns = argparse.Namespace(format="md", output_format="table")
    assert env_vars._resolve_output_format(ns) == "md"
    # Missing output_format (in-process callers) → local wins.
    assert env_vars._resolve_output_format(argparse.Namespace(format="json")) == "json"


# ---------------------------------------------------------------------------
# forensics — honors --json, rejects --csv cleanly (findings aren't tabular)
# ---------------------------------------------------------------------------


def test_forensics_rules_global_json_honored():
    rc, out, err = _dispatch(["forensics", "rules", "list", "--json"])
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["rule_count"] >= 1


def test_forensics_rules_global_csv_rejected_cleanly():
    rc, out, err = _dispatch(["forensics", "rules", "list", "--csv"])
    assert rc == 2
    combined = (out + err).lower()
    assert "csv" in combined and "not" in combined  # documented error, not a table


def test_forensics_anomaly_global_csv_rejected_cleanly():
    rc, out, err = _dispatch(["forensics", "anomaly", "10.0.0.5", "--csv"])
    assert rc == 2
    assert "csv" in (out + err).lower()


def test_forensics_resolve_format_helper():
    ns = argparse.Namespace(format="rich", output_format="json")
    assert forensics._resolve_format(ns) == "json"
    ns = argparse.Namespace(format="markdown", output_format="table")
    assert forensics._resolve_format(ns) == "markdown"


# ---------------------------------------------------------------------------
# stratum — already resolves global flags; pin the behavior against regression
# ---------------------------------------------------------------------------


def test_stratum_verify_share_global_csv_rejected_cleanly():
    rc, out, err = _dispatch(["stratum", "verify-share", "--csv"])
    assert rc == 2
    assert "csv" in (out + err).lower()


def test_stratum_resolve_local_format_prefers_global_json():
    ns = argparse.Namespace(format="text", output_format="json")
    assert stratum._resolve_local_format(ns, "format") == "json"
    # csv with a supported csv_value passes through; otherwise falls back.
    ns_csv = argparse.Namespace(format="ascii", output_format="csv")
    assert stratum._resolve_local_format(ns_csv, "format", csv_value="csv") == "csv"
    assert stratum._resolve_local_format(ns_csv, "format") == "ascii"
