# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Device-lifecycle coverage model + the `dcent lifecycle` command + drift gate."""

from __future__ import annotations

import argparse
import json

from dcent_toolbox.cli.commands import lifecycle as lifecycle_cmd
from dcent_toolbox.core import lifecycle as lc


def _registered_command_names() -> set:
    from dcent_toolbox.cli.commands import register_all

    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    register_all(sub)
    return set(sub.choices.keys())


# ── the self-checking drift gate ──────────────────────────────────────────
def test_every_registered_command_is_classified():
    """A new top-level command MUST be classified into a lifecycle stage or
    explicitly marked META — otherwise the coverage report silently lies."""
    names = _registered_command_names()
    classified = set(lc._COMMAND_STAGES) | lc.META_COMMANDS
    unclassified = sorted(names - classified)
    assert not unclassified, (
        f"commands not classified in core/lifecycle.py: {unclassified} — add each "
        f"to _COMMAND_STAGES (a lifecycle stage) or META_COMMANDS (non-stage)."
    )


def test_mapping_only_references_real_commands():
    names = _registered_command_names()
    stray = sorted((set(lc._COMMAND_STAGES) | lc.META_COMMANDS) - names)
    assert not stray, f"lifecycle mapping references non-existent commands: {stray}"


def test_a_command_and_a_stage_do_not_both_meta_and_map():
    # No command may be BOTH classified to a stage and marked META.
    both = sorted(set(lc._COMMAND_STAGES) & lc.META_COMMANDS)
    assert not both, f"commands both mapped and META: {both}"


# ── coverage model ─────────────────────────────────────────────────────────
def test_coverage_envelope_shape():
    cov = lc.build_lifecycle_coverage()
    assert cov["schema_version"] == 1
    assert cov["kind"] == "lifecycle_coverage"
    assert "note" in cov and "BREADTH" in cov["note"]
    assert cov["total_stages"] == len(list(lc.LifecycleStage))
    assert cov["covered_stages"] <= cov["total_stages"]
    for s in cov["stages"]:
        assert set(s) == {"stage", "covered", "command_count", "commands"}
        assert s["covered"] == (s["command_count"] > 0)


def test_key_stages_have_the_expected_commands():
    cov = {s["stage"]: s["commands"] for s in lc.build_lifecycle_coverage()["stages"]}
    assert "accept" in cov["acceptance-testing"]
    assert "backup" in cov["backup-existing-firmware"]
    assert "install" in cov["install-dcentos"]
    assert "recover" in cov["recovery-mode"]
    assert "fingerprint" in cov["asic-detection"]


def test_classify_and_meta_helpers():
    assert lc.classify_command("accept")
    assert lc.classify_command("nonexistent") == ()
    assert lc.is_meta_command("help")
    assert not lc.is_meta_command("accept")


# ── the CLI ────────────────────────────────────────────────────────────────
def _run(**kw):
    ns = argparse.Namespace(output_format=kw.pop("fmt", "table"), gaps=kw.pop("gaps", False))
    return lifecycle_cmd.run(ns)


def test_command_registers():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    lifecycle_cmd.register(sub)
    assert "lifecycle" in sub.choices


def test_json_output_is_the_coverage_envelope(capsys):
    rc = _run(fmt="json")
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["kind"] == "lifecycle_coverage"
    assert out["stages"]


def test_gaps_json(capsys):
    rc = _run(fmt="json", gaps=True)
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert "uncovered_stages" in out
