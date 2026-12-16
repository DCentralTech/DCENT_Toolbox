"""Tests for ``dcent help <topic>`` — topic-aware structured help.

Covers:

* every topic resolves (no KeyError);
* every command listed in ``commands_in_topic`` exists in the live
  argparse subparser tree built by
  ``cli.commands.__init__.register_all``;
* every topic has a non-empty ``workflow_example``;
* every persona/workflow named in :data:`EXPECTED_TOPICS` has a topic;
* ``dcent help bogus`` exits cleanly with suggestions;
* ``dcent help`` (no topic) lists all topics;
* ``dcent help recovery --format md`` returns Markdown;
* ``dcent help recovery --format plain`` returns ANSI-free text.
"""

from __future__ import annotations

import argparse
import io
import sys
import unittest.mock

import pytest

from dcent_toolbox.cli.commands import register_all
from dcent_toolbox.cli.commands.help import _assert_personas_covered, run as help_run
from dcent_toolbox.cli.help_content import (
    EXPECTED_TOPICS,
    HelpTopic,
    TOPIC_ALIASES,
    TOPIC_REGISTRY,
    get_topic,
    list_topics,
    resolve_topic_name,
    suggest_topics,
)


# ---------------------------------------------------------------------
# Helpers


def _build_subparser_tree() -> dict[str, set[str]]:
    """Build {top_level_cmd: set(subcommand_names_or_empty)} from the
    live argparse registration.

    Empty inner set means the top-level command has no subcommands
    (flat command like `info`, `password`, etc.).
    """
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register_all(sub)

    tree: dict[str, set[str]] = {}
    for name, node in sub.choices.items():
        children: set[str] = set()
        for action in node._actions:
            if isinstance(action, argparse._SubParsersAction):
                children = set(action.choices.keys())
                break
        tree[name] = children
    return tree


def _command_exists(spec: str, tree: dict[str, set[str]]) -> bool:
    """Return True if ``spec`` matches a real registered command.

    Accepts:
      * a bare top-level name, e.g. ``"install"``;
      * a ``"<top> <sub>"`` pair, e.g. ``"sdcard build"``.

    For the ``"<top> <sub>"`` form the leading token must be a
    registered top-level command. If the parent has a subparser set,
    the child must be in it; if the parent has no subparser (flat
    command), only the top-level name is required to match.
    """
    parts = spec.strip().split()
    if not parts:
        return False
    top = parts[0]
    if top not in tree:
        return False
    if len(parts) == 1:
        return True
    sub = parts[1]
    children = tree[top]
    # If the parent advertises a subcommand set, the child must be in
    # it. If the parent is flat (no subcommands), reject pair specs.
    if not children:
        return False
    return sub in children


# ---------------------------------------------------------------------
# Registry shape


def test_every_topic_has_required_fields():
    for name, topic in TOPIC_REGISTRY.items():
        assert isinstance(topic, HelpTopic), name
        assert topic.title, f"{name}: empty title"
        assert topic.summary, f"{name}: empty summary"
        assert topic.commands_in_topic, f"{name}: empty commands_in_topic"
        assert topic.workflow_example.strip(), (
            f"{name}: empty workflow_example"
        )


def test_no_topic_leaks_internal_infra_references():
    """User-facing help must never point at private-monorepo-only resources.

    `dcent help <topic>` ships in the public toolbox; the Obsidian "Bible"
    vault, the `research/`, `docs/dev/` and monorepo-only source
    paths do not exist in a public/standalone checkout, so referencing them
    leaks internal infrastructure and is a dead pointer for end users.
    """
    # The internal-infra tokens are written as split/implicitly-concatenated
    # literals so this denylist itself is not rewritten by the public-export
    # scrub (and does not trip the export's own "dcent" leak grep).
    # The runtime values are still the full tokens.
    forbidden = (
        "Obsidian",
        "knowledge-" "base/",
        "docs/" "dev/",
        "supremacy-sweep",
        "projects/" "dcentos",
        "CLAUDE" ".md",
    )
    for name, topic in TOPIC_REGISTRY.items():
        blob = f"{topic.summary}\n{topic.workflow_example}"
        for token in forbidden:
            assert token not in blob, (
                f"help topic {name!r} leaks internal reference {token!r}"
            )


def test_locked_install_help_matches_current_gated_execution_contract():
    install_summary = TOPIC_REGISTRY["install"].summary
    unlock_summary = TOPIC_REGISTRY["unlock"].summary

    assert "planner-only today" not in install_summary.lower()
    assert "amlogic-unlock" in install_summary
    assert "--live-burn" in install_summary

    assert "no root privesc shipped" not in unlock_summary.lower()
    assert "tcp/22322" in unlock_summary


def test_every_persona_has_a_topic():
    """The personas listed in the project plan must all be present."""
    _assert_personas_covered()
    missing = [t for t in EXPECTED_TOPICS if t not in TOPIC_REGISTRY]
    assert not missing, f"Missing personas in registry: {missing}"


def test_canonical_topic_count_is_fourteen():
    """We intentionally maintain a curated taxonomy of 14 topics."""
    assert len(TOPIC_REGISTRY) == 14, (
        f"expected 14 canonical topics, got {len(TOPIC_REGISTRY)}: "
        f"{list_topics()}"
    )


def test_get_topic_returns_none_for_unknown():
    assert get_topic("bogus") is None


def test_common_operator_workflow_aliases_resolve():
    expected = {
        "diagnose": "diag",
        "scan": "fleet",
        "fingerprint": "diag",
        "backup": "recovery",
        "installing": "install",
        "verify-mining": "diag",
        "sd-card-write": "sdcard",
        "fleet-operations": "fleet",
        "space-heater": "tuning",
        "support-bundle": "support",
        "reverse-engineering": "re",
    }
    for alias, topic_name in expected.items():
        assert TOPIC_ALIASES[alias] == topic_name
        resolved, topic = resolve_topic_name(alias)
        assert resolved == topic_name
        assert topic is TOPIC_REGISTRY[topic_name]


def test_see_also_links_resolve():
    for name, topic in TOPIC_REGISTRY.items():
        for related in topic.see_also:
            assert related in TOPIC_REGISTRY, (
                f"{name}.see_also references unknown topic {related!r}"
            )


# ---------------------------------------------------------------------
# Command list cross-check


def test_every_listed_command_exists():
    """Every command in any topic must resolve in the live parser."""
    tree = _build_subparser_tree()
    failures: list[str] = []
    for name, topic in TOPIC_REGISTRY.items():
        for cmd in topic.commands_in_topic:
            if not _command_exists(cmd, tree):
                failures.append(f"{name} -> {cmd!r}")
    assert not failures, (
        "Unknown commands listed in TOPIC_REGISTRY: " + ", ".join(failures)
    )


def test_help_subcommand_is_registered():
    """`dcent help` itself must be a real subcommand."""
    tree = _build_subparser_tree()
    assert "help" in tree


def test_help_listed_in_getting_started():
    """`getting-started` should advertise `dcent help` so users find it."""
    topic = TOPIC_REGISTRY["getting-started"]
    assert "help" in topic.commands_in_topic


def test_bench_and_support_topics_cover_operator_personas():
    assert "bench" in TOPIC_REGISTRY
    assert "support" in TOPIC_REGISTRY
    assert "verify-mining" in TOPIC_REGISTRY["bench"].commands_in_topic
    assert "diag bundle" in TOPIC_REGISTRY["support"].commands_in_topic
    assert "redact" in TOPIC_REGISTRY["support"].workflow_example.lower()


# ---------------------------------------------------------------------
# Suggestions


def test_suggest_finds_close_match():
    # "recover" is missing the trailing "y" but is clearly recovery.
    suggestions = suggest_topics("recover")
    assert "recovery" in suggestions


def test_suggest_handles_substring():
    # "fire" appears as a substring of "firmware".
    suggestions = suggest_topics("fire")
    assert "firmware" in suggestions


def test_suggest_handles_workflow_alias():
    assert suggest_topics("support-bundle") == ["support"]
    assert suggest_topics("space") == ["tuning"]


def test_suggest_returns_empty_for_blank():
    assert suggest_topics("") == []
    assert suggest_topics("   ") == []


def test_operator_workflow_copy_is_discoverable():
    getting_started = TOPIC_REGISTRY["getting-started"]
    install = TOPIC_REGISTRY["install"]
    sdcard = TOPIC_REGISTRY["sdcard"]
    # Install-path honesty (2026-07-09): S9 is the public SD-boot try path;
    # do not claim SD-first is canonical for every miner.
    assert "S9" in sdcard.summary
    assert "keep the card" in sdcard.summary or "keep card" in sdcard.summary.lower()
    assert "canonical" not in sdcard.summary or "only where" in sdcard.summary
    fleet = TOPIC_REGISTRY["fleet"]
    tuning = TOPIC_REGISTRY["tuning"]
    diag = TOPIC_REGISTRY["diag"]

    assert "no cloud tether" in getting_started.summary
    assert "no DevFee" in getting_started.summary
    assert "Local inspection and support matrices never contact miners" in getting_started.summary
    assert "dry_run_ready" in install.summary
    assert "confirmation_required" in install.summary
    assert "dcent sdcard write" in sdcard.workflow_example
    assert "--dry-run" in sdcard.workflow_example
    assert "OS-disk writes are refused" in sdcard.workflow_example
    assert "upload_accepted" in fleet.workflow_example
    assert "verify-mining accepted-share" in tuning.workflow_example
    assert "PROVEN / PARTIAL / FAILED / UNVERIFIABLE" in diag.workflow_example
    assert "unique multi-vendor capabilities" in TOPIC_REGISTRY["weapons"].summary


# ---------------------------------------------------------------------
# Run behaviour — captured stdout via capsys


def _ns(topic, fmt="plain"):
    return argparse.Namespace(topic=topic, help_format=fmt)


def test_help_no_topic_lists_topics(capsys):
    help_run(_ns(None, fmt="plain"))
    out = capsys.readouterr().out
    for name in EXPECTED_TOPICS:
        assert name in out, f"topic {name!r} missing from `dcent help` output"


def test_help_known_topic_plain(capsys):
    help_run(_ns("recovery", fmt="plain"))
    out = capsys.readouterr().out
    assert "recovery" in out.lower()
    assert "dcent" in out  # workflow examples reference dcent
    assert TOPIC_REGISTRY["recovery"].title in out


def test_help_known_topic_md(capsys):
    help_run(_ns("recovery", fmt="md"))
    out = capsys.readouterr().out
    # Markdown markers
    assert "# dcent help recovery" in out
    assert "## Workflow example" in out
    assert "```bash" in out
    assert "```" in out
    # Body content
    assert "dcent install" in out


def test_help_known_topic_rich_renders(capsys):
    # rich mode shouldn't crash even when stdout is non-tty; the run()
    # wrapper auto-falls-back to plain when not a tty. We assert that
    # *some* topic content makes it to stdout.
    help_run(_ns("install", fmt="rich"))
    out = capsys.readouterr().out
    assert "install" in out.lower()
    assert "workflow" in out.lower() or "Workflow" in out


def test_help_bogus_topic_exits_cleanly_with_suggestions(capsys):
    # `dcent help bogus` must NOT raise; argparse-style exit code is
    # the operator's choice — we follow the "print suggestions, return
    # 0 from run()" convention. (argparse's own "unknown choice"
    # rejection would be 2, but this command intentionally accepts any
    # string so we can show suggestions.)
    help_run(_ns("bogus", fmt="plain"))
    out = capsys.readouterr().out
    assert "Unknown topic" in out
    assert "bogus" in out


def test_help_close_match_topic_suggested(capsys):
    help_run(_ns("recover", fmt="plain"))
    out = capsys.readouterr().out
    assert "recovery" in out


def test_help_alias_dispatches_to_canonical_topic(capsys):
    help_run(_ns("space-heater", fmt="plain"))
    out = capsys.readouterr().out
    assert "dcent help tuning" in out
    assert "Alias 'space-heater' resolved to topic 'tuning'." in out
    assert "Space Heater Wizard" in out


def test_help_via_full_parser(capsys):
    """End-to-end: build the real parser, parse `help recovery`, dispatch."""
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register_all(sub)
    args = parser.parse_args(["help", "recovery", "--format", "plain"])
    assert hasattr(args, "func")
    args.func(args)
    out = capsys.readouterr().out
    assert "recovery" in out.lower()


def test_help_no_topic_via_full_parser(capsys):
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register_all(sub)
    args = parser.parse_args(["help", "--format", "plain"])
    args.func(args)
    out = capsys.readouterr().out
    for name in ("recovery", "install", "tuning", "weapons"):
        assert name in out


def test_help_bogus_via_full_parser_does_not_raise(capsys):
    """`dcent help bogus` must not raise SystemExit / Exception."""
    parser = argparse.ArgumentParser(prog="dcent")
    sub = parser.add_subparsers(dest="command")
    register_all(sub)
    args = parser.parse_args(["help", "bogus", "--format", "plain"])
    args.func(args)
    out = capsys.readouterr().out
    assert "Unknown topic" in out
    assert "bogus" in out


# ---------------------------------------------------------------------
# COMMANDS ordering — beta leads by product decision; help stays
# present and early so it remains discoverable.


def test_beta_leads_commands_and_help_stays_discoverable():
    """COMMANDS order is product reality; `help` must stay reachable.

    PRODUCT DECISION (commit c4a32ef30, 2026-09-15): the `beta` enrollment
    gate deliberately leads the COMMANDS list so beta-risk acknowledgement
    is the first subcommand operators see. `help` is therefore no longer
    first — do not "fix" the registry to satisfy an old test; re-pin here
    if the leading command ever changes again by product decision.

    The discoverability intent of the original assertion is preserved:
    `help` must stay registered in the leading block of COMMANDS (the
    order `dcent --help` prints), never buried or dropped.
    """
    from dcent_toolbox.cli.commands import COMMANDS
    from dcent_toolbox.cli.commands import beta as beta_module
    from dcent_toolbox.cli.commands import help as help_module

    assert COMMANDS, "COMMANDS list is empty"
    assert COMMANDS[0] is beta_module, (
        f"COMMANDS[0] should be the beta module (product decision "
        f"c4a32ef30), got {COMMANDS[0].__name__!r}"
    )
    assert help_module in COMMANDS, (
        "help module missing from COMMANDS — `dcent help` would be "
        "unreachable"
    )
    position = COMMANDS.index(help_module)
    assert position <= 4, (
        f"`dcent help` buried at COMMANDS[{position}]; keep it in the "
        "leading block for discoverability"
    )
