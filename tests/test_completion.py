"""Tests for ``dcent completion`` + single-sourced version + requirements.

Three concerns (the W6 CLI-swiss-knife + QA-6 task):

1. ``dcent completion {bash,zsh,fish,powershell}`` emits a non-empty,
   shell-shaped script that lists the REAL top-level commands and at
   least one nested verb — introspected from the live argparse tree, not
   hardcoded.
2. The version resolves via ``importlib.metadata`` (single source) and
   is a non-empty string that the banner + ``--version`` action consume.
3. ``requirements.txt`` core deps stay in sync with ``pyproject.toml``.

All offline — no network, no SSH, no miner contact.
"""

from __future__ import annotations

import argparse
import io
import re
import sys
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import completion as comp


# ---------------------------------------------------------------------------
# Helpers — build a tree we control (decoupled from sibling-command state)
# plus the live tree when the registry imports cleanly.
# ---------------------------------------------------------------------------


def _synthetic_tree() -> comp._Node:
    """A small hand-built tree exercising root flags, top-level verbs, a
    nested subcommand, and a command with no children — so the generators
    are tested independently of whatever the live registry currently
    contains (a sibling command mid-edit must not break these tests)."""
    nested_child = comp._Node(
        path="asic i2c-scan",
        options=["--help", "--json", "--output"],
        children={},
    )
    asic = comp._Node(
        path="asic",
        options=["--help", "--json"],
        children={"i2c-scan": nested_child},
    )
    scan = comp._Node(
        path="scan",
        options=["--help", "--json", "--csv", "--range"],
        children={},
    )
    install = comp._Node(path="install", options=["--help", "--plan"], children={})
    root = comp._Node(
        path="",
        options=["--help", "--json", "--csv", "--version"],
        children={"asic": asic, "scan": scan, "install": install},
    )
    return root


def _live_tree_or_skip() -> comp._Node:
    """Introspect the real CLI tree, or skip if a sibling command in the
    registry is mid-edit and fails to import (out of this task's scope)."""
    try:
        return comp.introspect_tree()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"live registry not importable (sibling mid-edit): {exc!r}")


# ---------------------------------------------------------------------------
# Generator shape — synthetic tree (always runs)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shell", comp.SHELLS)
def test_generate_non_empty_for_each_shell(shell: str):
    script = comp.generate(shell, _synthetic_tree())
    assert isinstance(script, str)
    assert script.strip(), f"{shell} script is empty"
    assert script.endswith("\n"), f"{shell} script must end with a newline"


@pytest.mark.parametrize("shell", comp.SHELLS)
def test_generate_lists_top_level_commands(shell: str):
    script = comp.generate(shell, _synthetic_tree())
    for verb in ("scan", "install", "asic"):
        assert verb in script, f"{shell} script missing top-level verb {verb!r}"


@pytest.mark.parametrize("shell", comp.SHELLS)
def test_generate_lists_nested_subcommand(shell: str):
    script = comp.generate(shell, _synthetic_tree())
    assert "i2c-scan" in script, f"{shell} script missing nested verb i2c-scan"


@pytest.mark.parametrize("shell", comp.SHELLS)
def test_generate_lists_option_flags(shell: str):
    script = comp.generate(shell, _synthetic_tree())
    # A root flag and a per-command flag should both appear.
    assert "json" in script
    assert "range" in script or "--range" in script


def test_generate_rejects_unknown_shell():
    with pytest.raises(ValueError):
        comp.generate("tcsh", _synthetic_tree())


@pytest.mark.parametrize(
    "shell,marker",
    [
        ("bash", "complete -F"),
        ("zsh", "#compdef"),
        ("fish", "complete -c"),
        ("powershell", "Register-ArgumentCompleter"),
    ],
)
def test_generate_emits_shell_specific_marker(shell: str, marker: str):
    """Each script carries the canonical wiring directive for its shell —
    a cheap 'is this actually a <shell> completion script' check."""
    script = comp.generate(shell, _synthetic_tree())
    assert marker in script, f"{shell} script missing expected marker {marker!r}"


# ---------------------------------------------------------------------------
# Generator shape — LIVE tree (skips if sibling registry mid-edit)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("shell", comp.SHELLS)
def test_live_tree_lists_real_commands(shell: str):
    root = _live_tree_or_skip()
    script = comp.generate(shell, root)
    assert script.strip()
    # Core commands that must always exist (spot-check, mirrors test_cli).
    for verb in ("scan", "detect", "info", "install", "flash", "unlock"):
        assert verb in script, f"{shell} live script missing core verb {verb!r}"


def test_live_tree_has_many_commands():
    """The live introspection finds the full ~70-verb surface, not a stub."""
    root = _live_tree_or_skip()
    assert len(root.children) >= 50, (
        f"expected the full top-level surface, got {len(root.children)}"
    )


def test_introspect_tree_includes_nested_paths():
    """At least one command has nested subcommands (e.g. asic / stratum /
    live), proving the walk descends past the top level."""
    root = _live_tree_or_skip()
    nodes = comp._iter_nodes(root)
    nested = [n for n in nodes if " " in n.path]
    assert nested, "expected nested subcommand paths in the introspected tree"


# ---------------------------------------------------------------------------
# register() / run() wiring
# ---------------------------------------------------------------------------


def test_register_adds_completion_subcommand():
    parser = argparse.ArgumentParser(prog="dcent")
    sp = parser.add_subparsers(dest="command")
    comp.register(sp)
    assert "completion" in sp.choices


def test_register_run_emits_script(monkeypatch):
    parser = argparse.ArgumentParser(prog="dcent")
    sp = parser.add_subparsers(dest="command")
    comp.register(sp)
    args = parser.parse_args(["completion", "bash"])
    assert args.func is comp.run

    buf = io.StringIO()
    monkeypatch.setattr(sys, "stdout", buf)
    comp.run(args)
    out = buf.getvalue()
    assert out.strip()
    assert "complete -F" in out  # bash marker
    assert out.endswith("\n")


def test_register_rejects_bad_shell():
    parser = argparse.ArgumentParser(prog="dcent")
    sp = parser.add_subparsers(dest="command")
    comp.register(sp)
    with pytest.raises(SystemExit):
        parser.parse_args(["completion", "not-a-shell"])


# ---------------------------------------------------------------------------
# Version single-source (QA-6)
# ---------------------------------------------------------------------------


def test_version_resolves_via_importlib_metadata():
    """``__version__`` is sourced from installed package metadata, not a
    hardcoded literal (QA-6). When the dist is installed they must match."""
    import importlib.metadata as m

    import dcent_toolbox

    try:
        meta_version = m.version("dcent-toolbox")
    except m.PackageNotFoundError:
        pytest.skip("dcent-toolbox not installed as a distribution")
    assert dcent_toolbox.__version__ == meta_version


def test_version_is_non_empty_string():
    import dcent_toolbox

    assert isinstance(dcent_toolbox.__version__, str)
    assert dcent_toolbox.__version__.strip()


def test_version_fallback_used_when_metadata_missing(monkeypatch):
    """When metadata lookup raises ``PackageNotFoundError`` the resolver
    falls back to the in-module default (never raises)."""
    import importlib.metadata as m

    import dcent_toolbox

    def _boom(_name):
        raise m.PackageNotFoundError("dcent-toolbox")

    monkeypatch.setattr(dcent_toolbox._metadata, "version", _boom)
    assert dcent_toolbox._resolve_version() == dcent_toolbox._FALLBACK_VERSION


def test_version_resolver_never_raises(monkeypatch):
    """Any metadata failure (not just PackageNotFound) → safe default."""
    import dcent_toolbox

    def _boom(_name):
        raise RuntimeError("metadata backend exploded")

    monkeypatch.setattr(dcent_toolbox._metadata, "version", _boom)
    assert dcent_toolbox._resolve_version() == dcent_toolbox._FALLBACK_VERSION


def test_banner_uses_resolved_version():
    """The banner BOOT line embeds the single-sourced version, proving the
    cascade from ``__init__`` → ``banner`` works."""
    import dcent_toolbox
    from dcent_toolbox.cli import banner

    assert dcent_toolbox.__version__ in banner.BOOT_LINES[0][1]


# ---------------------------------------------------------------------------
# requirements.txt ↔ pyproject.toml sync (QA-6 second half)
# ---------------------------------------------------------------------------

_PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _parse_core_deps_from_pyproject() -> list[str]:
    """Return ``[project].dependencies`` from pyproject.toml.

    Uses ``tomllib`` (py3.11+) when available; otherwise a small regex
    extraction of the ``dependencies = [...]`` array (py3.9/3.10)."""
    pyproject = _PROJECT_ROOT / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    try:
        import tomllib

        data = tomllib.loads(text)
        return list(data["project"]["dependencies"])
    except ModuleNotFoundError:
        # Fallback: grab the first `dependencies = [ ... ]` array under
        # [project] (NOT optional-dependencies, which are nested deeper).
        m = re.search(
            r"^dependencies\s*=\s*\[(.*?)\]",
            text,
            re.DOTALL | re.MULTILINE,
        )
        assert m, "could not locate [project].dependencies in pyproject.toml"
        body = m.group(1)
        return [
            item.strip().strip('",\'')
            for item in re.findall(r'"([^"]+)"', body)
        ]


def _parse_requirements() -> list[str]:
    """Return the pinned requirement lines from requirements.txt
    (comments + blanks stripped)."""
    req = _PROJECT_ROOT / "requirements.txt"
    out: list[str] = []
    for line in req.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    return out


def test_requirements_file_exists_and_nonempty():
    reqs = _parse_requirements()
    assert reqs, "requirements.txt has no requirement lines"


def test_requirements_matches_pyproject_core_deps():
    """requirements.txt mirrors the CORE [project].dependencies exactly
    (it is a thin convenience pointer — no drift)."""
    pyproject_deps = sorted(_parse_core_deps_from_pyproject())
    req_deps = sorted(_parse_requirements())
    assert req_deps == pyproject_deps, (
        "requirements.txt drifted from pyproject [project].dependencies:\n"
        f"  pyproject: {pyproject_deps}\n"
        f"  requirements: {req_deps}"
    )


def test_requirements_no_longer_lists_stale_deps():
    """Regression: the old requirements.txt listed `requests` which isn't used
    at all. Make sure it didn't creep back into core. (paramiko IS now a core
    dep per A2c-1 — see test_requirements_matches_pyproject_core_deps.)"""
    req_text = (_PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
    # Only assert on uncommented requirement lines.
    active = "\n".join(
        ln for ln in req_text.splitlines() if ln.strip() and not ln.strip().startswith("#")
    )
    assert "requests" not in active
