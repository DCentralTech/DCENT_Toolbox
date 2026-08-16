"""Validate the W12 one-file PyInstaller spec WITHOUT running PyInstaller.

A full ``pyinstaller dcent.spec`` build is slow and environment-dependent
(and PyInstaller is not a test dependency), so the spec itself is NOT
executed here — its top-level ``from PyInstaller.utils.hooks import ...``
would fail in a plain test environment.

Instead this parses ``packaging/pyinstaller/dcent.spec`` statically (AST)
and asserts it is well-formed:

* the entry-point script (``__main__.py``) exists,
* every ``datas`` source path resolves inside this checkout,
* every explicitly-declared ``hiddenimports`` entry is a real importable
  module, and
* the optional-extras list references plausible top-level package names.

The actual signed, shippable one-file binary is produced by CI
(``.github/workflows/dcent-build.yml``), not by this test or this wave.
"""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

import pytest

# tests/ -> the toolbox
PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PROJECT_ROOT / "src"
SPEC_PATH = PROJECT_ROOT / "packaging" / "pyinstaller" / "dcent.spec"


# ---------------------------------------------------------------------------
# AST helpers — extract literal assignments from the spec without executing it.
# ---------------------------------------------------------------------------


def _spec_module() -> ast.Module:
    assert SPEC_PATH.exists(), f"spec not found at {SPEC_PATH}"
    return ast.parse(SPEC_PATH.read_text(encoding="utf-8"), filename=str(SPEC_PATH))


def _literal_assignment(tree: ast.Module, name: str):
    """Return the ``ast.literal_eval``-ed value of a top-level ``name = <literal>``.

    Raises AssertionError if the name isn't a top-level literal assignment.
    """
    for node in tree.body:
        targets = []
        value = None
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = [node.target]
            value = node.value
        else:
            continue
        for tgt in targets:
            if isinstance(tgt, ast.Name) and tgt.id == name:
                return ast.literal_eval(value)
    raise AssertionError(f"{name} is not a top-level literal assignment in the spec")


@pytest.fixture(scope="module")
def spec_tree() -> ast.Module:
    return _spec_module()


# ---------------------------------------------------------------------------
# Structural sanity
# ---------------------------------------------------------------------------


def test_spec_file_exists_and_parses(spec_tree: ast.Module):
    # ast.parse already succeeded if the fixture built; assert it's non-empty.
    assert spec_tree.body, "spec parsed to an empty module"


def test_spec_is_one_file_mode(spec_tree: ast.Module):
    """The W12 spec is explicitly a single-file EXE build.

    Guard against a regression that re-introduces onedir/COLLECT here (the
    dual-mode build lives in the sibling ``packaging/pyinstaller.spec``).
    """
    source = SPEC_PATH.read_text(encoding="utf-8")
    assert "COLLECT(" not in source, "one-file spec must not emit a COLLECT (onedir) graph"
    # Exactly one EXE(...) call expected for the single binary.
    exe_calls = sum(
        1
        for node in ast.walk(spec_tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "EXE"
    )
    assert exe_calls == 1, f"expected exactly one EXE() call, found {exe_calls}"


def test_entry_point_exists():
    """The analysis entry (``__main__.py``) must exist and call app.main."""
    entry = SRC_DIR / "dcent_toolbox" / "__main__.py"
    assert entry.exists(), f"entry point missing at {entry}"
    text = entry.read_text(encoding="utf-8")
    assert "main" in text, "entry point should reference the CLI main()"


# ---------------------------------------------------------------------------
# datas — every bundled source path must resolve in the repo
# ---------------------------------------------------------------------------


def test_data_sources_all_exist(spec_tree: ast.Module):
    data_sources = _literal_assignment(spec_tree, "_DATA_SOURCES")
    assert data_sources, "_DATA_SOURCES is empty — no package_data would be bundled"
    missing = []
    for rel_src, dest in data_sources:
        assert isinstance(rel_src, str) and isinstance(dest, str)
        if not (SRC_DIR / rel_src).exists():
            missing.append(rel_src)
    assert not missing, f"datas source paths missing from repo: {missing}"


def test_data_sources_cover_declared_package_data(spec_tree: ast.Module):
    """Each ``pyproject`` ``package-data`` declaration is represented in datas.

    Mirrors the [tool.setuptools.package-data] block so the one-file binary
    carries the same runtime assets a wheel install would.
    """
    data_sources = _literal_assignment(spec_tree, "_DATA_SOURCES")
    bundled = {rel for rel, _dest in data_sources}

    required = {
        "dcent_toolbox/audio/assets/omega.it",       # audio: assets/*.it
        "dcent_toolbox/audio/MUTE_BINDING.md",        # audio: MUTE_BINDING.md
        "dcent_toolbox/core/forensics/rules.yaml",    # forensics: rules.yaml
    }
    assert required <= bundled, f"missing declared package_data: {required - bundled}"

    # At least one TUI reading asset (readings/*.txt|*.pdf) must be bundled.
    assert any(
        rel.startswith("dcent_toolbox/tui/assets/readings/") for rel in bundled
    ), "no tui.assets readings/* bundled"


# ---------------------------------------------------------------------------
# hiddenimports — every explicitly declared module must be importable
# ---------------------------------------------------------------------------


def test_hiddenimports_are_real_modules(spec_tree: ast.Module):
    hidden = _literal_assignment(spec_tree, "hiddenimports")
    assert hidden, "hiddenimports is empty"
    unresolved = []
    for mod in hidden:
        assert isinstance(mod, str)
        try:
            found = importlib.util.find_spec(mod) is not None
        except (ImportError, ModuleNotFoundError, ValueError):
            found = False
        if not found:
            unresolved.append(mod)
    assert not unresolved, f"hiddenimports reference non-importable modules: {unresolved}"


def test_hiddenimports_cover_discovery_roots(spec_tree: ast.Module):
    """The dynamic-discovery roots PyInstaller can't trace must be declared."""
    hidden = set(_literal_assignment(spec_tree, "hiddenimports"))
    for root in (
        "dcent_toolbox.cli.app",
        "dcent_toolbox.cli.commands",
        "dcent_toolbox.cli.commands.prepare",
        "dcent_toolbox.cli.commands.artifact",
        "dcent_toolbox.cli.commands.fund",
        "dcent_toolbox.backends",
        "dcent_toolbox.core.device_capabilities",
        "dcent_toolbox.core.artifact_catalog",
        "dcent_toolbox.core.lan_discovery",
        "dcent_toolbox.core.stock_s19_first_install",
        "dcent_toolbox.core.forensics.engine",
    ):
        assert root in hidden, f"discovery root {root!r} not in hiddenimports"


# ---------------------------------------------------------------------------
# optional extras — top-level package names referenced by the collect list
# ---------------------------------------------------------------------------


def test_optional_packages_are_plausible_names(spec_tree: ast.Module):
    """The optional-extras collect list references the extras' top-level pkgs.

    These are collected only when importable in the build env, so they need
    NOT be installed in the test env — but the names must be valid module
    identifiers (catches a typo'd extra name).
    """
    optional = _literal_assignment(spec_tree, "_OPTIONAL_PACKAGES")
    assert optional, "_OPTIONAL_PACKAGES is empty"
    for name in optional:
        assert isinstance(name, str) and name.isidentifier(), (
            f"optional package name is not a valid identifier: {name!r}"
        )
    # The extras the pyproject declares (top-level import names) should appear.
    expected = {"paramiko", "textual", "numpy", "sounddevice", "esptool", "serial", "grpc"}
    assert expected <= set(optional), f"missing optional pkgs: {expected - set(optional)}"
