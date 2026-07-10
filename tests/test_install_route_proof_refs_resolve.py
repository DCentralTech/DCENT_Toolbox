# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Meta-test: every install-route ``proof`` ref must resolve to a real test.

Each :class:`InstallSupportFact` carries a ``proof=("tests:test_...",)`` tuple
naming the test that backs the route; ``route_registry`` surfaces it in
``dcent install --list-routes --format json``. Those refs silently rotted when
the named tests were renamed/removed — six pointed at functions that no longer
existed.

This guard loads every ``tests:test_*`` proof ref from
:func:`iter_install_support_facts` and asserts each resolves to a real
``def <name>(`` somewhere under ``tests/`` (discovered by AST-walking the test
tree — simplest and fully offline). A future rename/removal of a covering test,
or a typo in a new proof ref, now fails here instead of shipping a dead
traceability pointer.
"""

from __future__ import annotations

import ast
from pathlib import Path

from dcent_toolbox.core.installer import iter_install_support_facts


_TESTS_DIR = Path(__file__).resolve().parent


def _collect_test_function_names() -> set[str]:
    """Return every ``def``/``async def`` name defined under ``tests/``.

    AST-based (not import-based) so we never execute test modules or depend on
    their importability; a single unparseable file would surface as a clear
    SyntaxError rather than a silent gap.
    """
    names: set[str] = set()
    for path in _TESTS_DIR.rglob("*.py"):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(node.name)
    return names


def _iter_proof_refs() -> list[tuple[str, str]]:
    """Yield ``(route_id, test_name)`` for every ``tests:test_*`` proof ref."""
    refs: list[tuple[str, str]] = []
    for fact in iter_install_support_facts():
        for proof in fact.proof:
            if not proof.startswith("tests:"):
                continue
            name = proof.split(":", 1)[1]
            if name.startswith("test_"):
                refs.append((fact.route_id, name))
    return refs


def test_every_install_route_proof_ref_resolves_to_a_real_test():
    """No install-route proof ref may point at a renamed/removed test."""
    defined = _collect_test_function_names()
    refs = _iter_proof_refs()
    assert refs, "expected at least one tests:test_* proof ref to validate"

    stale = sorted(
        f"{route_id} -> {name}"
        for route_id, name in refs
        if name not in defined
    )
    assert not stale, (
        "InstallSupportFact proof refs point at test functions that no longer "
        "exist in tests/ (rename the proof ref to the real covering test):\n  "
        + "\n  ".join(stale)
    )


def test_install_route_proof_refs_are_well_formed():
    """Every proof ref is a non-empty ``tests:<name>`` token.

    Keeps the meta-test honest: a malformed/empty proof entry should fail
    loudly here rather than be silently skipped by the resolver above.
    """
    malformed: list[str] = []
    for fact in iter_install_support_facts():
        for proof in fact.proof:
            if not proof.startswith("tests:"):
                malformed.append(f"{fact.route_id}: {proof!r} (missing 'tests:' prefix)")
                continue
            name = proof.split(":", 1)[1]
            if not name:
                malformed.append(f"{fact.route_id}: {proof!r} (empty test name)")
    assert not malformed, "malformed proof refs:\n  " + "\n  ".join(malformed)
