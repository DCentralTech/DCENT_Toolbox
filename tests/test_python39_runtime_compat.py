from __future__ import annotations

import ast
from pathlib import Path


PACKAGE_ROOT = Path(__file__).resolve().parents[1] / "src" / "dcent_toolbox"


def _contains_runtime_union(node: ast.AST) -> bool:
    return any(
        isinstance(candidate, ast.BinOp) and isinstance(candidate.op, ast.BitOr)
        for candidate in ast.walk(node)
    )


def _looks_like_type_alias(name: str) -> bool:
    public_name = name.lstrip("_")
    return bool(public_name) and public_name[0].isupper() and not public_name.isupper()


def test_python39_has_no_runtime_pep604_type_aliases() -> None:
    """PEP 604 alias expressions execute eagerly, even with future annotations."""

    violations: list[str] = []
    for path in sorted(PACKAGE_ROOT.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path), feature_version=9)
        for statement in tree.body:
            if not isinstance(statement, ast.Assign) or not _contains_runtime_union(statement.value):
                continue
            for target in statement.targets:
                if isinstance(target, ast.Name) and _looks_like_type_alias(target.id):
                    violations.append(f"{path.relative_to(PACKAGE_ROOT)}:{statement.lineno}:{target.id}")

    assert violations == [], (
        "Python 3.9 eagerly evaluates PEP 604 type aliases and raises TypeError; "
        f"use typing.Union/Optional instead: {violations}"
    )
