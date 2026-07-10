"""Static regression pins for the root DCENT_OS-for-ESP gate workflow."""

from __future__ import annotations

import re
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "dcentos-esp-gates.yml"

AUDIT_COMMAND_RE = re.compile(
    r"cargo \+stable audit --color never --deny warnings\s*\\\s*"
    r"--ignore RUSTSEC-2026-0173\s*\\\s*"
    r"--ignore RUSTSEC-2026-0190"
)


def _assert_supply_chain_audit_hard_fails(workflow_text: str) -> None:
    assert "Supply-chain audit (cargo-audit)" in workflow_text
    assert "Audit Cargo.lock against RUSTSEC (hard fail)" in workflow_text
    assert "cargo +stable audit --color never || true" not in workflow_text
    assert "audit --color never || true" not in workflow_text
    assert "--deny warnings" in workflow_text
    assert "RUSTSEC-2026-0173" in workflow_text
    assert "RUSTSEC-2026-0190" in workflow_text
    assert AUDIT_COMMAND_RE.search(workflow_text)


def test_dcentos_esp_cargo_audit_hard_fails_with_triaged_ignores() -> None:
    _assert_supply_chain_audit_hard_fails(WORKFLOW.read_text(encoding="utf-8"))


def test_dcentos_esp_cargo_audit_pin_rejects_advisory_fallback() -> None:
    workflow_text = WORKFLOW.read_text(encoding="utf-8")
    advisory_fallback = AUDIT_COMMAND_RE.sub(
        "cargo +stable audit --color never || true", workflow_text, count=1
    )
    assert advisory_fallback != workflow_text

    with pytest.raises(AssertionError):
        _assert_supply_chain_audit_hard_fails(advisory_fallback)
