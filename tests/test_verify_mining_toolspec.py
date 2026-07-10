"""S2.7 — Tests for the ``verify_mining_proof`` ToolSpec wrapper.

Covers:

* ToolSpec exists in the registry with the expected shape (read risk,
  bulk-capable, dcentos-only firmware filter).
* The wrapper invokes ``cli_verify_mining._verify_with_wait`` once per
  target with the right args.
* Bulk mode (multi-target) iterates targets correctly and aggregates
  the verdict (worst-case).
* Status → proof_ladder_state mapping is correct.
* plan_only=True returns dry_run_ready without contacting any target.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from dcent_toolbox.core.verifier import (
    CheckOutcome,
    MiningProofCheck,
    MiningProofStatus,
    MiningProofVerification,
)
from dcent_toolbox.tui.tools import list_tools, run_tool
from dcent_toolbox.tui.tools.wrappers.diagnostics import (
    _proof_status_to_states,
    _run_verify_mining_proof,
    _VERIFY_MINING_SPEC,
)


# ---------------------------------------------------------------------------
# Registry shape
# ---------------------------------------------------------------------------


def test_verify_mining_proof_in_registry():
    """ToolSpec is reachable via list_tools() with the right name."""
    names = [t.name for t in list_tools()]
    assert "verify_mining_proof" in names


def test_verify_mining_proof_spec_shape():
    spec = _VERIFY_MINING_SPEC
    assert spec.name == "verify_mining_proof"
    assert spec.risk == "read"
    assert spec.requires_target is True
    assert spec.supports_bulk is True
    assert spec.category == "diagnostics"
    # DCENT_OS-only — S99verify ships in DCENT_OS rootfs overlays.
    assert spec.applies_to_firmware == ("dcentos",)
    # has_plan_mode False — plan_only path is a synthetic dry-run.
    assert spec.has_plan_mode is False
    arg_names = {a.name for a in spec.args}
    assert "wait_seconds" in arg_names
    assert "output_format" in arg_names


# ---------------------------------------------------------------------------
# Status → proof_ladder mapping
# ---------------------------------------------------------------------------


def test_status_proven_to_states():
    ok, ladder, scope = _proof_status_to_states(
        MiningProofStatus.PROVEN, fetch_failed=False
    )
    assert ok is True
    assert ladder == "mining_proof_observed"
    assert scope == "target_observed_all_passed"


def test_status_partial_to_states():
    ok, ladder, scope = _proof_status_to_states(
        MiningProofStatus.PARTIAL, fetch_failed=False
    )
    assert ok is True
    assert ladder == "expected_version_observed"
    assert scope == "target_observed_partial"


def test_status_failed_to_states():
    ok, ladder, scope = _proof_status_to_states(
        MiningProofStatus.FAILED, fetch_failed=False
    )
    assert ok is False
    assert ladder == "failed"
    assert scope == "mining_proof_failed"


def test_status_unverifiable_fetch_failure_to_states():
    """SSH fetch failed → not_target_contacted scope."""
    ok, ladder, scope = _proof_status_to_states(
        MiningProofStatus.UNVERIFIABLE, fetch_failed=True
    )
    assert ok is False
    assert ladder == "unknown_after_upload"
    assert scope == "not_target_contacted"


def test_status_unverifiable_artifact_missing_to_states():
    """Artifact missing (but SSH worked) → mining_proof_unverifiable scope."""
    ok, ladder, scope = _proof_status_to_states(
        MiningProofStatus.UNVERIFIABLE, fetch_failed=False
    )
    assert ok is False
    assert ladder == "unknown_after_upload"
    assert scope == "mining_proof_unverifiable"


# ---------------------------------------------------------------------------
# Wrapper invocation — patches the underlying verifier
# ---------------------------------------------------------------------------


def _make_verification(
    status: MiningProofStatus, *, parse_errors=None
) -> MiningProofVerification:
    return MiningProofVerification(
        status=status,
        checks=[
            MiningProofCheck(
                name="chain_enum",
                outcome=CheckOutcome.PASS,
                detail="60 chips >= 60",
                budget_seconds=60,
                observed_seconds=12.0,
            ),
            MiningProofCheck(
                name="first_nonce",
                outcome=CheckOutcome.PASS,
                detail="+45.2s",
                budget_seconds=120,
                observed_seconds=45.2,
            ),
            MiningProofCheck(
                name="first_share",
                outcome=CheckOutcome.PASS,
                detail="+150.0s",
                budget_seconds=180,
                observed_seconds=150.0,
            ),
        ],
        board_family="am1-s9",
        board_target="am1-s9",
        platform="zynq",
        all_v14_passed=True if status == MiningProofStatus.PROVEN else False,
        v14_failures=[] if status == MiningProofStatus.PROVEN else ["V13"],
        parse_errors=list(parse_errors or []),
    )


@pytest.mark.asyncio
async def test_wrapper_invokes_underlying_verifier(monkeypatch):
    """Single-target call invokes cli_verify_mining._verify_with_wait."""
    captured: list[Any] = []

    async def _fake_verify(ns):
        captured.append(ns)
        return _make_verification(MiningProofStatus.PROVEN)

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    result = await _run_verify_mining_proof(
        targets=["10.0.0.1"],
        args={"wait_seconds": 30, "output_format": "json"},
        plan_only=False,
        on_log=None,
    )
    assert result.ok is True
    assert result.proof_ladder_state == "mining_proof_observed"
    assert result.proof_scope == "target_observed_all_passed"
    assert len(result.rows) == 1
    assert result.rows[0]["status"] == "proven"
    # Underlying verifier called with the right wait_seconds.
    assert captured
    assert captured[0].target == "10.0.0.1"
    assert captured[0].wait == 30


@pytest.mark.asyncio
async def test_wrapper_bulk_iterates_targets(monkeypatch):
    """Multi-target run hits the verifier once per IP."""
    call_targets: list[str] = []

    async def _fake_verify(ns):
        call_targets.append(ns.target)
        return _make_verification(MiningProofStatus.PROVEN)

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    result = await _run_verify_mining_proof(
        targets=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        args={"wait_seconds": 5, "output_format": "json"},
        plan_only=False,
        on_log=None,
    )
    assert call_targets == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert len(result.rows) == 3
    for ip, row in zip(call_targets, result.rows):
        assert row["ip"] == ip


@pytest.mark.asyncio
async def test_wrapper_aggregates_worst_case(monkeypatch):
    """When multiple targets disagree, the aggregate verdict is worst-case."""
    statuses = iter([
        MiningProofStatus.PROVEN,
        MiningProofStatus.FAILED,
        MiningProofStatus.PROVEN,
    ])

    async def _fake_verify(ns):
        return _make_verification(next(statuses))

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    result = await _run_verify_mining_proof(
        targets=["10.0.0.1", "10.0.0.2", "10.0.0.3"],
        args={"wait_seconds": 1, "output_format": "json"},
        plan_only=False,
        on_log=None,
    )
    # Worst-case: FAILED.
    assert result.proof_ladder_state == "failed"
    assert result.ok is False


@pytest.mark.asyncio
async def test_wrapper_plan_only_does_not_contact_targets(monkeypatch):
    """plan_only=True returns dry_run_ready with no SSH attempt."""
    called = [False]

    async def _fake_verify(ns):
        called[0] = True
        return _make_verification(MiningProofStatus.PROVEN)

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    result = await _run_verify_mining_proof(
        targets=["10.0.0.1"],
        args={"wait_seconds": 30},
        plan_only=True,
        on_log=None,
    )
    assert result.proof_ladder_state == "dry_run_ready"
    assert result.proof_scope == "not_target_contacted"
    assert result.ok is True
    assert called[0] is False


@pytest.mark.asyncio
async def test_wrapper_emits_progress_lines(monkeypatch):
    """on_log surfaces per-check progress lines."""
    async def _fake_verify(ns):
        return _make_verification(MiningProofStatus.PROVEN)

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    captured: list[str] = []
    await _run_verify_mining_proof(
        targets=["10.0.0.1"],
        args={"wait_seconds": 120, "output_format": "json"},
        plan_only=False,
        on_log=captured.append,
    )
    # Per-check lines emitted.
    joined = "\n".join(captured)
    assert "chain enum" in joined.lower()
    assert "first nonce" in joined.lower()
    assert "first share" in joined.lower()
    # Final verdict line.
    assert "PROVEN" in joined.upper()


@pytest.mark.asyncio
async def test_wrapper_no_targets_returns_failure():
    """Empty target list is a hard failure (defensive)."""
    result = await _run_verify_mining_proof(
        targets=[],
        args={},
        plan_only=False,
        on_log=None,
    )
    assert result.ok is False
    assert result.proof_ladder_state == "failed"
    assert "at least one target" in result.summary


@pytest.mark.asyncio
async def test_wrapper_handles_verifier_crash(monkeypatch):
    """If the underlying verifier raises, the row reports unverifiable."""
    async def _fake_verify(ns):
        raise RuntimeError("synthetic SSH timeout")

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    result = await _run_verify_mining_proof(
        targets=["10.0.0.1"],
        args={"wait_seconds": 5},
        plan_only=False,
        on_log=None,
    )
    assert result.ok is False
    assert result.rows[0]["status"] == "unverifiable"
    assert "synthetic SSH timeout" in (result.rows[0].get("error") or "")


@pytest.mark.asyncio
async def test_run_tool_dispatches_to_wrapper(monkeypatch):
    """The registry's run_tool() entrypoint routes by name."""
    async def _fake_verify(ns):
        return _make_verification(MiningProofStatus.PROVEN)

    from dcent_toolbox.cli.commands import verify_mining as cli_verify_mining
    monkeypatch.setattr(cli_verify_mining, "_verify_with_wait", _fake_verify)

    result = await run_tool(
        "verify_mining_proof",
        ["10.0.0.1"],
        {"wait_seconds": 5, "output_format": "json"},
        plan_only=False,
    )
    assert result.ok is True
    assert result.proof_ladder_state == "mining_proof_observed"
