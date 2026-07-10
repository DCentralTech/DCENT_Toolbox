# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""CE-331: the proof-ladder plan phase must BLOCK execution when the plan
fails or crashes.

Before the fix, both plan-failure modes landed the modal in an authorizable
state (``ready`` on crash, ``plan-ready`` on a failed ToolResult), so pressing
Y executed anyway — fail-OPEN. The fix routes both into a terminal,
non-authorizable ``plan-failed`` phase.

Harness mirrors
``tests/test_command_surface.py::test_confirm_phase_transitions_plan_then_execute``.
"""

from __future__ import annotations

import json as _json
from dataclasses import asdict

import pytest

from dcent_toolbox.tui.tools import ToolSpec


def _write_risk_spec(name: str = "reboot") -> ToolSpec:
    return ToolSpec(
        name=name,
        title="Reboot miner",
        risk="write",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=True,
        args=(),
        description="Reboot miners",
        category="management",
    )


@pytest.mark.asyncio
async def test_plan_crash_blocks_execute(monkeypatch):
    """A plan phase that raises must settle in ``plan-failed`` and Y must be a
    no-op (execute stream never fires)."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ProofLadderConfirm
    from dcent_toolbox.tui.widgets import confirm as confirm_mod

    stream_calls: list = []

    async def fake_run_tool(name, targets, args, plan_only=False, on_log=None):
        if plan_only:
            raise RuntimeError("boom")
        raise AssertionError("run_tool must not run for execute on plan-failed")

    async def fake_stream_tool(name, targets, args, plan_only=False):
        stream_calls.append((name, targets))
        yield "should-never-be-consumed"

    monkeypatch.setattr(confirm_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(confirm_mod, "stream_tool", fake_stream_tool)

    app = DcentToolboxTUI(seed=15, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _write_risk_spec()
        modal = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal)
        await pilot.pause()
        for _ in range(20):
            if modal.phase == "plan-failed":
                break
            await pilot.pause()
        assert modal.phase == "plan-failed"
        assert modal.plan_result is not None
        assert modal.plan_result.ok is False
        assert modal.plan_result.proof_ladder_state == "failed"

        modal.action_authorise()
        for _ in range(10):
            await pilot.pause()
        assert modal.final_result is None
        assert modal.phase == "plan-failed"
        assert stream_calls == [], "execute stream must never fire on plan-failed"
        modal.action_cancel()
        await pilot.pause()


@pytest.mark.asyncio
async def test_plan_failure_blocks_execute(monkeypatch):
    """A plan that returns a failed ToolResult (ok=False / proof_ladder_state
    'failed') must also settle in ``plan-failed`` and refuse Y."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.tools import ToolResult
    from dcent_toolbox.tui.widgets import ProofLadderConfirm
    from dcent_toolbox.tui.widgets import confirm as confirm_mod

    stream_calls: list = []

    plan_result = ToolResult(
        ok=False,
        proof_ladder_state="failed",
        proof_scope="not_target_contacted",
        summary="plan failed",
        targets=["1.2.3.4"],
    )

    async def fake_run_tool(name, targets, args, plan_only=False, on_log=None):
        if plan_only:
            return plan_result
        raise AssertionError("run_tool must not run for execute on plan-failed")

    async def fake_stream_tool(name, targets, args, plan_only=False):
        stream_calls.append((name, targets))
        yield "should-never-be-consumed"

    monkeypatch.setattr(confirm_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(confirm_mod, "stream_tool", fake_stream_tool)

    app = DcentToolboxTUI(seed=15, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _write_risk_spec()
        modal = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal)
        await pilot.pause()
        for _ in range(20):
            if modal.phase == "plan-failed":
                break
            await pilot.pause()
        assert modal.phase == "plan-failed"
        assert modal.plan_result is not None
        assert modal.plan_result.ok is False
        assert modal.plan_result.proof_ladder_state == "failed"

        modal.action_authorise()
        for _ in range(10):
            await pilot.pause()
        assert modal.final_result is None
        assert modal.phase == "plan-failed"
        assert stream_calls == [], "execute stream must never fire on plan-failed"
        modal.action_cancel()
        await pilot.pause()


@pytest.mark.asyncio
async def test_healthy_plan_still_executes(monkeypatch):
    """Regression: a healthy plan (dry_run_ready, ok=True) still reaches
    ``plan-ready`` and Y drives it through to ``done``."""
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.tools import ToolResult
    from dcent_toolbox.tui.widgets import ProofLadderConfirm
    from dcent_toolbox.tui.widgets import confirm as confirm_mod

    plan_result = ToolResult(
        ok=True,
        proof_ladder_state="dry_run_ready",
        proof_scope="not_target_contacted",
        summary="plan",
        targets=["1.2.3.4"],
    )
    exec_result = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="management_reachable_only",
        summary="ok",
        targets=["1.2.3.4"],
    )

    async def fake_run_tool(name, targets, args, plan_only=False, on_log=None):
        return plan_result if plan_only else exec_result

    async def fake_stream_tool(name, targets, args, plan_only=False):
        yield "executing"
        payload = _json.dumps(asdict(exec_result), default=str)
        yield f"__tool_result__:{payload}"

    monkeypatch.setattr(confirm_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(confirm_mod, "stream_tool", fake_stream_tool)

    app = DcentToolboxTUI(seed=15, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _write_risk_spec()
        modal = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal)
        await pilot.pause()
        for _ in range(20):
            if modal.plan_result is not None:
                break
            await pilot.pause()
        assert modal.plan_result is not None
        assert modal.phase == "plan-ready"
        modal.action_authorise()
        for _ in range(30):
            if modal.final_result is not None:
                break
            await pilot.pause()
        assert modal.final_result is not None
        assert modal.final_result.ok is True
        assert modal.phase == "done"
        modal.action_cancel()
        await pilot.pause()
