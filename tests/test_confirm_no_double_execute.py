"""Regression test for wave-4 audit SAFETY-1.

ProofLadderConfirm._run_execute_phase used to:
    1. Iterate ``async for line in stream_tool(..., plan_only=False)``
    2. Then call ``run_tool(..., plan_only=False)`` AGAIN

``stream_tool`` already invokes ``run_tool`` internally — so destructive
ops would execute TWICE (and 2N+2 times for fleet ops). For example,
flashing N miners would attempt N actual flashes + N+2 calls.

After the fix, ``_run_execute_phase`` consumes the ``__tool_result__:``
sentinel that ``stream_tool`` yields as its final line and parses it
into a ToolResult — NO second invocation.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import asdict

import pytest

from dcent_toolbox.tui.tools import ToolResult, ToolSpec


def _destructive_spec() -> ToolSpec:
    return ToolSpec(
        name="reboot",
        title="Reboot miner",
        risk="destructive",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=False,  # ready phase immediately
        args=(),
        description="Force reboot",
        category="management",
    )


@pytest.mark.asyncio
async def test_execute_phase_invokes_underlying_run_tool_exactly_once(
    monkeypatch,
):
    """Y press at confirm modal must NOT invoke run_tool twice.

    Monkeypatch both ``run_tool`` and ``stream_tool`` so they share an
    invocation counter, then drive a destructive confirm modal through
    its execute phase. Total ``run_tool`` invocations should be EXACTLY
    1 (the one inside ``stream_tool``); the confirm widget itself must
    never re-call ``run_tool``.
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ProofLadderConfirm
    from dcent_toolbox.tui import widgets as widgets_pkg
    from dcent_toolbox.tui.widgets import confirm as confirm_mod

    invocation_counter = {"run_tool": 0}

    expected_result = ToolResult(
        ok=True,
        proof_ladder_state="completed",
        proof_scope="execution_attempted_only",
        summary="reboot ok",
        targets=["1.2.3.4"],
    )

    async def fake_run_tool(name, targets, args, plan_only=False, on_log=None):
        invocation_counter["run_tool"] += 1
        return expected_result

    async def fake_stream_tool(name, targets, args, plan_only=False):
        # Mimic stream_tool's contract: yield lines, then yield the
        # __tool_result__: sentinel. The stream is also a place where
        # run_tool is invoked internally — so we bump the counter here
        # to simulate that.
        invocation_counter["run_tool"] += 1
        yield "executing line 1"
        yield "executing line 2"
        payload = json.dumps(asdict(expected_result), default=str)
        yield f"__tool_result__:{payload}"

    # Patch the names that confirm.py imported.
    monkeypatch.setattr(confirm_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(confirm_mod, "stream_tool", fake_stream_tool)

    app = DcentToolboxTUI(seed=99, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _destructive_spec()
        modal = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal)
        await pilot.pause()
        assert modal.phase == "ready"

        # Y press → kicks off execute phase.
        modal.action_authorise()
        # Drain worker.
        for _ in range(40):
            if modal.final_result is not None:
                break
            await pilot.pause()
        assert modal.final_result is not None
        assert modal.final_result.ok is True
        assert modal.final_result.proof_ladder_state == "completed"

        # CRITICAL: exactly one run_tool invocation overall (the one
        # inside fake_stream_tool). The confirm widget must NOT call
        # run_tool a second time.
        assert invocation_counter["run_tool"] == 1, (
            f"run_tool was invoked {invocation_counter['run_tool']} times — "
            "this is a brick-risk regression (double-execute)."
        )
        modal.action_cancel()
        await pilot.pause()


@pytest.mark.asyncio
async def test_execute_phase_handles_cancel_without_invoking_run_tool(
    monkeypatch,
):
    """Esc cancel mid-stream must short-circuit cleanly.

    The legacy code path would have proceeded to a second ``run_tool``
    call after the stream loop bailed; the fix ensures cancel sets a
    cancelled-state ToolResult and never re-invokes.
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ProofLadderConfirm
    from dcent_toolbox.tui.widgets import confirm as confirm_mod

    counter = {"run_tool": 0}

    async def fake_run_tool(*a, **kw):
        counter["run_tool"] += 1
        return ToolResult(
            ok=False,
            proof_ladder_state="failed",
            proof_scope="execution_attempted_only",
            summary="should not be invoked",
            targets=["1.2.3.4"],
        )

    # stream_tool that simulates cancellation by checking the modal's
    # internal flag (we'll set it before draining)
    async def fake_stream_tool(name, targets, args, plan_only=False):
        counter["run_tool"] += 1
        for i in range(50):
            yield f"line {i}"
            await asyncio.sleep(0)
        yield "__tool_result__:" + json.dumps({"ok": False})

    monkeypatch.setattr(confirm_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(confirm_mod, "stream_tool", fake_stream_tool)

    app = DcentToolboxTUI(seed=98, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _destructive_spec()
        modal = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal)
        await pilot.pause()
        modal.action_authorise()
        await pilot.pause()
        # Cancel mid-stream.
        modal._cancelled = True
        for _ in range(40):
            if modal.final_result is not None:
                break
            await pilot.pause()
        # exactly one run_tool invocation (inside fake_stream_tool).
        # The confirm widget must NEVER re-invoke after cancel.
        assert counter["run_tool"] == 1, (
            f"run_tool was invoked {counter['run_tool']} times after cancel"
        )
        modal.action_cancel()
        await pilot.pause()
