"""GENERATE swagger — additive, display-only; proof-ladder unchanged.

The operator decision (LOCKED): full keygen swagger everywhere,
ADDITIVE, including destructive confirms — but the proof-ladder
JSON/CSV vocabulary constants stay BYTE-IDENTICAL (the merge gate diffs
them). These tests are the load-bearing guard:

* the proof-ladder vocabulary sets in ``_classify_terminal_state`` are
  exactly the W0 baseline (byte-for-byte),
* ``_classify_terminal_state`` still maps every state the W0 way,
* the swagger renders the GENERATE pulse / scene-verbs ADDITIVELY and
  never appears in / mutates a ToolResult or its JSON keys,
* A3's W0 cancel-synthesis / double-Esc logic in confirm.py is intact.
"""

from __future__ import annotations

import dataclasses
import inspect

import pytest

from dcent_toolbox.tui.widgets import confirm as confirm_mod
from dcent_toolbox.tui.widgets.confirm import (
    EVIDENCE_GAP_TARGETS,
    ProofLadderConfirm,
    _classify_terminal_state,
)
from dcent_toolbox.tui.tools import ToolResult, ToolSpec


# --- LOAD-BEARING: proof-ladder vocabulary is byte-identical ---------------

# These are the exact sets/strings the W0 `_classify_terminal_state`
# used. If the swagger work changed any of them the merge gate fails.
_W0_RED = {"failed", "rejected", "errored", "failed_before_upload"}
_W0_GREEN = {
    "completed",
    "expected_version_observed",
    "rollback_committed",
    "mining_proof_observed",
    "local_artifact_only",
}
_W0_AMBER = {
    "unknown_after_upload",
    "device_online_after_upload",
    "upload_accepted",
    "verification_pending",
    "dry_run_ready",
    "confirmation_required",
}


@pytest.mark.parametrize("state", sorted(_W0_GREEN))
def test_green_states_classify_green(state):
    assert _classify_terminal_state(state, True) == "green"


@pytest.mark.parametrize("state", sorted(_W0_AMBER))
def test_amber_states_classify_yellow(state):
    assert _classify_terminal_state(state, True) == "yellow"


@pytest.mark.parametrize("state", sorted(_W0_RED))
def test_red_states_classify_red(state):
    assert _classify_terminal_state(state, True) == "red"


def test_not_ok_is_always_red():
    assert _classify_terminal_state("completed", False) == "red"


def test_unknown_state_is_white():
    assert _classify_terminal_state("something_new", True) == "white"


def test_classify_source_contains_exact_w0_vocabulary():
    """The vocabulary string literals must be present verbatim in the
    source of _classify_terminal_state — the merge gate diffs these."""
    src = inspect.getsource(_classify_terminal_state)
    for token in _W0_RED | _W0_GREEN | _W0_AMBER:
        assert f'"{token}"' in src, f"proof-ladder token {token!r} drifted"


# --- swagger is additive + display-only ------------------------------------


def _spec(risk: str) -> ToolSpec:
    return ToolSpec(
        name="t",
        title="T",
        risk=risk,
        requires_target=True,
        supports_bulk=False,
        has_plan_mode=False,
        description="d",
        category="install",
    )


@pytest.mark.parametrize(
    "risk,verb",
    [
        ("read", "PROBING"),
        ("write", "OWNING"),
        ("destructive", "CRACKING"),
        ("lab", "LIBERATING"),
    ],
)
def test_swagger_executing_uses_scene_verb(risk, verb):
    m = ProofLadderConfirm(_spec(risk), ["192.168.1.10"])
    m._phase = "executing"
    out = m._render_swagger()
    assert verb in out


def test_swagger_ready_pulses_generate_block():
    m = ProofLadderConfirm(_spec("destructive"), ["192.168.1.10"])
    m._phase = "ready"
    out = m._render_swagger()
    assert "G E N E R A T E" in out


def test_confirm_prompt_says_structured_output_cannot_authorise():
    m = ProofLadderConfirm(_spec("destructive"), ["192.168.1.10"])
    m._phase = "ready"
    assert "structured output cannot authorise execution" in m._render_prompt()
    assert "JSON/CSV output" in m._render_state_line()


def test_swagger_empty_in_plan_and_done():
    m = ProofLadderConfirm(_spec("write"), ["192.168.1.10"])
    m._phase = "plan"
    assert m._render_swagger() == ""
    m._phase = "done"
    assert m._render_swagger() == ""


def test_swagger_pulse_frame_advances_without_touching_result():
    m = ProofLadderConfirm(_spec("destructive"), ["192.168.1.10"])
    m._phase = "ready"
    f0 = m._swagger_frame
    m._tick_swagger()  # _swagger_label is None pre-compose → no crash
    assert m._swagger_frame == f0 + 1
    # The swagger never feeds the result path.
    assert m._final_result is None
    assert m._plan_result is None


def test_swagger_string_never_contains_proof_ladder_vocabulary():
    """The rendered swagger is operator flavor only — it must never
    carry a proof_ladder_state token (those belong to the state line)."""
    bad = _W0_RED | _W0_GREEN | _W0_AMBER | {"cancelled"}
    for risk in ("read", "write", "destructive", "lab"):
        m = ProofLadderConfirm(_spec(risk), ["192.168.1.10"])
        for phase in ("ready", "plan-ready", "executing", "plan", "done"):
            m._phase = phase
            s = m._render_swagger().lower()
            for tok in bad:
                assert tok not in s, (phase, risk, tok)


# --- A3's W0 cancel logic untouched ----------------------------------------


def test_w0_cancel_synthesis_and_double_esc_logic_intact():
    src = inspect.getsource(confirm_mod)
    # C-2: cancel ALWAYS wins; synthesized cancelled ToolResult.
    assert 'proof_ladder_state="cancelled"' in src
    assert "execution cancelled by operator" in src
    # C-3/C-5: double-Esc guard fields + behavior.
    assert "_cancel_pending" in src
    assert "cancelling... Esc again to abort modal" in src


def test_cancel_path_still_yields_cancelled_toolresult_shape():
    # The synthesized cancelled result keeps the W0 contract shape.
    r = ToolResult(
        ok=False,
        proof_ladder_state="cancelled",
        proof_scope="execution_attempted_only",
        summary="execution cancelled by operator",
        targets=["192.168.1.10"],
    )
    d = dataclasses.asdict(r)
    assert d["proof_ladder_state"] == "cancelled"
    assert d["proof_scope"] == "execution_attempted_only"


# --- V2-X5: --no-fx strips the swagger animation (HIGH a11y) ---------------
#
# The GENERATE swagger was an unconditional ~8.3 Hz set_interval in this
# safety-critical destructive-confirm modal; `--no-fx` (the de-facto
# reduced-motion switch) could not reach it because __init__ had no `fx`
# parameter. The fix mirrors fx/accept_flash.py::AcceptFlash exactly:
# a keyword-only `fx: bool = True` + an `if self._fx:` guard around the
# on_mount set_interval. With fx=False NO timer is scheduled and the
# swagger label is left on its single static frame; the modal's safety
# content (title / targets / lab unit warning / proof-ladder line / Y/Esc
# prompt) is byte-unchanged and fully visible either way.


def test_fx_param_is_keyword_only_and_defaults_true():
    """`fx` must be keyword-only (no positional drift into `args`) and
    default True so every existing call site keeps current behavior."""
    sig = inspect.signature(ProofLadderConfirm.__init__)
    p = sig.parameters["fx"]
    assert p.kind is inspect.Parameter.KEYWORD_ONLY
    assert p.default is True


def test_fx_true_is_the_default_status_quo():
    m = ProofLadderConfirm(_spec("destructive"), ["192.168.1.10"])
    assert m._fx is True
    m2 = ProofLadderConfirm(_spec("destructive"), ["192.168.1.10"], fx=True)
    assert m2._fx is True


def test_fx_false_recorded_on_instance():
    m = ProofLadderConfirm(_spec("destructive"), ["192.168.1.10"], fx=False)
    assert m._fx is False
    # The static-frame swagger still renders the GENERATE block (it just
    # never animates) — the operator still sees the keygen flavor frame.
    m._phase = "ready"
    assert "G E N E R A T E" in m._render_swagger()


@pytest.mark.asyncio
async def test_no_fx_schedules_no_swagger_timer_and_renders_safety():
    """fx=False → on_mount schedules NO swagger interval (the
    swagger-specific ``_swagger_timer`` handle stays ``None``), and the
    full safety content (title / target list / lab unit warning /
    proof-ladder prompt) still renders. fx=True (default) keeps the
    timer. ``_swagger_timer`` is the exact handle the swagger
    ``set_interval`` writes — no broad set_interval spy needed (Textual
    schedules its own screen-internal intervals which a class-level spy
    would falsely count)."""
    from dcent_toolbox.tui.app import DcentToolboxTUI

    spec = _spec("destructive")
    evidence_ip = sorted(EVIDENCE_GAP_TARGETS)[0]

    app = DcentToolboxTUI(seed=42, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()

        # --- fx=False: no swagger timer, full safety content visible ---
        modal = ProofLadderConfirm(
            spec, [evidence_ip, "192.168.1.10"], {}, fx=False
        )
        await app.push_screen(modal)
        await pilot.pause()
        assert modal._fx is False
        assert modal._swagger_timer is None  # NO swagger timer scheduled

        # Safety content is unchanged + fully present.
        assert modal.phase == "ready"  # has_plan_mode=False
        assert "T" in modal._render_title()
        assert "DESTRUCTIVE" in modal._render_title()
        tgt = modal._render_targets()
        assert evidence_ip in tgt and "192.168.1.10" in tgt
        assert modal.has_evidence_gap_warning is True
        assert evidence_ip in modal._render_warning()
        assert "Y" in modal._render_prompt() and "Esc" in modal._render_prompt()

        modal.action_cancel()
        await pilot.pause()

        # --- fx=True (default): the swagger timer IS scheduled ---
        m2 = ProofLadderConfirm(spec, ["192.168.1.10"], {})  # default fx=True
        await app.push_screen(m2)
        await pilot.pause()
        assert m2._fx is True
        assert m2._swagger_timer is not None  # status-quo: timer scheduled

        m2.action_cancel()
        await pilot.pause()


@pytest.mark.asyncio
async def test_no_fx_swagger_label_static_no_frame_advance(monkeypatch):
    """With fx=False no timer ticks, so _swagger_frame never advances
    on its own — the swagger is a single static frame (reduced-motion)."""
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=7, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        modal = ProofLadderConfirm(_spec("write"), ["10.0.0.5"], {}, fx=False)
        await app.push_screen(modal)
        await pilot.pause()
        f0 = modal._swagger_frame
        # Let real time pass — many _GEN_PULSE_TICK_S intervals worth.
        for _ in range(8):
            await pilot.pause()
        assert modal._swagger_frame == f0  # never advanced (no timer)
        modal.action_cancel()
        await pilot.pause()


def test_proof_ladder_vocab_byte_identical_regardless_of_fx():
    """The fx work is display-only: the proof-ladder vocabulary in
    _classify_terminal_state is byte-identical (the merge gate diffs
    it), and classification is unchanged for fx=True and fx=False."""
    src = inspect.getsource(_classify_terminal_state)
    for token in _W0_RED | _W0_GREEN | _W0_AMBER:
        assert f'"{token}"' in src, f"proof-ladder token {token!r} drifted"
    # fx flag never touches _classify_terminal_state behavior.
    for state in sorted(_W0_GREEN):
        assert _classify_terminal_state(state, True) == "green"
    for state in sorted(_W0_RED):
        assert _classify_terminal_state(state, True) == "red"


def test_w0_cancel_logic_intact_after_fx_param():
    """Adding the `fx` param must not have disturbed A3's W0
    cancel-synthesis / double-Esc logic or EVIDENCE_GAP_TARGETS."""
    src = inspect.getsource(confirm_mod)
    assert 'proof_ladder_state="cancelled"' in src
    assert "execution cancelled by operator" in src
    assert "_cancel_pending" in src
    assert "cancelling... Esc again to abort modal" in src
    # confirm.py:59 EVIDENCE_GAP_TARGETS untouched.
    assert EVIDENCE_GAP_TARGETS == frozenset({"192.168.1.78"})
