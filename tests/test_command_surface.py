"""Tests for the wave-3 command surface.

Covers:

* Stub tools module shape (8 specs, sorted, all have known categories)
* Each modal mounts under App.run_test() without crashing
* CommandPalette fuzzy filter behaviour
* ArgPromptModal validates required fields
* ProofLadderConfirm Phase 1 → Phase 2 transitions correctly via the
  stub run_tool
* The 203.0.113.78 evidence-gap warning appears (and only when that
  target is in the list)
* Bulk select: Space toggles the row state and a tool launched from
  the action menu uses the selected list
* F1 opens HelpModal, Esc closes it
* OutputPanel start_run/append_line/finish_run lifecycle
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Sequence

import pytest

from dcent_toolbox.tui.tools import (
    ArgSpec,
    ToolResult,
    ToolSpec,
    list_tools,
    run_tool,
    stream_tool,
)


# ---------------------------------------------------------------------------
# Stub module shape
# ---------------------------------------------------------------------------


def test_registry_has_known_count():
    """Wave-4 audit TEST-2: the wave-3 stub shipped 8 specs. Wave-3
    real registry shipped 37. Wave-4 splice added install-dcentos-wizard
    + 3 axe entries (37→41). Count is fetched dynamically to track
    future drift without forcing a churn on every entry add.
    """
    specs = list_tools()
    # At least the wave-3 (37) + wave-4 (4) entries.
    assert len(specs) >= 41
    # Names must be unique.
    names = [s.name for s in specs]
    assert len(names) == len(set(names)), (
        f"duplicate tool names in registry: {names}"
    )


def test_specs_have_all_required_fields():
    for spec in list_tools():
        assert spec.name
        assert spec.title
        assert spec.risk in ("read", "write", "destructive", "lab")
        assert isinstance(spec.requires_target, bool)
        assert isinstance(spec.supports_bulk, bool)
        assert isinstance(spec.has_plan_mode, bool)
        assert isinstance(spec.args, tuple)
        assert spec.description
        assert spec.category


def test_registry_covers_known_risk_classes():
    """Wave-4 audit TEST-2 / brief follow-up note: real wave-3 + wave-4
    registry doesn't include any 'lab' risk entry yet (lab is reserved
    for future tools that require a bench harness). Assert the risks
    are a subset of the protocol vocabulary.
    """
    risks = {s.risk for s in list_tools()}
    assert risks.issubset({"read", "write", "destructive", "lab"})
    # At minimum we have the three live classes shipping in wave-4.
    assert {"read", "write", "destructive"}.issubset(risks)


def test_global_json_flag_is_accepted_after_command(capsys, monkeypatch):
    """Documented CLI form: machine-output flags work after the command."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    cli_app.main(["scan", "--plan", "--json"])
    captured = capsys.readouterr()

    payload = json.loads(captured.out)
    assert payload["scan_state"] == "dry_run_ready"
    assert payload["proof_scope"] == "not_target_contacted"
    assert captured.err == ""


def test_global_json_flag_before_command_is_not_overwritten(capsys, monkeypatch):
    """Subparser aliases use SUPPRESS defaults, preserving root globals."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    cli_app.main(["--json", "scan", "--plan"])
    captured = capsys.readouterr()

    payload = json.loads(captured.out)
    assert payload["scan_state"] == "dry_run_ready"


def test_global_csv_flag_is_accepted_after_nested_subcommand(capsys, monkeypatch):
    """Nested argparse subcommands inherit the same machine-output aliases."""
    from dcent_toolbox.cli import app as cli_app

    monkeypatch.setenv("DCENT_NO_BANNER", "1")
    cli_app.main(["tune", "profiles", "--model", "s9", "--csv"])
    captured = capsys.readouterr()

    assert captured.out.splitlines()[0] == (
        "model_key,profile,frequency,voltage,use_case"
    )
    assert "s9,silent" in captured.out
    assert captured.err == ""


@pytest.mark.asyncio
async def test_run_tool_plan_returns_dry_run_ready(monkeypatch):
    """Monkeypatch the underlying handler so we can drive a known
    proof_ladder_state through the real wrappers without hitting any
    network or subprocess.
    """
    import json as _json
    import dcent_toolbox.cli.commands.reboot as cli_reboot

    def _fake(ns):
        print(_json.dumps({"results": [
            {"ip": "1.2.3.4", "success": True,
             "proof_ladder_state": "dry_run_ready",
             "proof_scope": "not_target_contacted"}
        ]}))

    monkeypatch.setattr(cli_reboot, "run", _fake)
    result = await run_tool("reboot", ["1.2.3.4"], {}, plan_only=True)
    assert result.ok is True
    assert result.proof_ladder_state == "dry_run_ready"


@pytest.mark.asyncio
async def test_run_tool_execute_returns_a_proof_state(monkeypatch):
    """Wrappers must return a non-empty proof_ladder_state on execute."""
    import json as _json
    import dcent_toolbox.cli.commands.reboot as cli_reboot

    def _fake(ns):
        print(_json.dumps({"results": [
            {"ip": "1.2.3.4", "success": True,
             "proof_ladder_state": "command_sent",
             "proof_scope": "management_reachable_only"}
        ]}))

    monkeypatch.setattr(cli_reboot, "run", _fake)
    result = await run_tool(
        "reboot", ["1.2.3.4"], {"yes": True}, plan_only=False
    )
    assert result.proof_ladder_state, "execute must return a proof state"


@pytest.mark.asyncio
async def test_stream_tool_yields_lines(monkeypatch):
    import json as _json
    import dcent_toolbox.cli.commands.info as cli_info

    def _fake(ns):
        print(_json.dumps({"results": [
            {"ip": "1.2.3.4", "model": "S9", "success": True}
        ]}))

    monkeypatch.setattr(cli_info, "run", _fake)
    lines = []
    async for line in stream_tool("info", ["1.2.3.4"], {}):
        lines.append(line)
    assert lines  # at least one line


# ---------------------------------------------------------------------------
# CommandPalette
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_palette_mounts_under_run_test():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import CommandPalette

    app = DcentToolboxTUI(seed=10, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        # Push CommandPalette manually; we don't depend on the Ctrl+P
        # binding here because Textual's test harness sometimes drops
        # ctrl-combos on some terminals.
        modal = CommandPalette()
        await app.push_screen(modal)
        await pilot.pause()
        # Wave-4 audit TEST-2: load ALL registered specs (no longer 8).
        assert len(modal.filtered_specs) == len(list_tools())
        await app.pop_screen()


@pytest.mark.asyncio
async def test_palette_fuzzy_filter_narrows_results():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import CommandPalette

    # V2-X8: the palette now drives its live filter through the ranked
    # ``registry.match_tools`` (kebab-alias-aware, scored, subsequence,
    # did-you-mean) — NOT the old naive ``q in haystack`` substring.
    # The oracle for "what should be shown" is therefore match_tools
    # itself, not a pure-substring containment check (which would
    # wrongly reject the legitimate subsequence hits the ranked matcher
    # is *supposed* to surface). This keeps the harness honest (real
    # keystroke / real Input.Changed, the W0-B4 fix) while pinning the
    # NEW contract for the right reason.
    from dcent_toolbox.tui.tools.registry import match_tools

    async def _type_query(pilot, modal, query: str) -> None:
        """Drive the palette filter the way Textual actually delivers
        it: real keystrokes into the focused ``#palette-input``.

        The live filter is message-driven —
        ``@on(Input.Changed, "#palette-input")`` recomputes
        ``_filtered`` (see ``tui/widgets/palette.py``). Programmatically
        assigning ``modal._input.value`` does NOT reliably post an
        ``Input.Changed`` message synchronously under current Textual,
        so the handler never runs and ``filtered_specs`` stays at the
        full unfiltered list — that is exactly what made the old harness
        stale-by-harness (it raced one pump cycle; it was not a feature
        bug). Press keys instead: every keystroke posts a real
        ``Input.Changed`` that the handler consumes, which is the same
        path a human operator exercises.

        Steps: focus the input, clear any prior text via
        ``Input.clear()`` (itself posts ``Input.Changed`` -> resets the
        filter to the full list), then press the query characters one by
        one. Finally wait on the observable post-condition (the filter
        settled to exactly ``match_tools(query, all_specs)``) rather
        than racing a fixed number of pauses, so the test stays
        order/timing independent under sibling-test event-loop pressure.
        """
        modal._input.focus()
        await pilot.pause()
        modal._input.clear()
        await pilot.pause()
        # `pilot.press` types into the focused widget; printable chars
        # are delivered as Key events the Input turns into edits, each
        # firing a real Input.Changed.
        await pilot.press(*list(query))
        expected = [
            s.name for s in match_tools(query.strip(), modal._all_specs)
        ]
        for _ in range(50):
            await pilot.pause()
            settled = (modal._input.value == query) and (
                [s.name for s in modal.filtered_specs] == expected
            )
            if settled:
                return
        raise AssertionError(
            f"palette filter did not settle for typed query {query!r}; "
            f"input.value={modal._input.value!r}, "
            f"{len(modal.filtered_specs)} specs still shown"
        )

    app = DcentToolboxTUI(seed=11, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        modal = CommandPalette()
        await app.push_screen(modal)
        await pilot.pause()
        # Type "inf" with real keystrokes — the ranked matcher narrows
        # to the scored hit set (the `info` ToolSpec is the anchor).
        await _type_query(pilot, modal, "inf")
        names = [s.name for s in modal.filtered_specs]
        assert "info" in names
        # The filter genuinely narrowed (not the full registry) ...
        assert 0 < len(modal.filtered_specs) < len(list_tools())
        # ... and the result is exactly what the ranked matcher returns
        # (the palette must consume match_tools, not re-derive it).
        assert names == [
            s.name for s in match_tools("inf", modal._all_specs)
        ]

        # V2-X8 headline: the convention-correct KEBAB name now resolves
        # in the palette (it returned [] before this fix because the old
        # naive substring filter never folded `-`↔`_`).
        await _type_query(pilot, modal, "recovery-wizard")
        kebab_names = [s.name for s in modal.filtered_specs]
        assert "recovery_wizard" in kebab_names

        # Typing a no-match query collapses the spec list to empty (real
        # keystrokes, real Input.Changed, real recompute).
        await _type_query(pilot, modal, "zzzzzzzz_no_match_xyz")
        assert modal.filtered_specs == []
        await app.pop_screen()


# ---------------------------------------------------------------------------
# CommandPalette — V2-X8 ranked-matcher wiring (unit, no Textual harness)
#
# _on_input_changed only reads event.value; _rebuild_list early-returns
# when the OptionList isn't mounted. So we can drive the live-filter
# handler directly with a tiny stub event and assert on the resulting
# state — fast + deterministic, exercises the exact code path the user's
# keystrokes hit.
# ---------------------------------------------------------------------------


class _StubChanged:
    """Minimal stand-in for textual.widgets.Input.Changed."""

    def __init__(self, value: str) -> None:
        self.value = value


def test_palette_kebab_query_resolves_via_match_tools():
    """V2-X8 headline: the convention-correct kebab name
    ``recovery-wizard`` now resolves in the palette. Before this fix
    the naive substring ``_fuzzy_match`` returned [] for it."""
    from dcent_toolbox.tui.widgets.palette import CommandPalette

    modal = CommandPalette()
    modal._on_input_changed(_StubChanged("recovery-wizard"))
    names = [s.name for s in modal.filtered_specs]
    assert "recovery_wizard" in names, (
        "kebab 'recovery-wizard' must resolve to the recovery wizard "
        "spec via registry.match_tools (it returned [] before V2-X8)"
    )
    # And the did-you-mean texture row is NOT shown for a real match.
    assert modal._suggestions == []


def test_palette_empty_query_lists_all_specs():
    """Empty-query behavior preserved: EVERY spec is still shown (the
    ranked matcher assigns one floor score to an empty query, so the
    full set is preserved — match_tools' stable sort tiebreaks within
    that floor; the load-bearing invariant is 'all specs', not order)."""
    from dcent_toolbox.tui.widgets.palette import CommandPalette
    from dcent_toolbox.tui.tools import list_tools

    modal = CommandPalette()
    modal._on_input_changed(_StubChanged(""))
    assert {s.name for s in modal.filtered_specs} == {
        s.name for s in list_tools()
    }
    assert len(modal.filtered_specs) == len(list_tools())
    assert modal._suggestions == []


def test_palette_typo_yields_non_selectable_did_you_mean_row():
    """A typo'd query collapses the spec list to empty AND produces a
    non-selectable 'did you mean' suggestion row that never dispatches
    a tool when selected."""
    from dcent_toolbox.tui.widgets.palette import CommandPalette

    modal = CommandPalette()
    # "recvryzz" is a genuine no-match (the trailing zz breaks the
    # subsequence so match_tools returns []) yet difflib still proposes
    # the intended 'recovery_wizard'.
    modal._on_input_changed(_StubChanged("recvryzz"))
    # No real spec matched the typo ...
    assert modal.filtered_specs == []
    # ... but the operator gets a closest-name hint ...
    assert modal._suggestions, "typo'd query should surface suggestions"
    assert "recovery_wizard" in modal._suggestions

    # The suggestion row is a real Option carrying the sentinel id so it
    # is visually + behaviorally distinct and NON-actionable.
    dym = modal._did_you_mean_option()
    assert dym.id == CommandPalette._DYM_OPTION_ID
    assert getattr(dym, "disabled", False) is True

    # Selecting the did-you-mean row is a hard no-op: _on_option_selected
    # must NOT dismiss the modal with a (spec, args) tuple. We assert
    # dismiss is never invoked.
    dismissed: list = []
    modal.dismiss = lambda *a, **k: dismissed.append((a, k))  # type: ignore[assignment]

    class _StubOption:
        id = CommandPalette._DYM_OPTION_ID

    class _StubSelected:
        option = _StubOption()

    modal._on_option_selected(_StubSelected())
    assert dismissed == [], (
        "selecting the did-you-mean row must be a no-op (no tool "
        "dispatch / no modal dismiss)"
    )


# ---------------------------------------------------------------------------
# DeviceActionMenu
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_device_menu_filters_to_target_aware_tools():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=12, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        # Single target → all requires_target=True tools should show.
        menu = DeviceActionMenu(targets=["1.2.3.4"])
        await app.push_screen(menu)
        await pilot.pause()
        eligible_names = {s.name for s in menu.eligible_specs}
        # scan has requires_target=False; should be excluded.
        assert "scan" not in eligible_names
        # info, audit, reboot, clean, install, flash, pic-recovery: yes
        for needed in ("info", "audit", "reboot", "clean", "install"):
            assert needed in eligible_names
        await app.pop_screen()


@pytest.mark.asyncio
async def test_device_menu_bulk_hides_non_bulk_tools():
    """Wave-4 audit TEST-2: regenerate the exclusion list dynamically
    from the current registry so the test tracks reality (some tools
    have flipped supports_bulk between waves).
    """
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import DeviceActionMenu

    app = DcentToolboxTUI(seed=13, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        menu = DeviceActionMenu(
            targets=["1.2.3.4", "1.2.3.5", "1.2.3.6"]
        )
        await app.push_screen(menu)
        await pilot.pause()
        eligible_names = {s.name for s in menu.eligible_specs}
        expected_excluded = {
            s.name for s in list_tools()
            if not s.supports_bulk and s.requires_target
        }
        # Every excluded name MUST be absent from the eligible list.
        for n in expected_excluded:
            assert n not in eligible_names, (
                f"{n} has supports_bulk=False but appeared in bulk menu"
            )
        # Bulk-capable + target-aware ones stay.
        expected_present = {
            s.name for s in list_tools()
            if s.supports_bulk and s.requires_target
        }
        # At least the popular ones — sanity check.
        for n in ("info", "reboot", "audit"):
            if n in expected_present:
                assert n in eligible_names
        await app.pop_screen()


# ---------------------------------------------------------------------------
# ArgPromptModal
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_arg_prompt_validates_required_fields():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ArgPromptModal

    app = DcentToolboxTUI(seed=14, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        arg = ArgSpec(
            name="image",
            type="path",
            required=True,
            description="firmware image",
        )
        modal = ArgPromptModal("Flash firmware", (arg,))
        await app.push_screen(modal)
        await pilot.pause()
        # Press Enter with empty input — modal must NOT dismiss.
        modal._attempt_submit()
        await pilot.pause()
        # No dismiss happened; modal is still on screen.
        assert app.screen is modal
        # Fill in the value and submit.
        modal._widgets["image"].value = "/tmp/fw.tar.gz"
        modal._attempt_submit()
        await pilot.pause()
        # After successful submit the modal pops itself.
        assert app.screen is not modal


@pytest.mark.asyncio
async def test_arg_prompt_coerces_int_and_bool():
    from dcent_toolbox.tui.widgets.arg_prompt import _coerce_value

    int_arg = ArgSpec(name="n", type="int", required=True)
    assert _coerce_value(int_arg, "42") == 42
    assert _coerce_value(int_arg, "x") is None
    bool_arg = ArgSpec(name="b", type="bool", required=False, default=False)
    assert _coerce_value(bool_arg, True) is True
    assert _coerce_value(bool_arg, False) is False


# ---------------------------------------------------------------------------
# ProofLadderConfirm
# ---------------------------------------------------------------------------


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


def _destructive_no_plan_spec() -> ToolSpec:
    return ToolSpec(
        name="reboot",
        title="Reboot miner",
        risk="destructive",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=False,
        args=(),
        description="Force reboot",
        category="management",
    )


@pytest.mark.asyncio
async def test_confirm_phase_transitions_plan_then_execute(monkeypatch):
    """Wave-4 audit TEST-2: drive the confirm modal through
    plan → execute via synthetic run_tool / stream_tool results so we
    don't actually invoke cli.commands.reboot.run.
    """
    import json as _json
    from dataclasses import asdict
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
        assert modal.plan_result.proof_ladder_state == "dry_run_ready"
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


@pytest.mark.asyncio
async def test_confirm_no_plan_mode_opens_in_ready_phase():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ProofLadderConfirm

    app = DcentToolboxTUI(seed=16, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _destructive_no_plan_spec()
        modal = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal)
        await pilot.pause()
        # Without plan mode the modal opens in 'ready' phase.
        assert modal.phase == "ready"
        # Plan result is never populated.
        assert modal.plan_result is None
        modal.action_cancel()
        await pilot.pause()


@pytest.mark.asyncio
async def test_confirm_evidence_gap_warning_when_78_in_targets():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ProofLadderConfirm

    app = DcentToolboxTUI(seed=17, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _write_risk_spec()
        modal_with = ProofLadderConfirm(
            spec, ["1.2.3.4", "203.0.113.78"], {}
        )
        await app.push_screen(modal_with)
        await pilot.pause()
        assert modal_with.has_evidence_gap_warning is True
        rendered = modal_with._render_warning()
        assert "203.0.113.78" in rendered
        assert "evidence-gap" in rendered.lower()
        modal_with.action_cancel()
        await pilot.pause()


@pytest.mark.asyncio
async def test_confirm_no_warning_when_78_not_in_targets():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import ProofLadderConfirm

    app = DcentToolboxTUI(seed=18, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        spec = _write_risk_spec()
        modal_without = ProofLadderConfirm(spec, ["1.2.3.4"], {})
        await app.push_screen(modal_without)
        await pilot.pause()
        assert modal_without.has_evidence_gap_warning is False
        assert modal_without._render_warning() == ""
        modal_without.action_cancel()
        await pilot.pause()


# ---------------------------------------------------------------------------
# OutputPanel
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_output_panel_lifecycle_running_to_completed():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=19, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        panel = app.screen.query_one("#output-panel")
        # idle by default
        assert panel.status == "idle"
        # Start a run.
        spec = _write_risk_spec()
        panel.start_run(spec, ["1.2.3.4"])
        assert panel.status == "running"
        assert panel.spec is spec
        panel.append_line("hello world")
        # Finish with a stubbed completed result.
        result = ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="management_reachable_only",
            summary="done",
            targets=["1.2.3.4"],
        )
        panel.finish_run(result)
        assert panel.status == "completed"
        assert panel.final is result
        panel.reset()
        assert panel.status == "idle"
        assert panel.final is None


def test_output_panel_explains_ambiguous_proof_states_conservatively():
    from dcent_toolbox.tui.widgets.output_panel import OutputPanel

    panel = OutputPanel()
    panel._final = ToolResult(
        ok=False,
        proof_ladder_state="unknown_after_upload",
        proof_scope="mining_proof_unverifiable",
        summary="could not verify accepted share",
        targets=["1.2.3.4"],
    )
    footer = panel._render_footer()
    assert "unknown_after_upload" in footer
    assert "not proof of success" in footer


def test_output_panel_marks_expected_version_as_partial_not_full_proof():
    from dcent_toolbox.tui.widgets.output_panel import OutputPanel

    panel = OutputPanel()
    panel._final = ToolResult(
        ok=True,
        proof_ladder_state="expected_version_observed",
        proof_scope="target_observed_partial",
        summary="partial verifier result",
        targets=["1.2.3.4"],
    )
    footer = panel._render_footer()
    assert "partial proof only" in footer
    assert "full mining proof" in footer


def test_palette_wizard_meta_entries_do_not_fall_through_to_launcher():
    from dcent_toolbox.tui.screens.main import MainScreen

    calls: list[str] = []
    screen = MainScreen()

    screen.action_bmu_wizard = lambda: calls.append("bmu")  # type: ignore[method-assign]
    screen.action_sdcard_wizard = lambda: calls.append("sdcard")  # type: ignore[method-assign]
    screen._launch_tool = lambda spec, targets: calls.append(  # type: ignore[method-assign]
        f"launch:{spec.name}"
    )

    bmu = ToolSpec(
        name="bmu-wizard",
        title="BMU Wizard",
        risk="read",
        requires_target=False,
        supports_bulk=False,
        has_plan_mode=False,
        description="interactive",
        category="firmware",
    )
    sdcard = ToolSpec(
        name="sdcard-wizard",
        title="SD-card Wizard",
        risk="destructive",
        requires_target=False,
        supports_bulk=False,
        has_plan_mode=True,
        description="interactive",
        category="firmware",
    )

    screen._on_palette_pick((bmu, {}))
    screen._on_palette_pick((sdcard, {}))

    assert calls == ["bmu", "sdcard"]


# ---------------------------------------------------------------------------
# Bulk select on MainScreen
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_space_toggles_bulk_select_on_devices_row():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=20, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        # Move cursor to row 0 and Space-select.
        table = screen.query_one("#devices-table")
        table.focus()
        await pilot.pause()
        # Direct cursor placement so we don't rely on key driver.
        try:
            table.move_cursor(row=0)
        except Exception:
            pass
        screen.action_toggle_select()
        await pilot.pause()
        # The label is the miner name for MockDataSource.
        first_miner_name = screen._data.devices()[0].name
        assert first_miner_name in screen.selected_miners
        # Toggle again to deselect.
        screen.action_toggle_select()
        await pilot.pause()
        assert first_miner_name not in screen.selected_miners


@pytest.mark.asyncio
async def test_bulk_select_drives_device_menu_targets():
    from dcent_toolbox.tui.app import DcentToolboxTUI

    app = DcentToolboxTUI(seed=21, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        # Bulk-select rows 0 and 1.
        screen.selected_miners = [
            screen._data.devices()[0].name,
            screen._data.devices()[1].name,
        ]
        # _resolved_targets must reflect the selected list.
        targets = screen._resolved_targets()
        assert set(targets) == {
            screen._data.devices()[0].name,
            screen._data.devices()[1].name,
        }


# ---------------------------------------------------------------------------
# HelpModal + F1 / Esc
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_help_modal_mounts_and_dismisses():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import HelpModal

    app = DcentToolboxTUI(seed=22, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        modal = HelpModal()
        await app.push_screen(modal)
        await pilot.pause()
        assert app.screen is modal
        # Esc dismisses.
        await pilot.press("escape")
        await pilot.pause()
        assert app.screen is not modal


@pytest.mark.asyncio
async def test_f1_opens_help_modal():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import HelpModal

    app = DcentToolboxTUI(seed=23, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        await pilot.press("f1")
        await pilot.pause()
        # Top screen should now be the HelpModal.
        assert isinstance(app.screen, HelpModal)
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, HelpModal)


# ---------------------------------------------------------------------------
# Output panel mount / dismiss on the main screen
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_output_panel_visible_toggle():
    from dcent_toolbox.tui.app import DcentToolboxTUI
    from dcent_toolbox.tui.widgets import OutputPanel

    app = DcentToolboxTUI(seed=24, enable_audio=False)
    async with app.run_test() as pilot:
        await pilot.pause()
        screen = app.screen
        # Panel widget exists from the start; it's hidden via the
        # output-hidden CSS class on the parent row.
        panel = screen.query_one("#output-panel", OutputPanel)
        assert panel is not None
        # By default not visible.
        assert screen.output_visible is False
        main_row = screen.query_one("#main-row")
        assert "output-hidden" in main_row.classes
        # Flip visibility — the watcher should strip the class.
        screen.output_visible = True
        await pilot.pause()
        assert "output-hidden" not in main_row.classes
        # close_output action restores hidden state.
        screen.action_close_output()
        await pilot.pause()
        assert screen.output_visible is False
        assert "output-hidden" in main_row.classes


# ---------------------------------------------------------------------------
# Risk badge markup helpers
# ---------------------------------------------------------------------------


def test_risk_badge_colors():
    from dcent_toolbox.tui.widgets.palette import _risk_badge_markup

    assert "green" in _risk_badge_markup("read")
    assert "yellow" in _risk_badge_markup("write")
    assert "red" in _risk_badge_markup("destructive")
    assert "magenta" in _risk_badge_markup("lab")


def test_fuzzy_match_is_case_insensitive_substring():
    from dcent_toolbox.tui.widgets.palette import _fuzzy_match

    spec = list_tools()[0]
    assert _fuzzy_match("", spec) is True  # empty query → match all
    assert _fuzzy_match(spec.name.upper()[:2], spec) is True
    assert _fuzzy_match("__no_such_thing__", spec) is False


# ---------------------------------------------------------------------------
# Terminal-state classifier
# ---------------------------------------------------------------------------


def test_classify_terminal_state_vocab():
    from dcent_toolbox.tui.widgets.confirm import _classify_terminal_state

    # green
    assert _classify_terminal_state("completed", True) == "green"
    assert _classify_terminal_state("expected_version_observed", True) == "green"
    # amber
    assert _classify_terminal_state("unknown_after_upload", True) == "yellow"
    assert _classify_terminal_state("dry_run_ready", True) == "yellow"
    # red on !ok or known-bad
    assert _classify_terminal_state("completed", False) == "red"
    assert _classify_terminal_state("failed", True) == "red"
