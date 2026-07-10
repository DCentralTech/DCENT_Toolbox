"""Tests for cheap keygen/BBS scene chrome helpers."""

from __future__ import annotations

from rich.text import Text

from dcent_toolbox.tui.assets import scene
from dcent_toolbox.tui.data import Miner
from dcent_toolbox.tui.install.wizard_steps import ExecuteStep, PlanStep, VerifyStep
from dcent_toolbox.tui.screens.main import MainScreen
from dcent_toolbox.tui.tools import ToolResult, ToolSpec
from dcent_toolbox.tui.widgets.output_panel import OutputPanel, _proof_state_hint


def _plain(markup: str) -> str:
    return Text.from_markup(markup).plain


def test_scene_header_uses_locked_shade_block_shape() -> None:
    assert _plain(scene.scene_header("devices")) == "░▒▓ DEVICES ▓▒░"


def test_scene_helpers_source_colour_from_dac_tokens() -> None:
    assert scene.token_hex("dcent-green") == "#39ff14"
    markup = scene.scene_markup("OK", "dcent-green", bold=True)
    assert "#39ff14" in markup


def test_keygen_spinner_is_one_cell_and_wraps() -> None:
    first = _plain(scene.keygen_spinner(0, label="running"))
    wrapped = _plain(
        scene.keygen_spinner(
            len(scene.KEYGEN_SPINNER_FRAMES),
            label="running",
        )
    )
    assert first == wrapped
    assert first.endswith(" RUNNING")


def test_miner_status_badge_pulses_without_extra_timer() -> None:
    a = _plain(scene.miner_status_badge(True, frame=0))
    b = _plain(scene.miner_status_badge(True, frame=1))
    assert "MINING" in a
    assert "MINING" in b
    assert a != b
    assert _plain(scene.miner_status_badge(False)) == "· IDLE"


def test_main_screen_device_rows_use_scene_status_badges() -> None:
    screen = MainScreen()
    row = screen._device_row_values(
        0,
        Miner(0, "S19", 100.0, 60, 80, True, "dcentos"),
    )
    assert "MINING" in _plain(row[-1])


def test_output_panel_running_footer_uses_spinner() -> None:
    panel = OutputPanel()
    spec = ToolSpec(
        name="info",
        title="Show miner info",
        risk="read",
        requires_target=True,
        supports_bulk=True,
        has_plan_mode=False,
    )
    panel.start_run(spec, ["10.0.0.1"])
    assert "STREAMING" in _plain(panel._render_footer())
    before = panel._render_header()
    panel.append_line("probing")
    after = panel._render_header()
    assert before != after


def test_output_panel_final_state_keeps_proof_vocabulary() -> None:
    panel = OutputPanel()
    panel._final = ToolResult(
        ok=True,
        proof_ladder_state="expected_version_observed",
        proof_scope="target_observed_partial",
        summary="partial verifier result",
        targets=["10.0.0.1"],
    )
    footer = panel._render_footer()
    assert "expected_version_observed" in footer
    assert "target_observed_partial" in footer
    assert "partial proof only" in footer


def test_dry_run_hint_does_not_overclaim_zero_contact() -> None:
    hint = _proof_state_hint("dry_run_ready", "target_preflight_observed")
    assert hint == "plan only; no destructive action attempted"
    assert "no target contacted" not in hint


def test_install_steps_use_scene_running_states() -> None:
    plan = PlanStep.render({"plan_running": True, "spinner_frame": 2})
    execute = ExecuteStep.render({"execute_running": True, "spinner_frame": 3})
    verify = VerifyStep.render({"verify_running": True, "spinner_frame": 4})
    assert "PLANNING" in _plain(plan)
    assert "EXECUTING" in _plain(execute)
    assert "VERIFYING" in _plain(verify)


# ── keygen_spinner rainbow option (2026-05-22) ──────────────────────────────
# Default behaviour is byte-identical (back-compat); opt-in rainbow cycles
# the canonical DAC scene tokens — never raw hex, so palette downgrades
# (NO_COLOR / ansi16 / mono) still degrade cleanly.

def test_keygen_spinner_default_byte_identical_to_pre_rainbow():
    # The default (rainbow=False, omitted) must produce IDENTICAL markup
    # to calling with the legacy 3-arg form. Pin to prevent silent
    # regression of every existing caller's output. (Default is the
    # locked dcent-amber token; we assert byte equality, not the
    # resolved hex string — the DAC rendering layer owns hex resolution.)
    legacy = scene.keygen_spinner(7, label="streaming")
    no_rainbow = scene.keygen_spinner(7, label="streaming", rainbow=False)
    assert legacy == no_rainbow


def test_keygen_spinner_rainbow_cycles_through_distinct_colours():
    # Walk a full cycle and confirm 4 distinct colour outputs (one per
    # DAC rainbow token). We compare resolved markup strings rather
    # than token names because scene_markup resolves tokens to hex.
    outputs = {
        scene.keygen_spinner(
            f * 2, label="run", rainbow=True
        ).rsplit("]", 1)[0]  # drop the trailing [/] reset
        for f in range(4)
    }
    assert len(outputs) == 4


def test_keygen_spinner_rainbow_default_amber_at_frame_zero():
    # Frame 0 of the rainbow cycle MUST resolve to the same colour as
    # the locked amber default, so the spinner's first frame doesn't
    # flash a different colour than the non-rainbow form.
    rainbow0 = scene.keygen_spinner(0, label="run", rainbow=True)
    amber0 = scene.keygen_spinner(0, label="run", token="dcent-amber")
    assert rainbow0 == amber0
