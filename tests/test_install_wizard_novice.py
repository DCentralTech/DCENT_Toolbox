# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Novice-proof install wizard — the SD-vs-Network Method fork + SD guidance.

These tests pin the "Homer opens the TUI, presses I, and gets an obvious
SD-card-or-Network choice with a step-by-step SD walkthrough" behaviour added
on top of the existing install pipeline. They are the regression guard against
the wizard quietly reverting to the jargon-first ``target → route`` flow with
no SD path.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.tui.install.wizard_steps import (
    STEP_ORDER,
    MethodStep,
    SdCardStep,
    UsbOtgStep,
)
from dcent_toolbox.tui.install.wizard_steps.method import default_method_for
from dcent_toolbox.tui.tools import ToolResult
from dcent_toolbox.tui.widgets.install_wizard import InstallWizard, WizardOutcome


def _s9_state(ip: str = "10.0.0.1") -> dict:
    return {
        "targets": [ip],
        "contexts": {ip: {"firmware_type": "stock", "family": "am1-s9"}},
    }


def _empty_catalog():
    return []


class _MockBridge:
    async def __call__(self, name, targets, args, *, plan_only=False, on_log=None):
        return ToolResult(
            ok=True,
            proof_ladder_state="dry_run_ready",
            proof_scope="not_target_contacted",
            summary="ok",
            targets=list(targets),
        )


# ---------------------------------------------------------------------------
# Method step — the plain-language SD-vs-Network choice
# ---------------------------------------------------------------------------


def test_method_step_offers_sd_and_network_in_plain_language():
    body = MethodStep.render(_s9_state())
    # Both primary choices, framed for a non-expert.
    assert "SD card" in body
    assert "Network install" in body
    assert "reversible" in body.lower()
    assert "permanent" in body.lower()
    # Plain board identity, no raw board_target token as the headline.
    assert "Antminer S9" in body


def test_method_step_shows_honest_confidence_labels():
    # S9 SD + network are both Public-Beta-Supported → "Recommended".
    body = MethodStep.render(_s9_state())
    assert "Recommended" in body


def test_method_step_default_is_the_honest_recommendation():
    state = _s9_state()
    # S9 is reachable + network-supported → recommended = network install.
    assert default_method_for(state) == "network-ota"
    # Rendering seeds the chosen method so the cursor + stepper are correct.
    MethodStep.render(state)
    assert state["chosen_method"] == "network-ota"


def test_method_step_select_next_cycles_choices():
    state = _s9_state()
    MethodStep.render(state)  # seed default = network-ota
    seen = {state["chosen_method"]}
    for _ in range(4):
        MethodStep.select_next(state, 1)
        seen.add(state["chosen_method"])
    # Every install/recovery method is reachable by cycling.
    assert seen == {"sd-card", "network-ota", "usb-otg", "uart-rescue"}


def test_method_step_unmapped_board_defaults_to_sd_and_never_stars():
    # future-s23 has no supported method → recommendation is None → the safe
    # default cursor is SD card, and nothing is starred as recommended.
    state = {"targets": ["10.0.0.9"], "contexts": {"10.0.0.9": {"family": "future-s23"}}}
    assert default_method_for(state) == "sd-card"
    body = MethodStep.render(state)
    assert "★" not in body  # no ★ recommended marker
    assert "not supported yet" in body.lower()


def test_method_step_can_advance_once_method_chosen():
    state = _s9_state()
    MethodStep.render(state)
    assert MethodStep.can_advance(state) is True


# ---------------------------------------------------------------------------
# SD card step — exact reversible walkthrough + jumper guidance
# ---------------------------------------------------------------------------


def test_sdcard_step_gives_download_write_jumper_boot_steps_for_s9():
    body = SdCardStep.render(_s9_state() | {"chosen_method": "sd-card"})
    low = body.lower()
    # The brief's SD requirement: download → write → jumper → insert → boot.
    assert "download" in low
    assert "sha256" in low  # verify the download
    assert "jumper" in low
    assert "insert" in low
    assert "boot" in low
    # Exact per-board jumper command is surfaced.
    assert "dcent sdcard guide --model s9" in body
    # The exact signed installer owns verification and writing.
    assert "dcent sdcard install --board-target am1-s9" in body
    assert "dcent sdcard write" not in body


def test_sdcard_step_states_it_is_reversible_and_writes_nothing():
    body = SdCardStep.render(_s9_state() | {"chosen_method": "sd-card"})
    assert "Nothing is written" in body
    assert "undo" in body.lower()


def test_sdcard_step_is_honest_when_sd_not_supported():
    # Amlogic S19j Pro: SD boot is structurally impossible (eMMC-first). The
    # step must say so, not invent steps.
    state = {
        "targets": ["10.0.0.5"],
        "contexts": {"10.0.0.5": {"family": "amlogic-s19j"}},
        "chosen_method": "sd-card",
    }
    body = SdCardStep.render(state)
    assert "not available for this board" in body.lower()
    # It must NOT print a fake download/jumper walkthrough.
    assert "Step by step" not in body


def test_sdcard_step_is_terminal():
    assert SdCardStep.can_advance({}) is True


# ---------------------------------------------------------------------------
# Wizard branch machine — SD is terminal, Network continues into the pipeline
# ---------------------------------------------------------------------------


def _wizard() -> InstallWizard:
    return InstallWizard(
        targets=["10.0.0.1"],
        contexts={"10.0.0.1": {"firmware_type": "stock", "family": "am1-s9"}},
        run_tool_async=_MockBridge(),
        catalog_scanner=_empty_catalog,
    )


def test_wizard_method_step_sits_between_target_and_route():
    assert STEP_ORDER.index("target") == 0
    assert STEP_ORDER.index("method") == 1
    assert STEP_ORDER.index("method") < STEP_ORDER.index("route")


def test_wizard_sd_choice_branches_to_sdcard_step():
    w = _wizard()
    w.set_step_for_test("method")
    w.state["chosen_method"] = "sd-card"
    assert w._next_step_idx() == STEP_ORDER.index("sdcard")


def test_wizard_network_choice_skips_sdcard_to_route():
    w = _wizard()
    w.set_step_for_test("method")
    w.state["chosen_method"] = "network-ota"
    assert w._next_step_idx() == STEP_ORDER.index("route")


def test_wizard_usb_otg_choice_branches_to_terminal_guidance():
    w = _wizard()
    w.set_step_for_test("method")
    w.state["chosen_method"] = "usb-otg"
    assert w._next_step_idx() == STEP_ORDER.index("usb_otg")


def test_usb_otg_step_is_exact_and_non_executing_for_amlogic():
    state = {
        "targets": ["10.0.0.5"],
        "contexts": {"10.0.0.5": {"family": "am3-aml-s21pro"}},
        "chosen_method": "usb-otg",
    }
    body = UsbOtgStep.render(state)
    assert '--model "S21 Pro" --dry-run' in body
    assert "does not execute USB recovery or contact the miner" in body
    assert "--live-burn" not in body


def test_wizard_sdcard_step_is_terminal_in_the_machine():
    w = _wizard()
    w.set_step_for_test("sdcard")
    assert w._next_step_idx() is None


def test_wizard_back_from_route_returns_to_method_skipping_sdcard():
    w = _wizard()
    w.set_step_for_test("route")
    assert w._prev_step_idx() == STEP_ORDER.index("method")


def test_wizard_back_from_sdcard_returns_to_method():
    w = _wizard()
    w.set_step_for_test("sdcard")
    assert w._prev_step_idx() == STEP_ORDER.index("method")


def test_wizard_stepper_shows_sd_branch_only():
    w = _wizard()
    w.state["chosen_method"] = "sd-card"
    keys = w._visible_step_keys()
    assert keys == ["target", "method", "sdcard"]
    # The network-only steps must not appear on the SD branch.
    assert "route" not in keys
    assert "plan" not in keys


def test_wizard_stepper_shows_network_branch():
    w = _wizard()
    w.state["chosen_method"] = "network-ota"
    keys = w._visible_step_keys()
    assert keys == [
        "target", "method", "route", "artifact", "plan", "execute", "verify",
    ]
    assert "sdcard" not in keys


# ---------------------------------------------------------------------------
# End-to-end under the Textual harness: SD path closes without executing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_wizard_sd_path_closes_without_executing_install():
    from textual.app import App

    outcomes: list[WizardOutcome] = []

    class _Host(App):
        BINDINGS = []

        async def on_mount(self) -> None:
            await self.push_screen(
                InstallWizard(
                    targets=["10.0.0.1"],
                    contexts={"10.0.0.1": {
                        "firmware_type": "stock", "family": "am1-s9",
                    }},
                    run_tool_async=_MockBridge(),
                    catalog_scanner=_empty_catalog,
                ),
                lambda o: outcomes.append(o),
            )

    app = _Host()
    async with app.run_test() as pilot:
        await pilot.pause()
        assert app.screen.step_key == "target"
        await pilot.press("enter")          # target → method
        await pilot.pause()
        assert app.screen.step_key == "method"
        # Pick the SD card path (S9 default cursor is the network recommendation).
        app.screen.state["chosen_method"] = "sd-card"
        await pilot.press("enter")          # method → sdcard
        await pilot.pause()
        assert app.screen.step_key == "sdcard"
        await pilot.press("enter")          # sdcard → close (informational)
        await pilot.pause()
        assert not isinstance(app.screen, InstallWizard)

    # Closed via SD guidance: not cancelled, but nothing was executed/written.
    assert outcomes
    assert outcomes[0].cancelled is False
    assert outcomes[0].executed is False
    assert outcomes[0].success is False
