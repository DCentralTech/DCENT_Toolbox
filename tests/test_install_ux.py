# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the Homer-friendly install narrative layer."""

from __future__ import annotations

import argparse
import shlex

from dcent_toolbox.core.install_ux import (
    build_homer_plan,
    explain_state,
    failure_explanation,
    sd_card_instructions,
    success_message,
)


# ── state / failure / success plain language ─────────────────────────────────
def test_explain_state_blocked_is_reassuring():
    msg = explain_state("blocked", "management_reachable_only")
    assert "untouched" in msg.lower()
    assert "did not change" in msg.lower()


def test_explain_state_dry_run():
    assert "nothing" in explain_state("dry_run_ready").lower()


def test_explain_state_unknown_is_graceful():
    assert "weird_state" in explain_state("weird_state")


def test_failure_explanation_offers_recovery():
    msg = failure_explanation("failed", "signature mismatch")
    assert "recovery" in msg.lower()
    assert "signature mismatch" in msg


def test_success_message_is_you_are_mining():
    msg = success_message("Antminer S9 · Xilinx control board")
    assert "you are mining" in msg.lower()
    assert "Antminer S9" in msg


# ── plan: supported anchor (S9) ──────────────────────────────────────────────
def test_s9_plan_recommends_network_when_reachable():
    plan = build_homer_plan("am1-s9", network_reachable=True)
    assert plan.recommended_method == "network-ota"
    assert plan.recommended_confidence == "Recommended"
    assert len(plan.steps) == 9
    assert plan.steps[-1].title == "You are mining"
    assert "--plan" in plan.next_action
    assert "--yes" not in plan.next_action
    firmware_step = next(s for s in plan.steps if s.title == "Get the right firmware")
    assert "does not invent a download" in firmware_step.detail
    assert "dcent artifact" in firmware_step.detail
    verify = next(s for s in plan.steps if s.title == "Inspect the local package")
    write = next(s for s in plan.steps if s.title == "Install")
    assert verify.status != "ready"
    assert write.status != "ready"


def test_homer_names_expected_file_and_blocks_write_when_missing():
    plan = build_homer_plan(
        "am1-s9",
        network_reachable=True,
        expected_filenames=("DCENTOS_XIL1_S9_beta20260617.tar",),
        artifact_status="missing",
    )
    firmware_step = next(s for s in plan.steps if s.title == "Get the right firmware")
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in firmware_step.detail
    assert firmware_step.status == "blocked"
    verify = next(s for s in plan.steps if s.title == "Inspect the local package")
    write = next(s for s in plan.steps if s.title == "Install")
    assert verify.status == "blocked"
    assert write.status == "blocked"
    assert "--yes" not in plan.next_action


def test_s9_offline_recommends_sd():
    plan = build_homer_plan("am1-s9", network_reachable=False)
    assert plan.recommended_method == "sd-card"
    assert "sdcard guide" in plan.next_action


# ── plan: experimental anchor (S19j Pro AM2) carries a warning ───────────────
def test_s19jpro_plan_is_experimental_with_warning():
    plan = build_homer_plan("am2-s19jpro-zynq", network_reachable=True)
    assert plan.recommended_confidence == "Experimental"
    assert "EXPERIMENTAL" in plan.risk_warning
    assert "recovery" in plan.risk_warning.lower()


# ── plan: unsupported (S23) never says "install works" ───────────────────────
def test_s23_plan_has_no_recommended_method():
    plan = build_homer_plan("future-s23", network_reachable=True)
    assert plan.recommended_method is None
    assert "not supported" in plan.headline.lower() or \
           "not supported" in plan.risk_warning.lower()
    # Next step must be inspection only, never a flash command.
    assert "detect" in plan.next_action
    assert "install <" not in plan.next_action


def test_plan_method_options_cover_all_install_and_recovery_methods():
    plan = build_homer_plan("am1-s9")
    assert set(plan.method_options.keys()) == {
        "network-ota",
        "sd-card",
        "uart-rescue",
        "usb-otg",
    }


def test_render_lines_has_no_rich_markup_brackets():
    # The mark glyphs must not be "[x]" etc. (they collide with Rich markup).
    plan = build_homer_plan("am1-s9")
    for line in plan.render_lines():
        assert "[x]" not in line
        assert "[ ]" not in line


def test_plan_to_dict_roundtrips():
    d = build_homer_plan("am1-s9").to_dict()
    assert d["board_target"] == "am1-s9"
    assert d["recommended_method"] == "network-ota"
    assert len(d["steps"]) == 9


# ── CLI integration: dcent install --simple ──────────────────────────────────
def test_install_simple_flag_renders_plan(capsys):
    from dcent_toolbox.cli.commands import install
    ns = argparse.Namespace(
        simple=True, board="am1-s9", assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    import json
    d = json.loads(capsys.readouterr().out)
    assert d["recommended_method"] == "network-ota"


def test_install_simple_requires_board(capsys):
    from dcent_toolbox.cli.commands import install
    ns = argparse.Namespace(
        simple=True, board=None, assume_offline=False, output_format="json",
    )
    install._handle_simple_plan(ns, _console(), "json")
    import json
    d = json.loads(capsys.readouterr().out)
    assert d["error"] == "missing_board"


def _console():
    from rich.console import Console
    return Console()


# ── SD-card exact instructions (download → write → insert → boot) ────────────
def test_sd_instructions_s9_full_sequence():
    steps = sd_card_instructions("am1-s9")
    joined = " ".join(steps).lower()
    assert "download" in joined              # get the image
    assert "sha256" in joined                # verify
    assert "sdcard install --board-target am1-s9" in joined  # write
    assert "sdcard guide --model s9" in joined  # exact jumper (single source)
    assert "insert" in joined and "boots dcent_os" in joined  # insert + boot
    assert "move the jumper back" in joined  # revert/recovery


def test_sd_instructions_raw_image_writer_uses_cli_syntax(monkeypatch):
    from dcent_toolbox.cli.commands import sdcard
    from dcent_toolbox.core import install_methods, install_ux

    monkeypatch.setattr(install_ux, "classify", lambda target, method:
                        install_methods.MethodClassification(
                            target, method, install_methods.MethodClass.PUBLIC_BETA_SUPPORTED, "fixture"))
    commands = "\n".join(sd_card_instructions("am1-s11")).split("`")[1::2]
    command = next(command for command in commands if command.startswith("dcent sdcard write "))
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(shlex.split(command)[1:])
    assert args.img_path == "<file.img>"
    assert args.device == "<sd-device>"
    assert args.expected_sha256 == "<published-sha256>"
    assert args.verify is True


def test_sd_instructions_unwitnessed_lab_media_is_not_operator_guidance():
    steps = sd_card_instructions("am2-s19jpro-zynq")
    assert len(steps) == 1
    assert "not a supported install path" in steps[0].lower()
    assert "cold boot remain unwitnessed" in steps[0]


def test_sd_instructions_amlogic_declines_honestly():
    steps = sd_card_instructions("amlogic-s21")
    assert len(steps) == 1
    assert "not a supported install path" in steps[0].lower()


def test_sd_instructions_s23_declines():
    steps = sd_card_instructions("future-s23")
    assert "not a supported install path" in steps[0].lower()


def test_homer_plan_sd_path_carries_exact_instructions():
    # S9 offline -> SD recommended -> plan must carry the exact SD steps.
    plan = build_homer_plan("am1-s9", network_reachable=False)
    assert plan.recommended_method == "sd-card"
    assert plan.sd_instructions
    assert any("Download" in s for s in plan.sd_instructions)
    d = plan.to_dict()
    assert d["sd_instructions"] == list(plan.sd_instructions)


def test_homer_plan_network_path_has_no_sd_instructions():
    # S9 reachable -> network recommended -> no SD step noise.
    plan = build_homer_plan("am1-s9", network_reachable=True)
    assert plan.recommended_method == "network-ota"
    assert plan.sd_instructions == ()
