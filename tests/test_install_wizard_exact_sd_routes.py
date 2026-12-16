# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Existing exact signed SD review routes remain visible in guided installs."""

import argparse
import csv
import io
import shlex

import pytest

from dcent_toolbox.cli.commands import board_advisor, sdcard
from dcent_toolbox.core import installer
from dcent_toolbox.core.board_install_advisor import advisor_families_for_model, advisor_report_for_board_target
from dcent_toolbox.tui.install.wizard_steps.method import MethodStep
from dcent_toolbox.tui.install.wizard_steps.sdcard import SdCardStep


def _state(target):
    return {
        "targets": ["192.0.2.1"],
        "contexts": {"192.0.2.1": {"board_target": target}},
        "chosen_method": "sd-card",
    }


@pytest.mark.parametrize("target", [
    "am2-s17e", "am2-t17e", "am2-s17p", "am2-s17plus", "am2-s19a", "am2-s19plus",
    "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k", "am1-s15", "am1-t15",
    "am3-s19jpro-aml",
])
def test_guided_sd_review_reaches_the_existing_exact_local_cli_route(target):
    body = SdCardStep.render(_state(target))
    assert "Review your signed SD image" in body
    command = body.split("`")[1]
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    args = parser.parse_args(shlex.split(command)[1:])
    assert args.board_target == target
    assert not getattr(args, "sd_device", None)
    assert not getattr(args, "output", None)
    assert "--yes" not in command
    if target.endswith("17e"):
        assert args.operation == "inspect"
    else:
        assert args.sd_first_dry_run is True


def test_shared_exact_identity_wins_over_a_coarse_legacy_context():
    state = _state("am2-s17")
    state["shared_profiles"] = {
        "192.0.2.1": {"board_target": "am2-s17e", "status": "ready"},
    }
    body = SdCardStep.render(state)
    assert "bm1396 inspect --board-target am2-s17e" in body
    assert "--board-target am2-s17p" not in body


def test_classic_install_guidance_links_to_the_guided_zip_workflow():
    body = SdCardStep.render(_state("am3-s19jpro-aml"))
    assert "Ctrl+D" in body and "native-sd.img.zip" in body
    assert "Physical stock boot and rollback qualification remain pending" in body
    assert "Ctrl+D" not in SdCardStep.render(_state("am3-s19jproa"))


@pytest.mark.parametrize("target", ["amlogic-s21", "am2-s21xp-hydro", "am2-future-model", "am3-s19jproa"])
def test_guided_inspection_does_not_invent_a_media_consumer(target):
    assert "Review your signed SD image" not in SdCardStep.render(_state(target))


@pytest.mark.parametrize("target", ["am2-s17e", "am2-s19a", "am2-s19plus", "am1-s9i", "am1-s9j", "am3-s19jpro-aml"])
def test_exact_board_advisor_surfaces_same_local_review_without_execution_authority(target):
    report = advisor_report_for_board_target(target)
    hint = report["families"][0]["external_media_inspection_hint"]
    assert f"--board-target {target}" in hint
    assert "--device" not in hint
    assert "--yes" not in hint
    assert report["device_contact"] == "none"
    assert report["advisor_authorizes_execution"] is False


@pytest.mark.parametrize("family,target", [
    ("am1", "am2-s17p"), ("am2", "am1-s9i"),
    ("am1", "am1-s9j-future"), ("am2", "am2-s17p-hydro"),
    ("am2", "am3-s19jpro-aml"), ("am3", "am3-s19jpro-aml-future"),
])
def test_inspection_hint_cannot_cross_family_or_collapse_unknown_suffix(family, target):
    assert installer.external_media_inspection_hint(family, target) == ""


def test_legacy_s17_wizard_alias_shows_the_existing_native_consumer():
    body = SdCardStep.render(_state("am2-s17"))
    assert "sdcard install --board-target am2-s17p" in body
    assert "--release-version <release-version> --dry-run" in body


@pytest.mark.parametrize("target", ["am1-s9", "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k", "am1-s15", "am1-t15"])
def test_native_sd_walkthrough_uses_same_exact_installer_for_preview_and_write(target):
    body = SdCardStep.render(_state(target))
    walkthrough = body.split("Step by step:", 1)[1]
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    prefix = f"dcent sdcard install --board-target {target} "
    commands = [command for command in walkthrough.split("`")[1::2] if command.startswith(prefix)]
    preview, write = [parser.parse_args(shlex.split(command)[1:]) for command in commands]
    assert preview.func is sdcard.run_install
    assert write.func is preview.func
    assert preview.board_target == write.board_target == target
    assert preview.payload == write.payload
    assert preview.sd_first_dry_run and preview.sd_device is None
    assert not write.sd_first_dry_run and write.sd_device == "<sd-device>"
    assert "sdcard write" not in body


def test_wizard_and_advisor_do_not_offer_media_without_generated_permission(monkeypatch):
    original_policy_for = installer.policy_for
    monkeypatch.setattr(installer, "policy_for", lambda target, rows=None:
                        original_policy_for(target, rows) if rows is not None else None)
    assert "Review your signed SD image" not in SdCardStep.render(_state("am2-s17e"))
    report = advisor_report_for_board_target("am2-s17e")
    assert "external_media_inspection_hint" not in report["families"][0]


def test_board_advisor_csv_preserves_exact_sd_review_action():
    report = advisor_report_for_board_target("am2-s17e")
    rows = list(csv.DictReader(io.StringIO(board_advisor._write_csv(report))))
    model = next(row for row in rows if row["section"] == "signed_sd_inspection")
    assert model["state"] == "model_qualified" and "--dry-run" in model["plan_command"]
    row = next(row for row in rows if row["section"] == "signed_sd_local_inspection")
    assert row["key"] == "am2-s17e"
    assert row["state"] == "local_artifact_only"
    assert "bm1396 inspect --board-target am2-s17e" in row["detail"]


def test_board_advisor_table_displays_exact_sd_review_action(capsys):
    report = advisor_report_for_board_target("am2-s17e")
    board_advisor._print_playbook(report["families"][0])
    body = capsys.readouterr().out
    assert "Signed native SD development image" in body
    assert "Review the exact signed SD image locally" in body
    assert "bm1396 inspect" in body
    assert "am2-s17e" in body


@pytest.mark.parametrize("target,model,source", [
    ("am2-s19-88", "S19 (88)", "Antminer-S19-merge-release-20221227070716.bmu"),
    ("am2-s19exp-hydro", "S19e XP Hydro", "Antminer-S19e-XP-Hyd.-release-202406241812.bmu"),
    ("am2-t19pro-hydro", "T19 Pro Hydro", "Antminer-T19-Pro-Hyd.-release-202404171359.bmu"),
    ("am2-t19-hydro", "T19 Hydro", "Antminer-T19-Hydro-release-202212121629.bmu"),
    ("am2-s19-hydro", "S19 Hydro", "Antminer-S19-Hydro-release-202212170935.bmu"),
    ("am2-xil-s21e-xp-hydro", "S21e XP Hydro", "Antminer-S21e-XP-Hyd.-release-202501061507.bmu"),
    ("am2-s23e-u2h", "S23e U2H", "FR-1.8(260921-S23e-U2H).bmu"),
])
def test_stock_boot_input_guidance_joins_only_the_exact_local_consumer(target, model, source):
    report = advisor_report_for_board_target(target)
    playbook, = report["families"]
    preview = playbook["stock_boot_inputs"]
    sources = [source]
    if target == "am2-xil-s21e-xp-hydro":
        sources.append("FR-1.56(260227-S21e XP Hyd.).bmu")
    assert preview["source_artifacts"] == sources
    extra = []
    if target == "am2-s23e-u2h":
        for action, suffix in (("inspect", ""), ("export", " --directory <new-input-dir>"),
                               ("verify", " --directory <input-dir>"), ("resume", " --directory <input-dir>")):
            extra.append(f"dcent sdcard boot-inputs {action} --board-target {target} --stock-bmu <stock.bmu>{suffix}")
    if target in {"am2-xil-s21e-xp-hydro", "am2-s23e-u2h"}:
        model_tool = "s21e-xp-h6-model" if target == "am2-xil-s21e-xp-hydro" else "s23e-model"
        commands = (playbook["signed_s23e_model"]["commands"] if target == "am2-s23e-u2h"
                    else preview["model_commands"])
        assert [shlex.split(cmd)[3] for cmd in commands] == ["verify", "prepare", "recover"]
        assert all(cmd.startswith(f"dcent sdcard {model_tool} ") and f"--board-target {target} " in cmd
                   and "--device" not in cmd and "--yes" not in cmd for cmd in commands)
        extra.extend(commands)
    assert report["next_steps"] == [preview["plan_command"], *extra]
    assert report["device_contact"] == "none" and report["advisor_authorizes_execution"] is False
    assert not playbook["install_authorized_targets"] and not playbook["install_paths"]
    assert {r["board_target"] for r in playbook["flash_readiness"]} == {target}
    selected = next(row for row in advisor_families_for_model(model) if row["board_target"] == target)
    assert selected["stock_boot_inputs"] == preview and selected["dcentos_installable"] is False
    parser = argparse.ArgumentParser()
    sdcard.register(parser.add_subparsers())
    action = parser.parse_args(shlex.split(preview["plan_command"])[1:])
    assert action.func is sdcard.run_install and action.board_target == target
    assert action.sd_first_dry_run is True and action.sd_device is None
    rows = list(csv.DictReader(io.StringIO(board_advisor._write_csv(report))))
    row, = [row for row in rows if row["section"] == "stock_boot_input_preview"]
    assert (row["key"], row["state"], row["plan_command"], row["detail"]) == (
        target, "local_artifact_only", preview["plan_command"], ", ".join(sources),
    )
    wizard = _state(target)
    assert preview["plan_command"] in SdCardStep.render(wizard)
    method = MethodStep.render(wizard)
    assert "verify stock boot inputs" in method and "boots DCENT_OS straight" not in method


def test_s19_88_model_spellings_share_only_the_exact_stock_preview():
    exact = advisor_families_for_model("Antminer S19 (88)")
    assert advisor_families_for_model("S19 88T") == exact
    assert advisor_families_for_model("S19-88") == exact
    by_target = {row["board_target"]: row for row in exact}
    assert set(by_target) == {"am2-s19-88", "am2-xil-s19-88", "am3-bb-s19-88", "am3-s19-88", "cv1835-s19-88"}
    assert all(row["ambiguous_model"] and not row["dcentos_installable"] for row in exact)
    previews = {target: row["stock_boot_inputs"] for target, row in by_target.items()
                if row.get("stock_boot_inputs")}
    assert set(previews) == {"am2-s19-88", "am3-s19-88", "am3-bb-s19-88"}
    for target, preview in previews.items():
        assert f"--board-target {target} " in preview["plan_command"]
        assert "--device" not in preview["plan_command"] and "--yes" not in preview["plan_command"]
    assert all(row["board_target"] != "am2-s19-88" for row in advisor_families_for_model("S19"))


def test_unqualified_stock_wizard_identity_cannot_borrow_a_hydro_profile():
    for target in ("am2-s19exp-hydro-future", "am2-s23e", "amlogic-s23-hydro"):
        assert "Verify the original stock package" not in SdCardStep.render(_state(target))
    ambiguous = _state("am2-s19exp-hydro")
    ambiguous["shared_profiles"] = {"192.0.2.1": {"status": "ambiguous"}}
    assert "Verify the original stock package" not in SdCardStep.render(ambiguous)
