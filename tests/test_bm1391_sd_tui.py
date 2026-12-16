"""Exact BM1391 SD routing, actual held candidates and fake device writers."""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from textual.app import App
from textual.widgets import Input

from dcent_toolbox.core import bm1391_sd_media, guided_install, install_methods, sd_first_install
from dcent_toolbox.core.install_ux import sd_card_instructions
from dcent_toolbox.tui.install.wizard_steps.sdcard import SdCardStep
from dcent_toolbox.tui.widgets.sdcard_wizard import (
    BOARD_BY_KEY, TEMPLATES_BY_BOARD, STEP_PAYLOAD, STEP_WRITE, SdCardWizard,
)
from dcent_toolbox.unlocks.sd_card_builder import get_jumper_guide


TARGETS = ("am1-s15", "am1-t15")


def actual_candidate(target):
    path = (Path(__file__).resolve().parents[2] / "dcentos/output/bm1391-checkpoint15-reviewed-v1"
            / target / "dcentos-sd.img")
    if not path.is_file():
        pytest.skip("held checkpoint15 candidate not shipped in standalone Toolbox")
    return path


def forbid(*args, **kwargs):
    raise AssertionError("unexpected generic parser, builder or real device writer")


@pytest.mark.parametrize("target", TARGETS)
def test_exact_ui_row_and_guide_do_not_inherit_s9_parser_or_selector(target):
    assert BOARD_BY_KEY[target].template_locked
    assert TEMPLATES_BY_BOARD[target] == ("native-image",)
    assert install_methods.classify(target, install_methods.InstallMethod.SD_CARD).klass is install_methods.MethodClass.DEVELOPER_PREVIEW
    context = {"targets": ["fixture"], "contexts": {"fixture": {"board_target": target, "family": "am1"}}}
    text = SdCardStep.render(context)
    assert "bm1391 prepare --board-target " + target in text
    assert "--payload <image.img>" in text and "its .img.sig beside it" in text
    assert "qualified_full_candidate=true" in text
    assert "S9i/S9j" not in text and "JP4" not in text and "move the jumper back" not in text
    guide = get_jumper_guide(target)
    assert guide["supported"] and guide["selector_positions_verified"] is False
    assert target in guide["notes"] and "DCENT_SSH_KEY.pub" in guide["notes"]
    assert "JP4" not in str(guide) and "pins 3-4" not in str(guide)


@pytest.mark.parametrize("name", ["s15pro", "t15-plus", "am1-s15-pro", "S15 / S9"])
def test_unknown_variant_has_no_inherited_selector(name):
    assert get_jumper_guide(name)["supported"] is False


@pytest.mark.parametrize("qualified", [False, None, "true", 1])
def test_structural_or_non_boolean_qualification_cannot_reach_writer(monkeypatch, tmp_path, qualified):
    monkeypatch.setattr(sd_first_install, "validate_bm1391_image", lambda path, target: {"qualified_full_candidate": qualified})
    monkeypatch.setattr(sd_first_install, "write_sdcard", forbid)
    monkeypatch.setattr(sd_first_install, "validate_native_am1_image", forbid)
    # SD-VALIDATE (2026-11-03): plan_sd_first_install reads the signed
    # current-media schema FIRST; a bare path with no sidecar manifest now
    # fails that reader with a raw missing-manifest error instead of ever
    # reaching the mocked historical validator. Give the fixture a minimal
    # non-current sidecar so the planner defers to the historical validator
    # leg this test actually targets (the qualification gate itself).
    candidate = tmp_path / "candidate.img"
    candidate.write_bytes(b"candidate-bytes")
    (tmp_path / "candidate.img.manifest.json").write_text(
        '{"schema": "dcentos.historical-native30/v1"}', encoding="utf-8"
    )
    result = sd_first_install.plan_sd_first_install("am1-s15", payload_path=candidate,
                                                  device="fixture-card", dry_run=False, yes=True)
    assert result["sd_first_state"] == "payload_invalid"
    assert "qualified_full_candidate=true" in result["message"]


@pytest.mark.parametrize("target", TARGETS)
def test_actual_first_install_is_exact_and_writer_gets_digest_and_operator_choice(monkeypatch, target):
    image = actual_candidate(target)
    calls = []

    async def writer(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(success=True, errors=[], to_dict=lambda: {"fake_writer": True})

    monkeypatch.setattr(sd_first_install, "validate_native_am1_image", forbid)
    monkeypatch.setattr(sd_first_install, "build_sd_image", forbid)
    monkeypatch.setattr(sd_first_install, "write_sdcard", writer)
    dry = sd_first_install.plan_sd_first_install(target, payload_path=image, device="fixture-card", dry_run=True, yes=True)
    assert dry["sd_first_state"] == "dry_run_ready" and not calls
    assert dry["build_plan"]["qualified_full_candidate"] is True
    assert dry["family"] == "am1-bm1391-zynq-native"
    no_device = sd_first_install.plan_sd_first_install(target, payload_path=image, dry_run=False, yes=True)
    assert no_device["sd_first_state"] == "image_built" and not calls
    result = sd_first_install.plan_sd_first_install(target, payload_path=image, device="fixture-card", dry_run=False, yes=False)
    assert result["sd_first_state"] == "media_written"  # Fake writer only; real writer owns confirmation.
    assert calls == [((image, "fixture-card"), {"verify": True, "yes": False, "dry_run": False,
                                              "expected_sha256": dry["build_plan"]["image_sha256"]})]
    sibling = TARGETS[1] if target == TARGETS[0] else TARGETS[0]
    wrong = sd_first_install.plan_sd_first_install(sibling, payload_path=image, device="fixture-card", dry_run=False, yes=True)
    assert wrong["sd_first_state"] == "payload_invalid" and len(calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("target", TARGETS)
async def test_actual_wizard_revalidates_candidate_and_policy_before_fake_write(monkeypatch, tmp_path, target):
    image = actual_candidate(target)
    calls = []

    async def writer(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(success=True, bytes_written=image.stat().st_size, sha256_match=True, errors=[])

    monkeypatch.setattr(sd_first_install, "validate_native_am1_image", forbid)
    wizard = SdCardWizard(repo_root=tmp_path, write_sdcard_hook=writer)
    wizard.state.board_key = target
    wizard._prime_template_for_board()
    wizard.state.payload = {"native_image": str(image)}
    await wizard._run_build.__wrapped__(wizard)
    assert wizard.state.build_result.ok and wizard.state.native_media["qualified_full_candidate"] is True
    await wizard._run_write.__wrapped__(wizard)
    assert not wizard.state.write_result.ok and not calls  # No device choice.
    wizard.state.write_device = "fixture-card"
    wizard.state.write_yes = True
    wizard.state.write_verify = False
    await wizard._run_write.__wrapped__(wizard)
    assert wizard.state.write_result.ok
    assert calls[0]["verify"] is True and calls[0]["yes"] is True
    assert calls[0]["expected_sha256"] == wizard.state.native_media["image_sha256"]
    selected = dict(wizard.state.native_media)
    monkeypatch.setattr(sd_first_install, "validate_bm1391_image", lambda *args: dict(selected, image_sha256="0" * 64))
    await wizard._run_write.__wrapped__(wizard)
    assert not wizard.state.write_result.ok and len(calls) == 1
    assert "selection changed" in wizard.state.write_result.error
    monkeypatch.setattr(sd_first_install, "validate_bm1391_image", bm1391_sd_media.validate_bm1391_image)
    monkeypatch.setattr(sd_first_install, "policy_for", lambda target: None)
    await wizard._run_write.__wrapped__(wizard)
    assert not wizard.state.write_result.ok and len(calls) == 1


@pytest.mark.parametrize("target", TARGETS)
def test_actual_guided_plan_uses_local_sd_flow_and_never_hands_off_to_network(target, capsys):
    image = actual_candidate(target)
    plan = guided_install.build_guided_plan(str(image), ip="192.0.2.1", source_firmware="stock")
    assert plan.compat.state == "sd_media_allowed"
    assert plan.compat.route_row.canonical_board_target == target
    assert not plan.execute_command and not plan.verify_command
    text = "\n".join(plan.render_lines())
    assert "bm1391 prepare --board-target " + target in text
    assert "SSH host identity" not in text and "Preflight" not in text and "dcent verify " not in text
    args = SimpleNamespace(targets=["192.0.2.1"], source="stock", yes=True)
    assert guided_install.handle_image_flag(args, None, "json", str(image)) is True
    assert not json.loads(capsys.readouterr().out)["fall_through_to_standard_pipeline"]
    assert not hasattr(args, "firmware")


def test_relabelled_local_sd_manifest_cannot_create_qualified_guided_route(tmp_path):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(b"not-a-full-candidate")
    Path(str(image) + ".manifest.json").write_text(json.dumps({"board_target": "am1-s15"}))
    plan = guided_install.build_guided_plan(str(image))
    assert plan.compat.state == "refused"
    assert "exact BM1391 three-partition image size" in " ".join(plan.compat.reasons)
    assert not plan.execute_command and not plan.verify_command


@pytest.mark.parametrize("target", TARGETS)
def test_model_guided_plan_and_policy_loss_stay_local(monkeypatch, target):
    plan = guided_install.build_guided_plan(target)
    assert not plan.execute_command and not plan.verify_command
    assert any("bm1391 prepare" in step.detail for step in plan.steps)
    monkeypatch.setattr(guided_install, "_matrix_row_for", lambda row: (None, "fixture lost policy"))
    refused = guided_install.build_guided_plan(target)
    assert not refused.compat.allowed and not refused.execute_command and not refused.verify_command
    assert not any("--device" in step.detail for step in refused.steps)
    monkeypatch.setattr(install_methods, "_policy_for_target", lambda target: None)
    assert "still pending" in " ".join(sd_card_instructions(target))


@pytest.mark.asyncio
async def test_bm1391_actual_modal_accepts_operator_image_and_device_paths(tmp_path):
    app = App()
    wizard = SdCardWizard(repo_root=tmp_path)
    wizard.state.board_key = "am1-t15"
    wizard._prime_template_for_board()
    wizard._prime_payload_for_board()
    wizard.set_step_for_test(STEP_PAYLOAD)
    async with app.run_test(size=(100, 40)) as pilot:
        app.push_screen(wizard)
        await pilot.pause()
        await pilot.press("e")
        await pilot.pause()
        app.screen.query_one(Input).value = str(tmp_path / "selected.img")
        await pilot.click("#arg-prompt-submit")
        await pilot.pause()
        assert wizard.state.payload["native_image"] == str(tmp_path / "selected.img")
        wizard.set_step_for_test(STEP_WRITE)
        wizard.state.write_skip = False
        await pilot.press("e")
        await pilot.pause()
        app.screen.query_one(Input).value = "fixture-card"
        await pilot.click("#arg-prompt-submit")
        await pilot.pause()
        assert wizard.state.write_device == "fixture-card"
