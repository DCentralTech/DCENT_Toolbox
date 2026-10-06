"""Native AM1 user flow: exact target, editable payload, policy and writer join."""
import hashlib
import json
from types import SimpleNamespace

import pytest
from textual.app import App
from textual.widgets import Input

from dcent_toolbox.core import am1_native_image, guided_install, install_methods, sd_first_install
from dcent_toolbox.core.install_ux import sd_card_instructions
from dcent_toolbox.tui.install.wizard_steps.sdcard import SdCardStep
from dcent_toolbox.tui.widgets.sdcard_wizard import SdCardWizard, STEP_PAYLOAD, STEP_WRITE
from dcent_toolbox.unlocks.sd_card_builder import get_jumper_guide


def policy(allowed):
    return SimpleNamespace(external_media_mode="boot_only", external_media_write_allowed=allowed,
                           external_media_authorization="lab_only" if allowed else "denied")


@pytest.mark.parametrize("target", sorted(install_methods.NATIVE_AM1_SD_TARGETS))
def test_exact_native_selection_is_reachable_only_with_generated_media_permission(monkeypatch, target):
    monkeypatch.setattr(install_methods, "_policy_for_target", lambda _: policy(True))
    context = {"targets": ["fixture"], "contexts": {"fixture": {"family": "am1", "board_target": target}}}
    cell = install_methods.classify(target, install_methods.InstallMethod.SD_CARD)
    assert cell.klass is install_methods.MethodClass.DEVELOPER_PREVIEW
    text = SdCardStep.render(context)
    assert target in text and "--payload" in text and "Start Mining" in text
    assert "Press Backspace to pick the Network" not in text
    if target in {"am1-s9se", "am1-s9k"}:
        assert "DCENT_SSH_KEY.pub" in text and "pin" not in get_jumper_guide(target)["sd_boot"].lower()
    monkeypatch.setattr(install_methods, "_policy_for_target", lambda _: policy(False))
    assert not install_methods.native_am1_sd_available(target)
    assert "still pending" in " ".join(sd_card_instructions(target))
    assert "--device" not in SdCardStep.render(context)


@pytest.mark.parametrize("name", ["s9se", "S9 SE", "am1-s9se", "s9k", "am1-s9k"])
def test_c43_guide_keeps_its_own_boot_selector_and_key_provisioning(name):
    guide = get_jumper_guide(name)
    assert guide["supported"] is True
    assert guide["selector_positions_verified"] is False
    assert guide["jumper"] != "JP4" and "pins 3-4" not in guide["sd_boot"]
    assert "DCENT_SSH_KEY.pub" in guide["notes"]


def small_native_image(tmp_path):
    image = tmp_path / "dcentos-sd.img"
    image.write_bytes(bytes(510) + b"\x55\xaa" + bytes(8192))
    manifest = tmp_path / "dcentos-sd.img.manifest.json"
    data = {"schema": am1_native_image.SCHEMA, "target": "am1-s9i-sd-standalone",
            "image": image.name, "image_size_bytes": image.stat().st_size,
            "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
            "boot_artifacts_complete": True, "artifacts": dict.fromkeys(am1_native_image.ARTIFACTS, True)}
    manifest.write_text(json.dumps(data))
    return image, manifest, data


@pytest.mark.asyncio
async def test_native_wizard_uses_real_manifest_consumer_and_digest_bound_writer(tmp_path, monkeypatch):
    image, manifest, data = small_native_image(tmp_path)
    calls = []
    async def writer(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(success=True, bytes_written=image.stat().st_size, sha256_match=True, errors=[])
    monkeypatch.setattr(sd_first_install, "policy_for", lambda _: policy(True))
    wizard = SdCardWizard(repo_root=tmp_path, write_sdcard_hook=writer)
    wizard.state.board_key = "am1-s9i"
    wizard._prime_template_for_board()
    wizard.state.payload = {"native_image": str(image)}
    await wizard._run_build.__wrapped__(wizard)
    assert wizard.state.build_result.ok
    assert wizard.state.native_media["release_authentication_verified"] is False
    wizard.state.write_device = "/dev/fixture-sd"
    wizard.state.write_yes = True
    await wizard._run_write.__wrapped__(wizard)
    assert wizard.state.write_result.ok
    assert calls[0]["expected_sha256"] == data["image_sha256"]
    assert calls[0]["verify"] is True and calls[0]["device"] == "/dev/fixture-sd"
    # A later valid but different image is not the one the operator selected.
    payload = bytearray(image.read_bytes())
    payload[-1] = 1
    image.write_bytes(payload)
    data["image_sha256"] = hashlib.sha256(payload).hexdigest()
    manifest.write_text(json.dumps(data))
    await wizard._run_write.__wrapped__(wizard)
    assert not wizard.state.write_result.ok and len(calls) == 1
    assert "selection changed" in wizard.state.write_result.error


@pytest.mark.asyncio
async def test_native_wizard_policy_loss_or_wrong_model_stops_before_writer(tmp_path, monkeypatch):
    image, _, _ = small_native_image(tmp_path)
    monkeypatch.setattr(sd_first_install, "policy_for", lambda _: policy(False))
    wizard = SdCardWizard(repo_root=tmp_path)
    wizard.state.board_key = "am1-s9i"
    wizard.state.payload = {"native_image": str(image)}
    await wizard._run_build.__wrapped__(wizard)
    assert not wizard.state.build_result.ok
    monkeypatch.setattr(sd_first_install, "policy_for", lambda _: policy(True))
    wizard.state.board_key = "am1-s9j"
    await wizard._run_build.__wrapped__(wizard)
    assert not wizard.state.build_result.ok and not wizard.state.native_media


@pytest.mark.asyncio
async def test_native_image_and_device_paths_are_editable_in_the_actual_modal(tmp_path):
    app = App()
    wizard = SdCardWizard(repo_root=tmp_path)
    wizard.state.board_key = "am1-s9se"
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
        app.screen.query_one(Input).value = "/dev/fixture-sd"
        await pilot.click("#arg-prompt-submit")
        await pilot.pause()
        assert wizard.state.write_device == "/dev/fixture-sd"


@pytest.mark.parametrize("alias,model", [("am1-s9i", "s9i"), ("s9j", "s9j"), ("s9-se", "s9se"), ("S9 SE", "s9se"), ("am1-s9k", "s9k")])
def test_guided_aliases_reach_generated_native_train_rows(alias, model):
    row = guided_install.route_row_for_model(alias)
    assert row and row.train_name == model
    assert row.canonical_board_target == "am1-" + model
    assert row.install_route == "sd_trial_boot_only" and row.executable_lane
    assert row.guide == "quickstart-native-am1-sd.md"
