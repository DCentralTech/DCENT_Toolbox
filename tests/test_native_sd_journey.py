"""Reviewed full images and actual populated data through the installed UI adapter."""
import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import time

import pytest

from dcent_toolbox.core import native_sd_journey as journey

ROOT = Path(os.environ.get("DCENT_NATIVE_SD_TEST_ROOT", Path(__file__).resolve().parents[3]))
TARGETS = tuple(journey.LEGACY_MODELS.values())


@pytest.fixture(scope="module")
def held():
    receipt = ROOT / "internal development notes"
    if not receipt.exists():
        pytest.skip("retained reviewed four-target populated image fixtures unavailable")
    data = json.loads(receipt.read_bytes())
    assert data["status"] == "PASS"
    return {r["target"]: (ROOT / r["candidate"]["path"], ROOT / r["current"]["path"], r) for r in data["cases"]}


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024**2), b""):
            h.update(chunk)
    return h.hexdigest()


def clone(source, directory):
    directory.mkdir()
    result = directory / source.name
    shutil.copyfile(source, result)
    shutil.copyfile(Path(str(source) + ".manifest.json"), Path(str(result) + ".manifest.json"))
    return result


def request(held, target, tmp_path, action):
    candidate, current, _ = held[target]
    return dict(board_target=target, action=action, image=candidate, output=tmp_path / "output",
                current_image=current if action == "update" else None)


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("action", ("prepare", "update", "recovery-copy"))
def test_actual_files_and_exact_populated_data_preservation(held, target, action, tmp_path):
    candidate, current, expected = held[target]
    plan = journey.plan_native_sd(**request(held, target, tmp_path, action))
    assert not (tmp_path / "output").exists()
    result = journey.execute_native_sd(plan)
    image = Path(result["output_image"])
    assert image.stat().st_size == 269484032
    if action == "update":
        with image.open("rb") as stream:
            stream.seek(395264 * 512)
            observed = stream.read()
        original_data = (ROOT / expected["data"]["path"]).read_bytes()
        assert len(observed) == 67108864 and observed == original_data
        assert result["data_preserved_byte_exact"]
        assert result["current_image"]["image_sha256"] == expected["current"]["sha256"]
    else:
        assert digest(image) == expected["candidate"]["sha256"]
        assert not result["data_preserved_byte_exact"]
    assert digest(candidate) == expected["candidate"]["sha256"]
    assert digest(current) == expected["current"]["sha256"]
    assert result["device_contact"] == "none" and result["physical_qualification"] == "pending"
    if action == "recovery-copy":
        assert "does not restore earlier user data" in journey.describe_plan(plan)
    with pytest.raises(ValueError, match="new output"):
        journey.execute_native_sd(plan)


@pytest.mark.parametrize("target", TARGETS)
def test_all_foreign_targets_refuse(held, target, tmp_path):
    for other in TARGETS:
        if other != target:
            args = request(held, target, tmp_path, "prepare")
            args["image"] = held[other][0]
            with pytest.raises(ValueError):
                journey.plan_native_sd(**args)
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("which", ("candidate", "current"))
def test_valid_manifest_changes_after_review_refuse(held, target, which, tmp_path):
    args = request(held, target, tmp_path, "update")
    key = "image" if which == "candidate" else "current_image"
    args[key] = clone(args[key], tmp_path / "changed")
    plan = journey.plan_native_sd(**args)
    path = Path(str(args[key]) + ".manifest.json")
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="since review"):
        journey.execute_native_sd(plan)
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("action", ("prepare", "update", "recovery-copy"))
@pytest.mark.parametrize("seam,member", (("prepared", "manifest"), ("output_verified", "receipt")))
def test_valid_final_metadata_substitutions_refuse(held, target, action, seam, member, tmp_path):
    plan = journey.plan_native_sd(**request(held, target, tmp_path, action))

    def mutate(name):
        if name != seam:
            return
        path = tmp_path / "output" / ("dcentos-sd.img.manifest.json" if member == "manifest" else "toolbox-preparation.json")
        path.write_bytes(path.read_bytes() + b"\n")
        json.loads(path.read_bytes())  # well-formed metadata is still a changed file

    with pytest.raises(ValueError, match="manifest differs|receipt changed"):
        journey.execute_native_sd(plan, fault=mutate)


@pytest.mark.parametrize("target", ("am1-s9se", "am1-s15"))
def test_late_payload_change_refuses(held, target, tmp_path):
    plan = journey.plan_native_sd(**request(held, target, tmp_path, "prepare"))

    def mutate(name):
        if name == "output_verified":
            with (tmp_path / "output/dcentos-sd.img").open("r+b") as stream:
                stream.write(b"BAD!")

    with pytest.raises(ValueError):
        journey.execute_native_sd(plan, fault=mutate)


def test_selection_and_new_output_refusals(held, tmp_path):
    args = request(held, TARGETS[0], tmp_path, "prepare")
    for delta in ({"board_target": "am3-bb-s19jpro"}, {"board_target": "am1-s9"}, {"action": "write"},
                  {"output": None}, {"output": tmp_path}, {"image": ""}, {"action": "update"},
                  {"action": "inspect"}, {"current_image": held[TARGETS[0]][1]}):
        with pytest.raises(ValueError):
            journey.plan_native_sd(**{**args, **delta})
    with pytest.raises(ValueError):
        journey.execute_native_sd({})
    assert not (tmp_path / "output").exists()


@pytest.mark.asyncio
@pytest.mark.parametrize("target", TARGETS)
async def test_real_form_review_and_dispatch(held, target, tmp_path, record_property):
    from textual.app import App
    from dcent_toolbox.tui.tools import list_tools
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm
    spec = next(s for s in list_tools() if s.name == "native-sd-files")
    assert not spec.requires_target and not spec.is_dcent_os_install
    assert {a.name for a in spec.args} == {
        "model", "action", "image", "current_image", "output", "release_version", "release_channel",
        "expected_image_sha256", "expected_snapshot_selection_sha256",
    }
    app = App()
    async with app.run_test(size=(110, 45)) as pilot:
        form = ArgPromptModal(spec.title, spec.args)
        await app.push_screen(form)
        await pilot.pause()
        assert "model is required" in form._collect()[1]
        for key, value in {"model": next(k for k, v in journey.MODELS.items() if v == target),
                           "action": "prepare", "image": str(held[target][0]), "output": str(tmp_path / "output")}.items():
            form._widgets[key].value = value
        values, errors = form._collect()
        assert not errors
        form.dismiss(values)
        await pilot.pause()
        modal = ProofLadderConfirm(spec, [], values, fx=False)
        await app.push_screen(modal)
        began = time.monotonic()
        while modal.phase not in ("plan-ready", "plan-failed") and time.monotonic() - began < 120:
            await asyncio.sleep(0.02)
        record_property("plan_seconds", time.monotonic() - began)
        assert modal.phase == "plan-ready", (modal.phase, modal._plan_result)
        assert not (tmp_path / "output").exists()
        began = time.monotonic()
        modal.action_authorise()
        while modal.final_result is None and time.monotonic() - began < 180:
            await asyncio.sleep(0.02)
        record_property("execution_seconds", time.monotonic() - began)
        assert modal.final_result and modal.final_result.ok, (modal.phase, modal.final_result)
        assert modal.final_result.device_contact == "none"
        assert modal.final_result.proof_ladder_state == "local_artifact_only"
        assert "Prepared image:" in modal.final_result.raw_output
        modal.action_cancel()


def test_sd_guide_exposes_the_four_exact_file_targets():
    from dcent_toolbox.tui.install.wizard_steps.sdcard import SdCardStep
    for target in TARGETS:
        state = {"targets": ["selected"], "contexts": {"selected": {"board_target": target}}}
        assert "native-sd-files" in SdCardStep.render(state)
    state = {"targets": ["selected"], "contexts": {"selected": {"board_target": "am2-s19"}}}
    assert "native-sd-files" in SdCardStep.render(state)
    assert "recorded image SHA-256" in SdCardStep.render(state)
    state = {"targets": ["selected"], "contexts": {"selected": {"board_target": "am3-bb-s19jpro"}}}
    assert "native-sd-files" not in SdCardStep.render(state)
