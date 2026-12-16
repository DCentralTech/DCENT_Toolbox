"""Actual reviewed packages through the existing TUI form, review and consumer."""
import asyncio
import json
from pathlib import Path
import shutil
import time

import pytest

from dcent_toolbox.core import host_package_journey as journey

ROOT = Path(__file__).resolve().parents[3]
TARGETS = tuple(journey.MODELS.values())


@pytest.fixture(scope="module")
def held():
    base = ROOT / "projects/dcentos/output"
    result = {TARGETS[0]: base / "i02-classic-loader-review-cli-v1/prepared"}
    result.update({t: base / "i02-nopic-loader-package-validation-v1" / t for t in TARGETS[1:]})
    if not all(p.is_dir() for p in result.values()):
        pytest.skip("retained actual Classic/native20 and NoPIC/native21 loader packages unavailable")
    return result


def copy_package(source, target):
    shutil.copytree(source, target)
    return target


def alter_envelope(directory):
    path = directory / "LOADER_REVIEW.json"
    path.write_text(json.dumps(json.loads(path.read_bytes()), indent=3) + "\n", encoding="utf-8")


@pytest.mark.parametrize("target", TARGETS)
def test_actual_prepare_update_and_exact_recovery_without_typed_digest(held, target, tmp_path):
    original = copy_package(held[target], tmp_path / "original")
    candidate = copy_package(held[target], tmp_path / "candidate")
    alter_envelope(candidate)
    prepared = tmp_path / "prepared"
    plan = journey.plan_host_package(board_target=target, action="prepare-host", source=candidate, output=prepared)
    assert not prepared.exists()
    assert journey.execute_host_package(plan)["status"] == "host_loader_files_prepared"
    update = tmp_path / "update"
    plan = journey.plan_host_package(board_target=target, action="update", source=candidate, output=update, original=original)
    assert plan["observed"]["candidate"] != plan["observed"]["original"]
    result = journey.execute_host_package(plan)
    assert result["transaction"]["original"] == plan["observed"]["original"]
    recovery = journey.plan_host_package(board_target=target, action="recovery", source=update, output=tmp_path / "recovered")
    assert journey.execute_host_package(recovery)["status"] == "original_host_loader_restored"
    for path in original.iterdir():
        assert (tmp_path / "recovered" / path.name).read_bytes() == path.read_bytes()


@pytest.mark.parametrize("target", TARGETS)
def test_all_foreign_targets_refuse_before_output(held, target, tmp_path):
    for other in TARGETS:
        if other != target:
            with pytest.raises(ValueError):
                journey.plan_host_package(board_target=target, action="prepare-host", source=held[other], output=tmp_path / "output")
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("which", ("source", "original"))
def test_valid_envelope_change_after_review_refuses_before_output(held, target, tmp_path, which):
    source = copy_package(held[target], tmp_path / "source")
    original = copy_package(held[target], tmp_path / "original")
    plan = journey.plan_host_package(board_target=target, action="update", source=source, original=original, output=tmp_path / "output")
    alter_envelope(source if which == "source" else original)
    with pytest.raises(ValueError, match="since review"):
        journey.execute_host_package(plan)
    assert not (tmp_path / "output").exists()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("seam", ("original_preserved", "files_verified", "commit_written"))
def test_changed_source_at_publication_seams_never_reports_success(held, target, tmp_path, seam):
    source = copy_package(held[target], tmp_path / "source")
    plan = journey.plan_host_package(board_target=target, action="prepare-host", source=source, output=tmp_path / "output")

    def change(name):
        if name == seam:
            alter_envelope(source)

    with pytest.raises(ValueError, match="changed during"):
        journey.execute_host_package(plan, fault=change)


@pytest.mark.parametrize("target", TARGETS)
def test_recovery_rechecks_observed_commit_before_creating_output(held, target, tmp_path):
    update = tmp_path / "update"
    plan = journey.plan_host_package(board_target=target, action="update", source=held[target], original=held[target], output=update)
    journey.execute_host_package(plan)
    recovery = journey.plan_host_package(board_target=target, action="recovery", source=update, output=tmp_path / "recovered")
    commit = update / "COMMITTED.json"
    commit.write_text(json.dumps(json.loads(commit.read_bytes()), indent=3) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="since review"):
        journey.execute_host_package(recovery)
    assert not (tmp_path / "recovered").exists()


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("action", ("prepare-host", "update", "recovery"))
@pytest.mark.parametrize("mutation", ("payload", "envelope"))
def test_final_output_change_after_consumer_returns_refuses(held, target, action, mutation, tmp_path):
    source = held[target]
    original = source if action == "update" else None
    if action == "recovery":
        update = journey.plan_host_package(board_target=target, action="update", source=source,
                                           original=source, output=tmp_path / "update")
        journey.execute_host_package(update)
        source = tmp_path / "update"
    plan = journey.plan_host_package(board_target=target, action=action, source=source,
                                     original=original, output=tmp_path / "output")

    def change(name):
        if name == "journey_completed":
            directory = tmp_path / "output"
            if action != "recovery":
                directory /= "candidate"
            if mutation == "payload":
                path = directory / "Image"
                data = bytearray(path.read_bytes())
                data[-1] ^= 1
                path.write_bytes(data)
            else:
                alter_envelope(directory)

    with pytest.raises(ValueError):
        journey.execute_host_package(plan, fault=change)


def test_bad_request_and_existing_or_nested_output_refuse(held, tmp_path):
    base = dict(board_target=TARGETS[0], action="prepare-host", source=held[TARGETS[0]], output=tmp_path / "new")
    for changed in ({"board_target": "am3-s19k"}, {"action": "boot"}, {"original": "unexpected"},
                    {"output": tmp_path}, {"output": held[TARGETS[0]] / "inside"}, {"output": None},
                    {"source": ""}, {"action": "update"}, {"action": "inspect"}):
        with pytest.raises(ValueError):
            journey.plan_host_package(**{**base, **changed})
    with pytest.raises(ValueError):
        journey.execute_host_package({})
    assert not (tmp_path / "new").exists()


def test_method_pointer_exact_target_only():
    from dcent_toolbox.tui.install.wizard_steps.method import MethodStep
    for target in TARGETS:
        state = {"targets": ["selected"], "contexts": {"selected": {"board_target": target}}}
        assert "host-package" in MethodStep.render(state)
    for target in ("am3-s19k", "am3-bb-s19jpro", "am3-s19jpro"):
        state = {"targets": ["selected"], "contexts": {"selected": {"board_target": target}}}
        assert "host-package" not in MethodStep.render(state)


@pytest.mark.asyncio
@pytest.mark.parametrize("target", TARGETS)
async def test_existing_form_and_actual_review_dispatch_carries_observed_identity(held, target, tmp_path):
    from textual.app import App
    from dcent_toolbox.tui.tools import list_tools
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal
    from dcent_toolbox.tui.widgets.confirm import ProofLadderConfirm

    spec = next(s for s in list_tools() if s.name == "host-package")
    assert not spec.requires_target and not spec.is_dcent_os_install
    assert {a.name for a in spec.args} == {"model", "action", "source", "output", "original"}
    output = tmp_path / "ui-prepared"
    app = App()
    async with app.run_test(size=(110, 45)) as pilot:
        form = ArgPromptModal(spec.title, spec.args)
        await app.push_screen(form)
        await pilot.pause()
        values, errors = form._collect()
        assert values is None and errors
        assert "model is required" in errors
        form._widgets["model"].value = next(k for k, v in journey.MODELS.items() if v == target)
        form._widgets["action"].value = "prepare-host"
        form._widgets["source"].value = str(held[target])
        form._widgets["output"].value = str(output)
        values, errors = form._collect()
        assert not errors and values
        form.dismiss(values)
        await pilot.pause()
        modal = ProofLadderConfirm(spec, [], values, fx=False)
        await app.push_screen(modal)
        plan_deadline = time.monotonic() + 120.0
        while modal.phase not in ("plan-ready", "plan-failed") and time.monotonic() < plan_deadline:
            await asyncio.sleep(0.02)
        assert modal.phase == "plan-ready", (modal.phase, modal._plan_result)
        assert not output.exists()
        assert modal._plan_result.rows[0]["plan"]["observed"]["candidate"]["sha256"]
        modal.action_authorise()
        exec_deadline = time.monotonic() + 180.0
        while modal.final_result is None and time.monotonic() < exec_deadline:
            await asyncio.sleep(0.02)
        assert modal.final_result and modal.final_result.ok, (modal.phase, modal.final_result)
        assert modal.final_result.device_contact == "none"
        assert modal.final_result.proof_ladder_state == "local_artifact_only"
        assert modal.final_result.rows[0]["report"]["directory"] == str(output)
        assert "candidate subfolder" in modal.final_result.raw_output
        assert (output / "COMMITTED.json").is_file()
        modal.action_cancel()


@pytest.mark.asyncio
async def test_wrapper_missing_review_target_contact_and_changed_form_refuse(held, tmp_path):
    from dcent_toolbox.tui.tools import run_tool
    args = {"model": next(iter(journey.MODELS)), "action": "prepare-host",
            "source": str(held[TARGETS[0]]), "output": str(tmp_path / "output")}
    refused = await run_tool("host-package", [], args)
    assert not refused.ok and "since review" in refused.summary
    refused = await run_tool("host-package", ["192.0.2.1"], args, plan_only=True)
    assert not refused.ok and refused.device_contact == "none"
    preview = await run_tool("host-package", [], args, plan_only=True)
    assert preview.ok
    args["_host_package_plan"] = preview.rows[0]["plan"]
    args["output"] = str(tmp_path / "changed")
    refused = await run_tool("host-package", [], args)
    assert not refused.ok
    assert not (tmp_path / "changed").exists()


@pytest.mark.asyncio
async def test_shared_choice_form_blank_optional_and_default_values():
    from textual.app import App
    from dcent_toolbox.tui.tools import ArgSpec
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal
    app = App()
    async with app.run_test() as pilot:
        form = ArgPromptModal("Choice compatibility", (
            ArgSpec("required", "choice", required=True, choices=("A", "B")),
            ArgSpec("optional", "choice", choices=("A", "B")),
            ArgSpec("defaulted", "choice", default="B", choices=("A", "B")),
        ))
        await app.push_screen(form)
        await pilot.pause()
        values, errors = form._collect()
        assert values is None and errors == ["required is required"]
        form._widgets["required"].value = "A"
        assert form._collect() == ({"required": "A", "defaulted": "B"}, [])
        form._widgets["required"].clear()
        assert form._collect() == (None, ["required is required"])
        form.dismiss(None)
