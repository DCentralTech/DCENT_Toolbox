"""Portable caller-routing controls; full image cryptography stays in its reader tests."""
import hashlib
import json
from pathlib import Path
import shlex
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import current_sd_install as current
from dcent_toolbox.core import native_sd_journey as journey

PUBLIC = bytes(range(32))  # Authored public-only fixture, never a production authority.


@pytest.fixture
def retained_update_route(tmp_path, monkeypatch):
    replacement = tmp_path / "replacement" / "signed.img"
    prior = tmp_path / "prior" / "used.img"
    output = tmp_path / "output"
    replacement.parent.mkdir()
    prior.parent.mkdir()
    output.mkdir()
    inspection = {
        "schema": current.current_native_release.SCHEMA,
        "board_target": "am2-s17p", "version": "0.10.0", "channel": "beta",
        "image_path": str(replacement), "image_sha256": "a" * 64,
        "release_authentication_verified": True,
        "update_profile": journey.current_sd_update.PRESERVED_PROFILE,
        "current_image": {"image_path": str(prior), "file": {"selection_sha256": "b" * 64}},
        "managed_prior_override": None,
    }
    monkeypatch.setattr(journey.current_sd_update_prepare, "inspect_for_update", lambda *a, **kw: inspection)
    return {
        "board_target": inspection["board_target"], "action": "update",
        "image": replacement, "current_image": prior, "output": output,
        "release_version": inspection["version"],
        "resume": True, "expected_image_sha256": "A" * 64,
        "expected_snapshot_selection_sha256": "B" * 64,
    }, inspection


def test_signed_update_resume_binds_both_pins_and_rechecks_after_publication(
    retained_update_route, monkeypatch,
):
    request, inspection = retained_update_route
    plan = journey.plan_native_sd(**request)
    assert plan["selection"]["expected_image_sha256"] == "a" * 64
    assert plan["selection"]["expected_snapshot_selection_sha256"] == "b" * 64
    assert f"Prior MBR and DATA selection SHA-256: {'b' * 64}" in journey.describe_plan(plan)
    called = []
    observed = {"image_sha256": "c" * 64}

    def prepare(path, board, **args):
        called.append((path, board, args))
        return {"output_image": str(request["output"] / "signed.img"),
                "output_image_sha256": observed["image_sha256"], "inspection": observed}

    monkeypatch.setattr(journey.current_sd_update_prepare, "prepare_current_sd_update", prepare)
    monkeypatch.setattr(current, "inspect_current_sd_install", lambda *a, **kw: observed)
    assert journey.execute_native_sd(plan)["inspection"] == observed
    assert called == [(request["image"], request["board_target"], {
        "current_image": request["current_image"], "output": request["output"],
        "version": "0.10.0", "channel": "beta", "expected": inspection, "resume": True,
        "expected_image_sha256": "a" * 64, "expected_snapshot_selection_sha256": "b" * 64,
    })]


def test_signed_update_resume_rejects_another_prior_digest_before_materializing(retained_update_route):
    request, _ = retained_update_route
    with pytest.raises(ValueError, match="(?i)snapshot|prior"):
        journey.plan_native_sd(**(request | {"expected_snapshot_selection_sha256": "c" * 64}))
    assert not tuple(request["output"].iterdir())


def test_signed_update_cli_dry_run_exposes_the_two_pins_without_an_output(
    retained_update_route, monkeypatch, capsys,
):
    from dcent_toolbox.cli.commands.sdcard import run_current_native

    request, _ = retained_update_route

    def no_write(*args):
        pytest.fail("dry-run must not enter the update writer")

    monkeypatch.setattr(journey, "execute_native_sd", no_write)
    args = SimpleNamespace(
        board_target=request["board_target"], operation="update", image=request["image"],
        current_image=request["current_image"], output=None, release_version="0.10.0",
        release_channel="beta", dry_run=True, output_format="json",
    )
    assert run_current_native(args) == 0
    report = json.loads(capsys.readouterr().out)["result"]
    assert report["dry_run"] and report["selection"]["output"] is None
    assert report["inspection"]["image_sha256"] == "a" * 64
    assert report["inspection"]["current_image"]["file"]["selection_sha256"] == "b" * 64
    assert report["device_contact"] == "none" and not report["physical_media_written"]


@pytest.mark.asyncio
async def test_tui_update_resume_binds_the_prior_snapshot_in_its_review(retained_update_route):
    from dcent_toolbox.tui.tools.wrappers import firmware

    request, inspection = retained_update_route
    inspection["update_profile"] = journey.current_sd_update.PROFILE
    inspection["managed_prior_override"] = {"inode": 15, "kind": 0x8000}
    args = {**request, "model": "S17 / S17 Pro", "action": "resume-update"}
    preview = await firmware._run_native_sd_files(
        targets=[], args={**args, "action": "update", "output": None,
                          "expected_image_sha256": None, "expected_snapshot_selection_sha256": None},
        plan_only=True, on_log=None,
    )
    assert preview.ok and preview.rows[0]["plan"]["selection"]["output"] is None
    assert f"Prior MBR and DATA selection SHA-256: {'b' * 64}" in preview.raw_output
    assert "Keep the output folder and both SHA-256 values" in preview.raw_output
    review = await firmware._run_native_sd_files(targets=[], args=args, plan_only=True, on_log=None)
    assert review.ok and f"Prior MBR and DATA selection SHA-256: {'b' * 64}" in review.raw_output
    changed = await firmware._run_native_sd_files(
        targets=[], args={**args, "_host_package_plan": review.rows[0]["plan"],
                          "expected_snapshot_selection_sha256": "c" * 64},
        plan_only=False, on_log=None,
    )
    assert not changed.ok and "changed since review" in changed.error
    assert not tuple(request["output"].iterdir())


@pytest.fixture
def current_case(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    image = source / "current.img"
    image.write_bytes(b"AUTHORED ROUTING FIXTURE, NOT A REAL SD IMAGE")
    sidecar = image.with_name(image.name + ".manifest.json")
    sidecar.write_text(json.dumps({"schema": current.current_native_release.SCHEMA}))
    calls, legacy = [], []
    monkeypatch.setattr(current, "_load_release_pubkey_bytes", lambda: PUBLIC)

    def authenticated_reader(path, target, *, version, channel, pubkey):
        expected = Ed25519PublicKey.from_public_bytes(PUBLIC).public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert pubkey.read_bytes() == expected
        calls.append(dict(path=path, target=target, version=version, channel=channel))
        body = path.read_bytes()
        return dict(schema=current.current_native_release.SCHEMA,
                    image_path=str(path), image_bytes=len(body), image_sha256=hashlib.sha256(body).hexdigest(),
                    board_target=target, version=version,
                    channel=channel, release_authentication_verified=True,
                    qualified_full_candidate=True, physical_qualification="pending",
                    device_contact="none", network_contact="none")

    def historical_prepare(*args, **kwargs):
        legacy.append((args, kwargs))
        raise AssertionError("current schema must not reach historical preparation")

    monkeypatch.setattr(current.current_native_release, "validate_current_native_release", authenticated_reader)
    monkeypatch.setattr(journey, "_reader", lambda target: (None, historical_prepare))
    return image, calls, legacy


@pytest.mark.parametrize("target", ("am2-s17plus", "am2-s19pro"))
def test_current_inspect_uses_existing_configured_authority(current_case, target):
    image, calls, legacy = current_case
    plan = journey.plan_native_sd(board_target=target, action="inspect", image=image,
                                  release_version="0.9.0", release_channel="beta")
    assert calls == [dict(path=image, target=target, version="0.9.0", channel="beta")]
    assert plan["inspection"]["release_authentication_verified"] is True
    assert plan["selection"]["release_version"] == "0.9.0"
    assert plan["selection"]["release_channel"] == "beta"
    assert "Release authentication verified" in journey.describe_plan(plan)
    assert not legacy
    assert journey.execute_native_sd(plan) == plan["inspection"]
    assert len(calls) == 2 and not legacy


def test_current_schema_requires_expected_version_before_authority(current_case, monkeypatch):
    image, calls, legacy = current_case

    def no_key_lookup():
        raise AssertionError("missing expected version must refuse before key lookup")

    monkeypatch.setattr(current, "_load_release_pubkey_bytes", no_key_lookup)
    with pytest.raises(ValueError, match="release-version"):
        journey.plan_native_sd(board_target="am2-s17plus", action="inspect", image=image)
    assert not calls and not legacy


@pytest.mark.parametrize("cause", ("missing_authority", "signature", "version"))
def test_current_authentication_failures_never_fall_back(current_case, monkeypatch, cause):
    image, calls, legacy = current_case
    if cause == "missing_authority":
        monkeypatch.setattr(current, "_load_release_pubkey_bytes", lambda: None)
        message = "no trusted release signing authority"
    else:
        message = "invalid current signature" if cause == "signature" else "actual ELF version mismatch"

        def refuse(*args, **kwargs):
            raise ValueError(message)

        monkeypatch.setattr(current.current_native_release, "validate_current_native_release", refuse)
    with pytest.raises(ValueError, match=message):
        journey.plan_native_sd(board_target="am2-s17plus", action="inspect", image=image,
                               release_version="0.9.1")
    assert not calls and not legacy
    assert sorted(path.name for path in image.parent.iterdir()) == ["current.img", "current.img.manifest.json"]


def test_signed_current_update_requires_actual_data_geometry_before_output(current_case, tmp_path):
    image, calls, legacy = current_case
    output = tmp_path / "new-output"
    action = "update"
    original = image.read_bytes()
    for suffix in (".sig", ".runtime-image.json", ".runtime-image.sig"):
        Path(str(image) + suffix).write_bytes(
            b"S" * 64 if suffix.endswith(".sig") else b"AUTHORED GEOMETRY-REFUSAL FIXTURE")
    with pytest.raises(ValueError, match="authenticated native partition geometry"):
        journey.plan_native_sd(board_target="am2-s17plus", action=action, image=image,
                               output=output, current_image=image if action == "update" else None,
                               release_version="0.9.0")
    assert len(calls) == 1 and not legacy and not output.exists()
    assert image.read_bytes() == original


def test_historical_inspect_retains_selection_shape_and_preparer(tmp_path, monkeypatch):
    image = tmp_path / "old.img"
    image.write_bytes(b"AUTHORED HISTORICAL ROUTING FIXTURE")
    image.with_name(image.name + ".manifest.json").write_text('{"schema":"dcentos.native_zynq_sd_card.v1"}')
    called = []

    def historical(path, target, **kwargs):
        called.append((path, target, kwargs))
        return dict(image_path=str(path), qualified_full_candidate=True, current_image=None)

    def no_key_lookup():
        raise AssertionError("historical schema must not select a release authority")

    monkeypatch.setattr(journey, "_reader", lambda target: (None, historical))
    monkeypatch.setattr(current, "_load_release_pubkey_bytes", no_key_lookup)
    plan = journey.plan_native_sd(board_target="am2-s17plus", action="inspect", image=image)
    assert plan["selection"] == dict(board_target="am2-s17plus", action="inspect",
                                      image=str(image), output=None, current_image=None)
    assert called == [(image, "am2-s17plus", dict(operation="prepare", current_image=None))]
    assert "release authentication remain separate" in journey.describe_plan(plan)


@pytest.mark.parametrize("delta", ({"release_version": ""}, {"release_version": " 0.9.0"},
                                   {"release_version": True}, {"release_channel": "nightly"}))
def test_invalid_expected_identity_refuses_early(tmp_path, delta):
    with pytest.raises(ValueError):
        journey.selection(board_target="am2-s17plus", action="inspect", image=tmp_path / "unused.img", **delta)


@pytest.mark.asyncio
async def test_tui_current_version_fields_flow_through_review_and_recheck(current_case):
    from textual.app import App
    from textual.widgets import Input, Select
    from dcent_toolbox.tui.tools.wrappers import firmware
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal

    image, calls, legacy = current_case
    fields = {field.name: field for field in firmware._NATIVE_SD_FILES_SPEC.args}
    assert "release_version" in fields and fields["release_channel"].choices == ("beta", "stable")
    args = dict(model="S17+", action="inspect", image=str(image), release_version="0.9.0", release_channel="beta")
    app = App()
    async with app.run_test(size=(110, 45)) as pilot:
        form = ArgPromptModal(firmware._NATIVE_SD_FILES_SPEC.title,
                              firmware._NATIVE_SD_FILES_SPEC.args)
        await app.push_screen(form)
        await pilot.pause()
        assert isinstance(form._widgets["release_version"], Input)
        assert isinstance(form._widgets["release_channel"], Select)
        for key, value in args.items():
            form._widgets[key].value = value
        form._widgets["release_channel"].value = "stable"
        alternate, errors = form._collect()
        assert not errors and alternate["release_channel"] == "stable"
        assert alternate["release_version"] == "0.9.0"
        form._widgets["release_channel"].value = "beta"
        collected, errors = form._collect()
        assert not errors and collected == args
        form.dismiss(collected)
        await pilot.pause()
    args = collected
    review = await firmware._run_native_sd_files(targets=[], args=args, plan_only=True, on_log=None)
    assert review.ok
    plan = review.rows[0]["plan"]
    done = await firmware._run_native_sd_files(targets=[], args={**args, "_host_package_plan": plan},
                                             plan_only=False, on_log=None)
    assert done.ok and done.device_contact == "none" and len(calls) == 2 and not legacy
    changed = await firmware._run_native_sd_files(
        targets=[], args={**args, "release_version": "0.9.1", "_host_package_plan": plan},
        plan_only=False, on_log=None)
    assert not changed.ok and "selection changed" in changed.raw_output
    assert len(calls) == 2 and not legacy


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", (journey.current_sd_update.PROFILE, journey.current_sd_update.PRESERVED_PROFILE))
async def test_tui_signed_update_identifies_the_complete_bundle_and_install_dry_run(tmp_path, monkeypatch, profile):
    from dcent_toolbox.tui.tools.wrappers import firmware

    source = tmp_path / "source"
    source.mkdir()
    image, snapshot = source / "current release.img", source / "snapshot.img"
    output = tmp_path / "prepared update"
    monkeypatch.setattr(journey, "_inspect", lambda _: {
        "image_path": str(image), "current_image": {"image_path": str(snapshot)},
        "update_profile": profile, "release_authentication_verified": True,
        "version": "0.10.0", "channel": "beta",
    })
    monkeypatch.setattr(journey, "execute_native_sd", lambda _: {
        "state": "signed_current_sd_update_prepared", "output_image": str(output / image.name),
    })
    args = dict(model="S17e (BM1396)", action="update", image=str(image), current_image=str(snapshot),
                output=str(output), release_version="0.10.0", release_channel="beta")
    review = await firmware._run_native_sd_files(targets=[], args=args, plan_only=True, on_log=None)
    assert review.ok
    done = await firmware._run_native_sd_files(
        targets=[], args={**args, "_host_package_plan": review.rows[0]["plan"]}, plan_only=False, on_log=None)
    assert done.ok and done.device_contact == "none"
    assert "pristine data snapshot, signatures and update receipt" in done.raw_output
    assert "toolbox-preparation.json" not in done.raw_output
    line = next(line for line in done.raw_output.splitlines() if line.startswith("Validate the exact updated image with: "))
    assert shlex.split(line.split(": ", 1)[1]) == [
        "dcent", "sdcard", "install", "--board-target", "am2-s17e", "--payload", str(output / image.name),
        "--release-version", "0.10.0", "--release-channel", "beta", "--dry-run",
    ]
