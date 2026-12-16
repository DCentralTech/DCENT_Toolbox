"""Tests for the SD-card wizard (supremacy/s2-02).

Covers:

* Step machine renders + advances + backs cleanly.
* Board selection persists across steps.
* Template auto-locks for the VNish-bootbin board.
* Payload defaults pre-fill from the live capture dir on am3-bb boards.
* Build step composes the right argv for the right script.
* Write step calls ``write_sdcard`` with the operator's args (mocked).
* Sign step is optional + skippable.
* Cancel mid-step returns ``None``.
* Tool registry exposes a ``sdcard-wizard`` ToolSpec.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from unittest.mock import MagicMock

from dcent_toolbox.tui.tools import list_tools, run_tool
from dcent_toolbox.tui.widgets.sdcard_wizard import (
    AMLOGIC_NOPIC_STOCK_MODEL,
    BOARD_BY_KEY,
    BOARDS,
    C78_STOCK_MODEL,
    EVIDENCE_GAP_TARGETS,
    STEP_BOARD,
    STEP_BUILD,
    STEP_ORDER,
    STEP_PAYLOAD,
    STEP_SIGN,
    STEP_TEMPLATE,
    STEP_WRITE,
    SdCardWizard,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_wizard(**kwargs: Any) -> SdCardWizard:
    """Construct a wizard with a fake repo root pointing at a temp dir.

    The wizard normally walks up looking for dcentos/scripts.
    Tests that don't care about that just pass a tmp_path; tests that
    do care construct the layout under tmp_path themselves.
    """
    return SdCardWizard(**kwargs)


# ---------------------------------------------------------------------------
# Step machine basics
# ---------------------------------------------------------------------------


def test_wizard_default_step_is_board(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    assert w.step_key == STEP_BOARD
    assert w.step_idx == 0


def test_step_order_is_six_steps() -> None:
    assert STEP_ORDER == (
        "board", "template", "payload", "build", "write", "sign",
    )


def test_wizard_cannot_advance_without_board_selection(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    # No board picked yet — advance must be a no-op.
    assert w._can_advance() is False
    w.action_advance()
    assert w.step_key == STEP_BOARD


def test_wizard_advance_after_board_selected(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    # Simulate selecting the first board.
    w.action_select_next()  # cursor 0 → 1
    w.action_select_prev()  # back to 0
    assert w.state.board_key == BOARDS[0].key
    # Step 2 should be Template after advancing.
    w.action_advance()
    assert w.step_key == STEP_TEMPLATE


def test_wizard_back_returns_to_previous_step(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w.action_select_next()
    w.action_advance()
    assert w.step_key == STEP_TEMPLATE
    w.action_back()
    assert w.step_key == STEP_BOARD


# ---------------------------------------------------------------------------
# Board / template selection
# ---------------------------------------------------------------------------


def test_wizard_supports_legacy_and_exact_native_boards() -> None:
    keys = {b.key for b in BOARDS}
    assert keys == {
        "am1-s9",
        "am2-s19jpro",
        "am3-bb-s19jpro",
        "am3-bb-s19jpro-vnish-bootbin",
        "am1-s9i", "am1-s9j", "am1-s9se", "am1-s9k",
        "am1-s15", "am1-t15",
        "am3-s19jpro-aml",
        AMLOGIC_NOPIC_STOCK_MODEL,
        C78_STOCK_MODEL,
    }


@pytest.mark.asyncio
async def test_amlogic_nopic_wizard_requires_separate_keys_and_prepares_local_image(tmp_path, monkeypatch):
    from textual.app import App
    from textual.widgets import Button, Input

    from dcent_toolbox.cli.commands import controlboard_route
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal

    fields = {"native_image": tmp_path / "card.img.gz", "stock_bmu": tmp_path / "stock.bmu",
              "stock_evidence": tmp_path / "controller.json", "trusted_key": tmp_path / "fit-public.pem",
              "raw_sha256": "a" * 64, "model_dir": tmp_path / "management",
              "model_public_key": tmp_path / "management-public.pem", "model_output": tmp_path / "verified.img"}
    output_path = fields["model_output"]

    def verify(evidence, bmu, card, fit_key, digest, bundle, management_key, *, output):
        assert (evidence, bmu, card, fit_key, digest, bundle, management_key, output) == (
            fields["stock_evidence"], fields["stock_bmu"], fields["native_image"], fields["trusted_key"],
            fields["raw_sha256"], fields["model_dir"], fields["model_public_key"], output_path,
        )
        output.write_bytes(b"verified image")
        return {"hashboard": "BHB42651", "stock_lineage_verified": True,
                "report": {"image_path": str(output), "image_sha256": digest, "full_output_readback": True,
                           "proof_scope": "verified ordinary volatile model media", "boot_or_install_authority": False}}

    async def refuse_raw_write(**_kwargs):
        pytest.fail("Amlogic development model reached the raw writer")

    monkeypatch.setattr(controlboard_route, "review_amlogic_nopic_stock_model", verify)
    app = App()
    screen = _make_wizard(repo_root=tmp_path, write_sdcard_hook=refuse_raw_write)
    finished = []
    async with app.run_test(size=(132, 36)) as pilot:
        await app.push_screen(screen, finished.append)
        await pilot.press("up", "up", "up", "enter", "enter")
        await pilot.pause()
        form = app.screen
        assert isinstance(form, ArgPromptModal) and screen.state.board_key == AMLOGIC_NOPIC_STOCK_MODEL
        for name, value in fields.items():
            if name != "model_public_key":
                form.query_one(f"#arg-{name}", Input).value = str(value)
        form.query_one("#arg-prompt-submit", Button).press()
        await pilot.pause()
        assert app.screen is form and not output_path.exists()
        form.query_one("#arg-model_public_key", Input).value = str(fields["model_public_key"])
        form.query_one("#arg-prompt-submit", Button).press()
        await pilot.pause()
        assert not output_path.exists()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        assert screen.state.build_result.ok and output_path.is_file()
        assert "Verified Amlogic NoPIC BHB42651 model" in screen._render_body()
        assert "Write to SD" not in screen._render_stepper()
        await pilot.press("enter")
        await pilot.pause()
        assert finished == [screen.state.build_result]


@pytest.mark.asyncio
@pytest.mark.parametrize(("hashboard", "mode"), [
    ("BHB42621", "verify"), ("BHB42631", "prepare"), ("BHB42631", "readback_failed"),
])
async def test_c78_wizard_guides_joined_ordinary_file_preparation(tmp_path, monkeypatch, hashboard, mode):
    from textual.app import App
    from textual.widgets import Button, Input

    from dcent_toolbox.core import am3_bb_merged_stock_boot_inputs as merged
    from dcent_toolbox.core import am3_bb_reference_model as reference
    from dcent_toolbox.core import am3_bb_volatile_model as cpu_model
    from dcent_toolbox.core.current_sd_copy import CopyError
    from dcent_toolbox.tui.widgets.arg_prompt import ArgPromptModal

    evidence = tmp_path / "controller.json"
    evidence.write_text(json.dumps({
        "schema_version": 1,
        "board_family_observations": ["am3-bb"],
        "controller_observations": ["BBCtrl C78"],
        "soc_observations": ["AM335x"],
        "miner_model_observations": ["Antminer S19j Pro"],
        "hashboard_observations": [hashboard] * 3,
        "source_firmware_observations": ["Bitmain stock"],
    }), encoding="utf-8")
    pic = hashboard == "BHB42621"
    target = cpu_model.S19J_PRO_PIC.target if pic else reference.S19J_PRO_NOPIC_TARGET
    stock_path = tmp_path / "stock.bmu"
    card = tmp_path / "card.img.gz"
    key = tmp_path / "trusted.pem"
    profile_path = tmp_path / "profile.json"
    local_image = tmp_path / "verified.img"
    digest = "a" * 64
    receipt = {"source_bmu": {"sha256": "b" * 64}, "selected_inner_bmu": {"variant": "BBCtrl"},
               "selected_inner_bmu_and_component_signatures_verified": True}

    def verify_stock(selected, archive, action):
        assert (selected, archive, action) == (target, stock_path, "inspect")
        return {"receipt": receipt}

    def check_model(selected, image, profile_input, trusted_key, image_digest, *, stock_receipt, output=None):
        assert (selected, image, trusted_key, image_digest) == (target, card, key, digest)
        assert profile_input == (stock_path if pic else profile_path)
        assert stock_receipt is receipt
        assert output == (local_image if mode != "verify" else None)
        if mode == "readback_failed":
            output.write_bytes(b"published before readback failure")
            raise CopyError("model readback failed", {"output_created": True})
        if output is not None:
            output.write_bytes(b"verified image")
        return {"image_path": str(output or image), "image_sha256": digest,
                "proof_scope": "verified ordinary volatile model media", "model_only": True,
                "boot_or_install_authority": False, "full_output_readback": output is not None}

    def verify_reference(profile, *args, **kwargs):
        assert profile.hashboard == hashboard
        return check_model(profile.target, *args, **kwargs)

    async def refuse_raw_write(**_kwargs):
        pytest.fail("C78 development model reached the raw writer")

    monkeypatch.setattr(merged, "process_stock_boot_inputs", verify_stock)
    monkeypatch.setattr(cpu_model, "verify_local_model", check_model)
    monkeypatch.setattr(reference, "verify_local_model", verify_reference)
    app = App()
    screen = _make_wizard(repo_root=tmp_path, write_sdcard_hook=refuse_raw_write)
    finished = []
    async with app.run_test(size=(132, 36)) as pilot:
        await app.push_screen(screen, finished.append)
        await pilot.press("up", "up", "enter", "enter")
        await pilot.pause()
        assert isinstance(app.screen, ArgPromptModal) and screen.state.board_key == C78_STOCK_MODEL
        fields = {"native_image": card, "stock_bmu": stock_path, "stock_evidence": evidence,
                  "trusted_key": key, "raw_sha256": digest}
        if not pic:
            fields["profile_evidence"] = profile_path
            fields["model_output"] = local_image
        for name, value in fields.items():
            app.screen.query_one(f"#arg-{name}", Input).value = str(value)
        app.screen.query_one("#arg-prompt-submit", Button).press()
        await pilot.pause()
        assert not local_image.exists()
        await pilot.press("enter")
        await app.workers.wait_for_complete()
        assert screen.step_key == STEP_BUILD and "Write to SD" not in screen._render_stepper()
        result = screen.state.build_result
        if mode == "readback_failed":
            assert not result.ok and local_image.is_file()
            assert result.rows == [{"image_path": str(local_image), "output_created": True,
                                    "full_output_readback": False}]
            assert "output file exists" in screen._render_body()
            return
        assert result.ok and hashboard in screen._render_body()
        assert "Physical stock boot" in screen._render_body()
        assert local_image.exists() is (mode == "prepare")
        model = result.rows[0]
        assert model["stock_preflight"]["controller_evidence_sha256"] == hashlib.sha256(evidence.read_bytes()).hexdigest()
        assert model["report"]["boot_or_install_authority"] is False
        assert model["report"]["full_output_readback"] is (mode == "prepare")
        await pilot.press("enter")
        await pilot.pause()
        assert finished == [result]


def test_vnish_bootbin_board_locks_template(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    # Walk the cursor to the VNish-bootbin board.
    idx = next(
        i for i, b in enumerate(BOARDS)
        if b.key == "am3-bb-s19jpro-vnish-bootbin"
    )
    w._board_cursor = idx
    w.state.board_key = BOARDS[idx].key
    w._prime_template_for_board()
    assert w.state.template_key == "am3-bb-vnish-bootbin"
    board = BOARD_BY_KEY[w.state.board_key]
    assert board.template_locked is True


def test_board_selection_persists_through_steps(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    # Pick am3-bb-s19jpro.
    target_idx = next(
        i for i, b in enumerate(BOARDS) if b.key == "am3-bb-s19jpro"
    )
    while w._board_cursor != target_idx:
        w.action_select_next()
    assert w.state.board_key == "am3-bb-s19jpro"
    # Advance through to Payload.
    w.action_advance()  # board → template
    assert w.state.board_key == "am3-bb-s19jpro"
    w.action_advance()  # template → payload
    assert w.state.board_key == "am3-bb-s19jpro"
    # Backing out doesn't drop the board.
    w.action_back()
    w.action_back()
    assert w.state.board_key == "am3-bb-s19jpro"


def test_am3_bb_payload_defaults_pull_from_live_capture(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    # Pick the am3-bb-s19jpro board.
    target_idx = next(
        i for i, b in enumerate(BOARDS) if b.key == "am3-bb-s19jpro"
    )
    w._board_cursor = target_idx
    w.state.board_key = BOARDS[target_idx].key
    w._prime_payload_for_board()
    # Payload should reference the LIVE capture dir.
    pl = w.state.payload
    assert "uImage" in pl["uimage"]
    assert "devicetree.dtb" in pl["dtb"]
    assert "uramdisk.image.gz" in pl["initramfs"]
    assert "am3-bb-s19jpro-79-boot-artifacts-LIVE" in pl["uimage"]


def test_visible_templates_filtered_by_board(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    # am1-s9 should see zynq-generic + custom only.
    w.state.board_key = "am1-s9"
    assert set(w._visible_template_keys()) == {"zynq-generic", "custom"}
    # am3-bb-s19jpro sees default + vnish-bootbin + custom.
    w.state.board_key = "am3-bb-s19jpro"
    visible = set(w._visible_template_keys())
    assert "am3-bb-default" in visible
    assert "am3-bb-vnish-bootbin" in visible
    assert "custom" in visible


# ---------------------------------------------------------------------------
# Build command composition
# ---------------------------------------------------------------------------


def test_build_command_for_am3_bb_includes_payload_args(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w.state.board_key = "am3-bb-s19jpro"
    w.state.template_key = "am3-bb-default"
    w.state.payload = {
        "uimage": "/tmp/uImage",
        "dtb": "/tmp/devicetree.dtb",
        "initramfs": "/tmp/uramdisk.image.gz",
        "bootbin": "",
    }
    cmd = w._build_command()
    # Should reference the resolved script path + each payload override.
    assert "bash" == cmd[0]
    assert "build_am3_bb_sd_disk_image.sh" in cmd[1]
    assert "--uimage" in cmd
    assert "/tmp/uImage" in cmd
    assert "--dtb" in cmd
    assert "--initramfs" in cmd


def test_build_command_for_vnish_bootbin_adds_label_anthillos(
    tmp_path: Path,
) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w.state.board_key = "am3-bb-s19jpro-vnish-bootbin"
    w.state.template_key = "am3-bb-vnish-bootbin"
    w.state.payload = {
        "uimage": "/tmp/uImage",
        "dtb": "/tmp/devicetree.dtb",
        "initramfs": "/tmp/uramdisk.image.gz",
        "bootbin": "/tmp/boot.bin",
    }
    cmd = w._build_command()
    assert "build_am3_bb_sd_vnish_bootbin_image.sh" in cmd[1]
    # VNish-verbatim label.
    assert "--label" in cmd
    assert "ANTHILLOS" in cmd
    assert "--bootbin" in cmd
    assert "/tmp/boot.bin" in cmd


def test_build_plan_text_includes_estimated_size(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w.state.board_key = "am3-bb-s19jpro"
    w.state.template_key = "am3-bb-default"
    text = w._build_plan_text()
    assert "Command:" in text
    assert "Estimated .img size:" in text
    assert "build_am3_bb_sd_disk_image.sh" in text


# ---------------------------------------------------------------------------
# Build worker (subprocess hook injection)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_build_worker_calls_subprocess_with_resolved_script(
    tmp_path: Path,
) -> None:
    """The build step subprocess hook must be called with the script cmd."""
    captured: dict[str, Any] = {}

    async def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        captured["cmd"] = list(cmd)
        return 0, "build ok", ""

    w = SdCardWizard(repo_root=tmp_path, run_subprocess=fake_runner)
    w.state.board_key = "am3-bb-s19jpro"
    w.state.template_key = "am3-bb-default"
    w.state.payload = {
        "uimage": "/x/uImage",
        "dtb": "/x/devicetree.dtb",
        "initramfs": "/x/uramdisk.image.gz",
        "bootbin": "",
    }

    # Run the worker directly (bypassing Textual's @work decorator).
    await w._run_build.__wrapped__(w)  # type: ignore[attr-defined]

    assert "cmd" in captured
    assert captured["cmd"][0] == "bash"
    assert "build_am3_bb_sd_disk_image.sh" in captured["cmd"][1]
    assert w.state.build_result is not None
    assert w.state.build_result.ok is True
    assert w.state.build_result.proof_ladder_state == "local_artifact_only"


@pytest.mark.asyncio
async def test_build_worker_reports_failure_on_nonzero_rc(
    tmp_path: Path,
) -> None:
    async def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        return 1, "", "boom"

    w = SdCardWizard(repo_root=tmp_path, run_subprocess=fake_runner)
    w.state.board_key = "am3-bb-s19jpro"
    w.state.template_key = "am3-bb-default"
    await w._run_build.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state.build_result is not None
    assert w.state.build_result.ok is False
    assert w.state.build_result.proof_ladder_state == "failed"


# ---------------------------------------------------------------------------
# Write worker
# ---------------------------------------------------------------------------


class _FakeWriteResult:
    def __init__(
        self, *,
        success: bool = True,
        bytes_written: int = 1024 * 1024,
        sha256_match: Any = True,
        errors: list[str] | None = None,
    ) -> None:
        self.success = success
        self.bytes_written = bytes_written
        self.sha256_match = sha256_match
        self.errors = list(errors or [])


@pytest.mark.asyncio
@pytest.mark.parametrize("full_readback", [False, True])
async def test_write_worker_calls_write_sdcard_with_operator_args(
    tmp_path: Path, full_readback: bool,
) -> None:
    """Wizard's write step must call the Phase S1.3 writer with the
    operator-supplied device + verify/yes/platform args."""
    captured: dict[str, Any] = {}

    async def fake_write(**kwargs: Any) -> Any:
        captured.update(kwargs)
        result = _FakeWriteResult()
        if full_readback:
            result.sha256_readback = "a" * 64
            result.sha256_source = "a" * 64
            result.verification_scope = "full_image_sha256"
        return result

    w = SdCardWizard(repo_root=tmp_path, write_sdcard_hook=fake_write)
    w.state.output_img = str(tmp_path / "sd.img")
    w.state.write_skip = False
    w.state.write_device = r"\\.\PhysicalDrive5"
    w.state.write_verify = True
    w.state.write_yes = False

    await w._run_write.__wrapped__(w)  # type: ignore[attr-defined]

    assert captured.get("device") == r"\\.\PhysicalDrive5"
    assert str(captured.get("img_path")) == str(tmp_path / "sd.img")
    assert captured.get("verify") is True
    assert captured.get("yes") is False
    assert w.state.write_result is not None
    assert w.state.write_result.ok is True
    assert w.state.write_result.proof_scope == (
        "block_device_write_and_full_image_readback" if full_readback
        else "block_device_write_and_readback_sample"
    )


@pytest.mark.asyncio
async def test_write_worker_empty_device_bails(tmp_path: Path) -> None:
    """An empty device string must short-circuit before the writer call."""
    fake = AsyncMock()
    w = SdCardWizard(repo_root=tmp_path, write_sdcard_hook=fake)
    w.state.write_skip = False
    w.state.write_device = ""
    await w._run_write.__wrapped__(w)  # type: ignore[attr-defined]
    fake.assert_not_called()
    assert w.state.write_result is not None
    assert w.state.write_result.ok is False


@pytest.mark.asyncio
async def test_write_worker_surfaces_writer_failure(tmp_path: Path) -> None:
    async def fake_write(**kwargs: Any) -> Any:
        return _FakeWriteResult(
            success=False,
            sha256_match=None,
            errors=["refusing to write to OS disk"],
        )

    w = SdCardWizard(repo_root=tmp_path, write_sdcard_hook=fake_write)
    w.state.output_img = str(tmp_path / "sd.img")
    w.state.write_skip = False
    w.state.write_device = r"\\.\PhysicalDrive0"
    await w._run_write.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state.write_result is not None
    assert w.state.write_result.ok is False
    assert "refusing" in (w.state.write_result.error or "").lower()


# ---------------------------------------------------------------------------
# Sign step
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sign_step_is_skippable(tmp_path: Path) -> None:
    w = SdCardWizard(repo_root=tmp_path)
    # Walk to Sign step.
    w._step_idx = STEP_ORDER.index(STEP_SIGN)
    assert w.state.sign_skip is True
    # Skip + advance closes the wizard via _dismiss_final.
    # We can't actually call dismiss without a mounted app, but the
    # state-machine path proves the skip is honoured: action_advance
    # returns once on the sign step.
    # Check that _can_advance returns True for sign_skip=True.
    assert w._can_advance() is True


@pytest.mark.asyncio
async def test_sign_worker_calls_sign_script_when_present(
    tmp_path: Path,
) -> None:
    """Sign worker calls the sign_sd_image.sh script in the resolved repo."""
    # Create a fake repo layout with the sign script in place.
    scripts_dir = tmp_path / "projects" / "dcentos" / "scripts"
    scripts_dir.mkdir(parents=True)
    sign_script = scripts_dir / "sign_sd_image.sh"
    sign_script.write_text("#!/bin/sh\nexit 0\n")

    captured: dict[str, Any] = {}

    async def fake_runner(cmd: list[str]) -> tuple[int, str, str]:
        captured["cmd"] = list(cmd)
        return 0, "signed", ""

    w = SdCardWizard(repo_root=tmp_path, run_subprocess=fake_runner)
    w.state.output_img = str(tmp_path / "sd.img")
    w.state.sign_skip = False
    await w._run_sign.__wrapped__(w)  # type: ignore[attr-defined]
    assert "cmd" in captured
    assert "sign_sd_image.sh" in captured["cmd"][1]
    assert captured["cmd"][2] == str(tmp_path / "sd.img")
    assert w.state.sign_result is not None
    assert w.state.sign_result.ok is True


@pytest.mark.asyncio
async def test_sign_worker_handles_missing_script(tmp_path: Path) -> None:
    """If sign_sd_image.sh is missing, the sign step fails closed."""
    w = SdCardWizard(repo_root=tmp_path)
    w.state.output_img = str(tmp_path / "sd.img")
    w.state.sign_skip = False
    await w._run_sign.__wrapped__(w)  # type: ignore[attr-defined]
    assert w.state.sign_result is not None
    assert w.state.sign_result.ok is False
    assert "not found" in (w.state.sign_result.summary or "")


# ---------------------------------------------------------------------------
# Cancel + final result
# ---------------------------------------------------------------------------


def test_cancel_requires_double_press_past_build_step(tmp_path: Path) -> None:
    """Esc on Build (or later) must require a second press to cancel."""
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_BUILD)
    w.action_cancel()
    assert w.state.cancel_pending is True
    # No dismiss call yet — the wizard is still on screen waiting for
    # the second Esc.


def test_cancel_returns_none_when_no_step_completed(tmp_path: Path) -> None:
    """Final result is None unless a worker has populated it."""
    w = _make_wizard(repo_root=tmp_path)
    assert w.state.final_result is None


# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------


def test_registry_exposes_sdcard_wizard_tool() -> None:
    names = {t.name for t in list_tools()}
    assert "sdcard-wizard" in names


def test_sdcard_wizard_spec_category_is_firmware() -> None:
    spec = next(t for t in list_tools() if t.name == "sdcard-wizard")
    assert spec.category == "firmware"
    assert spec.risk == "destructive"
    assert spec.requires_target is False


@pytest.mark.asyncio
async def test_sdcard_wizard_run_tool_returns_marker_result() -> None:
    """The marker handler must point headless callers at the TUI."""
    result = await run_tool("sdcard-wizard", [], {})
    assert result.ok is True
    assert result.device_contact == "none"
    assert "ctrl+d" in result.summary.lower()


# ---------------------------------------------------------------------------
# All 8 existing sdcard ToolSpecs are still registered (no regression)
# ---------------------------------------------------------------------------


def test_existing_sdcard_subcommands_still_registered() -> None:
    """The wizard is additive — every existing sdcard subcommand stays."""
    names = {t.name for t in list_tools()}
    for required in (
        "sdcard-build",
        "sdcard-validate",
        "sdcard-guide",
    ):
        assert required in names, f"missing existing tool: {required}"


# ---------------------------------------------------------------------------
# Body renderers
# ---------------------------------------------------------------------------


def test_render_board_step_shows_all_four_boards(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    body = w._render_body()
    assert "am1-s9" in body
    assert "am2-s19jpro" in body
    assert "am3-bb-s19jpro" in body
    assert "VNish boot.bin" in body


def test_render_template_step_locked_message_for_vnish_board(
    tmp_path: Path,
) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w.state.board_key = "am3-bb-s19jpro-vnish-bootbin"
    w._step_idx = STEP_ORDER.index(STEP_TEMPLATE)
    body = w._render_body()
    assert "auto-locked" in body.lower()


def test_render_payload_step_includes_bootbin_only_for_vnish(
    tmp_path: Path,
) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_PAYLOAD)
    # Default am3-bb board should NOT show the boot.bin line.
    w.state.board_key = "am3-bb-s19jpro"
    body = w._render_body()
    assert "VNish only" not in body
    # VNish board SHOULD show the boot.bin line.
    w.state.board_key = "am3-bb-s19jpro-vnish-bootbin"
    body2 = w._render_body()
    assert "VNish only" in body2


def test_render_write_step_mentions_safety_gates(tmp_path: Path) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_WRITE)
    w._write_cursor = 1  # "Write to device"
    body = w._render_body()
    assert "OS-disk" in body
    assert "256 GB" in body


# ---------------------------------------------------------------------------
# H1 canonicalisation — destructive steps push ProofLadderConfirm
# ---------------------------------------------------------------------------


def test_authorise_opens_confirm_for_build_step(tmp_path: Path) -> None:
    """Y on the Build step opens the canonical ProofLadderConfirm modal
    (H1) instead of inline-flipping build_authorised + running @work."""
    w = _make_wizard(repo_root=tmp_path)
    w.state.board_key = "am3-bb-s19jpro"
    w.state.template_key = "am3-bb-default"
    w._step_idx = STEP_ORDER.index(STEP_BUILD)
    w._open_confirm_for_step = MagicMock()  # type: ignore[method-assign]
    w._run_build = MagicMock()  # type: ignore[method-assign]
    w.action_authorise()
    w._open_confirm_for_step.assert_called_once_with(STEP_BUILD)
    # The keypress itself must NOT run the worker — only the modal
    # callback does.
    assert not w._run_build.called
    assert w.state.build_authorised is False


def test_build_worker_runs_only_on_positive_modal_dismiss(
    tmp_path: Path,
) -> None:
    """The build @work runner fires only when ProofLadderConfirm
    returns a non-None result. A None dismiss (cancel) is a no-op."""
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_BUILD)
    w._run_build = MagicMock()  # type: ignore[method-assign]

    # Cancelled modal → no worker.
    w._after_step_confirm(STEP_BUILD, None)
    assert not w._run_build.called
    assert w.state.build_authorised is False

    # Authorised modal → worker runs once.
    from dcent_toolbox.tui.tools import ToolResult

    w._after_step_confirm(
        STEP_BUILD,
        ToolResult(
            ok=True,
            proof_ladder_state="local_artifact_only",
            proof_scope="local_artifact_only",
            summary="ok",
            targets=[],
        ),
    )
    assert w.state.build_authorised is True
    w._run_build.assert_called_once_with()


def test_write_worker_runs_only_on_positive_modal_dismiss(
    tmp_path: Path,
) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_WRITE)
    w.state.write_skip = False
    w.state.write_device = r"\\.\PhysicalDrive5"
    w._run_write = MagicMock()  # type: ignore[method-assign]
    w._after_step_confirm(STEP_WRITE, None)
    assert not w._run_write.called

    from dcent_toolbox.tui.tools import ToolResult

    w._after_step_confirm(
        STEP_WRITE,
        ToolResult(
            ok=True,
            proof_ladder_state="completed",
            proof_scope="block_device_write_and_readback_sample",
            summary="ok",
            targets=[],
        ),
    )
    assert w.state.write_authorised is True
    w._run_write.assert_called_once_with()


def test_skipped_write_step_does_not_open_confirm(tmp_path: Path) -> None:
    """When Write is set to skip, Y must NOT open a destructive confirm."""
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_WRITE)
    w.state.write_skip = True
    w._open_confirm_for_step = MagicMock()  # type: ignore[method-assign]
    w.action_authorise()
    assert not w._open_confirm_for_step.called


# ---------------------------------------------------------------------------
# lab unit evidence-gap gate (ADDED — was missing from this wizard entirely)
# ---------------------------------------------------------------------------


def test_evidence_gap_targets_constant_contains_78() -> None:
    assert "203.0.113.78" in EVIDENCE_GAP_TARGETS


def test_dot78_write_device_requires_double_y_before_confirm(
    tmp_path: Path,
) -> None:
    """If the write device resolves to the lab unit evidence-gap host, the
    canonical confirm must NOT open until a second explicit Y. The
    protection must fire and must not be bypassable."""
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_WRITE)
    w.state.write_skip = False
    w.state.write_device = "203.0.113.78"
    assert w.has_evidence_gap_target is True
    w._open_confirm_for_step = MagicMock()  # type: ignore[method-assign]

    # First Y — gate fires, confirm NOT opened.
    w.action_authorise()
    assert not w._open_confirm_for_step.called
    assert w.state.double_y_count == 1

    # Second Y — gate satisfied, confirm opens.
    w.action_authorise()
    w._open_confirm_for_step.assert_called_once_with(STEP_WRITE)


def test_non_dot78_write_device_opens_confirm_on_first_y(
    tmp_path: Path,
) -> None:
    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_WRITE)
    w.state.write_skip = False
    w.state.write_device = r"\\.\PhysicalDrive5"
    assert w.has_evidence_gap_target is False
    w._open_confirm_for_step = MagicMock()  # type: ignore[method-assign]
    w.action_authorise()
    w._open_confirm_for_step.assert_called_once_with(STEP_WRITE)


def test_back_resets_dot78_double_y_counter(tmp_path: Path) -> None:
    """Navigating Back must reset the lab unit double-Y counter so a partial
    count cannot be accumulated across steps to bypass the gate."""
    w = _make_wizard(repo_root=tmp_path)
    # Get onto a step we can back out of, with a primed counter.
    w.action_select_next()  # pick a board so we can advance
    w.action_advance()      # board → template
    w.state.double_y_count = 1
    w.action_back()         # template → board
    assert w.state.double_y_count == 0


def test_open_confirm_surfaces_dot78_as_modal_target(tmp_path: Path) -> None:
    """The synthesised Write spec must pass the lab unit device through as the
    ProofLadderConfirm target so the modal's own evidence-gap warning
    line fires too (defence in depth)."""
    captured: dict[str, object] = {}

    class _FakeConfirm:
        def __init__(self, spec, targets, args):
            captured["targets"] = list(targets)
            captured["risk"] = spec.risk

    w = _make_wizard(repo_root=tmp_path)
    w._step_idx = STEP_ORDER.index(STEP_WRITE)
    w.state.write_skip = False
    w.state.write_device = "203.0.113.78"
    # _FakeConfirm captures spec/targets at construction (before
    # push_screen). push_screen has no App in this harness — the
    # wizard's try/except swallows that, which is the documented
    # no-app fallback. We only assert on the construction capture.
    import dcent_toolbox.tui.widgets.confirm as confirm_mod
    monkey = confirm_mod.ProofLadderConfirm
    confirm_mod.ProofLadderConfirm = _FakeConfirm  # type: ignore[assignment]
    try:
        w._open_confirm_for_step(STEP_WRITE)
    finally:
        confirm_mod.ProofLadderConfirm = monkey  # type: ignore[assignment]
    assert captured.get("targets") == ["203.0.113.78"]
    assert captured.get("risk") == "destructive"
