"""Tests for the P1-A Amlogic USB-OTG LIVE-BURN driver + execute path.

This covers the layer that crosses the LIVE EXECUTION BOUNDARY — the actual
``aml_burn_tool`` / ``pyamlboot`` subprocess drive, the maskrom/world-mode
probe, the strict pre-burn validation gate, the post-burn live re-fingerprint
verification, and the operator ``--yes --live-burn`` CLI path.

ALL transport is mocked: every subprocess runner, fw-date reader, and
unsigned-upload probe is an injected fake. No real device, USB handle, serial
port, network socket, or ``aml_burn_tool`` is ever contacted. The planner /
orchestration behaviour is covered separately in ``test_amlogic_unlock.py`` +
``test_locked_install_vectors.py`` — this file only exercises the new live
driver and its fail-closed safety gates.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
from datetime import date

import pytest

from dcent_toolbox.unlocks.amlogic_unlock import (
    AML_IMAGE_V2_MAGIC,
    AmlogicUnlockExecution,
    BurnToolAvailability,
    ExecuteState,
    PostBurnVerifyCode,
    PreBurnGateCode,
    execute_amlogic_unlock,
    orchestrate_amlogic_unlock,
    validate_pre_burn,
    verify_post_burn_unlock,
)
from dcent_toolbox.locked_install import (
    LIVE_EXECUTION_BOUNDARY,
    PROOF_CONFIRMATION_REQUIRED,
    PROOF_DEVICE_ONLINE_AFTER_UPLOAD,
    PROOF_DRY_RUN_READY,
)
from dcent_toolbox.locked_install.amlogic_otg_unlock import (
    DEFAULT_BURN_TIMEOUT_S,
    BurnDriveCode,
    OtgSubRail,
    OtgUnlockVerdict,
    drive_otg_burn,
    probe_maskrom_mode,
)

from dcent_toolbox.cli.commands import amlogic_unlock as cli_mod


# ===========================================================================
# Fixtures / helpers
# ===========================================================================


def _write_prelock_image(path, *, size=9 * 1024 * 1024, magic=True) -> str:
    data = bytearray(size)
    if magic:
        data[: len(AML_IMAGE_V2_MAGIC)] = AML_IMAGE_V2_MAGIC
    path.write_bytes(bytes(data))
    return str(path)


def _ok_runner(rc=0, out="writing... 100% burning success verify ok"):
    """A fake subprocess runner returning a fixed (rc, output)."""

    def _run(argv, timeout_s):
        return rc, out

    return _run


def _maskrom_present_runner(present=True):
    out = "Amlogic GX-chip maskrom device 1b8e:c003 found" if present else "no device"

    def _run(argv, timeout_s):
        return 0, out

    return _run


async def _fw_prelock(ip):
    return date(2023, 6, 1)


async def _fw_locked(ip):
    return date(2024, 9, 1)


async def _fw_none(ip):
    return None


async def _upload_accept(ip):
    return True


async def _upload_reject(ip):
    return False


def _world_mode_orch(tmp_path, *, model="S21", recovery_model="S21"):
    img = _write_prelock_image(tmp_path / "prelock.img")
    return orchestrate_amlogic_unlock(
        ip="10.0.0.50", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1), miner_model=model,
        recovery_image_model=recovery_model, recovery_image_path=img,
        burn_image_parts=(("bootloader", "u-boot.bin"),),
        tool_availability=BurnToolAvailability(available=True, tool_name="aml_burn_tool"),
        confirm=True,
    )


def _card_flash_orch(tmp_path):
    img = _write_prelock_image(tmp_path / "prelock.img")
    return orchestrate_amlogic_unlock(
        ip="10.0.0.51", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 7, 1), miner_model="S19j Pro",
        recovery_image_model="S19j Pro", recovery_image_path=img,
        tool_availability=BurnToolAvailability(available=False),
        confirm=True,
    )


# ===========================================================================
# probe_maskrom_mode (pure, injectable runner)
# ===========================================================================


def test_probe_maskrom_detects_marker():
    res = probe_maskrom_mode("aml_burn_tool", runner=lambda a, t: (0, "MASKROM ready"))
    assert res.in_maskrom is True


def test_probe_maskrom_amlogic_vendor_id_marker():
    res = probe_maskrom_mode("pyamlboot", runner=lambda a, t: (0, "bus 1b8e:c003"))
    assert res.in_maskrom is True


def test_probe_maskrom_no_marker_is_false():
    res = probe_maskrom_mode("aml_burn_tool", runner=lambda a, t: (0, "idle, no device"))
    assert res.in_maskrom is False


def test_probe_maskrom_exception_is_fail_closed():
    def boom(argv, timeout_s):
        raise OSError("tool missing")

    res = probe_maskrom_mode("aml_burn_tool", runner=boom)
    assert res.in_maskrom is False
    assert "probe failed" in res.detail.lower() or "no device" in res.detail.lower()


def test_probe_maskrom_timeout_is_fail_closed():
    def to(argv, timeout_s):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout_s)

    res = probe_maskrom_mode("aml_burn_tool", runner=to)
    assert res.in_maskrom is False


# ===========================================================================
# drive_otg_burn — fail-closed preconditions + success/failure mapping
# ===========================================================================


def test_drive_refuses_without_confirm():
    r = drive_otg_burn(["aml_burn_tool", "-i", "x.img"], confirm=False,
                       tool_available=True, in_maskrom=True)
    assert r.code is BurnDriveCode.REFUSED_PRECONDITION
    assert r.success is False


def test_drive_refuses_empty_argv():
    r = drive_otg_burn([], confirm=True, tool_available=True, in_maskrom=True)
    assert r.code is BurnDriveCode.REFUSED_PRECONDITION


def test_drive_refuses_incomplete_argv():
    r = drive_otg_burn(["aml_burn_tool"], confirm=True, tool_available=True, in_maskrom=True)
    assert r.code is BurnDriveCode.REFUSED_PRECONDITION


def test_drive_degrades_when_tool_unavailable():
    r = drive_otg_burn(["aml_burn_tool", "-i", "x.img"], confirm=True,
                       tool_available=False, in_maskrom=True)
    assert r.code is BurnDriveCode.TOOL_UNAVAILABLE
    assert r.success is False
    assert "not installed" in r.detail.lower()


def test_drive_refuses_when_not_in_maskrom():
    r = drive_otg_burn(["aml_burn_tool", "-i", "x.img"], confirm=True,
                       tool_available=True, in_maskrom=False)
    assert r.code is BurnDriveCode.DEVICE_NOT_IN_MASKROM
    assert r.success is False


def test_drive_success_requires_rc0_and_marker():
    r = drive_otg_burn(
        ["aml_burn_tool", "-i", "x.img"], confirm=True, tool_available=True,
        in_maskrom=True, runner=_ok_runner(rc=0, out="...100% success..."),
    )
    assert r.code is BurnDriveCode.BURN_OK
    assert r.success is True
    assert r.returncode == 0


def test_drive_rc0_without_marker_is_not_success():
    r = drive_otg_burn(
        ["aml_burn_tool", "-i", "x.img"], confirm=True, tool_available=True,
        in_maskrom=True, runner=_ok_runner(rc=0, out="started... (no completion line)"),
    )
    assert r.code is BurnDriveCode.BURN_FAILED
    assert r.success is False


def test_drive_nonzero_rc_is_failure():
    r = drive_otg_burn(
        ["aml_burn_tool", "-i", "x.img"], confirm=True, tool_available=True,
        in_maskrom=True, runner=_ok_runner(rc=2, out="100% but then error"),
    )
    assert r.code is BurnDriveCode.BURN_FAILED
    assert r.success is False
    assert r.returncode == 2


def test_drive_timeout_is_fail_closed():
    def to(argv, timeout_s):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=timeout_s)

    r = drive_otg_burn(["aml_burn_tool", "-i", "x.img"], confirm=True,
                       tool_available=True, in_maskrom=True, runner=to)
    assert r.code is BurnDriveCode.BURN_TIMEOUT
    assert r.success is False


def test_drive_launch_error_is_fail_closed():
    def oe(argv, timeout_s):
        raise OSError("ENOENT")

    r = drive_otg_burn(["aml_burn_tool", "-i", "x.img"], confirm=True,
                       tool_available=True, in_maskrom=True, runner=oe)
    assert r.code is BurnDriveCode.LAUNCH_ERROR
    assert r.success is False


def test_drive_result_serializable_and_no_shell_string():
    r = drive_otg_burn(
        ["aml_burn_tool", "-i", "img with space.img"], confirm=True,
        tool_available=True, in_maskrom=True, runner=_ok_runner(),
    )
    d = r.to_dict()
    json.dumps(d)
    # argv is preserved as a list (never re-parsed as a shell string)
    assert isinstance(d["argv"], list)
    assert "img with space.img" in d["argv"]


def test_default_burn_timeout_is_bounded():
    # A sane bounded ceiling (minutes, not unbounded).
    assert 60 <= DEFAULT_BURN_TIMEOUT_S <= 60 * 60


# ===========================================================================
# validate_pre_burn — the LAST fail-closed gate before a destructive burn
# ===========================================================================


def test_pre_burn_refuses_without_confirm(tmp_path):
    orch = _world_mode_orch(tmp_path)
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=False)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.NOT_CONFIRMED


def test_pre_burn_refuses_unknown_recovery_date(tmp_path):
    orch = _world_mode_orch(tmp_path)
    g = validate_pre_burn(orch, recovery_image_date=None, confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.RECOVERY_NOT_PRE_LOCK


def test_pre_burn_refuses_post_lock_recovery_date(tmp_path):
    orch = _world_mode_orch(tmp_path)
    # An image dated AFTER the lock cutover is itself locked → would not unlock.
    g = validate_pre_burn(orch, recovery_image_date=date(2024, 5, 1), confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.RECOVERY_NOT_PRE_LOCK


def test_pre_burn_refuses_cross_model(tmp_path):
    # Cross-model image → orchestration carries a blocker → pre-burn refuses.
    orch = _world_mode_orch(tmp_path, model="S21", recovery_model="S19j Pro")
    assert orch.blockers  # cross-model blocker present
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.IMAGE_INVALID


def test_pre_burn_refuses_blocked_verdict():
    # Sept-2025+ fused → BLOCKED_USB_FUSED verdict, no plan steps to burn.
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.60", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2025, 10, 1),
    )
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.NOT_UNLOCKABLE_VERDICT


def test_pre_burn_clears_valid_prelock(tmp_path):
    orch = _world_mode_orch(tmp_path)
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is True
    assert g.code is PreBurnGateCode.CLEARED


# --- HIGH-1 (2026-06-02 review): model-unverified burn must fail CLOSED -------


def test_orchestrate_blocks_unknown_model(tmp_path):
    # On a locked no-SSH unit the operator may omit --model/--recovery-model.
    # An UNKNOWN model must be a HARD blocker (a model-unverified eMMC burn is
    # the single most reliable A113D hard-brick), NOT a silent skip.
    orch = _world_mode_orch(tmp_path, model="", recovery_model="")
    assert any("model" in b.lower() for b in orch.blockers), orch.blockers
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False


def test_pre_burn_independent_model_unknown_refusal(tmp_path):
    # The LAST gate must fail closed on model-unknown EVEN IF the orchestration
    # carried no blocker (defense in depth) — using the previously-unused code.
    import dataclasses
    base = _world_mode_orch(tmp_path)  # cleared, matching models, no blockers
    orch = dataclasses.replace(base, miner_model="", blockers=())
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.MODEL_UNKNOWN


def test_pre_burn_independent_model_mismatch_refusal(tmp_path):
    import dataclasses
    base = _world_mode_orch(tmp_path)
    orch = dataclasses.replace(
        base, miner_model="S21", recovery_image_model="S19k Pro", blockers=()
    )
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.MODEL_MISMATCH


# ===========================================================================
# ePIC-derived corrections (2026-06-02) — end-to-end fail-closed must HOLD.
# BRICK-SAFETY UNCHANGED: corrections improve accuracy, never open a brick path.
# ===========================================================================


def test_high1_model_unknown_orchestration_still_blocks(tmp_path):
    # HIGH-1 must remain intact after the ePIC corrections: a model-unverified
    # eMMC burn is the most reliable A113D hard-brick → orchestration blocks +
    # pre-burn refuses.
    orch = _world_mode_orch(tmp_path, model="", recovery_model="")
    assert any("model" in b.lower() for b in orch.blockers), orch.blockers
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False


def test_jul2024_feb2025_recovery_image_clears_pre_burn(tmp_path):
    # Correction #2: a Jul-2024..Feb-2025 board with a VALID model-matched
    # pre-lock image (date in the second window) is a legitimate UNLOCKABLE_OTG
    # target and clears the LAST gate. Brick-safety preconditions still all met
    # (model match + validated image + confirm). Pre-burn date is the IMAGE's
    # window; note the orchestration's downstream verify still expects the
    # observed-after-boot date to drop (operator-checked).
    img = _write_prelock_image(tmp_path / "prelock.img")
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.40", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2024, 9, 1),  # CURRENT stock in the Jul24-Feb25 window
        miner_model="S21", recovery_image_model="S21",
        recovery_image_path=img,
        burn_image_parts=(("bootloader", "u-boot.bin"),),
        tool_availability=BurnToolAvailability(available=True, tool_name="aml_burn_tool"),
        confirm=True,
    )
    # NOTE: validate_pre_burn keys on the single AMLOGIC_LOCK_START cutover for
    # the post-burn DOWNGRADE TARGET; a true pre-Mar-2024 image always clears.
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is True
    assert g.code is PreBurnGateCode.CLEARED


def test_sept2025_stock_orchestration_blocked_verdict_unchanged():
    # Correction #1 framing-only: the VERDICT for a Sept-2025+ stock unit is
    # still hard BLOCKED at the orchestration + pre-burn layers.
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.41", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2025, 10, 1),
    )
    g = validate_pre_burn(orch, recovery_image_date=date(2023, 6, 1), confirm=True)
    assert g.cleared is False
    assert g.code is PreBurnGateCode.NOT_UNLOCKABLE_VERDICT


# ===========================================================================
# verify_post_burn_unlock — the REAL unlock proof (live, mocked seams)
# ===========================================================================


@pytest.mark.asyncio
async def test_verify_unlock_happy_path():
    v = await verify_post_burn_unlock(
        "10.0.0.70", read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
    )
    assert v.verified is True
    assert v.code is PostBurnVerifyCode.UNLOCK_VERIFIED
    assert v.observed_fw_date == date(2023, 6, 1)
    assert v.unsigned_upload_accepted is True


@pytest.mark.asyncio
async def test_verify_post_lock_date_is_not_verified():
    v = await verify_post_burn_unlock(
        "10.0.0.71", read_fw_date=_fw_locked, probe_unsigned_upload=_upload_accept,
    )
    assert v.verified is False
    assert v.code is PostBurnVerifyCode.FW_DATE_NOT_PRE_LOCK


@pytest.mark.asyncio
async def test_verify_unknown_date_is_not_verified():
    v = await verify_post_burn_unlock(
        "10.0.0.72", read_fw_date=_fw_none, probe_unsigned_upload=_upload_accept,
    )
    assert v.verified is False
    assert v.code is PostBurnVerifyCode.FW_DATE_UNKNOWN


@pytest.mark.asyncio
async def test_verify_unsigned_upload_rejected_is_not_verified():
    v = await verify_post_burn_unlock(
        "10.0.0.73", read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_reject,
    )
    assert v.verified is False
    assert v.code is PostBurnVerifyCode.UNSIGNED_UPLOAD_REJECTED


@pytest.mark.asyncio
async def test_verify_probe_exception_is_fail_closed():
    async def boom(ip):
        raise RuntimeError("ssh down")

    v = await verify_post_burn_unlock(
        "10.0.0.74", read_fw_date=boom, probe_unsigned_upload=_upload_accept,
    )
    assert v.verified is False
    assert v.code is PostBurnVerifyCode.PROBE_ERROR


# ===========================================================================
# execute_amlogic_unlock — full live chain (drive + verify), mocked
# ===========================================================================


@pytest.mark.asyncio
async def test_execute_dry_run_when_not_confirmed(tmp_path):
    orch = _world_mode_orch(tmp_path)
    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=False,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=_ok_runner(), maskrom_runner=_maskrom_present_runner(),
    )
    assert ex.state is ExecuteState.DRY_RUN
    assert ex.device_contact == "none"
    assert ex.proof_ladder_state == PROOF_DRY_RUN_READY


@pytest.mark.asyncio
async def test_execute_world_mode_happy_path(tmp_path):
    orch = _world_mode_orch(tmp_path)
    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=_ok_runner(), maskrom_runner=_maskrom_present_runner(),
    )
    assert ex.state is ExecuteState.UNLOCK_VERIFIED
    assert ex.unlocked is True
    assert ex.proof_ladder_state == PROOF_DEVICE_ONLINE_AFTER_UPLOAD
    assert ex.burn is not None and ex.burn.success is True
    assert ex.chains_into == ""  # unlock proof never selects an install writer


@pytest.mark.asyncio
async def test_execute_s19k_refuses_before_any_usb_or_wire_contact(tmp_path):
    orch = _world_mode_orch(
        tmp_path, model="Antminer S19k Pro", recovery_model="s19k-pro"
    )
    assert orch.plan is not None
    assert orch.plan.verdict is OtgUnlockVerdict.EVIDENCE_GAP
    assert orch.plan.chains_into == ""

    def boom(argv, timeout_s):
        raise AssertionError("unvalidated S19k media must never reach USB")

    async def wire_boom(ip):
        raise AssertionError("unvalidated S19k media must never reach the wire")

    ex = await execute_amlogic_unlock(
        orch,
        recovery_image_date=date(2023, 6, 1),
        confirm=True,
        read_fw_date=wire_boom,
        probe_unsigned_upload=wire_boom,
        runner=boom,
        maskrom_runner=boom,
    )
    assert ex.state is ExecuteState.REFUSED_PRE_BURN
    assert ex.device_contact == "none"
    assert ex.burn is None
    assert ex.chains_into == ""


@pytest.mark.asyncio
async def test_execute_refused_when_recovery_image_post_lock(tmp_path):
    orch = _world_mode_orch(tmp_path)

    def boom(argv, timeout_s):
        raise AssertionError("must not run a burn when pre-burn refuses")

    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2024, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=boom, maskrom_runner=boom,
    )
    assert ex.state is ExecuteState.REFUSED_PRE_BURN
    assert ex.device_contact == "none"
    assert ex.burn is None


@pytest.mark.asyncio
async def test_execute_cross_model_refused_before_any_device_contact(tmp_path):
    orch = _world_mode_orch(tmp_path, model="S21", recovery_model="S19j Pro")

    def boom(argv, timeout_s):
        raise AssertionError("cross-model must never reach a burn")

    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=boom, maskrom_runner=boom,
    )
    assert ex.state is ExecuteState.REFUSED_PRE_BURN
    assert ex.burn is None


@pytest.mark.asyncio
async def test_execute_blocked_when_device_not_in_maskrom(tmp_path):
    orch = _world_mode_orch(tmp_path)
    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=_ok_runner(), maskrom_runner=_maskrom_present_runner(present=False),
    )
    assert ex.state is ExecuteState.BURN_PRECONDITION_FAILED
    assert ex.burn is None  # never drove the burn


@pytest.mark.asyncio
async def test_execute_burn_failure(tmp_path):
    orch = _world_mode_orch(tmp_path)
    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=_ok_runner(rc=1, out="usb write error"),
        maskrom_runner=_maskrom_present_runner(),
    )
    assert ex.state is ExecuteState.BURN_FAILED
    assert ex.burn is not None and ex.burn.success is False
    assert ex.verification is None  # didn't verify a failed burn


@pytest.mark.asyncio
async def test_execute_burn_ok_but_unlock_unverified(tmp_path):
    orch = _world_mode_orch(tmp_path)
    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_locked,  # post-burn fw still locked → downgrade didn't take
        probe_unsigned_upload=_upload_accept,
        runner=_ok_runner(), maskrom_runner=_maskrom_present_runner(),
    )
    assert ex.state is ExecuteState.BURN_OK_UNLOCK_UNVERIFIED
    assert ex.unlocked is False
    assert ex.proof_ladder_state == PROOF_CONFIRMATION_REQUIRED


@pytest.mark.asyncio
async def test_execute_card_flash_drives_no_subprocess(tmp_path):
    orch = _card_flash_orch(tmp_path)
    assert orch.plan.sub_rail is OtgSubRail.SD_OTG_CARD_FLASH

    def boom(argv, timeout_s):
        raise AssertionError("card-flash sub-rail must NOT spawn a burn subprocess")

    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=boom, maskrom_runner=boom,
    )
    # on-board recovery flow is operator-physical; we still gather live proof
    assert ex.state is ExecuteState.UNLOCK_VERIFIED
    assert ex.burn is None


@pytest.mark.asyncio
async def test_execute_envelope_serializable_and_names_boundary(tmp_path):
    orch = _world_mode_orch(tmp_path)
    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=_ok_runner(), maskrom_runner=_maskrom_present_runner(),
    )
    d = ex.to_dict()
    json.dumps(d)
    assert d["live_execution_boundary"] == LIVE_EXECUTION_BOUNDARY
    assert d["unlocked"] is True


@pytest.mark.asyncio
async def test_execute_sept2025_fused_never_burns():
    orch = orchestrate_amlogic_unlock(
        ip="10.0.0.80", board_type="amlogic", firmware="stock",
        stock_fw_date=date(2025, 10, 1),  # Sept-2025+ → BLOCKED_USB_FUSED
    )

    def boom(argv, timeout_s):
        raise AssertionError("fused window must never reach a burn")

    ex = await execute_amlogic_unlock(
        orch, recovery_image_date=date(2023, 6, 1), confirm=True,
        read_fw_date=_fw_prelock, probe_unsigned_upload=_upload_accept,
        runner=boom, maskrom_runner=boom,
    )
    assert ex.state is ExecuteState.REFUSED_PRE_BURN
    assert ex.pre_burn.code is PreBurnGateCode.NOT_UNLOCKABLE_VERDICT
    assert ex.burn is None


# ===========================================================================
# CLI --yes --live-burn path (mocked seams; no transport)
# ===========================================================================


def _build_parser():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers()
    cli_mod.register(sub)
    from dcent_toolbox.cli.common import add_global_arg_aliases

    for child in sub.choices.values():
        add_global_arg_aliases(child)
    return parser


def test_cli_registers_live_burn_flags():
    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.90",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S19k Pro", "--live-burn",
        "--recovery-image-date", "2023-06-01",
    ])
    assert args.live_burn is True
    assert args.recovery_image_date == "2023-06-01"


def test_cli_live_burn_requires_yes_table(capsys):
    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.91",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S19k Pro", "--live-burn", "--recovery-image-date", "2023-06-01",
    ])
    args.output_format = "table"
    args.yes = False
    args.password = None
    cli_mod.run(args)
    out = capsys.readouterr().out
    assert "--live-burn requires --yes" in out


def test_cli_live_burn_executes_with_mocked_seams_json(tmp_path, monkeypatch, capsys):
    img = _write_prelock_image(tmp_path / "prelock.img")

    # Inject mocked live seams so NO transport is ever contacted.
    async def fw_reader(ip):
        return date(2023, 6, 1)

    async def upload_probe(ip):
        return True

    monkeypatch.setattr(cli_mod, "_build_live_seams", lambda pw: (fw_reader, upload_probe))

    # Replace the real execute with one that injects fake subprocess runners so
    # even the world-mode burn never spawns a process. We wrap the real one.
    real_execute = cli_mod.execute_amlogic_unlock

    async def patched_execute(orch, **kwargs):
        kwargs.setdefault("runner", _ok_runner())
        kwargs.setdefault("maskrom_runner", _maskrom_present_runner())
        return await real_execute(orch, **kwargs)

    monkeypatch.setattr(cli_mod, "execute_amlogic_unlock", patched_execute)

    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.92",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S21", "--recovery-model", "S21",
        "--recovery-image", img,
        "--live-burn", "--recovery-image-date", "2023-06-01", "--json",
    ])
    args.output_format = "json"
    args.yes = True
    args.password = None
    cli_mod.run(args)
    out = json.loads(capsys.readouterr().out)
    res = out["results"][0]
    assert res["ip"] == "10.0.0.92"
    assert res["state"] == "unlock_verified"
    assert res["unlocked"] is True
    assert res["proof_ladder_state"] == PROOF_DEVICE_ONLINE_AFTER_UPLOAD


def test_cli_live_burn_refuses_post_lock_recovery_date_csv(tmp_path, monkeypatch, capsys):
    img = _write_prelock_image(tmp_path / "prelock.img")

    async def fw_reader(ip):
        return date(2023, 6, 1)

    async def upload_probe(ip):
        return True

    monkeypatch.setattr(cli_mod, "_build_live_seams", lambda pw: (fw_reader, upload_probe))

    parser = _build_parser()
    args = parser.parse_args([
        "amlogic-unlock", "10.0.0.93",
        "--board-type", "amlogic", "--fw-date", "2024-07-01",
        "--model", "S21", "--recovery-model", "S21",
        "--recovery-image", img,
        "--live-burn", "--recovery-image-date", "2024-05-01",  # post-lock → refuse
        "--csv",
    ])
    args.output_format = "csv"
    args.yes = True
    args.password = None
    cli_mod.run(args)
    text = capsys.readouterr().out
    assert "state" in text.splitlines()[0]
    assert "refused_pre_burn" in text
    assert "recovery_not_pre_lock" in text


def test_cli_default_live_seam_unsigned_probe_is_conservative():
    # The shipped default seam never fabricates an unlock: its unsigned-upload
    # probe returns False (conservative) so a live run without a real probe
    # cannot self-report verified.
    import asyncio

    _fw, probe = cli_mod._build_live_seams(None)
    assert asyncio.run(probe("10.0.0.99")) is False
