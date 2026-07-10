"""Tests for VNish revert-to-stock orchestration (RE'd mechanism).

All offline — no network, no SSH, no real hardware. The execute path is
exercised via injected fakes (`_remove_fn` / `_ssh_fn` / `_verify_fn`).

Covers the RE conclusion (see exploits/vnish_api_install.py module header):
  * POST /api/v1/firmware/remove (dashd firmwareRemove) is the network revert,
    which shells out to the on-miner /usr/sbin/remove_firmware helper.
  * It is a PARTIAL bootloader-only restore => brick-prone => fail-closed
    unless SD recovery staged + explicitly confirmed.
  * Proof-ladder vocabulary is honoured end to end; a timeout is never success.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.exploits import vnish_api_install as v


# ----------------------------------------------------------------------
# RE constants / documentation
# ----------------------------------------------------------------------


def test_remove_firmware_script_is_partial_bootloader_only():
    """The verbatim on-miner script touches MLO + u-boot only, never kernel."""
    s = v.VNISH_REMOVE_FIRMWARE_SCRIPT
    assert "/dev/mtd0" in s and "MLO" in s          # bootloader stage 0
    assert "/dev/mtd4" in s and "u-boot.img" in s    # bootloader stage 1
    assert "rm -rf /mnt/nvdata/anthillos" in s       # overlay wipe
    assert "reboot" in s
    # PROOF it does NOT restore the stock kernel/ramdisk (the brick-loop cause):
    assert "mtd7" not in s and "mtd8" not in s
    assert "uImage" not in s and "uramdisk" not in s


# ----------------------------------------------------------------------
# Planner (local-only, no contact)
# ----------------------------------------------------------------------


def test_plan_rest_shape_and_no_contact():
    plan = v.plan_vnish_revert_to_stock("10.0.0.5", transport="rest")
    assert plan["transport"] == "rest"
    assert plan["request"]["method"] == "POST"
    assert plan["request"]["url"] == "http://10.0.0.5/api/v1/firmware/remove"
    assert plan["device_contact"] == "none"
    assert plan["proof_ladder_state"] == v.LADDER_DRY_RUN_READY
    # The network revert never lands a complete stock image on its own.
    assert plan["completes_revert"] is False
    assert "SD/USB recovery" in plan["recommended_complete_path"]


def test_plan_ssh_uses_remove_firmware_helper():
    plan = v.plan_vnish_revert_to_stock("10.0.0.5", transport="ssh")
    assert plan["request"]["method"] == "SSH"
    assert plan["request"]["command"] == "remove_firmware"
    assert plan["request"]["fallback_command"] == "/usr/sbin/remove_firmware"


def test_plan_brick_risk_high_without_sd_recovery():
    plan = v.plan_vnish_revert_to_stock("10.0.0.5", sd_recovery_staged=False)
    assert plan["brick_risk"] == "high"
    plan2 = v.plan_vnish_revert_to_stock(
        "10.0.0.5", sd_recovery_staged=True, control_board="aml"
    )
    assert plan2["brick_risk"] == "low"


@pytest.mark.parametrize("cb", ["xil", "cv"])
def test_plan_xil_cv_are_sd_recovery_only(cb):
    plan = v.plan_vnish_revert_to_stock(
        "10.0.0.5", control_board=cb, sd_recovery_staged=True
    )
    assert plan["network_revert_supported"] is False
    assert plan["brick_risk"] == "high"
    assert any("SD/USB recovery" in w for w in plan["warnings"])


def test_plan_rejects_bad_transport():
    with pytest.raises(ValueError):
        v.plan_vnish_revert_to_stock("10.0.0.5", transport="carrier-pigeon")


# ----------------------------------------------------------------------
# Executor gating (fail-closed)
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_fail_closed_without_sd_recovery():
    res = await v.vnish_revert_to_stock(
        "10.0.0.5", sd_recovery_staged=False, confirmed=True
    )
    assert res["success"] is False
    assert res["proof_ladder_state"] == v.LADDER_CONFIRMATION_REQUIRED
    assert res["device_contact"] == "none"


@pytest.mark.asyncio
async def test_execute_fail_closed_without_confirmation():
    res = await v.vnish_revert_to_stock(
        "10.0.0.5", sd_recovery_staged=True, confirmed=False
    )
    assert res["success"] is False
    assert res["proof_ladder_state"] == v.LADDER_CONFIRMATION_REQUIRED
    assert res["device_contact"] == "none"


# ----------------------------------------------------------------------
# Executor happy path + honest completion detection (REST, injected fakes)
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_rest_accepted_no_verify():
    async def fake_remove(ip, password, timeout):
        return True, "firmware/remove accepted — unit will reboot toward stock"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        transport="rest",
        sd_recovery_staged=True,
        confirmed=True,
        _remove_fn=fake_remove,
    )
    assert res["success"] is True
    assert res["proof_ladder_state"] == v.LADDER_REVERT_ACCEPTED
    assert res["device_contact"] == "attempted"


@pytest.mark.asyncio
async def test_execute_rest_rejected_400_model_unsupported():
    async def fake_remove(ip, password, timeout):
        return False, "HTTP 400: this model/control-board has no 'remove firmware'"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5", sd_recovery_staged=True, confirmed=True, _remove_fn=fake_remove
    )
    assert res["success"] is False
    assert "400" in res["message"]


@pytest.mark.asyncio
async def test_execute_timeout_is_unknown_never_success():
    async def fake_remove(ip, password, timeout):
        return False, "Timed out after POST — outcome UNKNOWN (verify the unit out-of-band)"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5", sd_recovery_staged=True, confirmed=True, _remove_fn=fake_remove
    )
    assert res["success"] is False
    assert res["proof_ladder_state"] == v.LADDER_UNKNOWN


@pytest.mark.asyncio
async def test_execute_verify_stock_observed():
    async def fake_remove(ip, password, timeout):
        return True, "accepted"

    async def fake_verify(ip):
        return "stock"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        sd_recovery_staged=True,
        confirmed=True,
        verify=True,
        _remove_fn=fake_remove,
        _verify_fn=fake_verify,
    )
    assert res["success"] is True
    assert res["proof_ladder_state"] == v.LADDER_STOCK_OBSERVED


@pytest.mark.asyncio
async def test_execute_verify_still_vnish_is_unknown_not_success():
    async def fake_remove(ip, password, timeout):
        return True, "accepted"

    async def fake_verify(ip):
        return "vnish"  # VNish API still answering => revert did not take

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        sd_recovery_staged=True,
        confirmed=True,
        verify=True,
        _remove_fn=fake_remove,
        _verify_fn=fake_verify,
    )
    # The command was accepted, but we must NOT claim a verified stock revert.
    assert res["proof_ladder_state"] == v.LADDER_UNKNOWN


@pytest.mark.asyncio
async def test_execute_verify_offline_is_device_offline():
    async def fake_remove(ip, password, timeout):
        return True, "accepted"

    async def fake_verify(ip):
        return "offline"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        sd_recovery_staged=True,
        confirmed=True,
        verify=True,
        _remove_fn=fake_remove,
        _verify_fn=fake_verify,
    )
    assert res["proof_ladder_state"] == v.LADDER_DEVICE_OFFLINE


# ----------------------------------------------------------------------
# Executor SSH path (injected fake ssh_command -> str|None)
# ----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_ssh_rc0_accepted():
    captured = {}

    async def fake_ssh(ip, user, password, cmd, timeout):
        captured["cmd"] = cmd
        captured["user"] = user
        return "REMOVE_FIRMWARE_RC=0\n"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        transport="ssh",
        sd_recovery_staged=True,
        confirmed=True,
        _ssh_fn=fake_ssh,
    )
    assert res["success"] is True
    assert res["proof_ladder_state"] == v.LADDER_REVERT_ACCEPTED
    assert captured["user"] == "root"
    assert "remove_firmware" in captured["cmd"]


@pytest.mark.asyncio
async def test_execute_ssh_command_not_found_fails_closed():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return "sh: remove_firmware: not found\n"

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        transport="ssh",
        sd_recovery_staged=True,
        confirmed=True,
        _ssh_fn=fake_ssh,
    )
    assert res["success"] is False


@pytest.mark.asyncio
async def test_execute_ssh_connect_fail_is_unknown():
    async def fake_ssh(ip, user, password, cmd, timeout):
        return None  # connect/exec failed

    res = await v.vnish_revert_to_stock(
        "10.0.0.5",
        transport="ssh",
        sd_recovery_staged=True,
        confirmed=True,
        _ssh_fn=fake_ssh,
    )
    assert res["success"] is False
    assert res["proof_ladder_state"] == v.LADDER_UNKNOWN
