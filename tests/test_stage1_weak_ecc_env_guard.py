"""Defense-in-depth regression pin for the build_stage1 weak-ECC env guard
(2026-05-21 productionization sweep — DevOps CRITICAL-1 / Security HIGH-4).

Background: the AM2 control board's U-Boot env partition (/dev/mtd4) is a
weak-ECC pl35x-nand that was bricked TWICE by a raw dd/flash_erase/nandwrite
env-flip (the lab units corruption class). The proven-safe AM2 flip is
fw_setenv (libubootenv) via the on-device TARGET_SYSUPGRADE writer. The
toolbox stage1 generator owns two raw-/dev/mtd4 env-flip templates
(_UBOOT_ENV_FLASH appended by the env-flash tail for UBI_REPLACE/UBI_CREATE/
SYSUPGRADE, _STOCK_PHASE2_ENV_FLASH for STOCK_PHASE2). The planner already
routes every am2 path to
TARGET_SYSUPGRADE/runtime (proven by
test_installer_target_sysupgrade_emission.py), so build_stage1 is never
reached with a raw-mtd4 method on am2 in normal flow.

This file pins the STRUCTURAL guard (Security HIGH-4's "route-level asserts"):
build_stage1 refuses to emit a raw-mtd4 env-flip for a weak-ECC board family
(am2) regardless of how it is called — so a future planner regression can
never silently brick an am2 unit through the toolbox. am1-s9 (healthy NAND)
is intentionally still allowed (the raw write there is in-scope-safe).
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core.stage1_builder import (
    WEAK_ECC_ENV_BOARD_FAMILIES,
    InstallMethod,
    build_stage1,
)

_SHA = "a" * 64

# The methods whose generated stage1.sh appends a raw /dev/mtd4 env-flip
# template when has_uboot_env is set. UBI_REPLACE was previously (and
# incorrectly) omitted from the guard even though the env-flash tail appends
# _UBOOT_ENV_FLASH for it too — this list is the regression pin for that gap.
_RAW_MTD4_METHODS = (
    InstallMethod.UBI_REPLACE,
    InstallMethod.SYSUPGRADE,
    InstallMethod.UBI_CREATE,
    InstallMethod.STOCK_PHASE2,
)


def test_am2_is_a_weak_ecc_family():
    """The guard must classify am2 as weak-ECC; am1 must NOT be."""
    assert "am2" in WEAK_ECC_ENV_BOARD_FAMILIES
    assert "am1" not in WEAK_ECC_ENV_BOARD_FAMILIES


@pytest.mark.parametrize("method", _RAW_MTD4_METHODS)
def test_am2_raw_mtd4_method_is_refused(method):
    """Every raw-mtd4 env-flip method must be REFUSED for am2 (fail-closed)."""
    with pytest.raises(ValueError, match="weak-ECC"):
        build_stage1(
            method=method,
            rootfs_sha256=_SHA,
            kernel_sha256=_SHA,
            env_sha256=_SHA,
            has_kernel=True,
            has_uboot_env=True,
            board_family="am2",
        )


@pytest.mark.parametrize("family", ["AM2", "am2", " am2 ", "Am2"])
def test_am2_guard_is_case_and_whitespace_insensitive(family):
    """A drifted-case/whitespace board_family must still be caught."""
    with pytest.raises(ValueError, match="weak-ECC"):
        build_stage1(
            method=InstallMethod.SYSUPGRADE,
            rootfs_sha256=_SHA,
            env_sha256=_SHA,
            has_uboot_env=True,
            board_family=family,
        )


@pytest.mark.parametrize("method", tuple(m for m in _RAW_MTD4_METHODS if m != InstallMethod.STOCK_PHASE2))
def test_am1_raw_mtd4_method_is_allowed(method):
    """am1-s9 (healthy NAND) keeps its in-scope-safe raw mtd4 write. The
    generated script must still contain the raw flash_erase/nandwrite on
    /dev/mtd4 so the S9 path is unchanged."""
    script = build_stage1(
        method=method,
        rootfs_sha256=_SHA,
        kernel_sha256=_SHA,
        env_sha256=_SHA,
        has_kernel=True,
        has_uboot_env=True,
        board_family="am1",
    )
    assert "flash_erase /dev/mtd4" in script
    assert "nandwrite -p /dev/mtd4" in script


def test_am1_phase2_uses_admitted_carrier_and_full_redundant_env_proof_before_release():
    from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace
    from dcent_toolbox.core.uboot_env import S9_PARTITION_RECOVERY
    script = build_stage1(
        method=InstallMethod.STOCK_PHASE2, rootfs_sha256=_SHA,
        kernel_sha256=_SHA, env_sha256=_SHA, has_kernel=True,
        has_uboot_env=True, board_family="am1",
        has_install_intent=True, install_intent_sha256=_SHA,
        env_source={"test": "source"}, env_updates={
            "dcent_s9_first_install_recovery": S9_PARTITION_RECOVERY,
            "dcent_s9_recovery_fit_expected_sha256": "ecd346bc2944666b77d689358c338c781e46625fb5546b2919cff1d071ed0767"},
        nand_tool_sha256="d" * 64,
        carrier_workspace=CarrierWorkspace("a" * 32, 13, 100, 101, 102, 103,
                                           "01234567-89ab-cdef-0123-456789abcdef"),
    )
    assert "flash_erase /dev/mtd4" not in script
    assert "nandwrite -p /dev/mtd4" not in script
    assert 'fw_setenv -c "$ENV_TXN/fw_env.config" -s "$ENV_TXN/apply.script"' in script
    release = script.rindex("carrier_release_success\n")
    assert script.index('cmp -s "$ENV_TXN/after.txt" "$ENV_TXN/expected.txt"') < release
    assert script.index("inventory=complete writer=redundant-fw_setenv") < release
    assert release < script.index('rm -rf "$STAGING"')


def test_unknown_family_does_not_refuse_preserves_legacy_callers():
    """board_family=None (legacy callers that don't pass it) must NOT raise —
    the guard only fires for an explicitly weak-ECC family. This preserves the
    stock_installer.py STOCK_PHASE1/PHASE2 S9 callers that omit board_family."""
    script = build_stage1(
        method=InstallMethod.SYSUPGRADE,
        rootfs_sha256=_SHA,
        env_sha256=_SHA,
        has_uboot_env=True,
        board_family=None,
    )
    assert "flash_erase /dev/mtd4" in script


def test_am2_target_sysupgrade_is_never_refused():
    """TARGET_SYSUPGRADE generates NO stage1.sh and uses the on-device
    fw_setenv writer; it is the canonical am2 path. build_stage1 is not the
    generator for it, but if ever called with it for am2 the guard must NOT
    fire (no raw mtd4 template is emitted for that method)."""
    # TARGET_SYSUPGRADE falls through build_stage1 with no method-specific body
    # and (by contract) needs_uboot_env=False on the am2 persistent-lab path,
    # so no raw template is appended and no refusal occurs.
    script = build_stage1(
        method=InstallMethod.TARGET_SYSUPGRADE,
        rootfs_sha256=_SHA,
        has_uboot_env=False,
        board_family="am2",
    )
    assert "flash_erase /dev/mtd4" not in script
    assert "nandwrite -p /dev/mtd4" not in script


def test_am2_with_no_uboot_env_is_not_refused():
    """A method that would emit raw mtd4 only when has_uboot_env is True must
    NOT be refused for am2 when has_uboot_env is False (no template emitted)."""
    script = build_stage1(
        method=InstallMethod.UBI_REPLACE,  # emits raw mtd4 ONLY when has_uboot_env=True (here False)
        rootfs_sha256=_SHA,
        has_uboot_env=False,
        board_family="am2",
    )
    assert "flash_erase /dev/mtd4" not in script


def test_ubi_create_stage1_readback_verifies_rootfs_and_kernel_before_env():
    """UBI_CREATE (am1 S9 10-partition, no-UBI) must readback-verify BOTH the
    rootfs and the kernel volume BEFORE the raw /dev/mtd4 env flip — mirroring
    its hardened siblings (STOCK_PHASE2 / UBI_CREATE_INACTIVE), so a silent
    bad-PEB write can't commit the boot selector onto a corrupt slot."""
    s = build_stage1(
        method=InstallMethod.UBI_CREATE,
        rootfs_sha256=_SHA,
        kernel_sha256=_SHA,
        env_sha256=_SHA,
        has_kernel=True,
        has_uboot_env=True,
        board_family="am1",
    )
    assert "rootfs readback mismatch on ubi0_1" in s
    assert "kernel readback mismatch on ubi0_0" in s
    assert "DCENT_UBI_CREATE_READBACK_OK label=rootfs" in s
    assert "DCENT_UBI_CREATE_READBACK_OK label=kernel" in s
    # readback must precede the raw mtd4 env commit (abort-before-flip).
    assert s.index("rootfs readback mismatch on ubi0_1") < s.index("flash_erase /dev/mtd4")


def test_ubi_replace_readback_verifies_rootfs_before_overlay_cleanup_and_completion():
    """An in-place UBI update must prove persisted bytes, not only trust the
    ubiupdatevol exit code, before it clears overlay or reports completion."""
    s = build_stage1(
        method=InstallMethod.UBI_REPLACE,
        rootfs_sha256=_SHA,
        has_uboot_env=False,
        board_family="am1",
    )

    write = s.index('ubiupdatevol /dev/ubi0_1 "$STAGING/rootfs.squashfs"')
    readback = s.index("DCENT_UBI_REPLACE_READBACK_OK label=rootfs")
    mismatch = s.index("UBI replace rootfs readback mismatch on ubi0_1")
    clear_overlay = s.index('stage "clear_overlay"')
    complete = s.index('stage "complete"')

    assert 'RF_SIZE=$(wc -c < "$STAGING/rootfs.squashfs"' in s
    assert 'dd if=/dev/ubi0_1 2>/dev/null | head -c "$RF_SIZE"' in s
    assert write < mismatch < readback < clear_overlay < complete


@pytest.mark.parametrize("active_slot", ["1", "2"])
def test_sysupgrade_readback_verifies_dynamic_inactive_volume_before_env(active_slot):
    """Generic S9 A/B sysupgrade must keep an attached inactive volume long
    enough to read it back, then prove its digest before the raw env commit."""
    s = build_stage1(
        method=InstallMethod.SYSUPGRADE,
        rootfs_sha256=_SHA,
        env_sha256=_SHA,
        active_slot=active_slot,
        has_uboot_env=True,
        board_family="am1",
    )

    write = s.index('ubiupdatevol /dev/ubi1_1 "$STAGING/rootfs.squashfs"')
    readback = s.index("DCENT_SYSUPGRADE_READBACK_OK label=rootfs")
    detach = s.index("ubidetach -d 1", readback)
    env_commit = s.index("flash_erase /dev/mtd4")

    assert "sysupgrade rootfs readback mismatch on $SYSUP_ROOTFS_DEV" in s
    assert write < readback < detach < env_commit


def test_stage1_flash_fan_policy_is_bounded_by_default_with_explicit_emergency_override():
    """Normal persistent installs must follow the home safety order:
    stop mining daemons first, then bounded airflow. Full fan blast is allowed
    only through an explicit emergency/lab environment override."""
    script = build_stage1(
        method=InstallMethod.UBI_REPLACE,
        rootfs_sha256=_SHA,
        has_uboot_env=False,
        board_family="am1",
    )

    assert 'DCENT_STAGE1_FAN_PWM_SYSFS="${DCENT_STAGE1_FAN_PWM_SYSFS:-77}"' in script
    assert 'DCENT_STAGE1_FAN_PWM_FPGA="${DCENT_STAGE1_FAN_PWM_FPGA:-38}"' in script
    assert 'DCENT_STAGE1_EMERGENCY_FAN_FULL:-0}" = "1"' in script
    assert 'echo "$DCENT_STAGE1_FAN_PWM_SYSFS" > "$fan_pwm"' in script
    assert 'devmem 0x42800010 32 "$DCENT_STAGE1_FAN_PWM_FPGA"' in script
    assert 'devmem 0x42800014 32 "$DCENT_STAGE1_FAN_PWM_FPGA"' in script
    assert "fans at 100%" not in script
    assert "echo 255 >" not in script
    assert "devmem 0x42800010 32 127" not in script
    assert "devmem 0x42800014 32 127" not in script
