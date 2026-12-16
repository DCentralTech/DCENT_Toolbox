# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Tests for the in-place inactive-slot A/B install route.

Direct (no revert-to-stock) BraiinsOS -> DCENT_OS path that fixes the
2026-06-05 `.135` failure (DCENT_OS rootfs larger than BraiinsOS's pre-sized
rootfs volume). Instead of `ubiupdatevol` into the too-small live volume
(UBI_REPLACE), it reformats the INACTIVE firmware slot, builds a fresh
correctly-sized rootfs volume on it (attached as ubi1 so the running slot on
ubi0 is never touched), writes DCENT_OS, and flips the U-Boot `firmware` slot
via fw_setenv. The running BraiinsOS slot stays as a byte-intact rollback.

Coverage:
  * stage1 builder generates a correct, safe UBI_CREATE_INACTIVE script.
  * preflight downgrades "rootfs too large" to INFO when an inactive slot is
    available, and keeps the BLOCKER when none is identified.
  * _probe_free_ubi_dev picks the lowest free UBI device number >= 1.
  * _commit_inactive_slot_firmware flips the slot via fw_setenv, verifies it,
    and refuses a raw mtd4 fallback when fw_setenv is missing.
  * the planner routes a live BraiinsOS S9 (A/B layout) to UBI_CREATE_INACTIVE,
    not the failing UBI_REPLACE, with a supported route_id.
"""

from __future__ import annotations

import asyncio

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.install_package import InstallPackage, PackageManifest
from dcent_toolbox.core.installer import (
    _commit_inactive_slot_firmware,
    _probe_free_ubi_dev,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.core.preflight import MinerState, Severity, run_preflight_checks
from dcent_toolbox.core.stage1_builder import (
    InstallMethod,
    build_stage1,
    validate_stage1_safety,
)
from tests.authority_package_fixtures import make_unsigned_lab_package

# Live bench S21 numbers (2026-06-05): BraiinsOS rootfs volume 16.23 MiB,
# DCENT_OS rootfs 19.57 MiB.
LIVE_ROOTFS_VOL = 17_014_784
DCENTOS_ROOTFS = 20_520_960


# ---------------------------------------------------------------------------
# stage1 builder — UBI_CREATE_INACTIVE
# ---------------------------------------------------------------------------


def _build_inactive(target_mtd=8, ubi_dev=1, rootfs_vol_size="32MiB", has_kernel=True):
    return build_stage1(
        method=InstallMethod.UBI_CREATE_INACTIVE,
        rootfs_sha256="a" * 64,
        kernel_sha256="b" * 64,
        install_intent_sha256="c" * 64,
        target_mtd=target_mtd,
        ubi_dev=ubi_dev,
        rootfs_vol_size=rootfs_vol_size,
        has_kernel=has_kernel,
        has_uboot_env=False,
        has_install_intent=True,
    )


def test_inactive_stage1_formats_inactive_mtd_as_ubi1():
    s = _build_inactive(target_mtd=8, ubi_dev=1)
    assert "ubiformat /dev/mtd8" in s
    assert "ubiattach -m 8 -d 1" in s
    # All volume + write ops are on the parameterized ubi1, never ubi0.
    assert "ubimkvol /dev/ubi1 -N kernel" in s
    assert "ubimkvol /dev/ubi1 -N rootfs -s 32MiB" in s
    assert "ubimkvol /dev/ubi1 -N rootfs_data -m" in s
    assert "ubiupdatevol /dev/ubi1_1" in s  # rootfs
    assert "ubiupdatevol /dev/ubi1_0" in s  # kernel
    # The running slot (ubi0) is never written.
    assert "ubiupdatevol /dev/ubi0" not in s
    assert "ubiformat /dev/mtd7" not in s


def test_inactive_stage1_guards_against_formatting_running_slot():
    s = _build_inactive(target_mtd=8, ubi_dev=1)
    # A live guard reads ubi0's mtd_num and refuses if it equals the target.
    assert "/sys/class/ubi/ubi0/mtd_num" in s
    assert "RUNNING firmware slot" in s
    # And re-confirms the attach mapped the intended inactive mtd before writes.
    assert "/sys/class/ubi/ubi1/mtd_num" in s


def test_inactive_stage1_never_touches_mtd4_env():
    # The firmware-slot flip is done by the orchestrator via fw_setenv, never a
    # raw /dev/mtd4 erase on a live unit.
    s = _build_inactive()
    assert "mtd4" not in s
    assert "fw_setenv" not in s  # commit is orchestrator-side, not in stage1


def test_inactive_stage1_persists_install_intent_on_target_ubi():
    s = _build_inactive(ubi_dev=1)
    assert "ubi1:rootfs_data" in s
    assert "ubi0:rootfs_data" not in s


def test_inactive_stage1_verifies_inactive_fpga_slot2_no_write():
    # Slot 2 install: VERIFY the inactive fpga (fpga2=mtd3) already holds a
    # bitstream (BraiinsOS populates both slots) — NEVER write any fpga
    # partition (a blind raw NAND write risks a bad-block brick).
    s = _build_inactive(target_mtd=8)
    assert "nanddump -f /tmp/dcent_fpgachk.bin --omitoob -l 0x10000 /dev/mtd3" in s
    assert "looks blank/erased" in s
    # No fpga writes at all (neither slot's fpga is erased/written).
    assert "flash_erase /dev/mtd2" not in s
    assert "flash_erase /dev/mtd3" not in s
    assert "nandwrite" not in s
    assert "/usr/sbin" in s


def test_inactive_stage1_verifies_inactive_fpga_slot1_no_write():
    # Slot 1 install (running slot 2): verify fpga1=mtd2, no writes.
    s = _build_inactive(target_mtd=7, ubi_dev=2)
    assert "nanddump -f /tmp/dcent_fpgachk.bin --omitoob -l 0x10000 /dev/mtd2" in s
    assert "flash_erase" not in s
    assert "nandwrite" not in s


def test_inactive_stage1_kernel_and_rootfs_readback_verified():
    # Both UBI writes are readback-SHA-verified before the slot flip.
    s = _build_inactive(target_mtd=8, ubi_dev=1)
    assert "kernel readback mismatch on ubi1_0" in s
    assert "rootfs readback mismatch on ubi1_1" in s
    assert "DCENT_UBI_CREATE_INACTIVE_READBACK_OK label=kernel" in s
    assert "DCENT_UBI_CREATE_INACTIVE_READBACK_OK label=rootfs" in s


def test_inactive_stage1_passes_safety_validator():
    s = _build_inactive(target_mtd=8)
    assert validate_stage1_safety(
        s, method=InstallMethod.UBI_CREATE_INACTIVE, target_mtd=8
    ) == []


def test_inactive_stage1_validator_still_forbids_the_running_slot_fpga():
    # For a slot-2 install the validator permits the inactive fpga (mtd3) write
    # but must STILL forbid a write to the running slot's fpga (mtd2).
    tampered = _build_inactive(target_mtd=8) + "\nnandwrite -p /dev/mtd2 /tmp/x\n"
    violations = validate_stage1_safety(
        tampered, method=InstallMethod.UBI_CREATE_INACTIVE, target_mtd=8
    )
    assert any("mtd2" in v for v in violations)


def test_inactive_stage1_parameterizes_other_slot_and_dev():
    # active slot 2 -> inactive mtd7; running slot owns ubi0, attach as ubi2.
    s = _build_inactive(target_mtd=7, ubi_dev=2, rootfs_vol_size="28MiB")
    assert "ubiformat /dev/mtd7" in s
    assert "ubiattach -m 7 -d 2" in s
    assert "ubimkvol /dev/ubi2 -N rootfs -s 28MiB" in s
    assert "ubiupdatevol /dev/ubi2_1" in s
    assert validate_stage1_safety(
        s, method=InstallMethod.UBI_CREATE_INACTIVE, target_mtd=7
    ) == []


def test_inactive_stage1_without_kernel_uses_existing():
    s = _build_inactive(has_kernel=False)
    assert "ubiupdatevol /dev/ubi1_0" not in s
    assert "No kernel provided" in s


# ---------------------------------------------------------------------------
# stage1 builder - STOCK_PHASE1
# ---------------------------------------------------------------------------


def _build_stock_phase1():
    return build_stage1(
        method=InstallMethod.STOCK_PHASE1,
        rootfs_sha256="",
        env_sha256="e" * 64,
        has_uboot_env=True,
        boot_sha256s={
            "boot.bin": "1" * 64,
            "u-boot.img": "2" * 64,
            "system.bit.gz": "3" * 64,
            "fit.itb": "4" * 64,
            "uboot_env.bin": "5" * 64,
        },
        board_family="am1",
    )


def test_stock_phase1_stage1_readback_verifies_each_written_region():
    s = _build_stock_phase1()

    assert 'stage "verify_boot_chain_readback"' in s
    assert "nanddump not found - cannot readback-verify stock boot chain" in s
    assert "DCENT_STOCK_PHASE1_READBACK_OK" in s
    for token in (
        'verify_mtd_readback boot-bin 0 0x0 "$STAGING/boot.bin" fsbl',
        'verify_mtd_readback u-boot-img 0 0x80000 "$STAGING/u-boot.img" uboot',
        'verify_mtd_readback system-bit-gz 0 0x300000 "$STAGING/system.bit.gz" fpga1',
        'verify_mtd_readback system-bit-gz-slot2 0 0x500000 "$STAGING/system.bit.gz" fpga2',
        'verify_mtd_readback env-primary 0 0x700000 "$STAGING/uboot_env.bin" env1',
        'verify_mtd_readback env-redundant 0 0x720000 "$STAGING/uboot_env.bin" env2',
        'verify_mtd_readback fit-itb 2 0x0 "$STAGING/fit.itb" fit',
    ):
        assert token in s

    first_erase = s.index("flash_erase /dev/mtd0 0 0")
    for check_token in (
        '"$S9_NAND_TOOL" stock3-boot-check fsbl "$STAGING/boot.bin"',
        '"$S9_NAND_TOOL" stock3-boot-check uboot "$STAGING/u-boot.img"',
        '"$S9_NAND_TOOL" check fpga1 "$STAGING/system.bit.gz"',
        '"$S9_NAND_TOOL" check fpga2 "$STAGING/system.bit.gz"',
        '"$S9_NAND_TOOL" stock3-boot-check fit "$STAGING/fit.itb"',
        '"$S9_NAND_TOOL" stock3-boot-check env1 "$STAGING/uboot_env.bin"',
        '"$S9_NAND_TOOL" stock3-boot-check env2 "$STAGING/uboot_env.bin"',
    ):
        assert s.index(check_token) < first_erase

    last_write = s.index('"$S9_NAND_TOOL" stock3-boot-program env2 "$STAGING/uboot_env.bin"')
    readback = s.index('stage "verify_boot_chain_readback"')
    reboot_ready = s.index('progress 70 "Boot chain flashed')
    assert first_erase < last_write < readback < reboot_ready


def test_stock_phase1_stage1_readback_keeps_safety_validator_green():
    s = _build_stock_phase1()
    assert validate_stage1_safety(s, method=InstallMethod.STOCK_PHASE1) == []


def _build_stock_phase2():
    from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace
    from dcent_toolbox.core.uboot_env import (
        S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
        S9_PARTITION_RECOVERY,
    )

    return build_stage1(
        method=InstallMethod.STOCK_PHASE2,
        rootfs_sha256="a" * 64,
        kernel_sha256="b" * 64,
        env_sha256="c" * 64,
        install_intent_sha256="d" * 64,
        has_kernel=True,
        has_uboot_env=True,
        has_install_intent=True,
        board_family="am1",
        env_source={"fixture": "original"},
        env_updates={
            "dcent_s9_first_install_recovery": S9_PARTITION_RECOVERY,
            "dcent_s9_recovery_fit_expected_sha256": S9_FIRST_INSTALL_RECOVERY_FIT_SHA256,
        },
        nand_tool_sha256="e" * 64,
        carrier_workspace=CarrierWorkspace(
            "a" * 32,
            13,
            100,
            101,
            102,
            103,
            "01234567-89ab-cdef-0123-456789abcdef",
        ),
    )


def test_stock_phase2_stage1_readback_verifies_rootfs_kernel_and_env():
    s = _build_stock_phase2()

    assert "DCENT_STOCK_PHASE2_READBACK_OK label=rootfs" in s
    assert "DCENT_STOCK_PHASE2_READBACK_OK label=kernel" in s
    assert "DCENT_STOCK_PHASE2_READBACK_OK label=uboot-env inventory=complete writer=redundant-fw_setenv" in s
    assert "stock phase2 rootfs readback mismatch on ubi0_1" in s
    assert "stock phase2 kernel readback mismatch on ubi0_0" in s
    assert "Final environment commit failed; full previous environment restored; evidence retained" in s
    assert "Environment rollback readback failed; evidence retained; DO NOT reboot" in s
    assert "nandwrite -p /dev/mtd4" not in s

    rootfs_write = s.index('ubiupdatevol /dev/ubi0_1 "$STAGING/rootfs.squashfs"')
    rootfs_readback = s.index("DCENT_STOCK_PHASE2_READBACK_OK label=rootfs")
    kernel_write = s.index('ubiupdatevol /dev/ubi0_0 "$STAGING/kernel.bin"')
    kernel_readback = s.index("DCENT_STOCK_PHASE2_READBACK_OK label=kernel")
    env_write = s.index('fw_setenv -c "$ENV_TXN/fw_env.config" -s "$ENV_TXN/apply.script"')
    env_readback = s.index("DCENT_STOCK_PHASE2_READBACK_OK label=uboot-env")
    complete = s.index('stage "complete"')
    assert rootfs_write < rootfs_readback < env_write
    assert kernel_write < kernel_readback < env_write
    assert env_write < env_readback < complete


def test_stock_phase2_stage1_readback_keeps_safety_validator_green():
    s = _build_stock_phase2()
    assert validate_stage1_safety(s, method=InstallMethod.STOCK_PHASE2) == []


# ---------------------------------------------------------------------------
# STOCK_PHASE2 exact partition-map gate (braiins-geom-s23 refusal hardening)
#
# The template used to count rows (`-lt 8`) while claiming 10 — a 12-row
# Braiins 26.10 unit (mtd7='stock1', mtd8='antminer_configs') sailed
# through into `ubiformat /dev/mtd7`. The gate is now a byte-exact
# expected-map comparison pinned to nand_layout.S9_BRAIINS_EXPECTED_PARTITIONS.
# ---------------------------------------------------------------------------


def test_stock_phase2_stage1_gates_on_exact_map_before_any_ubiformat():
    s = _build_stock_phase2()

    # The exact-map comparison gate exists and runs BEFORE every recovery/UBI
    # mutation (including mtd6 erase/program and mtd7 format/volumes/updates).
    gate = s.index('if [ "$ACTUAL_MTD_MAP" != "$EXPECTED_MTD_MAP" ]; then')
    mtd6_erase = s.index("mtd erase /dev/mtd6")
    mtd6_write = s.index('nandwrite -p /dev/mtd6 "$RECOVERY_TXN/readback"')
    first_ubiformat = s.index("ubiformat /dev/mtd7")
    first_mkvol = s.index("ubimkvol /dev/ubi0")
    first_ubiupdate = s.index('ubiupdatevol /dev/ubi0_1 "$STAGING/rootfs.squashfs"')
    assert gate < mtd6_erase < mtd6_write < first_ubiformat < first_mkvol < first_ubiupdate
    # The refusal names the protected Braiins 26.10 regions.
    assert "stock1" in s
    assert "antminer_configs" in s
    # The old count-only gate is gone.
    assert "-lt 8" not in s


def test_stock_phase2_stage1_pins_the_exact_10_row_map():
    from dcent_toolbox.core import nand_layout as nl

    s = _build_stock_phase2()
    for index, (name, size) in enumerate(nl.S9_BRAIINS_EXPECTED_PARTITIONS):
        row = (
            f'mtd{index}: {size:08x} {nl.S9_BRAIINS_EXPECTED_ERASESIZE:08x} "{name}"'
        )
        assert row in s, row
    # And nothing beyond mtd9 is admitted by the pinned literal.
    assert "mtd10" not in s.split("verify_layout", 1)[1].split('stage "format_ubi"', 1)[0]


def test_stock_phase2_stage1_exact_map_gate_still_passes_safety_validator():
    s = _build_stock_phase2()
    assert validate_stage1_safety(s, method=InstallMethod.STOCK_PHASE2) == []


# ---------------------------------------------------------------------------
# preflight — inactive-slot availability downgrades the rootfs-too-large block
# ---------------------------------------------------------------------------


def _braiinsos_s9_state(active_slot: str, ubi_mtd_num: str = "") -> MinerState:
    return MinerState(
        arch="armv7l",
        soc="0x2",
        firmware_type="braiinsos",
        bosminer_toml_model="Antminer S9",
        mtd_count=10,
        has_ubi=True,
        ubi_volumes=3,
        ubi_volume_names=["kernel", "rootfs", "rootfs_data"],
        ubi_rootfs_vol_id="1",
        ubi_rootfs_name="rootfs",
        ubi_rootfs_data_bytes=LIVE_ROOTFS_VOL,
        active_firmware_slot=active_slot,
        ubi_mtd_num=ubi_mtd_num,
        has_flash_erase=False,
        has_nandwrite=True,
        has_ubiupdatevol=True,
        has_nanddump=True,
        has_sha256sum=True,
        nand_block0_ok=True,
    )


def test_preflight_inactive_slot_available_downgrades_rootfs_too_large_to_info():
    state = _braiinsos_s9_state(active_slot="1")
    checks = run_preflight_checks(state, rootfs_size=DCENTOS_ROOTFS)
    # No BLOCKER — the inactive-slot repartition route handles the size.
    assert not any(
        c.severity == Severity.BLOCKER and "too large" in c.label.lower()
        for c in checks
    )
    info = [c for c in checks if c.severity == Severity.INFO]
    assert any("inactive-slot repartition" in c.label.lower() for c in info)


def test_preflight_no_inactive_slot_keeps_rootfs_too_large_blocker():
    # active_firmware_slot unknown -> no identifiable inactive slot -> the
    # ubi_replace fallback genuinely cannot fit -> BLOCKER stands.
    state = _braiinsos_s9_state(active_slot="")
    checks = run_preflight_checks(state, rootfs_size=DCENTOS_ROOTFS)
    blockers = [c for c in checks if c.severity == Severity.BLOCKER]
    assert any(c.label == "Rootfs too large for UBI volume" for c in blockers)


# ---------------------------------------------------------------------------
# SSH helpers
# ---------------------------------------------------------------------------


class _FakeSession:
    """Minimal SSHSession stand-in driven by a scripted command table."""

    def __init__(self, responses: dict[str, tuple[int, str]], user="root"):
        self._responses = responses
        self.user = user
        self.password = ""
        self.is_connected = True
        self.calls: list[str] = []

    async def exec_command(self, cmd, timeout=10.0):
        self.calls.append(cmd)
        for needle, resp in self._responses.items():
            if needle in cmd:
                return resp
        return 0, ""

    async def upload_bytes(self, *a, **k):
        return None

    def close(self):
        self.is_connected = False


def test_probe_free_ubi_dev_returns_one_when_only_ubi0_attached():
    sess = _FakeSession({"/sys/class/ubi/ubi": (0, "/sys/class/ubi/ubi0\n")})
    dev = asyncio.run(_probe_free_ubi_dev(sess))
    assert dev == 1


def test_probe_free_ubi_dev_skips_busy_ubi1():
    sess = _FakeSession(
        {"/sys/class/ubi/ubi": (0, "/sys/class/ubi/ubi0\n/sys/class/ubi/ubi1\n")}
    )
    dev = asyncio.run(_probe_free_ubi_dev(sess))
    assert dev == 2


def test_probe_free_ubi_dev_ignores_volume_subdirs():
    # ubi0_1 / ubi0_2 are volumes, not devices — must not count as ubi1/ubi2.
    sess = _FakeSession(
        {
            "/sys/class/ubi/ubi": (
                0,
                "/sys/class/ubi/ubi0\n/sys/class/ubi/ubi0_1\n/sys/class/ubi/ubi0_2\n",
            )
        }
    )
    assert asyncio.run(_probe_free_ubi_dev(sess)) == 1


def _commit_session(verify_out="firmware=2\nupgrade_stage=0", crc_out="firmware=2\n"):
    return _FakeSession(
        {
            "command -v fw_setenv": (0, "yes"),
            "fw_printenv 2>&1": (0, crc_out),
            "fw_setenv upgrade_stage 0": (0, ""),
            "fw_setenv firmware 2": (0, ""),
            "fw_printenv firmware upgrade_stage": (0, verify_out),
        }
    )


def test_commit_inactive_slot_firmware_arms_recovery_then_flips():
    sess = _commit_session()
    ok, detail = asyncio.run(_commit_inactive_slot_firmware(sess, 2))
    assert ok is True
    assert "firmware=2" in detail
    assert "auto-recovery armed" in detail
    # HIGH-1: upgrade_stage=0 must be set BEFORE the firmware flip.
    stage_i = next(i for i, c in enumerate(sess.calls) if "fw_setenv upgrade_stage 0" in c)
    flip_i = next(i for i, c in enumerate(sess.calls) if "fw_setenv firmware 2" in c)
    assert stage_i < flip_i


def test_commit_inactive_slot_firmware_refuses_without_fw_setenv():
    sess = _FakeSession({"command -v fw_setenv": (0, "no")})
    ok, detail = asyncio.run(_commit_inactive_slot_firmware(sess, 2))
    assert ok is False
    assert "fw_setenv" in detail
    # Never attempted a raw mtd4 fallback, never flipped anything.
    assert not any("mtd4" in c for c in sess.calls)
    assert not any("fw_setenv firmware" in c for c in sess.calls)


def test_commit_inactive_slot_firmware_refuses_corrupt_env():
    sess = _commit_session(crc_out="Cannot read environment, using default environment\n")
    ok, detail = asyncio.run(_commit_inactive_slot_firmware(sess, 2))
    assert ok is False
    assert "corrupt" in detail.lower()
    # Must NOT have flipped the slot on a corrupt env.
    assert not any("fw_setenv firmware" in c for c in sess.calls)


def test_commit_inactive_slot_firmware_fails_when_flip_does_not_stick():
    sess = _commit_session(verify_out="firmware=1\nupgrade_stage=0")  # never becomes 2
    ok, detail = asyncio.run(_commit_inactive_slot_firmware(sess, 2))
    assert ok is False
    assert "did not stick" in detail


def test_commit_inactive_slot_firmware_fails_if_recovery_not_armed():
    # firmware flip stuck but upgrade_stage=0 did not — refuse (no rollback net).
    sess = _commit_session(verify_out="firmware=2")
    ok, detail = asyncio.run(_commit_inactive_slot_firmware(sess, 2))
    assert ok is False
    assert "upgrade_stage" in detail


# ---------------------------------------------------------------------------
# planner — BraiinsOS S9 routes to UBI_CREATE_INACTIVE, not UBI_REPLACE
# ---------------------------------------------------------------------------


def _plan_braiinsos_s9(monkeypatch, active_slot="1", ubi_mtd_num=""):
    state = _braiinsos_s9_state(active_slot=active_slot, ubi_mtd_num=ubi_mtd_num)

    async def _open(ip, timeout=3.0):
        return True

    async def _connect(ip, password):
        # The gather exec must carry the GATHER_DONE sentinel or the planner
        # blocks before parsing; parse_miner_state is monkeypatched to ignore
        # the raw output and return our crafted state.
        return _FakeSession({"dcent_gather": (0, "GATHER_DONE\n")})

    monkeypatch.setattr(installer, "_check_ssh_port", _open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _connect)
    monkeypatch.setattr(installer, "parse_miner_state", lambda output: state)

    package = make_unsigned_lab_package(
        rootfs=b"hsqs" + b"\x00" * 16,  # squashfs magic
        version="1.0.0-lab",
        board_family="am1",
        board_target="am1-s9",
    )

    return asyncio.run(
        installer.create_install_plan(
            Miner(ip="203.0.113.135"),
            package=package,
            password="",
            accept_unsigned_package_lab_only=True,
        )
    )


def test_plan_braiinsos_s9_inactive_slot_repartition(monkeypatch):
    plan = _plan_braiinsos_s9(monkeypatch, active_slot="1")
    assert plan.method == InstallMethod.UBI_CREATE_INACTIVE
    assert plan.target_mtd == 8  # active slot 1 -> inactive firmware2 / mtd8
    assert plan.needs_kernel is True
    assert plan.needs_uboot_env is False  # firmware flipped via fw_setenv
    assert not plan.is_blocked
    assert plan.route_id == "braiinsos-am1-s9-inactive_slot_repartition"
    assert plan.planner_outcome == "supported"


def test_plan_braiinsos_s9_targets_other_slot_when_active_is_two(monkeypatch):
    plan = _plan_braiinsos_s9(monkeypatch, active_slot="2")
    assert plan.method == InstallMethod.UBI_CREATE_INACTIVE
    assert plan.target_mtd == 7  # active slot 2 -> inactive firmware1 / mtd7


def test_plan_braiinsos_s9_blocks_when_active_slot_disagrees_with_live_ubi(monkeypatch):
    # active_firmware_slot says slot 1 (inactive=mtd8), but the running rootfs
    # UBI is attached on mtd8 — the signals disagree, so refuse (review C8).
    plan = _plan_braiinsos_s9(monkeypatch, active_slot="1", ubi_mtd_num="8")
    assert plan.method is None
    assert plan.is_blocked
    assert any("disagree" in b for b in plan.blockers)


def test_plan_braiinsos_s9_consistent_active_slot_still_routes(monkeypatch):
    # active slot 1, running UBI on mtd7 (consistent) -> inactive mtd8, routes.
    plan = _plan_braiinsos_s9(monkeypatch, active_slot="1", ubi_mtd_num="7")
    assert plan.method == InstallMethod.UBI_CREATE_INACTIVE
    assert plan.target_mtd == 8


def test_execute_install_refuses_bare_zimage_kernel(monkeypatch):
    # THE .135 safety gate: execute_install must REFUSE a bare-zImage kernel
    # for UBI_CREATE_INACTIVE BEFORE any kernel write or slot flip.
    import hashlib as _h
    from types import SimpleNamespace

    from dcent_toolbox.core.installer import (
        InstallPlan,
        MinerIdentity,
        execute_install,
    )

    rootfs = b"hsqs" + b"\x00" * 4096
    # bare ARM zImage (magic 0x016f2818, NOT uImage/FIT) — the .135 brick artifact
    bad_kernel = b"\x00\x00\xa0\xe1" * 9 + b"\x18\x28\x6f\x01" + b"\x00" * 1024
    pkg = SimpleNamespace(
        rootfs=rootfs,
        rootfs_sha256=_h.sha256(rootfs).hexdigest(),
        kernel=bad_kernel,
        kernel_sha256=_h.sha256(bad_kernel).hexdigest(),
        signature_status="unsigned",
        has_manifest=True,
        manifest=SimpleNamespace(
            board_family="am1", board_target="am1-s9",
            version="0.9.0", model="am1-s9", package_type="sysupgrade",
        ),
    )

    plan = InstallPlan(
        miner=Miner(ip="203.0.113.138"),
        method=InstallMethod.UBI_CREATE_INACTIVE,
        source_firmware="braiinsos",
    )
    plan.target_mtd = 8
    plan.needs_kernel = True
    plan.needs_uboot_env = False
    plan.planner_outcome = "supported"
    plan.board_family = "am1"
    plan.identity = MinerIdentity(
        mac="0a:df:04:ba:06:92", hwid="0a:df:04:ba:06:92",
        model="Antminer S9", hostname="",
    )
    plan._accept_unsigned_package_lab_only = True

    class _S:
        user = "root"
        password = "root"

        def __init__(self):
            self.uploads = []
            self.cmds = []
            self._connected = True

        async def exec_command(self, cmd, timeout=30.0):
            self.cmds.append(cmd)
            if "df -Pk /data" in cmd:
                return 0, "500000"
            if ".dcent_stage_check" in cmd:
                return 0, "yes"
            return 0, ""

        async def exec_streaming(self, *a, **k):
            raise AssertionError("must NOT reach the stage1 launch with a bad kernel")

        async def upload_bytes(self, data, path, mode=0o644):
            self.uploads.append(path)

        def close(self):
            self._connected = False

        @property
        def is_connected(self):
            return self._connected

    sess = _S()

    async def _conn(ip, pw):
        return sess

    monkeypatch.setattr(installer, "_try_ssh_connect", _conn)

    result = asyncio.run(
        execute_install(Miner(ip="203.0.113.138"), plan, pkg, password="root")
    )
    assert result.success is False
    assert "bootm-able" in result.error
    # Refused BEFORE writing the kernel and BEFORE any slot flip.
    assert not any("kernel.bin" in u for u in sess.uploads)
    assert not any("fw_setenv" in c for c in sess.cmds)


def test_resume_committed_inactive_slot_verifies_only_never_re_drives(monkeypatch):
    # Review MEDIUM: a COMMITTED inactive-slot resume must VERIFY ONLY — it must
    # NOT re-drive the destructive stage1 (which the running-slot guard would
    # catch and turn into a false FAILURE on a healthy committed unit).
    from dcent_toolbox.core.installer import (
        RESUME_SKIP_COMPLETED,
        InstallPlan,
        ResumePhase,
        ResumeState,
        resume_install,
    )

    plan = InstallPlan(
        miner=Miner(ip="203.0.113.135"),
        method=InstallMethod.UBI_CREATE_INACTIVE,
        source_firmware="braiinsos",
    )
    plan.target_mtd = 8
    plan.planner_outcome = "supported"

    async def _fake_detect(miner, plan_, password="", session_factory=None):
        return ResumeState(
            phase=ResumePhase.COMMITTED,
            resume_decision=RESUME_SKIP_COMPLETED,
            safe_to_resume=True,
            method=plan_.method,
            detail="env points at target slot",
            evidence=["fw_printenv firmware=2"],
        )

    monkeypatch.setattr(installer, "detect_install_resume_state", _fake_detect)

    executor_calls = []

    async def _executor(*a, **k):
        executor_calls.append(k)
        raise AssertionError("executor must NOT be re-driven on a committed inactive-slot resume")

    sess = _FakeSession(
        {"/etc/dcentos-version": (0, "DCENT_OS v1.0\n---DCENT---\nfirmware=2")}
    )

    async def _factory(ip, pwd):
        return sess

    result = asyncio.run(
        resume_install(
            plan.miner, plan, package=None,
            session_factory=_factory, execute_install_fn=_executor,
        )
    )
    assert result.success is True
    assert "DCENT_OS v1.0" in result.post_verify
    assert executor_calls == []  # the destructive executor was never re-driven
