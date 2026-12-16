# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Generate on-miner stage1.sh scripts per InstallPlan.

Stage1.sh runs LOCALLY on the miner via nohup (SSH-drop safe).
This is the critical safety pattern: if SSH drops during a NAND write,
the nohup'd script continues to completion.

install methods / script variants:
  UBI_REPLACE         — BraiinsOS/VNish-with-UBI: ubiupdatevol rootfs only
                        (only safe when the existing rootfs volume is big enough)
  UBI_CREATE          — 10-partition layout without UBI: erase, ubiformat, create volumes
  UBI_CREATE_INACTIVE — running custom-fw (BraiinsOS/LuxOS/VNish): build a fresh,
                        correctly-sized UBI on the INACTIVE slot (ubi1) while the
                        live slot (ubi0) stays as rollback; firmware var flipped
                        via fw_setenv by the orchestrator (no raw mtd4 erase)
  SYSUPGRADE          — DCENTos: write inactive A/B slot, swap env

Note: RAW_NAND_STOCK (stock 3-partition layout) is intentionally NOT supported.
Stock Bitmain's 3-partition NAND layout cannot host DCENTos without a complete
boot chain replacement. Users must install BraiinsOS first (creates 10-partition
layout) or use the SD card install method.

AMLOGIC_ROOTFS_WINDOW is handled directly by installer.py. It writes the
Amlogic uImage rootfs window, verifies readback, and does not reboot.

Safety invariants enforced in ALL generated scripts:
  - U-Boot env (mtd4) written LAST (atomic commit point)
  - Never touch mtd5 (miner_cfg) or mtd9 (factory)
  - SHA256 verification of uploaded files before any NAND write
  - Mining daemons stopped before NAND writes; normal flash airflow is bounded
    to home-safe PWM, with full fan blast only behind an explicit emergency env
  - UBI volume name verified before write
  - Progress markers: DCENT_PROGRESS:pct:msg, DCENT_STAGE:name, DCENT_ERROR:msg
"""

from __future__ import annotations
from dcent_toolbox.core.s9_env_commit import COMMIT as _S9_ENV_COMMIT, build_preflight as _s9_env_preflight

from enum import Enum
import re
from dcent_toolbox.core.s9_carrier_staging import CarrierWorkspace, render_child_admission as _carrier_workspace_guard
from dcent_toolbox.core import s9_carrier_recovery as _carrier_recovery
from dcent_toolbox.core.uboot_env import S9_PARTITION_RECOVERY, S9_FIRST_INSTALL_RECOVERY_FIT_SHA256

# Board families whose U-Boot env partition (/dev/mtd4) is a weak-ECC
# pl35x-nand and MUST NEVER be flipped with raw dd/flash_erase/nandwrite.
# The AM2 control board (Zynq 7007S, Micron MT29F2G08, pl35x-nand) was
# bricked TWICE by the raw erase-both-then-rewrite env-flip (the lab units
# corruption class). The proven-safe AM2 env flip is fw_setenv (libubootenv,
# redundant-copy-atomic) via the on-device target sysupgrade — see
#  and the project docs.
#
# This is a DEFENSE-IN-DEPTH gate in the script GENERATOR itself: the
# planner (installer.py::create_install_plan) already routes every AM2 path
# to InstallMethod.TARGET_SYSUPGRADE (which generates NO stage1.sh and uses
# the on-device fw_setenv writer) or to runtime-only — so build_stage1 is
# never reached with a raw-mtd4 method on AM2 in normal flow. This guard
# makes that invariant STRUCTURAL: even if a future planner change regressed
# and routed an AM2 board to UBI_REPLACE/UBI_CREATE/SYSUPGRADE/STOCK_PHASE2, the
# raw env-flip template can never be emitted for a weak-ECC family — build_stage1
# raises instead. am1-s9 (healthy NAND, NOT weak-ECC) is intentionally NOT in
# this set: its stock phase2 commit now uses the held redundant fw_setenv writer.
WEAK_ECC_ENV_BOARD_FAMILIES = frozenset({"am2"})


class InstallMethod(str, Enum):
    UBI_REPLACE = "ubi_replace"
    UBI_CREATE = "ubi_create"
    # In-place A/B install of DCENT_OS onto the INACTIVE firmware slot of a
    # running custom-firmware Zynq unit (BraiinsOS / LuxOS / VNish-on-UBI). The
    # live slot (ubi0) is never touched, so it remains a byte-intact rollback;
    # the fresh UBI is built on the inactive mtd attached as ubi1, and the
    # U-Boot `firmware` slot var is flipped atomically via fw_setenv by the
    # orchestrator AFTER the rootfs write verifies (no raw /dev/mtd4 erase).
    # This is the direct (no revert-to-stock) path that fixes the
    # rootfs-too-large-for-the-existing-volume failure of UBI_REPLACE by
    # creating a correctly-sized rootfs volume from scratch.
    UBI_CREATE_INACTIVE = "ubi_create_inactive"
    SYSUPGRADE = "sysupgrade"
    AMLOGIC_ROOTFS_WINDOW = "amlogic_rootfs_window"
    STOCK_PHASE1 = "stock_phase1"  # Boot chain flash (stock 3-partition → new U-Boot)
    STOCK_PHASE2 = "stock_phase2"  # UBI create + rootfs (after reboot into 10-partition layout)
    # Phase 1A (2026-05-15) — Used by the am2 S19j Pro Zynq persistent-lab
    # route. Flow runs the on-miner `dcent_sysupgrade` against an uploaded
    # sysupgrade tarball, then polls `/tmp/s99verify.json` for V1-V14 proof.
    # The dispatcher is in installer.py (calls write_target_sysupgrade in
    # unlocks/firmware_backup.py); stage1.sh is NOT generated for this
    # method (the on-miner sysupgrade is itself the atomic flow).
    TARGET_SYSUPGRADE = "target_sysupgrade"
    # Authenticated staged S9 updater owns health/SafeOff/provisioning. Never
    # render this route through the legacy stage1/raw-environment templates.
    S9_STOCK95_SYSUPGRADE = "s9_stock95_sysupgrade"
    # Authenticated AM2 dual-UBI (BraiinsOS/LuxOS) and 8-part stock first-install
    # capsules executed directly via am2_first_install_executor / am2_stock8_executor.
    AM2_FIRST_INSTALL = "am2_first_install"
    AM2_STOCK8_FIRST_INSTALL = "am2_stock8_first_install"
    # Host-driven 7-MTD Amlogic UBIFS nvdata A/B install (strictly disjoint from
    # 6-MTD rootfs-window; never writes mtd0..mtd5).
    AMLOGIC_7MTD_NVDATA_UBIFS = "amlogic_7mtd_nvdata_ubifs"
    # Reversible Sophgo CV1835 /nvdata service or p3 minerfs overlay (never
    # touches fip.bin, gpt.img, mmcblk0boot0/1, or RSA-locked mmcblk0p1).
    CV1835_NVDATA_OVERLAY = "cv1835_nvdata_overlay"


# ── Common script header ────────────────────────────────────────────────────

_HEADER = r'''#!/bin/sh
# DCENTos stage1.sh — generated by dcent-toolbox
# D-Central Technologies, 2026
#
# SAFETY: This script is launched via nohup. If SSH drops, it continues.
# DO NOT run NAND operations via individual SSH commands — that bricks on disconnect.

set -e

progress() { echo "DCENT_PROGRESS:$1:$2"; }
stage()    { echo "DCENT_STAGE:$1"; }
error()    { echo "DCENT_ERROR:$1"; exit 1; }

# /data, not /tmp — S9 /tmp is a 64 MB tmpfs; rootfs.squashfs (~21 MB)
# plus extracted artifacts crowds it. /data is per-slot UBI (S9) or
# persistent eMMC/NAND (Amlogic). See feedback_sysupgrade_tmp_too_small.md.
STAGING="/data/dcent_install"
'''

# ── SHA256 verification block ───────────────────────────────────────────────

_VERIFY_ROOTFS = r'''
# Verify rootfs SHA256
stage "verify"
progress 5 "Verifying rootfs integrity"
if ! command -v sha256sum >/dev/null 2>&1; then
    error "sha256sum not found — cannot verify uploaded files"
fi
ACTUAL_SHA=$(sha256sum "$STAGING/rootfs.squashfs" | cut -d' ' -f1)
if [ "$ACTUAL_SHA" != "{rootfs_sha256}" ]; then
    error "Rootfs SHA256 mismatch: expected {rootfs_sha256}, got $ACTUAL_SHA"
fi
progress 10 "Rootfs verified"
'''

_VERIFY_KERNEL = r'''
KERNEL_SHA=$(sha256sum "$STAGING/kernel.bin" | cut -d' ' -f1)
if [ "$KERNEL_SHA" != "{kernel_sha256}" ]; then
    error "Kernel SHA256 mismatch: expected {kernel_sha256}, got $KERNEL_SHA"
fi
'''

_VERIFY_UBOOT_ENV = r'''
ENV_SHA=$(sha256sum "$STAGING/uboot_env.bin" | cut -d' ' -f1)
if [ "$ENV_SHA" != "{env_sha256}" ]; then
    error "U-Boot env SHA256 mismatch: expected {env_sha256}, got $ENV_SHA"
fi
'''

_VERIFY_INSTALL_INTENT = r'''
INTENT_SHA=$(sha256sum "$STAGING/install_intent.json" | cut -d' ' -f1)
if [ "$INTENT_SHA" != "{install_intent_sha256}" ]; then
    error "Install intent SHA256 mismatch: expected {install_intent_sha256}, got $INTENT_SHA"
fi
'''

# ── Stop daemons + fan safety ──────────────────────────────────────────────

_STOP_DAEMONS = r'''
# Stop mining daemons
stage "stop_daemons"
progress 15 "Stopping mining daemons"
for proc in bosminer cgminer bmminer dcentrald dashd antminer_monitor bos_monitor vnish_agent vnishd monitor-ipsig; do
    pid=$(pidof $proc 2>/dev/null) && kill $pid 2>/dev/null || true
done
sleep 2
# SIGKILL any survivors (VNish watchdogs may restart daemons)
for proc in bosminer cgminer bmminer dcentrald dashd vnish_agent vnishd; do
    pid=$(pidof $proc 2>/dev/null) && kill -9 $pid 2>/dev/null || true
done

# Normal flash airflow stays bounded for home/space-heater installs. The safety
# order is stop mining work producers before raising noise: stopped daemons
# first, then a modest fan cap. Full-speed fan blast is reserved for an
# explicit lab/emergency override.
DCENT_STAGE1_FAN_PWM_SYSFS="${DCENT_STAGE1_FAN_PWM_SYSFS:-77}"   # 30% of 255
DCENT_STAGE1_FAN_PWM_FPGA="${DCENT_STAGE1_FAN_PWM_FPGA:-38}"     # 30% of 127
if [ "${DCENT_STAGE1_EMERGENCY_FAN_FULL:-0}" = "1" ]; then
    DCENT_STAGE1_FAN_PWM_SYSFS=255
    DCENT_STAGE1_FAN_PWM_FPGA=127
fi

# Method 1: sysfs hwmon (BraiinsOS with hwmon driver)
for fan_pwm in /sys/class/hwmon/hwmon*/pwm*; do
    [ -w "$fan_pwm" ] && echo "$DCENT_STAGE1_FAN_PWM_SYSFS" > "$fan_pwm" 2>/dev/null || true
done
# Method 2: BraiinsOS FPGA GPIO fan override. It is full-speed-only on known
# targets, so normal home installs leave it untouched.
if [ "${DCENT_STAGE1_EMERGENCY_FAN_FULL:-0}" = "1" ] && [ -w /sys/class/gpio/gpio947/value ]; then
    echo 1 > /sys/class/gpio/gpio947/value 2>/dev/null || true
fi
# Method 3: Direct FPGA fan register via devmem (stock/VNish)
# FPGA fan PWM at 0x42800000: offset 0x10=PWM0, 0x14=PWM1, 7-bit (127=max)
if command -v devmem >/dev/null 2>&1; then
    devmem 0x42800010 32 "$DCENT_STAGE1_FAN_PWM_FPGA" 2>/dev/null || true
    devmem 0x42800014 32 "$DCENT_STAGE1_FAN_PWM_FPGA" 2>/dev/null || true
fi

if [ "${DCENT_STAGE1_EMERGENCY_FAN_FULL:-0}" = "1" ]; then
    progress 20 "Daemons stopped, emergency full-speed fan override applied"
else
    progress 20 "Daemons stopped, flash fan PWM capped"
fi
'''

# ── UBI volume name verification ──────────────────────────────────────────

_VERIFY_UBI_VOLUME_NAME = r'''
# Verify ubi0_1 is the rootfs volume (not kernel or overlay)
VOL_NAME=$(cat /sys/class/ubi/ubi0_1/name 2>/dev/null || echo "UNKNOWN")
if [ "$VOL_NAME" != "rootfs" ]; then
    error "ubi0_1 is '$VOL_NAME', expected 'rootfs' — non-standard UBI layout, aborting"
fi
'''

# ── UBI_REPLACE method ─────────────────────────────────────────────────────

_UBI_REPLACE_BODY = r'''
# Method: UBI rootfs replacement (BraiinsOS-compatible, safest path)
''' + _VERIFY_UBI_VOLUME_NAME + r'''
stage "flash_rootfs"
progress 30 "Writing rootfs to UBI volume 1 (rootfs)"
ubiupdatevol /dev/ubi0_1 "$STAGING/rootfs.squashfs" || error "ubiupdatevol failed"
# A successful ubiupdatevol exit proves only that UBI accepted the update.
# Read back exactly the uploaded payload length and bind the persisted bytes to
# the already-verified staging image before clearing overlay or reporting
# completion. This keeps an in-place update from rebooting into a silent
# bad-PEB/truncated rootfs.
RF_SIZE=$(wc -c < "$STAGING/rootfs.squashfs" | tr -d '[:space:]')
RF_SRC=$(sha256sum "$STAGING/rootfs.squashfs" | cut -d' ' -f1)
RF_RB=$(dd if=/dev/ubi0_1 2>/dev/null | head -c "$RF_SIZE" | sha256sum | cut -d' ' -f1)
if [ "$RF_RB" != "$RF_SRC" ]; then
    error "UBI replace rootfs readback mismatch on ubi0_1 (got $RF_RB, expected $RF_SRC)"
fi
echo "DCENT_UBI_REPLACE_READBACK_OK label=rootfs bytes=$RF_SIZE sha256=$RF_RB device=/dev/ubi0_1"
progress 70 "Rootfs written + readback-verified"

# Clear overlay for clean boot
stage "clear_overlay"
progress 75 "Clearing overlay"
if [ -c /dev/ubi0_2 ]; then
    ubiupdatevol /dev/ubi0_2 -t 2>/dev/null || true
    # Verify overlay is cleared (VNish artifact removal)
    OVERLAY_BYTES=$(cat /sys/class/ubi/ubi0_2/data_bytes 2>/dev/null || echo -1)
    [ "$OVERLAY_BYTES" = "0" ] || echo "DCENT_WARNING:overlay not fully cleared ($OVERLAY_BYTES bytes remain)"
fi
progress 80 "Overlay cleared"
'''

# ── UBI_CREATE method ──────────────────────────────────────────────────────

_UBI_CREATE_BODY = r'''
# Method: Create new UBI on mtd{target_mtd} (full repartition)
stage "detach_ubi"
progress 25 "Detaching existing UBI"
ubidetach -m {target_mtd} 2>/dev/null || true

stage "format_ubi"
progress 30 "Formatting mtd{target_mtd} for UBI"
ubiformat /dev/mtd{target_mtd} -y -q || error "ubiformat failed on mtd{target_mtd}"
progress 40 "UBI formatted"

stage "attach_ubi"
progress 42 "Attaching UBI"
ubiattach -m {target_mtd} -d 0 || error "ubiattach failed"
progress 45 "UBI attached"

# Create volumes
stage "create_volumes"
progress 48 "Creating kernel volume"
ubimkvol /dev/ubi0 -N kernel -s 8MiB || error "ubimkvol kernel failed"

progress 50 "Creating rootfs volume"
ubimkvol /dev/ubi0 -N rootfs -s 20MiB || error "ubimkvol rootfs failed"

progress 52 "Creating overlay volume"
ubimkvol /dev/ubi0 -N rootfs_data -m || error "ubimkvol rootfs_data failed"
progress 55 "UBI volumes created"

# Flash kernel if provided
{kernel_flash_block}

# Flash rootfs
stage "flash_rootfs"
progress 60 "Writing rootfs to UBI"
ubiupdatevol /dev/ubi0_1 "$STAGING/rootfs.squashfs" || error "ubiupdatevol rootfs failed"
# Readback-verify the rootfs volume against the uploaded squashfs BEFORE the
# U-Boot env commit (mirrors _STOCK_PHASE2_BODY / _UBI_CREATE_INACTIVE_BODY). A
# silent bad-PEB write returns 0 but yields a corrupt squashfs — abort before
# the env flip flips the boot selector onto an unbootable slot.
RF_SIZE=$(wc -c < "$STAGING/rootfs.squashfs")
RF_SRC=$(sha256sum "$STAGING/rootfs.squashfs" | cut -d' ' -f1)
RF_RB=$(dd if=/dev/ubi0_1 2>/dev/null | head -c "$RF_SIZE" | sha256sum | cut -d' ' -f1)
if [ "$RF_RB" != "$RF_SRC" ]; then
    error "rootfs readback mismatch on ubi0_1 (got $RF_RB, expected $RF_SRC) — aborting before the env flip"
fi
echo "DCENT_UBI_CREATE_READBACK_OK label=rootfs bytes=$RF_SIZE sha256=$RF_RB device=/dev/ubi0_1"
progress 75 "Rootfs written + readback-verified"
'''

_KERNEL_FLASH_UBI = r'''
stage "flash_kernel"
progress 57 "Writing kernel to UBI"
ubiupdatevol /dev/ubi0_0 "$STAGING/kernel.bin" || error "ubiupdatevol kernel failed"
# Readback-verify the kernel volume BEFORE the env commit (mirrors
# _KERNEL_FLASH_UBI_INACTIVE). A corrupt/truncated kernel would hang bootm, so
# abort before the slot flip on a mismatch.
K_SIZE=$(wc -c < "$STAGING/kernel.bin")
K_SRC=$(sha256sum "$STAGING/kernel.bin" | cut -d' ' -f1)
K_RB=$(dd if=/dev/ubi0_0 2>/dev/null | head -c "$K_SIZE" | sha256sum | cut -d' ' -f1)
if [ "$K_RB" != "$K_SRC" ]; then
    error "kernel readback mismatch on ubi0_0 (got $K_RB, expected $K_SRC) — aborting before the env flip"
fi
echo "DCENT_UBI_CREATE_READBACK_OK label=kernel bytes=$K_SIZE sha256=$K_RB device=/dev/ubi0_0"
progress 59 "Kernel written + readback-verified"
'''

# ── UBI_CREATE_INACTIVE method (in-place A/B onto the inactive slot) ─────────
#
# Reformats the INACTIVE firmware slot (mtd{target_mtd}) and builds a fresh,
# correctly-sized UBI volume set on it, attached as ubi{ubi_dev} (ubi1) so the
# running firmware on ubi0 is never disturbed. The U-Boot `firmware` slot var
# is NOT flipped here — the orchestrator does that atomically with fw_setenv
# after this script verifies, so an interrupted run can never select a
# half-written slot (the unit just reboots back into the intact live slot).

_UBI_CREATE_INACTIVE_BODY = r'''
# Method: fresh UBI on the INACTIVE firmware slot (mtd{target_mtd} -> ubi{ubi_dev}).
# The running firmware stays on ubi0, untouched, as the rollback.
stage "guard_inactive_slot"
progress 23 "Verifying mtd{target_mtd} is the INACTIVE slot"
# Hard guard: never format the slot the running rootfs booted from.
RUNNING_MTD=$(cat /sys/class/ubi/ubi0/mtd_num 2>/dev/null || echo "")
if [ "$RUNNING_MTD" = "{target_mtd}" ]; then
    error "Refusing to format mtd{target_mtd}: it is the RUNNING firmware slot (ubi0)"
fi

stage "verify_fpga"
progress 24 "Verifying inactive-slot FPGA bitstream (mtd{inactive_fpga_mtd}) is present"
# The inactive firmware slot boots its OWN fpga partition (U-Boot's
# firmware_select sets bitstream=fpga${firmware}). BraiinsOS populates BOTH fpga
# slots identically, so we VERIFY the inactive fpga already holds a bitstream
# rather than blindly rewriting it — a raw NAND rewrite risks a bad-block
# corruption that would hang the boot at `fpga loadb`, and there is nothing to
# gain when it is already valid. If it is blank/erased we REFUSE: abort with the
# running slot fully intact rather than flip onto a slot that cannot load the
# FPGA. (od/xxd are absent on BusyBox; count non-0xFF bytes in the first 64 KiB —
# a blank/erased partition is all 0xFF.) NAND tools live in /usr/sbin.
export PATH="$PATH:/usr/sbin:/sbin"
nanddump -f /tmp/dcent_fpgachk.bin --omitoob -l 0x10000 /dev/mtd{inactive_fpga_mtd} 2>/dev/null || error "nanddump inactive fpga (mtd{inactive_fpga_mtd}) failed"
FPGA_NONFF=$(tr -d '\377' < /tmp/dcent_fpgachk.bin | wc -c)
rm -f /tmp/dcent_fpgachk.bin
if [ "${FPGA_NONFF:-0}" -lt 4096 ]; then
    error "inactive fpga (mtd{inactive_fpga_mtd}) looks blank/erased (only ${FPGA_NONFF} non-0xFF bytes in first 64KiB) — refusing to flip onto a slot that cannot load the FPGA bitstream"
fi
progress 26 "Inactive-slot FPGA bitstream present"

stage "detach_target_ubi"
progress 25 "Detaching any stale UBI on the inactive slot"
ubidetach -m {target_mtd} 2>/dev/null || true
ubidetach -d {ubi_dev} 2>/dev/null || true

stage "format_ubi"
progress 30 "Formatting mtd{target_mtd} for UBI"
ubiformat /dev/mtd{target_mtd} -y -q || error "ubiformat failed on mtd{target_mtd}"
progress 40 "UBI formatted"

stage "attach_ubi"
progress 42 "Attaching mtd{target_mtd} as ubi{ubi_dev}"
ubiattach -m {target_mtd} -d {ubi_dev} || error "ubiattach mtd{target_mtd} -> ubi{ubi_dev} failed"
# Re-confirm the attach mapped the intended inactive mtd before ANY volume write.
ATTACHED_MTD=$(cat /sys/class/ubi/ubi{ubi_dev}/mtd_num 2>/dev/null || echo "")
if [ "$ATTACHED_MTD" != "{target_mtd}" ]; then
    error "ubi{ubi_dev} attached to mtd$ATTACHED_MTD, expected mtd{target_mtd} — aborting"
fi
progress 45 "UBI attached"

stage "create_volumes"
progress 48 "Creating kernel volume"
ubimkvol /dev/ubi{ubi_dev} -N kernel -s 8MiB || error "ubimkvol kernel failed"
progress 50 "Creating rootfs volume ({rootfs_vol_size})"
ubimkvol /dev/ubi{ubi_dev} -N rootfs -s {rootfs_vol_size} || error "ubimkvol rootfs failed"
progress 52 "Creating overlay volume"
ubimkvol /dev/ubi{ubi_dev} -N rootfs_data -m || error "ubimkvol rootfs_data failed"
progress 55 "UBI volumes created"

# Volume ORDER is load-bearing: U-Boot mounts the rootfs by volume INDEX
# (root=/dev/ubiblock0_1), so rootfs MUST be the 2nd volume created
# (kernel=id0, rootfs=id1, rootfs_data=id2). Confirm before any write — a
# future reorder of the ubimkvol calls would otherwise silently break boot.
ROOTFS_VOL_NAME=$(cat /sys/class/ubi/ubi{ubi_dev}_1/name 2>/dev/null || echo UNKNOWN)
if [ "$ROOTFS_VOL_NAME" != "rootfs" ]; then
    error "ubi{ubi_dev}_1 is '$ROOTFS_VOL_NAME', expected 'rootfs' — UBI volume order wrong, aborting before write"
fi

# Flash kernel if provided
{kernel_flash_block}

# Flash rootfs
stage "flash_rootfs"
progress 60 "Writing rootfs to ubi{ubi_dev}_1"
ubiupdatevol /dev/ubi{ubi_dev}_1 "$STAGING/rootfs.squashfs" || error "ubiupdatevol rootfs failed"
# Readback-verify the rootfs volume against the uploaded squashfs before commit.
RF_SIZE=$(wc -c < "$STAGING/rootfs.squashfs")
RF_SRC=$(sha256sum "$STAGING/rootfs.squashfs" | cut -d' ' -f1)
RF_RB=$(dd if=/dev/ubi{ubi_dev}_1 2>/dev/null | head -c "$RF_SIZE" | sha256sum | cut -d' ' -f1)
if [ "$RF_RB" != "$RF_SRC" ]; then
    error "rootfs readback mismatch on ubi{ubi_dev}_1 (got $RF_RB, expected $RF_SRC) — aborting before the slot flip"
fi
echo "DCENT_UBI_CREATE_INACTIVE_READBACK_OK label=rootfs bytes=$RF_SIZE sha256=$RF_RB device=/dev/ubi{ubi_dev}_1"
progress 75 "Rootfs written + readback-verified on inactive slot"
'''

_KERNEL_FLASH_UBI_INACTIVE = r'''
stage "flash_kernel"
progress 57 "Writing kernel (bootm-able) to ubi{ubi_dev}_0"
ubiupdatevol /dev/ubi{ubi_dev}_0 "$STAGING/kernel.bin" || error "ubiupdatevol kernel failed"
# Readback-verify the new slot's kernel volume against the uploaded kernel (the
# orchestrator already confirmed the source is a bootm-able uImage/FIT). A
# mismatch (e.g. a bad PEB) would hang the boot, so abort BEFORE the slot flip.
K_SIZE=$(wc -c < "$STAGING/kernel.bin")
K_SRC=$(sha256sum "$STAGING/kernel.bin" | cut -d' ' -f1)
K_RB=$(dd if=/dev/ubi{ubi_dev}_0 2>/dev/null | head -c "$K_SIZE" | sha256sum | cut -d' ' -f1)
if [ "$K_RB" != "$K_SRC" ]; then
    error "kernel readback mismatch on ubi{ubi_dev}_0 (got $K_RB, expected $K_SRC) — aborting before the slot flip"
fi
echo "DCENT_UBI_CREATE_INACTIVE_READBACK_OK label=kernel bytes=$K_SIZE sha256=$K_RB device=/dev/ubi{ubi_dev}_0"
progress 59 "Kernel written + readback-verified"
'''

_PERSIST_INSTALL_INTENT_UBI_INACTIVE = r'''
if [ -f "$STAGING/install_intent.json" ]; then
    stage "persist_install_intent"
    progress 78 "Persisting install metadata"
    mkdir -p /tmp/dcent_persist
    umount /tmp/dcent_persist 2>/dev/null || true
    if mount -t ubifs ubi{ubi_dev}:rootfs_data /tmp/dcent_persist 2>/dev/null; then
        mkdir -p /tmp/dcent_persist/dcent || error "mkdir /dcent in rootfs_data failed"
        cp "$STAGING/install_intent.json" /tmp/dcent_persist/dcent/install_intent.json || error "copy install_intent failed"
        sync
        umount /tmp/dcent_persist 2>/dev/null || true
        progress 79 "Install metadata saved"
    else
        echo "DCENT_WARNING:failed to mount rootfs_data for install intent"
    fi
fi
'''

# ── SYSUPGRADE method ──────────────────────────────────────────────────────

_SYSUPGRADE_BODY = r'''
# Method: A/B sysupgrade (DCENTos to DCENTos)
# Active slot: {active_slot}, writing to inactive slot: {target_slot}

stage "flash_rootfs"
progress 30 "Writing rootfs to inactive UBI volume"
# Swap to the other firmware's rootfs volume
# firmware1 = mtd7/ubi0, firmware2 = mtd8/ubi1
# We write to the INACTIVE slot
{sysupgrade_flash_block}
progress 70 "Rootfs written to inactive slot"
'''

_PERSIST_INSTALL_INTENT_UBI = r'''
if [ -f "$STAGING/install_intent.json" ]; then
    stage "persist_install_intent"
    progress 78 "Persisting install metadata"
    mkdir -p /tmp/dcent_persist
    umount /tmp/dcent_persist 2>/dev/null || true
    if mount -t ubifs ubi0:rootfs_data /tmp/dcent_persist 2>/dev/null; then
        mkdir -p /tmp/dcent_persist/dcent || error "mkdir /dcent in rootfs_data failed"
        cp "$STAGING/install_intent.json" /tmp/dcent_persist/dcent/install_intent.json || error "copy install_intent failed"
        sync
        umount /tmp/dcent_persist 2>/dev/null || true
        progress 79 "Install metadata saved"
    else
        echo "DCENT_WARNING:failed to mount rootfs_data for install intent"
    fi
fi
'''

# G1 creates this exact volume itself. Keep its persistence fence separate
# from the historical optional metadata behavior of the other install routes.
_PERSIST_INSTALL_INTENT_CARRIER = r'''
stage "persist_install_intent"
progress 78 "Persisting and verifying install metadata"
CARRIER_PERSIST="$STAGING/intent-mount"
carrier_persist_refuse() {
    error "$1; inspect owned persistence path $CARRIER_PERSIST and retained custody before recovery"
}
carrier_persist_target() {
    [ "$(cat /sys/class/ubi/ubi0/mtd_num)" = 7 ] &&
        [ "$(cat /sys/class/ubi/ubi0_2/name)" = rootfs_data ] &&
        [ "$(cat /sys/class/ubi/ubi0_2/type)" = dynamic ] &&
        [ "$(cat /sys/class/ubi/ubi0_2/corrupted)" = 0 ] || return 1
    carrier_persist_dev=$(cat /sys/class/ubi/ubi0_2/dev)
    case "$carrier_persist_dev" in *[!0-9:]*|:*|*:|*:*:*) return 1;; esac
    case "$carrier_persist_dev" in *:*) :;; *) return 1;; esac
    [ -c /dev/ubi0_2 ] && [ ! -L /dev/ubi0_2 ] || return 1
    case "$(stat -c '%u:%g:%a' /dev/ubi0_2)" in 0:0:600|0:0:640|0:0:660) :;; *) return 1;; esac
    [ "$(stat -c '%t:%T' /dev/ubi0_2)" = "$(printf '%x:%x' "${carrier_persist_dev%:*}" "${carrier_persist_dev#*:}")" ] || return 1
    printf '%s:%s\n' "$carrier_persist_dev" "$(stat -c '%d:%i' /dev/ubi0_2)"
}
carrier_persist_unmounted() {
    [ -d "$CARRIER_PERSIST" ] && [ ! -L "$CARRIER_PERSIST" ] &&
        [ "$(stat -c '%d:%i:%u:%g:%a' "$CARRIER_PERSIST")" = "$CARRIER_PERSIST_POINT" ] || return 1
    awk -v point="$CARRIER_PERSIST" '
        $2==point || index($2,point"/")==1 || $1=="ubi0:rootfs_data" || $1=="/dev/ubi0_2" { bad=1 }
        END { exit bad }' /proc/self/mounts
}
carrier_persist_mounted() {
    [ "$(carrier_persist_target)" = "$CARRIER_PERSIST_TARGET" ] &&
        [ -d "$CARRIER_PERSIST" ] && [ ! -L "$CARRIER_PERSIST" ] &&
        [ "$(stat -c '%u:%g' "$CARRIER_PERSIST")" = 0:0 ] &&
        [ "$(stat -c '%d:%i' "$CARRIER_PERSIST")" = "$CARRIER_PERSIST_MOUNT" ] || return 1
    awk -v point="$CARRIER_PERSIST" -v mode="$1" '
        function has(options,value,n,a,i) { n=split(options,a,","); for(i=1;i<=n;i++) if(a[i]==value) return 1; return 0 }
        $2==point { own++; if($1!="ubi0:rootfs_data" || $3!="ubifs" || !has($4,mode)) bad=1 }
        index($2,point"/")==1 { bad=1 }
        ($1=="ubi0:rootfs_data" || $1=="/dev/ubi0_2") && $2!=point { bad=1 }
        END { exit (bad || own!=1) }' /proc/self/mounts
}
carrier_persist_readback() {
    [ -d "$CARRIER_PERSIST/dcent" ] && [ ! -L "$CARRIER_PERSIST/dcent" ] &&
        [ "$(stat -c '%u:%g:%a' "$CARRIER_PERSIST/dcent")" = 0:0:700 ] &&
        [ -f "$CARRIER_PERSIST/dcent/install_intent.json" ] && [ ! -L "$CARRIER_PERSIST/dcent/install_intent.json" ] &&
        [ "$(stat -c '%u:%g:%a:%h' "$CARRIER_PERSIST/dcent/install_intent.json")" = 0:0:600:1 ] &&
        [ "$(stat -c %d "$CARRIER_PERSIST/dcent")" = "$(stat -c %d "$CARRIER_PERSIST")" ] &&
        [ "$(stat -c %d "$CARRIER_PERSIST/dcent/install_intent.json")" = "$(stat -c %d "$CARRIER_PERSIST")" ] &&
        [ "$(wc -c < "$CARRIER_PERSIST/dcent/install_intent.json")" = "$INTENT_SIZE" ] &&
        [ "$(sha256sum "$CARRIER_PERSIST/dcent/install_intent.json" | cut -d' ' -f1)" = '{install_intent_sha256}' ]
}
CARRIER_PERSIST_TARGET=$(carrier_persist_target) || carrier_persist_refuse "G1 rootfs_data identity differs"
mkdir "$CARRIER_PERSIST" || carrier_persist_refuse "G1 persistence mountpoint already exists"
chmod 700 "$CARRIER_PERSIST" || carrier_persist_refuse "G1 persistence mountpoint permissions"
[ "$(stat -c '%u:%g:%a' "$CARRIER_PERSIST")" = 0:0:700 ] &&
    [ "$(stat -c %d "$CARRIER_PERSIST")" = "$(stat -c %d "$STAGING")" ] || carrier_persist_refuse "G1 persistence point left the private workspace"
CARRIER_PERSIST_POINT=$(stat -c '%d:%i:%u:%g:%a' "$CARRIER_PERSIST")
carrier_persist_unmounted || carrier_persist_refuse "G1 rootfs_data or persistence point is already mounted"
INTENT_SIZE=$(wc -c < "$STAGING/install_intent.json")
mount -t ubifs ubi0:rootfs_data "$CARRIER_PERSIST" || carrier_persist_refuse "G1 rootfs_data rw mount failed"
CARRIER_PERSIST_MOUNT=$(stat -c '%d:%i' "$CARRIER_PERSIST")
carrier_persist_mounted rw || carrier_persist_refuse "G1 rootfs_data rw mount identity differs"
mkdir "$CARRIER_PERSIST/dcent" || carrier_persist_refuse "G1 metadata directory already exists"
cp "$STAGING/install_intent.json" "$CARRIER_PERSIST/dcent/install_intent.json" || carrier_persist_refuse "G1 install intent copy failed"
chmod 600 "$CARRIER_PERSIST/dcent/install_intent.json" || carrier_persist_refuse "G1 install intent permissions"
carrier_persist_readback || carrier_persist_refuse "G1 install intent rw readback differs"
sync || carrier_persist_refuse "G1 install intent sync failed"
carrier_persist_mounted rw || carrier_persist_refuse "G1 owned rw mount changed before unmount"
umount "$CARRIER_PERSIST" || carrier_persist_refuse "G1 owned rw unmount failed"
carrier_persist_unmounted || carrier_persist_refuse "G1 rw unmount did not restore the owned point"
# Remount after the clean close: a page-cache-only read cannot complete G1.
mount -t ubifs -o ro ubi0:rootfs_data "$CARRIER_PERSIST" || carrier_persist_refuse "G1 rootfs_data ro remount failed"
CARRIER_PERSIST_MOUNT=$(stat -c '%d:%i' "$CARRIER_PERSIST")
carrier_persist_mounted ro && carrier_persist_readback || carrier_persist_refuse "G1 persistent install intent readback differs"
carrier_persist_mounted ro || carrier_persist_refuse "G1 owned ro mount changed before unmount"
umount "$CARRIER_PERSIST" || carrier_persist_refuse "G1 owned ro unmount failed"
carrier_persist_unmounted || carrier_persist_refuse "G1 ro unmount did not restore the owned point"
rmdir "$CARRIER_PERSIST" || carrier_persist_refuse "G1 owned persistence point is not empty"
echo "DCENT_STOCK_PHASE2_READBACK_OK label=install-intent bytes=$INTENT_SIZE sha256={install_intent_sha256} device=/dev/ubi0_2"
progress 79 "Install metadata persisted, read back and unmounted"
'''

_PERSIST_INSTALL_INTENT_SYSUPGRADE = r'''
if [ -f "$STAGING/install_intent.json" ]; then
    stage "persist_install_intent"
    progress 78 "Persisting install metadata"
    if [ ! -e /sys/class/ubi/ubi1_2 ]; then
        ubiattach -m {target_mtd_num} -d 1 2>/dev/null || true
    fi
    if [ -e /sys/class/ubi/ubi1_2 ]; then
        dev=$(cat /sys/class/ubi/ubi1_2/dev 2>/dev/null)
        if [ -n "$dev" ]; then
            major=${dev%%:*}
            minor=${dev##*:}
            mknod -m 660 /dev/ubi1_2 c "$major" "$minor" 2>/dev/null || true
        fi
        mkdir -p /tmp/inactive_data
        if mount -t ubifs ubi1:rootfs_data /tmp/inactive_data 2>/dev/null; then
            mkdir -p /tmp/inactive_data/dcent || error "mkdir inactive /dcent failed"
            cp "$STAGING/install_intent.json" /tmp/inactive_data/dcent/install_intent.json || error "copy install_intent failed"
            sync
            umount /tmp/inactive_data 2>/dev/null || true
            rmdir /tmp/inactive_data 2>/dev/null || true
            ubidetach -d 1 2>/dev/null || true
            progress 79 "Install metadata saved"
        else
            echo "DCENT_WARNING:failed to mount inactive rootfs_data for install intent"
        fi
    else
        echo "DCENT_WARNING:inactive rootfs_data volume not present for install intent"
    fi
fi
'''

# ── U-Boot env flash (ALWAYS LAST) ────────────────────────────────────────

_UBOOT_ENV_FLASH = r'''
# U-Boot environment — written LAST (atomic commit point)
# Before this point: old firmware is still bootable
# After this point: new firmware will boot
stage "flash_uboot_env"
progress 85 "Writing U-Boot environment"
flash_erase /dev/mtd4 0 0 || error "flash_erase mtd4 failed"
nandwrite -p /dev/mtd4 "$STAGING/uboot_env.bin" || error "nandwrite mtd4 failed"
progress 90 "U-Boot environment written"
'''

# ── Cleanup and finish ─────────────────────────────────────────────────────

_CLEANUP = r'''
# Sync NAND writes before cleanup
sync
sync

# Cleanup staging files
stage "cleanup"
progress 92 "Cleaning up"
rm -rf "$STAGING"
progress 95 "Cleanup done"

stage "complete"
progress 100 "Installation complete — ready for reboot"
'''


# ── STOCK_PHASE1: Boot chain flash ────────────────────────────────────────
# Writes BraiinsOS FSBL, U-Boot, FPGA, kernel, env to stock NAND.
# After reboot, new U-Boot creates 10-partition layout from mtdparts= env.
# This is the ONLY method allowed to touch mtd0 and mtd2.

_STOCK_PHASE1_BODY = r'''
# Method: Stock boot chain flash (Phase 1 of stock-to-DCENT_OS)
# Writes BraiinsOS boot components to stock NAND layout (3 partitions)
export PATH="$PATH:/usr/sbin:/sbin"

stage "verify_boot_components"
progress 25 "Verifying boot components"
for f in boot.bin u-boot.img system.bit.gz fit.itb uboot_env.bin; do
    [ -f "$STAGING/$f" ] || error "Missing boot component: $f"
done

{boot_sha256_checks}

# Both FPGA gzip copies must stay within their future 2 MiB partitions.
# fpga1: [0x300000, 0x500000), fpga2: [0x500000, 0x700000).
# The primary environment begins at 0x700000. Check the actual staged file
# before the erase, even when an offline caller supplied only env hashes.
STOCK_FPGA_GZ_BYTES=$(wc -c < "$STAGING/system.bit.gz" | tr -d '[:space:]')
case "$STOCK_FPGA_GZ_BYTES" in
    ''|*[!0-9]*) error "Cannot measure FPGA gzip extent before boot erase" ;;
esac
[ "$STOCK_FPGA_GZ_BYTES" -gt 0 ] && [ "$STOCK_FPGA_GZ_BYTES" -le 2097152 ] || \
    error "FPGA gzip exceeds the 2 MiB slot or overlaps the U-Boot environment"
S9_NAND_TOOL="$STAGING/s9-nand-window"
[ -x "$S9_NAND_TOOL" ] || error "Source-bound S9 NAND window helper missing"
"$S9_NAND_TOOL" stock3-boot-check fsbl "$STAGING/boot.bin" || error "FSBL physical window check failed before erase"
"$S9_NAND_TOOL" stock3-boot-check uboot "$STAGING/u-boot.img" || error "U-Boot physical window check failed before erase"
"$S9_NAND_TOOL" check fpga1 "$STAGING/system.bit.gz" || error "FPGA1 physical capacity failed before erase"
"$S9_NAND_TOOL" check fpga2 "$STAGING/system.bit.gz" || error "FPGA2 physical capacity failed before erase"
"$S9_NAND_TOOL" stock3-boot-check fit "$STAGING/fit.itb" || error "Fallback FIT physical window check failed before erase"
"$S9_NAND_TOOL" stock3-boot-check env1 "$STAGING/uboot_env.bin" || error "Primary env physical window check failed before erase"
"$S9_NAND_TOOL" stock3-boot-check env2 "$STAGING/uboot_env.bin" || error "Redundant env physical window check failed before erase"

stage "flash_boot_chain"
progress 30 "Erasing boot partition (mtd0)"
flash_erase /dev/mtd0 0 0 || error "flash_erase mtd0 failed"
progress 35 "Writing FSBL (boot.bin)"
"$S9_NAND_TOOL" stock3-boot-program fsbl "$STAGING/boot.bin" || error "bounded FSBL write/readback failed"
progress 40 "Writing U-Boot"
"$S9_NAND_TOOL" stock3-boot-program uboot "$STAGING/u-boot.img" || error "bounded U-Boot write/readback failed"
progress 45 "Writing FPGA bitstream to both slots"
"$S9_NAND_TOOL" write fpga1 "$STAGING/system.bit.gz" || error "bounded FPGA slot 1 write/readback failed"
"$S9_NAND_TOOL" write fpga2 "$STAGING/system.bit.gz" || error "bounded FPGA slot 2 write/readback failed"

stage "flash_kernel"
progress 50 "Erasing kernel partition (mtd2)"
flash_erase /dev/mtd2 0 0 || error "flash_erase mtd2 failed"
progress 55 "Writing kernel (fit.itb)"
"$S9_NAND_TOOL" stock3-boot-program fit "$STAGING/fit.itb" || error "bounded FIT write/readback failed"

stage "flash_uboot_env"
progress 60 "Writing U-Boot environment (2 copies)"
# Write env at offset 0x700000 within mtd0 (primary copy)
"$S9_NAND_TOOL" stock3-boot-program env1 "$STAGING/uboot_env.bin" || error "bounded env primary write/readback failed"
# Write env at offset 0x720000 within mtd0 (redundant copy)
"$S9_NAND_TOOL" stock3-boot-program env2 "$STAGING/uboot_env.bin" || error "bounded env redundant write/readback failed"

stage "verify_boot_chain_readback"
progress 62 "Readback-verifying stock boot chain"
if ! command -v nanddump >/dev/null 2>&1; then
    error "nanddump not found - cannot readback-verify stock boot chain"
fi
verify_mtd_readback() {
    label="$1"
    mtd="$2"
    offset="$3"
    source="$4"
    role="$5"
    size=$(wc -c < "$source" | tr -d '[:space:]')
    src_sha=$(sha256sum "$source" | cut -d' ' -f1)
    "$S9_NAND_TOOL" stock3-boot-verify "$role" "$source" || error "$label readback mismatch or ECC fault on mtd$mtd offset=$offset"
    tmp="/tmp/dcent_stock_phase1_readback_${label}.bin"
    rm -f "$tmp"
    nanddump -f "$tmp" --omitoob -s "$offset" -l "$size" "/dev/mtd$mtd" >/dev/null 2>&1 || error "$label readback nanddump failed"
    rb_sha=$(sha256sum "$tmp" | cut -d' ' -f1)
    rm -f "$tmp"
    if [ "$rb_sha" != "$src_sha" ]; then
        error "$label readback mismatch on mtd$mtd offset=$offset (got $rb_sha, expected $src_sha)"
    fi
    echo "DCENT_STOCK_PHASE1_READBACK_OK label=$label bytes=$size sha256=$rb_sha device=/dev/mtd$mtd offset=$offset"
}
verify_mtd_readback boot-bin 0 0x0 "$STAGING/boot.bin" fsbl
verify_mtd_readback u-boot-img 0 0x80000 "$STAGING/u-boot.img" uboot
verify_mtd_readback system-bit-gz 0 0x300000 "$STAGING/system.bit.gz" fpga1
verify_mtd_readback system-bit-gz-slot2 0 0x500000 "$STAGING/system.bit.gz" fpga2
verify_mtd_readback env-primary 0 0x700000 "$STAGING/uboot_env.bin" env1
verify_mtd_readback env-redundant 0 0x720000 "$STAGING/uboot_env.bin" env2
verify_mtd_readback fit-itb 2 0x0 "$STAGING/fit.itb" fit

progress 70 "Boot chain flashed — miner needs reboot for 10-partition layout"
'''

# ── STOCK_PHASE2: UBI create + rootfs on 10-partition layout ─────────────
# Runs AFTER Phase 1 reboot. Kernel now sees 10 MTD partitions.
# Creates UBI on mtd7 (firmware1) and writes DCENT_OS rootfs.

_STOCK_PHASE2_BODY = r'''
# Method: Stock Phase 2 — UBI creation + DCENT_OS rootfs install
# Runs on 10-partition layout (after Phase 1 reboot)
export PATH="$PATH:/usr/sbin:/sbin"

stage "verify_layout"
progress 25 "Verifying exact 10-partition BraiinsOS layout"
# Exact-map gate (mirrors validate_s9_braiins_partition_map /
# nand_layout.S9_BRAIINS_EXPECTED_PARTITIONS): rows must be byte-identical
# to the S9 BraiinsOS map below BEFORE any ubiformat. A count-only gate
# used to admit 8..N rows; on the Braiins 26.10 twelve-partition map
# mtd7='stock1' and mtd8='antminer_configs' are the recover-to-stock
# regions that the ubiformat below would destroy — so anything but this
# exact table is refused fail-closed (no bypass).
EXPECTED_MTD_MAP='mtd0: 00080000 00020000 "boot"
mtd1: 00280000 00020000 "uboot"
mtd2: 00200000 00020000 "fpga1"
mtd3: 00200000 00020000 "fpga2"
mtd4: 00080000 00020000 "uboot_env"
mtd5: 00080000 00020000 "miner_cfg"
mtd6: 01600000 00020000 "recovery"
mtd7: 05f00000 00020000 "firmware1"
mtd8: 05f00000 00020000 "firmware2"
mtd9: 02400000 00020000 "factory"'
ACTUAL_MTD_MAP=$(grep '^mtd' /proc/mtd 2>/dev/null)
if [ "$ACTUAL_MTD_MAP" != "$EXPECTED_MTD_MAP" ]; then
    MTD_COUNT=$(printf '%s\n' "$ACTUAL_MTD_MAP" | grep -c '^mtd' || true)
    error "Partition map is NOT the expected S9 BraiinsOS 10-partition layout ($MTD_COUNT rows) — refusing BEFORE any NAND write. On the Braiins 26.10 twelve-partition layout mtd7='stock1' and mtd8='antminer_configs' are the recover-to-stock regions and ubiformat mtd7 would destroy them. If the rows above show exactly that twelve-row map it is RECOGNIZED but refused (install_route_status=DESIGN_ONLY — recognition is not authorization); see internal development notes Use Braiins recovery to revert to stock, then use the stock first-install route."
fi
progress 28 "10-partition BraiinsOS layout confirmed (exact map validated)"

stage "format_ubi"
progress 35 "Formatting mtd7 for UBI (firmware1)"
ubiformat /dev/mtd7 -y -q || error "ubiformat mtd7 failed"
progress 45 "UBI formatted"

stage "attach_ubi"
ubiattach -m 7 -d 0 || error "ubiattach mtd7 failed"
progress 48 "UBI attached"

stage "create_volumes"
progress 50 "Creating kernel volume (8 MiB)"
ubimkvol /dev/ubi0 -N kernel -s 8MiB || error "ubimkvol kernel failed"
progress 53 "Creating rootfs volume (20 MiB)"
ubimkvol /dev/ubi0 -N rootfs -s 20MiB || error "ubimkvol rootfs failed"
progress 56 "Creating overlay volume (remaining space)"
ubimkvol /dev/ubi0 -N rootfs_data -m || error "ubimkvol rootfs_data failed"
progress 60 "UBI volumes created"

# Write rootfs
stage "flash_rootfs"
progress 65 "Writing DCENT_OS rootfs to UBI"
ubiupdatevol /dev/ubi0_1 "$STAGING/rootfs.squashfs" || error "ubiupdatevol rootfs failed"
RF_SIZE=$(wc -c < "$STAGING/rootfs.squashfs")
RF_SRC=$(sha256sum "$STAGING/rootfs.squashfs" | cut -d' ' -f1)
RF_RB=$(dd if=/dev/ubi0_1 2>/dev/null | head -c "$RF_SIZE" | sha256sum | cut -d' ' -f1)
if [ "$RF_RB" != "$RF_SRC" ]; then
    error "stock phase2 rootfs readback mismatch on ubi0_1 (got $RF_RB, expected $RF_SRC)"
fi
echo "DCENT_STOCK_PHASE2_READBACK_OK label=rootfs bytes=$RF_SIZE sha256=$RF_RB device=/dev/ubi0_1"
progress 80 "Rootfs written + readback-verified"

# Copy kernel from fit.itb if available
if [ -f "$STAGING/kernel.bin" ]; then
    stage "flash_kernel"
    progress 82 "Writing kernel to UBI"
    ubiupdatevol /dev/ubi0_0 "$STAGING/kernel.bin" || error "ubiupdatevol kernel failed"
    K_SIZE=$(wc -c < "$STAGING/kernel.bin")
    K_SRC=$(sha256sum "$STAGING/kernel.bin" | cut -d' ' -f1)
    K_RB=$(dd if=/dev/ubi0_0 2>/dev/null | head -c "$K_SIZE" | sha256sum | cut -d' ' -f1)
    if [ "$K_RB" != "$K_SRC" ]; then
        error "stock phase2 kernel readback mismatch on ubi0_0 (got $K_RB, expected $K_SRC)"
    fi
    echo "DCENT_STOCK_PHASE2_READBACK_OK label=kernel bytes=$K_SIZE sha256=$K_RB device=/dev/ubi0_0"
    progress 85 "Kernel written + readback-verified"
fi
'''

# ── STOCK_PHASE2 U-Boot env (written to mtd4 which now exists) ──────────

_STOCK_PHASE2_ENV_FLASH = _S9_ENV_COMMIT


def build_stage1(
    method: InstallMethod,
    rootfs_sha256: str,
    kernel_sha256: str | None = None,
    env_sha256: str | None = None,
    install_intent_sha256: str | None = None,
    target_mtd: int = 7,
    active_slot: str = "1",
    has_kernel: bool = False,
    has_uboot_env: bool = True,
    has_install_intent: bool = False,
    boot_sha256s: dict[str, str] | None = None,
    board_family: str | None = None,
    ubi_dev: int = 0,
    rootfs_vol_size: str = "20MiB",
    env_source: dict[str, str] | None = None,
    env_updates: dict[str, str] | None = None,
    carrier_workspace: CarrierWorkspace | None = None,
    nand_tool_sha256: str | None = None,
) -> str:
    """Generate a stage1.sh script for the given install method.

    Args:
        method: Install method to use.
        rootfs_sha256: SHA256 hex digest of rootfs.squashfs.
        kernel_sha256: SHA256 of kernel.bin (if provided).
        env_sha256: SHA256 of uboot_env.bin (if provided).
        target_mtd: Target MTD partition number (for UBI_CREATE /
            UBI_CREATE_INACTIVE — the INACTIVE firmware slot's mtd).
        active_slot: Current active firmware slot ("1" or "2").
        ubi_dev: UBI device number to attach the target slot to for
            UBI_CREATE_INACTIVE. The running firmware owns ubi0, so the inactive
            slot is attached as ubi1 (the orchestrator passes the first free
            device number after probing the live UBI attach state).
        rootfs_vol_size: Size string for the fresh `rootfs` UBI volume
            (UBI_CREATE_INACTIVE). The firmware partition is 95 MiB, so this is
            sized well above the rootfs payload for headroom (no thin margin).
        has_kernel: Whether kernel.bin is included.
        has_uboot_env: Whether uboot_env.bin is included.
        board_family: Detected board family (e.g. "am1", "am2"). Used by the
            weak-ECC env-flip guard below — when the family is in
            WEAK_ECC_ENV_BOARD_FAMILIES, a raw-mtd4 env-flip template is
            refused (fail-closed ValueError) rather than generated.

    Returns:
        Complete stage1.sh script as a string.

    Raises:
        ValueError: if a method that emits a raw /dev/mtd4 env-flip
            (UBI_REPLACE / SYSUPGRADE / UBI_CREATE / STOCK_PHASE2 with
            has_uboot_env) is requested for a weak-ECC board family (e.g. am2).
            Those families
            must flip the U-Boot env via fw_setenv (the on-device
            TARGET_SYSUPGRADE path), never a raw erase/write.
    """
    if method == InstallMethod.S9_STOCK95_SYSUPGRADE:
        raise ValueError("S9 stock95 is capsule-only; no stage1 or raw environment writer is permitted")

    # Defense-in-depth: a weak-ECC env family (am2 pl35x-nand) must NEVER get
    # a raw /dev/mtd4 erase/write. The raw env-flip templates
    # (_UBOOT_ENV_FLASH / _STOCK_PHASE2_ENV_FLASH) are appended for
    # UBI_REPLACE / UBI_CREATE / SYSUPGRADE / STOCK_PHASE2 when has_uboot_env is
    # set — this tuple MUST match the methods the env-flash tail below (and the
    # STOCK_PHASE2 env flash) actually emit a raw mtd4 write for, or an unlisted
    # method (UBI_REPLACE was the gap) would slip a raw pl35x-nand erase past the
    # guard. Refuse any of them for an am2-class target. The planner already
    # routes am2 to TARGET_SYSUPGRADE/runtime (no stage1.sh) — this makes that
    # invariant structural so a planner regression can never silently brick an
    # am2 unit through the toolbox stage1 path.
    _emits_raw_mtd4_env = has_uboot_env and method in (
        InstallMethod.UBI_REPLACE,
        InstallMethod.SYSUPGRADE,
        InstallMethod.UBI_CREATE,
        InstallMethod.STOCK_PHASE2,
    )
    if (
        board_family
        and board_family.strip().lower() in WEAK_ECC_ENV_BOARD_FAMILIES
        and _emits_raw_mtd4_env
    ):
        raise ValueError(
            f"Refusing to generate a raw /dev/mtd4 U-Boot env-flip stage1.sh "
            f"for weak-ECC board family '{board_family}' (method={method.value}). "
            f"AM2-class pl35x-nand env partitions must be flipped via fw_setenv "
            f"(InstallMethod.TARGET_SYSUPGRADE / the on-device sysupgrade writer), "
            f"never raw flash_erase/nandwrite."
        )

    if method == InstallMethod.STOCK_PHASE2:
        if not has_uboot_env or not env_source or not env_updates:
            raise ValueError("S9 stock phase2 requires complete source/final environment custody")
        if not isinstance(carrier_workspace, CarrierWorkspace):
            raise ValueError("S9 stock phase2 requires admitted private RAM carrier workspace identity")
        if (not has_install_intent or not isinstance(install_intent_sha256, str)
                or not re.fullmatch(r"[0-9a-f]{64}", install_intent_sha256)):
            raise ValueError("S9 stock phase2 requires authenticated persistent install metadata")
        if (not has_kernel or not kernel_sha256 or not env_sha256
                or not isinstance(nand_tool_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", nand_tool_sha256)):
            raise ValueError("S9 stock phase2 requires complete kernel/env/source-bound helper payloads")
        if (env_updates.get("dcent_s9_first_install_recovery") != S9_PARTITION_RECOVERY
                or env_updates.get("dcent_s9_recovery_fit_expected_sha256") != S9_FIRST_INSTALL_RECOVERY_FIT_SHA256
                or "dcent_s9_recovery_location" in env_updates):
            raise ValueError("S9 carrier final environment must bind named recovery without a location marker")
        header = _HEADER.split("# /data, not /tmp", 1)[0] + _carrier_workspace_guard(carrier_workspace, _carrier_recovery.SCRATCH_BYTES)
    else:
        if carrier_workspace is not None:
            raise ValueError("RAM carrier workspace belongs only to S9 stock phase2")
        header = _HEADER
    parts = [header]

    if method == InstallMethod.STOCK_PHASE2:
        parts.append(f'''S9_NAND_TOOL="$STAGING/s9-nand-window"
[ -f "$S9_NAND_TOOL" ] && [ ! -L "$S9_NAND_TOOL" ] &&
    [ "$(sha256sum "$S9_NAND_TOOL" | cut -d' ' -f1)" = '{nand_tool_sha256}' ] || error "Source-bound carrier NAND helper differs"
''')

    # Verification — skip rootfs check for STOCK_PHASE1 (no rootfs in phase 1)
    if method != InstallMethod.STOCK_PHASE1:
        parts.append(_VERIFY_ROOTFS.replace("{rootfs_sha256}", rootfs_sha256))

    if has_kernel and kernel_sha256:
        parts.append(_VERIFY_KERNEL.replace("{kernel_sha256}", kernel_sha256))

    if has_uboot_env and env_sha256:
        parts.append(_VERIFY_UBOOT_ENV.replace("{env_sha256}", env_sha256))

    if has_install_intent and install_intent_sha256:
        parts.append(
            _VERIFY_INSTALL_INTENT.replace(
                "{install_intent_sha256}", install_intent_sha256,
            ),
        )

    # Stop daemons + apply bounded flash fan policy
    parts.append(_STOP_DAEMONS)

    # Method-specific body
    if method == InstallMethod.UBI_REPLACE:
        parts.append(_UBI_REPLACE_BODY)
        if has_install_intent:
            parts.append(_PERSIST_INSTALL_INTENT_UBI)

    elif method == InstallMethod.UBI_CREATE:
        kernel_block = _KERNEL_FLASH_UBI if has_kernel else "# No kernel provided — using existing"
        body = _UBI_CREATE_BODY.replace("{target_mtd}", str(target_mtd))
        body = body.replace("{kernel_flash_block}", kernel_block)
        parts.append(body)
        if has_install_intent:
            parts.append(_PERSIST_INSTALL_INTENT_UBI)

    elif method == InstallMethod.UBI_CREATE_INACTIVE:
        # Fresh UBI on the inactive slot, attached as ubi{ubi_dev} (ubi1) so the
        # running firmware on ubi0 stays intact. No raw mtd4 env-flip is emitted
        # here — the orchestrator flips the U-Boot `firmware` var via fw_setenv
        # after this verifies (see the env-flash tail exclusion below).
        kernel_block = (
            _KERNEL_FLASH_UBI_INACTIVE.replace("{ubi_dev}", str(ubi_dev))
            if has_kernel else "# No kernel provided — using existing"
        )
        # FPGA-bitstream mapping: firmware slot N boots fpga{N} (fpga1=mtd2,
        # fpga2=mtd3). The inactive slot we write is the OTHER slot from the
        # running one, so its fpga partition is the one the new slot will boot.
        # BraiinsOS populates both fpga slots, so the body VERIFIES the inactive
        # fpga is present (no blind rewrite). target_mtd 8 => inactive fpga2=mtd3;
        # target_mtd 7 => inactive fpga1=mtd2.
        inactive_fpga_mtd = 3 if target_mtd == 8 else 2
        body = _UBI_CREATE_INACTIVE_BODY.replace("{target_mtd}", str(target_mtd))
        body = body.replace("{inactive_fpga_mtd}", str(inactive_fpga_mtd))
        body = body.replace("{ubi_dev}", str(ubi_dev))
        body = body.replace("{rootfs_vol_size}", rootfs_vol_size)
        body = body.replace("{kernel_flash_block}", kernel_block)
        parts.append(body)
        if has_install_intent:
            parts.append(
                _PERSIST_INSTALL_INTENT_UBI_INACTIVE.replace("{ubi_dev}", str(ubi_dev))
            )

    elif method == InstallMethod.SYSUPGRADE:
        target_slot = "2" if active_slot == "1" else "1"
        target_mtd_num = 8 if target_slot == "2" else 7
        # For sysupgrade, we need to write to the other slot's UBI
        flash_block = (
            f"# Writing to firmware slot {target_slot} (mtd{target_mtd_num})\n"
            f"# Detach current UBI if on target MTD, attach target, write\n"
            f"SYSUP_ROOTFS_DEV=\n"
            f"SYSUP_DETACH_UBI1=0\n"
            f"if [ -d /sys/class/ubi/ubi0 ]; then\n"
            f"    CURRENT_MTD=$(cat /sys/class/ubi/ubi0/mtd_num 2>/dev/null)\n"
            f"    if [ \"$CURRENT_MTD\" = \"{target_mtd_num}\" ]; then\n"
            f"        # Verify volume name before writing\n"
            f"        SYSUP_VOL=$(cat /sys/class/ubi/ubi0_1/name 2>/dev/null || echo UNKNOWN)\n"
            f"        [ \"$SYSUP_VOL\" = \"rootfs\" ] || error \"ubi0_1 is '$SYSUP_VOL', expected 'rootfs'\"\n"
            f"        ubiupdatevol /dev/ubi0_1 \"$STAGING/rootfs.squashfs\" || error \"ubiupdatevol failed\"\n"
            f"        SYSUP_ROOTFS_DEV=/dev/ubi0_1\n"
            f"    else\n"
            f"        # Need to attach the other MTD\n"
            f"        ubiattach -m {target_mtd_num} -d 1 || error \"ubiattach mtd{target_mtd_num} failed — partition may not have valid UBI\"\n"
            f"        # Verify volume name on the newly attached UBI\n"
            f"        SYSUP_VOL=$(cat /sys/class/ubi/ubi1_1/name 2>/dev/null || echo UNKNOWN)\n"
            f"        [ \"$SYSUP_VOL\" = \"rootfs\" ] || error \"ubi1_1 is '$SYSUP_VOL', expected 'rootfs'\"\n"
            f"        ubiupdatevol /dev/ubi1_1 \"$STAGING/rootfs.squashfs\" || error \"ubiupdatevol ubi1_1 failed\"\n"
            f"        SYSUP_ROOTFS_DEV=/dev/ubi1_1\n"
            f"        SYSUP_DETACH_UBI1=1\n"
            f"    fi\n"
            f"else\n"
            f"    # No UBI attached — attach target and write\n"
            f"    ubiattach -m {target_mtd_num} -d 0 || error \"ubiattach failed\"\n"
            f"    SYSUP_VOL=$(cat /sys/class/ubi/ubi0_1/name 2>/dev/null || echo UNKNOWN)\n"
            f"    [ \"$SYSUP_VOL\" = \"rootfs\" ] || error \"ubi0_1 is '$SYSUP_VOL', expected 'rootfs'\"\n"
            f"    ubiupdatevol /dev/ubi0_1 \"$STAGING/rootfs.squashfs\" || error \"ubiupdatevol failed\"\n"
            f"    SYSUP_ROOTFS_DEV=/dev/ubi0_1\n"
            f"fi\n"
            f"[ -n \"$SYSUP_ROOTFS_DEV\" ] || error \"sysupgrade rootfs device was not resolved\"\n"
            f"RF_SIZE=$(wc -c < \"$STAGING/rootfs.squashfs\" | tr -d '[:space:]')\n"
            f"RF_SRC=$(sha256sum \"$STAGING/rootfs.squashfs\" | cut -d' ' -f1)\n"
            f"RF_RB=$(dd if=\"$SYSUP_ROOTFS_DEV\" 2>/dev/null | head -c \"$RF_SIZE\" | sha256sum | cut -d' ' -f1)\n"
            f"if [ \"$RF_RB\" != \"$RF_SRC\" ]; then\n"
            f"    error \"sysupgrade rootfs readback mismatch on $SYSUP_ROOTFS_DEV (got $RF_RB, expected $RF_SRC) — aborting before the env flip\"\n"
            f"fi\n"
            f"echo \"DCENT_SYSUPGRADE_READBACK_OK label=rootfs bytes=$RF_SIZE sha256=$RF_RB device=$SYSUP_ROOTFS_DEV\"\n"
            f"if [ \"$SYSUP_DETACH_UBI1\" = \"1\" ]; then\n"
            f"    ubidetach -d 1 2>/dev/null || true\n"
            f"fi"
        )
        body = _SYSUPGRADE_BODY.replace("{active_slot}", active_slot)
        body = body.replace("{target_slot}", target_slot)
        body = body.replace("{sysupgrade_flash_block}", flash_block)
        parts.append(body)
        if has_install_intent:
            parts.append(
                _PERSIST_INSTALL_INTENT_SYSUPGRADE.replace(
                    "{target_mtd_num}", str(target_mtd_num),
                ),
            )

    elif method == InstallMethod.STOCK_PHASE1:
        # Boot chain flash — verify ALL boot components before NAND writes
        sha_checks = []
        if boot_sha256s:
            for fname, expected_hash in boot_sha256s.items():
                sha_checks.append(
                    f'HASH=$(sha256sum "$STAGING/{fname}" 2>/dev/null | cut -d\' \' -f1)\n'
                    f'[ "$HASH" = "{expected_hash}" ] || error "{fname} SHA256 mismatch"'
                )
        elif env_sha256:
            # Fallback: at least verify env
            sha_checks.append(
                f'ENV_SHA=$(sha256sum "$STAGING/uboot_env.bin" | cut -d\' \' -f1)\n'
                f'[ "$ENV_SHA" = "{env_sha256}" ] || error "uboot_env.bin SHA256 mismatch"'
            )
        body = _STOCK_PHASE1_BODY.replace("{boot_sha256_checks}", "\n".join(sha_checks))
        parts.append(body)
        # Phase 1 does NOT write to mtd4 (it writes env to mtd0 offsets)
        # and does NOT have a separate env flash step

    elif method == InstallMethod.STOCK_PHASE2:
        # UBI creation + rootfs on 10-partition layout
        if has_uboot_env:
            parts.append(_s9_env_preflight(env_source or {}, env_updates or {}))
        layout, mutation = _STOCK_PHASE2_BODY.split('stage "format_ubi"', 1)
        parts.append(layout)
        parts.append(_carrier_recovery.PREFLIGHT)
        parts.append('env_pair_snapshot preformat && cmp -s "$ENV_TXN/preformat.raw" "$ENV_TXN/source.raw" || error "Physical environment changed before the first erase"\n')
        parts.append(_carrier_recovery.PROVISION)
        parts.append('stage "format_ubi"' + mutation)
        parts.append(_PERSIST_INSTALL_INTENT_CARRIER.replace("{install_intent_sha256}", install_intent_sha256 or ""))
        # Phase 2 writes env to mtd4 (which now exists in 10-partition layout)
        if has_uboot_env:
            parts.append(_STOCK_PHASE2_ENV_FLASH)
        parts.append("carrier_release_success\n")

    # U-Boot env flash (ALWAYS LAST — atomic commit point)
    # Skip for STOCK_PHASE1 (env written inline to mtd0), STOCK_PHASE2 (has its
    # own env flash), and UBI_CREATE_INACTIVE (the orchestrator flips the
    # firmware slot atomically with fw_setenv after the rootfs write verifies —
    # never a raw /dev/mtd4 erase on a live custom-fw unit).
    if has_uboot_env and method not in (
        InstallMethod.STOCK_PHASE1,
        InstallMethod.STOCK_PHASE2,
        InstallMethod.UBI_CREATE_INACTIVE,
    ):
        parts.append(_UBOOT_ENV_FLASH)

    # Cleanup
    parts.append(_CLEANUP)

    return "\n".join(parts)


def validate_stage1_safety(
    script: str,
    method: InstallMethod | None = None,
    target_mtd: int = 7,
) -> list[str]:
    """Validate that a stage1 script respects safety invariants.

    Args:
        script: The generated stage1.sh script to validate.
        method: Install method (if STOCK_PHASE1, mtd0/mtd2 writes are allowed).
        target_mtd: The inactive firmware-slot mtd for UBI_CREATE_INACTIVE
            (used to permit ONLY that slot's fpga write — see below).

    Returns list of violations (empty = safe).
    """
    violations = []
    lines = script.splitlines()

    # STOCK_PHASE1 is the ONLY method allowed to touch mtd0/mtd2 (boot chain flash).
    # All other methods must treat these as forbidden.
    if method == InstallMethod.STOCK_PHASE1:
        # Only mtd0 (boot chain) and mtd2 (kernel) are allowed
        FORBIDDEN_MTDS = {
            "mtd1": "stock rootfs (running!)",
            "mtd3": "FPGA backup",
            "mtd4": "uboot_env (not in stock layout)",
            "mtd5": "miner_cfg (MAC/hwid)",
            "mtd6": "recovery",
            "mtd7": "firmware1",
            "mtd8": "firmware2",
            "mtd9": "factory calibration",
        }
    else:
        FORBIDDEN_MTDS = {
            "mtd0": "FSBL (boot chain)",
            "mtd1": "U-Boot",
            "mtd2": "FPGA primary",
            "mtd3": "FPGA backup",
            "mtd5": "miner_cfg (MAC/hwid)",
            "mtd6": "recovery",
            "mtd9": "factory calibration",
        }
        # UBI_CREATE_INACTIVE only READS the inactive fpga (nanddump, to verify
        # it holds a bitstream) and never WRITES any fpga partition, so both
        # mtd2/mtd3 stay write-forbidden. (target_mtd is accepted for API
        # symmetry / future use but no longer relaxes the forbidden set.)
    WRITE_CMDS = ("flash_erase", "nandwrite", "ubiformat", "ubiattach", "ubiupdatevol", "mtd erase")
    carrier_recovery_lines = {
        'mtd erase /dev/mtd6 > "$RECOVERY_TXN/erase.stdout" 2> "$RECOVERY_TXN/erase.stderr" || error "Named recovery erase failed"',
        'nandwrite -p /dev/mtd6 "$RECOVERY_TXN/readback" \\',
    }
    exact_carrier_recovery = (method == InstallMethod.STOCK_PHASE2
                              and _carrier_recovery.PREFLIGHT in script
                              and _carrier_recovery.PROVISION in script)

    # Find line numbers for key operations
    env_flash_line = None
    nand_write_lines = []
    stock3_program_re = re.compile(r"\bstock3-boot-program(?:\s+([^\s;|&\"']+))?")
    stock3_check_re = re.compile(r"\bstock3-boot-check(?:\s+([^\s;|&\"']+))?")
    stock3_fpga_write_re = re.compile(
        r"(?:S9_NAND_TOOL|s9-nand-window)[\"']?\s+write\b(?:\s+([^\s;|&\"']+))?"
    )
    stock3_fpga_check_re = re.compile(
        r"(?:S9_NAND_TOOL|s9-nand-window)[\"']?\s+check\b(?:\s+([^\s;|&\"']+))?"
    )
    stock3_boot_roles = frozenset({"fsbl", "uboot", "fit", "env1", "env2"})
    stock3_fpga_roles = frozenset({"fpga1", "fpga2"})
    stock3_mtd0_erase_line = None
    stock3_mtd2_erase_line = None
    stock3_first_erase_line = None
    stock3_verify_stage_line = None
    stock3_cleanup_stage_line = None
    stock3_complete_stage_line = None
    stock3_check_lines: list[tuple[int, str]] = []
    stock3_non_env_writes: list[tuple[int, str]] = []
    stock3_env_writes: list[tuple[int, str]] = []
    stock3_all_writes: list[tuple[int, str]] = []

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        # Check: never touch forbidden partitions
        for mtd, desc in FORBIDDEN_MTDS.items():
            if mtd in stripped and any(cmd in stripped for cmd in WRITE_CMDS):
                if mtd == "mtd6" and exact_carrier_recovery and stripped in carrier_recovery_lines:
                    continue
                violations.append(f"Line {i}: touches {mtd} ({desc}) — FORBIDDEN")

        # Named stock3 bounded helper writes (carry no literal /dev/mtdN path).
        prog_match = stock3_program_re.search(stripped)
        if prog_match:
            role = (prog_match.group(1) or "").strip()
            if method != InstallMethod.STOCK_PHASE1:
                violations.append(
                    f"Line {i}: stock3-boot-program ({role or 'unknown'}) is only permitted "
                    f"in STOCK_PHASE1 — FORBIDDEN"
                )
            elif role not in stock3_boot_roles:
                violations.append(
                    f"Line {i}: unrecognized stock3-boot-program role '{role}' — FORBIDDEN"
                )
            else:
                stock3_all_writes.append((i, role))
                if role in ("env1", "env2"):
                    stock3_env_writes.append((i, role))
                else:
                    stock3_non_env_writes.append((i, role))

        fpga_write_match = stock3_fpga_write_re.search(stripped)
        if fpga_write_match:
            role = (fpga_write_match.group(1) or "").strip()
            if method != InstallMethod.STOCK_PHASE1:
                violations.append(
                    f"Line {i}: bounded stock3 FPGA write ({role or 'unknown'}) is only permitted "
                    f"in STOCK_PHASE1 — FORBIDDEN"
                )
            elif role not in stock3_fpga_roles:
                violations.append(
                    f"Line {i}: unrecognized stock3 FPGA write role '{role}' — FORBIDDEN"
                )
            else:
                stock3_all_writes.append((i, role))
                stock3_non_env_writes.append((i, role))

        check_match = stock3_check_re.search(stripped)
        if check_match:
            role = (check_match.group(1) or "").strip()
            if method == InstallMethod.STOCK_PHASE1:
                if role not in stock3_boot_roles:
                    violations.append(
                        f"Line {i}: unrecognized stock3-boot-check role '{role}' — FORBIDDEN"
                    )
                else:
                    stock3_check_lines.append((i, role))

        fpga_check_match = stock3_fpga_check_re.search(stripped)
        if fpga_check_match and method == InstallMethod.STOCK_PHASE1:
            role = (fpga_check_match.group(1) or "").strip()
            if role in stock3_fpga_roles:
                stock3_check_lines.append((i, role))

        if method == InstallMethod.STOCK_PHASE1:
            if "flash_erase" in stripped:
                if stock3_first_erase_line is None:
                    stock3_first_erase_line = i
                if "/dev/mtd0" in stripped and stock3_mtd0_erase_line is None:
                    stock3_mtd0_erase_line = i
                if "/dev/mtd2" in stripped and stock3_mtd2_erase_line is None:
                    stock3_mtd2_erase_line = i
            if 'stage "verify_boot_chain_readback"' in stripped and stock3_verify_stage_line is None:
                stock3_verify_stage_line = i
            if 'stage "cleanup"' in stripped and stock3_cleanup_stage_line is None:
                stock3_cleanup_stage_line = i
            if 'stage "complete"' in stripped and stock3_complete_stage_line is None:
                stock3_complete_stage_line = i

        # Track U-Boot env flash (mtd4)
        if "mtd4" in stripped and any(
            cmd in stripped for cmd in ("flash_erase", "nandwrite")
        ):
            env_flash_line = i

        # Track all NAND writes to firmware partitions
        if any(cmd in stripped for cmd in ("nandwrite", "ubiupdatevol", "ubiformat")):
            if "mtd4" not in stripped:
                nand_write_lines.append(i)

    # Check: U-Boot env must be written LAST
    if env_flash_line is not None and nand_write_lines:
        last_fw_write = max(nand_write_lines)
        if env_flash_line < last_fw_write:
            violations.append(
                f"U-Boot env flash (line {env_flash_line}) happens BEFORE "
                f"firmware write (line {last_fw_write}) — must be LAST"
            )

    # Check: STOCK_PHASE1 bounded boot-write ordering invariants
    if method == InstallMethod.STOCK_PHASE1:
        if stock3_first_erase_line is not None:
            for check_line, role in stock3_check_lines:
                if check_line > stock3_first_erase_line:
                    violations.append(
                        f"Line {check_line}: stock3 preflight check ({role}) happens AFTER "
                        f"first erase (line {stock3_first_erase_line}) — must precede erase"
                    )
        for write_line, role in stock3_all_writes:
            if role in ("fsbl", "uboot", "fpga1", "fpga2", "env1", "env2"):
                if stock3_mtd0_erase_line is None or write_line < stock3_mtd0_erase_line:
                    violations.append(
                        f"Line {write_line}: stock3 mtd0 write ({role}) happens BEFORE "
                        f"mtd0 erase — invalid order"
                    )
            elif role == "fit":
                if stock3_mtd2_erase_line is None or write_line < stock3_mtd2_erase_line:
                    violations.append(
                        f"Line {write_line}: stock3 mtd2 write ({role}) happens BEFORE "
                        f"mtd2 erase — invalid order"
                    )
            for boundary_name, boundary_line in (
                ("verify_boot_chain_readback", stock3_verify_stage_line),
                ("cleanup", stock3_cleanup_stage_line),
                ("complete", stock3_complete_stage_line),
            ):
                if boundary_line is not None and write_line > boundary_line:
                    violations.append(
                        f"Line {write_line}: stock3 write ({role}) happens AFTER "
                        f"stage {boundary_name} (line {boundary_line}) — must precede final readback"
                    )
        if stock3_env_writes and stock3_non_env_writes:
            first_env_line, first_env_role = min(stock3_env_writes)
            for boot_line, boot_role in stock3_non_env_writes:
                if boot_line > first_env_line:
                    violations.append(
                        f"Line {boot_line}: stock3 boot write ({boot_role}) happens AFTER "
                        f"env write ({first_env_role} at line {first_env_line}) — env writes must be LAST"
                    )
        env1_lines = [ln for ln, r in stock3_env_writes if r == "env1"]
        env2_lines = [ln for ln, r in stock3_env_writes if r == "env2"]
        if env1_lines and env2_lines and min(env2_lines) < min(env1_lines):
            violations.append(
                f"Line {min(env2_lines)}: stock3 redundant env2 write happens BEFORE "
                f"primary env1 write (line {min(env1_lines)}) — invalid order"
            )

    return violations
