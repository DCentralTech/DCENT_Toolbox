# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical NAND / MTD flash-layout constants — the single source of truth.

The partition roles, offsets, and window sizes the install / backup / recovery
path depends on were restated as bare magic numbers across many files: the
Amlogic rootfs window (``0x2800000``) alone appeared in six source files, its
offset (``0x05100000``) in four, and the S9 U-Boot env size (``131072``) in four.
A single wrong offset bricks a unit, and a value changed in one file but not
another produces an install/backup plan that disagrees with itself. This module
is the ONE place they live; a drift gate (``tests/test_nand_layout.py``) asserts
every consumer agrees with it.

NOTHING is imported here from the toolbox — pure constants, so even the deep
install/backup modules can depend on it without an import cycle.

⚠️ The write-path shell templates in :mod:`core.stage1_builder` restate the same
offsets INLINE and are byte-sensitive (pinned by the ``switch_firmware``
byte-identical tests) — do NOT rewrite those templates to interpolate these
constants. The drift gate instead asserts the numbers stay in sync.
"""

from __future__ import annotations

# ── Bitmain Amlogic (A113D) rootfs window ──────────────────────────────────
# Live lab unit dmesg: physical mtd5 starts at 0x06700000 (size-sum 0x06100000 plus
# the 6 MiB mtd0→mtd1 hole). Local window = nandrootfs 0x0B800000 − 0x06700000
# = 0x05100000. The old 0x05700000 pairing omitted the hole and is refused.
# Writable window is 0x2800000 (40 MiB) / 320 erase blocks.
AMLOGIC_ROOTFS_MTD = "/dev/mtd5"
AMLOGIC_ROOTFS_OFFSET_HEX = "0x05100000"
AMLOGIC_ROOTFS_OFFSET = 0x05100000
AMLOGIC_RECOVERY_FLAG_OFFSET_HEX = "0x04D00000"
AMLOGIC_RECOVERY_FLAG_OFFSET = 0x04D00000
AMLOGIC_MTD5_PHYSICAL_BASE = 0x06700000
AMLOGIC_MTD5_SIZE_SUM_REFUSED = 0x06100000
AMLOGIC_MTD0_TO_MTD1_HOLE = 0x600000
AMLOGIC_ROOTFS_WINDOW_HEX = "0x2800000"
AMLOGIC_ROOTFS_WINDOW_BYTES = 0x2800000  # 40 MiB
AMLOGIC_ROOTFS_ERASE_BLOCKS = 320

# ── S9 / S17 / S19 Zynq U-Boot environment ─────────────────────────────────
# The env partition (/dev/mtd4) is 512K but only 128KB is used per copy. Before
# mtd4 exists, the BraiinsOS install writes a primary + redundant env copy
# within mtd0 at 0x700000 / 0x720000 (see stage1_builder).
S9_UBOOT_ENV_SIZE = 131072  # 128 KiB per environment copy
S9_UBOOT_ENV_PRIMARY_OFFSET = 0x700000
S9_UBOOT_ENV_REDUNDANT_OFFSET = 0x720000

# ── AM2 (S19j Pro Zynq) firmware-slot / full-NAND partitions ────────────────
# A/B firmware slots are UBI on mtd7 (firmware1) and mtd8 (firmware2); a
# full-NAND backup must also cover the U-Boot env (mtd4). Never raw-write mtd4
# on weak-ECC pl35x-nand — use fw_setenv (load-bearing rule).
AM2_UBOOT_ENV_MTD = "/dev/mtd4"
AM2_FIRMWARE1_MTD = "/dev/mtd7"
AM2_FIRMWARE2_MTD = "/dev/mtd8"
AM2_REQUIRED_FULL_NAND_DEVS = (AM2_UBOOT_ENV_MTD, AM2_FIRMWARE1_MTD, AM2_FIRMWARE2_MTD)
# Live S19j Pro Xilinx evidence confirms the physical NAND inventory spans
# mtd0 through mtd9. A truncated /proc/mtd response containing only the three
# write-path partitions is not a full-NAND recovery artifact.
AM2_EXPECTED_FULL_NAND_DEVS = tuple(f"/dev/mtd{index}" for index in range(10))

# ── S9 BraiinsOS 10-partition exact map (phase-2 write gate) ────────────────
# The ONLY /proc/mtd the stock→DCENT_OS two-reboot flow may write after the
# phase-1 reboot: names+sizes are the mtdparts table phase 1 pins
# (uboot_env.BRAIINS_MTDPARTS); erasesize 0x20000 is the live-captured S9
# /proc/mtd eraseblock (research/s9/S9_STOCK_LIVE_PROBE.md;
# live Braiins-layout S9 units show exactly these 10 rows —
# research/s9/S9_SYSTEM_DEEP_PROBE.md §13). Phase 2 runs
# `ubidetach/ubiformat /dev/mtd7`, so any other geometry is refused BEFORE
# that write: on the Braiins OS 26.10 twelve-partition Zynq map mtd7 is
# `stock1` and mtd8 is `antminer_configs` (the recover-to-stock regions) —
# see internal development notes
# Mirrors the AM2 strict pins (am2_first_install_executor.EXPECTED_PARTITIONS
# / nand_layout.AM2_EXPECTED_FULL_NAND_DEVS) — do not weaken to a row count.
S9_BRAIINS_EXPECTED_PARTITIONS = (
    ("boot", 512 * 1024), ("uboot", 2560 * 1024),
    ("fpga1", 2 * 1024**2), ("fpga2", 2 * 1024**2),
    ("uboot_env", 512 * 1024), ("miner_cfg", 512 * 1024),
    ("recovery", 22 * 1024**2), ("firmware1", 95 * 1024**2),
    ("firmware2", 95 * 1024**2), ("factory", 36 * 1024**2),
)
S9_BRAIINS_EXPECTED_ERASESIZE = 0x20000  # 128 KiB raw eraseblock (live S9 /proc/mtd)

# ── S9 BraiinsOS 10-partition role map (documentation-grade) ────────────────
# The roles the install path touches (see stage1_builder.py). mtd5 (miner_cfg)
# and mtd9 (factory) are NEVER written.
S9_PARTITION_ROLES = {
    "mtd0": "boot: BOOT.bin + u-boot.img@0x80000 + system.bit.gz@0x300000 + env copies",
    "mtd2": "kernel (fit.itb)",
    "mtd4": "uboot_env",
    "mtd5": "miner_cfg (never write)",
    "mtd7": "firmware1 (ubi0)",
    "mtd8": "firmware2 (ubi1)",
    "mtd9": "factory (never write)",
}
