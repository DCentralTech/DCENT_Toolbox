# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Drift gate for the canonical NAND/MTD flash-layout constants.

The Amlogic rootfs window / offset and the S9 U-Boot env size are brick-class
safety numbers that used to be restated across ~6 files. This asserts every
consumer now uses the SAME object from ``core.nand_layout`` (so a re-hardcoded
literal is caught by identity), and that the byte-sensitive stage1 write template
still matches the canonical offsets.
"""

from __future__ import annotations

from pathlib import Path


# ── the canonical values themselves ─────────────────────────────────────────
def test_canonical_values_are_pinned():
    from dcent_toolbox.core import nand_layout as nl

    assert nl.AMLOGIC_ROOTFS_WINDOW_BYTES == 0x2800000 == 40 * 1024 * 1024
    assert nl.AMLOGIC_ROOTFS_OFFSET == 0x05100000
    assert nl.AMLOGIC_ROOTFS_OFFSET_HEX == "0x05100000"
    assert nl.AMLOGIC_RECOVERY_FLAG_OFFSET == 0x04D00000
    assert nl.AMLOGIC_MTD5_PHYSICAL_BASE == 0x06700000
    assert nl.AMLOGIC_MTD5_SIZE_SUM_REFUSED == 0x06100000
    assert nl.AMLOGIC_ROOTFS_WINDOW_HEX == "0x2800000"
    assert nl.AMLOGIC_ROOTFS_ERASE_BLOCKS == 320
    assert nl.AMLOGIC_ROOTFS_MTD == "/dev/mtd5"
    assert nl.S9_UBOOT_ENV_SIZE == 131072 == 128 * 1024
    assert nl.S9_UBOOT_ENV_PRIMARY_OFFSET == 0x700000
    assert nl.S9_UBOOT_ENV_REDUNDANT_OFFSET == 0x720000
    assert nl.AM2_REQUIRED_FULL_NAND_DEVS == ("/dev/mtd4", "/dev/mtd7", "/dev/mtd8")
    assert nl.AM2_EXPECTED_FULL_NAND_DEVS == tuple(
        f"/dev/mtd{index}" for index in range(10)
    )


# ── every consumer uses the canonical OBJECT (not a re-hardcoded copy) ──────
def test_firmware_backup_reexports_are_the_canonical_objects():
    from dcent_toolbox.core import nand_layout as nl
    from dcent_toolbox.unlocks import firmware_backup as fb

    # `is` proves these are the imported canonical objects — a future edit that
    # re-hardcodes `= 0x2800000` here would be a different object and fail.
    assert fb.AMLOGIC_ROOTFS_WINDOW_BYTES is nl.AMLOGIC_ROOTFS_WINDOW_BYTES
    assert fb.AMLOGIC_ROOTFS_OFFSET_HEX is nl.AMLOGIC_ROOTFS_OFFSET_HEX
    assert fb.AMLOGIC_ROOTFS_WINDOW_HEX is nl.AMLOGIC_ROOTFS_WINDOW_HEX
    assert fb.AMLOGIC_ROOTFS_ERASE_BLOCKS is nl.AMLOGIC_ROOTFS_ERASE_BLOCKS
    assert fb.AMLOGIC_ROOTFS_MTD is nl.AMLOGIC_ROOTFS_MTD
    assert fb.AM2_REQUIRED_FULL_NAND_DEVS is nl.AM2_REQUIRED_FULL_NAND_DEVS
    assert fb.AM2_EXPECTED_FULL_NAND_DEVS is nl.AM2_EXPECTED_FULL_NAND_DEVS


def test_uboot_env_size_is_canonical():
    from dcent_toolbox.core import nand_layout as nl
    from dcent_toolbox.core import uboot_env as ue

    assert ue.ENV_SIZE is nl.S9_UBOOT_ENV_SIZE


def test_installer_amlogic_window_is_canonical():
    # installer.py enforces the real write-time rootfs size limit against this
    # constant (len(rootfs) > AMLOGIC_ROOTFS_WINDOW_BYTES) — it must be the
    # canonical window, not an independent copy.
    from dcent_toolbox.core import installer
    from dcent_toolbox.core import nand_layout as nl

    assert installer.AMLOGIC_ROOTFS_WINDOW_BYTES is nl.AMLOGIC_ROOTFS_WINDOW_BYTES


def test_nand_backup_wizard_estimate_is_canonical():
    from dcent_toolbox.core import nand_layout as nl
    from dcent_toolbox.tui.widgets import nand_backup_wizard as w

    level = w.LEVELS[w.LEVEL_AMLOGIC_ROOTFS_WINDOW]
    assert level.estimated_bytes is nl.AMLOGIC_ROOTFS_WINDOW_BYTES


# ── the byte-sensitive stage1 write template still matches the canonical ────
def test_stage1_template_offsets_match_canonical():
    import dcent_toolbox.core.stage1_builder as s1
    from dcent_toolbox.core import nand_layout as nl

    src = Path(s1.__file__).read_text(encoding="utf-8")
    # The stage1.sh generator restates the S9 U-Boot env copy offsets INLINE
    # (byte-sensitive, pinned by switch_firmware byte-identical tests). We don't
    # rewrite the template — we assert it stays in sync, so a canonical change
    # flags it. (The Amlogic rootfs window is enforced in installer.py, not
    # here — covered by test_installer_amlogic_window_is_canonical.)
    assert hex(nl.S9_UBOOT_ENV_PRIMARY_OFFSET) in src      # 0x700000
    assert hex(nl.S9_UBOOT_ENV_REDUNDANT_OFFSET) in src    # 0x720000


# ── the S9 BraiinsOS exact-map pin (phase-2 write gate) ─────────────────────
def test_s9_braiins_expected_map_is_canonical_and_matches_mtdparts():
    """The exact-map gate constants must be exactly the layout phase 1 pins
    (uboot_env.BRAIINS_MTDPARTS) — 10 rows totalling the 256 MiB chip."""
    import re as _re

    from dcent_toolbox.core import nand_layout as nl
    from dcent_toolbox.core import uboot_env as ue

    assert len(nl.S9_BRAIINS_EXPECTED_PARTITIONS) == 10
    assert sum(size for _, size in nl.S9_BRAIINS_EXPECTED_PARTITIONS) == 256 * 1024**2
    assert nl.S9_BRAIINS_EXPECTED_ERASESIZE == 0x20000 == 128 * 1024

    entries = _re.findall(r"(\d+)([km])\(([a-zA-Z0-9_]+)\)", ue.BRAIINS_MTDPARTS)
    decoded = [
        (name, int(count) * {"k": 1024, "m": 1024**2}[unit])
        for count, unit, name in entries
    ]
    assert decoded == list(nl.S9_BRAIINS_EXPECTED_PARTITIONS)


def test_s9_braiins_expected_map_round_trips_the_stock_validator():
    """A /proc/mtd synthesized from the canonical constant is exactly what
    stock_installer.validate_s9_braiins_partition_map accepts — and the
    Braiins 26.10 twelve-partition geometry is refused."""
    from dcent_toolbox.core import nand_layout as nl
    from dcent_toolbox.core import stock_installer as si

    rows = [
        f'mtd{i}: {size:08x} {nl.S9_BRAIINS_EXPECTED_ERASESIZE:08x} "{name}"'
        for i, (name, size) in enumerate(nl.S9_BRAIINS_EXPECTED_PARTITIONS)
    ]
    synthetic = "dev:    size   erasesize  name\n" + "\n".join(rows) + "\n"
    si.validate_s9_braiins_partition_map(synthetic)  # accepted — must not raise

    braiins_26_10 = (
        "dev:    size   erasesize  name\n"
        'mtd0: 00800000 00020000 "boot"\n'
        'mtd1: 00c00000 00020000 "boot-failover"\n'
        'mtd2: 00200000 00020000 "fpga1"\n'
        'mtd3: 00200000 00020000 "fpga2"\n'
        'mtd4: 00080000 00020000 "uboot_env"\n'
        'mtd5: 00080000 00020000 "miner_cfg"\n'
        'mtd6: 00f00000 00020000 "uboot"\n'
        'mtd7: 02000000 00020000 "stock1"\n'
        'mtd8: 00800000 00020000 "antminer_configs"\n'
        'mtd9: 02000000 00020000 "stock2"\n'
        'mtd10: 05400000 00020000 "system"\n'
        'mtd11: 03c00000 00020000 "overlay"\n'
    )
    try:
        si.validate_s9_braiins_partition_map(braiins_26_10)
    except si.StockPartitionMapError as error:
        assert "stock1" in str(error)
        assert "antminer_configs" in str(error)
    else:  # pragma: no cover — the refusal is the contract
        raise AssertionError("the Braiins 26.10 twelve-partition map must be refused")
