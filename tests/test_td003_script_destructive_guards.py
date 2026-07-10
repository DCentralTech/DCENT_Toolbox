# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Static TD-003 guards for destructive Antminer shell scripts."""

from __future__ import annotations

from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
DCENT_OS_ROOT = REPO_ROOT / "projects" / "dcentos"
SCRIPTS_DIR = DCENT_OS_ROOT / "scripts"


def _script(name: str) -> str:
    return (SCRIPTS_DIR / name).read_text(encoding="utf-8")


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_amlogic_lab_rootfs_checks_exact_target_before_flash_commands():
    text = _script("amlogic_lab_rootfs.sh")

    assert "require_exact_amlogic_target()" in text
    assert "*s19xp*|*s19jxp*|*t19*|*s17*|*t17*" in text

    write_start = text.index("    write)")
    write_guard = text.index('require_exact_amlogic_target "$MINER_IP"', write_start)
    write_flash = text.index("flash_erase $ROOTFS_MTD", write_start)
    assert write_guard < write_flash

    restore_start = text.index("    restore)")
    restore_guard = text.index('require_exact_amlogic_target "$MINER_IP"', restore_start)
    restore_flash = text.index("flash_erase $ROOTFS_MTD", restore_start)
    assert restore_guard < restore_flash


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_install_amlogic_persistent_checks_variant_identity_before_flash():
    text = _script("install_amlogic_persistent.sh")

    assert "require_exact_amlogic_variant()" in text
    assert "*s19xp*|*s19jxp*|*t19*|*s17*|*t17*" in text
    assert "S21 Pro / S21 XP are distinct In development carriers" in text

    guard = text.index('require_exact_amlogic_variant "$VARIANT" "$PLATFORM"')
    flash = text.index('ssh_run "flash_erase $ROOTFS_MTD')
    nandwrite = text.index('ssh_run "nandwrite -p -s $ROOTFS_OFFSET_HEX')
    assert guard < flash < nandwrite


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_revert_to_stock_s17_checks_board_target_before_flash():
    text = _script("revert_to_stock_s17.sh")

    assert "require_exact_s17_target()" in text
    assert "am2s17|am2s17p|am2s17pro|am2s17plus" in text
    assert "*s19*|*t19*|*t17*" in text

    guard = text.index("require_exact_s17_target")
    flash = text.index('flash_erase "$INACTIVE_MTD"')
    nandwrite = text.index('nandwrite -p "$INACTIVE_MTD"')
    assert guard < flash < nandwrite


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_revert_to_stock_xil_checks_board_target_before_flash():
    text = _script("revert_to_stock_xil.sh")

    assert "require_exact_xil_target()" in text
    assert "*s19xp*|*s19jxp*|*t19*|*s17*|*t17*" in text
    assert "am2s19jproxil25" in text

    guard = text.index("require_exact_xil_target")
    flash = text.index('revert_run flash_erase "$MTD_RAMFS"')
    nandwrite = text.index('revert_run nandwrite -p "$MTD_RAMFS"')
    assert guard < flash < nandwrite
