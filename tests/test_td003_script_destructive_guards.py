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
    sibling_guard = _script("lib/amlogic_identity_guard.sh")

    assert "require_exact_amlogic_variant()" in text
    assert '. "$SCRIPT_DIR/lib/amlogic_identity_guard.sh"' in text
    assert "dcent_amlogic_sibling_rejection" in text
    assert "*t19*|*s17*|*t17*" in text
    assert "--variant s19jpro-aml|s19jproplus|s19kpro|s21|s21pro" in text
    assert "s19xp)" in text
    assert "S19 XP is NOT-IMPLEMENTED and package-only; persistent install is refused" in text
    assert "s19jxp|s19j-xp)" in text
    assert "S19j XP is NOT-IMPLEMENTED and package-only; persistent install is refused" in text
    assert 'BOARD_PKG_NAME="am3-s19jpro-aml"' in text
    assert 'BOARD_PKG_NAME="am3-s19jproplus"' in text
    assert 'BOARD_PKG_NAME="am3-s19xp"' not in text
    assert 'BOARD_PKG_NAME="am3-s19jxp"' not in text
    assert 'BOARD_PKG_NAME="am3-s21pro"' in text
    assert 'BOARD_PKG_NAME="am3-s21xp"' not in text
    assert 'BOARD_PKG_NAME="am3-t21"' not in text
    assert (
        "--variant s19jpro-aml requires exact S19j Pro Amlogic target identity before flash" in text
    )
    assert (
        "--variant s19jproplus requires exact S19j Pro+ Amlogic target identity before flash"
        in text
    )
    assert "refusing S19 XP / S19j XP / Hydro variants" in text
    assert "base-S21 only; S21 Pro requires --variant s21pro and S21 XP is NOT-IMPLEMENTED" in text
    assert "--variant s21pro requires exact S21 Pro target identity before flash" in text
    assert "S21 XP is NOT-IMPLEMENTED and package-only; persistent install is refused" in text
    assert "--variant t21" not in text
    for held_sibling in (
        "s19jproa",
        "s21plus",
        "s21imm",
        "s21hydro",
        "s21proplus",
        "s21xpimm",
        "s21xphydro",
    ):
        assert held_sibling in sibling_guard

    guard = text.index('require_exact_amlogic_variant "$VARIANT" "$PLATFORM"')
    # 2026-09 reconciliation: erase/write moved into the atomic target-side
    # root-fd block (inline geometry, bad-block, and GPIO437 SafeOff gates
    # immediately before flash_erase); guard-before-flash still holds.
    flash = text.index(
        "flash_erase $ROOTFS_MTD $ROOTFS_OFFSET_HEX $ROOTFS_ERASE_COUNT"
    )
    nandwrite = text.index(
        "nandwrite -p -s $ROOTFS_OFFSET_HEX $ROOTFS_MTD /proc/self/fd/3"
    )
    assert guard < flash < nandwrite


@pytest.mark.skipif(
    not SCRIPTS_DIR.is_dir(),
    reason="DCENT_OS source scripts dir absent (wheel-only install)",
)
def test_revert_to_stock_s17_checks_board_target_before_flash():
    text = _script("revert_to_stock_s17.sh")

    assert "require_exact_s17_target()" in text
    # 2026-09 reconciliation: the guard now keys an exact per-model matrix
    # (model-signal:normalized-board_target pairs) instead of one bare
    # board_target alternation — same refusal strength, tighter identity.
    assert "s17:am2s17|s17:am2s17p|s17:am2s17pro|s17:am2s17plus)" in text
    assert "s17plus:am2s17plus)" in text
    # s19/t19 tokens are always refused; a t17 board on an s17-model revert
    # is refused by the per-model matrix mismatch.
    assert "*s19*|*t19*" in text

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
