# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
from dcent_toolbox.core.flash_readiness import (
    SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED, SDCARD_STATE_STRUCTURAL_NA, build_flash_readiness,
)


def test_aml_guidance_names_host_preparation_without_card_promotion():
    rows = [row for row in build_flash_readiness() if row.board_family == 'amlogic']
    assert rows
    for row in rows:
        if row.source_inspection_commands:
            assert row.sdcard_state == SDCARD_STATE_BOARD_SD_BOOT_UNQUALIFIED
            assert all("--device" not in cmd and "--yes" not in cmd for cmd in row.source_inspection_commands)
        else:
            assert row.sdcard_state == SDCARD_STATE_STRUCTURAL_NA
        assert not row.sdcard_commands
        text = ' '.join(row.blockers).lower()
        assert 'dcent recovery amlogic-vendor --vendor-source' in text
        assert 'unqualified' in text and 'host' in text and 'source' in text
        assert not any(term in text for term in ('per-soc', 'otp', 'can never exist', 'structurally impossible'))


def test_s21_exact_source_files_do_not_qualify_board_or_boot():
    rows = [row for row in build_flash_readiness() if row.board_target == 'amlogic-s21']
    assert rows
    assert any('qualifies source files only, not an S21 board or custom boot' in ' '.join(row.blockers) for row in rows)
