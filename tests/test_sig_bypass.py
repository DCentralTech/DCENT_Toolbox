"""Tests for the R11-8 install-rail signature-bypass FLASHABILITY table.

Exercises ``dcent_toolbox.preflight.sig_bypass`` — the host-side,
``device_contact: none`` install-rail classifier. Every classification is a
pure host-side lookup over (board_class, model, firmware date/build-string);
NO network, SSH, or miner state is touched.

Security doctrine under test: the classifier is **conservative on unknown** —
anything it cannot confidently place in the 14-row table resolves to
``UNKNOWN_NEEDS_HARDWARE``, NEVER an optimistic FLASHABLE. Rail-shift rows
(Zynq Aug-2019+, BB18) REDIRECT to the SD/NAND rail rather than reporting
"unflashable"; CVitek/Sept-2025+ Amlogic are RSA_WALL.
"""

from __future__ import annotations

from datetime import date

from dcent_toolbox.core.preflight import Severity
from dcent_toolbox.preflight import (
    SIG_BYPASS_TABLE,
    FlashVerdict,
    SigBypassCell,
    SigBypassResult,
    install_rail_preflight_checks,
    parse_fw_build_date,
)
from dcent_toolbox.preflight import (
    classify_install_rail_sig_bypass as classify_sig_bypass,
)


# ---------------------------------------------------------------------------
# Table integrity
# ---------------------------------------------------------------------------


def test_table_has_fourteen_logical_rows():
    rows = {cell.row for cell in SIG_BYPASS_TABLE}
    assert rows == set(range(1, 15)), f"missing/extra rows: {sorted(rows)}"


def test_every_cell_is_cited_and_well_typed():
    for cell in SIG_BYPASS_TABLE:
        assert isinstance(cell, SigBypassCell)
        assert cell.citation, f"row {cell.row} missing citation"
        assert cell.board_class in ("zynq", "beaglebone", "amlogic", "cvitek")
        assert cell.flashable in ("Y", "N", "C", "rail-shift")
        assert cell.confidence in ("HIGH", "MEDIUM", "LOW")
        assert cell.validator_gen in (1, 2, 3)


# ---------------------------------------------------------------------------
# parse_fw_build_date
# ---------------------------------------------------------------------------


def test_parse_freeform_and_compact_dates():
    assert parse_fw_build_date("Mon Jul 1 11:19:33 CST 2019") == date(2019, 7, 1)
    assert parse_fw_build_date("Fri Jun 28 09:00:00 CST 2019") == date(2019, 6, 28)
    assert (
        parse_fw_build_date(
            "Antminer-S9-xilinx-201907311618-autofreq-user-sig.tar.gz"
        )
        == date(2019, 7, 31)
    )


def test_parse_unparseable_returns_none():
    assert parse_fw_build_date("") is None
    assert parse_fw_build_date(None) is None
    assert parse_fw_build_date("30.0.1.3") is None
    assert parse_fw_build_date("garbage no date") is None


# ---------------------------------------------------------------------------
# FLASHABLE — Gen-1 / Jul-1 pre-patch Zynq
# ---------------------------------------------------------------------------


def test_pre_july_2019_zynq_is_flashable_web():
    r = classify_sig_bypass("zynq", "Antminer S9", fw_date=date(2019, 6, 28))
    assert r.verdict == FlashVerdict.FLASHABLE
    assert r.board_class == "zynq"
    assert r.install_rail == "web_cgi"
    assert r.bypass_method == "cgi_overwrite"
    assert r.matched_row == 1
    assert r.citation


def test_jul_1_2019_prepatch_is_flashable():
    r = classify_sig_bypass("zynq", "S9i", fw_date=date(2019, 7, 1))
    assert r.verdict == FlashVerdict.FLASHABLE
    assert r.matched_row == 6


def test_s17_pre_july_is_flashable_via_cve_fileext():
    r = classify_sig_bypass("zynq", "S17 Pro", fw_string="Tue Jun 4 12:00:00 CST 2019")
    assert r.verdict == FlashVerdict.FLASHABLE
    assert r.bypass_method == "cve_2018_11220_fileext"


# ---------------------------------------------------------------------------
# CONDITIONAL — Jul-31 exact RUNME + Amlogic windows
# ---------------------------------------------------------------------------


def test_jul31_exact_build_is_conditional_runme():
    r = classify_sig_bypass(
        "zynq", "S9", fw_string="Wed Jul 31 16:18:27 CST 2019"
    )
    assert r.verdict == FlashVerdict.CONDITIONAL
    assert r.bypass_method == "runme_patcher"
    assert r.matched_row == 7


def test_jul31_compact_filename_is_conditional():
    r = classify_sig_bypass(
        "zynq", "S9", fw_string="Antminer-S9-xilinx-201907311618-user.tar.gz"
    )
    assert r.verdict == FlashVerdict.CONDITIONAL
    assert r.matched_row == 7


def test_amlogic_pre_2024_window_is_conditional():
    r = classify_sig_bypass("amlogic", "S19j Pro", fw_date=date(2023, 1, 15))
    assert r.verdict == FlashVerdict.CONDITIONAL
    assert r.matched_row == 11
    assert r.validator_gen == 3


def test_amlogic_usb_window_is_conditional():
    r = classify_sig_bypass("amlogic", "S21 Pro", fw_date=date(2024, 6, 1))
    assert r.verdict == FlashVerdict.CONDITIONAL
    assert r.matched_row == 12
    assert r.install_rail == "usb_otg"


# ---------------------------------------------------------------------------
# The July-2019 boundary (pre / Jul-1 / Jul-2..30 / Jul-31 / Aug+)
# ---------------------------------------------------------------------------


def test_july_2019_boundary_progression():
    # Jun 30 → FLASHABLE (Gen-1)
    assert classify_sig_bypass(
        "zynq", "S9", fw_date=date(2019, 6, 30)
    ).verdict == FlashVerdict.FLASHABLE
    # Jul 1 → FLASHABLE (pre-patch, row 6)
    assert classify_sig_bypass(
        "zynq", "S9", fw_date=date(2019, 7, 1)
    ).verdict == FlashVerdict.FLASHABLE
    # Jul 30 (non-exact) → CONDITIONAL (re-impl variant-dependent, row 8)
    r_30 = classify_sig_bypass("zynq", "S9", fw_date=date(2019, 7, 30))
    assert r_30.verdict == FlashVerdict.CONDITIONAL
    assert r_30.matched_row == 8
    assert r_30.confidence == "MEDIUM"
    # Aug 1 → RAIL_SHIFT to SD card (row 9)
    r_aug = classify_sig_bypass("zynq", "S9", fw_date=date(2019, 8, 1))
    assert r_aug.verdict == FlashVerdict.RAIL_SHIFT
    assert r_aug.matched_row == 9


def test_post_july_zynq_is_rail_shift_not_unflashable():
    r = classify_sig_bypass("zynq", "S9", fw_date=date(2020, 1, 6))
    assert r.verdict == FlashVerdict.RAIL_SHIFT
    assert r.target_rail == "sd_card"
    # The security contract: never report a flashable-via-SD unit as RSA_WALL.
    assert r.verdict != FlashVerdict.RSA_WALL


# ---------------------------------------------------------------------------
# RAIL_SHIFT — BB18
# ---------------------------------------------------------------------------


def test_beaglebone_is_rail_shift_nand():
    r = classify_sig_bypass("beaglebone", "S19j Pro")
    assert r.verdict == FlashVerdict.RAIL_SHIFT
    assert r.target_rail == "nand_direct"
    assert r.bypass_method == "nand_reflash"
    assert r.matched_row == 10


def test_beaglebone_rail_shift_without_model():
    # Board class alone is enough for the non-web rail.
    r = classify_sig_bypass("beaglebone")
    assert r.verdict == FlashVerdict.RAIL_SHIFT
    assert r.target_rail == "nand_direct"


# ---------------------------------------------------------------------------
# RSA_WALL — Sept-2025+ Amlogic + CVitek eFuse FIP
# ---------------------------------------------------------------------------


def test_amlogic_sept_2025_is_rsa_wall():
    r = classify_sig_bypass("amlogic", "S21 XP", fw_date=date(2025, 10, 1))
    assert r.verdict == FlashVerdict.RSA_WALL
    assert r.matched_row == 13
    assert r.bypass_method == "none"


def test_cvitek_is_rsa_wall_efuse_fip():
    r = classify_sig_bypass("cvitek", "S19k Pro")
    assert r.verdict == FlashVerdict.RSA_WALL
    assert r.matched_row == 14
    assert r.sig_strength == "rsa_aes_efuse"


def test_cvitek_rsa_wall_without_model():
    r = classify_sig_bypass("cvitek")
    assert r.verdict == FlashVerdict.RSA_WALL
    assert r.matched_row == 14


# ---------------------------------------------------------------------------
# UNKNOWN_NEEDS_HARDWARE — conservative default
# ---------------------------------------------------------------------------


def test_unknown_board_class_is_unknown_needs_hardware():
    r = classify_sig_bypass("Some Future Miner X", "MysteryModel")
    assert r.verdict == FlashVerdict.UNKNOWN_NEEDS_HARDWARE
    assert r.verdict != FlashVerdict.FLASHABLE


def test_empty_inputs_are_unknown_needs_hardware():
    r = classify_sig_bypass(None, None)
    assert r.verdict == FlashVerdict.UNKNOWN_NEEDS_HARDWARE


def test_zynq_with_unparseable_fw_is_unknown_never_flashable():
    # A Zynq board whose firmware date can't be recovered must NOT be guessed
    # as flashable — its verdict is date-dependent.
    r = classify_sig_bypass("zynq", "S9", fw_string="30.0.1.3")
    assert r.verdict == FlashVerdict.UNKNOWN_NEEDS_HARDWARE
    assert r.verdict != FlashVerdict.FLASHABLE


def test_amlogic_without_date_is_unknown_not_optimistic():
    # Without a build date we can't tell the pre-2024 CONDITIONAL window from
    # the Sept-2025+ RSA_WALL — conservative default applies.
    r = classify_sig_bypass("amlogic", "S21")
    assert r.verdict == FlashVerdict.UNKNOWN_NEEDS_HARDWARE
    assert r.verdict != FlashVerdict.FLASHABLE


# ---------------------------------------------------------------------------
# Security invariants
# ---------------------------------------------------------------------------


def test_only_zynq_can_ever_be_flashable():
    # Non-Zynq board classes must never resolve to FLASHABLE (their rails are
    # rail-shift or RSA-wall, never a confident web flash).
    for bclass, model, fw in [
        ("beaglebone", "S19j Pro", None),
        ("cvitek", "S19k Pro", None),
        ("amlogic", "S21", date(2023, 1, 1)),  # best case is CONDITIONAL
        ("amlogic", "S21", date(2025, 12, 1)),
    ]:
        r = classify_sig_bypass(bclass, model, fw_date=fw)
        assert r.verdict != FlashVerdict.FLASHABLE


def test_no_result_is_ever_uncited():
    for bclass, model, fw in [
        ("zynq", "S9", date(2019, 6, 1)),
        ("zynq", "S9", date(2019, 8, 1)),
        ("beaglebone", "S19j Pro", None),
        ("amlogic", "S21", date(2025, 12, 1)),
        ("cvitek", "S19k Pro", None),
        ("mystery", "garbage", None),
    ]:
        r = classify_sig_bypass(bclass, model, fw_date=fw)
        assert r.citation, f"missing citation for {bclass}/{model}"


def test_explicit_fw_date_overrides_fw_string():
    # If the caller supplies a parsed date, it wins over the string parse.
    r = classify_sig_bypass(
        "zynq", "S9", fw_date=date(2019, 6, 1), fw_string="Aug 8 2019"
    )
    assert r.verdict == FlashVerdict.FLASHABLE


# ---------------------------------------------------------------------------
# Advisory preflight aggregation (non-gating)
# ---------------------------------------------------------------------------


def test_preflight_checks_severity_ladder():
    flashable = install_rail_preflight_checks(
        classify_sig_bypass("zynq", "S9", fw_date=date(2019, 6, 1))
    )
    assert flashable[0].severity == Severity.INFO

    conditional = install_rail_preflight_checks(
        classify_sig_bypass("zynq", "S9", fw_string="Wed Jul 31 16:18:27 CST 2019")
    )
    assert conditional[0].severity == Severity.WARNING

    rail_shift = install_rail_preflight_checks(
        classify_sig_bypass("beaglebone", "S19j Pro")
    )
    assert rail_shift[0].severity == Severity.INFO
    assert "REDIRECT" in rail_shift[0].label

    rsa_wall = install_rail_preflight_checks(
        classify_sig_bypass("cvitek", "S19k Pro")
    )
    assert rsa_wall[0].severity == Severity.WARNING

    unknown = install_rail_preflight_checks(
        classify_sig_bypass("mystery", "x")
    )
    assert unknown[0].severity == Severity.INFO


def test_preflight_never_emits_a_blocker():
    # Advisory contract: this preflight must NEVER block install (parallel to
    # sku_psu_compat's informational override behavior).
    for bclass, model, fw in [
        ("zynq", "S9", date(2019, 6, 1)),
        ("zynq", "S9", date(2019, 8, 1)),
        ("amlogic", "S21", date(2025, 12, 1)),
        ("cvitek", "S19k Pro", None),
        ("mystery", "x", None),
    ]:
        for chk in install_rail_preflight_checks(
            classify_sig_bypass(bclass, model, fw_date=fw)
        ):
            assert chk.severity != Severity.BLOCKER
