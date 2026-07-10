"""Tests for the Bitmain signature-bypass version matrix (PR-018, 2026-05-16).

Exercises ``dcent_toolbox.preflight.sig_bypass_matrix`` — the host-side,
``device_contact: none`` compiled bypassability matrix. These tests DO NOT
touch the network, SSH, or any miner state: every classification is a pure
host-side lookup over a model string + firmware-version string.

Security doctrine under test: the classifier must be **conservative on
unknown** — anything it cannot positively resolve from the corpus must come
back ``UNKNOWN_NEEDS_HARDWARE`` / ``NOT_BYPASSABLE`` /
``NOT_WEB_SIGNATURE_RAIL``, never an optimistic ``BYPASSABLE``.
"""

from __future__ import annotations

from dcent_toolbox.preflight import (
    BypassMethod,
    BypassVerdict,
    SigBoardClass,
    ZynqFwWindow,
    classify_board_class,
    classify_sig_bypass,
    classify_zynq_fw_window,
)


# ---------------------------------------------------------------------------
# classify_board_class
# ---------------------------------------------------------------------------


def test_board_class_zynq_legacy_models():
    assert classify_board_class("Antminer S9") == SigBoardClass.ZYNQ
    assert classify_board_class("S9i") == SigBoardClass.ZYNQ
    assert classify_board_class("T9+") == SigBoardClass.ZYNQ
    assert classify_board_class("S17 Pro") == SigBoardClass.ZYNQ
    assert classify_board_class("T17") == SigBoardClass.ZYNQ


def test_board_class_explicit_hint_wins():
    # Model name alone is ambiguous for S19j Pro (BB / AML / CV carriers);
    # the explicit fingerprint hint must win.
    assert (
        classify_board_class("S19j Pro", explicit_board_class="beaglebone")
        == SigBoardClass.BEAGLEBONE
    )
    assert (
        classify_board_class("S19j Pro", explicit_board_class="amlogic")
        == SigBoardClass.AMLOGIC
    )


def test_board_class_ambiguous_model_without_hint_is_unknown():
    # Bare "S19j Pro" must NOT be guessed as Zynq — it spans carriers.
    assert classify_board_class("S19j Pro") == SigBoardClass.UNKNOWN
    assert classify_board_class("S21") == SigBoardClass.UNKNOWN


def test_board_class_empty_is_unknown():
    assert classify_board_class("") == SigBoardClass.UNKNOWN
    assert classify_board_class(None) == SigBoardClass.UNKNOWN


def test_board_class_disambiguated_tokens():
    assert classify_board_class("BB18") == SigBoardClass.BEAGLEBONE
    assert classify_board_class("C81") == SigBoardClass.AMLOGIC
    assert classify_board_class("C88") == SigBoardClass.CVITEK


def test_board_class_unrecognised_hint_is_unknown():
    assert (
        classify_board_class("S9", explicit_board_class="not_a_class")
        == SigBoardClass.UNKNOWN
    )


# ---------------------------------------------------------------------------
# classify_zynq_fw_window
# ---------------------------------------------------------------------------


def test_fw_window_pre_july_2019_freeform():
    # Live recon date string from BITMAIN_SIGNATURE_BYPASS.md:32.
    assert (
        classify_zynq_fw_window("Mon Jul 1 11:19:33 CST 2019")
        == ZynqFwWindow.JUL_1_2019
    )
    assert (
        classify_zynq_fw_window("Fri Jun 28 09:00:00 CST 2019")
        == ZynqFwWindow.PRE_JUL_2019
    )
    assert (
        classify_zynq_fw_window("Tue May 14 12:00:00 CST 2018")
        == ZynqFwWindow.PRE_JUL_2019
    )


def test_fw_window_jul31_exact_freeform_and_compact():
    assert (
        classify_zynq_fw_window("Wed Jul 31 16:18:27 CST 2019")
        == ZynqFwWindow.JUL_31_2019_EXACT
    )
    # Compact form embedded in the bitmain update filename.
    assert (
        classify_zynq_fw_window(
            "Antminer-S9-xilinx-201907311618-autofreq-user-Update2UBI-NF-sig.tar.gz"
        )
        == ZynqFwWindow.JUL_31_2019_EXACT
    )


def test_fw_window_jul_2019_other_is_not_the_exact_build():
    # Jul-30 is NOT the exact-31 security build — our re-impl is UNKNOWN
    # there, so this must classify distinctly.
    assert (
        classify_zynq_fw_window("Tue Jul 30 10:00:00 CST 2019")
        == ZynqFwWindow.JUL_2019_OTHER
    )


def test_fw_window_post_july_2019():
    assert (
        classify_zynq_fw_window("Thu Aug 8 22:00:00 CST 2019")
        == ZynqFwWindow.POST_JUL_2019
    )
    assert (
        classify_zynq_fw_window("Mon Jan 6 10:00:00 CST 2020")
        == ZynqFwWindow.POST_JUL_2019
    )


def test_fw_window_unparseable_is_unknown():
    assert classify_zynq_fw_window("") == ZynqFwWindow.UNKNOWN
    assert classify_zynq_fw_window(None) == ZynqFwWindow.UNKNOWN
    assert classify_zynq_fw_window("30.0.1.3") == ZynqFwWindow.UNKNOWN
    assert classify_zynq_fw_window("garbage no date") == ZynqFwWindow.UNKNOWN


# ---------------------------------------------------------------------------
# classify_sig_bypass — Zynq positive cells (the only BYPASSABLE rows)
# ---------------------------------------------------------------------------


def test_pre_july_2019_zynq_is_bypassable_via_cgi_overwrite():
    d = classify_sig_bypass("Antminer S9", "Fri Jun 28 09:00:00 CST 2019")
    assert d.board_class == SigBoardClass.ZYNQ
    assert d.fw_window == ZynqFwWindow.PRE_JUL_2019
    assert d.verdict == BypassVerdict.BYPASSABLE
    assert d.primary_method == BypassMethod.CGI_OVERWRITE
    assert BypassMethod.RUNME_PATCHER in d.fallback_methods
    assert d.citation  # every decision must carry a citation


def test_jul_1_2019_zynq_is_bypassable_live_confirmed():
    d = classify_sig_bypass("S9i", "Mon Jul 1 11:19:33 CST 2019")
    assert d.fw_window == ZynqFwWindow.JUL_1_2019
    assert d.verdict == BypassVerdict.BYPASSABLE
    assert d.primary_method == BypassMethod.CGI_OVERWRITE
    assert "C7" in d.citation


def test_s17_pre_july_2019_is_bypassable():
    d = classify_sig_bypass("S17 Pro", "Tue Jun 4 12:00:00 CST 2019")
    assert d.board_class == SigBoardClass.ZYNQ
    assert d.verdict == BypassVerdict.BYPASSABLE


# ---------------------------------------------------------------------------
# classify_sig_bypass — conservative / blocked / unknown cells
# ---------------------------------------------------------------------------


def test_jul31_exact_is_bypassable_runme_proven():
    # 2026-06-02: the VNish Unlocker2 signature.exe first-stage payload was
    # decrypted to a verified tar.gz (exploits.unlocker2_decrypt), so the
    # exact Jul-31-2019 build the tool is date-gated to is now PROVEN
    # bypassable via the RUNME patcher (was CONDITIONALLY_BYPASSABLE).
    d = classify_sig_bypass(
        "S9", "Antminer-S9-xilinx-201907311618-autofreq-user.tar.gz"
    )
    assert d.fw_window == ZynqFwWindow.JUL_31_2019_EXACT
    assert d.verdict == BypassVerdict.BYPASSABLE
    assert d.primary_method == BypassMethod.RUNME_PATCHER
    assert d.fallback_rail_hint == "sd-card"


def test_jul_2019_other_is_unknown_needs_hardware():
    # Our re-impl works on SOME variants only — must NOT be optimistic.
    d = classify_sig_bypass("S9", "Tue Jul 30 10:00:00 CST 2019")
    assert d.fw_window == ZynqFwWindow.JUL_2019_OTHER
    assert d.verdict == BypassVerdict.UNKNOWN_NEEDS_HARDWARE
    assert d.fallback_rail_hint == "sd-card"


def test_post_july_2019_zynq_is_not_bypassable_via_web():
    d = classify_sig_bypass("S9", "Thu Aug 8 22:00:00 CST 2019")
    assert d.fw_window == ZynqFwWindow.POST_JUL_2019
    assert d.verdict == BypassVerdict.NOT_BYPASSABLE
    assert d.primary_method == BypassMethod.NOT_BYPASSABLE
    assert d.fallback_rail_hint == "sd-card"


def test_zynq_unparseable_fw_is_unknown_never_optimistic():
    d = classify_sig_bypass("S9", "30.0.1.3")
    assert d.board_class == SigBoardClass.ZYNQ
    assert d.fw_window == ZynqFwWindow.UNKNOWN
    assert d.verdict == BypassVerdict.UNKNOWN_NEEDS_HARDWARE
    assert d.verdict != BypassVerdict.BYPASSABLE


# ---------------------------------------------------------------------------
# classify_sig_bypass — non-Zynq board classes are NOT the web-sig rail
# ---------------------------------------------------------------------------


def test_beaglebone_is_not_web_signature_rail():
    d = classify_sig_bypass("S19j Pro", None, explicit_board_class="beaglebone")
    assert d.board_class == SigBoardClass.BEAGLEBONE
    assert d.verdict == BypassVerdict.NOT_WEB_SIGNATURE_RAIL
    assert d.primary_method == BypassMethod.NOT_WEB_SIGNATURE_RAIL
    # It must NOT be reported as "blocked" — there's simply no sig wall.
    assert d.verdict != BypassVerdict.NOT_BYPASSABLE


def test_amlogic_is_not_web_signature_rail():
    d = classify_sig_bypass("S21", None, explicit_board_class="amlogic")
    assert d.board_class == SigBoardClass.AMLOGIC
    assert d.verdict == BypassVerdict.NOT_WEB_SIGNATURE_RAIL


def test_cvitek_is_not_bypassable():
    d = classify_sig_bypass("S19k Pro", None, explicit_board_class="cvitek")
    assert d.board_class == SigBoardClass.CVITEK
    assert d.verdict == BypassVerdict.NOT_BYPASSABLE


def test_unknown_board_is_unknown_needs_hardware():
    d = classify_sig_bypass("Some Future Miner X", "Mon Jan 1 00:00:00 CST 2027")
    assert d.board_class == SigBoardClass.UNKNOWN
    assert d.verdict == BypassVerdict.UNKNOWN_NEEDS_HARDWARE
    assert d.verdict != BypassVerdict.BYPASSABLE


# ---------------------------------------------------------------------------
# Invariant: no decision is ever uncited, and only Zynq rows can be BYPASSABLE
# ---------------------------------------------------------------------------


def test_every_decision_carries_a_citation():
    for model, fw, hint in [
        ("S9", "Jun 1 2019", None),
        ("S9", "Wed Jul 31 16:18:27 CST 2019", None),
        ("S9", "Aug 8 2019", None),
        ("S19j Pro", None, "beaglebone"),
        ("S21", None, "amlogic"),
        ("S19k Pro", None, "cvitek"),
        ("Mystery", "garbage", None),
    ]:
        d = classify_sig_bypass(model, fw, explicit_board_class=hint)
        assert d.citation, f"missing citation for {model!r}/{fw!r}"


def test_only_zynq_rows_can_be_bypassable():
    # Security invariant: a non-Zynq board must never resolve to BYPASSABLE
    # or CONDITIONALLY_BYPASSABLE on the web-signature rail.
    for hint in ("beaglebone", "amlogic", "cvitek"):
        d = classify_sig_bypass("S19j Pro", "Jun 1 2019", explicit_board_class=hint)
        assert d.verdict not in (
            BypassVerdict.BYPASSABLE,
            BypassVerdict.CONDITIONALLY_BYPASSABLE,
        )
