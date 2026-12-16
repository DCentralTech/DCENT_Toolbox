# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""2026-08-27 Antminer 17-Series Complete Unlock Armada tests.

Pins the desk-side install/unlock routing surface for the four BM1397 SKUs
(S17 / S17 Pro via am2-s17p, S17+, T17, T17+):

* installer normalization keeps the distinct 17-series SKUs on their exact
  board targets (a 3x65 S17+ must never collapse onto the 3x48 S17 route);
* stock-source facts stay pure evidence-gap signposts naming the campaign's
  routes (SD trial / ramdisk-swap lab), with NO install method bound;
* dcentos-source persistent-lab candidates list the operator gates and bind
  no writer;
* the fingerprint EFUSE_STATUS interpretation (0xF800D010 bit 0x400) and
  the 17-family per-model facts table (BHB076xx/077xx geometry);
* the S17-family install-route cascade in locked_install.zynq_unlock_state;
* the read-only x17 plaintext EEPROM classification (A3's format).
"""

from __future__ import annotations

import struct

from dcent_toolbox.core.board_catalog import lookup_board
from dcent_toolbox.core.eeprom_decoder import classify_eeprom, classify_x17_page, x17_crc16
from dcent_toolbox.core.installer import (
    _canonical_board_target,
    iter_install_support_facts,
)
from dcent_toolbox.locked_install.zynq_unlock_state import (
    RAMDISK_SWAP_ROUTE_ID,
    s17_family_install_routes,
)
from dcent_toolbox.unlocks.board_fingerprint import (
    S17_FAMILY_MODEL_FACTS,
    _miner_model_from_probe,
    interpret_efuse_status_word,
)


def _facts_by_route() -> dict[str, object]:
    return {fact.route_id: fact for fact in iter_install_support_facts()}


FOUR_TARGETS = ("am2-s17", "am2-s17plus", "am2-t17", "am2-t17plus")


# ─── normalization ──────────────────────────────────────────────────────────


def test_canonical_board_target_keeps_17_series_skus_distinct():
    assert _canonical_board_target("am2-s17p") == "am2-s17"
    assert _canonical_board_target("Antminer S17 Pro") == "am2-s17"
    assert _canonical_board_target("Antminer S17+") == "am2-s17plus"
    assert _canonical_board_target("am2-s17plus") == "am2-s17plus"
    assert _canonical_board_target("am2-t17") == "am2-t17"
    assert _canonical_board_target("T17") == "am2-t17"
    assert _canonical_board_target("am2-t17plus") == "am2-t17plus"
    assert _canonical_board_target("T17+") == "am2-t17plus"


def test_e_variants_do_not_borrow_the_bm1397_targets():
    # Their independent BM1396 SD lanes now exist; preserve identity without
    # borrowing any of the BM1397 persistent writers.
    assert _canonical_board_target("t17e") == "am2-t17e"
    assert _canonical_board_target("am2-t17e") == "am2-t17e"
    assert _canonical_board_target("s17e") == "am2-s17e"


# ─── stock signposts ────────────────────────────────────────────────────────


def test_am2_s17_route_promotion():
    """Every 17-series stock target resolves a NAMED gap route, pure signpost."""
    facts = _facts_by_route()
    for target in FOUR_TARGETS:
        route = f"stock-{target}-evidence-gap"
        assert route in facts, route
        fact = facts[route]
        assert fact.source_firmware == "stock"
        assert fact.board_family == "am2"
        assert fact.board_target == target
        assert fact.planner_outcome == "evidence-gap"
        assert fact.install_method == ""
        assert fact.required_capabilities == ()
        assert fact.transports == ()
        notes = fact.notes.lower()
        assert "sd trial" in notes or "sd-boot" in notes
        assert "ramdisk-swap" in notes


def test_am2_s17_wave20_joins_the_target_sysupgrade_registration():
    """am2-s17 (S17 / S17 Pro via am2-s17p) joins the wave-19 registration.

    Wave-20 bcb100-verdict (2026-10-17): the wave-19 s17-update lane left
    am2-s17 evidence-gap by design (its census rows belonged to another
    lane's adjudication) and documented the one-step integrator promotion.
    This wave applies it: same honesty law as the siblings - REGISTRATION
    ONLY, notes must keep saying no live unit exists and no live persistent
    flash has been performed, proof scope stays exact_target_lab_only, and
    the AM2 lab gates stay named in local_inputs. The eFuse preflight wording
    stays (locked units get the SD-trial / ramdisk-swap routes instead).
    """
    facts = _facts_by_route()
    fact = facts["dcentos-am2-s17-persistent-lab"]
    assert fact.source_firmware == "dcentos"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s17"
    assert fact.planner_outcome == "supported"
    assert fact.install_method == "target_sysupgrade"
    assert getattr(fact, "proof_scope", "") == "exact_target_lab_only"
    local_inputs = getattr(fact, "local_inputs", ())
    assert "--accept-am2-persistent-lab" in local_inputs
    assert "--i-have-recovery" in local_inputs
    notes = fact.notes.lower()
    assert "fw_setenv" in notes
    assert "never raw mtd4" in notes
    assert "no live" in notes
    assert "no live persistent flash has been performed" in notes
    assert "operator-gated" in notes
    assert "sd-trial" in notes
    assert "wave-20" in notes


# wave-19 s17-update +3 (2026-10-17): am2-s17plus / am2-t17 / am2-t17plus
# moved from evidence-gap to the am2-s19pro-mirror registration class.
# wave-20 bcb100-verdict +1 (2026-10-17): am2-s17 (S17 / S17 Pro via
# am2-s17p) joined the same class (pinned in its own test above).
PROMOTED_TARGETS = ("am2-s17plus", "am2-t17", "am2-t17plus")


def test_am2_s17_wave19_targets_register_the_target_sysupgrade_route():
    """The wave-19 SKUs mirror the am2-s19pro dcentos-source registration.

    planner_outcome="supported" + install_method="target_sysupgrade" is
    REGISTRATION ONLY: the notes must keep saying no live unit exists and no
    live persistent flash has been performed (the honesty law the s19pro
    fact itself carries), the proof scope stays exact_target_lab_only, and
    the AM2 lab gates stay named in local_inputs.
    """
    facts = _facts_by_route()
    for target in PROMOTED_TARGETS:
        route = f"dcentos-{target}-persistent-lab"
        assert route in facts, route
        fact = facts[route]
        assert fact.source_firmware == "dcentos"
        assert fact.board_family == "am2"
        assert fact.board_target == target
        assert fact.planner_outcome == "supported"
        assert fact.install_method == "target_sysupgrade"
        assert getattr(fact, "proof_scope", "") == "exact_target_lab_only"
        local_inputs = getattr(fact, "local_inputs", ())
        assert "--accept-am2-persistent-lab" in local_inputs
        assert "--i-have-recovery" in local_inputs
        notes = fact.notes.lower()
        assert "fw_setenv" in notes
        assert "no live" in notes
        assert "no live persistent flash has been performed" in notes
        assert "operator-gated" in notes
        assert "never raw mtd4" in notes


def test_am2_s17_efuse_gate_is_named_in_the_am2_s17_persistent_fact():
    fact = _facts_by_route()["dcentos-am2-s17-persistent-lab"]
    assert "0xF800D010" in fact.notes
    assert "0x400" in fact.notes


# ─── board catalog ──────────────────────────────────────────────────────────


def test_board_catalog_resolves_the_four_targets_with_bm1397():
    for target in FOUR_TARGETS:
        descriptor = lookup_board(target)
        assert descriptor is not None, target
        assert "BM1397" in descriptor.asic_chips, (target, descriptor.asic_chips)


# ─── fingerprint: EFUSE_STATUS + model facts ────────────────────────────────


def test_interpret_efuse_status_word_bit_0x400():
    assert interpret_efuse_status_word("0x00000000") == "unlocked"
    assert interpret_efuse_status_word("0x00000400") == "locked"
    assert interpret_efuse_status_word("0x00000C00") == "locked"
    # All bits set EXCEPT bit 10 -> unlocked (the gate is exactly 0x400).
    assert interpret_efuse_status_word("0xFFFFFBFF") == "unlocked"
    assert interpret_efuse_status_word("0x00000200") == "unlocked"
    assert interpret_efuse_status_word("") == ""
    assert interpret_efuse_status_word("0xZZ") == ""
    assert interpret_efuse_status_word("timeout") == ""


def test_s17_family_model_facts_table():
    assert S17_FAMILY_MODEL_FACTS["S17"]["chips_per_chain"] == 48
    assert S17_FAMILY_MODEL_FACTS["S17 Pro"]["board_pn"] == "BHB07601"
    assert S17_FAMILY_MODEL_FACTS["S17+"]["chips_per_chain"] == 65
    assert S17_FAMILY_MODEL_FACTS["S17+"]["board_pn"] == "BHB07602"
    assert S17_FAMILY_MODEL_FACTS["T17"]["chips_per_chain"] == 30
    assert S17_FAMILY_MODEL_FACTS["T17"]["board_pn"] == "BHB07701"
    assert S17_FAMILY_MODEL_FACTS["T17+"]["chips_per_chain"] == 44
    assert S17_FAMILY_MODEL_FACTS["T17+"]["board_pn"] == "BHB07702"
    # Controller classes: G2a dsPIC on S17-class, G2b PIC16 on "+"-class.
    assert "dsPIC33" in str(S17_FAMILY_MODEL_FACTS["S17"]["controller_class"])
    assert "dsPIC33" in str(S17_FAMILY_MODEL_FACTS["T17"]["controller_class"])
    assert "PIC16" in str(S17_FAMILY_MODEL_FACTS["S17+"]["controller_class"])
    assert "PIC16" in str(S17_FAMILY_MODEL_FACTS["T17+"]["controller_class"])


def test_miner_model_probe_distinguishes_plus_variants():
    assert _miner_model_from_probe("antminer s17 pro") == "S17 Pro"
    assert _miner_model_from_probe("antminer s17+") == "S17+"
    assert _miner_model_from_probe("Antminer T17+") == "T17+"
    assert _miner_model_from_probe("t17") == "T17"
    assert _miner_model_from_probe("s17") == "S17"


# ─── unlock-state cascade ───────────────────────────────────────────────────


def test_s17_family_install_routes_follow_the_efuse_bit():
    assert s17_family_install_routes("unlocked") == (
        "sd_trial",
        "nand_ab_sysupgrade_lab",
    )
    assert s17_family_install_routes("locked") == (
        "sd_trial",
        RAMDISK_SWAP_ROUTE_ID,
    )
    # Unreadable word: the full-chain candidate is listed but the ramdisk
    # fallback is appended too — unreadable never silently unlocks NAND.
    assert s17_family_install_routes("") == (
        "sd_trial",
        "nand_ab_sysupgrade_lab",
        RAMDISK_SWAP_ROUTE_ID,
    )
    assert "sd_trial" in s17_family_install_routes("locked")


# ─── x17 EEPROM shape (read-only) ───────────────────────────────────────────


def _synthetic_x17_page() -> bytes:
    page = bytearray(256)
    struct.pack_into("<H", page, 0x00, 0x1397)
    struct.pack_into("<H", page, 0x20, 0x1397)
    struct.pack_into("<H", page, 0x1E, x17_crc16(bytes(page[0x00:0x1E])))
    return bytes(page)


def test_x17_page_shape_recognizes_the_plaintext_page():
    shape = classify_x17_page(_synthetic_x17_page())
    assert shape["is_x17"] is True
    assert shape["magic_0x00"] == 0x1397
    assert shape["crc1_stored"] == shape["crc1_calc"]
    assert shape["write_policy"].startswith("0x50-0x57 write-denied")


def test_classify_eeprom_routes_x17_pages_to_the_x17_parser():
    assert classify_eeprom(_synthetic_x17_page()).parser == "x17_plain"
    # An x19 format-4 page still classifies as x19 — the magic check cannot
    # swallow the 0x04 0x11 preamble.
    x19 = bytearray(256)
    x19[0], x19[1] = 0x04, 0x11
    assert classify_eeprom(bytes(x19)).parser == "x19_xxtea"
    # Too-short buffers are not x17.
    assert classify_x17_page(b"\x97\x13")["is_x17"] is False
