# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Golden-reply tests for the canonical CGMiner/BTMiner wire contract.

These pin the ONE place the GH/s-vs-MH/s unit rule lives (``backends/
_cgminer_shape.py``) so the BitAxe-class 1000x bug can never reappear in the
CGMiner path — and document the deliberate warmup-fallthrough unification.
"""

from __future__ import annotations

import json
from pathlib import Path

from dcent_toolbox.backends._cgminer_shape import (
    apply_summary,
    blocks,
    boards_from_devs,
    first_block,
    summary_hashrate_ghs,
)

# A realistic ~13.5 TH/s S9-class CGMiner reply set.
_GHS = 13500.0  # 13.5 TH/s expressed in GH/s
_BOARDS = 3
_PER_BOARD_MHS = _GHS * 1000.0 / _BOARDS  # DEVS rows report MH/s


def _shared_dcentos_contract() -> dict:
    path = (
        Path(__file__).resolve().parents[2]
        / "dcentos"
        / "contracts"
        / "cgminer"
        / "dcentos_cgminer_golden.json"
    )
    return json.loads(path.read_text(encoding="utf-8"))


def _summary(**fields) -> dict:
    return {"STATUS": [{"STATUS": "S"}], "SUMMARY": [fields], "id": 1}


def _devs() -> dict:
    return {
        "STATUS": [{"STATUS": "S"}],
        "DEVS": [
            {"ASC": i, "MHS 5s": _PER_BOARD_MHS, "Temperature": 60.0 + i}
            for i in range(_BOARDS)
        ],
        "id": 1,
    }


# ── the unit contract ───────────────────────────────────────────────────────
def test_ghs_is_read_verbatim_as_ghs():
    assert summary_hashrate_ghs({"GHS 5s": _GHS}) == _GHS
    # the exact bitaxe-class mistake: a GH/s field must NOT become MH/s
    assert summary_hashrate_ghs({"GHS 5s": 500.0}) == 500.0


def test_mhs_keys_divide_by_1000():
    assert summary_hashrate_ghs({"MHS 5s": _GHS * 1000.0}) == _GHS
    assert summary_hashrate_ghs({"MHS av": _GHS * 1000.0}) == _GHS
    assert summary_hashrate_ghs({"HS RT": _GHS * 1000.0}) == _GHS


def test_ghs_wins_over_mhs_when_both_present_and_nonzero():
    assert summary_hashrate_ghs({"GHS 5s": _GHS, "MHS av": 999.0}) == _GHS


def test_ghs_key_resolution_order():
    # GHS av used when GHS 5s absent
    assert summary_hashrate_ghs({"GHS av": _GHS}) == _GHS
    assert summary_hashrate_ghs({"GHS 1m": _GHS}) == _GHS


def test_present_but_zero_ghs_falls_through_to_mhs_warmup():
    # A warming-up miner reports GHS 5s = 0 while the MH/s window accumulates.
    # The unified contract reports the real hashrate rather than a bogus 0.
    assert summary_hashrate_ghs({"GHS 5s": 0.0, "MHS av": _GHS * 1000.0}) == _GHS


def test_zero_ghs_with_no_mhs_stays_zero():
    assert summary_hashrate_ghs({"GHS 5s": 0.0}) == 0.0


def test_empty_or_bad_input_is_zero_not_raise():
    assert summary_hashrate_ghs({}) == 0.0
    assert summary_hashrate_ghs(None) == 0.0
    assert summary_hashrate_ghs({"GHS 5s": "not-a-number"}) == 0.0
    assert summary_hashrate_ghs({"MHS 5s": None}) == 0.0


# ── section extraction ──────────────────────────────────────────────────────
def test_first_block_pulls_the_summary_object():
    fb = first_block(_summary(**{"GHS 5s": _GHS}), "SUMMARY")
    assert fb.get("GHS 5s") == _GHS


def test_first_block_absent_section_is_empty_dict():
    assert first_block({"id": 1}, "SUMMARY") == {}
    assert first_block(None, "SUMMARY") == {}


def test_first_block_tries_key_variants_and_skips_status_rows():
    lower = {"summary": [{"STATUS": "S"}, {"GHS 5s": _GHS}], "id": 1}
    # the {"STATUS": ...} marker row is skipped; the real object is returned
    assert first_block(lower, "SUMMARY", "summary").get("GHS 5s") == _GHS


def test_blocks_tolerates_dict_body():
    assert blocks({"SUMMARY": {"GHS 5s": _GHS}}, "SUMMARY") == [{"GHS 5s": _GHS}]


# ── apply_summary ───────────────────────────────────────────────────────────
class _Status:
    def __init__(self):
        self.hashrate_ghs = 0.0
        self.accepted = 0
        self.rejected = 0
        self.hw_errors = 0
        self.uptime = 0


def test_apply_summary_fills_the_shared_fields():
    st = _Status()
    apply_summary(st, {"GHS 5s": _GHS, "Accepted": 10, "Rejected": 2,
                       "Hardware Errors": 1, "Elapsed": 3600})
    assert st.hashrate_ghs == _GHS
    assert (st.accepted, st.rejected, st.hw_errors, st.uptime) == (10, 2, 1, 3600)


def test_apply_summary_noop_on_empty():
    st = _Status()
    apply_summary(st, {})
    apply_summary(st, None)
    assert st.hashrate_ghs == 0.0 and st.accepted == 0


def test_apply_summary_int_coercion_tolerates_float_strings():
    st = _Status()
    apply_summary(st, {"Accepted": "10.0", "Elapsed": "3600.0"})
    assert st.accepted == 10 and st.uptime == 3600


# ── boards_from_devs ────────────────────────────────────────────────────────
def test_boards_from_devs_unit_and_shape():
    boards = boards_from_devs(_devs())
    assert len(boards) == _BOARDS
    # per-board MH/s / 1000 → GH/s, summing to the device hashrate
    assert abs(sum(b["hashrate_ghs"] for b in boards) - _GHS) < 1.0
    assert boards[0]["id"] == 0
    assert boards[0]["temp"] == 60.0


def test_boards_from_devs_temp_falls_back_to_temp_key():
    reply = {"DEVS": [{"ID": 7, "MHS 5s": 1000.0, "Temp": 55.0}], "id": 1}
    board = boards_from_devs(reply)[0]
    assert board["id"] == 7
    assert board["temp"] == 55.0
    assert board["hashrate_ghs"] == 1.0


def test_boards_from_devs_empty_when_no_devs_section():
    assert boards_from_devs({"id": 1}) == []
    assert boards_from_devs(None) == []


def test_dcentos_shared_cgminer_contract_fixture_parses_like_toolbox_expects():
    contract = _shared_dcentos_contract()

    summary = first_block(contract["summary"], "SUMMARY")
    assert summary_hashrate_ghs(summary) == 103900.0

    st = _Status()
    apply_summary(st, summary)
    assert st.hashrate_ghs == 103900.0
    assert (st.accepted, st.rejected, st.hw_errors, st.uptime) == (40, 1, 10, 7800)

    boards = boards_from_devs(contract["devs"])
    assert len(boards) == 2
    assert abs(sum(board["hashrate_ghs"] for board in boards) - 41500.0) < 1e-9
    assert boards[0] == {"id": 0, "hashrate_ghs": 21000.0, "temp": 62.5}
    assert boards[1] == {"id": 1, "hashrate_ghs": 20500.0, "temp": 64.0}

    version = first_block(contract["version"], "VERSION")
    assert version["CGMiner"].startswith("dcentrald/")
    assert version["Miner"].startswith("dcentrald/")
    assert version["BMMiner"].startswith("dcentrald/")
    assert version["API"] == "3.7"
    assert version["Firmware"] == "DCENTOS"
    assert version["Type"].startswith("Antminer")
