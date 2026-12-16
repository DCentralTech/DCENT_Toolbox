# SPDX-License-Identifier: GPL-3.0-only
import json
import sys
from pathlib import Path

import pytest

LEDGER_DIR = Path(__file__).resolve().parents[3] / "internal development notes"
sys.path.insert(0, str(LEDGER_DIR))
from check_identity import verify_stock_claim

LEDGER = json.loads((LEDGER_DIR / "identity.json").read_text())
# Independent pins from the FR-1.135 stock export and authenticated roster.
CLAIM = {
    "stock_sha256": "ad8a695385bdd29a81975b5f8cefcc5a196546b9f825b7e5c5d5b92e937de53a",
    "member_sha256": "e604ab785fa68964a35011ea73cfbeb8e25daf83d7008899ac936ed1e0b20b8d",
    "topology_sha256": "30efb6194a86350194616bb65e651fb423faa3aacf1b36e06eb389483df4c7d1",
    "scope": "stock declaration", "medium": "liquid", "controller": "Zynq",
    "subtype": "zynq7007_H6HB70701", "release": "20261111", "asic": "BM1370",
    "target": "am2-s21plus-hydro", "selector": "H6HB70701",
    "chips": 95, "chains": 3, "interval": 2,
}


@pytest.mark.parametrize("target,selector", [
    ("am2-s21plus-hydro", "H6HB70701"), ("am2-s21plus-hydro-hv", "H6HB70704"),
])
def test_stock_declaration_is_bound_to_exact_sibling(target, selector):
    assert verify_stock_claim(LEDGER, dict(CLAIM, target=target, selector=selector)) == "s21-hyd"


@pytest.mark.parametrize("field,value,reason", [
    ("stock_sha256", "a" * 64, "stock package"),
    ("member_sha256", "b" * 64, "stock member"),
    ("controller", "AML", "controller"), ("medium", "air", "medium"),
    ("release", "20251024", "release"), ("selector", "H6HB70704", "selector and target"),
    ("target", "am2-s21plus-hydro-hv", "selector and target"),
    ("topology_sha256", "c" * 64, "topology_sha256"),
    ("chips", 85, "chips"), ("interval", 1, "interval"),
    ("scope", "installed dispatch", "receipt scope"),
])
def test_single_fault_refused(field, value, reason):
    with pytest.raises(ValueError, match=f"^{reason}$"):
        verify_stock_claim(LEDGER, dict(CLAIM, **{field: value}))


def test_missing_interval_and_unassigned_selector_refused():
    partial = CLAIM.copy()
    del partial["interval"]
    with pytest.raises(ValueError, match="^interval$"):
        verify_stock_claim(LEDGER, partial)
    with pytest.raises(ValueError, match="^selector and target$"):
        verify_stock_claim(LEDGER, dict(CLAIM, selector="H6HB70706", chips=85))


def test_roster_inventories_both_unresolved_aml_children_and_later_selectors():
    by_name = {p["stock"]: p for p in LEDGER["packages"]}
    for name in ("s21_plus_hydro_fr1135", "s21_plus_hydro_fr123"):
        zynq, aml = by_name[name]["members"]
        assert aml["subtype"] == "AMLCtrl_H6HB70701"
        assert aml["target"] is None and aml["issuer_from_retained_verification"] is None
        assert zynq["offset"] + zynq["bytes"] == aml["offset"]
        assert aml["offset"] + aml["bytes"] == by_name[name]["bytes"]
    zynq = by_name["s21_plus_hydro_fr1135"]["members"][0]
    assert {r["selector"]: r["chips"] for r in zynq["selectors"]} == {
        "H6HB70701": 95, "H6HB70702": 95, "H6HB70704": 95, "H6HB70706": 85, "H6HB70707": 95,
    }
