"""Phase 2B (v2 preparedness sweep, 2026-05-15): planner tests for the
S21 / S21 Pro / S21 XP three-way disambiguation.

Before Phase 2B, `_canonical_board_target` matched a bare "s21" substring
which swallowed "s21 pro" / "s21 xp" — so S21 Pro / S21 XP carriers (which
carry **BM1370** TSMC 3 nm silicon, NOT the BM1368 of the base S21)
silently routed through the BM1368-tuned `amlogic-s21` / `amlogic-stock`
install + restore-to-stock paths. The v2 sweep audits
(`internal development notes`
§3 + `audits/am3-aml.md` §3.2) classified this as the largest **silent**
routing risk on the install matrix.

These tests prove:

1. The board-target canonicalizer (`_canonical_board_target`) emits the
   three distinct canonicals `amlogic-s21`, `amlogic-s21pro`,
   `amlogic-s21xp` from the corresponding model + hwid forms.
2. The detector (`preflight.detect_board_target`) emits the same three
   canonicals from `MinerState.model` / `MinerState.hwid` strings.
3. The Amlogic product-family hint emits the matching three discriminators
   `s21`, `s21pro`, `s21xp` so the install-fact matcher
   (`_matched_install_support_fact`) discriminates BM1370 facts from
   BM1368 facts when multiple facts share `(source, board_target, method)`.
4. The shipped support matrix carries the six new install facts (two
   runtime-only BraiinsOS, two VNish evidence-gap, two stock evidence-gap)
   with the right gates + `product_family` discriminators, and the BM1370
   driver is named in their notes so the firmware-side counterpart is
   discoverable.
5. No-regression: the bare-S21 detection still resolves
   `braiinsos-amlogic-s21-runtime` / `vnish-amlogic-s21-evidence-gap`
   unchanged.
"""

from __future__ import annotations

import pytest

from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import (
    _amlogic_product_family_hint,
    _canonical_board_target,
)
from dcent_toolbox.core.preflight import MinerState, detect_board_target


# ---------------------------------------------------------------------------
# 1. Canonical board target — three-way split
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        # Bare S21 (BM1368) — must NOT regress to a BM1370 target.
        ("amlogic-s21", "amlogic-s21"),
        ("Antminer S21", "amlogic-s21"),
        ("s21", "amlogic-s21"),
        # S21 Pro (BM1370) — every spelling we see in the wild.
        ("amlogic-s21pro", "amlogic-s21pro"),
        ("Antminer S21 Pro", "amlogic-s21pro"),
        ("s21 pro", "amlogic-s21pro"),
        ("s21pro", "amlogic-s21pro"),
        ("am3-s21pro", "amlogic-s21pro"),
        # S21 XP (BM1370) — every spelling we see in the wild.
        ("amlogic-s21xp", "amlogic-s21xp"),
        ("Antminer S21 XP", "amlogic-s21xp"),
        ("s21 xp", "amlogic-s21xp"),
        ("s21xp", "amlogic-s21xp"),
        ("am3-s21xp", "amlogic-s21xp"),
    ],
)
def test_canonical_board_target_disambiguates_s21_vs_pro_vs_xp(raw, expected):
    assert _canonical_board_target(raw) == expected


def test_canonical_board_target_s21pro_xp_cannot_collapse_to_base_s21():
    """Hard regression guard: the BM1370 SKUs must NEVER resolve to the
    BM1368 `amlogic-s21` canonical. This is the load-bearing assertion
    that closes the v2-sweep silent-routing gap."""
    assert _canonical_board_target("Antminer S21 Pro") != "amlogic-s21"
    assert _canonical_board_target("Antminer S21 XP") != "amlogic-s21"
    assert _canonical_board_target("s21pro") != "amlogic-s21"
    assert _canonical_board_target("s21xp") != "amlogic-s21"


# ---------------------------------------------------------------------------
# 2. detect_board_target() — preflight classifier
# ---------------------------------------------------------------------------


def _state(model: str = "", hwid: str = "", arch: str = "aarch64", soc: str = "amlogic") -> MinerState:
    """MinerState fixture — only fields that influence detect_board_target
    are populated. Defaults match an Amlogic stock-Bitmain shape so the
    classifier reaches the amlogic branch in `detect_board_target`."""
    return MinerState(
        arch=arch,
        soc=soc,
        model=model,
        hwid=hwid,
        ram_mb=1024,
        tmp_free_kb=180_000,
        kernel_version="4.9.113",
        hostname="Antminer",
    )


@pytest.mark.parametrize(
    "model, hwid, expected",
    [
        # Base S21 (BM1368) — no regression.
        ("Antminer S21", "", "amlogic-s21"),
        ("", "amlogic-s21", "amlogic-s21"),
        # S21 Pro (BM1370) — must match BEFORE bare-s21 in the classifier.
        ("Antminer S21 Pro", "", "amlogic-s21pro"),
        ("", "amlogic-s21pro", "amlogic-s21pro"),
        ("s21pro", "", "amlogic-s21pro"),
        # S21 XP (BM1370).
        ("Antminer S21 XP", "", "amlogic-s21xp"),
        ("", "amlogic-s21xp", "amlogic-s21xp"),
        ("s21xp", "", "amlogic-s21xp"),
    ],
)
def test_detect_board_target_disambiguates_s21_family(model, hwid, expected):
    assert detect_board_target(_state(model=model, hwid=hwid)) == expected


def test_detect_board_target_s21pro_xp_cannot_collapse_to_base_s21():
    """Classifier-layer mirror of the canonicalizer regression guard."""
    assert detect_board_target(_state(model="Antminer S21 Pro")) != "amlogic-s21"
    assert detect_board_target(_state(model="Antminer S21 XP")) != "amlogic-s21"


# ---------------------------------------------------------------------------
# 3. Amlogic product-family hint
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        # Bare S21 — base hint, no regression.
        ("Antminer S21", "s21"),
        ("amlogic-s21", "s21"),
        # S21 Pro / S21 XP — distinct hints.
        ("Antminer S21 Pro", "s21pro"),
        ("amlogic-s21pro", "s21pro"),
        ("s21-pro", "s21pro"),
        ("Antminer S21 XP", "s21xp"),
        ("amlogic-s21xp", "s21xp"),
        ("s21-xp", "s21xp"),
        # Sibling S19j must still resolve to "s19j" (no cross-contamination).
        ("Antminer S19j Pro", "s19j"),
    ],
)
def test_amlogic_product_family_hint_separates_bm1370_skus(value, expected):
    assert _amlogic_product_family_hint(value) == expected


# ---------------------------------------------------------------------------
# 4. InstallSupportFact registry — six new BM1370 facts
# ---------------------------------------------------------------------------


def _facts_by_route() -> dict[str, installer.InstallSupportFact]:
    return {fact.route_id: fact for fact in installer.iter_install_support_facts()}


def test_install_support_fact_braiinsos_amlogic_s21pro_runtime_bm1370():
    """BraiinsOS S21 Pro runtime route — BM1370 driver wired into the
    notes, runtime-only planner outcome, product_family discriminator."""
    fact = _facts_by_route()["braiinsos-amlogic-s21pro-runtime"]
    assert fact.source_firmware == "braiinsos"
    assert fact.board_family == "amlogic"
    assert fact.board_target == "amlogic-s21pro"
    assert fact.planner_outcome == "runtime-only"
    assert fact.install_method == "runtime"
    assert fact.product_family == "s21pro"
    assert set(fact.required_capabilities) == {"auth-ssh", "runtime-install"}
    assert "--runtime-binary" in fact.local_inputs
    # BM1370 driver must be discoverable from the notes — the firmware-
    # side counterpart of this route.
    assert "bm1370" in fact.notes.lower()
    assert "dcentrald-asic" in fact.notes.lower()


def test_install_support_fact_braiinsos_amlogic_s21xp_evidence_gap():
    fact = _facts_by_route()["braiinsos-amlogic-s21xp-evidence-gap"]
    assert fact.source_firmware == "braiinsos"
    assert fact.board_target == "amlogic-s21xp"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert fact.product_family == "s21xp"
    assert "bm1370" in fact.notes.lower()
    assert "ttys3/ttys2/ttys1" in fact.notes.lower()
    assert "ttys4/nopic" in fact.notes.lower()


def test_install_support_fact_vnish_amlogic_s21pro_evidence_gap_bm1370():
    fact = _facts_by_route()["vnish-amlogic-s21pro-evidence-gap"]
    assert fact.source_firmware == "vnish"
    assert fact.board_target == "amlogic-s21pro"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.install_method == ""
    assert fact.product_family == "s21pro"
    assert "bm1370" in fact.notes.lower()


def test_install_support_fact_vnish_amlogic_s21xp_evidence_gap_bm1370():
    fact = _facts_by_route()["vnish-amlogic-s21xp-evidence-gap"]
    assert fact.source_firmware == "vnish"
    assert fact.board_target == "amlogic-s21xp"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.product_family == "s21xp"
    assert "bm1370" in fact.notes.lower()


def test_install_support_fact_stock_amlogic_s21pro_evidence_gap_bm1370():
    fact = _facts_by_route()["stock-amlogic-s21pro-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_target == "amlogic-s21pro"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.product_family == "s21pro"
    # Stock evidence-gap fact must spell out that the BM1368-tuned
    # `stock-amlogic-stock-rootfs_window_lab` is intentionally NOT
    # offered — that's the silent-routing closure.
    assert "rootfs_window_lab" in fact.notes or "rootfs-window" in fact.notes.lower()


def test_install_support_fact_stock_amlogic_s21xp_evidence_gap_bm1370():
    fact = _facts_by_route()["stock-amlogic-s21xp-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_target == "amlogic-s21xp"
    assert fact.planner_outcome == "evidence-gap"
    assert fact.product_family == "s21xp"


def test_install_support_facts_register_all_six_bm1370_routes():
    """All six v2-sweep BM1370 routes register together — the sweep
    audit's 'route count must grow by exactly 6' contract."""
    routes = set(_facts_by_route())
    expected = {
        "braiinsos-amlogic-s21pro-runtime",
        "braiinsos-amlogic-s21xp-evidence-gap",
        "vnish-amlogic-s21pro-evidence-gap",
        "vnish-amlogic-s21xp-evidence-gap",
        "stock-amlogic-s21pro-evidence-gap",
        "stock-amlogic-s21xp-evidence-gap",
    }
    missing = expected - routes
    assert missing == set(), f"BM1370 routes missing from support matrix: {sorted(missing)}"


# ---------------------------------------------------------------------------
# 5. No-regression — bare S21 stays on legacy BM1368 facts
# ---------------------------------------------------------------------------


def test_legacy_amlogic_s21_routes_unchanged():
    """The base-S21 (BM1368) routes carry no product_family discriminator
    and remain test-backed exactly as before — no regression."""
    routes = _facts_by_route()
    base_s21_runtime = routes["braiinsos-amlogic-s21-runtime"]
    assert base_s21_runtime.board_target == "amlogic-s21"
    assert base_s21_runtime.planner_outcome == "runtime-only"
    assert base_s21_runtime.install_method == "runtime"

    base_s21_vnish = routes["vnish-amlogic-s21-evidence-gap"]
    assert base_s21_vnish.board_target == "amlogic-s21"
    assert base_s21_vnish.planner_outcome == "evidence-gap"
