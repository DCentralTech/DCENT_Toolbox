# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Structural ASIC route-safety gate.

The load-bearing invariant (the project docs / antminer_roadmap): an S21 Pro / S21 XP
carries BM1370 (3 nm) and must NEVER silently route through the base-S21
(BM1368) install path — a wrong chip driver means wrong PLL/voltage, i.e. a
damaged board. Historically this was enforced only by substring ordering in two
classifiers plus prose notes. Now that the board catalog binds each S21
board_target to its exact chip (``_PER_TARGET_ASIC``), this gate makes the
invariant STRUCTURAL and testable: it fails the build if a BM1370 target and a
BM1368 target ever collapse to the same chip, or if a persistent/rootfs-window
install route maps a board_target to an ASIC inconsistent with its SKU.
"""

from __future__ import annotations

from dcent_toolbox.core import board_catalog as bc

# Install methods that persistently write / flash the device — the routes where
# a wrong-ASIC tuning is actually dangerous (vs a read-only/runtime path).
_PERSISTENT_METHODS = frozenset({
    "ubi_replace", "ubi_create", "ubi_create_inactive",
    "amlogic_rootfs_window", "stock_phase1", "target_sysupgrade",
})

# The documented per-SKU chip for the S21 generation's board_targets.
_S21_EXPECTED = {
    "amlogic-s21": "BM1368",
    "cv1835-s21": "BM1368",
    # 2026-09-13: renamed from xil-s21-hydro to the catalog/roadmap spelling
    # (s21-hydro-xil) so the per-target pin is actually asserted again.
    "s21-hydro-xil": "BM1368",
    "amlogic-s21pro": "BM1370",
    "amlogic-s21xp": "BM1370",
}


def test_bm1370_and_bm1368_never_collapse_on_one_s21_target():
    # No single S21 board_target may carry BOTH chips — that ambiguity is the
    # exact silent-misroute the split exists to kill.
    for target in _S21_EXPECTED:
        chips = bc.asic_chips_for_target(target)
        assert not ({"BM1368", "BM1370"} <= chips), (
            f"{target} carries both BM1368 and BM1370 — ambiguous, unsafe"
        )


def test_each_s21_target_matches_its_documented_chip():
    for target, chip in _S21_EXPECTED.items():
        chips = bc.asic_chips_for_target(target)
        assert chips == frozenset({chip}), (
            f"{target}: expected exactly {chip}, got {sorted(chips)}"
        )


def test_bm1370_targets_and_bm1368_targets_are_disjoint():
    bm1370 = {t for t in _S21_EXPECTED if "BM1370" in bc.asic_chips_for_target(t)}
    bm1368 = {t for t in _S21_EXPECTED if "BM1368" in bc.asic_chips_for_target(t)}
    assert bm1370 and bm1368
    assert bm1370.isdisjoint(bm1368), (
        f"a target claims both chip families: {bm1370 & bm1368}"
    )


def test_persistent_install_routes_have_chip_consistent_targets():
    # Every persistent/flashing install fact whose board_target is a known S21
    # SKU must attach the ASIC that SKU actually is — a persistent route can
    # never point a BM1370 target at BM1368 or vice versa.
    from dcent_toolbox.core.installer import iter_install_support_facts

    violations = []
    for fact in iter_install_support_facts():
        if fact.install_method not in _PERSISTENT_METHODS:
            continue
        expected = _S21_EXPECTED.get(fact.board_target)
        if expected is None:
            continue
        chips = bc.asic_chips_for_target(fact.board_target)
        if chips != frozenset({expected}):
            violations.append(
                f"{fact.route_id}: persistent route to {fact.board_target} "
                f"expects {expected} but catalog says {sorted(chips)}"
            )
    assert not violations, "ASIC/route mismatch on a persistent path:\n  " + "\n  ".join(violations)


def test_every_installable_target_with_known_asic_is_single_or_generation_honest():
    # Sanity: an installable target either has a single pinned chip (safety) or a
    # multi-chip GENERATION set (honest breadth) — never an empty ASIC where the
    # roadmap knows one. Guards against a future ingestion regression dropping the
    # per-target override.
    for target, chip in _S21_EXPECTED.items():
        descriptor = bc.lookup_board(target)
        assert descriptor is not None
        assert descriptor.asic_chips == (chip,), (
            f"{target} lost its per-target ASIC pin (got {descriptor.asic_chips})"
        )
        assert "per-target-asic" in descriptor.sources
