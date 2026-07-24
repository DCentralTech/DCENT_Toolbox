"""Universal Deployment mission (2026-06-10): under-covered no-live-unit
Antminer platforms resolve to NAMED evidence-gap routes, not the generic
"more evidence required" fall-through.

S11, S15, base-S19, and stock-firmware S17 each classify to a NAMED
``board_target`` but previously had NO registered ``InstallSupportFact`` for
the stock source, so a detected unit hit the generic planner message with no
route name and no actionable guidance. These tests pin the four new pure-
signpost evidence-gap facts and the classifier/canonicalizer wiring that makes
them reachable.

LOAD-BEARING: every one of these facts MUST stay a pure signpost —
``install_method == ""``, no ``required_capabilities``, no ``transports`` — so
NO destructive write path is reachable. They stay strictly ``evidence-gap``
until a live unit is on the bench (and, for S11/S15, until DCENT_OS ships a
BM139x mining driver). SD-boot is the recommended first contact for all four.
"""

from __future__ import annotations

from dcent_toolbox.core.installer import (
    _canonical_board_target,
    iter_install_support_facts,
)
from dcent_toolbox.core.preflight import MinerState, detect_board_target


def _facts_by_route() -> dict[str, object]:
    return {fact.route_id: fact for fact in iter_install_support_facts()}


def _facts_by_source_target() -> dict[tuple[str, str], object]:
    return {
        (fact.source_firmware, fact.board_target): fact
        for fact in iter_install_support_facts()
    }


# ── New board_targets handled (the four under-covered platforms) ───────────
NEW_SIGNPOSTS = (
    ("stock-am1-s11-evidence-gap", "am1", "am1-s11"),
    ("stock-am1-s15-evidence-gap", "am1", "am1-s15"),
    ("stock-am2-s19-evidence-gap", "am2", "am2-s19"),
    ("stock-am2-s17-evidence-gap", "am2", "am2-s17"),
    # Customer-onboarding gap (2026-06-29): the priority model out-of-box
    # (stock-firmware S19 Pro / S19j Pro Zynq) previously matched NO
    # InstallSupportFact for the stock source and hit the generic dead-end.
    ("stock-am2-s19pro-evidence-gap", "am2", "am2-s19pro"),
    ("stock-am2-s19jpro-zynq-evidence-gap", "am2", "am2-s19jpro-zynq"),
)


# ── 1. Fact registration ───────────────────────────────────────────────────


def test_undercovered_am1_s11_evidence_gap():
    fact = _facts_by_route()["stock-am1-s11-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am1"
    assert fact.board_target == "am1-s11"
    assert fact.planner_outcome == "evidence-gap"
    notes = fact.notes.lower()
    assert "s11" in notes and "bm139" in notes


def test_undercovered_am1_s15_evidence_gap():
    fact = _facts_by_route()["stock-am1-s15-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am1"
    assert fact.board_target == "am1-s15"
    assert fact.planner_outcome == "evidence-gap"
    notes = fact.notes.lower()
    # S15pic_boot disambiguation is load-bearing — keep it in the notes.
    assert "s15pic_boot" in notes or "out-of-scope" in notes


def test_undercovered_am2_s19_evidence_gap():
    fact = _facts_by_route()["stock-am2-s19-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19"
    assert fact.planner_outcome == "evidence-gap"
    assert "s19pro" in fact.notes.lower()


def test_undercovered_am2_s17_stock_evidence_gap():
    fact = _facts_by_route()["stock-am2-s17-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s17"
    assert fact.planner_outcome == "evidence-gap"
    # Does NOT collide with the existing braiinsos-am2-s17-runtime route.
    assert "braiinsos-am2-s17-runtime" in _facts_by_route()


def test_undercovered_am2_s19pro_stock_evidence_gap():
    # Stock S19 Pro (priority onboarding family, out-of-box) resolves to a NAMED route
    # whose notes preserve the authenticated first-install capsule evidence gap.
    fact = _facts_by_route()["stock-am2-s19pro-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19pro"
    assert fact.planner_outcome == "evidence-gap"
    notes = fact.notes.lower()
    assert "braiinsos" in notes
    assert "first-install capsule" in notes
    sibling = _facts_by_route()["braiinsos-am2-s19pro-zynq-persistent-lab"]
    assert sibling.planner_outcome == "evidence-gap"
    assert sibling.install_method == ""


def test_undercovered_am2_s19jpro_zynq_stock_evidence_gap():
    # Stock S19j Pro Zynq is a priority onboarding model — it must never dead-end.
    fact = _facts_by_route()["stock-am2-s19jpro-zynq-evidence-gap"]
    assert fact.source_firmware == "stock"
    assert fact.board_family == "am2"
    assert fact.board_target == "am2-s19jpro-zynq"
    assert fact.planner_outcome == "evidence-gap"
    notes = fact.notes.lower()
    assert "braiinsos" in notes
    assert "first-install capsule" in notes
    sibling = _facts_by_route()["braiinsos-am2-s19jpro-zynq-persistent-lab"]
    assert sibling.planner_outcome == "evidence-gap"
    assert sibling.install_method == ""


# ── 2. No destructive write path is reachable (the safety contract) ─────────


def test_undercovered_signposts_have_no_write_path():
    facts = _facts_by_route()
    for route_id, _family, _target in NEW_SIGNPOSTS:
        fact = facts[route_id]
        assert fact.install_method == "", (
            f"{route_id} must be a pure signpost (install_method=='') — "
            "no destructive write path may be reachable"
        )
        assert fact.required_capabilities == ()
        assert fact.transports == ()
        assert fact.planner_outcome == "evidence-gap"


# ── 3. Canonicalizer preserves the new named targets ───────────────────────


def test_canonical_board_target_preserves_new_targets():
    assert _canonical_board_target("am1-s11") == "am1-s11"
    assert _canonical_board_target("am1-s15") == "am1-s15"
    assert _canonical_board_target("am2-s19") == "am2-s19"
    # The more-specific am2 targets must still win (no regression).
    assert _canonical_board_target("am2-s19pro") == "am2-s19pro"
    assert _canonical_board_target("am2-s19jpro-zynq") == "am2-s19jpro-zynq"
    assert _canonical_board_target("bitaxe-gt") == "bitaxe-gt"
    assert _canonical_board_target("Gamma Turbo") == "bitaxe-gt"
    # base-S19 must NOT swallow the amlogic s19j / s19k carriers.
    assert _canonical_board_target("amlogic-s19j") == "amlogic-s19j"
    assert _canonical_board_target("amlogic-s19k") == "amlogic-s19k"


# ── 4. Classifier emits the named target (no silent `unknown`) ─────────────


def _state(model: str, hwid: str, uio_count: int = 19) -> MinerState:
    return MinerState(
        arch="armv7l",
        soc="zynq",
        model=model,
        hwid=hwid,
        uio_count=uio_count,
    )


def test_classifier_s11_resolves_named_not_unknown():
    assert detect_board_target(_state("Antminer S11", "am1-s11", 14)) == "am1-s11"


def test_classifier_s15_resolves_named_not_unknown():
    assert detect_board_target(_state("Antminer S15", "am1-s15", 14)) == "am1-s15"
    assert detect_board_target(_state("Antminer T15", "am1-t15", 14)) == "am1-s15"


def test_classifier_base_s19_resolves_named_not_unknown():
    # Base S19 (not S19 Pro, not S19j Pro) → am2-s19, not unknown.
    assert detect_board_target(_state("Antminer S19", "am2")) == "am2-s19"
    # Regression: S19 Pro and S19j Pro still win their specific branches.
    assert detect_board_target(_state("Antminer S19 Pro", "am2-s19pro")) == "am2-s19pro"
    assert detect_board_target(_state("Antminer S19j Pro", "am2")) == "am2-s19jpro-zynq"


# ── 5. Coverage: every new target resolves to a registered fact ────────────


def test_every_undercovered_target_has_a_registered_fact():
    by_source_target = _facts_by_source_target()
    for route_id, family, target in NEW_SIGNPOSTS:
        assert ("stock", target) in by_source_target, (
            f"classifier emits board_target={target} but no (stock, {target}) "
            "InstallSupportFact is registered — it would fall through the "
            "planner with the generic message"
        )
        fact = by_source_target[("stock", target)]
        assert fact.route_id == route_id
        assert fact.board_family == family
        assert fact.planner_outcome == "evidence-gap"


# ── 6. Planner integration: stock S19[j] Pro Zynq no longer dead-ends ───────
# The priority onboarding model out-of-box (stock S19 Pro / S19j Pro Zynq) used to match
# NO fact and the planner emitted the generic "More repository-backed evidence
# is required" message. These tests prove the matched fact is the named
# evidence-gap route and the planner reason is its actionable notes instead.

_GENERIC_DEAD_END = (
    "More repository-backed evidence is required before planning a route"
)


def _stock_am2_plan(board_target: str):
    from dcent_toolbox.core.installer import InstallPlan
    from dcent_toolbox.core.miner import Miner

    return InstallPlan(
        miner=Miner(ip="10.0.0.25"),
        method=None,
        source_firmware="stock",
        board_family="am2",
        board_target=board_target,
    )


def test_stock_am2_s19jpro_zynq_resolves_named_route_not_dead_end():
    from dcent_toolbox.core import installer

    plan = _stock_am2_plan("am2-s19jpro-zynq")
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    assert fact.route_id == "stock-am2-s19jpro-zynq-evidence-gap"

    reason = installer._planner_reason(plan)
    # The planner reason is the fact's actionable notes, NOT the dead-end.
    assert _GENERIC_DEAD_END not in reason
    assert "braiinsos" in reason.lower()


def test_stock_am2_s19pro_resolves_named_route_not_dead_end():
    from dcent_toolbox.core import installer

    plan = _stock_am2_plan("am2-s19pro")
    fact = installer._matched_install_support_fact(plan)
    assert fact is not None
    assert fact.route_id == "stock-am2-s19pro-evidence-gap"

    reason = installer._planner_reason(plan)
    assert _GENERIC_DEAD_END not in reason
    assert "braiinsos" in reason.lower()
