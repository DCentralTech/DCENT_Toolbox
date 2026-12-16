"""Tests for the route classifier (tui.install.routes).

Table-driven coverage across every supported family + a few mixed
firmware-type tuples. Validates:

* The expected route_key is the auto-pick for each family
* Risk levels match the spec (safe / lab / salvage)
* AMLCtrl carve-out: both control-board-replacement AND
  rootfs-window lab routes appear
* CV1835 + am3-bb are lab-only and not recommended unless gate is set
"""

from __future__ import annotations

import os

import pytest

from dcent_toolbox.tui.install import (
    RouteContext,
    RoutePlan,
    classify_routes,
)


def _route_keys(plans):
    return [p.route_key for p in plans]


# ---------------------------------------------------------------------------
# am1-s9 — stock vs braiinsos vs vnish vs dcentos
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "firmware_type,expected_route_key,expected_risk",
    [
        ("stock", "stock-s9-two-reboot", "safe"),
        ("braiinsos", "am1-braiinsos-ubi-replace", "safe"),
        ("vnish-on-braiinsos", "am1-vnish-on-braiinsos-cleanup", "safe"),
        ("dcentos", "am1-dcentos-ab-sysupgrade", "safe"),
    ],
)
def test_am1_s9_picks_right_route(firmware_type, expected_route_key, expected_risk):
    ctx = RouteContext(firmware_type=firmware_type, family="am1-s9")
    plans = classify_routes(ctx)
    assert plans
    top = plans[0]
    assert top.route_key == expected_route_key
    assert top.risk == expected_risk
    assert top.recommended is (top.executor_route_id != "")


# ---------------------------------------------------------------------------
# Wave-4 audit SAFETY-3 BLOCKER-3 — am1-s9 bare "vnish" ambiguity
# ---------------------------------------------------------------------------


def test_am1_s9_vnish_on_braiinsos_routes_to_ubi_cleanup():
    """An explicit vnish-on-braiinsos detection must route through the
    UBI replace + overlay cleanup path. Without this, the previous
    always-true guard fell back to the full NAND repartition (much
    riskier).
    """
    ctx = RouteContext(firmware_type="vnish-on-braiinsos", family="am1-s9")
    plans = classify_routes(ctx)
    assert plans
    assert plans[0].route_key == "am1-vnish-on-braiinsos-cleanup"
    assert plans[0].recommended is True


def test_am1_s9_bare_vnish_returns_both_routes_unrecommended():
    """SAFETY-3 BLOCKER-3:
    Detector returned ambiguous ``vnish`` (no -on-stock / -on-braiinsos
    suffix). Classifier must surface BOTH possible routes with
    recommended=False so the operator picks deliberately. The previous
    always-True guard silently picked stock-s9-two-reboot (full NAND
    repartition) every time, including for braiinsos underlay — which
    would have repartitioned the wrong layout.
    """
    ctx = RouteContext(firmware_type="vnish", family="am1-s9")
    plans = classify_routes(ctx)
    keys = _route_keys(plans)
    assert set(keys) == {
        "stock-s9-two-reboot",
        "am1-vnish-on-braiinsos-cleanup",
    }, f"got {keys}"
    # Neither is recommended — operator must choose.
    assert all(not p.recommended for p in plans), (
        f"ambiguous bare vnish should not auto-recommend: "
        f"{[(p.route_key, p.recommended) for p in plans]}"
    )
    # Both carry the disambiguation contraindication.
    for p in plans:
        contra = " ".join(p.contraindications).lower()
        assert "ambiguous" in contra and "vnish" in contra


# ---------------------------------------------------------------------------
# am2 family — A/B sysupgrade vs braiins bridge
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "family,firmware_type,expected_route_key",
    [
        ("am2-s19pro", "stock", "am2-braiins-bridge"),
        ("am2-s19jpro", "dcentos", "am2-sysupgrade-ab"),
        ("am2-s19jpro", "vnish", "am2-braiins-bridge"),
    ],
)
def test_am2_family_routing(family, firmware_type, expected_route_key):
    ctx = RouteContext(firmware_type=firmware_type, family=family)
    plans = classify_routes(ctx)
    assert plans
    assert plans[0].route_key == expected_route_key
    assert plans[0].risk == "safe"


@pytest.mark.parametrize(
    "firmware_type",
    ["dcentos", "braiinsos", "stock", "vnish"],
)
def test_am2_runtime_routes_are_not_labeled_persistent(firmware_type):
    ctx = RouteContext(firmware_type=firmware_type, family="am2-s19jpro")
    plan = classify_routes(ctx)[0]
    assert plan.executor_route_id.endswith("-runtime")
    label = plan.label.lower()
    assert "runtime validation" in label
    assert "non-persistent" in label
    assert "a/b" not in label
    assert "slot swap" not in label
    assert any("does NOT persistently install" in c for c in plan.contraindications)


def test_am2_vendor_first_install_is_visible_but_not_recommended_without_capsule():
    ctx = RouteContext(
        firmware_type="braiinsos",
        family="am2-s19jpro",
        has_root_ssh=True,
        artifact_state="restore_verified",
    )
    plans = classify_routes(ctx)
    lab = next(p for p in plans if p.route_key == "am2-persistent-lab")

    assert lab.executor_route_id == "braiinsos-am2-s19jpro-zynq-persistent-lab"
    assert lab.risk == "lab"
    assert lab.recommended is False
    assert "planner=evidence-gap" in lab.label
    assert any("first-install capsule" in item for item in lab.contraindications)


@pytest.mark.parametrize("family", ["am2-s17", "am2-s17p"])
@pytest.mark.parametrize("firmware_type", ["dcentos", "braiinsos", "vnish", ""])
def test_am2_s17_package_only_policy_emits_no_runtime_route(family, firmware_type):
    assert classify_routes(RouteContext(firmware_type=firmware_type, family=family)) == []


def test_am2_s17_stock_is_a_named_no_execution_signpost():
    plans = classify_routes(RouteContext(firmware_type="stock", family="am2-s17"))
    assert len(plans) == 1
    assert plans[0].route_key == "stock-am2-s17-evidence-gap"
    assert plans[0].executor_route_id == "stock-am2-s17-evidence-gap"
    assert plans[0].recommended is False
    assert any(
        "no SSH, update, or install authority" in item for item in plans[0].contraindications
    )


def test_plain_s19_am2_is_visible_as_no_write_evidence_gap():
    plans = classify_routes(RouteContext(firmware_type="stock", family="am2-s19"))
    assert len(plans) == 1
    assert plans[0].route_key == "stock-am2-s19-evidence-gap"
    assert plans[0].executor_route_id == "stock-am2-s19-evidence-gap"
    assert plans[0].recommended is False


def test_planner_resolved_antminer_routes_are_not_auto_recommended():
    s9 = classify_routes(RouteContext(firmware_type="dcentos", family="am1-s9"))[0]
    assert s9.route_key == "am1-dcentos-ab-sysupgrade"
    assert s9.executor_route_id == ""
    assert s9.recommended is False

    s19pro = classify_routes(RouteContext(firmware_type="dcentos", family="am2-s19pro"))[0]
    assert s19pro.route_key == "am2-sysupgrade-ab"
    assert s19pro.executor_route_id == ""
    assert s19pro.recommended is False


# ---------------------------------------------------------------------------
# am3-aml family — AMLCtrl carve-out
# ---------------------------------------------------------------------------


def test_am3_aml_shows_both_replacement_and_rootfs_window():
    ctx = RouteContext(firmware_type="stock", family="am3-aml-s21")
    plans = classify_routes(ctx)
    keys = _route_keys(plans)
    assert "am3-control-board-replacement" in keys
    assert "amlogic-s21-stock-rootfs_window_lab" in keys


@pytest.mark.parametrize('family,target,identity', [
    ('am3-aml-s19jpro', 'am3-s19jpro-aml', 'BHB42601'),
    ('am3-aml-s19jproa', 'am3-s19jproa', 'BHB42603'),
    ('am3-aml-s19jproplus', 'am3-s19jproplus', 'BHB42612'),
])
@pytest.mark.parametrize('firmware', ['stock', 'vnish', 'dcentos'])
def test_exact_seven_mtd_cards_never_offer_six_mtd_writer(family, target, identity, firmware):
    plans = classify_routes(RouteContext(
        family=family, firmware_type=firmware, has_root_ssh=True,
        artifact_state='restore_verified',
    ))
    assert len(plans) == 1
    card = plans[0]
    assert card.route_key == target + '-install-preparation'
    assert not card.recommended and card.executor_route_id == ''
    assert card.install_availability == 'unavailable'
    assert identity in ' '.join(card.prerequisites)
    assert 'mtd5=config' in ' '.join(card.prerequisites)
    assert 'mtd6=nvdata' in ' '.join(card.prerequisites)
    assert ('dcent sdcard classic-native prepare' if family == 'am3-aml-s19jpro'
            else 'dcent package') in ' '.join(card.prerequisites)
    assert 'unfinished' in ' '.join(card.contraindications)


@pytest.mark.parametrize(("canonical", "family"), [
    ("am3-s19jpro-aml", "am3-aml-s19jpro"),
    ("am3-s19jproa", "am3-aml-s19jproa"),
])
def test_fingerprinted_classic_and_a126_targets_get_exact_install_cards(canonical, family):
    exact = classify_routes(RouteContext(family=canonical, firmware_type="stock"))
    legacy = classify_routes(RouteContext(family=family, firmware_type="stock"))
    assert len(exact) == len(legacy) == 1
    assert exact[0].route_key == legacy[0].route_key
    assert exact[0].prerequisites == legacy[0].prerequisites


def test_am3_aml_replacement_is_salvage_tier():
    plans = classify_routes(RouteContext(family="am3-aml-s21"))
    swap = next(p for p in plans if p.route_key == "am3-control-board-replacement")
    assert swap.risk == "salvage"
    assert "$120-160 BOM" in swap.label


def test_am3_aml_rootfs_window_lab_gated_on_prereqs():
    # Without root SSH or restore_verified → NOT recommended.
    ctx = RouteContext(family="am3-aml-s21", has_root_ssh=False)
    plans = classify_routes(ctx)
    lab = next(p for p in plans if p.route_key == "amlogic-s21-stock-rootfs_window_lab")
    assert lab.risk == "lab"
    assert lab.recommended is False
    assert any("MISSING" in p for p in lab.prerequisites)


def test_am3_aml_rootfs_window_lab_recommended_when_gates_satisfied():
    ctx = RouteContext(
        family="am3-aml-s21",
        has_root_ssh=True,
        artifact_state="restore_verified",
    )
    plans = classify_routes(ctx)
    lab = next(p for p in plans if p.route_key == "amlogic-s21-stock-rootfs_window_lab")
    assert lab.recommended is True


def test_am3_s19k_persistent_route_is_evidence_only_even_with_old_lab_prereqs():
    plans = classify_routes(
        RouteContext(
            family="am3-aml-s19kpro",
            has_root_ssh=True,
            artifact_state="restore_verified",
        )
    )
    gap = next(
        p for p in plans if p.route_key == "amlogic-s19k-persistent-evidence-gap"
    )
    assert gap.recommended is False
    assert gap.executor_route_id == ""
    assert gap.install_args == {"evidence_only": True}
    assert any("CLEAR_FOR_FLASH=false" in item for item in gap.contraindications)


@pytest.mark.parametrize(
    ("family", "route_id"),
    [
        ("am3-aml-s21", "amlogic-s21-stock-rootfs_window_lab"),
        ("am3-aml-s21pro", "amlogic-s21pro-stock-rootfs_window_lab"),
    ],
)
def test_am3_aml_exact_family_binds_exact_executor_route(family, route_id):
    plans = classify_routes(RouteContext(firmware_type="stock", family=family))
    lab = next(plan for plan in plans if plan.risk == "lab")
    assert lab.route_key == route_id
    assert lab.executor_route_id == route_id


def test_am3_t21_is_visible_but_has_no_executor_route():
    plans = classify_routes(RouteContext(firmware_type="stock", family="am3-aml-t21"))
    gap = next(plan for plan in plans if plan.route_key == "amlogic-t21-stock-evidence-gap")
    assert gap.recommended is False
    assert gap.executor_route_id == ""
    assert gap.install_args == {"evidence_only": True}


def test_am3_s21xp_is_visible_but_has_no_executor_route():
    plans = classify_routes(RouteContext(firmware_type="stock", family="am3-aml-s21xp"))
    gap = next(plan for plan in plans if plan.route_key == "stock-amlogic-s21xp-evidence-gap")
    assert gap.recommended is False
    assert gap.executor_route_id == ""
    assert gap.install_args == {"evidence_only": True}


@pytest.mark.parametrize(
    ("family", "route_id"),
    [
        ("am3-aml-s19xp", "am3-s19xp-install-preparation"),
        ("am3-aml-s19jxp", "am3-s19jxp-install-preparation"),
    ],
)
def test_am3_x19xp_is_visible_but_has_no_executor_route(family, route_id):
    plans = classify_routes(RouteContext(firmware_type="stock", family=family))
    gap = next(plan for plan in plans if plan.route_key == route_id)
    assert gap.recommended is False
    assert gap.executor_route_id == ""
    assert gap.install_args == {"evidence_only": True}


def test_am3_aml_78_target_contraindicated():
    ctx = RouteContext(
        family="am3-aml-s21",
        host="203.0.113.78",
        has_root_ssh=True,
        artifact_state="restore_verified",
    )
    plans = classify_routes(ctx)
    lab = next(p for p in plans if p.route_key == "amlogic-s21-stock-rootfs_window_lab")
    assert any("evidence-gap" in c for c in lab.contraindications)
    assert any("double-Y" in c for c in lab.contraindications)


# ---------------------------------------------------------------------------
# am3-bb — disabled until live evidence
# ---------------------------------------------------------------------------


def test_am3_bb_unknown_firmware_surfaces_sd_first_not_nand_write():
    plans = classify_routes(RouteContext(family="am3-bb-s19jpro"))
    route_keys = {plan.route_key for plan in plans}
    assert "stock-am3-bb-sd_first_boot" in route_keys
    assert "luxos-am3-bb-uninstall-then-stock-sd_first_boot" in route_keys
    assert all("NAND write" in " ".join(plan.contraindications) for plan in plans)
    assert all(plan.recommended is False for plan in plans)


def test_am3_bb_luxos_recommends_uninstall_then_sd_first_when_ssh_ready():
    plans = classify_routes(
        RouteContext(
            firmware_type="luxos",
            family="am3-bb-s19jpro",
            has_root_ssh=True,
        )
    )
    plan = plans[0]
    assert plan.route_key == "luxos-am3-bb-uninstall-then-stock-sd_first_boot"
    assert plan.recommended is True
    assert plan.risk == "lab"


# ---------------------------------------------------------------------------
# cv1835 — typed offline-analysis-only refusal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "family",
    ["cv1835-s19jpro", "cv1835-s19kpro", "cv1835-s19xp", "cv1835-s21"],
)
@pytest.mark.parametrize("legacy_gate", [None, "1"])
def test_cv1835_never_offers_an_install_route(monkeypatch, family, legacy_gate):
    if legacy_gate is None:
        monkeypatch.delenv("DCENT_CV1835_EMMC_PROVEN", raising=False)
    else:
        monkeypatch.setenv("DCENT_CV1835_EMMC_PROVEN", legacy_gate)

    assert classify_routes(RouteContext(family=family)) == []


# ---------------------------------------------------------------------------
# Unknown family
# ---------------------------------------------------------------------------


def test_unknown_family_returns_empty():
    plans = classify_routes(RouteContext(family="nope"))
    assert plans == []


# ---------------------------------------------------------------------------
# INST-5 (2026-06-02) — install-route drift guard
#
# The wizard classifier (routes.py) MUST never offer the operator a route
# whose executor lane does not exist. Every RoutePlan.executor_route_id it
# emits must be a route_id the authoritative planner truth
# (`core.installer.iter_install_support_facts`) actually knows about — or
# be an explicitly-acknowledged "planner-resolved-at-plan-time" gap.
# These tests fail loudly the moment a new wizard route drifts away from
# the executor's known lanes.
# ---------------------------------------------------------------------------

from dcent_toolbox.core.installer import iter_install_support_facts  # noqa: E402
from dcent_toolbox.tui.install.routes import (  # noqa: E402
    PLANNER_RESOLVED_ROUTE_KEYS,
    authoritative_executor_route_ids,
    route_id_drift,
)


# Every (family, firmware) combination the wizard can plausibly classify,
# crossed with the gate-affecting flags. Drives `classify_routes` across
# the entire emission surface so no route escapes the guard.
_DRIFT_FAMILIES = (
    "am1-s9",
    "am2-s17",
    "am2-s19",
    "am2-s19pro",
    "am2-s19jpro",
    "am3-aml-s19jpro",
    "am3-aml-s19jproa",
    "am3-aml-s19jproplus",
    "am3-aml-s19xp",
    "am3-aml-s19jxp",
    "am3-aml-s21",
    "am3-aml-s19kpro",
    "am3-bb-s19jpro",
    "cv1835-s19jpro",
    "cv1835-s19kpro",
    "cv1835-s21",
)
_DRIFT_FIRMWARES = (
    "",
    "stock",
    "stock_bitmain",
    "bitmain",
    "braiinsos",
    "vnish",
    "vnish-on-stock",
    "vnish-on-braiinsos",
    "dcentos",
    "luxos",
)


def _all_emitted_plans():
    """Sweep classify_routes across the full context matrix."""
    plans = []
    for family in _DRIFT_FAMILIES:
        for fw in _DRIFT_FIRMWARES:
            for has_root in (False, True):
                for artifact in ("", "restore_verified"):
                    ctx = RouteContext(
                        firmware_type=fw,
                        family=family,
                        host="10.0.0.5",
                        has_root_ssh=has_root,
                        artifact_state=artifact,
                    )
                    plans.extend(classify_routes(ctx))
    return plans


def test_authoritative_route_ids_nonempty():
    """The guard is only meaningful if it can see the real planner truth."""
    known = authoritative_executor_route_ids()
    assert known, "iter_install_support_facts() produced no route_ids"
    # Spot-check a couple of lanes we map to so a rename surfaces here too.
    assert "stock-am1-s9-stock_phase1" in known
    assert "amlogic-s21-stock-rootfs_window_lab" in known


def test_no_route_offers_unknown_executor_route_id():
    """INST-5 core guarantee: zero drift across the full emission surface.

    If this fails, routes.py is offering a route whose executor_route_id
    is NOT a shipped support fact — i.e. the wizard could recommend a
    route the installer would reject. Fix routes.py (correct the mapping)
    or register the missing fact in core.installer.
    """
    plans = _all_emitted_plans()
    assert plans, "context sweep produced no plans"
    drift = route_id_drift(plans)
    assert not drift, "wizard routes reference unknown executor route_ids: " + ", ".join(
        f"{p.route_key}->{p.executor_route_id!r}" for p in drift
    )


def test_recommended_routes_have_valid_or_acknowledged_executor_lane():
    """A recommended (auto-pick) route must resolve to a real executor lane.

    The only exception is the explicitly-acknowledged
    PLANNER_RESOLVED_ROUTE_KEYS set (routes with no single shipped fact
    that the planner resolves at the wizard's plan step). This stops a
    new recommended route from silently shipping with no executable
    backing.
    """
    known = authoritative_executor_route_ids()
    offenders = []
    for p in _all_emitted_plans():
        if not p.recommended:
            continue
        if p.executor_route_id:
            if p.executor_route_id not in known:
                offenders.append((p.route_key, p.executor_route_id))
        elif p.route_key not in PLANNER_RESOLVED_ROUTE_KEYS:
            offenders.append((p.route_key, "<empty, not acknowledged>"))
    assert not offenders, (
        "recommended routes without a valid/acknowledged executor lane: "
        + ", ".join(f"{k}->{v}" for k, v in offenders)
    )


def test_planner_resolved_allowlist_has_no_stale_entries():
    """Every PLANNER_RESOLVED_ROUTE_KEYS entry must actually be emitted.

    Keeps the acknowledged-gap allowlist honest: if a route_key is added
    to the set but routes.py no longer emits it (or it gains a real
    executor_route_id), this fails so the stale waiver is removed.
    """
    plans = _all_emitted_plans()
    emitted_empty_keys = {p.route_key for p in plans if not p.executor_route_id}
    stale = PLANNER_RESOLVED_ROUTE_KEYS - emitted_empty_keys
    assert not stale, (
        "PLANNER_RESOLVED_ROUTE_KEYS has entries that are never emitted "
        f"with an empty executor_route_id (stale waivers): {sorted(stale)}"
    )


def test_every_empty_executor_route_id_is_acknowledged():
    """No route may emit an empty executor_route_id unless it is waived.

    The inverse of the allowlist check: any route_key that ships with an
    empty executor_route_id MUST be in PLANNER_RESOLVED_ROUTE_KEYS. This
    is what makes the gap explicit rather than silent.
    """
    plans = _all_emitted_plans()
    unacknowledged = {
        p.route_key
        for p in plans
        if not p.executor_route_id and p.route_key not in PLANNER_RESOLVED_ROUTE_KEYS
    }
    assert not unacknowledged, (
        "routes emit an empty executor_route_id without being listed in "
        f"PLANNER_RESOLVED_ROUTE_KEYS: {sorted(unacknowledged)}"
    )


def test_known_route_id_mappings_are_exact():
    """Pin the load-bearing route_key -> executor_route_id mappings.

    Catches an accidental remap (e.g. someone pointing the stock S9
    bridge at the wrong fact) that membership-only checks would miss
    because the wrong id is still a valid fact.
    """
    known = authoritative_executor_route_ids()

    # Stock S9 -> stock two-reboot phase1 lane.
    p = classify_routes(RouteContext(firmware_type="stock", family="am1-s9"))[0]
    assert p.route_key == "stock-s9-two-reboot"
    assert p.executor_route_id == "stock-am1-s9-stock_phase1"
    assert p.executor_route_id in known

    # VNish-on-stock S9 reuses the VNish stock-NAND phase1 lane.
    p = classify_routes(RouteContext(firmware_type="vnish-on-stock", family="am1-s9"))[0]
    assert p.executor_route_id == "vnish-am1-s9-stock_phase1"

    # VNish-on-braiinsos S9 -> VNish UBI replace lane.
    p = classify_routes(RouteContext(firmware_type="vnish-on-braiinsos", family="am1-s9"))[0]
    assert p.executor_route_id == "vnish-am1-s9-ubi_replace"

    # BraiinsOS S9 -> braiinsos UBI replace lane.
    p = classify_routes(RouteContext(firmware_type="braiinsos", family="am1-s9"))[0]
    assert p.executor_route_id == "braiinsos-am1-s9-ubi_replace"

    # am2 S19j Pro DCENT_OS in-place A/B -> dcentos zynq runtime lane.
    p = classify_routes(RouteContext(firmware_type="dcentos", family="am2-s19jpro"))[0]
    assert p.route_key == "am2-sysupgrade-ab"
    assert p.executor_route_id == "dcentos-am2-s19jpro-zynq-runtime"

    # am2 S17 stock is a named evidence signpost, never a runtime bridge.
    p = classify_routes(RouteContext(firmware_type="stock", family="am2-s17"))[0]
    assert p.executor_route_id == "stock-am2-s17-evidence-gap"
    assert p.recommended is False

    # Classic's seven-MTD image cannot bind the six-MTD rootfs-window writer.
    plans = classify_routes(RouteContext(firmware_type="stock", family="am3-aml-s19jpro"))
    lab = next(p for p in plans if p.route_key == "am3-s19jpro-aml-install-preparation")
    assert lab.executor_route_id == ""
    assert lab.recommended is False

    # CV1835 is intentionally absent: its only artifact is offline analysis.
    assert classify_routes(RouteContext(family="cv1835-s19jpro")) == []
