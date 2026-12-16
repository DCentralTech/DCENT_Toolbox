# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canaan Avalon K210 install surface (A1246/A1246N) — exact, fail-closed routes.

Before this surface (2026-08-23), ``dcent detect`` classified an A1246 as
FirmwareType.STOCK_CANAAN but the planner dead-ended: the install-family
logic had no ``stock_canaan`` fact, and the SSH preflight assumed Linux, so
`dcent install` / `dcent support` answered with the generic
"ssh-evidence-gap" message — no route name, no per-gate guidance.

These tests pin the K210 surface:

* exact A1246 / A1246N CGMiner product-string parsing and board_target
  resolution (detector PROD shape "AvalonMiner 1246", gauntlet spelling
  "AvalonMiner A1246N");
* named non-executable evidence-gap routes whose per-gate blocker note is
  rendered from the K210 gauntlet manifest snapshot
  (``tests/fixtures/k210_models.json``) with a pinned in-code fallback;
* unknown/ambiguous AvalonMiner products falling back to the coarse
  ``avalon-stock`` generic avalon evidence-gap — never a wrong-model claim;
* the fail-closed invariant: NO avalon route anywhere exposes an executable
  install method, capability, or transport. If any test in this file would
  pass with an enabled install, the design is wrong.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from dcent_toolbox.core import board_catalog
from dcent_toolbox.core import installer
from dcent_toolbox.core.installer import (
    InstallMethod,
    _avalon_k210_product_target,
    _canonical_board_target,
    iter_install_support_facts,
)
from dcent_toolbox.core.k210_gauntlet import (
    FALLBACK_K210_GATES,
    K210_GAUNTLET_MANIFEST_ENV,
    load_k210_gauntlet_snapshot,
    render_k210_gate_blockers,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, MinerMake
from dcent_toolbox.core.route_registry import find_route_by_id
from dcent_toolbox.core.support_matrix import build_support_matrix_dict

FIXTURE_MANIFEST = Path(__file__).resolve().parent / "fixtures" / "k210_models.json"

A1246_ROUTE = "stock-avalon-k210-a1246-evidence-gap"
A1246N_ROUTE = "stock-avalon-k210-a1246n-evidence-gap"
UNMAPPED_ROUTE = "stock-avalon-unmapped-evidence-gap"


def _pin_fixture_manifest(monkeypatch) -> None:
    """Pin the gauntlet snapshot to the in-repo fixture (live manifest moves)."""
    monkeypatch.setenv(K210_GAUNTLET_MANIFEST_ENV, str(FIXTURE_MANIFEST))


def _plan_for_detected_avalon(monkeypatch, model: str, *, issue: str = "closed"):
    async def _ssh_open(ip, timeout=3.0):
        return issue != "closed"

    async def _ssh_connect(ip, password):
        return None

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    monkeypatch.setattr(installer, "_try_ssh_connect", _ssh_connect)
    miner = Miner(
        ip="192.0.2.46",
        make=MinerMake.CANAAN,
        model=model,
        firmware=FirmwareType.STOCK_CANAAN,
        ports_open=[80, 4028],
    )
    return asyncio.run(installer.create_install_plan(miner, package=None, password=""))


def _avalon_blocker(plan) -> str:
    candidates = [b for b in plan.blockers if "evidence-gap signpost" in b]
    assert candidates, f"no avalon signpost blocker in {plan.blockers}"
    return candidates[0]


# ── 1. Product-string parsing (exact models, never a wrong model) ─────────


def test_avalon_k210_product_string_parses_exact_a1246_models():
    assert _avalon_k210_product_target("AvalonMiner 1246") == "avalon-k210-a1246"
    assert _avalon_k210_product_target("AvalonMiner A1246") == "avalon-k210-a1246"
    assert _avalon_k210_product_target("avalonminer 1246") == "avalon-k210-a1246"


def test_avalon_k210_product_string_parses_exact_a1246n_models():
    assert _avalon_k210_product_target("AvalonMiner 1246N") == "avalon-k210-a1246n"
    assert _avalon_k210_product_target("AvalonMiner A1246N") == "avalon-k210-a1246n"
    assert _avalon_k210_product_target("AvalonMiner 1246n") == "avalon-k210-a1246n"


def test_avalon_k210_product_string_refuses_unmapped_and_foreign_models():
    # Unmapped AvalonMiner models make NO exact-model claim.
    for model in (
        "AvalonMiner 1166",
        "AvalonMiner A1346",
        "AvalonMiner 1047",
        "Avalon Q",
        "Avalon Nano 3",
    ):
        assert _avalon_k210_product_target(model) == "", model
    # Longer digit runs must not partially match.
    assert _avalon_k210_product_target("AvalonMiner 11246") == ""
    # A non-Avalon "1246" is never mapped.
    assert _avalon_k210_product_target("Antminer 1246") == ""
    assert _avalon_k210_product_target("") == ""


def test_canonical_board_target_maps_k210_and_k230_avalon_rows():
    assert _canonical_board_target("avalon-k210-a1246") == "avalon-k210-a1246"
    assert _canonical_board_target("avalon-k210-a1246n") == "avalon-k210-a1246n"
    assert _canonical_board_target("avalon-stock") == "avalon-stock"
    # K230 Avalon targets canonicalize cleanly to their exact board_target.
    assert _canonical_board_target("avalon-q-k230") == "avalon-q-k230"
    assert _canonical_board_target("Avalon Q") == "avalon-q-k230"
    assert _canonical_board_target("avalon-nano3") == "avalon-nano3"
    assert _canonical_board_target("Avalon Nano 3") == "avalon-nano3"
    assert _canonical_board_target("avalon-nano3s") == "avalon-nano3s"
    assert _canonical_board_target("Avalon Nano 3S") == "avalon-nano3s"
    # Unmapped AvalonMiner models still refuse to borrow a wrong target.
    assert _canonical_board_target("AvalonMiner 1166") == "unknown"


# ── 2. Detected A1246 / A1246N resolve an EXACT named disabled route ───────


def test_avalon_k210_a1246_detected_route_is_exact_and_disabled(monkeypatch):
    _pin_fixture_manifest(monkeypatch)
    plan = _plan_for_detected_avalon(monkeypatch, "AvalonMiner 1246")

    assert plan.source_firmware == "stock_canaan"
    assert plan.board_family == "avalon"
    assert plan.board_target == "avalon-k210-a1246"
    assert plan.route_id == A1246_ROUTE
    assert plan.planner_outcome == "evidence-gap"
    assert plan.method is None
    assert plan.is_blocked

    blocker = _avalon_blocker(plan)
    assert A1246_ROUTE in blocker
    # Per-gate blockers sourced from the gauntlet snapshot.
    assert "exact_model_identity" in blocker
    assert "stock_restore" in blocker
    assert "boot_policy" in blocker
    assert "replacement_firmware" in blocker
    assert "asic_control" in blocker
    assert "thermal_power_safety" in blocker
    assert "release_authority" in blocker
    assert "0 of 10 production gates qualified" in blocker
    assert "NOT QUALIFIED" in blocker
    assert "AES-OTP" in blocker
    assert "no admissible replacement wire contract" in blocker

    assert "avalon-k210:product-string=AvalonMiner 1246" in plan.planner_evidence
    assert f"route:evidence-gap-fact={A1246_ROUTE}" in plan.planner_evidence
    assert "route:ssh-evidence-gap" in plan.planner_evidence


def test_avalon_k210_a1246n_detected_route_is_exact_and_disabled(monkeypatch):
    _pin_fixture_manifest(monkeypatch)
    plan = _plan_for_detected_avalon(
        monkeypatch, "AvalonMiner A1246N", issue="auth-rejected"
    )

    assert plan.board_target == "avalon-k210-a1246n"
    assert plan.board_family == "avalon"
    assert plan.route_id == A1246N_ROUTE
    assert plan.planner_outcome == "evidence-gap"
    assert plan.method is None
    assert plan.is_blocked
    assert A1246N_ROUTE in _avalon_blocker(plan)
    assert "release_authority" in _avalon_blocker(plan)


# ── 3. Unknown/ambiguous AvalonMiner models → generic avalon gap ──────────


def test_avalon_k210_unknown_model_falls_back_to_generic_gap(monkeypatch):
    _pin_fixture_manifest(monkeypatch)
    plan = _plan_for_detected_avalon(monkeypatch, "AvalonMiner 1166")

    assert plan.board_family == "avalon"
    assert plan.board_target == "avalon-stock"
    assert plan.route_id == UNMAPPED_ROUTE
    assert plan.planner_outcome == "evidence-gap"
    assert plan.method is None
    assert plan.is_blocked
    assert "avalon:model-unmapped=AvalonMiner 1166" in plan.planner_evidence
    blocker = _avalon_blocker(plan)
    assert UNMAPPED_ROUTE in blocker
    assert "did not match an exact mapped model" in blocker
    # Never a wrong-model claim: no other K210 target may appear.
    assert "avalon-k210-a1246" not in plan.board_target
    assert "route expects avalon-k210-a1246" not in blocker


def test_avalon_k210_no_product_string_makes_no_model_claim(monkeypatch):
    _pin_fixture_manifest(monkeypatch)
    plan = _plan_for_detected_avalon(monkeypatch, "")

    assert plan.board_target == "unknown"
    assert plan.route_id != A1246_ROUTE
    assert plan.route_id != A1246N_ROUTE
    assert plan.route_id != UNMAPPED_ROUTE


def test_avalon_k210_route_override_pin_refuses_wrong_model(monkeypatch):
    """Pinning the A1246 route onto a detected A1246N must fail closed."""
    _pin_fixture_manifest(monkeypatch)
    plan = _plan_for_detected_avalon(monkeypatch, "AvalonMiner A1246N")
    # Re-run with the override pinned (planner path, SSH still unavailable).
    async def _ssh_open(ip, timeout=3.0):
        return False

    monkeypatch.setattr(installer, "_check_ssh_port", _ssh_open)
    miner = Miner(
        ip="192.0.2.46",
        make=MinerMake.CANAAN,
        model="AvalonMiner A1246N",
        firmware=FirmwareType.STOCK_CANAAN,
        ports_open=[80, 4028],
    )
    plan = asyncio.run(
        installer.create_install_plan(
            miner, package=None, password="", route_id_override=A1246_ROUTE
        )
    )
    assert plan.is_blocked
    assert any(
        f"--route {A1246_ROUTE} does not match" in b for b in plan.blockers
    )
    assert any(
        "board target is avalon-k210-a1246n, route expects avalon-k210-a1246" in b
        for b in plan.blockers
    )


# ── 4. Gauntlet snapshot: manifest source + pinned fallback ────────────────


def test_k210_snapshot_loads_from_fixture_manifest():
    snapshot = load_k210_gauntlet_snapshot(FIXTURE_MANIFEST)
    assert snapshot.source == "manifest"
    assert [gate_id for gate_id, _ in snapshot.gates] == [
        "exact_model_identity",
        "stock_restore",
        "boot_policy",
        "replacement_firmware",
        "asic_control",
        "thermal_power_safety",
        "rollback_recovery",
        "bench_mining",
        "endurance_faults",
        "release_authority",
    ]
    assert snapshot.qualified_gates == ()
    assert snapshot.qualified_count == 0


def test_k210_snapshot_env_override_pins_manifest(monkeypatch):
    monkeypatch.setenv(K210_GAUNTLET_MANIFEST_ENV, str(FIXTURE_MANIFEST))
    assert load_k210_gauntlet_snapshot().source == "manifest"
    assert load_k210_gauntlet_snapshot().total_gates == 10


def test_k210_snapshot_missing_manifest_degrades_to_pinned_fallback(monkeypatch):
    monkeypatch.setenv(
        K210_GAUNTLET_MANIFEST_ENV, str(Path(__file__).parent / "no-such-file.json")
    )
    snapshot = load_k210_gauntlet_snapshot()
    assert snapshot.source == "fallback"
    assert snapshot.gates == FALLBACK_K210_GATES
    assert snapshot.total_gates == 10
    assert snapshot.qualified_count == 0


def test_k210_snapshot_unparseable_manifest_degrades_to_pinned_fallback(
    monkeypatch, tmp_path
):
    bad = tmp_path / "k210_models.json"
    bad.write_text("{ not json", encoding="utf-8")
    monkeypatch.setenv(K210_GAUNTLET_MANIFEST_ENV, str(bad))
    snapshot = load_k210_gauntlet_snapshot()
    assert snapshot.source == "fallback"
    assert snapshot.gates == FALLBACK_K210_GATES


def test_k210_gate_blocker_renderer_lists_every_gate(monkeypatch):
    monkeypatch.setenv(
        K210_GAUNTLET_MANIFEST_ENV, str(Path(__file__).parent / "no-such-file.json")
    )
    text = render_k210_gate_blockers(load_k210_gauntlet_snapshot())
    assert "0 of 10 production gates qualified" in text
    for gate_id, _description in FALLBACK_K210_GATES:
        assert f"{gate_id}: NOT QUALIFIED" in text
    assert "AES-OTP" in text
    assert "no admissible replacement wire contract" in text
    assert "grants no contact, flash, OTA, install, or release authority" in text


def test_k210_missing_manifest_still_yields_disabled_route(monkeypatch):
    """Fallback metadata alone must keep the A1246 route named + disabled."""
    monkeypatch.setenv(
        K210_GAUNTLET_MANIFEST_ENV, str(Path(__file__).parent / "no-such-file.json")
    )
    plan = _plan_for_detected_avalon(monkeypatch, "AvalonMiner 1246")
    assert plan.route_id == A1246_ROUTE
    assert plan.planner_outcome == "evidence-gap"
    assert plan.method is None
    blocker = _avalon_blocker(plan)
    assert "0 of 10 production gates qualified" in blocker
    assert "release_authority" in blocker

    facts = {f.route_id: f for f in iter_install_support_facts()}
    assert facts[A1246_ROUTE].install_target_state == "disabled_coming_later"


# ── 5. Fail-closed: no avalon path yields an executable install ───────────


def test_no_avalon_install_fact_claims_an_executable_method():
    avalon_facts = [f for f in iter_install_support_facts() if f.board_family == "avalon"]
    assert {f.route_id for f in avalon_facts} >= {
        A1246_ROUTE,
        A1246N_ROUTE,
        UNMAPPED_ROUTE,
    }
    executable_methods = {method.value for method in InstallMethod}
    for fact in avalon_facts:
        assert fact.planner_outcome == "evidence-gap", fact.route_id
        assert fact.install_method == "", fact.route_id
        assert fact.install_method not in executable_methods, fact.route_id
        assert fact.required_capabilities == (), fact.route_id
        assert fact.transports == (), fact.route_id
        assert fact.install_target_state == "disabled_coming_later", fact.route_id
        assert fact.is_dcent_os_install is True, fact.route_id
        # No capability vocabulary that would imply flash/ota for avalon.
        assert not any(
            "flash" in cap or "ota" in cap or "persistent" in cap
            for cap in fact.required_capabilities
        ), fact.route_id


def test_no_avalon_route_is_install_enabled():
    for route_id in (A1246_ROUTE, A1246N_ROUTE, UNMAPPED_ROUTE):
        route = find_route_by_id(route_id)
        assert route is not None, route_id
        payload = route.to_dict()
        assert payload["install_enabled"] is False
        assert payload["install_target_state"] == "disabled_coming_later"
        assert route.install_method == ""


def test_board_catalog_k210_avalon_targets_stay_disabled():
    for target in ("avalon-k210-a1246", "avalon-k210-a1246n", "avalon-stock"):
        assert board_catalog.device_family_for_board_target(target) == "avalon", target
        assert (
            board_catalog.install_target_state_for_board_target(target)
            == "disabled_coming_later"
        ), target
    descriptor = board_catalog.lookup_board("avalon-k210-a1246")
    assert descriptor is not None
    assert descriptor.board_family == "avalon"
    assert "K210" in descriptor.control_board_families
    assert board_catalog.is_known_board_family("avalon")


def test_support_matrix_lists_k210_avalon_routes_as_disabled():
    rows = {
        row["route_id"]: row
        for row in build_support_matrix_dict()["rows"]
        if row["kind"] == "install"
    }
    for route_id in (A1246_ROUTE, A1246N_ROUTE, UNMAPPED_ROUTE):
        assert route_id in rows, route_id
        assert rows[route_id]["device_family"] == "avalon", route_id
        assert rows[route_id]["install_target_state"] == "disabled_coming_later", route_id
