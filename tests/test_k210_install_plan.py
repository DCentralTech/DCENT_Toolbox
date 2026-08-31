# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""K210 install-plan builder (w1-installplan) — refusal, partial, locked.

These tests pin the planner in ``core.k210_install_plan``:

* TODAY (zero admitted receipts) the canonical refusal plan enumerates all
  eleven preinstall bundles from discovery through release preauthorization,
  each with its gate or prerequisite state and verifier/reference path;
* partial synthetic receipts refuse listing exactly the remaining ones;
* all eleven synthetic preinstall receipts yield ``plan_ready_locked`` — a
  fully-formed plan in which EVERY step is non-executable, the witnessed final
  release remains a post-install requirement, and every step carries an unlock
  note;
* model routing covers exactly a1246/a1246n (receipts bind per model);
  unknown models are refused with NO enumeration (never a wrong-model
  claim); a missing manifest degrades to the pinned fallback snapshot;
* the fail-closed guard: no plan constructed by
  :func:`build_k210_install_plan` — under any input this test can produce —
  ever contains an executable step or the ``plan_authorized`` outcome.  The
  locked state is reachable ONLY through explicitly synthetic receipt
  objects; fabricated non-synthetic receipts never count.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

import pytest

from dcent_toolbox.core import k210_install_plan
from dcent_toolbox.core.k210_gauntlet import (
    K210_GAUNTLET_MANIFEST_ENV,
    default_k210_gauntlet_manifest_path,
    load_k210_gauntlet_snapshot,
)
from dcent_toolbox.core.k210_install_plan import (
    OUTCOME_AUTHORIZED,
    OUTCOME_LOCKED,
    OUTCOME_REFUSED,
    K210AdmittedReceipt,
    K210InstallPlan,
    K210PlanStep,
    K210ReceiptKind,
    K210_RECEIPT_CONTRACTS,
    SUPPORTED_K210_INSTALL_MODELS,
    build_k210_install_plan,
    normalize_k210_model,
    summarize_plan,
)

FIXTURE_MANIFEST = Path(__file__).resolve().parent / "fixtures" / "k210_models.json"
LIVE_MANIFEST = default_k210_gauntlet_manifest_path()

#: Canonical preinstall bundle order and direct gate promotions.
PREINSTALL_ENUMERATION = (
    ("discovery", ("exact_model_identity",)),
    ("fixture", ()),
    ("capture", ()),
    ("recovery", ("stock_restore",)),
    ("boot_policy", ("boot_policy",)),
    ("route_replacement", ("replacement_firmware",)),
    ("route_rollback", ("rollback_recovery",)),
    ("first_light", ("asic_control", "thermal_power_safety")),
    ("bench", ("bench_mining",)),
    ("endurance", ("endurance_faults",)),
    ("release_preauthorization", ()),
)

LOCKED_STEP_KINDS = (
    "preflight-identity-join",
    "fixture-custody-join",
    "capture-contract-join",
    "stock-backup-and-recovery-ordering",
    "boot-route-compatibility-check",
    "route-artifact-binding",
    "exact-route-rollback-preflight",
    "first-light-qualification-join",
    "bounded-bench-qualification-join",
    "fault-endurance-qualification-join",
    "exact-scope-install-preauthorization",
    "witnessed-release-capstone",
)

LOCKED_STEP_RECEIPTS = (
    K210ReceiptKind.DISCOVERY,
    K210ReceiptKind.FIXTURE,
    K210ReceiptKind.CAPTURE,
    K210ReceiptKind.RECOVERY,
    K210ReceiptKind.BOOT_POLICY,
    K210ReceiptKind.ROUTE_REPLACEMENT,
    K210ReceiptKind.ROUTE_ROLLBACK,
    K210ReceiptKind.FIRST_LIGHT,
    K210ReceiptKind.BENCH,
    K210ReceiptKind.ENDURANCE,
    K210ReceiptKind.RELEASE_PREAUTHORIZATION,
    K210ReceiptKind.RELEASE,
)


def _snapshot():
    """The safe fixture snapshot (a copy of the gauntlet manifest)."""
    return load_k210_gauntlet_snapshot(FIXTURE_MANIFEST)


def _receipt(kind: K210ReceiptKind, model: str = "a1246", **kwargs):
    """An explicitly SYNTHETIC admitted receipt (test construct only)."""
    defaults = {
        "bundle_sha256": "0" * 64,
        "provenance": "synthetic-test-construct",
        "synthetic": True,
    }
    defaults.update(kwargs)
    return K210AdmittedReceipt(kind=kind, model=model, **defaults)


def _all_preinstall(model: str = "a1246"):
    return tuple(
        _receipt(kind, model=model, artifact_sha256="e" * 64)
        if kind is K210ReceiptKind.ROUTE_REPLACEMENT
        else _receipt(kind, model=model)
        for kind in K210ReceiptKind
        if kind is not K210ReceiptKind.RELEASE
    )


def test_contracts_exactly_follow_the_canonical_manifest_snapshot():
    manifest = json.loads(FIXTURE_MANIFEST.read_text(encoding="utf-8"))
    assert len(K210_RECEIPT_CONTRACTS) == 12
    assert tuple(contract.kind for contract in K210_RECEIPT_CONTRACTS) == tuple(
        K210ReceiptKind
    )
    for contract in K210_RECEIPT_CONTRACTS:
        source = manifest[contract.manifest_contract]
        expected_kind = (
            source["preauthorization_kind"]
            if contract.kind is K210ReceiptKind.RELEASE_PREAUTHORIZATION
            else source["receipt_kind"]
        )
        assert contract.receipt_kind == expected_kind
        assert contract.verifier == source["verifier"]
    stage_classes = tuple(
        contract.qualification_class
        for contract in K210_RECEIPT_CONTRACTS
        if contract.qualification_class
    )
    assert stage_classes == tuple(
        manifest["bench_endurance_contract"]["qualification_classes"]
    )


# ── 1. Today: zero receipts → the canonical refusal enumeration ───────────


def test_zero_receipts_refuses_with_exact_missing_enumeration():
    plan = build_k210_install_plan("a1246", _snapshot(), admitted_receipts=())

    assert plan.model == "a1246"
    assert plan.outcome == OUTCOME_REFUSED
    assert plan.is_refused
    assert plan.admitted_receipt_kinds == ()
    assert plan.missing_receipt_kinds == tuple(
        K210ReceiptKind(kind) for kind, _gates in PREINSTALL_ENUMERATION
    )
    # The exact missing-bundle enumeration, in cumulative chain order.
    assert [
        (step.requires_receipt.value, step.gate_ids) for step in plan.steps
    ] == list(PREINSTALL_ENUMERATION)
    assert all(step.kind == "missing-receipt" for step in plan.steps)
    assert all(step.gate_state for step in plan.steps)
    assert all(step.executable is False for step in plan.steps)
    assert all(step.artifact_sha256 is None for step in plan.steps)
    # Each row carries the runbook verifier and the gauntlet admission flag.
    for step, contract in zip(plan.steps, K210_RECEIPT_CONTRACTS[:-1]):
        assert contract.verifier in step.reference, step.reference
        assert contract.check_flag in step.reference, step.reference
        assert "--model a1246" in step.reference
        assert contract.receipt_kind in step.description
    # Gate text comes from the snapshot (k210_gauntlet rendering is reused).
    assert "Exact physical model" in plan.steps[0].description
    assert plan.gauntlet_source == "manifest"
    assert str(FIXTURE_MANIFEST) in plan.gauntlet_source_path


def test_refusal_uses_the_live_manifest_when_the_sibling_exists(monkeypatch):
    monkeypatch.delenv(K210_GAUNTLET_MANIFEST_ENV, raising=False)
    if not LIVE_MANIFEST.exists():
        pytest.skip("live dcentos-avalon gauntlet manifest sibling not present")
    plan = build_k210_install_plan("a1246")
    assert plan.gauntlet_source == "manifest"
    assert [
        (step.requires_receipt.value, step.gate_ids) for step in plan.steps
    ] == list(PREINSTALL_ENUMERATION)


def test_refused_plan_reuses_gauntlet_blocker_rendering():
    plan = build_k210_install_plan("a1246", _snapshot())
    rendered = "\n".join(plan.notes)
    assert "0 of 10 production gates qualified" in rendered
    assert "Per-gate blockers, in gauntlet order:" in rendered
    assert "AES-OTP" in rendered
    assert "grants no contact, flash, OTA, install, or release authority" in rendered


# ── 2. Partial receipts → refusal listing exactly the remaining ones ──────


def test_partial_receipts_refuse_with_only_the_remaining_missing():
    receipts = (_receipt(K210ReceiptKind.DISCOVERY),)
    plan = build_k210_install_plan("a1246", _snapshot(), admitted_receipts=receipts)

    assert plan.outcome == OUTCOME_REFUSED
    assert plan.admitted_receipt_kinds == (K210ReceiptKind.DISCOVERY,)
    expected_missing = tuple(
        K210ReceiptKind(kind) for kind, _gates in PREINSTALL_ENUMERATION[1:]
    )
    assert plan.missing_receipt_kinds == expected_missing
    assert [step.requires_receipt for step in plan.steps] == list(expected_missing)
    assert [step.gate_ids for step in plan.steps] == [
        gates for _kind, gates in PREINSTALL_ENUMERATION[1:]
    ]
    assert "10 of 11 required preinstall" in plan.refused_reason


def test_partial_receipts_ten_of_eleven():
    receipts = _all_preinstall()[:-1]
    plan = build_k210_install_plan("a1246", _snapshot(), admitted_receipts=receipts)
    assert plan.missing_receipt_kinds == (
        K210ReceiptKind.RELEASE_PREAUTHORIZATION,
    )
    assert len(plan.steps) == 1
    assert (
        plan.steps[0].requires_receipt
        is K210ReceiptKind.RELEASE_PREAUTHORIZATION
    )
    assert plan.steps[0].gate_ids == ()


# ── 3. All eleven preinstall receipts → LOCKED and non-executable ─────────


def test_all_preinstall_synthetic_receipts_yield_locked_plan():
    plan = build_k210_install_plan(
        "a1246", _snapshot(), admitted_receipts=_all_preinstall()
    )

    assert plan.outcome == OUTCOME_LOCKED
    assert not plan.is_refused
    assert plan.missing_receipt_kinds == ()
    assert plan.admitted_receipt_kinds == tuple(
        K210ReceiptKind(kind) for kind, _gates in PREINSTALL_ENUMERATION
    )
    assert plan.pending_post_install_receipt_kinds == (K210ReceiptKind.RELEASE,)
    assert [step.kind for step in plan.steps] == list(LOCKED_STEP_KINDS)
    assert [step.requires_receipt for step in plan.steps] == list(
        LOCKED_STEP_RECEIPTS
    )
    # EVERY step locked, every step names its unlock authority.
    assert plan.all_steps_locked
    for step in plan.steps:
        assert step.executable is False
        assert step.unlock_authority
        assert "w3-executor" in step.unlock_authority
        assert step.gate_ids == () and step.gate_state == ""
    # Route artifact binding + final capstone carry the installed member hash.
    artifact_steps = [
        step
        for step in plan.steps
        if step.kind in ("route-artifact-binding", "witnessed-release-capstone")
    ]
    assert len(artifact_steps) == 2
    assert all(step.artifact_sha256 == "e" * 64 for step in artifact_steps)
    assert all(
        step.artifact_sha256 is None
        for step in plan.steps
        if step not in artifact_steps
    )
    # Ordering discipline: recovery and rollback precede preauthorization.
    kinds = [step.kind for step in plan.steps]
    assert kinds.index("stock-backup-and-recovery-ordering") < kinds.index(
        "route-artifact-binding"
    )
    assert kinds.index("exact-route-rollback-preflight") < kinds.index(
        "exact-scope-install-preauthorization"
    )
    assert "synthetic" in "\n".join(plan.notes)


def test_locked_plan_never_claims_execution_authority():
    plan = build_k210_install_plan(
        "a1246", _snapshot(), admitted_receipts=_all_preinstall()
    )
    rendered = summarize_plan(plan)
    assert "READY but LOCKED" in rendered
    assert rendered.count("(executable: False)") == len(plan.steps)
    for phrase in ("NON-executable precursor", "w3-executor"):
        assert phrase in rendered


# ── 4. Model routing: a1246 / a1246n, receipts bind per model ──────────────


def test_model_routing_supports_exactly_a1246_and_a1246n():
    assert set(SUPPORTED_K210_INSTALL_MODELS) == {"a1246", "a1246n"}
    assert SUPPORTED_K210_INSTALL_MODELS["a1246"]["board_target"] == "avalon-k210-a1246"
    assert SUPPORTED_K210_INSTALL_MODELS["a1246n"]["route_id"] == (
        "stock-avalon-k210-a1246n-evidence-gap"
    )
    # Gauntlet id and board-target spellings normalize to the same model.
    assert normalize_k210_model("A1246") == "a1246"
    assert normalize_k210_model("avalon-k210-a1246n") == "a1246n"


def test_both_models_reach_locked_with_their_own_receipts():
    for model in ("a1246", "a1246n"):
        plan = build_k210_install_plan(
            model, _snapshot(), admitted_receipts=_all_preinstall(model=model)
        )
        assert plan.outcome == OUTCOME_LOCKED, model
        assert plan.model == model
        assert plan.all_steps_locked


def test_receipts_bound_to_another_model_do_not_count():
    # All eleven preinstall receipts, but bound to the other model.
    plan = build_k210_install_plan(
        "a1246n", _snapshot(), admitted_receipts=_all_preinstall(model="a1246")
    )
    assert plan.outcome == OUTCOME_REFUSED
    assert plan.missing_receipt_kinds == tuple(
        K210ReceiptKind(kind) for kind, _gates in PREINSTALL_ENUMERATION
    )
    assert any("exact-model discipline" in note for note in plan.notes)


def test_unknown_model_refused_without_enumeration():
    for model in ("a1346", "A15xI", "a841", "s9", "avalon-k210-a9999", ""):
        plan = build_k210_install_plan(model, _snapshot())
        assert plan.outcome == OUTCOME_REFUSED, model
        # Never a wrong-model claim: no gate/receipt enumeration at all.
        assert plan.steps == (), model
        assert plan.missing_receipt_kinds == (), model
        assert plan.admitted_receipt_kinds == (), model
        assert "unknown or unsupported K210 model" in plan.refused_reason, model
        assert "discovery receipt" in plan.refused_reason, model


# ── 5. Manifest-missing fallback (degrades like k210_gauntlet) ─────────────


def test_manifest_missing_degrades_to_pinned_fallback(monkeypatch):
    monkeypatch.setenv(
        K210_GAUNTLET_MANIFEST_ENV, str(Path(__file__).parent / "no-such-file.json")
    )
    plan = build_k210_install_plan("a1246")
    assert plan.gauntlet_source == "fallback"
    assert plan.outcome == OUTCOME_REFUSED
    # The enumeration is stable off the pinned fallback gates.
    assert [
        (step.requires_receipt.value, step.gate_ids) for step in plan.steps
    ] == list(PREINSTALL_ENUMERATION)
    assert all(
        "NOT QUALIFIED" in step.gate_state
        for step in plan.steps
        if step.gate_ids
    )
    assert all(
        "no direct gate promotion" in step.gate_state
        for step in plan.steps
        if not step.gate_ids
    )
    assert "Exact physical model" in plan.steps[0].description


def test_bad_gauntlet_state_type_is_a_type_error():
    with pytest.raises(TypeError):
        build_k210_install_plan("a1246", gauntlet_state="not-a-snapshot")


# ── 6. Fail-closed: synthetic-only admission, no executable steps ever ─────


def test_non_synthetic_receipts_are_never_counted():
    fabricated = tuple(
        K210AdmittedReceipt(
            kind=kind,
            model="a1246",
            bundle_sha256="0" * 64,
            provenance="fabricated-real-looking",
            synthetic=False,
        )
        for kind in K210ReceiptKind
    )
    plan = build_k210_install_plan("a1246", _snapshot(), admitted_receipts=fabricated)
    assert plan.outcome == OUTCOME_REFUSED
    assert plan.missing_receipt_kinds == tuple(
        K210ReceiptKind(kind) for kind, _gates in PREINSTALL_ENUMERATION
    )
    assert any("NOT counted" in note for note in plan.notes)

    # One fabricated route-replacement among ten valid synthetic inputs gaps.
    mixed = tuple(
        receipt
        for receipt in _all_preinstall()
        if receipt.kind is not K210ReceiptKind.ROUTE_REPLACEMENT
    ) + (
        K210AdmittedReceipt(
            kind=K210ReceiptKind.ROUTE_REPLACEMENT,
            model="a1246",
            synthetic=False,
        ),
    )
    plan = build_k210_install_plan("a1246", _snapshot(), admitted_receipts=mixed)
    assert plan.missing_receipt_kinds == (K210ReceiptKind.ROUTE_REPLACEMENT,)


def test_invalid_digest_and_duplicate_kind_fail_closed():
    bad = list(_all_preinstall())
    bad[0] = _receipt(K210ReceiptKind.DISCOVERY, bundle_sha256="not-a-digest")
    plan = build_k210_install_plan("a1246", _snapshot(), admitted_receipts=bad)
    assert plan.missing_receipt_kinds == (K210ReceiptKind.DISCOVERY,)
    assert any("no canonical bundle SHA-256" in note for note in plan.notes)

    duplicate = _all_preinstall() + (_receipt(K210ReceiptKind.DISCOVERY),)
    with pytest.raises(ValueError, match="duplicate admitted receipt kind"):
        build_k210_install_plan("a1246", _snapshot(), admitted_receipts=duplicate)


def test_release_capstone_is_postinstall_not_its_own_precondition():
    plan = build_k210_install_plan(
        "a1246", _snapshot(), admitted_receipts=_all_preinstall()
    )
    assert plan.outcome == OUTCOME_LOCKED
    assert plan.pending_post_install_receipt_kinds == (K210ReceiptKind.RELEASE,)

    completed_chain = _all_preinstall() + (_receipt(K210ReceiptKind.RELEASE),)
    after = build_k210_install_plan(
        "a1246", _snapshot(), admitted_receipts=completed_chain
    )
    assert after.outcome == OUTCOME_LOCKED
    assert after.pending_post_install_receipt_kinds == ()
    assert all(step.executable is False for step in after.steps)


def test_guard_no_constructed_plan_ever_contains_an_executable_step():
    receipt_sets = (
        (),
        (_receipt(K210ReceiptKind.DISCOVERY),),
        (
            _receipt(K210ReceiptKind.DISCOVERY),
            _receipt(K210ReceiptKind.BOOT_POLICY),
        ),
        _all_preinstall(),
    )
    for model in ("a1246", "a1246n"):
        for receipts in receipt_sets:
            plan = build_k210_install_plan(model, _snapshot(), admitted_receipts=receipts)
            assert plan.outcome in (OUTCOME_REFUSED, OUTCOME_LOCKED)
            assert plan.outcome != OUTCOME_AUTHORIZED
            assert plan.steps, (model, receipts)
            assert all(step.executable is False for step in plan.steps)
            assert plan.all_steps_locked
    # Unknown models refuse with no steps at all — also nothing executable.
    unknown = build_k210_install_plan("a1346", _snapshot())
    assert unknown.all_steps_locked and unknown.steps == ()


def test_plan_authorized_outcome_is_unreachable_by_construction():
    # Direct construction without the private authorization basis fails.
    with pytest.raises(ValueError):
        K210InstallPlan(model="a1246", outcome=OUTCOME_AUTHORIZED, steps=())
    with pytest.raises(ValueError):
        K210InstallPlan(
            model="a1246",
            outcome=OUTCOME_AUTHORIZED,
            steps=(),
            authorization_basis="because-i-said-so",
        )
    # Unknown outcome strings are rejected outright.
    with pytest.raises(ValueError):
        K210InstallPlan(model="a1246", outcome="plan_maybe", steps=())
    # And the builder has no code path that even names the authorized outcome.
    builder_source = inspect.getsource(build_k210_install_plan)
    assert "OUTCOME_AUTHORIZED" not in builder_source


def test_step_executable_latch_requires_executor_authority():
    with pytest.raises(ValueError):
        K210PlanStep(kind="write", description="flashing", executable=True)
    # Only the future w3-executor lane's private authority string can satisfy
    # the latch — proven here by importing it explicitly (test-only).
    with pytest.raises(ValueError):
        K210PlanStep(
            kind="write",
            description="flashing",
            executable=True,
            unlock_authority="someone-else",
        )
    privileged = K210PlanStep(
        kind="write",
        description="flashing",
        executable=True,
        unlock_authority=k210_install_plan._EXECUTOR_UNLOCK_AUTHORITY,
    )
    assert privileged.executable is True  # the latch exists for w3-executor


# ── 7. Operator-facing summary ─────────────────────────────────────────────


def test_summarize_refused_plan_is_operator_actionable():
    plan = build_k210_install_plan("a1246", _snapshot())
    text = summarize_plan(plan)
    assert "REFUSED" in text
    assert "11 of 11 preinstall gauntlet receipts missing" in text
    for receipt_name, gate_ids in PREINSTALL_ENUMERATION:
        assert receipt_name in text
        for gate_id in gate_ids:
            assert gate_id in text
    assert "NOT QUALIFIED" in text
    assert "k210_discovery_receipt.py" in text
    assert "--discovery-bundle" in text
    assert "k210_route_replacement_receipt.py" in text
    assert "--replacement-bundle" in text
    assert "--release-preauthorization-bundle" in text
    assert "0 of 10 production gates qualified" in text


def test_summarize_unknown_model_names_the_reason():
    text = summarize_plan(build_k210_install_plan("a1346", _snapshot()))
    assert "REFUSED" in text
    assert "unknown or unsupported K210 model" in text
    assert "Never a wrong-model claim" in text
