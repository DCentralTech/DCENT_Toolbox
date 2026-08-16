"""Fail-closed tests for the bounded A113D package evidence inventory."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dcent_toolbox.core.amlogic_install_probe import MODEL_PROFILES
from dcent_toolbox.core.amlogic_package_evidence import (
    AMLOGIC_PACKAGE_EVIDENCE,
    LockEvidenceStatus,
    PackageEvidenceStatus,
    assess_amlogic_lock_state,
    assess_amlogic_package_model,
)


FIXTURE = (
    Path(__file__).parent / "fixtures" / "amlogic_package_evidence" / "cases.json"
)


def _cases():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _cases(), ids=lambda case: case["model_id"])
def test_exact_missing_target_assessment_explains_proof_ceiling(case) -> None:
    assessment = assess_amlogic_package_model(case["input"])
    payload = assessment.to_dict()

    assert assessment.model_id == case["model_id"]
    assert assessment.status.value == case["status"]
    assert case["blocker"] in " ".join(assessment.blockers)
    assert case["claim"] in json.dumps(payload["claims"])
    assert assessment.package_target is None
    assert assessment.package_build_authorized is False
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.pcb_inferred is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False


def test_every_inventory_row_is_non_executing_and_has_bounded_proof() -> None:
    assert set(AMLOGIC_PACKAGE_EVIDENCE) == {
        "s9",
        "s19",
        "s19-88",
        "s19-126",
        "s19pro",
        "s19j",
        "s19jpro",
        "s19jproplus",
        "s19xp",
        "s19jxp",
        "s19kpro",
        "s21",
        "s21plus",
        "s21pro",
        "s21xp",
        "t21",
    }
    for model_id, assessment in AMLOGIC_PACKAGE_EVIDENCE.items():
        assert assessment.model_id == model_id
        assert assessment.status is not PackageEvidenceStatus.REFUSED_UNKNOWN_MODEL
        assert assessment.claims
        assert assessment.blockers
        assert assessment.required_evidence
        assert all(claim.refs for claim in assessment.claims)
        assert not assessment.install_authorized
        assert not assessment.persistent_update_authorized
        assert not assessment.pcb_inferred


def test_package_assessment_covers_every_route_probe_model_without_target_drift() -> None:
    assert set(MODEL_PROFILES) <= set(AMLOGIC_PACKAGE_EVIDENCE)
    for model_id, profile in MODEL_PROFILES.items():
        assessment = AMLOGIC_PACKAGE_EVIDENCE[model_id]
        assert assessment.package_target == profile.dcent_package_target
        assert assessment.package_build_authorized is bool(
            profile.dcent_package_target
        )


def test_unknown_model_refuses_without_family_or_substring_fallback() -> None:
    for model in ("S21+ Hydro", "S21 Plus Maybe", "S19 XP Hydro"):
        assessment = assess_amlogic_package_model(model)
        assert assessment.status is PackageEvidenceStatus.REFUSED_UNKNOWN_MODEL
        assert assessment.claims == ()
        assert "fallback is forbidden" in assessment.blockers[0]


@pytest.mark.parametrize(
    ("label", "model_id", "target", "asic"),
    (
        ("S19j Pro", "s19jpro", "am3-s19jpro-aml", "BM1362"),
        ("S19j Pro+", "s19jproplus", "am3-s19jproplus", "BM1362"),
        ("Antminer S19 XP", "s19xp", "am3-s19xp", "BM1366"),
        ("Antminer S19j XP", "s19jxp", "am3-s19jxp", "BM1366"),
        ("S19k Pro", "s19kpro", "am3-s19k", "BM1366"),
        ("S21", "s21", "am3-s21", "BM1368"),
        ("S21 Pro", "s21pro", "am3-s21pro", "BM1370"),
        ("S21 XP", "s21xp", "am3-s21xp", "BM1370"),
        ("T21", "t21", "am3-t21", "BM1368"),
    ),
)
def test_implemented_targets_are_buildable_but_never_install_authority(
    label, model_id, target, asic
) -> None:
    assessment = assess_amlogic_package_model(label)

    assert assessment.model_id == model_id
    assert assessment.status is PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET
    assert assessment.package_target == target
    assert assessment.package_build_authorized is True
    assert any(claim.dimension == "asic" and claim.value == asic for claim in assessment.claims)
    assert assessment.blockers
    assert assessment.required_evidence
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False


def test_plain_s19_is_a_typed_ambiguity_not_a_variant_guess() -> None:
    assessment = assess_amlogic_package_model("Antminer S19")

    assert assessment.status is PackageEvidenceStatus.REFUSED_AMBIGUOUS_MODEL
    assert assessment.package_target is None
    assert "S19 (88)" in assessment.blockers[0]
    assert "S19 (126)" in assessment.blockers[0]


def test_s9_delegates_out_of_amlogic_without_family_guessing() -> None:
    assessment = assess_amlogic_package_model("S9")

    assert assessment.status is PackageEvidenceStatus.REFUSED_WRONG_CONTROLLER_FAMILY
    assert "Zynq AM1" in assessment.blockers[0]
    assert assessment.package_build_authorized is False


@pytest.mark.parametrize(
    ("value", "epoch", "status"),
    (
        ("2024-02-29", "pre_lock", LockEvidenceStatus.PRE_LOCK_NEEDS_UNIT_EVIDENCE),
        ("2024-03-01", "usb_window", LockEvidenceStatus.USB_WINDOW_NEEDS_HANDLER_EVIDENCE),
        ("2025-08-31", "usb_window", LockEvidenceStatus.USB_WINDOW_NEEDS_HANDLER_EVIDENCE),
        ("2025-09-01", "usb_blocked", LockEvidenceStatus.LATE_LOCK_REFUSED),
        ("september-2025-plus", "usb_blocked", LockEvidenceStatus.LATE_LOCK_REFUSED),
        ("unknown", "unknown", LockEvidenceStatus.REFUSED_UNKNOWN_EPOCH),
    ),
)
def test_lock_epoch_guidance_never_grants_generic_recovery_or_install(
    value, epoch, status
) -> None:
    assessment = assess_amlogic_lock_state(value)

    assert assessment.epoch == epoch
    assert assessment.status is status
    assert assessment.generic_usb_recovery_authorized is False
    assert assessment.install_authorized is False
    assert assessment.persistent_update_authorized is False
    assert assessment.device_contact == "none"
    assert assessment.destructive_execution is False
    assert assessment.blockers
    assert assessment.required_evidence


def test_late_lock_explicitly_refuses_model_package_override() -> None:
    assessment = assess_amlogic_lock_state("2025-12-01")

    assert assessment.status is LockEvidenceStatus.LATE_LOCK_REFUSED
    assert "does not override" in " ".join(assessment.blockers)
    assert "already-held root shell" in " ".join(assessment.required_evidence)


def test_s19jproplus_now_has_dedicated_package_target() -> None:
    assessment = assess_amlogic_package_model("S19j Pro+")

    assert any(
        claim.dimension == "asic"
        and claim.value == "BM1362"
        for claim in assessment.claims
    )
    assert assessment.status is PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET
    assert assessment.package_target == "am3-s19jproplus"
    assert assessment.package_build_authorized is True
    assert assessment.install_authorized is False


def test_s19jxp_raw_bmu_and_runtime_now_has_dedicated_package_target() -> None:
    assessment = assess_amlogic_package_model("S19j XP")

    assert any(
        claim.dimension == "asic"
        and claim.value == "BM1366"
        for claim in assessment.claims
    )
    assert assessment.status is PackageEvidenceStatus.EXPERIMENTAL_PACKAGE_TARGET
    assert assessment.package_target == "am3-s19jxp"
    assert assessment.package_build_authorized is True
    assert assessment.install_authorized is False


def test_s21plus_retains_both_asic_claims_and_variant_specific_sensors() -> None:
    assessment = assess_amlogic_package_model("Antminer S21+")
    claims = {(claim.dimension, claim.value) for claim in assessment.claims}

    assert ("asic", "BM1368") in claims
    assert ("asic", "BM1370") in claims
    assert any(
        claim.dimension == "hashboard_sensor_variant"
        and "A3HB70702/703" in claim.value
        for claim in assessment.claims
    )


def test_s19pro_encrypted_payload_does_not_promote_shared_kernel_equivalence() -> None:
    assessment = assess_amlogic_package_model("s19pro")

    assert any(
        claim.disposition == "exact_encrypted_container"
        for claim in assessment.claims
    )
    assert "shared S21 A113D kernel is not independently proven" in " ".join(
        assessment.blockers
    )
