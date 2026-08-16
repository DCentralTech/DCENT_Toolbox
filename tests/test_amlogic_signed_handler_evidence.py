from __future__ import annotations

from pathlib import Path

import pytest

from dcent_toolbox.core.amlogic_signed_handler_evidence import (
    AMLOGIC_SIGNED_HANDLER_PROFILES,
    HandlerEvidenceStatus,
    RecoveryBundleStatus,
    inspect_amlogic_signed_handler,
)


_REPO_ROOT = Path(__file__).resolve().parents[3]
_LATEST = _REPO_ROOT / "Latest Bitmain FW"
_FILEPARSER = (
    _REPO_ROOT
    / "knowledge-base"
    / "extractions"
    / "bitmain-stock-s19jpro-20221226"
    / "unpacked"
    / "inner"
    / "CVCtrl_extracted"
    / "usr"
    / "bin"
    / "FileParser"
)


def _stock_path(target: str) -> Path:
    profile = AMLOGIC_SIGNED_HANDLER_PROFILES[target]
    path = _LATEST / profile.stock_filename
    if not path.is_file():
        pytest.skip(f"held stock fixture missing: {path}")
    return path


@pytest.fixture(scope="module")
def exact_assessments() -> dict[str, object]:
    return {
        target: inspect_amlogic_signed_handler(_stock_path(target), package_target=target)
        for target in AMLOGIC_SIGNED_HANDLER_PROFILES
    }


def test_exact_profile_catalog_is_the_seven_buildable_targets():
    assert set(AMLOGIC_SIGNED_HANDLER_PROFILES) == {
        "am3-s19jpro-aml",
        "am3-s19xp",
        "am3-s19kpro",
        "am3-s21",
        "am3-s21pro",
        "am3-s21xp",
        "am3-t21",
    }
    assert len({row.sha256 for row in AMLOGIC_SIGNED_HANDLER_PROFILES.values()}) == 7


def test_all_exact_packages_verify_inner_integrity_but_not_vendor_root(
    exact_assessments,
):
    for target, assessment in exact_assessments.items():
        assert assessment.exact_artifact_match is True, target
        assert assessment.payload_signatures_verified is True, target
        assert assessment.master_signatures_verified is True, target
        assert assessment.vendor_root_authenticated is False, target
        assert assessment.handler_acceptance_proven is False, target
        assert assessment.first_install_authorized is False, target
        assert assessment.recovery_authorized is False, target
        assert assessment.persistent_update_authorized is False, target
        assert assessment.destructive_execution is False, target
        assert assessment.device_contact == "none", target
        assert assessment.pcb_inferred is False, target


def test_exact_epochs_are_not_collapsed_to_one_cutover(exact_assessments):
    assert exact_assessments["am3-s19jpro-aml"].lock_epoch == "pre_lock"
    assert set(exact_assessments["am3-s19jpro-aml"].inner_firmware_versions) == {""}
    assert exact_assessments["am3-s19xp"].lock_epoch == "locked_recovery_window"
    assert exact_assessments["am3-s19xp"].inner_firmware_versions == ("20250207",)
    for target in (
        "am3-s19kpro",
        "am3-s21",
        "am3-s21pro",
        "am3-s21xp",
        "am3-t21",
    ):
        assessment = exact_assessments[target]
        assert assessment.lock_epoch == "late_lock"
        assert assessment.status is HandlerEvidenceStatus.EXACT_LATE_LOCK_PACKAGE
        assert set(assessment.inner_firmware_versions) == {
            assessment.firmware_date.replace("-", "")
        }
        assert any("September-2025+" in item for item in assessment.blockers)


def test_merge_bmus_bind_model_and_dispatch_hashes(exact_assessments):
    expected = {
        "am3-s19jpro-aml": {"5f13c15d6fb62afb", "08b5b7fe7b6eda75"},
        "am3-s19xp": {"b0909b8bd8f36bfb"},
        "am3-s19kpro": {"b0909b8bd8f36bfb"},
        "am3-t21": {"0fc4fe77d362c5f6"},
    }
    for target, hashes in expected.items():
        assessment = exact_assessments[target]
        assert assessment.container_kind == "merge_bmu"
        assert assessment.internal_marketing_model_bound is True
        assert set(assessment.accepted_subtype_hashes) == hashes


def test_late_s21_single_bmus_do_not_claim_internal_model_binding(
    exact_assessments,
):
    expected = {
        "am3-s21": "df50cf3a2902e0e8",
        "am3-s21pro": "d8154e422cf62711",
        "am3-s21xp": "7eb915d3617c9ca0",
    }
    for target, subtype_hash in expected.items():
        assessment = exact_assessments[target]
        assert assessment.container_kind == "single_bmu"
        assert assessment.internal_marketing_model_bound is False
        assert assessment.accepted_subtype_hashes == (subtype_hash,)
        assert any("irreversible subtype hash" in item for item in assessment.blockers)


def test_observed_subtype_must_match_fileparser_dispatch_hash():
    accepted = inspect_amlogic_signed_handler(
        _stock_path("am3-s19kpro"),
        package_target="am3-s19kpro",
        observed_subtype="AMLCtrl_BHB56XXX",
        observed_pcb="C81",
    )
    assert accepted.observed_subtype_match is True
    assert accepted.status is HandlerEvidenceStatus.EXACT_LATE_LOCK_PACKAGE
    assert accepted.handler_acceptance_proven is False

    refused = inspect_amlogic_signed_handler(
        _stock_path("am3-s19kpro"),
        package_target="am3-s19kpro",
        observed_subtype="AMLCtrl_BHB6870X",
        observed_pcb="C81",
    )
    assert refused.observed_subtype_match is False
    assert refused.status is HandlerEvidenceStatus.REFUSED_DISPATCH_MISMATCH
    assert refused.first_install_authorized is False


def test_exact_artifact_cannot_be_substituted_across_profiles():
    assessment = inspect_amlogic_signed_handler(_stock_path("am3-s21"), package_target="am3-s21pro")
    assert assessment.status is HandlerEvidenceStatus.REFUSED_PROFILE_MISMATCH
    assert assessment.exact_artifact_match is False
    assert "cross-model substitution" in assessment.blockers[0]


def test_cbe_is_direct_observation_only_and_never_routes_to_sd():
    assessment = inspect_amlogic_signed_handler(
        _stock_path("am3-t21"),
        package_target="am3-t21",
        observed_subtype="AMLCtrl_BHB6870X",
        observed_pcb="CBE",
    )
    assert assessment.observed_pcb == "CBE"
    assert assessment.pcb_inferred is False
    assert any("CBE is slotless" in item for item in assessment.blockers)
    assert assessment.recovery_authorized is False


def test_unknown_pcb_refuses_without_discarding_exact_artifact_identity():
    assessment = inspect_amlogic_signed_handler(
        _stock_path("am3-t21"),
        package_target="am3-t21",
        observed_subtype="AMLCtrl_BHB6870X",
        observed_pcb="C99",
    )
    assert assessment.status is HandlerEvidenceStatus.REFUSED_PCB_OBSERVATION
    assert assessment.exact_artifact_match is True
    assert assessment.model_id == "t21"
    assert assessment.pcb_inferred is False
    assert assessment.first_install_authorized is False


def test_held_fileparser_is_recognized_but_not_late_aml_bound():
    if not _FILEPARSER.is_file():
        pytest.skip(f"held FileParser missing: {_FILEPARSER}")
    assessment = inspect_amlogic_signed_handler(
        _stock_path("am3-s19kpro"),
        package_target="am3-s19kpro",
        observed_subtype="AMLCtrl_BHB56XXX",
        observed_pcb="C81",
        fileparser_path=_FILEPARSER,
    )
    assert assessment.fileparser_evidence == "s19jpro_20221226_cvctrl"
    assert (
        assessment.fileparser_hash
        == "196ff5be446b0140675c4ef44f4b4d0320121d1054239737cd14f4b1f6fe0aae"
    )
    assert assessment.fileparser_late_aml_bound is False
    assert any("generic subtype-hash/RSA dispatch" in item for item in assessment.blockers)


def test_model_directory_recovery_bundle_is_detected_as_incomplete_lfs():
    bundle = _REPO_ROOT / "knowledge-base" / "extractions" / "vnish-firmware" / "s21-aml-sd"
    if not bundle.is_dir():
        pytest.skip(f"held recovery bundle missing: {bundle}")
    assessment = inspect_amlogic_signed_handler(
        _stock_path("am3-s21"),
        package_target="am3-s21",
        recovery_bundle=bundle,
    )
    assert assessment.recovery_bundle_status is RecoveryBundleStatus.INCOMPLETE_GIT_LFS_POINTER
    assert assessment.full_flash_erase_requested is True
    assert assessment.recovery_authorized is False
    assert any("Git LFS pointer" in item for item in assessment.blockers)


def test_s21_unlock_pack_is_full_erase_and_irreversible():
    bundle = (
        _REPO_ROOT
        / "knowledge-base"
        / "extractions"
        / "unlock-packs"
        / "all"
        / "vnish-2024-unlock-pack"
        / "Amlogic_S21"
    )
    if not bundle.is_dir():
        pytest.skip(f"held recovery bundle missing: {bundle}")
    assessment = inspect_amlogic_signed_handler(
        _stock_path("am3-s21"),
        package_target="am3-s21",
        recovery_bundle=bundle,
    )
    assert assessment.recovery_bundle_status is RecoveryBundleStatus.EXACT_FAMILY_IRREVERSIBLE
    assert assessment.recovery_family == "s21_family"
    assert assessment.recovery_outer_magic == "f61bb630"
    assert assessment.recovery_legacy_image_magic_at_8 is True
    assert assessment.full_flash_erase_requested is True
    assert assessment.secure_boot_set_present is True
    assert any("SECURE_BOOT_SET" in item for item in assessment.blockers)
    assert assessment.destructive_execution is False


def test_unknown_recovery_hashes_never_become_authority(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "aml_sdc_burn.ini").write_text(
        "[common]\nerase_flash=1\n[burn_ex]\npackage=aml_upgrade_package_enc.img\n",
        encoding="ascii",
    )
    (bundle / "aml_sdc_burn.UBOOT.ENC").write_bytes(b"not a handler")
    (bundle / "aml_upgrade_package_enc.img").write_bytes(b"not an image")
    assessment = inspect_amlogic_signed_handler(
        _stock_path("am3-s19jpro-aml"),
        package_target="am3-s19jpro-aml",
        recovery_bundle=bundle,
    )
    assert assessment.recovery_bundle_status is RecoveryBundleStatus.UNRECOGNIZED
    assert assessment.recovery_authorized is False
    assert assessment.destructive_execution is False
