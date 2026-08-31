# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Registry-level admission tests for the twelve held Avalon industrial AUPs.

These tests pin the fail-closed registry semantics: every present held
profile verifies for integrity only, absent and corrupted sources report
non-raising failure states, every verdict string denies install/flash/write
authority, and the four third-party-mirror profiles carry the mirror HEAD and
never-redistribute boundary in their verdict metadata.
"""

from __future__ import annotations

from pathlib import Path
import shutil

import pytest

from dcent_toolbox.core.avalon_industrial_package import (
    AVALON_INDUSTRIAL_EVIDENCE_TARGETS,
    AVALON_INDUSTRIAL_PACKAGE_REGISTRY,
    AvalonIndustrialError,
    analyze_avalon_industrial_package,
    inspect_all_held_avalon_industrial_packages,
    inspect_held_avalon_industrial_package,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
VERIFIED_STATE = (
    "exact-held-avalon-aup-integrity-verified-authentication-install-denied"
)
ABSENT_STATE = (
    "absent-held-source-not-present-admission-not-attempted-install-denied"
)
REFUSED_STATE = (
    "refused-held-source-not-exact-integrity-not-verified-authentication-"
    "install-denied"
)
MIRROR_PROVENANCE_STATE = (
    "third-party-mirror-asicminingsupplies-repo-head-"
    "d140bd0ff8114356c9c052c6a687f93fc33c04bc-never-redistribute"
)
MIRROR_HEAD = "d140bd0ff8114356c9c052c6a687f93fc33c04bc"
VENDOR_PROVENANCE_STATE = "canaan-vendor-release-zip"

AUTHORITY_BOOLEANS = (
    "package_authenticity_verified",
    "physical_product_identity_proven",
    "asic_identity_proven",
    "package_materialization_authorized",
    "new_toolbox_route_authorized",
    "live_upgrade_authorized",
    "device_write_authorized",
    "persistent_install_authorized",
    "operator_execution_authorized",
    "dcent_payload_substitution_authorized",
)


def test_registry_pins_twelve_profiles_across_four_eras() -> None:
    assert len(AVALON_INDUSTRIAL_PACKAGE_REGISTRY) == 12
    assert len(AVALON_INDUSTRIAL_EVIDENCE_TARGETS) == 12
    assert set(AVALON_INDUSTRIAL_EVIDENCE_TARGETS) == set(
        AVALON_INDUSTRIAL_PACKAGE_REGISTRY
    )
    eras = [profile.era for profile in AVALON_INDUSTRIAL_PACKAGE_REGISTRY.values()]
    assert {era: eras.count(era) for era in set(eras)} == {
        "a12": 4,
        "a13": 2,
        "a14": 3,
        "a15": 3,
    }
    member_hashes = [
        profile.member.sha256 for profile in AVALON_INDUSTRIAL_PACKAGE_REGISTRY.values()
    ]
    assert len(set(member_hashes)) == 12


def test_all_present_held_profiles_verify() -> None:
    results = inspect_all_held_avalon_industrial_packages(repo_root=REPO_ROOT)

    assert len(results) == 12
    for target, analysis in results.items():
        assert analysis.state == VERIFIED_STATE, target
        assert analysis.exact_held_package_admitted is True, target
        assert analysis.package_integrity_verified is True, target
        assert analysis.integrity_state == (
            "zip-crc-aup-crcs-and-k210-sha256-self-consistent"
        ), target
        assert analysis.aup_format_version == 2, target
        assert analysis.aup_header_size_bytes == 200, target
        assert analysis.aes_enable == 1, target
        assert analysis.app_size_bytes % 16 == 0, target
        assert analysis.first_ciphertext_block_hex == (
            "2a1ffede6fef83cb246788b090d2607e"
        ), target
        assert analysis.software_ids[1] == analysis.software_ids[0] + "_OOW", target


def test_every_verdict_string_denies_install_and_external_authority() -> None:
    results = inspect_all_held_avalon_industrial_packages(repo_root=REPO_ROOT)

    for target, analysis in results.items():
        assert analysis.state.endswith("install-denied"), target
        for boolean in AUTHORITY_BOOLEANS:
            assert getattr(analysis, boolean) is False, (target, boolean)
        assert analysis.device_contact == "none", target
        assert analysis.network_contact == "none", target
        assert analysis.dcent_build_target == "", target
        assert analysis.authentication_state.startswith("absent-at-aup-container"), target
        assert analysis.payload_state.startswith("opaque-aes-enable-1"), target


def test_mirror_profiles_carry_mirror_provenance_and_boundary() -> None:
    mirror_targets = [
        target
        for target, profile in AVALON_INDUSTRIAL_PACKAGE_REGISTRY.items()
        if profile.era == "a12"
    ]
    assert len(mirror_targets) == 4

    for target in mirror_targets:
        analysis = inspect_held_avalon_industrial_package(target, repo_root=REPO_ROOT)
        assert analysis.provenance_state == MIRROR_PROVENANCE_STATE, target
        assert MIRROR_HEAD in analysis.provenance_detail, target
        assert "never redistribute" in analysis.provenance_detail, target
        assert "chain of custody is the mirror, not Canaan" in (
            analysis.provenance_detail
        ), target
        assert any(
            blocker.startswith("third-party-mirror provenance: chain of custody")
            and MIRROR_HEAD in blocker
            and "never redistribute" in blocker
            for blocker in analysis.blockers
        ), target

    vendor_targets = [
        target
        for target, profile in AVALON_INDUSTRIAL_PACKAGE_REGISTRY.items()
        if profile.era != "a12"
    ]
    assert len(vendor_targets) == 8
    for target in vendor_targets:
        analysis = inspect_held_avalon_industrial_package(target, repo_root=REPO_ROOT)
        assert analysis.provenance_state == VENDOR_PROVENANCE_STATE, target
        assert not any(
            "third-party-mirror provenance" in blocker for blocker in analysis.blockers
        ), target
        assert any(
            "integrity-valid vendor payload" in blocker
            for blocker in analysis.blockers
        ), target


def test_absent_sources_report_absent_state_without_raising(tmp_path: Path) -> None:
    results = inspect_all_held_avalon_industrial_packages(repo_root=tmp_path)

    assert len(results) == 12
    for target, analysis in results.items():
        assert analysis.state == ABSENT_STATE, target
        assert analysis.exact_held_package_admitted is False, target
        assert analysis.package_integrity_verified is False, target
        assert analysis.integrity_state == "not-evaluated-held-source-absent", target
        for boolean in AUTHORITY_BOOLEANS:
            assert getattr(analysis, boolean) is False, target


def test_corrupted_source_fails_admission_cleanly(tmp_path: Path) -> None:
    target = "held-avalon-industrial-a14x-aup-24061401"
    profile = AVALON_INDUSTRIAL_PACKAGE_REGISTRY[target]
    corrupted = tmp_path / profile.source_relative
    corrupted.parent.mkdir(parents=True)
    shutil.copy(REPO_ROOT / profile.source_relative, corrupted)
    raw = bytearray(corrupted.read_bytes())
    raw[len(raw) // 2] ^= 0x01
    corrupted.write_bytes(bytes(raw))

    analysis = inspect_held_avalon_industrial_package(target, repo_root=tmp_path)

    assert analysis.state == REFUSED_STATE
    assert analysis.exact_held_package_admitted is False
    assert analysis.package_integrity_verified is False
    assert analysis.integrity_state == (
        "held-source-bytes-do-not-match-the-exact-profile-pin"
    )
    assert analysis.blockers[0].startswith("exact-profile admission refused:")
    for boolean in AUTHORITY_BOOLEANS:
        assert getattr(analysis, boolean) is False

    others = inspect_all_held_avalon_industrial_packages(repo_root=tmp_path)
    assert others[target].state == REFUSED_STATE
    assert sum(
        1 for a in others.values() if a.state == ABSENT_STATE
    ) == 11


def test_unregistered_evidence_target_raises() -> None:
    with pytest.raises(AvalonIndustrialError, match="unsupported exact"):
        inspect_held_avalon_industrial_package("avalon-guessed-model")
    with pytest.raises(AvalonIndustrialError, match="unsupported exact"):
        analyze_avalon_industrial_package("avalon-guessed-model", REPO_ROOT / "x.zip")


def test_strict_api_serves_every_registry_target() -> None:
    for target in AVALON_INDUSTRIAL_EVIDENCE_TARGETS:
        analysis = analyze_avalon_industrial_package(
            evidence_target=target, repo_root=REPO_ROOT
        )
        assert analysis.state == VERIFIED_STATE, target
        assert analysis.evidence_target == target

    mirror = analyze_avalon_industrial_package(
        evidence_target="held-avalon-industrial-a1246n-aup-23021601",
        repo_root=REPO_ROOT,
    )
    assert mirror.hardware_ids == ("MM3v2_X3",)
    assert mirror.software_ids == ("MM315", "MM315_OOW")
    assert mirror.app_size_bytes == 1_069_728
    assert mirror.provenance_state == MIRROR_PROVENANCE_STATE


def test_default_strict_api_target_still_admits_the_a15xi_profile() -> None:
    analysis = analyze_avalon_industrial_package(repo_root=REPO_ROOT)

    assert analysis.evidence_target == (
        "held-avalon-industrial-a15xi-aup-24090201"
    )
    assert analysis.state == VERIFIED_STATE
    assert analysis.archive_product_label == "A15xI liquid-cooled"
    assert analysis.firmware_version == "24090201_25462b2_03d0d8f"
    assert analysis.zip_member.sha256 == (
        "f48d42c6c8942041735a209e585f6ad85d59c37ba480882ab1f521fcdec7ff75"
    )
