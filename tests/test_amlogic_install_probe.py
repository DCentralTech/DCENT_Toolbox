"""Offline tests for exact Amlogic PCB identity and install routing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dcent_toolbox.core.amlogic_install_probe import (
    AM3_ROOTFS_GEOMETRY,
    AmlogicInstallEvidence,
    DecisionStatus,
    InstallRouteId,
    LockEpoch,
    classify_lock_epoch,
    probe_amlogic_install,
)
from dcent_toolbox.core.amlogic_package_evidence import assess_amlogic_package_model


FIXTURE = Path(__file__).parent / "fixtures" / "amlogic_install_probe" / "cases.json"


def _cases():
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", _cases(), ids=lambda case: case["id"])
def test_offline_evidence_cases_fail_closed(case):
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(case["evidence"]))

    assert decision.status.value == case["expected_status"]
    assert decision.device_contact == "none"
    assert decision.destructive_execution is False

    if case["expected_status"] == "experimental":
        assert decision.admitted
        assert decision.route is not None
        assert decision.route.route_id.value == case["expected_route"]
        assert decision.route.maturity == "experimental"
        assert decision.route.destructive_after_authorization is True
        assert not decision.blockers
    else:
        assert not decision.admitted
        assert decision.route is None
        assert case["blocker_contains"] in " ".join(decision.blockers)


def test_unknown_identity_never_falls_back_to_model_guess():
    decision = probe_amlogic_install(
        AmlogicInstallEvidence.from_mapping(
            {
                "model_observations": ["S21"],
                "soc_observations": ["A113D"],
                "source_firmware_observations": ["stock"],
                "stock_firmware_dates": ["2024-07-01"],
                "dcent_package_target_observations": ["am3-s21"],
            }
        )
    )

    assert decision.status is DecisionStatus.REFUSED
    assert decision.identity is None
    assert "one exact control-board PCB observation" in decision.required_evidence


def test_recovery_image_model_mismatch_refuses_before_media_route():
    case = _cases()[1]["evidence"].copy()
    case["recovery_model_observations"] = ["S19 XP"]
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(case))

    assert decision.status is DecisionStatus.REFUSED
    assert decision.route is None
    assert "recovery-media/model conflict" in " ".join(decision.blockers)


def test_package_target_mismatch_refuses_even_with_root_shell():
    case = _cases()[0]["evidence"].copy()
    case["dcent_package_target_observations"] = ["am3-s21pro"]
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(case))

    assert decision.status is DecisionStatus.REFUSED
    assert "DCENT package/model conflict" in " ".join(decision.blockers)


def test_realistic_verbose_pcb_soc_and_firmware_labels_normalize_without_guessing():
    case = _cases()[0]["evidence"].copy()
    case["pcb_observations"] = ["C81 V1.0", "Ctrl_C81"]
    case["soc_observations"] = ["Amlogic AXG (A113D)"]
    case["source_firmware_observations"] = ["VNish 1.2.7"]
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(case))

    assert decision.admitted
    assert decision.identity is not None
    assert decision.identity.pcb == "C81"


def test_stock_late_epoch_does_not_invent_usb_handler():
    case = _cases()[2]["evidence"].copy()
    case["stock_firmware_dates"] = ["2025-10-09"]
    case["usb_world_mode_handler_observations"] = ["unknown"]
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(case))

    assert decision.status is DecisionStatus.REFUSED
    assert decision.identity is not None
    assert decision.identity.lock_epoch is LockEpoch.USB_BLOCKED
    assert decision.route is None
    assert "positive USB world-mode handler evidence" in " ".join(decision.required_evidence)


def test_date_boundaries_are_inclusive_and_explicit():
    from datetime import date

    assert classify_lock_epoch(date(2024, 2, 29)) is LockEpoch.PRE_LOCK
    assert classify_lock_epoch(date(2024, 3, 1)) is LockEpoch.USB_WINDOW
    assert classify_lock_epoch(date(2025, 8, 31)) is LockEpoch.USB_WINDOW
    assert classify_lock_epoch(date(2025, 9, 1)) is LockEpoch.USB_BLOCKED


def test_serialized_plan_carries_no_commands_or_live_execution_fields():
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(_cases()[0]["evidence"]))
    payload = decision.to_dict()
    rendered = json.dumps(payload).lower()

    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False
    assert "argv" not in rendered
    assert "command" not in rendered
    assert payload["route"]["route_id"] == InstallRouteId.SSH_ROOTFS_WINDOW.value


def test_missing_s21plus_target_reports_exact_topology_without_runtime_selection() -> None:
    case = next(item for item in _cases() if item["id"] == "s21plus_missing_dcent_target_refused")
    decision = probe_amlogic_install(AmlogicInstallEvidence.from_mapping(case["evidence"]))
    assessment = assess_amlogic_package_model("S21+")

    joined = " ".join(decision.blockers)
    assert "no implemented DCENT_OS Amlogic Buildroot package target" in joined
    assert any(
        claim.dimension == "asic_topology"
        and claim.value == "BM1370; 55 chips per hashboard; 11 domains with 5 chips per domain"
        for claim in assessment.claims
    )
    assert assessment.package_target is None
    assert "PIC/voltage-controller path is unresolved" in joined
    assert "BM1368 vs BM1370" not in joined
    assert decision.device_contact == "none"
    assert decision.destructive_execution is False


def test_s19xp_exact_identity_still_refuses_rootfs_window() -> None:
    decision = probe_amlogic_install(
        AmlogicInstallEvidence.from_mapping(
            {
                "model_observations": ["Antminer S19 XP"],
                "pcb_observations": ["C83"],
                "soc_observations": ["A113D"],
                "source_firmware_observations": ["VNish 1.2.6"],
                "lock_epoch_observations": ["usb_window"],
                "dcent_package_target_observations": ["am3-s19xp"],
                "vendor_package_target_observations": ["AMLCtrl_BHB56XXX"],
                "storage_observations": [
                    {
                        "mtd_device": "/dev/mtd5",
                        "rootfs_offset": "0x05100000",
                        "rootfs_window": "0x02800000",
                        "erase_size": 131072,
                        "erase_count": 320,
                        "recovery_flag_offset": "0x04D00000",
                    }
                ],
                "root_shell_observations": ["available"],
                "rootfs_window_observations": ["available"],
            }
        )
    )

    assert decision.admitted is False
    assert decision.identity is not None
    assert decision.identity.model == "s19xp"
    assert decision.identity.pcb == "C83"
    assert decision.identity.dcent_package_target == "am3-s19xp"
    assert decision.route is None
    assert "persistent installation is policy-denied" in " ".join(decision.blockers)


def test_s19jproplus_exact_identity_admits_only_observed_ssh_rootfs_window() -> None:
    decision = probe_amlogic_install(
        AmlogicInstallEvidence.from_mapping(
            {
                "model_observations": ["Antminer S19j Pro+"],
                "pcb_observations": ["C76"],
                "soc_observations": ["Amlogic AXG (A113D)"],
                "source_firmware_observations": ["VNish 1.2.6"],
                "lock_epoch_observations": ["usb_window"],
                "dcent_package_target_observations": ["am3-s19jproplus"],
                "vendor_package_target_observations": ["AMLCtrl_BHB42XXX"],
                "storage_observations": [AM3_ROOTFS_GEOMETRY.to_dict()],
                "root_shell_observations": ["available"],
                "rootfs_window_observations": ["available"],
            }
        )
    )

    assert decision.admitted is True
    assert decision.identity is not None
    assert decision.identity.model == "s19jproplus"
    assert decision.identity.pcb == "C76"
    assert decision.identity.dcent_package_target == "am3-s19jproplus"
    assert decision.route is not None
    assert decision.route.route_id is InstallRouteId.SSH_ROOTFS_WINDOW
    assert decision.device_contact == "none"
    assert decision.destructive_execution is False


def test_t21_never_inherits_s21_rootfs_geometry_or_writer() -> None:
    decision = probe_amlogic_install(
        AmlogicInstallEvidence.from_mapping(
            {
                "model_observations": ["Antminer T21"],
                "pcb_observations": ["C83"],
                "soc_observations": ["A113D"],
                "source_firmware_observations": ["stock"],
                "stock_firmware_dates": ["2025-11-13"],
                "lock_epoch_observations": ["usb_blocked"],
                "dcent_package_target_observations": ["am3-t21"],
                "vendor_package_target_observations": ["AMLCtrl_BHB6870X"],
                # Supplying the sibling S21 geometry must never convert it into
                # T21 evidence or admit the shared writer.
                "storage_observations": [AM3_ROOTFS_GEOMETRY.to_dict()],
                "root_shell_observations": ["available"],
                "rootfs_window_observations": ["available"],
            }
        )
    )

    assert decision.status is DecisionStatus.REFUSED
    assert decision.admitted is False
    assert decision.route is None
    assert decision.destructive_execution is False
    assert "t21 Amlogic persistent installation is policy-denied" in " ".join(decision.blockers)
    assert any("controller-bound" in item for item in decision.required_evidence)
    assert any("rollback" in item for item in decision.required_evidence)


def test_vr05_s19jpro_a_normalizes_to_its_own_profile():
    # VR-05 (round-5, 2026-11-05): the held VNish jpro-a fw-info strings
    # ("Antminer S19j Pro A" / "s19jpro-a") must resolve to the s19jproa
    # profile and its am3-s19jproa package target — never the plain-jpro
    # profile or a silent amlogic-s19j fallback.
    from dcent_toolbox.core.amlogic_install_probe import (
        MODEL_PROFILES,
        normalize_amlogic_model,
    )

    for raw in ("s19jpro-a", "s19jproa", "Antminer S19j Pro A", "antminer s19j pro a"):
        assert normalize_amlogic_model(raw) == "s19jproa", raw
    profile = MODEL_PROFILES["s19jproa"]
    assert profile.model_id == "s19jproa"
    assert profile.dcent_package_target == "am3-s19jproa"
    # The plain jpro profile must NOT swallow the A revision.
    assert normalize_amlogic_model("s19jpro") == "s19jpro"
    assert normalize_amlogic_model("Antminer S19j Pro") == "s19jpro"
