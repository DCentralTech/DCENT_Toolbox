# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""PLAN-C Milestone C1 — am3-aml route detection + fail-closed board-ID gate.

Pure offline tests (no hardware). They prove:
  (a) a simulated Amlogic-AXG board classifies and selects the preferred
      (vendor-SD-recovery) route;
  (b) an unknown / non-AXG board is REFUSED fail-closed (BLOCKER + raise);
  (c) the S19-XP-vs-S19K model mismatch surfaces as a BLOCKER (PLAN-C §5).
"""

from __future__ import annotations

import json

import pytest

from dcent_toolbox.core import board_catalog as bc
from dcent_toolbox.core.am3aml_install import (
    AM3AML_CONTROL_BOARD,
    AM3AML_ROUTES,
    ROUTE_OPERATOR_SSH,
    ROUTE_UBOOT_USB_SWITCH,
    ROUTE_VENDOR_SD_RECOVERY,
    Am3amlGateError,
    classify_am3aml_board,
    collect_am3aml_signals,
    enforce_backup_first,
    install_dcentos_am3aml,
    plan_am3aml_install,
    prepare_vendor_sd_recovery,
    require_supported_am3aml_board,
    select_am3aml_route,
)
from dcent_toolbox.core.miner import FirmwareType, Miner, PlatformProfile
from dcent_toolbox.core.preflight import Severity, parse_miner_state
from dcent_toolbox.simulators import default_profile


# ── catalog allow-list (board_catalog additive edit) ────────────────────────
def test_axg_allow_list_targets_all_resolve_amlogic_in_catalog():
    assert bc.AMLOGIC_AXG_CONTROL_BOARD == "BHB56xx"
    assert bc.AMLOGIC_AXG_BOARD_TARGETS  # non-empty
    for target in bc.AMLOGIC_AXG_BOARD_TARGETS:
        descriptor = bc.lookup_board(target)
        assert descriptor is not None, f"{target} not in board catalog"
        assert descriptor.board_family == "amlogic"
        assert bc.is_amlogic_axg_board_target(target) is True


def test_is_amlogic_axg_board_target_is_conservative():
    assert bc.is_amlogic_axg_board_target("amlogic-s19k") is True
    assert bc.is_amlogic_axg_board_target("AMLOGIC-S21") is True  # case-insensitive
    # non-AXG / non-amlogic / junk all fail closed
    for bad in ("am1-s9", "am2-s19jpro-zynq", "amlogic-s19j", "cv1835-s21", "", "unknown"):
        assert bc.is_amlogic_axg_board_target(bad) is False


# ── (a) simulated AXG board classifies + selects the preferred route ────────
def test_simulated_axg_board_classifies_and_selects_preferred_route():
    profile = default_profile("amlogic-s19k")  # the lab unit-class BHB56xx reference unit
    plan = plan_am3aml_install(profile)

    assert plan.identified is True
    assert plan.refused is False
    assert plan.ok_to_proceed is True
    assert plan.device_contact == "none"

    cls = plan.classification
    assert cls.supported is True
    assert cls.is_amlogic_axg is True
    assert cls.board_target == "amlogic-s19k"
    assert cls.control_board == AM3AML_CONTROL_BOARD == "BHB56xx"
    assert cls.asic == "BM1366"
    assert cls.confidence == "high"  # declared target + model token + AXG markers

    # preferred route is the vendor SD recovery (rank 1)
    assert plan.route is ROUTE_VENDOR_SD_RECOVERY
    assert plan.route.rank == 1
    assert plan.route_id == "am3aml-vendor-sd-recovery"
    assert not plan.blockers


def test_classify_axg_from_markers_and_model_without_declared_target():
    # Marker + model corroboration alone (no declared board_target) resolves the SKU.
    signals = {
        "board_family": "amlogic",
        "model": "Antminer S21 Pro",
        "markers": ["axg_s400_antminer.dtb", "BHB56xx", "Platform:0x0811", "/dev/nand_env"],
    }
    cls = classify_am3aml_board(signals)
    assert cls.supported is True
    assert cls.board_target == "amlogic-s21pro"
    assert cls.asic == "BM1370"  # S21 Pro is BM1370, never BM1368
    assert cls.control_board == "BHB56xx"
    assert cls.confidence == "high"


def test_s19jxp_classifies_to_its_own_operator_target_not_s19xp():
    signals = {
        "board_family": "amlogic",
        "model": "Antminer S19j XP",
        "markers": ["axg_s400_antminer.dtb", "BHB56xx", "Platform:0x0811", "/dev/nand_env"],
    }
    cls = classify_am3aml_board(signals)
    assert cls.supported is True
    assert cls.board_target == "amlogic-s19jxp"
    assert cls.board_target != "amlogic-s19xp"


def test_signals_collected_from_amlogic_simulator_profile_carry_axg_markers():
    signals = collect_am3aml_signals(default_profile("amlogic-s19k"))
    assert signals.source_kind == "device_profile"
    assert signals.board_family == "amlogic"
    assert signals.control_board == "BHB56xx"
    assert signals.dtb == "axg_s400_antminer.dtb"
    assert signals.platform_hex == "0x0811"


# ── (b) unknown / non-AXG board is REFUSED (fail-closed) ────────────────────
def test_unknown_non_amlogic_board_is_refused_fail_closed():
    plan = plan_am3aml_install(default_profile("am1-s9"))

    assert plan.identified is False
    assert plan.refused is True
    assert plan.route is None
    assert plan.ok_to_proceed is False
    assert plan.classification.supported is False

    labels = {b.label for b in plan.blockers}
    assert "am3aml-board-id-refused" in labels
    assert all(b.severity is Severity.BLOCKER for b in plan.blockers)

    # the gate RAISES rather than soft-passing
    with pytest.raises(Am3amlGateError):
        plan.raise_for_gate()
    with pytest.raises(Am3amlGateError):
        require_supported_am3aml_board(default_profile("am1-s9"))


def test_non_amlogic_zynq_s19jpro_is_refused():
    signals = {
        "board_family": "am2",
        "board_target": "am2-s19jpro-zynq",
        "model": "Antminer S19j Pro",
        "soc": "zynq",
    }
    plan = plan_am3aml_install(signals)
    assert plan.refused is True
    assert plan.classification.is_amlogic_axg is False


def test_amlogic_but_unsupported_sku_is_refused():
    # An amlogic board that is NOT a BHB56xx AXG SKU (and carries no AXG marker)
    # must still be refused — being "amlogic" is necessary but not sufficient.
    signals = {"board_family": "amlogic", "model": "Antminer S19j Pro"}
    plan = plan_am3aml_install(signals)
    assert plan.identified is False
    assert plan.refused is True
    assert plan.classification.supported is False


def test_empty_and_none_sources_are_refused():
    for source in ({}, None, "", "no idea what this is"):
        plan = plan_am3aml_install(source)
        assert plan.refused is True
        assert plan.route is None


# ── (c) S19-XP-vs-S19K model-mismatch surfaces as a BLOCKER (PLAN-C §5) ──────
def test_model_mismatch_s19xp_image_on_s19k_board_blocks():
    profile = default_profile("amlogic-s19k")
    plan = plan_am3aml_install(profile, requested_image_model="Antminer S19 XP")

    # the board IS correctly identified — it's the *image* that is wrong
    assert plan.identified is True
    assert plan.classification.board_target == "amlogic-s19k"

    labels = {b.label for b in plan.blockers}
    assert "am3aml-model-mismatch" in labels
    mismatch = next(b for b in plan.blockers if b.label == "am3aml-model-mismatch")
    assert mismatch.severity is Severity.BLOCKER
    assert "amlogic-s19xp" in mismatch.detail

    # a blocking mismatch must stop the install (fail-closed)
    assert plan.ok_to_proceed is False
    with pytest.raises(Am3amlGateError):
        plan.raise_for_gate()


def test_model_match_is_info_not_blocker():
    profile = default_profile("amlogic-s19k")
    plan = plan_am3aml_install(profile, requested_image_model="S19K Pro")
    assert plan.ok_to_proceed is True
    assert not plan.blockers
    assert any(c.label == "am3aml-model-match" for c in plan.info)


def test_unresolved_requested_image_model_warns_not_blocks():
    profile = default_profile("amlogic-s19k")
    plan = plan_am3aml_install(profile, requested_image_model="mystery-blob-v9")
    assert plan.ok_to_proceed is True  # warning does not block
    assert any(w.label == "am3aml-image-model-unresolved" for w in plan.warnings)
    assert all(w.severity is Severity.WARNING for w in plan.warnings)


# ── route table + selection ─────────────────────────────────────────────────
def test_routes_are_ranked_and_vendor_sd_is_preferred():
    assert AM3AML_ROUTES[0] is ROUTE_VENDOR_SD_RECOVERY
    ranks = [r.rank for r in AM3AML_ROUTES]
    assert ranks == sorted(ranks)
    assert ROUTE_VENDOR_SD_RECOVERY.rank == 1
    assert min(AM3AML_ROUTES, key=lambda r: r.rank) is ROUTE_VENDOR_SD_RECOVERY


def test_route_selection_is_data_driven():
    assert select_am3aml_route() is ROUTE_VENDOR_SD_RECOVERY
    assert select_am3aml_route(operator_has_ssh=True) is ROUTE_OPERATOR_SSH
    assert select_am3aml_route(uboot_usb_switch_available=True) is ROUTE_UBOOT_USB_SWITCH
    # operator SSH takes precedence over the U-Boot fallback
    assert (
        select_am3aml_route(operator_has_ssh=True, uboot_usb_switch_available=True)
        is ROUTE_OPERATOR_SSH
    )


def test_operator_ssh_route_selected_for_serviceable_unit():
    plan = plan_am3aml_install(default_profile("amlogic-s21"), operator_has_ssh=True)
    assert plan.identified is True
    assert plan.route is ROUTE_OPERATOR_SSH
    assert plan.route.rank == 2


# ── signal collection across source shapes ──────────────────────────────────
def test_classify_from_detector_miner_object():
    miner = Miner(ip="203.0.113.78", firmware=FirmwareType.STOCK_BITMAIN)
    miner.model = "Antminer S21"
    miner.platform = PlatformProfile(
        board_family="amlogic",
        board_target="amlogic-s21",
        evidence=["ssh:soc=amlogic", "amlogic-axg:bhb56xx"],
        capabilities=["detect", "am3aml-route-detect"],
    )
    cls = classify_am3aml_board(miner)
    assert cls.supported is True
    assert cls.board_target == "amlogic-s21"
    assert cls.control_board == "BHB56xx"


def test_classify_from_preflight_miner_state():
    gather = "\n".join(
        [
            "SOC=amlogic",
            "ARCH=aarch64",
            "MODEL=Antminer S19K Pro",
            "HWID=amlogic-s19k",
            "GATHER_DONE",
        ]
    )
    state = parse_miner_state(gather)
    cls = classify_am3aml_board(state)
    assert cls.signals.source_kind == "miner_state"
    assert cls.supported is True
    assert cls.board_target == "amlogic-s19k"


# ── serialization + later-milestone stubs ───────────────────────────────────
def test_plan_to_dict_is_json_serializable():
    plan = plan_am3aml_install(default_profile("amlogic-s19k"))
    blob = json.dumps(plan.to_dict())
    reloaded = json.loads(blob)
    assert reloaded["identified"] is True
    assert reloaded["milestone"] == "C1"
    assert reloaded["route"]["route_id"] == "am3aml-vendor-sd-recovery"
    assert reloaded["classification"]["board_target"] == "amlogic-s19k"


def test_require_supported_returns_plan_on_supported_board():
    plan = require_supported_am3aml_board(default_profile("amlogic-s21xp"))
    assert plan.identified is True
    assert plan.classification.board_target == "amlogic-s21xp"


@pytest.mark.parametrize(
    "stub", [enforce_backup_first, install_dcentos_am3aml]
)
def test_later_milestone_stubs_refuse_to_run(stub):
    # C1 performs NO install/flash/write — later milestones are clearly stubbed.
    with pytest.raises(NotImplementedError):
        stub("203.0.113.78")


def test_vendor_sd_preparation_is_a_local_analyzer_not_a_live_stub():
    with pytest.raises((ValueError, OSError)):
        prepare_vendor_sd_recovery("203.0.113.78")
