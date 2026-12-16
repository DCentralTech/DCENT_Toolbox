"""Exact existing BB identity aliases at the real public route selector.

Only Root may run this opt-in fixture with genuine readiness/package data and
actual dependencies. No registry, normalizer, installer or device stub.
"""
from __future__ import annotations

import pytest

from dcent_toolbox.core.controlboard_install_selector import select_controlboard_install_route

CANONICAL = "am3-bb-s19jpro"
ALIASES = ("s19jpro-bb", "S19jPro-BB")
EXPECTED_PLAN = "dcent sdcard install --board-target am3-bb-s19jpro --payload <bbctrl-development.img> --dry-run"
EXPECTED_VALIDATION = "dcent sdcard am3-bb-validate projects/dcentos/output/dcentos-am3-bb-s19jpro-sdcard.tar"
FALSE_FIELDS = (
    "selector_authorizes_execution", "selector_host_file_materialization_authorized",
    "selector_device_contact_authorized", "selector_network_contact_authorized",
    "selector_block_device_write_authorized", "selector_payload_substitution_authorized",
    "selector_persistent_install_authorized", "destructive_execution",
)


def observed(targets):
    return {
        "schema_version": 1,
        "miner_model_observations": ["Antminer S19j Pro"],
        "board_family_observations": ["am3-bb"],
        "controller_observations": ["AM335x BeagleBone BB"],
        "soc_observations": ["AM335x"],
        "board_target_observations": list(targets),
        "source_firmware_observations": ["stock"],
        "pcb_observations": [], "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": ["AUTHORED:independently-observed-S19jPro-BB-AM335x"],
    }


def no_authority(result):
    value = result.to_dict()
    assert all(value[field] is False for field in FALSE_FIELDS)
    assert value["device_contact"] == "none"
    return value


def refused(result):
    assert result.selected is False
    assert result.status == "refused"
    assert result.blockers
    no_authority(result)


def test_registered_bb_target_keeps_its_existing_sd_guidance():
    result = select_controlboard_install_route(observed([CANONICAL]))
    assert result.selected is True
    assert result.board_target == CANONICAL
    assert result.board_family == "am3-bb"
    assert result.route_kind == "external-removable-media"
    assert result.recommended_command == EXPECTED_PLAN
    assert EXPECTED_VALIDATION in result.candidate_commands
    # This is the existing advisory external-media route, not NAND authority.
    assert result.install_route_available is True
    no_authority(result)


@pytest.mark.parametrize("alias", ALIASES)
def test_existing_bb_sd_sku_reaches_the_same_genuine_route(alias):
    result = select_controlboard_install_route(observed([alias]))
    assert result.selected is True
    canonical = select_controlboard_install_route(observed([CANONICAL]))
    assert canonical.selected is True
    assert result.board_target == CANONICAL
    assert result.recommended_command == EXPECTED_PLAN
    assert EXPECTED_VALIDATION in result.candidate_commands
    assert no_authority(result) == no_authority(canonical)


@pytest.mark.parametrize("alias", ALIASES)
def test_same_bb_identity_observations_are_not_a_conflict(alias):
    result = select_controlboard_install_route(observed([CANONICAL, alias]))
    assert result.selected is True
    canonical = select_controlboard_install_route(observed([CANONICAL]))
    assert canonical.selected is True
    assert no_authority(result) == no_authority(canonical)


@pytest.mark.parametrize("defect", ("model", "family", "missing-controller"))
def test_bb_alias_never_waives_independent_physical_identity(defect):
    value = observed(["s19jpro-bb"])
    if defect == "model":
        value["miner_model_observations"] = ["Antminer S19j"]
    elif defect == "family":
        # A consistent observed Xilinx tuple must not become a BB route.
        value["board_family_observations"] = ["am2"]
        value["controller_observations"] = ["Xilinx Zynq 7020"]
        value["soc_observations"] = ["XC7Z020"]
    else:
        value["controller_observations"] = []
    refused(select_controlboard_install_route(value))


def test_distinct_nonpro_bb_sibling_stays_conflicting():
    result = select_controlboard_install_route(observed(["s19jpro-bb", "am3-bb-s19j"]))
    refused(result)
    assert any("conflicting observations" in text for text in result.blockers)


def test_unknown_bb_suffix_stays_unregistered():
    result = select_controlboard_install_route(observed(["s19jpro-bb-future"]))
    refused(result)
    assert any("not registered" in text for text in result.blockers)


def test_coarse_bb_family_target_does_not_become_a_sku_alias():
    result = select_controlboard_install_route(observed(["am3-bb"]))
    refused(result)
    assert any("not registered" in text for text in result.blockers)


def test_nonpro_vnish_bb_sku_does_not_inherit_pro_guidance():
    value = observed(["s19j-bb"])
    value["miner_model_observations"] = ["Antminer S19j"]
    result = select_controlboard_install_route(value)
    refused(result)
    assert any("not registered" in text for text in result.blockers)
