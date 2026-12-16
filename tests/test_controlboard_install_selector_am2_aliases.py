"""Opt-in ordinary-data boundary cases; only Root may execute qualification.

Use real selector/readiness/install-fact Source. No network, writer, target,
installer or normalizer stub computes the expected exact identity.
"""
from __future__ import annotations

import pytest

from dcent_toolbox.core.controlboard_install_selector import (
    select_controlboard_install_route,
)


ORACLE = {'actual_tests_executed': False,
 'device_contact': 'none',
 'execution_flags_false': ['selector_authorizes_execution',
                           'selector_host_file_materialization_authorized',
                           'selector_device_contact_authorized',
                           'selector_network_contact_authorized',
                           'selector_block_device_write_authorized',
                           'selector_payload_substitution_authorized',
                           'selector_persistent_install_authorized',
                           'destructive_execution'],
 'observed_controller': 'Ctrl_C55 / XC7Z020',
 'observed_family': 'am2',
 'observed_soc': 'XC7Z020',
 'oracle_basis': 'Literal same-board identities independently present in '
                 'installer._canonical_board_target and '
                 'am2_xil_first_install._TARGET_ALIASES; expected values are not computed by '
                 'a Subject normalizer.',
 'proposal_only': True,
 'same_board_pairs': [{'alias': 'am2-s19pro-zynq',
                       'canonical': 'am2-s19pro',
                       'model': 'Antminer S19 Pro',
                       'sibling': 'am2-s19jpro-zynq',
                       'wrong_model': 'Antminer S19j Pro'},
                      {'alias': 'am2-s19jpro',
                       'canonical': 'am2-s19jpro-zynq',
                       'model': 'Antminer S19j Pro',
                       'sibling': 'am2-s19pro',
                       'wrong_model': 'Antminer S19 Pro'}],
 'schema': 'SOURCE-AM2-controller-route-two-exact-alias-boundary-oracle/v1',
 'source_firmware': 'braiinsos'}
PAIRS = tuple(ORACLE["same_board_pairs"])


def observations(case, targets):
    return {
        "schema_version": 1,
        "miner_model_observations": [case["model"]],
        "board_family_observations": [ORACLE["observed_family"]],
        "controller_observations": [ORACLE["observed_controller"]],
        "soc_observations": [ORACLE["observed_soc"]],
        "board_target_observations": list(targets),
        "source_firmware_observations": [ORACLE["source_firmware"]],
        "pcb_observations": [],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": ["AUTHORED:independent-model-controller-and-target"],
    }


def no_authority(result):
    value = result.to_dict()
    for field in ORACLE["execution_flags_false"]:
        assert value[field] is False, field
    assert value["device_contact"] == "none"
    return value


@pytest.mark.parametrize("case", PAIRS, ids=[p["canonical"] for p in PAIRS])
def test_canonical_targets_are_unchanged_controls(case):
    result = select_controlboard_install_route(observations(case, [case["canonical"]]))
    assert result.selected is True
    assert result.board_target == case["canonical"]
    assert result.board_family == "am2"
    assert result.candidate_commands
    no_authority(result)


@pytest.mark.parametrize("case", PAIRS, ids=[p["alias"] for p in PAIRS])
def test_established_alias_reaches_the_exact_existing_guidance(case):
    result = select_controlboard_install_route(observations(case, [case["alias"]]))
    assert result.selected is True
    assert result.board_target == case["canonical"]
    canonical = select_controlboard_install_route(observations(case, [case["canonical"]]))
    assert no_authority(result) == no_authority(canonical)


@pytest.mark.parametrize("case", PAIRS, ids=[p["alias"] for p in PAIRS])
def test_two_same_identity_observations_do_not_become_a_conflict(case):
    result = select_controlboard_install_route(
        observations(case, [case["canonical"], case["alias"]])
    )
    assert result.selected is True
    assert result.board_target == case["canonical"]
    canonical = select_controlboard_install_route(observations(case, [case["canonical"]]))
    assert no_authority(result) == no_authority(canonical)


@pytest.mark.parametrize("case", PAIRS, ids=[p["alias"] for p in PAIRS])
@pytest.mark.parametrize("defect", ["model", "family", "missing-controller"])
def test_alias_never_waives_independent_identity_evidence(case, defect):
    value = observations(case, [case["alias"]])
    if defect == "model":
        value["miner_model_observations"] = [case["wrong_model"]]
    elif defect == "family":
        value["board_family_observations"] = ["am3-bb"]
    else:
        value["controller_observations"] = []
    result = select_controlboard_install_route(value)
    assert result.selected is False
    assert result.status == "refused"
    assert result.blockers
    no_authority(result)


@pytest.mark.parametrize("case", PAIRS, ids=[p["alias"] for p in PAIRS])
def test_distinct_sibling_observations_stay_conflicting(case):
    result = select_controlboard_install_route(
        observations(case, [case["alias"], case["sibling"]])
    )
    assert result.selected is False
    assert result.status == "refused"
    assert any("conflicting observations" in text for text in result.blockers)
    no_authority(result)


@pytest.mark.parametrize("case", PAIRS, ids=[p["alias"] for p in PAIRS])
def test_unknown_suffix_never_inherits_the_known_alias(case):
    result = select_controlboard_install_route(
        observations(case, [case["alias"] + "-future"])
    )
    assert result.selected is False
    assert result.status == "refused"
    assert any("not registered" in text for text in result.blockers)
    no_authority(result)
