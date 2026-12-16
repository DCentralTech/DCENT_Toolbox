"""Public Antminer spellings must not create controller-evidence conflicts."""
from __future__ import annotations

import argparse
import json

import pytest

from dcent_toolbox.core.controlboard_install_selector import select_controlboard_install_route
from dcent_toolbox.cli.commands import controlboard_route

# Existing exact readiness rows, not newly admitted models/controllers.
CASES = (
    ("S9", "am1", "AM1 / XC7Z010", "XC7Z010", "am1-s9"),
    ("S19j Pro", "am3-bb", "AM335x BeagleBone BB", "AM335x", "am3-bb-s19jpro"),
    ("S19j Pro", "am2", "Ctrl_C71", "XC7Z020", "am2-xil-s19jpro"),
    ("S19k Pro", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s19k"),
    ("S19 XP", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s19xp"),
    ("S19j XP", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s19jxp"),
    ("S19j Pro+", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s19jproplus"),
    ("S21", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s21"),
    ("S21 Pro", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s21pro"),
    ("S21 XP", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s21xp"),
)


def observations(case, names):
    _, family, controller, soc, target = case
    return {
        "schema_version": 1,
        "miner_model_observations": list(names),
        "board_family_observations": [family],
        "board_target_observations": [target],
        "controller_observations": [controller],
        "soc_observations": [soc],
        "pcb_observations": [],
        "source_firmware_observations": ["stock"],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": ["operator:independent-model-controller-console"],
    }


def public_alias(model, style):
    if style == "dash":
        return " ANTMINER-" + model.replace(" ", "-") + " "
    if style == "underscore":
        return "antminer_" + model.lower().replace(" ", "_")
    return "Antminer" + model.replace(" ", "")


@pytest.mark.parametrize("case", CASES)
@pytest.mark.parametrize("style", ("dash", "underscore", "joined"))
def test_public_aliases_choose_exact_same_existing_route_and_proof(case, style):
    model = case[0]
    expected = select_controlboard_install_route(observations(case, ["Antminer " + model]))
    assert expected.selected, expected.blockers
    actual = select_controlboard_install_route(observations(case, [public_alias(model, style)]))
    assert actual.selected, actual.blockers
    assert actual.to_dict() == expected.to_dict()
    payload = actual.to_dict()
    for field in (
        "selector_authorizes_execution", "selector_host_file_materialization_authorized",
        "selector_device_contact_authorized", "selector_network_contact_authorized",
        "selector_block_device_write_authorized", "selector_payload_substitution_authorized",
        "selector_persistent_install_authorized", "destructive_execution",
    ):
        assert payload[field] is False
    assert payload["device_contact"] == "none"


@pytest.mark.parametrize("case", CASES)
def test_equivalent_model_observations_do_not_false_conflict(case):
    model = case[0]
    canonical = "Antminer " + model
    expected = select_controlboard_install_route(observations(case, [canonical]))
    assert expected.selected
    actual = select_controlboard_install_route(observations(
        case, [canonical] + [public_alias(model, style) for style in ("dash", "underscore", "joined")]
    ))
    assert actual.selected, actual.blockers
    assert actual.to_dict() == expected.to_dict()


@pytest.mark.parametrize("model", ("ANTMINER-S19J-PRO", "antminer_s19j_pro"))
def test_real_cli_fingerprint_consumer_accepts_public_alias(tmp_path, capsys, model):
    fingerprint = tmp_path / "fingerprint.json"
    fingerprint.write_text(json.dumps({"results": [{
        "ip": "192.0.2.10", "success": True,
        "fingerprint_state": "target_observed_identified",
        "proof_scope": "target_observed_identified",
        "board_type": "bbb", "board_variant": "BB18", "soc": "AM335x",
        "miner_model": model,
    }]}), encoding="utf-8")
    parser = argparse.ArgumentParser()
    controlboard_route.register(parser.add_subparsers(required=True))
    args = parser.parse_args([
        "controlboard-route", "--fingerprint-json", str(fingerprint), "--source-firmware", "stock",
        "--hashboard", "BHB42621",
    ])
    args.output_format = "json"  # ordinary global CLI output selection
    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["selected"] is True
    assert result["identity"]["board_target"] == "am3-bb-s19jpro-pic"
    assert result["selector_authorizes_execution"] is False
    assert result["selector_persistent_install_authorized"] is False
    assert result["device_contact"] == "none"


@pytest.mark.parametrize("name,target", (
    ("ANTMINER-S21+", "am3-s21"),
    ("antminer_s21_xp", "am3-s21pro"),
    ("AntminerS19XP+", "am3-s19xp"),
    ("ANTMINER-S19J-PRO+", "am3-s19jpro-aml"),
    ("antminer_s19j_pro", "am3-s19jproplus"),
    ("ANTMINER-S23", "am3-s21"),
    ("AntminerT23", "am3-s21"),
    ("OtherMiner-S21", "am3-s21"),
    ("AntminerAntminerS21", "am3-s21"),
))
def test_distinct_models_unknown_suffixes_and_other_vendors_cannot_borrow_target(name, target):
    case = ("unused", "amlogic", "AMLCtrl / A113D", "A113D", target)
    result = select_controlboard_install_route(observations(case, [name]))
    assert not result.selected
    assert result.install_route_available is False
    assert result.to_dict()["selector_authorizes_execution"] is False


@pytest.mark.parametrize("fault", ("missing_family", "wrong_soc", "different_model"))
def test_name_equivalence_does_not_repair_conflicting_controller_evidence(fault):
    case = ("S21", "amlogic", "AMLCtrl / A113D", "A113D", "am3-s21")
    raw = observations(case, ["Antminer S21", "ANTMINER-S21"])
    if fault == "missing_family":
        raw["board_family_observations"] = []
    elif fault == "wrong_soc":
        raw["soc_observations"] = ["XC7Z020"]
    else:
        raw["miner_model_observations"].append("Antminer-S21-Pro")
    result = select_controlboard_install_route(raw)
    assert not result.selected
    assert result.to_dict()["selector_authorizes_execution"] is False
    required_error = {
        "missing_family": "board_family_observations must contain",
        "wrong_soc": "SoC is incompatible",
        "different_model": "conflicting observations",
    }[fault]
    assert any(required_error in error for error in result.blockers), result.blockers
