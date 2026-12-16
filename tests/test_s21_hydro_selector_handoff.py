"""Offline identity handoff controls; no recovery builder or target contact."""

from __future__ import annotations

import argparse
import json

from dcent_toolbox.cli.commands import controlboard_route
from dcent_toolbox.core.controlboard_install_selector import select_controlboard_install_route
from dcent_toolbox.core.preflight import MinerState, detect_board_family, detect_board_target


def _observations(*, model="Antminer S21 Hydro", target="am2-s21-hydro"):
    return {
        "schema_version": 1,
        "miner_model_observations": [model],
        "board_family_observations": ["am2"],
        "board_target_observations": [target] if target else [],
        "controller_observations": ["Xilinx XC7Z007S"],
        "soc_observations": ["XC7Z007S"],
        "pcb_observations": [],
        "source_firmware_observations": ["stock"],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": ["authored:independent-controller-and-model-observations"],
    }


def _assert_recovery_guidance(payload):
    assert payload["selected"] is True
    assert payload["identity"]["board_target"] == "s21-hydro-xil"
    assert payload["identity"]["board_family"] == "am2"
    assert payload["route_kind"] == "vendor-recovery-media"
    assert payload["selection_scope"] == "recovery_only"
    assert payload["recommended_command"] == "dcent recovery xilinx am2-xil-s21-hydro --json"
    assert payload["install_route_available"] is False
    assert payload["install_route_selected"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False
    assert all(
        payload[field] is False
        for field in (
            "selector_authorizes_execution",
            "selector_host_file_materialization_authorized",
            "selector_device_contact_authorized",
            "selector_network_contact_authorized",
            "selector_block_device_write_authorized",
            "selector_payload_substitution_authorized",
            "selector_persistent_install_authorized",
        )
    )


def test_observed_detector_target_can_be_carried_into_selector():
    state = MinerState(
        arch="armv7l", model="Antminer S21 Hydro", soc="Xilinx Zynq 7007S", uio_count=12,
    )
    family = detect_board_family(state)
    target = detect_board_target(state)
    assert (family, target) == ("am2", "am2-s21-hydro")
    observed = _observations(model=state.model, target=target)
    observed["board_family_observations"] = [family]
    _assert_recovery_guidance(select_controlboard_install_route(observed).to_dict())


def test_real_cli_evidence_json_accepts_carried_detector_target(tmp_path, capsys):
    path = tmp_path / "observations.json"
    path.write_text(json.dumps(_observations()), encoding="utf-8")
    rc = controlboard_route.run(argparse.Namespace(
        template=False, list_targets=False, evidence=str(path),
        fingerprint_json=None, output_format="json",
    ))
    assert rc == 0
    _assert_recovery_guidance(json.loads(capsys.readouterr().out))


def test_real_fingerprint_cli_accepts_target_with_independent_family(tmp_path, capsys):
    path = tmp_path / "fingerprint.json"
    path.write_text(json.dumps({"results": [{
        "success": True,
        "fingerprint_state": "target_observed_identified",
        "proof_scope": "target_observed_identified",
        "board_type": "zynq",
        "board_variant": "XC7Z007S",
        "soc": "XC7Z007S",
        "miner_model": "Antminer S21 Hydro",
    }]}), encoding="utf-8")
    rc = controlboard_route.run(argparse.Namespace(
        template=False, list_targets=False, evidence=None,
        fingerprint_json=str(path), board_family="am2",
        board_target="am2-s21-hydro", source_firmware="stock", output_format="json",
    ))
    assert rc == 0
    _assert_recovery_guidance(json.loads(capsys.readouterr().out))


def test_detected_target_does_not_substitute_s21_pro_identity():
    payload = select_controlboard_install_route(_observations(model="S21 Pro")).to_dict()
    assert payload["selected"] is False
    assert any("does not match registered target" in item for item in payload["blockers"])
