from __future__ import annotations

import pytest

from dcent_toolbox.core.controlboard_install_selector import (
    evidence_template,
    observations_from_fingerprint,
    select_controlboard_install_route,
)


def _observations(
    *,
    model: str,
    family: str,
    controller: str,
    soc: str,
    target: str = "",
    source: str = "",
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "miner_model_observations": [model],
        "board_family_observations": [family],
        "board_target_observations": [target] if target else [],
        "controller_observations": [controller],
        "soc_observations": [soc],
        "pcb_observations": [],
        "source_firmware_observations": [source] if source else [],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": ["operator:physical-label-and-console"],
    }


def test_template_requires_controller_first_observations() -> None:
    template = evidence_template()

    assert template["schema_version"] == 1
    assert template["miner_model_observations"] == []
    assert template["board_family_observations"] == []
    assert template["controller_observations"] == []
    assert template["soc_observations"] == []
    assert "Do not infer" in template["_instructions"]


@pytest.mark.parametrize(("family", "controller", "soc", "hashboard", "target", "command"), [
    ("amlogic", "AMLCtrl A113D", "A113D", "BHB42601", "amlogic-s19j",
     "dcent sdcard install --board-target am3-s19jpro-aml"),
    ("amlogic", "AMLCtrl A113D", "A113D", "BHB42603", "am3-s19jpro-nopic-bhb42603",
     "dcent sdcard s19jpro-bhb42603-aml-model verify"),
    ("amlogic", "AMLCtrl A113D", "A113D", "BHB42631", "am3-s19jpro-nopic-bhb42631",
     "dcent sdcard s19jpro-bhb42631-aml-model verify"),
    ("am3-bb", "BeagleBone C78", "AM335x", "BHB42621", "am3-bb-s19jpro-pic",
     "dcent sdcard boot-inputs inspect --board-target am3-bb-s19jpro-pic"),
    ("am3-bb", "BeagleBone C78", "AM335x", "BHB42631", "am3-bb-s19jpro-nopic",
     "dcent sdcard boot-inputs inspect --board-target am3-bb-s19jpro-nopic"),
])
def test_stock_s19j_pro_selects_exact_hashboard_path(family, controller, soc, hashboard, target, command):
    raw = _observations(model="Antminer S19j Pro", family=family, controller=controller,
                        soc=soc, source="Bitmain stock 2022")
    raw["hashboard_observations"] = [hashboard, hashboard.lower(), hashboard]

    result = select_controlboard_install_route(raw)
    assert result.selected
    assert result.board_target == target
    assert result.recommended_command.startswith(command)
    assert result.to_dict()["identity"]["hashboard"] == hashboard
    assert result.to_dict()["selector_persistent_install_authorized"] is False
    assert not result.install_route_available
    if target == "amlogic-s19j":
        assert "dcent sdcard devices --for-readback --wait-for-card 30" in result.candidate_commands
        assert result.candidate_commands[-1] == (
            "dcent sdcard verify-card native-sd.img.zip --device DEVICE --stock-evidence controller.json "
            "--stock-bmu Antminer-S19j-Pro-merge-release-20221226125147.bmu"
        )


@pytest.mark.parametrize(("hashboards", "target", "reason"), [
    (["BHB42601", "BHB42631"], "", "conflicting observations"),
    (["BHB42631"], "am3-s19jpro-aml", "instead of"),
    (["BHB4-2601"], "", "No reviewed stock"),
    (["BHB42699"], "", "No reviewed stock"),
])
def test_stock_s19j_pro_refuses_conflicting_or_unreviewed_hardware(hashboards, target, reason):
    raw = _observations(model="Antminer S19j Pro", family="amlogic", controller="AMLCtrl A113D",
                        soc="A113D", target=target, source="Bitmain stock")
    raw["hashboard_observations"] = hashboards

    result = select_controlboard_install_route(raw)
    assert not result.selected
    assert any(reason in blocker for blocker in result.blockers)
    assert not result.candidate_commands


def test_s9_selects_native_sd_entry_without_authorizing_execution() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="Antminer S9",
            family="Xilinx Zynq AM1",
            controller="AM1 / XC7Z010",
            soc="XC7Z010",
            source="stock",
        )
    )

    payload = result.to_dict()
    assert result.selected
    assert result.board_target == "am1-s9"
    assert result.route_kind == "ssh-ota-or-runtime"
    assert result.recommended_command.startswith("dcent install <miner-ip> --dry-run")
    assert any(
        command.startswith("dcent sdcard install --board-target am1-s9")
        for command in result.candidate_commands
    )
    assert payload["selector_authorizes_execution"] is False
    assert payload["selection_scope"] == "install_route_guidance"
    assert payload["install_route_selected"] is True
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_s17plus_prefers_signed_sd_and_keeps_the_held_archive_command() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="Antminer S17+",
            family="am2-xil",
            controller="Ctrl_C55",
            soc="XC7Z020",
            target="am2-s17plus",
        )
    )

    payload = result.to_dict()
    assert result.status == "route-selected"
    assert result.selected is True
    assert result.route_kind == "external-removable-media"
    assert payload["selection_scope"] == "install_route_guidance"
    assert payload["install_route_selected"] is True
    assert payload["selector_persistent_install_authorized"] is False
    assert result.recommended_command.startswith("dcent sdcard install --board-target am2-s17plus ")
    assert result.recommended_command.endswith("--dry-run")
    assert "dcent recovery xilinx-held am2-s17plus --json" in result.candidate_commands
    assert payload["selector_block_device_write_authorized"] is False
    assert not any(command.startswith("dcent install ") for command in result.candidate_commands)


def test_exact_modern_xilinx_archive_without_dcent_target_selects_vendor_recovery() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="Antminer S19 88T",
            family="am2-xil",
            controller="Ctrl_C55",
            soc="XC7Z020",
            target="am2-xil-s19-88",
            source="vnish",
        )
    )

    payload = result.to_dict()
    assert result.status == "route-selected"
    assert result.route_kind == "vendor-recovery-media"
    assert payload["selection_scope"] == "recovery_only"
    assert payload["install_route_selected"] is False
    assert payload["selector_block_device_write_authorized"] is False
    assert payload["selector_payload_substitution_authorized"] is False
    assert payload["selector_persistent_install_authorized"] is False
    assert result.recommended_command == "dcent recovery xilinx am2-xil-s19-88 --json"
    assert not any("sdcard xilinx-dcent" in command for command in result.candidate_commands)


def test_beaglebone_s19jpro_selects_exact_external_media_builder() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S19j Pro",
            family="am3-bb",
            controller="AM335x BeagleBone BB",
            soc="AM335x",
            target="am3-bb-s19jpro",
            source="stock",
        )
    )

    assert result.selected
    assert result.board_target == "am3-bb-s19jpro"
    assert result.route_kind == "external-removable-media"
    assert any("am3-bb-s19jpro" in command for command in result.candidate_commands)


def test_stock_s19j_pro_ambiguity_requests_hashboard_observations() -> None:
    result = select_controlboard_install_route(
        _observations(model="S19j Pro", family="am3-bb", controller="BeagleBone C78",
                      soc="AM335x", source="stock")
    )
    assert not result.selected
    assert any("--hashboard" in instruction for instruction in result.required_next_observations)


def test_am1_sibling_models_select_exact_host_artifact_not_s9_inheritance() -> None:
    expected = {
        "S9i": "am1-s9i",
        "S9j": "am1-s9j",
        "S9D": "am1-s9d",
        "T9+": "am1-t9plus",
    }
    for model, target in expected.items():
        result = select_controlboard_install_route(
            _observations(
                model=model,
                family="am1",
                controller="C5-class AM1",
                soc="XC7Z010",
            )
        )

        assert result.selected
        assert result.board_target == target
        assert result.recommended_command.startswith("dcent sdcard am1-artifact")
        assert result.to_dict()["selector_authorizes_execution"] is False


def test_amlogic_routes_to_exact_specialist_and_reports_remaining_tuple() -> None:
    evidence = _observations(
        model="S21 Pro",
        family="Amlogic",
        controller="CBE / Amlogic",
        soc="Amlogic AXG (A113D)",
        source="stock 2025-06",
    )
    evidence["pcb_observations"] = ["CBE"]
    evidence["storage_layout_observations"] = [
        "mtd5@0x05100000 size=0x02800000 erase=0x20000 count=320"
    ]
    evidence["boot_lock_epoch_observations"] = ["usb-window-through-2025-08"]

    result = select_controlboard_install_route(evidence)

    assert result.selected
    assert result.board_target == "amlogic-s21pro"
    assert result.route_kind == "specialist-rootfs-or-recovery-route"
    assert result.recommended_command.startswith("dcent amlogic-route --evidence")
    assert any(
        "dcent amlogic-unlock" in command for command in result.candidate_commands
    )
    assert result.required_next_observations == ()
    assert result.to_dict()["identity"]["pcb"] == "cbe"
    assert result.to_dict()["install_route_available"] is True
    assert result.to_dict()["usb_otg_recovery_available"] is True
    assert result.to_dict()["install_route_selected"] is True
    assert result.to_dict()["selector_authorizes_execution"] is False


def test_amlogic_install_route_refuses_incompatible_observed_pcb() -> None:
    evidence = _observations(
        model="S21 Pro",
        family="Amlogic",
        controller="Ctrl_C81 / Amlogic",
        soc="Amlogic AXG (A113D)",
        source="stock 2025-06",
    )
    evidence["pcb_observations"] = ["C81 V1.0"]
    evidence["storage_layout_observations"] = [
        "mtd5@0x05100000 size=0x02800000 erase=0x20000 count=320"
    ]
    evidence["boot_lock_epoch_observations"] = ["usb-window-through-2025-08"]

    result = select_controlboard_install_route(evidence)

    assert not result.selected
    assert any("observed PCB C81 is not compatible" in blocker for blocker in result.blockers)
    assert result.to_dict()["install_route_available"] is False

    assert result.to_dict()["selector_authorizes_execution"] is False


def test_amlogic_missing_exact_tuple_stays_visible_but_not_authorized() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S21",
            family="amlogic",
            controller="AMLCtrl C81",
            soc="A113D",
        )
    )

    assert result.selected
    assert result.board_target == "amlogic-s21"
    assert "exact /proc/mtd rootfs-window geometry" in result.required_next_observations
    assert "source firmware date/boot-lock epoch" in result.required_next_observations
    assert "exact observed Amlogic PCB identifier" in result.required_next_observations
    assert result.to_dict()["selector_authorizes_execution"] is False


def test_unregistered_amlogic_model_delegates_to_bounded_assessor() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S19i",
            family="amlogic",
            controller="AMLCtrl CBE",
            soc="A113D",
        )
    )

    assert not result.selected
    assert result.status == "assessment-only"
    assert result.route_kind == "evidence-assessment"
    assert result.recommended_command == (
        "dcent amlogic-route --assess-model s19i --json"
    )
    payload = result.to_dict()
    assert payload["selector_authorizes_execution"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_cv1835_routes_to_candidate_workflow_not_an_os_install() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S19j Pro",
            family="CV1835",
            controller="CV1835 Ctrl_C88",
            soc="CV1835",
            source="VNish AnthillOS 1.2.6",
        )
    )

    assert result.selected
    assert result.board_target == "cv1835-s19jpro"
    assert result.route_kind == "specialist-open-runtime-or-emmc-route"
    assert any(command.startswith("dcent cv1835-runtime prepare") for command in result.candidate_commands)
    assert "not an OS install" in result.proof_ceiling


def test_cv1835_t21_routes_to_exact_host_evidence_not_runtime_inheritance() -> None:
    evidence = _observations(
        model="T21",
        family="CV1835",
        controller="CV1835 Ctrl_CB8",
        soc="CV1835",
    )
    ambiguous = select_controlboard_install_route(evidence)
    assert not ambiguous.selected
    assert any("cv1835-t21-bhb68701-dash" in blocker for blocker in ambiguous.blockers)

    evidence["board_target_observations"] = ["cv1835-t21"]
    result = select_controlboard_install_route(evidence)
    assert result.selected
    assert result.board_target == "cv1835-t21"
    assert result.route_kind == "evidence-analysis"
    assert result.recommended_command.startswith(
        "dcent package cv1835-variant-evidence"
    )
    assert not any(
        command.startswith("dcent cv1835-runtime")
        for command in result.candidate_commands
    )
    assert result.to_dict()["selector_authorizes_execution"] is False


def test_missing_family_refuses_model_only_inference() -> None:
    evidence = _observations(
        model="S19j Pro",
        family="",
        controller="unknown",
        soc="unknown",
    )

    result = select_controlboard_install_route(evidence)

    assert not result.selected
    assert any("board_family_observations" in blocker for blocker in result.blockers)
    assert result.to_dict()["device_contact"] == "none"


def test_cross_family_soc_conflict_refuses() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S21",
            family="am2",
            controller="AM2",
            soc="A113D",
        )
    )

    assert not result.selected
    assert any("SoC is incompatible" in blocker for blocker in result.blockers)


def test_exact_target_model_mismatch_refuses() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S21 XP",
            family="amlogic",
            controller="AMLCtrl C81",
            soc="A113D",
            target="amlogic-s21pro",
        )
    )

    assert not result.selected
    assert any("does not match registered target" in blocker for blocker in result.blockers)


def test_exact_target_aliases_resolve_without_cross_model_inheritance() -> None:
    cases = (
        ("S17", "am2-xil-s17", "am2-s17"),
        ("S17 Pro", "am2-s17pro", "am2-s17p"),
        ("S19 Pro", "am2-xil-s19pro", "am2-s19pro"),
        ("S19j Pro", "am2-xil-s19jpro", "am2-s19jpro-zynq"),
        ("T17", "am2-t17", "am2-xil-t17"),
        ("T19", "am2-t19", "am2-xil-t19"),
        ("T21", "am2-xil-t21", "t21-xil"),
        ("S21 Hydro", "am2-xil-s21-hydro", "s21-hydro-xil"),
    )
    for model, alias, canonical in cases:
        result = select_controlboard_install_route(
            _observations(
                model=model,
                family="am2-xil",
                controller="Ctrl_C71",
                soc="XC7Z020",
                target=alias,
            )
        )
        assert result.selected, (model, result.blockers)
        assert result.board_target == canonical


def test_boarddesc_amlogic_target_aliases_resolve_exactly() -> None:
    cases = (
        ("S19j Pro", "am3-s19jpro-aml", "amlogic-s19j"),
        ("S19 XP", "am3-s19xp", "amlogic-s19xp"),
        ("S19j Pro+", "am3-s19jproplus", "amlogic-s19jproplus"),
        ("S19k Pro", "am3-s19k", "amlogic-s19k"),
        ("S21", "am3-s21", "amlogic-s21"),
        ("S21 Pro", "am3-s21pro", "amlogic-s21pro"),
        ("S21 XP", "am3-s21xp", "amlogic-s21xp"),
    )
    for model, alias, canonical in cases:
        result = select_controlboard_install_route(
            _observations(
                model=model,
                family="amlogic",
                controller="AMLCtrl / A113D",
                soc="A113D",
                target=alias,
                source="stock",
            )
        )
        assert result.selected, (model, result.blockers)
        assert result.board_target == canonical


def test_t21_boarddesc_alias_is_detected_but_install_route_is_denied() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="T21",
            family="amlogic",
            controller="AMLCtrl / A113D",
            soc="A113D",
            target="am3-t21",
            source="stock",
        )
    )
    assert result.selected is True
    assert result.board_target == "amlogic-t21"
    assert result.install_route_available is False
    assert all("dcent install" not in command for command in result.candidate_commands)


def test_plain_s17_vendor_recovery_and_s17_pro_signed_sd_have_distinct_routes() -> None:
    runtime = select_controlboard_install_route(
        _observations(
            model="S17",
            family="am2",
            controller="Ctrl_C55",
            soc="XC7Z020",
            source="braiinsos",
        )
    ).to_dict()
    artifact = select_controlboard_install_route(
        _observations(
            model="S17 Pro",
            family="am2",
            controller="Ctrl_C55",
            soc="XC7Z020",
            source="stock",
        )
    ).to_dict()

    assert runtime["route_kind"] == "vendor-recovery-media"
    assert runtime["selection_scope"] == "recovery_only"
    assert runtime["install_route_available"] is False
    assert runtime["runtime_route_available"] is False
    assert runtime["usb_otg_recovery_available"] is False
    assert runtime["install_route_selected"] is False
    assert artifact["route_kind"] == "external-removable-media"
    assert artifact["selection_scope"] == "install_route_guidance"
    assert artifact["install_route_available"] is True
    assert artifact["runtime_route_available"] is False
    assert artifact["usb_otg_recovery_available"] is False
    assert artifact["install_route_selected"] is True
    assert artifact["selector_persistent_install_authorized"] is False
    assert artifact["recommended_command"].startswith("dcent sdcard install --board-target am2-s17p ")
    assert artifact["recommended_command"].endswith("--dry-run")


def test_am2_s19j_alias_never_routes_plain_s19j_to_pro_writer() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S19j",
            family="am2",
            controller="Ctrl_C71",
            soc="XC7Z020",
            target="am2-s19j",
        )
    )

    assert not result.selected
    assert result.board_target == "am2-s19jpro-zynq"
    assert any("does not match registered target" in item for item in result.blockers)


def test_plus_model_normalization_does_not_collapse_to_base_model() -> None:
    plus = select_controlboard_install_route(
        _observations(
            model="S21+",
            family="amlogic",
            controller="CBE / A113D",
            soc="A113D",
        )
    )
    base = select_controlboard_install_route(
        _observations(
            model="S21",
            family="amlogic",
            controller="C81 / A113D",
            soc="A113D",
        )
    )

    assert plus.selected and plus.board_target == "amlogic-s21plus"
    assert not plus.install_route_available
    assert base.selected
    assert base.board_target == "amlogic-s21"


def test_unknown_controller_token_refuses_even_with_declared_family() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S11",
            family="am1",
            controller="unknown-controller",
            soc="XC7Z007S",
        )
    )

    assert not result.selected
    assert any("not a recognized physical controller" in item for item in result.blockers)


def test_c55_controller_alias_is_am2_only_not_c5_substring() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S19 Pro",
            family="am2",
            controller="Ctrl_C55",
            soc="XC7Z020",
        )
    )

    assert result.selected
    assert result.board_target == "am2-s19pro"


def test_s11_controller_variant_selects_exact_analyzer_input() -> None:
    result = select_controlboard_install_route(
        _observations(
            model="S11",
            family="am1",
            controller="Xilinx 7007",
            soc="XC7Z007S",
        )
    )

    assert result.selected
    assert result.recommended_command.endswith(
        "--control-board-id xilinx-7007 --json"
    )
    assert "exact S11 Xilinx 7010 or 7007 controller" not in (
        result.required_next_observations
    )


def test_conflicting_observations_refuse() -> None:
    evidence = _observations(
        model="S9",
        family="am1",
        controller="AM1",
        soc="XC7Z010",
    )
    evidence["source_firmware_observations"] = ["stock", "VNish"]

    result = select_controlboard_install_route(evidence)

    assert not result.selected
    assert any("conflicting observations" in blocker for blocker in result.blockers)


def _fingerprint_row(*, board_type: str, board_variant: str, soc: str, model: str):
    return {
        "results": [
            {
                "ip": "192.0.2.10",
                "success": True,
                "fingerprint_state": "target_observed_identified",
                "proof_scope": "target_observed_identified",
                "board_type": board_type,
                "board_variant": board_variant,
                "soc": soc,
                "miner_model": model,
            }
        ]
    }


def test_fingerprint_import_routes_beaglebone_without_model_family_guess() -> None:
    observations = observations_from_fingerprint(
        _fingerprint_row(
            board_type="bbb",
            board_variant="BB18",
            soc="AM335x",
            model="Antminer S19j Pro",
        ),
        source_firmware="stock",
        hashboards=("BHB42631",),
    )

    assert observations["board_family_observations"] == ["am3-bb"]
    result = select_controlboard_install_route(observations)
    assert result.selected
    assert result.board_target == "am3-bb-s19jpro-nopic"
    assert result.route_kind == "evidence-analysis"


def test_fingerprint_selects_bcb100_diagnostic_host_preparation() -> None:
    observations = observations_from_fingerprint(
        _fingerprint_row(
            board_type="bcb100",
            board_variant="BCB100",
            soc="STM32MP157",
            model="Antminer S19j Pro",
        ),
        source_firmware="stock",
    )

    assert observations["board_family_observations"] == ["bcb100"]
    result = select_controlboard_install_route(observations)
    assert result.selected
    assert result.route_kind == "host-artifact-only"
    assert result.recommended_command == (
        "dcent sdcard install --board-target bcb100-s19jpro "
        "--payload <bcb100-diagnostic.img> --dry-run"
    )
    assert result.to_dict()["install_route_available"] is False
    payload = result.to_dict()
    assert payload["install_route_selected"] is False
    assert payload["selector_persistent_install_authorized"] is False
    assert payload["selector_block_device_write_authorized"] is False


def test_broad_zynq_fingerprint_requires_independent_am_generation() -> None:
    fingerprint = _fingerprint_row(
        board_type="zynq",
        board_variant="C55/C71",
        soc="Zynq",
        model="Antminer S19",
    )

    try:
        observations_from_fingerprint(fingerprint)
    except ValueError as exc:
        assert "AM1/AM2-ambiguous" in str(exc)
    else:  # pragma: no cover - defensive assertion
        raise AssertionError("ambiguous Zynq fingerprint was accepted")
