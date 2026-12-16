# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import pytest

from dcent_toolbox.core.controlboard_install_selector import (
    select_controlboard_install_route,
)
from dcent_toolbox.core.flash_readiness import (
    build_flash_readiness,
    build_flash_readiness_dict,
)


def _rows():
    return {row.board_target: row for row in build_flash_readiness()}


def _observations(*, model: str, target: str) -> dict[str, object]:
    return {
        "schema_version": 1,
        "miner_model_observations": [model],
        "board_family_observations": ["am3-bb"],
        "board_target_observations": [target],
        "controller_observations": ["AM335x BeagleBone BB"],
        "soc_observations": ["AM335x"],
        "pcb_observations": [],
        "source_firmware_observations": [],
        "storage_layout_observations": [],
        "boot_lock_epoch_observations": [],
        "evidence_refs": ["operator:physical-label-and-console"],
    }


def test_exact_am3_bb_readiness_rows_are_distinct_and_noninherited() -> None:
    rows = _rows()
    expected = {
        "am3-bb-s19-88": "35aaabd2238b3ed0",
        "am3-bb-s19j": "f5096d60e2a42848",
    }
    for target, image_prefix in expected.items():
        row = rows[target]
        payload = row.to_dict()
        assert row.board_family == "am3-bb"
        assert row.toolbox_routes == ()
        assert row.toolbox_state == "vendor-host-artifact-evidence-only"
        assert row.route_kind == "vendor-host-artifact"
        assert row.dcent_route_kind == "none"
        assert row.evidence_route_kind == "vendor-host-artifact"
        assert row.install_route_available is False
        assert row.verdict == "vendor-host-artifact-only"
        assert image_prefix in " ".join(row.artifacts)
        assert row.sdcard_commands[0].startswith(
            f"dcent package am3-bb-evidence {target} "
        )
        assert "--accept-vendor-artifact" in row.sdcard_commands[1]
        assert any("not a DCENT_OS payload" in blocker for blocker in row.blockers)
        assert payload["evidence_route_host_file_materialization_available"] is True
        assert payload["evidence_route_device_contact_authorized"] is False
        assert payload["evidence_route_network_contact_authorized"] is False
        assert payload["evidence_route_block_device_write_authorized"] is False
        assert payload["evidence_route_persistent_install_authorized"] is False


def test_s19jpro_dcent_route_is_preserved_and_vendor_evidence_is_separate() -> None:
    row = _rows()["am3-bb-s19jpro"]
    payload = row.to_dict()

    assert row.toolbox_state == "sd-first-experimental-lab-only"
    assert row.toolbox_routes == (
        "stock-am3-bb-sd_first_boot",
        "luxos-am3-bb-uninstall-then-stock-sd_first_boot",
    )
    assert row.sdcard_state == "experimental-builder-ready-cold-boot-pending"
    assert row.route_kind == "external-removable-media"
    assert row.dcent_route_kind == "external-removable-media"
    assert row.evidence_route_kind == "vendor-host-artifact"
    assert row.install_route_available is True
    assert row.verdict == "experimental-cold-boot-witness-pending"
    assert any(command.startswith("dcent sdcard am3-bb-validate") for command in row.sdcard_commands)
    assert any(
        command.startswith("dcent package am3-bb-evidence am3-bb-s19jpro")
        for command in row.sdcard_commands
    )
    assert "Distinct routes" in row.proof_ceiling
    assert payload["evidence_route_block_device_write_authorized"] is False
    assert payload["evidence_route_persistent_install_authorized"] is False


@pytest.mark.parametrize(
    ("model", "target"),
    (
        ("S19 88T", "am3-bb-s19-88"),
        ("S19j", "am3-bb-s19j"),
        ("S19j Pro+", "am3-bb-s19jpro-plus"),
    ),
)
def test_selector_returns_vendor_host_artifact_not_install(
    model: str,
    target: str,
) -> None:
    result = select_controlboard_install_route(
        _observations(model=model, target=target)
    )
    payload = result.to_dict()

    assert result.selected is True
    assert result.status == "evidence-selected"
    assert result.board_target == target
    assert result.route_kind == "vendor-host-artifact"
    assert result.recommended_command.startswith(
        f"dcent package am3-bb-evidence {target} "
    )
    assert payload["selection_scope"] == "evidence_only"
    assert payload["install_route_selected"] is False
    assert payload["install_route_available"] is False
    assert payload["vendor_host_artifact_available"] is True
    assert payload["vendor_host_artifact_is_dcentos"] is False
    assert payload["selector_authorizes_execution"] is False
    assert payload["selector_host_file_materialization_authorized"] is False
    assert payload["selector_block_device_write_authorized"] is False
    assert payload["selector_persistent_install_authorized"] is False
    assert "not a DCENT payload" in result.proof_ceiling


def test_selector_preserves_s19jpro_experimental_dcent_route() -> None:
    result = select_controlboard_install_route(
        _observations(model="S19j Pro", target="am3-bb-s19jpro")
    )
    payload = result.to_dict()

    assert result.selected is True
    assert result.status == "route-selected"
    assert result.route_kind == "external-removable-media"
    assert payload["selection_scope"] == "install_route_guidance"
    assert payload["install_route_selected"] is True
    assert payload["install_route_available"] is True
    assert payload["vendor_host_artifact_available"] is True
    assert result.recommended_command == (
        "dcent sdcard install --board-target am3-bb-s19jpro --payload <bbctrl-development.img> --dry-run"
    )
    assert any(command.startswith("dcent sdcard am3-bb-validate") for command in result.candidate_commands)
    assert any(
        command.startswith("dcent package am3-bb-evidence am3-bb-s19jpro")
        for command in result.candidate_commands
    )


def test_exact_pro_a_selector_prefers_authenticated_stock_boot_inputs() -> None:
    target = "am3-bb-s19jpro-a"
    result = select_controlboard_install_route(_observations(model="S19j Pro-A", target=target))
    assert result.status == "evidence-selected" and result.route_kind == "evidence-analysis"
    assert result.recommended_command.startswith(f"dcent sdcard boot-inputs inspect --board-target {target} ")
    assert f"dcent package am3-bb-evidence {target} " in " ".join(result.candidate_commands)
    assert not result.install_route_available and not result.to_dict()["selector_authorizes_execution"]


def test_machine_readable_readiness_has_three_exact_am3_rows() -> None:
    document = build_flash_readiness_dict()
    rows = [
        row
        for row in document["rows"]
        if row["board_target"]
        in {"am3-bb-s19-88", "am3-bb-s19j", "am3-bb-s19jpro"}
    ]
    assert len(rows) == 3
    assert sum(row["install_route_available"] is False for row in rows) == 2
    assert sum(row["install_route_available"] is True for row in rows) == 1
    assert sum(row["evidence_route_kind"] == "vendor-host-artifact" for row in rows) == 3
