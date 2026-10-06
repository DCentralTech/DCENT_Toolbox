from __future__ import annotations

import argparse
import json

from dcent_toolbox.cli.commands import controlboard_route


def test_template_is_offline_and_machine_readable(capsys) -> None:
    rc = controlboard_route.run(
        argparse.Namespace(
            template=True,
            list_targets=False,
            evidence=None,
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["schema_version"] == 1
    assert payload["controller_observations"] == []


def test_duplicate_json_keys_fail_closed(tmp_path, capsys) -> None:
    evidence = tmp_path / "duplicate.json"
    evidence.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")

    rc = controlboard_route.run(
        argparse.Namespace(
            template=False,
            list_targets=False,
            evidence=str(evidence),
            fingerprint_json=None,
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 2
    assert payload["selected"] is False
    assert payload["device_contact"] == "none"
    assert "duplicate JSON key" in payload["blockers"][0]


def test_fingerprint_json_routes_one_observed_board(tmp_path, capsys) -> None:
    fingerprint = tmp_path / "fingerprint.json"
    fingerprint.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "ip": "192.0.2.10",
                        "success": True,
                        "fingerprint_state": "target_observed_identified",
                        "proof_scope": "target_observed_identified",
                        "board_type": "bbb",
                        "board_variant": "BB18",
                        "soc": "AM335x",
                        "miner_model": "Antminer S19j Pro",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    rc = controlboard_route.run(
        argparse.Namespace(
            template=False,
            list_targets=False,
            evidence=None,
            fingerprint_json=str(fingerprint),
            board_family=None,
            board_target=None,
            source_firmware="stock",
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["selected"] is True
    assert payload["identity"]["board_target"] == "am3-bb-s19jpro"
    assert payload["selector_authorizes_execution"] is False


def test_list_targets_is_antminer_only(capsys) -> None:
    rc = controlboard_route.run(
        argparse.Namespace(
            template=False,
            list_targets=True,
            evidence=None,
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["kind"] == "controlboard_routes_and_evidence"
    assert payload["device_contact"] == "none"
    summary = payload["coverage_summary"]
    assert summary["authority"]["device_contact"] == "none"
    assert summary["authority"]["selector_authorizes_execution"] is False
    assert summary["total_antminer_rows"] == len(payload["rows"])
    assert summary["install_route_available_count"] == sum(
        row["install_route_available"] is True for row in payload["rows"]
    )
    assert summary["vendor_recovery_only_count"] == sum(
        row["selection_scope"] == "recovery_only" for row in payload["rows"]
    )
    assert summary["usb_otg_recovery_count"] == sum(
        row["usb_otg_recovery_available"] is True for row in payload["rows"]
    )
    assert summary["usb_otg_recovery_count"] == 9
    assert summary["by_family"]["amlogic"]["install_route_available"] >= 1
    install_targets = {row["board_target"] for row in summary["install_route_targets"]}
    assert "am1-s9" in install_targets
    assert "amlogic-s21pro" in install_targets
    assert "am2-s17p" not in install_targets
    assert all(
        "model" in row and "board_target" in row and "route_kind" in row
        for row in summary["install_route_targets"]
    )
    assert payload["rows"]
    assert all(row["model"].startswith("Antminer ") for row in payload["rows"])
    assert any(row["board_target"] == "am1-s9" for row in payload["rows"])
    assert all(row["selector_authorizes_execution"] is False for row in payload["rows"])
    assert all(
        row["selector_device_contact_authorized"] is False
        and row["selector_network_contact_authorized"] is False
        and row["selector_block_device_write_authorized"] is False
        and row["selector_payload_substitution_authorized"] is False
        and row["selector_persistent_install_authorized"] is False
        for row in payload["rows"]
    )
    assert all(row["device_contact"] == "none" for row in payload["rows"])
    assert all(
        "route_kind" in row
        and "commands" in row
        and "selection_scope" in row
        and "proof_ceiling" in row
        and "blockers" in row
        and "runtime_route_available" in row
        and "usb_otg_recovery_available" in row
        and row["install_route_selected"] is False
        for row in payload["rows"]
    )
    s9 = next(row for row in payload["rows"] if row["board_target"] == "am1-s9")
    assert s9["route_kind"] == "ssh-ota-or-runtime"
    sibling = next(
        row for row in payload["rows"] if row["board_target"] == "am1-s9i"
    )
    assert sibling["route_kind"] == "host-artifact-only"
    held = next(
        row for row in payload["rows"] if row["board_target"] == "am2-s17plus"
    )
    assert held["route_kind"] == "evidence-analysis"
    assert held["selection_scope"] == "evidence_only"
    assert held["install_route_available"] is False
    assert held["commands"] == ["dcent recovery xilinx-held am2-s17plus --json"]
    recovery = next(
        row for row in payload["rows"] if row["board_target"] == "am2-s17"
    )
    assert recovery["route_kind"] == "vendor-recovery-media"
    assert recovery["selection_scope"] == "recovery_only"
    assert recovery["install_route_available"] is False
    assert recovery["runtime_route_available"] is False
    artifact = next(
        row for row in payload["rows"] if row["board_target"] == "am2-s17p"
    )
    assert artifact["route_kind"] == "external-removable-media"
    assert artifact["selection_scope"] == "route_guidance"
    assert artifact["install_route_available"] is False
    assert artifact["runtime_route_available"] is False
    xilinx_external = next(
        row for row in payload["rows"] if row["board_target"] == "am2-xil-s19-88"
    )
    assert xilinx_external["route_kind"] == "vendor-recovery-media"
    assert xilinx_external["selection_scope"] == "recovery_only"
    assert xilinx_external["install_route_available"] is False
    assert xilinx_external["install_route_selected"] is False
    assert xilinx_external["commands"][0] == (
        "dcent recovery xilinx am2-xil-s19-88 --json"
    )
    assert any(
        "acknowledge-vendor-nand-installer" in command
        for command in xilinx_external["commands"]
    )
    assert not any(
        "sdcard xilinx-dcent" in command for command in xilinx_external["commands"]
    )
    amlogic_route_by_target = {
        "amlogic-s19jproplus": "amlogic-s19jproplus-stock-rootfs_window_lab",
        "amlogic-s21pro": "amlogic-s21pro-stock-rootfs_window_lab",
    }
    for target, route_id in amlogic_route_by_target.items():
        amlogic = next(row for row in payload["rows"] if row["board_target"] == target)
        assert amlogic["route_kind"] == "specialist-rootfs-or-recovery-route"
        assert amlogic["selection_scope"] == "install_route_guidance"
        assert amlogic["install_route_available"] is True
        assert amlogic["runtime_route_available"] is False
        assert amlogic["usb_otg_recovery_available"] is True
        assert amlogic["install_route_selected"] is False
        assert amlogic["selector_authorizes_execution"] is False
        assert amlogic["commands"][0] == "dcent amlogic-route --evidence <amlogic-evidence.json> --json"
        assert amlogic["commands"][1] == (
            "dcent amlogic-unlock <miner-ip> --board-type amlogic "
            "--model <exact-model> --dry-run --json"
        )
        assert amlogic["commands"][2] == (
            "dcent install <miner-ip> --dry-run "
            f"--route {route_id} --firmware <matching-dcentos-package>"
        )

    s21xp = next(
        row for row in payload["rows"] if row["board_target"] == "amlogic-s21xp"
    )
    assert s21xp["selection_scope"] == "route_guidance"
    assert s21xp["install_route_available"] is False
    assert s21xp["runtime_route_available"] is False
    assert s21xp["toolbox_state"] == "package-only-install-denied"
    assert not any(command.startswith("dcent install ") for command in s21xp["commands"])
    for target in ("amlogic-s19xp", "amlogic-s19jxp"):
        row = next(item for item in payload["rows"] if item["board_target"] == target)
        assert row["selection_scope"] == "route_guidance"
        assert row["install_route_available"] is False
        assert row["runtime_route_available"] is False
        assert row["toolbox_state"] == "package-only-install-denied"
        assert not any(command.startswith("dcent install ") for command in row["commands"])

    s9se = next(row for row in payload["rows"] if row["board_target"] == "am1-s9se")
    # 2026-09-10 native C43 SD journeys: the S9 SE moved from evidence-gap to
    # the exact external-removable-media rail. Media writes remain a separate
    # operator `dcent sdcard write` step; no target contact and no runtime.
    assert s9se["route_kind"] == "external-removable-media"
    assert s9se["selection_scope"] == "install_route_guidance"
    assert s9se["install_route_available"] is True
    assert s9se["runtime_route_available"] is False
    assert s9se["install_route_selected"] is False
    assert s9se["selector_authorizes_execution"] is False

    t21 = next(row for row in payload["rows"] if row["board_target"] == "amlogic-t21")
    assert t21["toolbox_state"] == "package-only-install-denied"
    assert t21["selection_scope"] == "route_guidance"
    assert t21["install_route_available"] is False
    assert t21["install_route_selected"] is False
    assert all("dcent install" not in command for command in t21["commands"])
