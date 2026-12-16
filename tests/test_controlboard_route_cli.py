from __future__ import annotations

import argparse
import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import controlboard_route, sdcard_s23_hydro_model
from dcent_toolbox.core import (
    am3_bb_merged_stock_boot_inputs,
    am3_bb_reference_model,
    am3_bb_volatile_model,
    amlogic_native_sd,
    amlogic_s19_stock_boot_inputs,
    s23_hydro_model_media,
    zynq_stock_boot_inputs,
)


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
                        "board_variant": "C78",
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
            hashboard=["BHB42631"],
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert payload["selected"] is True
    assert payload["identity"]["board_target"] == "am3-bb-s19jpro-nopic"
    assert payload["identity"]["hashboard"] == "BHB42631"
    assert payload["selector_authorizes_execution"] is False


_STOCK_ROUTES = [
    ("amlogic", "AMLCtrl A113D", "A113D", "BHB42601", "am3-s19jpro-pic", amlogic_s19_stock_boot_inputs),
    ("amlogic", "AMLCtrl A113D", "A113D", "BHB42603", "am3-s19jpro-nopic", amlogic_s19_stock_boot_inputs),
    ("amlogic", "AMLCtrl A113D", "A113D", "BHB42631", "am3-s19jpro-nopic", amlogic_s19_stock_boot_inputs),
    ("am3-bb", "BBCtrl C78", "AM335x", "BHB42621", "am3-bb-s19jpro-pic", am3_bb_merged_stock_boot_inputs),
    ("am3-bb", "BBCtrl C78", "AM335x", "BHB42631", "am3-bb-s19jpro-nopic", am3_bb_merged_stock_boot_inputs),
]
_STOCK_ROUTE_FIELDS = ("family", "controller", "soc", "hashboard", "target", "verifier")


def _write_stock_evidence(evidence, family, controller, soc, hashboard):
    evidence.write_text(json.dumps({
        "schema_version": 1, "miner_model_observations": ["Antminer S19j Pro"],
        "board_family_observations": [family], "controller_observations": [controller],
        "soc_observations": [soc], "hashboard_observations": [hashboard] * 3,
        "source_firmware_observations": ["Bitmain stock"],
    }), encoding="utf-8")


@pytest.mark.parametrize(_STOCK_ROUTE_FIELDS, _STOCK_ROUTES)
def test_stock_artifact_review_uses_independently_selected_profile(
    family, controller, soc, hashboard, target, verifier, tmp_path, monkeypatch, capsys,
) -> None:
    evidence = tmp_path / "evidence.json"
    _write_stock_evidence(evidence, family, controller, soc, hashboard)
    stock = tmp_path / "stock.bmu"

    def inspect(selected, source, action):
        assert (selected, source, action) == (target, stock, "inspect")
        return {"original_bmu_reauthenticated": True}

    monkeypatch.setattr(verifier, "process_stock_boot_inputs", inspect)
    parser = argparse.ArgumentParser()
    controlboard_route.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["controlboard-route", "--evidence", str(evidence), "--stock-bmu", str(stock)])
    args.output_format = "json"
    assert args.func(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["identity"]["hashboard"] == hashboard
    assert payload["identity"]["stock_boot_input_target"] == target
    assert payload["stock_boot_input"]["board_target"] == target
    assert payload["stock_boot_input"]["source_artifacts"][0] == verifier.SOURCE_BY_TARGET[target]
    assert payload["artifact_review"]["stock_bmu"] == {
        "status": "verified", "board_target": target, "report": {"original_bmu_reauthenticated": True},
    }
    assert not payload["selector_authorizes_execution"]

    if hashboard != "BHB42601":
        monkeypatch.setattr(amlogic_native_sd, "inspect_native_card",
                            lambda *values: pytest.fail("Wrong-board Classic artifact was opened"))
        args.classic_release = str(tmp_path / "classic-release")
        assert args.func(args) == 2
        payload = json.loads(capsys.readouterr().out)
        assert payload["artifact_review"]["classic_release"]["status"] == "refused"
        assert payload["artifact_review"]["stock_bmu"]["status"] == "verified"


@pytest.mark.parametrize(_STOCK_ROUTE_FIELDS, _STOCK_ROUTES)
def test_stock_artifact_verifies_exact_held_merge_without_linux_backend(
    family, controller, soc, hashboard, target, verifier, tmp_path, monkeypatch, capsys,
) -> None:
    stock = Path(__file__).resolve().parents[3] / "Latest Bitmain FW" / verifier.SOURCE_BY_TARGET[target]
    if not stock.is_file():
        pytest.skip("held Bitmain S19j Pro merge unavailable")
    ordinary = zynq_stock_boot_inputs.ordinary
    anchored = verifier.process_stock_boot_inputs(target, stock, "inspect") if ordinary._backend_available() else None
    monkeypatch.setattr(ordinary, "_backend_available", lambda: False)
    monkeypatch.setattr(zynq_stock_boot_inputs, "_open_release",
                        lambda *args: pytest.fail("portable inspection used the Linux descriptor backend"))
    evidence = tmp_path / "verified-evidence.json"
    _write_stock_evidence(evidence, family, controller, soc, hashboard)
    parser = argparse.ArgumentParser()
    controlboard_route.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["controlboard-route", "--evidence", str(evidence), "--stock-bmu", str(stock)])
    args.output_format = "json"

    assert args.func(args) == 0
    payload = json.loads(capsys.readouterr().out)
    review = payload["artifact_review"]["stock_bmu"]
    report = review["report"]
    assert review["status"] == "verified" and review["board_target"] == target
    assert payload["identity"]["hashboard"] == hashboard
    assert report["receipt"]["outer_merge_custody_verified"]
    assert report["receipt"]["selected_inner_bmu_and_component_signatures_verified"]
    assert not report["receipt"]["boot_or_install_authority"] and not report["output_readback_matches"]
    assert payload["device_contact"] == report["receipt"]["device_contact"] == "none"
    if anchored is not None:
        assert report == anchored


def test_portable_stock_review_refuses_unknown_bytes_and_output_publication(tmp_path, monkeypatch) -> None:
    stock = tmp_path / "unqualified.bmu"
    stock.write_bytes(b"unqualified BMU")
    output = tmp_path / "must-not-exist"
    monkeypatch.setattr(zynq_stock_boot_inputs.ordinary, "_backend_available", lambda: False)
    monkeypatch.setattr(zynq_stock_boot_inputs, "parse_bmu",
                        lambda *args, **kwargs: pytest.fail("unqualified source reached the BMU parser"))
    target = amlogic_s19_stock_boot_inputs.S19J_PRO_PIC.target
    with pytest.raises(ValueError, match="Exact qualified"):
        amlogic_s19_stock_boot_inputs.process_stock_boot_inputs(target, stock, "inspect")
    with pytest.raises(zynq_stock_boot_inputs.BootInputExportError, match="Linux anchored-file backend") as error:
        amlogic_s19_stock_boot_inputs.process_stock_boot_inputs(target, stock, "export", output)
    assert not error.value.output_created and not output.exists()


def test_portable_stock_review_rechecks_original_after_authentication(tmp_path, monkeypatch) -> None:
    stock = tmp_path / "stock.bmu"
    raw = b"fixture-only exact source"
    stock.write_bytes(raw)
    profile = replace(amlogic_s19_stock_boot_inputs.S19J_PRO_PIC, source_bytes=len(raw),
                      source_sha256=sha256(raw).hexdigest())
    monkeypatch.setattr(zynq_stock_boot_inputs.ordinary, "_backend_available", lambda: False)

    def authenticate(held, selected):
        assert selected == profile and b"".join(held.chunks()) == raw
        stock.rename(tmp_path / "held-original.bmu")
        stock.write_bytes(raw)
        return {}, {}

    with pytest.raises(ValueError, match="Stock BMU source changed during inspection"):
        zynq_stock_boot_inputs._produce(stock, None, "inspect", profiles=(profile,), authenticate=authenticate)


@pytest.mark.parametrize(("hashboard", "case"), [
    ("BHB42603", "matched"), ("BHB42631", "matched"), ("BHB42651", "matched"), ("BHB42603", "other_topology"),
    ("BHB42631", "unverified_stock"), ("BHB42601", "pic"),
])
@pytest.mark.parametrize("entrypoint", ["selector", "verify", "prepare", "guided"])
def test_joined_nopic_card_checks_selection_and_verified_stock_first(
    hashboard, case, entrypoint, tmp_path, monkeypatch, capsys,
) -> None:
    evidence = tmp_path / "observations.json"
    _write_stock_evidence(evidence, "amlogic", "AMLCtrl A113D", "A113D", hashboard)
    stock = tmp_path / "stock.bmu"
    image = tmp_path / "model.img.gz"
    model_dir = tmp_path / "bundle"
    model_key = tmp_path / "model.pub"
    fit_key = tmp_path / "fit.pub"
    digest = "a" * 64
    profile = next((item for item in s23_hydro_model_media.S19J_PRO_NOPIC_MODELS
                    if item.model_variant == hashboard), s23_hydro_model_media.S19J_PRO_NOPIC_MODELS[0])
    expected = profile.stock
    opened = []
    output = tmp_path / "new.img" if entrypoint in ("prepare", "guided") else None
    stock_reviewed = []

    def inspect(_target, archive, action):
        assert archive == stock and action == "inspect"
        stock_reviewed.append(_target)
        if case == "unverified_stock":
            raise ValueError("stock refused")
        return {"receipt": {
            "source_bmu": {"sha256": expected["sha256"]}, "stock_subtype": expected["subtype"],
            "selected_inner_bmu": {"sha256": expected["member_sha256"]},
            "selected_inner_bmu_and_component_signatures_verified": True,
            "signed_zynq_product_lineage": {
                "selected_inner_bmu": {"variant": expected["topology_subtype"]},
                "stock_topology_sha256": "0" * 64 if case == "other_topology" else expected["topology_sha256"],
                "stock_hashboard_selectors": [hashboard],
            },
        }}

    def verify(image_path, key, pin, directory, management_key, *, model, output=None):
        assert case == "matched"
        assert (image_path, key, pin, directory, management_key) == (image, fit_key, digest, model_dir, model_key)
        assert model is profile
        assert output == (tmp_path / "new.img" if entrypoint in ("prepare", "guided") else None)
        assert stock_reviewed == [s23_hydro_model_media.S19J_PRO_NOPIC_STOCK_TARGET]
        opened.append(model.target)
        return {"boot_or_install_authority": False}

    monkeypatch.setattr(amlogic_s19_stock_boot_inputs, "process_stock_boot_inputs", inspect)
    monkeypatch.setattr(s23_hydro_model_media, "verify_local_model", verify)
    monkeypatch.setattr(sdcard_s23_hydro_model, "verify_local_model", verify)
    if entrypoint == "guided":
        def guided_review():
            return controlboard_route.review_amlogic_nopic_stock_model(
                evidence, stock, image, fit_key, digest, model_dir, model_key, output=output,
            )

        if case != "matched":
            with pytest.raises(ValueError):
                guided_review()
            assert not opened
            return
        result = guided_review()
        assert result["hashboard"] == hashboard
        assert result["stock_preflight"]["controller_evidence_sha256"] == sha256(evidence.read_bytes()).hexdigest()
        assert result["stock_preflight"]["stock_topology_sha256"] == expected["topology_sha256"]
        assert result["report"]["boot_or_install_authority"] is False
        assert opened == [profile.target]
        return

    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command")
    if entrypoint == "selector":
        controlboard_route.register(commands)
        flags = ["controlboard-route", "--evidence", str(evidence), "--nopic-model", str(image)]
    else:
        sdcard_s23_hydro_model.register(commands)
        flags = [f"{profile.slug}-model", entrypoint, "--stock-evidence", str(evidence), "--image", str(image)]
        if output is not None:
            flags += ["--output", str(output)]
    args = parser.parse_args([*flags, "--stock-bmu", str(stock),
        "--model-dir", str(model_dir), "--model-public-key", str(model_key),
        "--trusted-key", str(fit_key), "--expected-image-sha256", digest,
    ])
    args.output_format = "json"
    matched = case == "matched"
    assert args.func(args) == (0 if matched else 2)
    payload = json.loads(capsys.readouterr().out)
    if entrypoint != "selector":
        if matched:
            assert opened == [profile.target]
            assert payload["stock_lineage_verified"] is True
            proof = payload["stock_preflight"]
            assert proof["identity"]["hashboard"] == hashboard
            assert proof["controller_evidence_sha256"] == sha256(evidence.read_bytes()).hexdigest()
            assert proof["stock_topology_sha256"] == expected["topology_sha256"]
            assert proof["physical_boot_verified"] is False
        else:
            assert not opened and not payload["output_created"]
            if case == "pic":
                assert not stock_reviewed
        return
    review = payload["artifact_review"]["nopic_model"]
    assert not payload["selector_authorizes_execution"]
    if matched:
        assert review == {"status": "verified", "board_target": profile.target, "stock_lineage_verified": True,
                          "report": {"boot_or_install_authority": False}}
        assert opened == [profile.target]
    else:
        assert review["status"] == "refused" and not opened


def test_joined_nopic_card_requires_both_trust_inputs_and_stock_source(capsys) -> None:
    parser = argparse.ArgumentParser()
    controlboard_route.register(parser.add_subparsers(dest="command"))
    args = parser.parse_args(["controlboard-route", "--evidence", "missing.json", "--nopic-model", "card.img"])
    args.output_format = "json"
    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert "--stock-bmu" in result["blockers"][0] and "--trusted-key" in result["blockers"][0]


@pytest.mark.parametrize("case", ["matched", "unverified_stock", "matched_pic", "pic_with_reference_evidence"])
def test_joined_bb_model_uses_the_exact_board_observation(case, tmp_path, monkeypatch, capsys):
    evidence, stock, image, model_evidence, key = (tmp_path / name for name in
        ("observations.json", "stock.bmu", "card.img.gz", "profiles.json", "public.pem"))
    pic = case in ("matched_pic", "pic_with_reference_evidence")
    hashboard = "BHB42621" if pic else "BHB42631"
    target = "am3-bb-s19jpro-pic" if pic else "am3-bb-s19jpro-nopic"
    _write_stock_evidence(evidence, "am3-bb", "BBCtrl C78", "AM335x", hashboard)
    receipt = {"board_target": target}
    calls = []

    def inspect(selected, archive, action):
        assert (selected, archive, action) == (target, stock, "inspect")
        if case == "unverified_stock":
            raise ValueError("stock refused")
        return {"receipt": receipt}

    def verify(profile, image_path, profile_path, trust, digest, *, stock_receipt, output):
        assert (profile.target, profile.hashboard) == (target, hashboard)
        assert (image_path, profile_path, trust, digest) == (image, model_evidence, key, "a" * 64)
        assert stock_receipt is receipt
        assert output is None
        calls.append(profile.hashboard)
        return {"model_only": True, "boot_or_install_authority": False}

    def verify_pic(selected, image_path, stock_path, trust, digest, *, stock_receipt, output):
        assert (selected, image_path, stock_path, trust, digest) == (target, image, stock, key, "a" * 64)
        assert stock_receipt is receipt
        assert output is None
        calls.append(hashboard)
        return {"model_only": True, "boot_or_install_authority": False}

    monkeypatch.setattr(am3_bb_merged_stock_boot_inputs, "process_stock_boot_inputs", inspect)
    monkeypatch.setattr(am3_bb_reference_model, "verify_local_model", verify)
    monkeypatch.setattr(am3_bb_volatile_model, "verify_local_model", verify_pic)
    parser = argparse.ArgumentParser()
    controlboard_route.register(parser.add_subparsers())
    flags = [
        "controlboard-route", "--evidence", str(evidence), "--stock-bmu", str(stock), "--bb-model", str(image),
        "--trusted-key", str(key), "--expected-image-sha256", "a" * 64,
    ]
    if case != "matched_pic":
        flags.extend(("--profile-evidence", str(model_evidence)))
    args = parser.parse_args(flags)
    args.output_format = "json"
    matched = case in ("matched", "matched_pic")
    assert args.func(args) == (0 if matched else 2)
    data = json.loads(capsys.readouterr().out)
    review = data["artifact_review"]["bb_model"]
    assert data["selector_authorizes_execution"] is False
    if matched:
        assert calls == [hashboard] and review["stock_lineage_verified"] is True
        assert review["report"]["boot_or_install_authority"] is False
    else:
        assert not calls and review["status"] == "refused"


def test_named_target_without_hashboard_cannot_open_stock_artifact(tmp_path, monkeypatch, capsys) -> None:
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps({
        "schema_version": 1, "miner_model_observations": ["Antminer S19j Pro"],
        "board_family_observations": ["amlogic"], "controller_observations": ["AMLCtrl A113D"],
        "soc_observations": ["A113D"], "board_target_observations": [amlogic_native_sd.TARGET],
        "source_firmware_observations": ["Bitmain stock"],
    }), encoding="utf-8")
    monkeypatch.setattr(amlogic_native_sd, "inspect_native_card",
                        lambda *values: pytest.fail("Classic artifact opened before observation join"))
    args = argparse.Namespace(template=False, list_targets=False, evidence=str(evidence),
                              classic_release=str(tmp_path / "release"), output_format="json")
    assert controlboard_route.run(args) == 2
    review = json.loads(capsys.readouterr().out)["artifact_review"]["classic_release"]
    assert review["status"] == "refused" and "hashboard" in review["reason"]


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
    assert {row["board_target"] for row in summary["usb_otg_recovery_targets"]} == {
        "amlogic-s19j", "amlogic-s19jproplus", "amlogic-s19jxp", "amlogic-s19xp",
        "amlogic-s21", "amlogic-s21pro", "amlogic-s21xp",
    }
    assert summary["by_family"]["amlogic"]["install_route_available"] >= 1
    install_targets = {row["board_target"] for row in summary["install_route_targets"]}
    assert "am1-s9" in install_targets
    assert "amlogic-s21pro" in install_targets
    assert "am2-s17p" in install_targets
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
    s17_plus = next(
        row for row in payload["rows"] if row["board_target"] == "am2-s17plus"
    )
    assert s17_plus["route_kind"] == "external-removable-media"
    assert s17_plus["selection_scope"] == "install_route_guidance"
    assert s17_plus["install_route_available"] is True
    assert s17_plus["commands"][0].startswith("dcent sdcard install --board-target am2-s17plus ")
    assert "dcent recovery xilinx-held am2-s17plus --json" in s17_plus["commands"]
    assert s17_plus["selector_persistent_install_authorized"] is False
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
    assert artifact["selection_scope"] == "install_route_guidance"
    assert artifact["install_route_available"] is True
    assert artifact["runtime_route_available"] is False
    assert artifact["selector_persistent_install_authorized"] is False
    assert artifact["install_route_selected"] is False
    assert not any(command.startswith("dcent install ") for command in artifact["commands"])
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
    assert t21["selection_scope"] == "evidence_only"
    assert t21["commands"][0].startswith("dcent sdcard boot-inputs inspect --board-target am3-t21 ")
    assert t21["usb_otg_recovery_available"] is False
    assert t21["install_route_available"] is False
    assert t21["install_route_selected"] is False
    assert all("dcent install" not in command for command in t21["commands"])
