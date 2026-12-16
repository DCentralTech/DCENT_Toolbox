"""CLI coverage for the offline Amlogic route selector."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import amlogic_route


FIXTURE = Path(__file__).parent / "fixtures" / "amlogic_install_probe" / "cases.json"
_REPO_ROOT = Path(__file__).resolve().parents[3]
_S19KPRO_STOCK = _REPO_ROOT / "Latest Bitmain FW" / "FR-1.28(251010-S19k Pro).bmu"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="dcent")
    subparsers = parser.add_subparsers(dest="command")
    amlogic_route.register(subparsers)
    return parser


def test_template_is_local_only_and_requires_observed_identity(capsys) -> None:
    args = _parser().parse_args(["amlogic-route", "--template"])
    assert args.func(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["pcb_observations"] == []
    assert "Do not infer PCB" in payload["_instructions"]
    assert payload["_model_coverage"]["experimental_package_targets"]["S19 XP"] == ("am3-s19xp")
    s21plus_refusal = payload["_model_coverage"]["exact_refusals"]["S21+"]
    assert "exact BM1370/55 topology" in s21plus_refusal
    assert "stale BM1368 derivative rejected" in s21plus_refusal
    assert payload["_lock_epoch_guidance"]["package_target_is_not_lock_override"] is True
    assert "2025-09-01+" in payload["_lock_epoch_guidance"]["usb_blocked"]


def test_model_assessment_rejects_stale_derivative_without_target_authority(capsys) -> None:
    args = _parser().parse_args(["amlogic-route", "--assess-model", "S21+"])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["model_id"] == "s21plus"
    assert payload["status"] == "refused_missing_package_target"
    assert payload["package_target"] is None
    assert "PIC/voltage-controller path" in " ".join(payload["blockers"])
    assert any(
        claim["dimension"] == "rejected_asic_derivative"
        and claim["disposition"] == "rejected_stale_misclassified_not_selector"
        for claim in payload["claims"]
    )
    assert payload["pcb_inferred"] is False
    assert payload["install_authorized"] is False
    assert payload["persistent_update_authorized"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_implemented_model_assessment_is_buildable_but_not_install_authority(capsys) -> None:
    args = _parser().parse_args(["amlogic-route", "--assess-model", "S21 Pro"])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["model_id"] == "s21pro"
    assert payload["status"] == "experimental_package_target"
    assert payload["package_target"] == "am3-s21pro"
    assert payload["package_build_authorized"] is True
    assert payload["install_authorized"] is False
    assert payload["persistent_update_authorized"] is False
    assert payload["pcb_inferred"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_source_inspection_reports_exact_runtime_without_install_authority(
    tmp_path, capsys
) -> None:
    fw_info = tmp_path / "rootfs" / "etc" / "fw-info"
    fw_info.parent.mkdir(parents=True)
    fw_info.write_text(
        json.dumps(
            {
                "miner": "Antminer S19j XP",
                "model": "s19j-xp",
                "platform": "aml",
                "install_type": "nand",
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "vmlinux.bin").write_bytes(b"kernel")
    (tmp_path / "devicetree.dtb").write_bytes(b"dtb")
    args = _parser().parse_args(["amlogic-route", "--inspect-source", str(tmp_path)])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "exact_runtime_evidence"
    assert payload["model_id"] == "s19jxp"
    assert payload["package_target"] == "am3-s19jxp"
    assert payload["first_install_authorized"] is False
    assert payload["recovery_authorized"] is False
    assert payload["persistent_update_authorized"] is False
    assert payload["pcb_inferred"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_source_inspection_missing_path_refuses_without_traceback(tmp_path, capsys) -> None:
    missing = tmp_path / "missing.bmu"
    args = _parser().parse_args(["amlogic-route", "--inspect-source", str(missing)])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert "source does not exist" in payload["blockers"][0]
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_explicit_stock_board_match_never_grants_install_authority(capsys) -> None:
    archive = _REPO_ROOT / "research/firmware-archive/acquisition-20261018"
    for artifact, exact, other in (
        ("s23-hydro/FR-1.29(260819-S23 Hyd.).bmu", "amlogic-s23", "amlogic-u3s23h"),
        ("u3s23h/FR-1.38(260817-U3S23H).bmu", "amlogic-u3s23h", "amlogic-s23"),
    ):
        source = archive / artifact
        if not source.is_file():
            pytest.skip("held stock BMUs are optional outside the workspace")
        for requested, status in ((exact, 0), (other, 2)):
            args = _parser().parse_args([
                "amlogic-route", "--inspect-source", str(source), "--expect-stock-board", requested,
            ])
            args.output_format = "json"
            assert args.func(args) == status
            payload = json.loads(capsys.readouterr().out)
            assert payload["stock_board_target"] == exact
            assert payload["stock_board_matches"] is (status == 0)
            assert payload["expected_stock_board_target"] == requested
            assert payload["stock_signature_chain_verified"] is False
            assert payload["first_install_authorized"] is False
            assert payload["recovery_authorized"] is False
            assert payload["persistent_update_authorized"] is False
            assert payload["device_contact"] == "none"


def test_expected_stock_board_is_only_valid_with_source_inspection(capsys) -> None:
    args = _parser().parse_args(["amlogic-route", "--template", "--expect-stock-board", "amlogic-s23"])
    args.output_format = "json"
    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert "requires --inspect-source" in payload["blockers"][0]
    assert payload["stock_board_matches"] is False


def test_admitted_evidence_emits_non_executing_json(tmp_path, capsys) -> None:
    case = json.loads(FIXTURE.read_text(encoding="utf-8"))[0]
    evidence = tmp_path / "evidence.json"
    evidence.write_text(json.dumps(case["evidence"]), encoding="utf-8")
    args = _parser().parse_args(["amlogic-route", "--evidence", str(evidence)])
    args.output_format = "json"

    assert args.func(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["admitted"] is True
    assert payload["route"]["route_id"] == "ssh_rootfs_window"
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_missing_identity_is_a_typed_refusal(tmp_path, capsys) -> None:
    evidence = tmp_path / "evidence.json"
    evidence.write_text('{"model_observations": ["S21"]}', encoding="utf-8")
    args = _parser().parse_args(["amlogic-route", "--evidence", str(evidence)])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "refused"
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False
    assert "one exact control-board PCB observation" in payload["required_evidence"]


def test_invalid_or_oversize_input_refuses_without_traceback(tmp_path, capsys) -> None:
    evidence = tmp_path / "bad.json"
    evidence.write_text("[1, 2, 3]", encoding="utf-8")
    args = _parser().parse_args(["amlogic-route", "--evidence", str(evidence)])
    args.output_format = "json"
    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert "must be one object" in payload["blockers"][0]

    evidence.write_bytes(b"x" * (amlogic_route.MAX_EVIDENCE_BYTES + 1))
    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert "exceeds" in payload["blockers"][0]


def test_transaction_input_remains_offline_and_fail_closed(tmp_path, capsys) -> None:
    transaction = tmp_path / "transaction.json"
    transaction.write_text(json.dumps({"schema": 1, "route_evidence": {}}), encoding="utf-8")
    args = _parser().parse_args(["amlogic-route", "--transaction", str(transaction)])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["prepared"] is False
    assert payload["admitted"] is False
    assert payload["device_contact"] == "none"
    assert payload["destructive_execution"] is False


def test_signed_handler_help_exposes_all_explicit_identity_inputs(capsys) -> None:
    with pytest.raises(SystemExit) as raised:
        _parser().parse_args(["amlogic-route", "--help"])
    assert raised.value.code == 0
    help_text = capsys.readouterr().out
    for flag in (
        "--inspect-signed-handler",
        "--package-target",
        "--observed-pcb",
        "--observed-subtype",
        "--fileparser",
        "--recovery-bundle",
    ):
        assert flag in help_text


def test_signed_handler_requires_target_pcb_and_subtype(capsys) -> None:
    args = _parser().parse_args(["amlogic-route", "--inspect-signed-handler", "stock.bmu"])
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert "--package-target" in payload["blockers"][0]
    assert "--observed-pcb" in payload["blockers"][0]
    assert "--observed-subtype" in payload["blockers"][0]
    for field in (
        "admitted",
        "prepared",
        "execution_authorized",
        "install_authorized",
        "first_install_authorized",
        "recovery_authorized",
        "persistent_update_authorized",
        "handler_acceptance_proven",
        "destructive_execution",
    ):
        assert payload[field] is False
    assert payload["device_contact"] == "none"


@pytest.mark.skipif(
    not _S19KPRO_STOCK.is_file(), reason=f"held stock fixture missing: {_S19KPRO_STOCK}"
)
def test_signed_handler_json_is_exact_identity_and_no_contact(capsys) -> None:
    args = _parser().parse_args(
        [
            "amlogic-route",
            "--inspect-signed-handler",
            str(_S19KPRO_STOCK),
            "--package-target",
            "am3-s19kpro",
            "--observed-pcb",
            "C81",
            "--observed-subtype",
            "AMLCtrl_BHB56XXX",
        ]
    )
    args.output_format = "json"

    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "exact_late_lock_package"
    assert payload["package_target"] == "am3-s19kpro"
    assert payload["stock_sha256"] == (
        "46c6f682e7f0a88a65d5be239409583fdb6d6df59d2e2a92a81e50ce47d56c1c"
    )
    assert payload["observed_pcb"] == "C81"
    assert payload["observed_subtype_match"] is True
    assert payload["handler_acceptance_proven"] is False
    assert payload["vendor_root_authenticated"] is False
    assert payload["payload_signatures_verified"] is True
    assert payload["master_signatures_verified"] is True
    for field in (
        "admitted",
        "prepared",
        "execution_authorized",
        "install_authorized",
        "first_install_authorized",
        "recovery_authorized",
        "persistent_update_authorized",
        "destructive_execution",
    ):
        assert payload[field] is False
    assert payload["device_contact"] == "none"
