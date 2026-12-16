# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Plan-only signed-package locator (G5). No fetch, no --yes, no miner contact."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from dcent_toolbox.core.artifact_locator import (
    ARTIFACT_STATUS_AMBIGUOUS,
    ARTIFACT_STATUS_FOUND,
    ARTIFACT_STATUS_MISSING,
    ARTIFACT_STATUS_UNSUPPORTED,
    default_search_roots,
    expected_filenames_for_board,
    locate_signed_artifact_from_mapping,
)
from dcent_toolbox.core.device_capabilities import observations_from_mapping
from dcent_toolbox.core.s19k_honesty import S19K_PACKAGE_TARGET


FIXTURE_AM2 = Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_am2.json"
FIXTURE_MODEL = (
    Path(__file__).resolve().parent / "fixtures" / "capability_s19jpro_model_only.json"
)


def _write(path: Path, payload: bytes = b"dummy-signed-package") -> str:
    path.write_bytes(payload)
    return hashlib.sha256(payload).hexdigest()


def test_s9_names_xil1_beta_and_conventional_sysupgrade():
    names = expected_filenames_for_board("am1-s9")
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in names
    assert "dcentos-sysupgrade-am1-s9.tar" in names
    assert not any("s21" in name.lower() for name in names)
    assert not any("s19k" in name.lower() for name in names)


def test_am2_s19jpro_names_xil3_not_s19k_or_s21():
    names = expected_filenames_for_board("am2-s19jpro-zynq")
    assert "DCENTOS_XIL3_S19jPro_beta20260617.tar" in names
    assert "dcentos-sysupgrade-am2-s19jpro.tar" in names
    assert not any("s19k" in name.lower() for name in names)
    assert not any("am3-s21" in name.lower() for name in names)


def test_s19k_names_am3_s19k_never_s21():
    names = expected_filenames_for_board("amlogic-s19k")
    assert f"dcentos-sysupgrade-{S19K_PACKAGE_TARGET}.tar" in names
    assert "dcentos-sysupgrade-am3-s19kpro.tar" in names
    assert not any("s21" in name.lower() for name in names)


def test_s21_names_never_include_s19k():
    names = expected_filenames_for_board("amlogic-s21")
    assert "dcentos-sysupgrade-am3-s21.tar" in names
    assert not any("s19k" in name.lower() for name in names)


def test_model_only_s19j_pro_does_not_name_a_package():
    raw = json.loads(FIXTURE_MODEL.read_text(encoding="utf-8"))
    result = locate_signed_artifact_from_mapping(raw)
    assert result.status == ARTIFACT_STATUS_AMBIGUOUS
    assert result.board_target == ""
    assert result.expected_filenames == ()
    assert result.matches == ()
    assert result.execution_allowed is False
    assert result.fetch is False
    assert result.destructive is False
    assert "--yes" not in result.next_action
    assert "unlock" not in result.next_action
    assert "install" not in result.next_action or "--plan" in result.next_action


def test_s9_missing_lists_expected_and_stays_plan_only(tmp_path):
    result = locate_signed_artifact_from_mapping(
        {
            "ip": "203.0.113.36",
            "model": "Antminer S9",
            "board_target": "am1-s9",
        },
        search_roots=[tmp_path],
    )
    assert result.status == ARTIFACT_STATUS_MISSING
    assert result.board_target == "am1-s9"
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in result.expected_filenames
    assert result.matches == ()
    assert result.execution_allowed is False
    assert result.fetch is False
    assert "--yes" not in result.next_action
    assert "package inspect" in result.next_action


def test_s9_found_in_search_dir_points_at_inspect(tmp_path):
    payload = b"s9-beta-bytes"
    digest = _write(tmp_path / "DCENTOS_XIL1_S9_beta20260617.tar", payload)
    result = locate_signed_artifact_from_mapping(
        {
            "ip": "203.0.113.36",
            "model": "Antminer S9",
            "board_target": "am1-s9",
        },
        search_roots=[tmp_path],
    )
    assert result.status == ARTIFACT_STATUS_FOUND
    assert result.matches[0]["sha256"] == digest
    assert result.matches[0]["filename"] == "DCENTOS_XIL1_S9_beta20260617.tar"
    assert result.next_action.startswith("dcent package inspect ")
    assert str(tmp_path / "DCENTOS_XIL1_S9_beta20260617.tar") in result.next_action
    assert "--yes" not in result.next_action
    assert result.execution_allowed is False
    assert result.fetch is False
    assert result.signature_status == "not_verified"
    assert result.match_kind == "filename"
    assert result.to_dict()["signature_status"] == "not_verified"


def test_am2_facts_do_not_select_amlogic_s21_package(tmp_path):
    _write(tmp_path / "dcentos-sysupgrade-am3-s21.tar")
    raw = json.loads(FIXTURE_AM2.read_text(encoding="utf-8"))
    result = locate_signed_artifact_from_mapping(raw, search_roots=[tmp_path])
    assert result.board_target == "am2-s19jpro-zynq"
    assert result.status == ARTIFACT_STATUS_MISSING
    assert result.matches == ()
    assert any("s21" in item["reason"] for item in result.refused)
    assert "--yes" not in result.next_action


def test_s19k_refuses_s21_tar_in_the_same_folder(tmp_path):
    _write(tmp_path / "dcentos-sysupgrade-am3-s21.tar")
    result = locate_signed_artifact_from_mapping(
        {
            "ip": "203.0.113.78",
            "model": "S19k Pro",
            "board_family": "amlogic",
            "board_target": "amlogic-s19k",
            "sku": "BHB56903",
        },
        search_roots=[tmp_path],
    )
    assert result.board_target == "amlogic-s19k"
    assert result.status == ARTIFACT_STATUS_MISSING
    assert result.matches == ()
    assert result.refused
    assert any("s21" in item["reason"] for item in result.refused)
    assert "Do not substitute an S21 package" in result.reason
    assert result.customer_writable is False
    assert result.fetch is False
    assert "--yes" not in result.next_action


def test_s21_refuses_s19k_tar(tmp_path):
    _write(tmp_path / "dcentos-sysupgrade-am3-s19kpro.tar")
    result = locate_signed_artifact_from_mapping(
        {
            "model": "Antminer S21",
            "board_family": "amlogic",
            "board_target": "amlogic-s21",
        },
        search_roots=[tmp_path],
    )
    assert result.board_target == "amlogic-s21"
    assert result.status == ARTIFACT_STATUS_MISSING
    assert result.matches == ()
    assert any("s19k" in item["reason"] for item in result.refused)


def test_multiple_exact_published_archive_pairs_preserve_an_explicit_choice(tmp_path):
    for date in ("20261002", "20261119"):
        name = f"DCENTOS_AML3_S21_beta{date}.tar"
        _write(tmp_path / name)
        _write(tmp_path / (name + ".sig"))
    result = locate_signed_artifact_from_mapping({"board_target": "amlogic-s21"}, search_roots=[tmp_path])
    assert result.status == ARTIFACT_STATUS_AMBIGUOUS
    assert {item["filename"] for item in result.matches} == {
        "DCENTOS_AML3_S21_beta20261002.tar", "DCENTOS_AML3_S21_beta20261119.tar"}
    assert result.next_action == "dcent package inspect <exact-archive.tar>"


def test_cli_from_facts_am2_is_plan_only(capsys):
    from dcent_toolbox.cli.commands import artifact

    ns = argparse.Namespace(
        from_facts=str(FIXTURE_AM2),
        board=None,
        search=None,
        output_format="json",
    )
    rc = artifact.run(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["board_target"] == "am2-s19jpro-zynq"
    assert payload["status"] == ARTIFACT_STATUS_MISSING
    assert payload["execution_allowed"] is False
    assert payload["fetch"] is False
    assert payload["destructive"] is False
    assert "--yes" not in (payload.get("next_action") or "")
    assert "DCENTOS_XIL3_S19jPro_beta20260617.tar" in payload["expected_filenames"]
    assert not any("am3-s21" in name for name in payload["expected_filenames"])


def test_cli_model_only_stays_ambiguous(capsys):
    from dcent_toolbox.cli.commands import artifact

    ns = argparse.Namespace(
        from_facts=str(FIXTURE_MODEL),
        board=None,
        search=None,
        output_format="json",
    )
    rc = artifact.run(ns)
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == ARTIFACT_STATUS_AMBIGUOUS
    assert payload["expected_filenames"] == []
    assert payload["fetch"] is False
    assert "--yes" not in (payload.get("next_action") or "")


def test_install_simple_json_includes_artifact(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am1-s9",
        from_facts=None,
        assume_offline=False,
        output_format="json",
    )
    install._handle_simple_plan(ns, Console(), "json")
    payload = json.loads(capsys.readouterr().out)
    assert "artifact" in payload
    art = payload["artifact"]
    assert art["board_target"] == "am1-s9"
    assert art["status"] == ARTIFACT_STATUS_MISSING
    assert art["fetch"] is False
    assert art["execution_allowed"] is False
    assert "--yes" not in (art.get("next_action") or "")
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in art["expected_filenames"]


def test_am2_does_not_name_lab_sd_image_as_signed_package():
    names = expected_filenames_for_board("am2-s19jpro-zynq")
    assert "DCENTOS_XIL3_S19jPro_beta20260617.tar" in names
    assert not any(name.endswith(".img") for name in names)
    assert not any("recovery-lab" in name for name in names)


def test_am3_bb_s19_88_does_not_name_vnish_farm_archive():
    names = expected_filenames_for_board("am3-bb-s19-88")
    assert not any("vnish" in name.lower() for name in names)
    assert names == ()


def test_cv1835_s19k_does_not_name_amlogic_sysupgrade():
    from dcent_toolbox.core.artifact_locator import _AML_S19K_TARGETS

    assert "cv1835-s19kpro" not in _AML_S19K_TARGETS
    names = expected_filenames_for_board("cv1835-s19kpro")
    assert not any("am3-s19k" in name for name in names)
    assert not any("amlogic" in name.lower() for name in names)


def test_cv1835_s19k_refuses_aml_tar_in_search(tmp_path):
    _write(tmp_path / "dcentos-sysupgrade-am3-s19kpro.tar")
    result = locate_signed_artifact_from_mapping(
        {
            "model": "S19k Pro",
            "board_family": "cv1835",
            "board_target": "cv1835-s19kpro",
        },
        search_roots=[tmp_path],
    )
    assert result.board_target == "cv1835-s19kpro"
    assert result.status in {ARTIFACT_STATUS_MISSING, ARTIFACT_STATUS_UNSUPPORTED}
    assert result.matches == ()
    assert any("am3-s19kpro" in item["filename"] for item in result.refused)
    assert "--yes" not in result.next_action
    assert result.fetch is False


def test_am2_lab_img_in_search_is_not_found(tmp_path):
    _write(tmp_path / "dcentos-am2-s19jpro-sd-recovery-lab-complete.img")
    raw = json.loads(FIXTURE_AM2.read_text(encoding="utf-8"))
    result = locate_signed_artifact_from_mapping(raw, search_roots=[tmp_path])
    assert result.status == ARTIFACT_STATUS_MISSING
    assert result.matches == ()
    assert not any(item["filename"].endswith(".img") for item in result.matches)


def test_am2_s17_has_no_invented_sysupgrade_name():
    names = expected_filenames_for_board("am2-s17")
    assert names == ()
    result = locate_signed_artifact_from_mapping({"board_target": "am2-s17"})
    assert result.status == ARTIFACT_STATUS_UNSUPPORTED
    assert result.expected_filenames == ()


def test_default_search_roots_empty_without_env(monkeypatch):
    monkeypatch.delenv("DCENT_ARTIFACT_DIR", raising=False)
    monkeypatch.delenv("DCENT_FIRMWARE_DIR", raising=False)
    assert default_search_roots() == ()


def test_install_simple_table_names_xil1(capsys):
    from rich.console import Console

    from dcent_toolbox.cli.commands import install

    ns = argparse.Namespace(
        simple=True,
        board="am1-s9",
        from_facts=None,
        assume_offline=False,
        output_format="table",
    )
    install._handle_simple_plan(ns, Console(), "table")
    text = capsys.readouterr().out
    assert "DCENTOS_XIL1_S9_beta20260617.tar" in text
    assert "--yes" not in text


def test_observations_round_trip_does_not_guess_s19j_package():
    obs = observations_from_mapping(
        json.loads(FIXTURE_MODEL.read_text(encoding="utf-8"))
    )
    assert not obs.board_target or obs.board_target == "Antminer S19j Pro"
    result = locate_signed_artifact_from_mapping(
        json.loads(FIXTURE_MODEL.read_text(encoding="utf-8"))
    )
    assert result.status == ARTIFACT_STATUS_AMBIGUOUS
