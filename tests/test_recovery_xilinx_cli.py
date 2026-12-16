from __future__ import annotations

import argparse
import json
from pathlib import Path

from dcent_toolbox.cli.commands import recovery


REPO_ROOT = Path(__file__).resolve().parents[3]


def _args(**overrides):
    values = {
        "target": "am2-xil-s19j",
        "source": None,
        "output": None,
        "execute": False,
        "acknowledge_vendor_nand_installer": False,
        "output_format": "json",
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def test_xilinx_held_default_corpus_discovery_finds_workspace() -> None:
    assert recovery._discover_corpus_root(None).resolve() == REPO_ROOT.resolve()


def test_legacy_recovery_cli_does_not_promote_documentation_to_console_proof(capsys) -> None:
    recovery.run_media(
        argparse.Namespace(
            board_target="am2-s19j",
            output=None,
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)["result"]
    assert payload["rank38_followable"] is False
    assert payload["console_proof_state"] == ("absent-no-retained-target-console-transcript")


def test_exact_xilinx_analysis_uses_held_source_and_never_writes(capsys) -> None:
    rc = recovery.run_xilinx(_args())

    payload = json.loads(capsys.readouterr().out)["result"]
    assert rc == 0
    assert payload["state"] == "exact-vendor-recovery-image-verified"
    assert payload["target"] == "am2-xil-s19j"
    assert payload["device_contact"] == "none"
    assert payload["block_device_write"] == "none"
    assert payload["external_media_write_authorized"] is False
    assert payload["operator_boot_authorized"] is False
    assert payload["vendor_nand_execution_authorized"] is False
    assert payload["dcent_payload_substitution_authorized"] is False
    assert payload["rank38_followable"] is False
    assert payload["console_proof_state"].startswith("absent-")


def test_execute_without_regular_output_refuses_before_creation(capsys) -> None:
    rc = recovery.run_xilinx(_args(execute=True))

    payload = json.loads(capsys.readouterr().out)["result"]
    assert rc == 2
    assert payload["state"] == "refused"
    assert "--execute requires --output" in payload["message"]
    assert payload["execution_state"] == "not_started"


def test_output_without_execute_is_verified_no_output_plan(tmp_path, capsys) -> None:
    output = tmp_path / "recovery.img"

    rc = recovery.run_xilinx(_args(output=str(output)))

    payload = json.loads(capsys.readouterr().out)["result"]
    assert rc == 0
    assert payload["state"] == "plan-ready-no-output"
    assert payload["success"] is True
    assert not output.exists()
    assert not (tmp_path / "recovery.img.manifest.json").exists()


def test_output_without_execute_refuses_stale_destination(tmp_path, capsys) -> None:
    output = tmp_path / "recovery.img"
    output.write_bytes(b"owned")

    rc = recovery.run_xilinx(_args(output=str(output)))

    payload = json.loads(capsys.readouterr().out)["result"]
    assert rc == 2
    assert payload["state"] == "refused"
    assert "stale output refused" in payload["message"]
    assert payload["rank38_followable"] is False
    assert payload["operator_boot_authorized"] is False
    assert output.read_bytes() == b"owned"


def test_recovery_list_includes_every_exact_xilinx_profile(capsys) -> None:
    recovery.run_list(argparse.Namespace(output_format="json"))

    payload = json.loads(capsys.readouterr().out)
    targets = {row["target"] for row in payload["producible"]}
    assert {
        "am2-xil-s19",
        "am2-xil-s19j",
        "am2-xil-s19jpro",
        "am2-xil-s19pro",
        "am2-xil-s19xp",
        "am2-xil-t19",
        "am2-xil-t21",
        "am2-xil-s21-hydro",
    } <= targets
    evidence_targets = {row["target"] for row in payload["evidence_only"]}
    assert {"am2-xil-s17", "am2-xil-t17"} <= evidence_targets


def test_exact_held_xilinx_archive_cli_is_analysis_only(capsys) -> None:
    rc = recovery.run_xilinx_held(
        argparse.Namespace(
            target="am2-s17plus",
            corpus_root=REPO_ROOT,
            output_format="json",
        )
    )

    payload = json.loads(capsys.readouterr().out)["result"]
    assert rc == 0
    assert payload["state"] == "held-vendor-media-verified-analysis-only"
    assert payload["board_target"] == "am2-s17plus"
    assert payload["archive_identity_verified"] is True
    assert payload["materialization_authorized"] is False
    assert payload["external_media_write_authorized"] is False
    assert payload["dcent_install_authorized"] is False
    assert payload["persistent_install_authorized"] is False
    assert payload["device_contact"] == "none"


def test_recovery_list_includes_all_held_xilinx_evidence_profiles(capsys) -> None:
    from dcent_toolbox.core.am2_xilinx_recovery import (
        AM2_XILINX_RECOVERY_PROFILES,
    )
    from dcent_toolbox.core.am2_xilinx_held_media_census import (
        held_xilinx_media_profiles,
    )

    recovery.run_list(argparse.Namespace(output_format="json"))

    payload = json.loads(capsys.readouterr().out)
    evidence_by_target = {row["target"]: row for row in payload["evidence_only"]}
    recovery_by_target = {row["target"]: row for row in payload["producible"]}
    for profile in held_xilinx_media_profiles():
        if profile.board_target in AM2_XILINX_RECOVERY_PROFILES:
            row = recovery_by_target[profile.board_target]
            assert row["inventory_class"] == "recovery-artifact"
            assert row["materialization_authorized"] is True
            assert row["recovery_maturity_claim"] == "exact-vendor-recovery-artifact"
            assert row["rank38_followable"] is False
            assert row["console_proof_state"].startswith("absent-")
            assert row["canonical_artifact_id"].startswith("vendor-recovery-image:sha256:")
            assert "does not establish" in row["artifact_compatibility_invariant"]
            assert profile.board_target not in evidence_by_target
        else:
            row = evidence_by_target[profile.board_target]
            assert row["registered"] is False
            assert row["materialization_authorized"] is False
            assert row["registered_policy_target"] is profile.registered_policy_target
            assert row["recovery_maturity_claim"] == "held-vendor-archive-analysis-only"
            assert row["rank38_followable"] is False


def test_duplicate_digest_rows_are_inventory_aliases_not_compatibility_claims(capsys) -> None:
    recovery.run_list(argparse.Namespace(output_format="json"))

    payload = json.loads(capsys.readouterr().out)
    rows = {row["target"]: row for row in payload["producible"]}
    expected_aliases = {
        "am2-s19pro": "am2-xil-s19pro",
        "am2-s19j": "am2-xil-s19jpro",
        "t21-xil": "am2-xil-t21",
        "s21-hydro-xil": "am2-xil-s21-hydro",
    }
    for alias, canonical in expected_aliases.items():
        assert rows[alias]["alias_of"] == canonical
        assert rows[canonical]["alias_of"] == ""
        assert rows[alias]["canonical_artifact_id"] == rows[canonical]["canonical_artifact_id"]
        assert rows[alias]["artifact_sha256"] == rows[canonical]["artifact_sha256"]
        assert "does not establish" in rows[alias]["artifact_compatibility_invariant"]
        assert rows[alias]["rank38_followable"] is False
        assert rows[canonical]["rank38_followable"] is False
        for row in (rows[alias], rows[canonical]):
            assert row["external_media_write_authorized"] is False
            assert row["operator_boot_authorized"] is False
            assert row["vendor_nand_execution_authorized"] is False
            assert row["dcent_payload_substitution_authorized"] is False
            assert row["dcent_install_authorized"] is False
            assert row["persistent_install_authorized"] is False



def test_classic_recovery_alias_cli_renders_canonical_artifact_in_all_formats(tmp_path, monkeypatch, capsys):
    import csv
    from dataclasses import replace
    import hashlib
    import io

    from dcent_toolbox.core import recovery_media as rm

    body = b"authored-classic-cli-vendor-image"
    spec = replace(rm.EXTRA_ZYNQ_MEDIA_SPECS["am1-s9"],
                   image_sha256=hashlib.sha256(body).hexdigest(), image_size=len(body))
    donor = tmp_path / spec.repository_rel_path
    donor.parent.mkdir(parents=True)
    donor.write_bytes(body)
    monkeypatch.setitem(rm.EXTRA_ZYNQ_MEDIA_SPECS, "am1-s9", spec)
    monkeypatch.setattr(rm, "repo_root_from_here", lambda: tmp_path)
    for alias in ("am1-s9i", "am1-s9j"):
        for fmt in ("json", "csv", "table"):
            recovery.run_media(argparse.Namespace(board_target=alias, output=None, output_format=fmt))
            text = capsys.readouterr().out
            if fmt == "json":
                row = json.loads(text)["result"]
                assert row["board_target"] == "am1-s9" and row["outcome"] == "plan_verified"
                assert row["rank38_followable"] is False and row["recovery_maturity_claim"] == ""
                assert row["console_proof_state"] == "absent-no-retained-target-console-transcript"
            elif fmt == "csv":
                row = next(csv.DictReader(io.StringIO(text)))
                assert row["board_target"] == "am1-s9" and row["outcome"] == "plan_verified"
                assert row["rank38_followable"] == "False" and row["recovery_maturity_claim"] == ""
            else:
                assert "PLAN: held recovery image for 'am1-s9' verified" in text
                assert "no media emitted" in text
    assert sorted(p.name for p in tmp_path.iterdir()) == ["knowledge-base"]


def test_classic_recovery_alias_help_names_controller_and_c43_boundary(capsys):
    import pytest

    parser = argparse.ArgumentParser()
    recovery.register(parser.add_subparsers())
    with pytest.raises(SystemExit) as exit_info:
        parser.parse_args(["recovery", "media", "--help"])
    assert exit_info.value.code == 0
    text = " ".join(capsys.readouterr().out.split())
    assert "Classic Zynq am1-s9i/am1-s9j" in text
    assert "S9 SE/S9k C43 profiles are separate" in text


def test_classic_recovery_list_names_aliases_without_registering_sibling_inventory(capsys):
    recovery.run_list(argparse.Namespace(output_format="json"))
    rows = {row["target"]: row for row in json.loads(capsys.readouterr().out)["producible"]}
    assert "am1-s9i" not in rows and "am1-s9j" not in rows
    classic = rows["am1-s9"]
    assert "Classic Zynq S9/S9i/S9j only" in classic["note"]
    assert "S9 SE/S9k C43 profiles" in classic["note"]
    assert classic["recovery_maturity_claim"] == "(none)" and not classic["rank38_followable"]
    assert not classic["operator_boot_authorized"] and not classic["dcent_install_authorized"]
    recovery.run_list(argparse.Namespace(output_format="table"))
    text = " ".join(capsys.readouterr().out.split())
    assert "am1-s9i/am1-s9j select the am1-s9 artifact" in text
    assert "am1-s9 / am2-s17p have no held single bootable SD image" not in text
