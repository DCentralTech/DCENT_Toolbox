# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import subprocess
from types import SimpleNamespace

import pytest

from dcent_toolbox.cli.commands import package
from dcent_toolbox.core import lifecycle
from dcent_toolbox.core.lifecycle import LifecycleStage


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    package.register(subparsers)
    return parser


def test_profile_list_is_exact_no_contact_and_not_install_authority(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(package, "__file__", "/site/dcent_toolbox/cli/commands/package.py")
    def _forbidden(*args, **kwargs):
        raise AssertionError("AM3-BB profile list attempted contact or helper execution")

    monkeypatch.setattr(socket, "socket", _forbidden)
    monkeypatch.setattr(subprocess, "run", _forbidden)
    monkeypatch.setattr(subprocess, "Popen", _forbidden)
    args = _parser().parse_args(["package", "am3-bb-evidence", "--list", "--json"])

    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["kind"] == "am3_bb_evidence_profile_list"
    assert result["route_kind"] == "evidence-analysis"
    assert result["device_contact_authorized"] is False
    assert result["block_device_write_authorized"] is False
    assert result["persistent_install_authorized"] is False
    rows = {row["board_target"]: row for row in result["profiles"]}
    assert set(rows) == {
        "am3-bb-s19-88",
        "am3-bb-s19j",
        "am3-bb-s19j-plus",
        "am3-bb-s19jpro",
        "am3-bb-s19jpro-a",
        "am3-bb-s19jpro-plus",
    }
    assert all(row["route_kind"] == "vendor-host-artifact" for row in rows.values())
    assert rows["am3-bb-s19-88"]["dcent_route_kind"] == "none"
    assert rows["am3-bb-s19j"]["dcent_route_kind"] == "none"
    assert rows["am3-bb-s19j-plus"]["dcent_route_kind"] == "none"
    assert rows["am3-bb-s19j-plus"]["block_device_write_authorized"] is False
    assert rows["am3-bb-s19j-plus"]["persistent_install_authorized"] is False
    assert rows["am3-bb-s19jpro"]["dcent_route_kind"] == ("external-removable-media")
    for target in ("am3-bb-s19jpro-a", "am3-bb-s19jpro-plus"):
        row = rows[target]
        assert row["dcent_route_kind"] == "none"
        assert row["vnish_nand_archive"].endswith("bb-nand-v1.2.6-rc5-install.tar.gz")
        assert row["stock_recovery_held"] is False
        assert row["block_device_write_authorized"] is False
        assert row["persistent_install_authorized"] is False


@pytest.mark.parametrize("arguments", (
    ("am3-bb-evidence", "am3-bb-s19jpro"),
    ("cv1835-variant-evidence",),
))
def test_missing_corpus_gets_a_local_usage_hint(arguments, capsys, monkeypatch):
    from dcent_toolbox.core import s19k_aml_first_install

    monkeypatch.setattr(package, "__file__", "/site/dcent_toolbox/cli/commands/package.py")
    monkeypatch.setattr(s19k_aml_first_install, "find_workspace_root", lambda: None)
    args = _parser().parse_args(["package", *arguments, "--json"])
    assert args.func(args) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["state"] == "evidence-refused"
    assert payload["device_contact"] == "none"
    assert "Specify --corpus-root" in payload["blockers"][0]


def test_exact_target_is_required_without_list(
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = _parser().parse_args(["package", "am3-bb-evidence", "--json"])

    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "evidence-refused"
    assert result["route_kind"] == "evidence-analysis"
    assert result["persistent_install_authorized"] is False
    assert "exact target is required" in result["blockers"][0]


def test_analysis_route_keeps_vendor_and_dcent_routes_distinct(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = SimpleNamespace(
        to_dict=lambda: {
            "board_target": "am3-bb-s19jpro",
            "state": "exact-vendor-evidence-verified",
            "proof_ceiling": "vendor source only",
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
        }
    )
    monkeypatch.setattr(package, "analyze_am3_bb_install_evidence", lambda *a, **k: fake)
    args = _parser().parse_args(
        [
            "package",
            "am3-bb-evidence",
            "am3-bb-s19jpro",
            "--corpus-root",
            str(tmp_path),
            "--json",
        ]
    )

    assert args.func(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["route_kind"] == "evidence-analysis"
    assert result["dcent_route_kind"] == "external-removable-media"
    assert result["vendor_host_artifact"] is None
    assert result["vendor_host_artifact_is_dcentos"] is False
    assert result["block_device_write_authorized"] is False
    assert result["persistent_install_authorized"] is False


def test_vendor_materializer_requires_ack_and_remains_host_only(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = SimpleNamespace(
        to_dict=lambda: {
            "board_target": "am3-bb-s19j",
            "state": "exact-vendor-evidence-verified",
            "proof_ceiling": "vendor source only",
            "persistent_install_authorized": False,
            "device_contact": "none",
            "network_contact": "none",
        }
    )
    monkeypatch.setattr(package, "analyze_am3_bb_install_evidence", lambda *a, **k: fake)
    output = tmp_path / "vendor.img"
    args = _parser().parse_args(
        [
            "package",
            "am3-bb-evidence",
            "am3-bb-s19j",
            "--corpus-root",
            str(tmp_path),
            "--vendor-image-output",
            str(output),
            "--json",
        ]
    )

    assert args.func(args) == 2
    refused = json.loads(capsys.readouterr().out)
    assert refused["route_kind"] == "vendor-host-artifact"
    assert refused["block_device_write_authorized"] is False
    assert "acknowledgement" in refused["blockers"][0]
    assert not output.exists()

    calls: list[dict[str, object]] = []

    def _materialize(*args, **kwargs):
        calls.append(kwargs)
        return {
            "artifact_kind": "exact-held-vendor-sd-image",
            "output": str(output),
            "block_device_write": "none",
            "persistent_install_authorized": False,
        }

    monkeypatch.setattr(package, "materialize_am3_bb_vendor_sd_image", _materialize)
    args = _parser().parse_args(
        [
            "package",
            "am3-bb-evidence",
            "am3-bb-s19j",
            "--corpus-root",
            str(tmp_path),
            "--vendor-image-output",
            str(output),
            "--accept-vendor-artifact",
            "--json",
        ]
    )
    assert args.func(args) == 0
    accepted = json.loads(capsys.readouterr().out)
    assert calls == [{"board_target": "am3-bb-s19j", "accept_vendor_artifact": True}]
    assert accepted["route_kind"] == "vendor-host-artifact"
    assert accepted["vendor_host_artifact_is_dcentos"] is False
    assert accepted["block_device_write_authorized"] is False
    assert accepted["persistent_install_authorized"] is False


def test_list_cannot_be_combined_with_output(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    args = _parser().parse_args(
        [
            "package",
            "am3-bb-evidence",
            "--list",
            "--vendor-image-output",
            str(tmp_path / "vendor.img"),
            "--json",
        ]
    )
    assert args.func(args) == 2
    result = json.loads(capsys.readouterr().out)
    assert "cannot be combined" in result["blockers"][0]


def test_package_lifecycle_is_compatibility_not_install() -> None:
    stages = lifecycle.classify_command("package")
    assert LifecycleStage.IDENTIFICATION in stages
    assert LifecycleStage.COMPATIBILITY_VERIFICATION in stages
    assert LifecycleStage.FIRMWARE_COMPATIBILITY in stages
    assert LifecycleStage.INSTALL not in stages
