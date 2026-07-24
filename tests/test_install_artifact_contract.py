from __future__ import annotations

import argparse
import io
import json
import tarfile
from pathlib import Path

from dcent_toolbox.cli.commands import install


def _offline_analysis_tar(path: Path) -> None:
    manifest = json.dumps(
        {
            "schema": 1,
            "product": "DCENT_OS",
            "package_type": "offline_analysis",
            "maturity": "NOT_IMPLEMENTED",
            "installable": False,
            "board_target": "cv1835-s19jpro",
        }
    ).encode()
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo("bundle/ANALYSIS_MANIFEST.json")
        info.size = len(manifest)
        archive.addfile(info, io.BytesIO(manifest))


def test_install_rejects_offline_analysis_before_target_resolution(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    artifact = tmp_path / "dcentos-offline-analysis-cv1835-s19jpro.tar"
    _offline_analysis_tar(artifact)

    def forbidden_get_targets(_args):
        raise AssertionError("target resolution must not run for a noninstallable artifact")

    monkeypatch.setattr(install, "get_targets", forbidden_get_targets)
    args = argparse.Namespace(
        firmware=str(artifact),
        targets=["192.0.2.20"],
        output_format="json",
        simple=False,
        list_routes=False,
        route=None,
        explain_only=False,
        revert_to_stock=False,
        auto_unlock=True,
        yes=True,
        confirm_non_fan_install=False,
    )

    install.run(args)

    result = json.loads(capsys.readouterr().out)
    assert result["state"] == "blocked"
    assert result["errors"][0]["code"] == "artifact_not_installable"
    assert "offline_analysis" in result["errors"][0]["message"]


def test_install_uses_content_not_bin_suffix_before_target_resolution(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    artifact = tmp_path / "misleading-update.bin"
    _offline_analysis_tar(artifact)

    def forbidden_get_targets(_args):
        raise AssertionError("renaming a tar must not defer semantic inspection")

    monkeypatch.setattr(install, "get_targets", forbidden_get_targets)
    args = argparse.Namespace(
        firmware=str(artifact),
        targets=["192.0.2.21"],
        output_format="json",
        simple=False,
        list_routes=False,
        route=None,
        explain_only=False,
        revert_to_stock=False,
        auto_unlock=True,
        yes=True,
        confirm_non_fan_install=False,
    )

    install.run(args)

    result = json.loads(capsys.readouterr().out)
    assert result["errors"][0]["code"] == "artifact_not_installable"


def test_unsigned_esp_image_is_refused_before_target_probe(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    artifact = tmp_path / "unsigned-update.bin"
    artifact.write_bytes(b"\xe9" + b"\x00" * 1023)

    def forbidden_get_targets(_args):
        raise AssertionError("unsigned ESP input must fail before target resolution")

    monkeypatch.setattr(install, "get_targets", forbidden_get_targets)
    args = argparse.Namespace(
        firmware=str(artifact),
        targets=["192.0.2.22"],
        output_format="json",
        simple=False,
        list_routes=False,
        route=None,
        explain_only=False,
        revert_to_stock=False,
        auto_unlock=False,
        yes=True,
        confirm_non_fan_install=False,
    )

    install.run(args)

    result = json.loads(capsys.readouterr().out)
    assert result["errors"][0]["code"] == "esp_artifact_refused"
    assert "before target probe" in result["errors"][0]["message"]
