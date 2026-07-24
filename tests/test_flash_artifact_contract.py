from __future__ import annotations

import argparse
import io
import json
import tarfile
from pathlib import Path

from dcent_toolbox.cli.commands import flash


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
        info = tarfile.TarInfo("dcentos-offline-analysis/ANALYSIS_MANIFEST.json")
        info.size = len(manifest)
        archive.addfile(info, io.BytesIO(manifest))


def _args(firmware: Path) -> argparse.Namespace:
    return argparse.Namespace(
        firmware=str(firmware),
        targets=["192.0.2.10"],
        output_format="table",
        dry_run=False,
        yes=True,
        serial=None,
        list_ports=False,
    )


def test_raw_flash_refuses_offline_analysis_before_target_resolution(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    artifact = tmp_path / "dcentos-offline-analysis-cv1835-s19jpro.tar"
    _offline_analysis_tar(artifact)

    def forbidden_get_targets(_args):
        raise AssertionError("target resolution must not run for a noninstallable artifact")

    monkeypatch.setattr(flash, "get_targets", forbidden_get_targets)

    flash.run(_args(artifact))

    output = capsys.readouterr().out
    assert "offline_analysis" in output
    assert "non-installable" in output
    assert "not_started" in output


def test_raw_flash_refuses_unreadable_tar_before_target_resolution(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    artifact = tmp_path / "not-really-firmware.tar"
    artifact.write_bytes(b"not a tar archive")

    def forbidden_get_targets(_args):
        raise AssertionError("target resolution must not run for an unreadable archive")

    monkeypatch.setattr(flash, "get_targets", forbidden_get_targets)

    flash.run(_args(artifact))

    output = capsys.readouterr().out
    assert "not a readable tar package" in output
