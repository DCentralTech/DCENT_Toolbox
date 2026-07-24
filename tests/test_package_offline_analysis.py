from __future__ import annotations

import csv
import io
import json
import tarfile
from pathlib import Path

from rich.console import Console

from dcent_toolbox.cli.commands import package as package_command


def _analysis_manifest(**overrides: object) -> bytes:
    manifest: dict[str, object] = {
        "schema": 1,
        "product": "DCENT_OS",
        "package_type": "offline_analysis",
        "maturity": "NOT_IMPLEMENTED",
        "installable": False,
        "board_target": "cv1835-s19jpro",
    }
    manifest.update(overrides)
    return json.dumps(manifest).encode("utf-8")


def _write_analysis_tar(path: Path, manifest: bytes | None = None) -> None:
    with tarfile.open(path, "w") as archive:
        payload = manifest if manifest is not None else _analysis_manifest()
        info = tarfile.TarInfo(
            "dcentos-offline-analysis-cv1835-s19jpro/ANALYSIS_MANIFEST.json"
        )
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))

        reference = b"offline evidence only"
        info = tarfile.TarInfo(
            "dcentos-offline-analysis-cv1835-s19jpro/rootfs-reference.cpio.gz"
        )
        info.size = len(reference)
        archive.addfile(info, io.BytesIO(reference))


def test_package_inspect_reports_typed_offline_analysis_without_trust_claims(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "dcentos-offline-analysis-cv1835-s19jpro.tar"
    _write_analysis_tar(artifact)

    result = package_command.inspect_package(artifact)

    assert result["valid"] is True
    assert result["validity"] == "valid_noninstallable"
    assert result["package_family"] == "DCENT_OS"
    assert result["product"] == "DCENT_OS"
    assert result["package_type"] == "offline_analysis"
    assert result["artifact_kind"] == "offline_analysis"
    assert result["maturity"] == "not_implemented"
    assert result["installable"] is False
    assert result["board_target"] == "cv1835-s19jpro"
    assert result["signature_status"] == "not_verified"
    assert result["sha_status"] == "not_verified"
    assert result["next_step_state"] == "blocked_noninstallable_artifact"
    assert result["device_contact"] == "none"
    assert "did not verify payload digests" in result["detail"]
    assert "no install, OTA, flash" in result["recommended_command"]


def test_package_inspect_offline_analysis_csv_and_table_are_explicit(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "analysis.tar"
    _write_analysis_tar(artifact)
    result = package_command.inspect_package(artifact)

    csv_row = next(csv.DictReader(io.StringIO(package_command._format_csv(result))))
    assert csv_row["product"] == "DCENT_OS"
    assert csv_row["package_type"] == "offline_analysis"
    assert csv_row["artifact_kind"] == "offline_analysis"
    assert csv_row["maturity"] == "not_implemented"
    assert csv_row["installable"] == "False"
    assert csv_row["signature_status"] == "not_verified"

    output = io.StringIO()
    console = Console(file=output, color_system=None, width=160)
    package_command._print_table(console, result)
    rendered = output.getvalue()
    assert "Product" in rendered and "DCENT_OS" in rendered
    assert "Artifact kind" in rendered and "offline_analysis" in rendered
    assert "Maturity" in rendered and "not_implemented" in rendered
    assert "Installable" in rendered and "false" in rendered
    assert "Signature" in rendered and "not_verified" in rendered


def test_package_inspect_accepts_extracted_analysis_manifest(tmp_path: Path) -> None:
    manifest = tmp_path / "ANALYSIS_MANIFEST.json"
    manifest.write_bytes(_analysis_manifest())

    result = package_command.inspect_package(manifest)

    assert result["validity"] == "valid_noninstallable"
    assert result["artifact_kind"] == "offline_analysis"
    assert result["installable"] is False


def test_package_inspect_is_content_based_for_renamed_offline_archive(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "misleading-firmware.bin"
    _write_analysis_tar(artifact)

    result = package_command.inspect_package(artifact)

    assert result["artifact_kind"] == "offline_analysis"
    assert result["installable"] is False
    assert result["next_step_state"] == "blocked_noninstallable_artifact"


def test_package_inspect_rejects_contradictory_analysis_contract(
    tmp_path: Path,
) -> None:
    artifact = tmp_path / "contradictory.tar"
    _write_analysis_tar(artifact, _analysis_manifest(installable=True))

    result = package_command.inspect_package(artifact)

    assert result["valid"] is False
    assert result["next_step_state"] == "blocked_local_invalid"
    assert "Invalid typed artifact contract" in result["detail"]
    assert "installable false" in result["detail"]
    assert "Manifest not found" not in result["detail"]
