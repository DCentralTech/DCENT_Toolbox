from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest

from dcent_toolbox.cli.commands import package as package_command
from dcent_toolbox.core.install_package import InstallPackage


NAMES = ("firmware.dcent", "firmware.img", "firmware")
PREFIX = "sysupgrade-am3-s21"


def _archive(path: Path, *, mode: str = "w", tamper: bool = False,
             malformed: bool = False, analysis: bool = False,
             contradict: bool = False, unknown: bool = False) -> None:
    # Authored ordinary bytes only: no firmware, keys, signing or writer.
    payloads = {"kernel": b"\x27\x05\x19\x56kernel", "rootfs": b"\x27\x05\x19\x56root", "metadata": b"metadata"}
    paths = {"kernel": "kernel", "rootfs": "root", "metadata": "METADATA"}
    manifest = {
        "schema": 1, "manifest_profile": "dcentos.sysupgrade-unsigned-lab/v1",
        "product": "DCENT_OS", "family": "antminer", "package_type": "sysupgrade",
        "installable": True, "artifact_maturity": "experimental", "status": "lab_unsigned",
        "board": "am3-s21", "board_target": "am3-s21", "version": "test",
        "target_side_sysupgrade": False,
        "toolbox": {"install_mode": "host_driven_rootfs_window_lab", "target_side_sysupgrade": False},
        "payloads": {key: {"path": f"{PREFIX}/{paths[key]}", "size": len(value),
                             "sha256": hashlib.sha256(value).hexdigest()}
                     for key, value in payloads.items()},
    }
    name = f"{PREFIX}/MANIFEST.json"
    if analysis:
        name = "analysis/ANALYSIS_MANIFEST.json"
        manifest = {"schema": 1, "product": "DCENT_OS", "package_type": "offline_analysis",
                    "maturity": "NOT_IMPLEMENTED", "installable": contradict,
                    "board_target": "cv1835-s19jpro"}
    members = {name: b"{not-json" if malformed else json.dumps(manifest).encode()}
    if unknown:
        members = {"vendor/readme.txt": b"ordinary unknown archive"}
    elif not analysis:
        members.update({f"{PREFIX}/{paths[key]}": value for key, value in payloads.items()})
        if tamper:
            members[f"{PREFIX}/root"] = b"\x27\x05\x19\x56evil"
    with tarfile.open(path, mode) as archive:
        for member_name, body in members.items():
            info = tarfile.TarInfo(member_name)
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("mode", ("w", "w:gz"))
def test_sysupgrade_inspection_matches_tar_content_and_loader(tmp_path: Path, name: str, mode: str) -> None:
    reference = tmp_path / "reference.tar"
    candidate = tmp_path / name
    _archive(reference, mode=mode)
    candidate.write_bytes(reference.read_bytes())
    loaded = InstallPackage.load(candidate)
    assert loaded.manifest.board_target == "am3-s21"
    assert loaded.manifest.toolbox_install_mode == "host_driven_rootfs_window_lab"
    expected = package_command.inspect_package(reference)
    actual = package_command.inspect_package(candidate)
    # The filename changes only the presentation paths, never validation.
    for result in (expected, actual):
        assert result["package_family"] == "DCENT_OS"
        assert result["package_type"] == "sysupgrade"
        assert result["sha_status"] == "ok"
        assert result["valid"] is False
        assert result["signature_status"] == "unsigned"
        assert result["next_step_state"] == "blocked_local_invalid"
        assert result["device_contact"] == "none"
        assert "does not carry persistent-install authority" in result["detail"]
    assert {k: v for k, v in actual.items() if k not in {"input_path", "recommended_command"}} == {
        k: v for k, v in expected.items() if k not in {"input_path", "recommended_command"}
    }


@pytest.mark.parametrize("name", NAMES)
def test_renamed_sysupgrade_keeps_payload_hash_refusal(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    _archive(path, tamper=True)
    result = package_command.inspect_package(path)
    assert result["package_type"] == "sysupgrade"
    assert result["valid"] is False
    assert result["sha_status"] != "ok"
    assert any(row["sha_status"] != "ok" for row in result["payloads"])
    assert result["next_step_state"] == "blocked_local_invalid"


@pytest.mark.parametrize("name", NAMES)
def test_recognized_malformed_manifest_is_not_laundered_into_other_format(tmp_path: Path, name: str) -> None:
    path = tmp_path / name
    _archive(path, malformed=True)
    result = package_command.inspect_package(path)
    assert result["valid"] is False
    assert "Invalid typed artifact contract" in result["detail"]
    assert "not a DCENT_axe manifest" not in result["detail"]


def test_other_tar_has_no_sysupgrade_admission(tmp_path: Path) -> None:
    path = tmp_path / "vendor.dcent"
    _archive(path, unknown=True)
    assert package_command._maybe_inspect_dcentos_sysupgrade_tar(path) is None
    result = package_command.inspect_package(path)
    assert result["valid"] is False
    assert result["package_family"] == ""


def test_renamed_offline_contract_stays_noninstallable(tmp_path: Path) -> None:
    path = tmp_path / "analysis.dcent"
    _archive(path, analysis=True)
    result = package_command.inspect_package(path)
    assert result["validity"] == "valid_noninstallable"
    assert result["package_type"] == "offline_analysis"
    assert result["installable"] is False
    assert result["signature_status"] == "not_verified"
    assert result["next_step_state"] == "blocked_noninstallable_artifact"


def test_contradictory_offline_contract_keeps_typed_refusal(tmp_path: Path) -> None:
    path = tmp_path / "analysis.dcent"
    _archive(path, analysis=True, contradict=True)
    result = package_command.inspect_package(path)
    assert result["valid"] is False
    assert "Invalid typed artifact contract" in result["detail"]


def test_raw_axis_payload_keeps_existing_fallthrough(tmp_path: Path) -> None:
    path = tmp_path / "dcentaxe-fixture-update.bin"
    path.write_bytes(b"ordinary non-tar fixture")
    assert package_command._maybe_inspect_dcentos_sysupgrade_tar(path) is None
    result = package_command.inspect_package(path)
    assert result["valid"] is False
    assert "Invalid typed artifact contract" not in result["detail"]


def test_explicit_broken_tar_keeps_existing_archive_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.tar"
    path.write_bytes(b"ordinary non-tar fixture")
    result = package_command.inspect_package(path)
    assert result["valid"] is False
    assert "Invalid typed artifact contract" in result["detail"]
