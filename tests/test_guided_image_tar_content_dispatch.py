# SPDX-License-Identifier: GPL-3.0-only
"""Guided dispatch follows tar contents without granting install authority.

All archives are authored small ordinary byte fixtures. There are no firmware
inputs, signing keys, network calls, subprocesses or physical device operations.
A guided handoff delegates to the unchanged package and detected-target gates;
it does not mean the fixture is signed or installable on a miner.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from rich.console import Console

from dcent_toolbox.cli.commands import package as package_command
from dcent_toolbox.core import guided_install, installer
from dcent_toolbox.core.artifact_contract import (
    ArtifactInspectionError,
    NonInstallableArtifactError,
)
from dcent_toolbox.core.install_package import (
    DEFAULT_RELEASE_PUBKEY_HEX,
    InstallPackage,
)

SUFFIXES = (".img", ".dd", ".iso")
PREFIX = "sysupgrade-am1-s9"


def _archive(path: Path, *, mode="w", malformed=False, tamper=False,
             analysis=False, invalid_signature=False):
    payloads = {"kernel": b"kernel", "rootfs": b"hsqsroot", "metadata": b"metadata"}
    names = {"kernel": "kernel", "rootfs": "root", "metadata": "METADATA"}
    if invalid_signature:
        # Only the already-public trusted pin is projected; no private key or signing.
        payloads["verification_key"] = (DEFAULT_RELEASE_PUBKEY_HEX + "\n").encode()
        names["verification_key"] = "release_ed25519.pub"
    manifest = {
        "schema": 1,
        "manifest_profile": ("dcentos.sysupgrade-authority/v1" if invalid_signature
                             else "dcentos.sysupgrade-unsigned-lab/v1"),
        "product": "DCENT_OS", "family": "am1", "package_type": "sysupgrade",
        "installable": True, "artifact_maturity": "experimental",
        "status": "release" if invalid_signature else "lab_unsigned",
        "board": "am1-s9", "board_target": "am1-s9", "version": "dispatch-test",
        "payloads": {
            key: {"path": f"{PREFIX}/{names[key]}", "size": len(data),
                  "sha256": hashlib.sha256(data).hexdigest()}
            for key, data in payloads.items()
        },
    }
    members = {f"{PREFIX}/{names[key]}": data for key, data in payloads.items()}
    members[f"{PREFIX}/MANIFEST.json"] = (b"{not-json" if malformed
                                         else json.dumps(manifest).encode())
    if tamper:
        members[f"{PREFIX}/root"] = b"hsqsEVIL"
    if invalid_signature:
        members[f"{PREFIX}/MANIFEST.sig"] = bytes(64)
    if analysis:
        members = {"analysis/ANALYSIS_MANIFEST.json": json.dumps({
            "schema": 1, "product": "DCENT_OS", "package_type": "offline_analysis",
            "maturity": "NOT_IMPLEMENTED", "installable": False,
            "board_target": "cv1835-s19jpro",
        }).encode()}
    with tarfile.open(path, mode) as archive:
        for name, data in members.items():
            member = tarfile.TarInfo(name)
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))


def _assert_local_package(path):
    observed = guided_install.resolve_image(str(path))
    assert observed.kind == "local_file"
    assert observed.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert guided_install.compat_verdict_for_image(observed).state == "target_driven"
    return observed


@pytest.mark.parametrize("suffix", SUFFIXES)
@pytest.mark.parametrize("mode", ("w", "w:gz"))
def test_tar_content_precedes_sd_suffix_without_authority(tmp_path, capsys, suffix, mode):
    reference = tmp_path / "reference.tar"
    candidate = tmp_path / ("renamed" + suffix)
    _archive(reference, mode=mode)
    candidate.write_bytes(reference.read_bytes())
    resolution = _assert_local_package(candidate)
    baseline = InstallPackage.load(reference)
    observed = InstallPackage.load(candidate)
    assert resolution.sha256 == observed.source_archive_sha256 == baseline.source_archive_sha256
    assert observed.manifest == baseline.manifest
    assert observed.rootfs == baseline.rootfs
    assert observed.signature_status == "unsigned"
    assert observed.board_identity_signed is False
    # Existing model matching still refuses this package for a different controller.
    assert installer._package_target_matches_detected(observed.manifest.board_target, "am1-s9")
    assert not installer._package_target_matches_detected(observed.manifest.board_target, "am2-s19pro")
    inspection = package_command.inspect_package(candidate)
    assert inspection["signature_status"] == "unsigned"
    assert inspection["valid"] is False
    assert inspection["next_step_state"] == "blocked_local_invalid"
    assert "does not carry persistent-install authority" in inspection["detail"]
    args = argparse.Namespace(targets=["192.0.2.9"], source="auto", firmware=None,
                              image=str(candidate), dry_run=True, yes=False)
    assert guided_install.handle_image_flag(args, Console(file=io.StringIO()), "json", str(candidate)) is False
    report = json.loads(capsys.readouterr().out)
    assert report["fall_through_to_standard_pipeline"]
    assert args.firmware == str(candidate) and args.image is None
    assert args.dry_run is True and args.yes is False


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_raw_sd_suffix_keeps_no_standard_pipeline_handoff(tmp_path, capsys, suffix):
    image = tmp_path / ("raw-card" + suffix)
    # Independent synthetic MBR: active FAT32 partition spans sectors 1..127.
    # The nonzero MBR is neither a zero tar terminator nor a valid tar header.
    raw = bytearray(64 * 1024)
    raw[446] = 0x80
    raw[450] = 0x0C
    raw[454:458] = (1).to_bytes(4, "little")
    raw[458:462] = (127).to_bytes(4, "little")
    raw[510:512] = b"\x55\xaa"
    image.write_bytes(raw)
    resolution = guided_install.resolve_image(str(image))
    assert resolution.kind == "local_sd_media"
    assert guided_install.build_guided_plan(str(image)).execute_command == ""
    args = argparse.Namespace(targets=["192.0.2.9"], source="auto", firmware=None,
                              image=str(image), dry_run=True, yes=False)
    assert guided_install.handle_image_flag(args, Console(file=io.StringIO()), "json", str(image)) is True
    report = json.loads(capsys.readouterr().out)
    assert report["fall_through_to_standard_pipeline"] is False
    assert args.firmware is None and args.image == str(image)


@pytest.mark.parametrize("suffix", SUFFIXES)
@pytest.mark.parametrize("fault", ("malformed", "tamper"))
def test_tar_dispatch_keeps_manifest_and_payload_refusal(tmp_path, suffix, fault):
    image = tmp_path / (fault + suffix)
    _archive(image, **{fault: True})
    _assert_local_package(image)
    with pytest.raises((ArtifactInspectionError, NonInstallableArtifactError, ValueError)):
        InstallPackage.load(image)
    inspection = package_command.inspect_package(image)
    assert inspection["valid"] is False
    assert inspection["next_step_state"] == "blocked_local_invalid"
    if fault == "malformed":
        assert "Invalid typed artifact contract" in inspection["detail"]
    else:
        assert inspection["sha_status"] != "ok"


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_tar_dispatch_keeps_offline_analysis_noninstallable(tmp_path, suffix):
    image = tmp_path / ("analysis" + suffix)
    _archive(image, analysis=True)
    _assert_local_package(image)
    with pytest.raises(NonInstallableArtifactError):
        InstallPackage.load(image)
    inspection = package_command.inspect_package(image)
    assert inspection["validity"] == "valid_noninstallable"
    assert inspection["installable"] is False
    assert inspection["signature_status"] == "not_verified"
    assert inspection["next_step_state"] == "blocked_noninstallable_artifact"


@pytest.mark.parametrize("suffix", SUFFIXES)
def test_tar_dispatch_keeps_invalid_signature_refusal(tmp_path, monkeypatch, suffix):
    image = tmp_path / ("invalid-signature" + suffix)
    _archive(image, invalid_signature=True)
    monkeypatch.setenv("DCENT_RELEASE_PUBKEY_HEX", DEFAULT_RELEASE_PUBKEY_HEX)
    monkeypatch.delenv("DCENT_RELEASE_PUBKEY_FILE", raising=False)
    _assert_local_package(image)
    observed = InstallPackage.load(image)
    assert observed.signature_status == "invalid"
    assert observed.board_identity_signed is False
    assert any("signature INVALID" in error for error in observed.validate())
    inspection = package_command.inspect_package(image)
    assert inspection["valid"] is False
    assert inspection["signature_status"] == "invalid"
    assert inspection["next_step_state"] == "blocked_local_invalid"
