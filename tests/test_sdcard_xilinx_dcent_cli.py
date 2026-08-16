# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import SimpleNamespace

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core.am2_xilinx_recovery import AM2_XILINX_RECOVERY_PROFILES


def _args(**overrides) -> SimpleNamespace:
    values = {
        "output_format": "json",
        "board_target": "am2-xil-s19pro",
        "source": "C:/held/source.tar.gz",
        "ramdisk": "C:/payload/dcent.uimg",
        "ramdisk_manifest": None,
        "payload_board_target": "am2-s19pro",
        "output": "C:/output/dcent.img",
        "dry_run": False,
        "accept_experimental_xilinx_media": False,
        "observed_hardware_target": "",
        "device": None,
        "xilinx_write_yes": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _result(success: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        to_dict=lambda: {
            "state": "experimental-host-artifact-generated-readback-verified",
            "success": success,
            "target": "am2-xil-s19pro",
            "payload_board_target": "am2-s19pro",
            "maturity": "Experimental",
            "output_path": "C:/output/dcent.img",
            "output_image_sha256": "a" * 64,
            "device_contact": "none",
            "block_device_write": "none",
            "ramdisk_manifest_binding_verified": True,
            "init_surface_allowlist_verified": True,
            "ramdisk_provenance_verified": False,
            "external_media_policy_contract_verified": False,
            "experimental_operator_boot_authorized": False,
            "hardware_identity_binding": "operator-asserted-exact-target:am2-xil-s19pro",
            "signature_trust_verified": False,
            "detached_signature_state": "stale-signature-static-rsa-bypass",
            "persistent_storage_write_authorized": False,
            "cold_boot_witnessed": False,
            "message": "built",
        }
    )


def test_parser_exposes_every_complete_xilinx_profile() -> None:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    sdcard.register(subparsers)
    action = next(
        item
        for item in subparsers.choices["sdcard"]._actions
        if isinstance(item, argparse._SubParsersAction)
    )
    target_parser = action.choices["xilinx-dcent"]
    target_action = next(item for item in target_parser._actions if item.dest == "board_target")
    expected = {
        target
        for target, profile in AM2_XILINX_RECOVERY_PROFILES.items()
        if profile.source_form in {"raw-disk", "tar-gzip-raw-disk"}
        and profile.dcent_build_target
    }
    assert set(target_action.choices) == expected


def test_cli_dry_run_passes_exact_inputs_without_writer(monkeypatch, capsys) -> None:
    observed: dict[str, object] = {}

    def fake_prepare(target, source, ramdisk, output, **kwargs):
        observed.update(
            target=target,
            source=source,
            ramdisk=ramdisk,
            output=output,
            **kwargs,
        )
        return _result()

    async def forbidden_writer(*args, **kwargs):
        raise AssertionError("dry-run must not call the raw-media writer")

    monkeypatch.setattr(sdcard, "prepare_am2_xilinx_dcent_media", fake_prepare)
    monkeypatch.setattr(sdcard, "write_sdcard", forbidden_writer)
    sdcard.run_xilinx_dcent(
        _args(
            dry_run=True,
            device=r"\\.\PhysicalDrive9",
            ramdisk_manifest="C:/payload/dcent.uimg.manifest.json",
        )
    )
    document = json.loads(capsys.readouterr().out)["result"]
    assert observed["execute"] is False
    assert observed["payload_board_target"] == "am2-s19pro"
    assert observed["dcent_ramdisk_manifest_path"] == Path(
        "C:/payload/dcent.uimg.manifest.json"
    )
    assert document["state"] == "experimental-media-acknowledgement-required"
    assert document["block_device_write"] == "none"


def test_cli_requires_ack_before_physical_writer(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        sdcard, "prepare_am2_xilinx_dcent_media", lambda *args, **kwargs: _result(False)
    )

    async def forbidden_writer(*args, **kwargs):
        raise AssertionError("writer must not run before explicit acknowledgement")

    monkeypatch.setattr(sdcard, "write_sdcard", forbidden_writer)
    sdcard.run_xilinx_dcent(_args(device=r"\\.\PhysicalDrive9"))
    document = json.loads(capsys.readouterr().out)["result"]
    assert document["state"] == "experimental-media-acknowledgement-required"
    assert document["success"] is False


def test_cli_verified_artifact_flows_through_guarded_writer(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        sdcard, "prepare_am2_xilinx_dcent_media", lambda *args, **kwargs: _result()
    )
    observed: dict[str, object] = {}

    async def fake_writer(image: Path, device: str, **kwargs):
        observed.update(image=image, device=device, **kwargs)
        return SimpleNamespace(success=True, manifest={"verified": True}, errors=[])

    monkeypatch.setattr(sdcard, "write_sdcard", fake_writer)
    device = r"\\.\PhysicalDrive9"
    sdcard.run_xilinx_dcent(
        _args(
            device=device,
            accept_experimental_xilinx_media=True,
            observed_hardware_target="am2-xil-s19pro",
            xilinx_write_yes=True,
        )
    )
    document = json.loads(capsys.readouterr().out)["result"]
    assert observed["device"] == device
    assert observed["expected_sha256"] == "a" * 64
    assert observed["verify"] is True
    assert observed["yes"] is True
    assert document["state"] == "experimental-media-written-sampled-readback-verified"
    assert document["block_device_write"] == "complete-sampled-readback-verified"
    assert document["experimental_operator_boot_authorized"] is False
    assert document["persistent_storage_write_authorized"] is False
    assert document["cold_boot_witnessed"] is False


def test_cli_reports_partial_card_write_and_reimage_warning(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        sdcard, "prepare_am2_xilinx_dcent_media", lambda *args, **kwargs: _result()
    )

    async def failed_writer(*args, **kwargs):
        return SimpleNamespace(
            success=False,
            bytes_written=4096,
            plan={"image_size_bytes": 52_429_312},
            manifest={"bytes_written": 4096, "success": False},
            errors=["injected short write"],
        )

    monkeypatch.setattr(sdcard, "write_sdcard", failed_writer)
    sdcard.run_xilinx_dcent(
        _args(
            device=r"\\.\PhysicalDrive9",
            accept_experimental_xilinx_media=True,
            observed_hardware_target="am2-xil-s19pro",
        )
    )
    document = json.loads(capsys.readouterr().out)["result"]
    assert document["success"] is False
    assert document["device_contact"] == "removable-media-write-attempted"
    assert document["block_device_write"] == "partial-write-failed"
    assert document["bytes_written"] == 4096
    assert "reimage" in document["message"]
