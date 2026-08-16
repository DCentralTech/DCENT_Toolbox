# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from dcent_toolbox.cli.commands import sdcard
from dcent_toolbox.core import am2_external_media


def _args(**overrides) -> SimpleNamespace:
    values = {
        "output_format": "json",
        "build_args": [],
        "board_target": "am2-s17p",
        "dry_run": False,
        "artifacts": None,
        "payload_tar": None,
        "payload_dir": None,
        "bitstream": None,
        "xil_config": None,
        "size_mb": None,
        "device": None,
        "accept_lab_media": False,
        "am2_write_yes": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _built_result(target: str = "am2-s17p") -> dict[str, object]:
    return {
        "board_target": target,
        "state": "artifact_built",
        "success": True,
        "proof_scope": "local_artifact_only",
        "device_contact": "none",
        "block_device_write": "none",
        "persistent_install_authorized": False,
        "nand_mutation_authorized": False,
        "external_media_mode": "boot_only",
        "external_media_maturity": "artifact_generated",
        "external_media_authorization": "lab_only",
        "image_path": "C:/tmp/am2.img",
        "image_sha256": "a" * 64,
        "message": "built",
        "next_step": "write only after lab acknowledgement",
    }


def test_cli_dry_run_uses_typed_target_and_inputs(
    monkeypatch, capsys
) -> None:
    observed: dict[str, object] = {}

    def fake_prepare(target, **kwargs):
        observed.update(target=target, **kwargs)
        result = _built_result(target)
        result.update(state="donor_verified_build_ready", success=True)
        return result

    monkeypatch.setattr(am2_external_media, "prepare_am2_external_media", fake_prepare)
    sdcard.run_am2_build(_args(dry_run=True, board_target="am2-s19pro"))
    document = json.loads(capsys.readouterr().out)
    assert observed["target"] == "am2-s19pro"
    assert observed["execute"] is False
    assert document["state"] == "donor_verified_build_ready"
    assert document["device_contact"] == "none"


def test_cli_device_request_requires_explicit_lab_ack_before_writer(
    monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        am2_external_media,
        "prepare_am2_external_media",
        lambda target, **kwargs: _built_result(target),
    )

    async def forbidden_writer(*args, **kwargs):
        raise AssertionError("writer must not run before --accept-lab-media")

    monkeypatch.setattr(sdcard, "write_sdcard", forbidden_writer)
    sdcard.run_am2_build(_args(device=r"\\.\PhysicalDrive9"))
    document = json.loads(capsys.readouterr().out)
    assert document["state"] == "lab_ack_required"
    assert document["success"] is False
    assert document["block_device_write"] == "none"


def test_cli_verified_build_flows_through_guarded_writer(
    monkeypatch, capsys
) -> None:
    monkeypatch.setattr(
        am2_external_media,
        "prepare_am2_external_media",
        lambda target, **kwargs: _built_result(target),
    )
    observed: dict[str, object] = {}

    async def fake_writer(image: Path, device: str, **kwargs):
        observed.update(image=image, device=device, **kwargs)
        return SimpleNamespace(
            success=True,
            manifest={"success": True, "bytes_written": 123},
            errors=[],
        )

    monkeypatch.setattr(sdcard, "write_sdcard", fake_writer)
    device = r"\\.\PhysicalDrive9"
    sdcard.run_am2_build(
        _args(device=device, accept_lab_media=True, am2_write_yes=True)
    )
    document = json.loads(capsys.readouterr().out)
    assert observed["device"] == device
    assert observed["expected_sha256"] == "a" * 64
    assert observed["verify"] is True
    assert document["state"] == "media_written"
    assert document["proof_scope"] == "physical_media_required"
    assert document["persistent_install_authorized"] is False
    assert document["nand_mutation_authorized"] is False
