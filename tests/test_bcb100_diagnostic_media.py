# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest

from dcent_toolbox.core import bcb100_diagnostic_media as media
from dcent_toolbox.core import current_sd_copy as ordinary
from dcent_toolbox.core.sd_first_install import SdFirstState, plan_sd_first_install


@pytest.fixture
def images(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    size = 4096
    qualified = {}
    paths = []
    for revision, marker, uuid in (
        ("default", b"one", "622270f4-ad0c-54a0-b4c4-cca80f3969bc"),
        ("p03_a12", b"two", "be166b3b-6f98-536d-95d1-2f808c6ade38"),
    ):
        body = marker.ljust(size, b"\0")
        path = tmp_path / f"{revision}.img"
        path.write_bytes(body)
        qualified[hashlib.sha256(body).hexdigest()] = media._QualifiedImage(
            revision, uuid, "a" * 64, secondary_gpt_recovery=revision == "p03_a12",
            scmi_boot_dependencies_compiled=revision == "p03_a12",
            kernel_watchdog_keepalive_model_verified=revision == "p03_a12",
            sdmmc_pin_arbitration_model_verified=revision == "p03_a12",
            root_device_wait_timeout_seconds=60 if revision == "p03_a12" else None,
            diagnostic_shutdown_grace_seconds=10 if revision == "p03_a12" else None,
        )
        paths.append(path)
    monkeypatch.setattr(media, "IMAGE_BYTES", size)
    monkeypatch.setattr(media, "_QUALIFIED_IMAGES", qualified)
    return paths


def test_preview_both_revisions_uses_bytes_and_preserves_output(images, tmp_path):
    destination = tmp_path / "pending"
    first, second = images
    disguised = first.with_name("p03_a12-with-default-content.img")
    first.rename(disguised)
    for path, revision in ((disguised, "default"), (second, "p03_a12")):
        result = plan_sd_first_install(media.TARGET, path, output_path=destination)
        assert result["sd_first_state"] == SdFirstState.DRY_RUN_READY
        assert result["build_plan"]["board_revision"] == revision
        assert result["build_plan"]["secondary_gpt_recovery_model_verified"] == (revision == "p03_a12")
        assert result["build_plan"]["scmi_boot_dependencies_compiled"] == (revision == "p03_a12")
        assert result["build_plan"]["kernel_watchdog_keepalive_model_verified"] == (revision == "p03_a12")
        assert result["build_plan"]["sdmmc_pin_arbitration_model_verified"] == (revision == "p03_a12")
        assert result["build_plan"]["root_device_wait_timeout_seconds"] == (60 if revision == "p03_a12" else None)
        assert result["build_plan"]["diagnostic_shutdown_grace_seconds"] == (10 if revision == "p03_a12" else None)
        assert result["build_plan"]["physical_boot_verified"] is False
        assert result["build_plan"]["release_signature_verified"] is False
        assert result["build_plan"]["block_device_write_authorized"] is False
        assert result["supported"] is False
    assert not destination.exists()


def test_mini_miner_target_is_part_of_diagnostic_image_identity(images, tmp_path):
    first, second = images
    for path, target in ((first, "bmm100"), (second, "bmm101")):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        media._QUALIFIED_IMAGES[digest] = replace(media._QUALIFIED_IMAGES[digest], target=target)
        copied = plan_sd_first_install(target, path, dry_run=False, output_path=tmp_path / target)
        assert copied["sd_first_state"] == SdFirstState.IMAGE_BUILT
        assert copied["build_plan"]["board_target"] == target
        assert copied["build_plan"]["publication"]["full_output_readback"] is True
        assert copied["supported"] is False
        rejected = plan_sd_first_install(media.TARGET, path)
        assert rejected["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    crossed = plan_sd_first_install("bmm100", second)
    assert crossed["sd_first_state"] == SdFirstState.PAYLOAD_INVALID


def test_modified_image_and_device_request_do_not_publish(images, tmp_path, monkeypatch):
    first = images[0]
    with first.open("r+b") as stream:
        stream.seek(-1, 2)
        stream.write(b"\x01")
    result = plan_sd_first_install(media.TARGET, first)
    assert result["sd_first_state"] == SdFirstState.PAYLOAD_INVALID
    assert "differ from the qualified" in result["message"]

    def forbidden(*args, **kwargs):
        pytest.fail("Physical request reached the ordinary-file copy or verifier")

    monkeypatch.setattr(media, "copy_diagnostic_media", forbidden)
    monkeypatch.setattr(media, "inspect_diagnostic_media", forbidden)
    destination = tmp_path / "prohibited"
    result = plan_sd_first_install(media.TARGET, first, device="example-device",
                                   output_path=destination, dry_run=False, yes=True)
    assert result["sd_first_state"] == SdFirstState.WRITE_REFUSED
    assert not destination.exists()


@pytest.mark.skipif(not ordinary._backend_available(), reason="requires Linux anchored-file backend")
def test_copy_publishes_exact_revision_with_readback(images, tmp_path):
    source = images[1]
    result = plan_sd_first_install(media.TARGET, source, output_path=tmp_path / "prepared", dry_run=False)
    assert result["sd_first_state"] == SdFirstState.IMAGE_BUILT, result["message"]
    written = Path(result["output_image_path"])
    assert written.name == "bcb100-p03_a12-diagnostic.img"
    assert written.read_bytes() == source.read_bytes()
    assert result["build_plan"]["sdmmc_pin_arbitration_model_verified"] is True
    assert result["build_plan"]["root_device_wait_timeout_seconds"] == 60
    assert result["build_plan"]["diagnostic_shutdown_grace_seconds"] == 10
    assert result["build_plan"]["publication"]["full_output_readback"] is True
    assert result["write_outcome"] == "not_attempted"


@pytest.mark.skipif(not ordinary._backend_available(), reason="requires Linux anchored-file backend")
def test_copy_detects_changed_output(images, tmp_path, monkeypatch):
    write = ordinary._write

    def corrupt_after_write(directory, name, chunks):
        write(directory, name, chunks)
        with (directory.path / name).open("r+b") as stream:
            stream.seek(-1, 2)
            stream.write(b"\xff")

    monkeypatch.setattr(ordinary, "_write", corrupt_after_write)
    result = plan_sd_first_install(media.TARGET, images[0], output_path=tmp_path / "bad-output",
                                   dry_run=False)
    assert result["sd_first_state"] == SdFirstState.MEDIA_BUILD_FAILED
    assert not result["output_image_path"]
    publication = result["build_plan"]["publication"]
    assert not publication["accepted"] and not publication["full_output_readback"]
    assert publication["partial_output_preserved"]
