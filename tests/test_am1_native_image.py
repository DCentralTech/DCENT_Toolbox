"""Current image integrity and ordinary SD-install writer composition."""
import hashlib
import json
from types import SimpleNamespace

import pytest

from dcent_toolbox.core import am1_native_image as native
from dcent_toolbox.core import sd_first_install as install


@pytest.fixture
def image(tmp_path):
    path = tmp_path / "dcentos-sd.img"
    path.write_bytes(bytes(510) + b"\x55\xaa" + bytes(8192))
    data = {"schema": native.SCHEMA, "target": "am1-s9i-sd-standalone",
            "image": path.name, "image_size_bytes": path.stat().st_size,
            "image_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "boot_artifacts_complete": True, "artifacts": dict.fromkeys(native.ARTIFACTS, True)}
    manifest = tmp_path / (path.name + ".manifest.json")
    manifest.write_text(json.dumps(data))
    return path, manifest, data


@pytest.mark.parametrize("target", ["am1-s9i", "am1-s9j"])
def test_current_variants_accept_new_hashes_and_validate_without_device(image, target):
    path, manifest, data = image
    data["target"] = target + "-sd-standalone"
    manifest.write_text(json.dumps(data))
    result = install.plan_sd_first_install(target, path, dry_run=True)
    assert result["sd_first_state"] == install.SdFirstState.DRY_RUN_READY, result
    assert result["device_contact"] == "none"
    assert result["build_plan"]["image_sha256"] == data["image_sha256"]
    assert result["build_plan"]["release_authentication_verified"] is False


@pytest.mark.parametrize("fault", ["target", "size", "hash", "missing_root", "incomplete", "duplicate", "boot_magic"])
def test_mismatched_or_incomplete_media_is_refused_before_writer(image, monkeypatch, fault):
    path, manifest, data = image
    if fault == "target": data["target"] = "am1-s9j-sd-standalone"
    if fault == "size": data["image_size_bytes"] = True
    if fault == "hash": path.write_bytes(path.read_bytes() + b"changed")
    if fault == "missing_root": del data["artifacts"]["rootfs"]
    if fault == "incomplete": data["allow_incomplete"] = True
    if fault == "boot_magic": path.write_bytes(bytes(path.stat().st_size))
    encoded = json.dumps(data)
    if fault == "duplicate": encoded = '{"target":"duplicate",' + encoded[1:]
    manifest.write_text(encoded)
    monkeypatch.setattr(install, "write_sdcard", lambda *a, **k: pytest.fail("writer called"))
    result = install.plan_sd_first_install("am1-s9i", path, "/dev/test-sd", dry_run=False)
    assert result["sd_first_state"] == install.SdFirstState.PAYLOAD_INVALID


def test_prebuilt_image_reaches_guarded_writer_with_exact_hash(image, monkeypatch):
    path, _, data = image
    calls = []

    async def writer(*args, **kwargs):
        calls.append((args, kwargs))
        return SimpleNamespace(success=True, errors=[], to_dict=lambda: {"bytes_written": path.stat().st_size})

    monkeypatch.setattr(install, "write_sdcard", writer)
    result = install.plan_sd_first_install("am1-s9i", path, "/dev/test-sd", dry_run=False, yes=True)
    assert result["sd_first_state"] == install.SdFirstState.MEDIA_WRITTEN
    assert calls == [((path, "/dev/test-sd"), {"verify": True, "yes": True, "dry_run": False,
                                              "expected_sha256": data["image_sha256"],
                                              "historical_recovery": False})]
