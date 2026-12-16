import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from dcent_toolbox.core import am3_bb_external_media as media


def _manifest(image: Path) -> dict[str, object]:
    return {
        "schema": "dcentos.am3_bb_vnish_sd_image_manifest.v1",
        "target": "am3-bb-s19jpro-vnish-bootbin-sd",
        "layout": "am3-bb-s19jpro-vnish-bootbin-50mib-3part",
        "image": image.name,
        "image_size_bytes": media.EXACT_IMAGE_BYTES,
        "boot_bin_sha256": media.BOOTBIN_SHA256,
        "boot_bin_reference_sha256": media.BOOTBIN_SHA256,
        "boot_bin_match_reference": True,
        "bootbin_pin_override": False,
        "boot_bin_decoded_sha256": media.DECODED_SHA256,
        "boot_bin_rsa_verify_behavior": "runtime-patch-to-success-statically-proven",
        "rsa_bypass_locator_offset": "0x06d48",
        "rsa_bypass_patcher_offset": "0x06e78",
        "rsa_bypass_main_call_offset": "0x040c0",
        "rsa_bypass_boot_dispatch_call_offset": "0x040f8",
        "rsa_bypass_matched_entry_words": ["0xe3510000", "0x13500000"],
        "rsa_bypass_replacement_words": ["0xe3a00000", "0xe12fff1e"],
        "rsa_bypass_patch_precedes_boot_dispatch": True,
        "proof_scope": "exact-pinned-static-analysis",
        "cold_boot_witnessed": False,
        "vendor_blob_unaudited": True,
        "persistent_install_authorized": False,
        "image_sha256": hashlib.sha256(b"x" * media.EXACT_IMAGE_BYTES).hexdigest(),
    }


def _root(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    root = tmp_path
    builder = root / media.BUILDER_REL
    builder.parent.mkdir(parents=True)
    builder.write_text("#!/bin/sh\n", encoding="utf-8")
    payload = root / "payload.tar"
    payload.write_bytes(b"tar")
    image = root / media.IMAGE_REL
    manifest = root / media.MANIFEST_REL
    return root, payload, image, manifest


def _policy(monkeypatch):
    monkeypatch.setattr(
        media,
        "policy_for",
        lambda _target: SimpleNamespace(
            external_media_mode="boot_only",
            external_media_authorization="lab_only",
            external_media_write_allowed=True,
        ),
    )


def test_validate_only_invokes_no_output_mode(monkeypatch, tmp_path):
    _policy(monkeypatch)
    root, payload, _, _ = _root(tmp_path)
    calls = []

    def runner(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(returncode=0, stdout="VALIDATED", stderr="")

    result = media.prepare_am3_bb_external_media(
        payload, repo_root=root, execute=False, runner=runner
    )
    assert result["state"] == "inputs_validated"
    assert result["device_contact"] == "none"
    assert result["block_device_write"] == "none"
    assert calls[0][0][-1] == "--validate-inputs-only"


def test_execute_requires_explicit_lab_ack(monkeypatch, tmp_path):
    _policy(monkeypatch)
    root, payload, _, _ = _root(tmp_path)
    result = media.prepare_am3_bb_external_media(
        payload, repo_root=root, execute=True, runner=lambda *_a, **_k: None
    )
    assert result["state"] == "lab_ack_required"
    assert result["success"] is False


def test_fresh_exact_output_is_admitted_as_experimental(monkeypatch, tmp_path):
    _policy(monkeypatch)
    monkeypatch.setattr(media, "EXACT_IMAGE_BYTES", 8)
    root, payload, image, manifest = _root(tmp_path)

    def runner(_command, **_kwargs):
        image.parent.mkdir(parents=True, exist_ok=True)
        image.write_bytes(b"x" * media.EXACT_IMAGE_BYTES)
        manifest.write_text(json.dumps(_manifest(image)), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="built", stderr="")

    result = media.prepare_am3_bb_external_media(
        payload,
        repo_root=root,
        execute=True,
        accept_lab_only=True,
        runner=runner,
    )
    assert result["state"] == "experimental_image_built"
    assert result["artifact_validated"] is True
    assert result["cold_boot_witnessed"] is False
    assert result["persistent_install_authorized"] is False


def test_stale_success_is_refused(monkeypatch, tmp_path):
    _policy(monkeypatch)
    monkeypatch.setattr(media, "EXACT_IMAGE_BYTES", 8)
    root, payload, image, manifest = _root(tmp_path)
    image.parent.mkdir(parents=True, exist_ok=True)
    image.write_bytes(b"x" * media.EXACT_IMAGE_BYTES)
    manifest.write_text(json.dumps(_manifest(image)), encoding="utf-8")

    result = media.prepare_am3_bb_external_media(
        payload,
        repo_root=root,
        execute=True,
        accept_lab_only=True,
        runner=lambda *_a, **_k: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    assert result["state"] == "stale_output_refused"


def test_manifest_semantic_swap_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(media, "EXACT_IMAGE_BYTES", 8)
    _, _, image, manifest = _root(tmp_path)
    image.parent.mkdir(parents=True, exist_ok=True)
    image.write_bytes(b"x" * media.EXACT_IMAGE_BYTES)
    data = _manifest(image)
    data["rsa_bypass_replacement_words"] = ["0xe3510000", "0x13500000"]
    manifest.write_text(json.dumps(data), encoding="utf-8")
    try:
        media.validate_am3_bb_image(image, manifest)
    except ValueError as exc:
        assert "replacement" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("semantic swap must fail")


def test_default_repo_root_resolves_the_real_checkout_builder(monkeypatch, tmp_path):
    """SD-VALIDATE regression (2026-11-03): the default repo root was anchored
    at ``Path(__file__).resolve().parents[4]``, one level TOO SHALLOW for
    ``src/dcent_toolbox/core/`` (it resolved to the ``projects/`` dir), so
    every default-root invocation reported ``builder_missing`` with a doubled
    ``projects/projects/...`` path on a full checkout. The default must walk
    to the root that actually holds ``projects/`` (same helper as the AM2
    lane). Skips on a clean wheel install where no source checkout exists.
    """
    import pytest

    from dcent_toolbox.core.vnish_sd_builder import repo_root_from_here

    if not (repo_root_from_here() / media.BUILDER_REL).is_file():
        pytest.skip("DCENT_OS source checkout not present (clean-wheel install)")

    payload = tmp_path / "payload.tar"
    payload.write_bytes(b"tar")

    def fake_runner(*args, **kwargs):
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(media.subprocess, "run", fake_runner)

    result = media.prepare_am3_bb_external_media(payload, execute=False)

    assert result["state"] != "builder_missing", result.get("message", "")
    # The resolved paths must anchor at the true repo root (the directory
    # that holds projects/ + research/), never one level below it.
    root = repo_root_from_here()
    assert str(result.get("image_path", "")).startswith(str(root / "projects/dcentos/"))
    assert result.get("command", [None])[1] == str(root / media.BUILDER_REL)
