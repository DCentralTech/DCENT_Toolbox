# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Exact, lab-gated AM3-BB external-media artifact construction.

This module may invoke the DCENT_OS host builder and validate its regular-file
output. It never contacts a miner or opens a block device. The separately
guarded SD writer remains the only component allowed to write removable media.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
from typing import Callable

from dcent_toolbox.core.dcentos_install_matrix import policy_for
from dcent_toolbox.core.vnish_sd_builder import repo_root_from_here


BOARD_TARGET = "am3-bb-s19jpro"
BUILDER_REL = "projects/dcentos/scripts/build_am3_bb_sd_vnish_bootbin_image.sh"
IMAGE_REL = (
    "projects/dcentos/buildroot/output/images/sd_card_am3_bb_s19jpro/"
    "dcentos-am3-bb-s19jpro-vnish-bootbin.img"
)
MANIFEST_REL = (
    "projects/dcentos/buildroot/output/images/sd_card_am3_bb_s19jpro/"
    "dcentos-am3-bb-s19jpro-vnish-bootbin.manifest.json"
)
BOOTBIN_SHA256 = "394bd5271f25dd2a2d9939f2b5b7dd52f763a184a4ca18b9131f2544d9d846ba"
DECODED_SHA256 = "0c26b7bdda17abc7b2fc53101843b23a0c142ac63b159462c37273a6a3cb0f50"
EXACT_IMAGE_BYTES = 52_429_312
MAX_MANIFEST_BYTES = 1024 * 1024


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _stamp(path: Path) -> tuple[int, int, int, int, int] | None:
    if not path.exists() and not path.is_symlink():
        return None
    stat = path.stat()
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def validate_am3_bb_image(image: Path, manifest: Path) -> dict[str, object]:
    """Validate the exact builder output without granting a device write."""
    for label, path in (("image", image), ("manifest", manifest)):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"{label} must be a regular non-symlink file")
        if path.stat().st_nlink != 1:
            raise ValueError(f"{label} must not have hard-link aliases")
    if image.stat().st_size != EXACT_IMAGE_BYTES:
        raise ValueError("AM3-BB image size does not match exact VNish geometry")
    if manifest.stat().st_size > MAX_MANIFEST_BYTES:
        raise ValueError("AM3-BB manifest exceeds the safety limit")
    document = json.loads(manifest.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(document, dict):
        raise ValueError("AM3-BB manifest root must be an object")
    expected = {
        "schema": "dcentos.am3_bb_vnish_sd_image_manifest.v1",
        "target": "am3-bb-s19jpro-vnish-bootbin-sd",
        "layout": "am3-bb-s19jpro-vnish-bootbin-50mib-3part",
        "image": image.name,
        "image_size_bytes": EXACT_IMAGE_BYTES,
        "boot_bin_sha256": BOOTBIN_SHA256,
        "boot_bin_reference_sha256": BOOTBIN_SHA256,
        "boot_bin_match_reference": True,
        "bootbin_pin_override": False,
        "boot_bin_decoded_sha256": DECODED_SHA256,
        "boot_bin_rsa_verify_behavior": ("runtime-patch-to-success-statically-proven"),
        "rsa_bypass_locator_offset": "0x06d48",
        "rsa_bypass_patcher_offset": "0x06e78",
        "rsa_bypass_main_call_offset": "0x040c0",
        "rsa_bypass_boot_dispatch_call_offset": "0x040f8",
        "rsa_bypass_patch_precedes_boot_dispatch": True,
        "proof_scope": "exact-pinned-static-analysis",
        "cold_boot_witnessed": False,
        "vendor_blob_unaudited": True,
        "persistent_install_authorized": False,
    }
    for key, value in expected.items():
        if document.get(key) != value:
            raise ValueError(f"AM3-BB manifest field mismatch: {key}")
    if document.get("rsa_bypass_matched_entry_words") != [
        "0xe3510000",
        "0x13500000",
    ]:
        raise ValueError("AM3-BB manifest RSA entry signature mismatch")
    if document.get("rsa_bypass_replacement_words") != [
        "0xe3a00000",
        "0xe12fff1e",
    ]:
        raise ValueError("AM3-BB manifest RSA replacement mismatch")
    image_sha = _sha256(image)
    if document.get("image_sha256") != image_sha:
        raise ValueError("AM3-BB manifest image SHA256 mismatch")
    return {
        "image_path": str(image),
        "manifest_path": str(manifest),
        "image_sha256": image_sha,
        "image_size_bytes": image.stat().st_size,
        "artifact_validated": True,
        "proof_scope": "exact-pinned-static-analysis",
        "cold_boot_witnessed": False,
        "persistent_install_authorized": False,
        "device_contact": "none",
        "block_device_write": "none",
    }


def prepare_am3_bb_external_media(
    payload_tar: Path,
    *,
    repo_root: Path | None = None,
    execute: bool = False,
    accept_lab_only: bool = False,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> dict[str, object]:
    """Validate inputs or build one exact regular-file Experimental image."""
    # SD-VALIDATE fix (2026-11-03): the historical default anchored the repo
    # root at ``Path(__file__).resolve().parents[4]``, which resolves one
    # level TOO SHALLOW for ``src/dcent_toolbox/core/`` (parents[4] is the
    # ``projects/`` dir, not the repo root that holds ``projects/``). Every
    # default-root invocation therefore reported ``builder_missing`` with a
    # doubled ``projects/projects/...`` path even on a full checkout. Reuse
    # the walking helper the AM2 lane already uses (tests that pin an
    # explicit ``repo_root`` keep working unchanged).
    root = (repo_root or repo_root_from_here()).resolve()
    builder = root / BUILDER_REL
    image = root / IMAGE_REL
    manifest = root / MANIFEST_REL
    result: dict[str, object] = {
        "board_target": BOARD_TARGET,
        "success": False,
        "state": "not_started",
        "proof_scope": "exact-pinned-static-analysis",
        "device_contact": "none",
        "block_device_write": "none",
        "persistent_install_authorized": False,
        "cold_boot_witnessed": False,
        "command": [],
        "image_path": str(image),
        "manifest_path": str(manifest),
        "message": "",
    }
    try:
        policy = policy_for(BOARD_TARGET)
    except Exception as exc:  # matrix parser is itself fail-closed
        result.update(state="policy_refused", message=f"matrix unavailable: {exc}")
        return result
    if (
        policy is None
        or policy.external_media_mode != "boot_only"
        or policy.external_media_authorization != "lab_only"
        or not policy.external_media_write_allowed
    ):
        result.update(
            state="policy_refused",
            message="exact AM3-BB external-media policy is not lab-authorized",
        )
        return result
    payload_tar = Path(payload_tar)
    if payload_tar.is_symlink() or not payload_tar.is_file():
        result.update(
            state="payload_refused",
            message="payload must be a regular non-symlink AM3-BB tar",
        )
        return result
    if not builder.is_file():
        result.update(state="builder_missing", message=f"builder missing: {builder}")
        return result
    if execute and not accept_lab_only:
        result.update(
            state="lab_ack_required",
            message="Experimental AM3-BB image build requires explicit lab acknowledgement",
        )
        return result

    command = ["bash", str(builder), "--payload-tar", str(payload_tar)]
    if not execute:
        command.append("--validate-inputs-only")
    result["command"] = command
    before_image = _stamp(image)
    before_manifest = _stamp(manifest)
    try:
        completed = runner(
            command,
            cwd=root,
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        result.update(state="builder_failed", message=f"builder invocation failed: {exc}")
        return result
    result["stdout"] = completed.stdout
    result["stderr"] = completed.stderr
    if completed.returncode != 0:
        result.update(
            state="input_refused" if not execute else "builder_failed",
            message=f"AM3-BB builder exited {completed.returncode}",
        )
        return result
    if not execute:
        result.update(
            success=True,
            state="inputs_validated",
            message="exact donor, RSA-bypass, payload, DTB, and geometry inputs validated",
        )
        return result
    if _stamp(image) in {None, before_image} or _stamp(manifest) in {
        None,
        before_manifest,
    }:
        result.update(
            state="stale_output_refused",
            message="builder returned success without fresh image and manifest outputs",
        )
        return result
    try:
        validated = validate_am3_bb_image(image, manifest)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        result.update(state="artifact_refused", message=str(exc))
        return result
    result.update(
        validated,
        success=True,
        state="experimental_image_built",
        message="exact Experimental AM3-BB image built and hash-bound; cold boot pending",
    )
    return result


__all__ = [
    "BOARD_TARGET",
    "BOOTBIN_SHA256",
    "DECODED_SHA256",
    "prepare_am3_bb_external_media",
    "validate_am3_bb_image",
]
