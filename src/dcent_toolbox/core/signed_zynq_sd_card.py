# SPDX-License-Identifier: GPL-3.0-only
"""Admit the native30 producer schema through its independent card reader.

The detached image signature uses the configured release authority. A manifest
claiming authentication, or an adjacent public key, never supplies that authority.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import zynq_native_sd_card as native
from .install_package import verify_detached_release_signature
from .native_sd_image import _unique


def inspect_signed_zynq_card(path: Path, target: str) -> dict | None:
    """Return None only for another schema; invalid native30 cards fail closed."""
    path = Path(path)
    if path.is_dir():
        if path.is_symlink():
            raise ValueError("direct native SD image directory required")
        if not (path / "dcentos-sd.img.manifest.json").exists():
            return None  # Historical builders use variant-specific filenames.
        path = path / "dcentos-sd.img"
    sidecar = Path(str(path) + ".manifest.json")
    metadata = native._snapshot(sidecar, native.MIB)
    manifest = json.loads(metadata, object_pairs_hook=_unique)
    if not isinstance(manifest, dict):
        raise ValueError("native SD manifest must be an object")
    if manifest.get("schema") != native.SCHEMA:
        return None
    layout = native.geometry(target)
    if manifest.get("image") != path.name:
        raise ValueError("native SD manifest image filename differs")
    native._manifest(manifest, target, layout)
    signature = native._snapshot(Path(str(path) + ".sig"), 64)
    if len(signature) != 64:
        raise ValueError("raw outer Ed25519 signature required")
    raw = native._snapshot(path, layout["image_bytes"])
    error = verify_detached_release_signature(
        manifest_bytes=raw, signature=signature, embedded_pubkey=None)
    if error:
        raise ValueError(error)
    # Signature and complete independent content inspection consume the same
    # snapshot. The writer later binds its input to this exact digest.
    result = native.inspect_zynq_card(raw, manifest, target)
    if native._snapshot(sidecar, native.MIB) != metadata:
        raise ValueError("native SD manifest changed during image inspection")
    return {**result, "schema": native.SCHEMA, "image_path": str(path),
            "manifest_path": str(sidecar),
            "manifest_sha256": hashlib.sha256(metadata).hexdigest(),
            "release_authentication_verified": True,
            "proof_scope": "signed_image_and_exact_boot_root_identity"}
