# SPDX-License-Identifier: GPL-3.0-only
"""Bind the ordinary SD installer to the signed current-media readers.

Historical image formats retain their separate validators. A current schema
never falls back to those validators after a signature or identity failure.
"""
from __future__ import annotations

import json
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import current_native_release, bm1396_sd_media
from dcent_toolbox.core.install_package import _load_release_pubkey_bytes
from dcent_toolbox.core.native_sd_image import _regular, _open_regular, _unique

TARGETS = frozenset(current_native_release.TARGETS) | frozenset(bm1396_sd_media.TARGETS)
SCHEMAS = frozenset((current_native_release.SCHEMA, bm1396_sd_media.SCHEMA))


def inspect_current_sd_install(path: Path, target: str, *, version: str | None,
                               channel: str = "beta") -> dict | None:
    """Return authenticated current media, or None for a historical schema.

    Trust comes from the same configured/pinned release authority as install
    packages. Neither adjacent keys nor unsigned manifest version fields select
    authority. The explicit expected version is checked inside the actual ELF.
    """
    image = Path(path)
    if image.is_dir():
        if image.is_symlink():
            raise ValueError("native image directory cannot be a symlink")
        image = image / "dcentos-sd.img"
    sidecar = Path(str(image) + ".manifest.json")
    before = _regular(sidecar, 1024**2)
    with _open_regular(sidecar, before) as handle:
        document = json.loads(handle.read(1024**2 + 1), object_pairs_hook=_unique)
    if not isinstance(document, dict):
        raise ValueError("native image manifest must be an object")
    if document.get("schema") not in SCHEMAS:
        if version is not None:
            raise ValueError("release version selection requires a signed current-media schema")
        return None
    if not version or target not in TARGETS or channel not in ("beta", "stable"):
        raise ValueError("signed current media requires an exact target and --release-version")
    key = _load_release_pubkey_bytes()
    if key is None:
        raise ValueError("no trusted release signing authority configured")
    pem = Ed25519PublicKey.from_public_bytes(key).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    # The existing independent readers deliberately accept a key path; use a
    # private, short-lived projection of the already selected trusted authority.
    with tempfile.TemporaryDirectory(prefix="dcent-sd-trust-") as temporary:
        pubkey = Path(temporary) / "release.pub"
        pubkey.write_bytes(pem)
        reader = (bm1396_sd_media.validate_bm1396_image if target in bm1396_sd_media.TARGETS
                  else current_native_release.validate_current_native_release)
        return reader(image, target, version=version, channel=channel, pubkey=pubkey)
