# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""dcent_toolbox.preflight.secure_boot_blob — eFuse-blob hard blocklist.

This module hashes every embedded file inside an uploaded sysupgrade /
firmware tarball and refuses the upload if any file matches the
`SECURE_BOOT_SET` eFuse-burning blob shipped in vnish.farm 2024 unlock
packs., that blob
flips the Amlogic A113D `SECURE_BOOT` eFuse irreversibly — the device
will only accept Bitmain-signed images forever afterwards. There is no
software recovery; even physical ICSP cannot restore the SoC fuse.

There is **NO override flag**. This is intentional. CRITICAL findings
elsewhere in the install preflight allow `--accept-vendor-warnings` /
`--accept-degraded-hardware` / `--accept-retired-target` overrides for
lab use. SECURE_BOOT_SET is the ONE exception. The eFuse burn cannot be
unwound by any flag.

The detector matches on TWO conditions, both required, to avoid
false-positives:

  1. The full SHA256 hash of the file is on the blocklist.
  2. The file size is exactly 1024 bytes.

The blocklist supports both a "full hash known" path (preferred) and a
"prefix only" path (current state of the codebase — only the first 16
hex chars `c3b77476bfc640ed` are recorded in our memory rules and audit
data, since the full digest of the live blob hasn't been pinned to
source control yet). When a full hash is registered we require an
exact match; otherwise we fall back to prefix matching.

D-Central Technologies, 2026 — W7.6 install preflight extension.
"""

from __future__ import annotations

import hashlib
import tarfile
from pathlib import Path
from typing import Optional


# Known prefix of the SHA256 for the eFuse-burning blob from vnish.farm
# 2024 unlock pack (`Amlogic_S21/SECURE_BOOT_SET`, exactly 1024 bytes).
#  records the first 16
# hex chars `c3b77476bfc640ed` as the canonical IOC needle. The full
# digest has not been pinned to source yet; it goes in `_BLOCKLIST_FULL`
# when captured. Either a full-hash or prefix match triggers unconditional
# refusal (no override).
SECURE_BOOT_SET_BLOCKLIST_SHA256 = "c3b77476bfc640ed"  # first 16 hex chars; full digest pending capture

# Full-hash blocklist. Add captured digests here (lowercase hex). When
# populated, prefix matches are still respected as a defence-in-depth
# layer — ANY match triggers refusal.
_BLOCKLIST_FULL: tuple[str, ...] = ()

# Prefix blocklist — first 16 hex chars are the canonical IOC anchor
# from the memory rule. We require the prefix MUST be lowercase hex of
# at least 16 chars; shorter prefixes would risk false-positives.
_BLOCKLIST_PREFIX: tuple[str, ...] = (
    "c3b77476bfc640ed",
)

# The eFuse-burning blob is exactly this many bytes. Files of any other
# size cannot match regardless of their hash, which lets us cheaply
# skip the SHA256 of every tarball entry.
SECURE_BOOT_SET_SIZE_BYTES = 1024


def _hash_matches_blocklist(sha_hex: str) -> bool:
    """Return True when sha_hex hits any entry on the blocklist."""
    sha_lower = sha_hex.lower()
    if sha_lower in _BLOCKLIST_FULL:
        return True
    for prefix in _BLOCKLIST_PREFIX:
        if sha_lower.startswith(prefix):
            return True
    return False


def blocked_blob_digest(data: bytes) -> str | None:
    """Match the reviewed content independently of the carrier and filename."""
    if len(data) != SECURE_BOOT_SET_SIZE_BYTES:
        return None
    digest = hashlib.sha256(data).hexdigest()
    return digest if _hash_matches_blocklist(digest) else None


def detect_secure_boot_blob(tarball_path: str) -> Optional[str]:
    """Scan a sysupgrade/firmware tarball for the SECURE_BOOT_SET eFuse blob.

    Iterates every regular-file entry in the tarball. For each entry
    whose size is exactly `SECURE_BOOT_SET_SIZE_BYTES` (1024), the
    member's bytes are hashed with SHA256 and compared against
    `_BLOCKLIST_FULL` (exact match) and `_BLOCKLIST_PREFIX` (prefix
    match). The first hit short-circuits and returns a human-readable
    string identifying the offending member.

    Returns None when:
      - The tarball cannot be opened (missing file, unreadable, or not
        a tar/.gz/.bz2/.xz archive).
      - No 1024-byte member matches the blocklist.

    Returns a string when a match is found. The caller MUST treat a
    non-None return as an unconditional refusal of the install /
    upload. The eFuse damage cannot be unwound — there is no override
    flag.

    Parameters
    ----------
    tarball_path:
        Filesystem path to a candidate firmware archive. Accepts plain
        `.tar`, `.tar.gz`, `.tgz`, `.tar.bz2`, `.tar.xz`, `.dcent` (which
        is also a tar in disguise).

    Returns
    -------
    Optional[str]
        Human-readable identifier of the matched member (e.g.
        `"Amlogic_S21/SECURE_BOOT_SET (sha256=c3b77476bfc640ed..., 1024B)"`)
        when the blob is detected. None otherwise.
    """
    p = Path(tarball_path)
    if not p.is_file():
        return None
    try:
        tf = tarfile.open(p, "r:*")
    except (tarfile.TarError, OSError):
        return None
    try:
        for member in tf:
            if not member.isfile():
                continue
            # Cheap size pre-filter. Wrong size => can't be the blob.
            if member.size != SECURE_BOOT_SET_SIZE_BYTES:
                continue
            try:
                handle = tf.extractfile(member)
            except (KeyError, tarfile.TarError):
                continue
            if handle is None:
                continue
            try:
                data = handle.read()
            finally:
                handle.close()
            if len(data) != SECURE_BOOT_SET_SIZE_BYTES:
                # Defensive — if for some reason the read returned a
                # truncated payload, don't false-positive.
                continue
            sha = blocked_blob_digest(data)
            if sha:
                return (
                    f"{member.name} (sha256={sha}, "
                    f"size={member.size}B) — eFuse-burning blob match"
                )
    finally:
        tf.close()
    return None


__all__ = [
    "SECURE_BOOT_SET_BLOCKLIST_SHA256",
    "SECURE_BOOT_SET_SIZE_BYTES",
    "detect_secure_boot_blob",
]
