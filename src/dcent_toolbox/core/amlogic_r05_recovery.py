# SPDX-License-Identifier: GPL-3.0-only
"""Digest-specific notice for the six AML Drop-1 archives missing early init."""
from __future__ import annotations

from hashlib import sha256


# Immutable release tar snapshots. The signed current-release pin set is independent.
SUPERSEDED = {
    "a38d7515d152cc76e5bc5711ffb8a796178ef4186122abd1eb151b39704215e5": "am3-s21",
    "f45fecdee089fcb1a15359866f307b9790ae1b1ceb33b86dcd60371fb6609c37": "am3-s21pro",
    "8719743457c2a009849871d113a66ffcabf5485db9e2d1c315ea1e5ce17b8fb6": "am3-s19xp",
    "6310003f9e8ccc142a8fdd07d1118029ec08bb87ac8b52bb8fa12e9d3fed4353": "am3-s19jxp",
    "6367e31f8793c683a1c463704765230ba4a06d2941ccdef75e6080d369dd884a": "am3-s19k",
    "fbc227e8318f8ef023c1df4611966c0934e55d6395874afa3d78554563acaa49": "am3-s21xp",
}
# Filter by exact archive length before hashing unrelated install payloads.
ARCHIVE_LENGTHS = frozenset([43079680, 43089920, 43100160])


def warning(digest: str | None) -> str | None:
    target = SUPERSEDED.get(digest)
    if target is None:
        return None
    return (
        f"Superseded DCENT_OS 0.9.0 archive for {target}, SHA-256 {digest}. "
        "Its root lacks early init and may fail to boot. Writing this archive requires "
        "--historical-recovery for this exact input. Report issues at "
        "https://github.com/DCentralTech/DCENT_OS/issues and attach a dcent support bundle."
    )


def write_refusal(archive: bytes | None, claimed: str, planned: str, acknowledged: str | None) -> str | None:
    """Apply only the retirement decision. The caller still enforces all install gates."""
    if not isinstance(archive, bytes) or len(archive) not in ARCHIVE_LENGTHS:
        if claimed in SUPERSEDED or planned in SUPERSEDED:
            return "The superseded archive bytes are missing or changed."
        return None
    actual = sha256(archive).hexdigest()
    if actual != planned or actual != claimed:
        if any(digest in SUPERSEDED for digest in (actual, planned, claimed)):
            return "The superseded archive bytes do not match the planned and retained identities."
    notice = warning(actual)
    if notice and acknowledged != actual:
        return notice
    return None
