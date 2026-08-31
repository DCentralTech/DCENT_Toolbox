# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""In-memory tar.gz builder for web-uploadable unlock packages."""

from __future__ import annotations

import io
import tarfile
import time


def add_string_to_tar(tar: tarfile.TarFile, name: str, content: str, mode: int = 0o644) -> None:
    """Add a string as a file to a tar archive."""
    data = content.encode("utf-8")
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = mode
    ti.mtime = int(time.time())
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tar.addfile(ti, io.BytesIO(data))


def build_tar_gz(files: dict[str, tuple[str, int]]) -> bytes:
    """Build a tar.gz archive in memory.

    Args:
        files: Dict of {filename: (content, mode)} pairs.

    Returns:
        tar.gz bytes ready for upload.
    """
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, (content, mode) in files.items():
            add_string_to_tar(tar, name, content, mode)
    return buf.getvalue()


def build_runme_tar(
    script: str,
    name: str = "dcentos-payload",
) -> bytes:
    """Build a tar.gz with ubi_info + runme.sh — the standard Bitmain upgrade payload format."""
    return build_tar_gz({
        "ubi_info": (f"{name}\n", 0o644),
        "runme.sh": (script, 0o755),
    })
