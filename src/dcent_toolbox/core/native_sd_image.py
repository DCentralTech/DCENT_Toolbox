# SPDX-License-Identifier: GPL-3.0-only
"""Validate a current native disk image against its exact local target manifest.

This verifies local image/manifest integrity and declared target compatibility.
Release authenticity is supplied by the separately signed release catalog.
No miner or block device is opened here.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

ARTIFACTS = ("BOOT.bin", "uImage", "devicetree.dtb", "uEnv.txt", "bitstream", "rootfs")


def direct_path_stat(path: Path, *, label: str) -> os.stat_result:
    info = path.lstat()
    reparse = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    if stat.S_ISLNK(info.st_mode) or reparse:
        raise ValueError(f"{label} paths cannot use links or reparse points")
    return info


def direct_path(path: Path, *, label: str) -> tuple[Path, dict[Path, os.stat_result]]:
    """Admit ordinary path components and record their directory identities."""
    path = Path(path).absolute()
    if ".." in path.parts or (os.name == "nt" and not re.fullmatch(r"[A-Za-z]:", path.drive)):
        raise ValueError(f"Use a direct {label} path on a local drive")
    directories = {}
    for parent in reversed(path.parents):
        info = direct_path_stat(parent, label=label)
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"{label} parent must be a directory")
        directories[parent] = info
    return path, directories


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native SD manifest field")
        result[key] = value
    return result


def _regular(path: Path, maximum: int, *, label: str = "native SD input") -> os.stat_result:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= maximum:
        raise ValueError(f"{label} must be a bounded regular file without links")
    return info


@contextmanager
def _open_regular(path, before, *, label="native SD input"):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1
                or not os.path.samestat(before, opened)
                or opened.st_size != before.st_size or opened.st_mtime_ns != before.st_mtime_ns):
            raise ValueError(f"{label} changed while opening")
        yield stream


def read_regular_snapshot(path: Path, maximum: int, *, label: str = "native SD input") -> bytes:
    """Read a bounded regular file while checking the open and named identities."""
    before = _regular(path, maximum, label=label)
    with _open_regular(path, before, label=label) as stream:
        opened = os.fstat(stream.fileno())
        raw = stream.read(before.st_size + 1)
        after = os.fstat(stream.fileno())
    if len(raw) != before.st_size or not os.path.samestat(after, path.lstat()) or any(
        getattr(opened, key) != getattr(after, key)
        for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")
    ):
        raise ValueError(f"{label} changed during complete read")
    return raw


def read_direct_snapshot(path: Path, maximum: int, *, label: str) -> bytes:
    """Capture bounded bytes and recheck the named file and its direct parents."""
    path, parents = direct_path(path, label=label)
    before = direct_path_stat(path, label=label)
    raw = read_regular_snapshot(path, maximum, label=label)
    after = direct_path_stat(path, label=label)
    if any(getattr(before, key) != getattr(after, key)
           for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink")):
        raise ValueError(f"{label} changed during review")
    if any(not os.path.samestat(previous, direct_path_stat(parent, label=label))
           for parent, previous in parents.items()):
        raise ValueError(f"{label} parent changed during review")
    return raw


def validate_native_image(path: Path, target: str, *, schema: str,
                          manifest_target: str, default_image: str,
                          required_fields: dict | None = None,
                          artifact_validator=None) -> dict:
    path = Path(path)
    if path.is_dir():
        if path.is_symlink():
            raise ValueError("native SD image directory cannot be a symlink")
        path = path / default_image
    before = _regular(path, 4 * 1024**3)
    manifest = Path(str(path) + ".manifest.json")
    manifest_before = _regular(manifest, 1024**2)
    with _open_regular(manifest, manifest_before) as stream:
        raw = stream.read(1024**2 + 1)
    if len(raw) > 1024**2:
        raise ValueError("native SD manifest is too large")
    data = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(data, dict) or (data.get("schema"), data.get("target")) != (schema, manifest_target):
        raise ValueError("native SD manifest does not match the selected exact target")
    for field, expected in (required_fields or {}).items():
        actual = data.get(field)
        if type(actual) is not type(expected) or actual != expected:
            raise ValueError(f"native SD manifest {field} does not match the selected route")
    if data.get("image") != path.name or type(data.get("image_size_bytes")) is not int or data["image_size_bytes"] != before.st_size:
        raise ValueError("native SD image name or size differs from its manifest")
    if data.get("boot_artifacts_complete") is not True or data.get("allow_incomplete") is True:
        raise ValueError("native SD image is incomplete")
    if artifact_validator is not None:
        artifact_validator(data)
    else:
        artifacts = data.get("artifacts")
        if not isinstance(artifacts, dict) or any(artifacts.get(name) is not True for name in ARTIFACTS):
            raise ValueError("native SD image lacks a required boot artifact")
    digest = hashlib.sha256()
    with _open_regular(path, before) as stream:
        # Compare timestamps from the same API/handle. Python 3.12 on Windows
        # may return creation time from lstat.st_ctime and metadata-change time
        # from fstat.st_ctime for this very same unchanged NTFS file. The open
        # helper still binds path identity, size and mtime before any read.
        opened = os.fstat(stream.fileno())
        header = stream.read(512)
        if len(header) != 512 or header[510:] != b"\x55\xaa":
            raise ValueError("native SD image lacks its boot sector signature")
        digest.update(header)
        for block in iter(lambda: stream.read(4 * 1024**2), b""):
            digest.update(block)
        after = os.fstat(stream.fileno())
    changes = [field for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
               if getattr(opened, field) != getattr(after, field)]
    if changes or not os.path.samestat(after, path.lstat()):
        raise ValueError("native SD inputs changed during validation: " + ", ".join(changes or ["path identity"]))
    with _open_regular(manifest, manifest_before) as stream:
        if stream.read(1024**2 + 1) != raw:
            raise ValueError("native SD manifest changed during validation")
    if digest.hexdigest() != data.get("image_sha256"):
        raise ValueError("native SD image SHA256 differs from its manifest")
    return {"image_path": str(path), "manifest_path": str(manifest),
            "board_target": target, "image_sha256": digest.hexdigest(),
            "image_bytes": before.st_size, "manifest_sha256": hashlib.sha256(raw).hexdigest(),
            "proof_scope": "local_image_manifest_integrity", "release_authentication_verified": False}
