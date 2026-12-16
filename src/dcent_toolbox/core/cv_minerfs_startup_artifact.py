# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Offline CV startup artifacts bound to a complete captured minerfs partition.

CIMG is optional corroboration of the exact first gzip member. It never stands
in for the captured p3 before-image, never changes the raw bridge's canonical
manifest, and is not a release signature or a device-install authorization.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

from dcent_toolbox.core import cv1835_emmc_install_transaction as tx
from dcent_toolbox.core import cv_overlay_package as overlay

PAYLOAD_FILE = "minerfs.bin"
ARTIFACT_FILE = "artifact.json"
BINDING_FILE = "startup-binding.json"
_MAX_JSON_BYTES = 128 * 1024


class CvMinerfsArtifactError(ValueError):
    """An offline before-image, component or artifact binding differs."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json(data: Any) -> bytes:
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def build_cv_minerfs_artifact(
    *, original_minerfs: bytes, original_minerfs_sha256: str,
    admitted_capacity_bytes: int, model_key: str, board_target: str,
    subtype: str, expected_dcent_fingerprint: str,
    stock_cimg: bytes | None = None, replace_existing_tail: bool = False,
    expected_staged_entry_sha256: str | None = None,
) -> tuple[tx.CvInstallArtifact, dict]:
    """Produce the existing verified artifact from a full p3, optionally joined to CIMG."""
    for name, value in (("model_key", model_key), ("board_target", board_target),
                        ("subtype", subtype), ("expected_dcent_fingerprint", expected_dcent_fingerprint)):
        if type(value) is not str or not value:
            raise CvMinerfsArtifactError("exact nonempty string artifact identity required: " + name)
    capacity = tx.window_by_name("minerfs").size_bytes
    if (type(admitted_capacity_bytes) is not int or admitted_capacity_bytes != capacity
            or type(original_minerfs) is not bytes or len(original_minerfs) != capacity):
        raise CvMinerfsArtifactError("exact complete registered p3 before-image and capacity required")
    if (type(original_minerfs_sha256) is not str or len(original_minerfs_sha256) != 64
            or any(c not in "0123456789abcdef" for c in original_minerfs_sha256)
            or _sha(original_minerfs) != original_minerfs_sha256):
        raise CvMinerfsArtifactError("complete p3 before-image SHA-256 differs")
    if type(replace_existing_tail) is not bool:
        raise CvMinerfsArtifactError("explicit boolean tail replacement intent required")
    try:
        raw = overlay.build_cv_minerfs_startup_payload(
            original_minerfs, capacity_bytes=capacity, board_target=board_target,
            replace_existing_tail=replace_existing_tail,
            expected_staged_entry_sha256=expected_staged_entry_sha256,
        )
        corroboration = None
        if stock_cimg is not None:
            component = overlay.build_cv_minerfs_startup_payload_from_cimg(
                stock_cimg, capacity_bytes=capacity, board_target=board_target,
                replace_existing_tail=replace_existing_tail,
                expected_staged_entry_sha256=expected_staged_entry_sha256,
            )
            first_bytes = raw.manifest["first_member_bytes"]
            if (component.manifest["first_member_bytes"] != first_bytes
                    or stock_cimg[128:128 + first_bytes] != original_minerfs[:first_bytes]):
                raise CvMinerfsArtifactError("CIMG first gzip member differs from the complete p3 before-image")
            corroboration = {
                "source_container": dict(component.manifest["source_container"]),
                "first_member_sha256": component.manifest["first_member_sha256"],
                "first_member_bytes": first_bytes,
                "first_member_matches_before_image_exactly": True,
                "component_used_as_before_image": False,
            }
        artifact, bridge = tx.build_cv_minerfs_startup_install_artifact(
            raw, original_minerfs=original_minerfs,
            original_minerfs_sha256=original_minerfs_sha256,
            admitted_capacity_bytes=capacity, model_key=model_key,
            board_target=board_target, subtype=subtype,
            expected_dcent_fingerprint=expected_dcent_fingerprint,
            expected_staged_entry_sha256=expected_staged_entry_sha256,
        )
    except (overlay.PayloadContractError, tx.CvEmmcTransactionError) as error:
        raise CvMinerfsArtifactError(str(error)) from error
    return artifact, {
        "schema": "dcentos.cv-full-p3-minerfs-artifact.v1",
        "raw_bridge": bridge,
        "stock_cimg_corroboration": corroboration,
        "replace_existing_tail_requested": replace_existing_tail,
        "device_contact": "none",
        "network_contact": "none",
        "authorizes_execution": False,
        "authorizes_native_installation": False,
        "device_write_performed": False,
    }


def _file_identity(value: os.stat_result) -> tuple:
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size,
            value.st_mtime_ns, value.st_ctime_ns)


def _read_regular_file(path: Path, *, limit: int, exact: int | None = None) -> bytes:
    """Read bounded stable regular bytes; never read a block/character device or FIFO."""
    path = Path(path)
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_size > limit
            or (exact is not None and before.st_size != exact)):
        raise CvMinerfsArtifactError("bounded regular file with the required byte length needed: " + str(path))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or _file_identity(opened) != _file_identity(before):
            raise CvMinerfsArtifactError("input file changed before reading: " + str(path))
        chunks = []
        count = 0
        while count <= limit:
            block = os.read(descriptor, min(1024 * 1024, limit + 1 - count))
            if not block:
                break
            chunks.append(block)
            count += len(block)
        after = os.fstat(descriptor)
        named_after = path.lstat()
        if (_file_identity(opened) != _file_identity(after)
                or _file_identity(after) != _file_identity(named_after)
                or count != opened.st_size or count > limit
                or (exact is not None and count != exact)):
            raise CvMinerfsArtifactError("input file changed while reading: " + str(path))
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _sources(before_image: Path, *, admitted_capacity_bytes: int,
             stock_cimg: Path | None) -> tuple[bytes, bytes | None]:
    capacity = tx.window_by_name("minerfs").size_bytes
    if type(admitted_capacity_bytes) is not int or admitted_capacity_bytes != capacity:
        raise CvMinerfsArtifactError("admitted capacity differs from the registered p3 window")
    original = _read_regular_file(before_image, limit=capacity, exact=capacity)
    component = (_read_regular_file(stock_cimg, limit=capacity + 128)
                 if stock_cimg is not None else None)
    return original, component


def prepare_cv_minerfs_artifact(
    *, before_image: Path, original_minerfs_sha256: str,
    admitted_capacity_bytes: int, output_dir: Path, model_key: str,
    board_target: str, subtype: str, expected_dcent_fingerprint: str,
    stock_cimg: Path | None = None, replace_existing_tail: bool = False,
    expected_staged_entry_sha256: str | None = None,
) -> tuple[tx.CvInstallArtifact, dict]:
    """Create new host files only; an existing output path is never replaced.

    The binding receipt is the final completion file. A failed/partial host
    publication remains unconsumable by load_cv_minerfs_artifact; it grants no
    device authority and is never silently overwritten on a later invocation.
    """
    output_dir = Path(output_dir)
    if output_dir.exists() or output_dir.is_symlink():
        raise CvMinerfsArtifactError("output path already exists: " + str(output_dir))
    original, component = _sources(before_image, admitted_capacity_bytes=admitted_capacity_bytes,
                                   stock_cimg=stock_cimg)
    artifact, binding = build_cv_minerfs_artifact(
        original_minerfs=original, original_minerfs_sha256=original_minerfs_sha256,
        admitted_capacity_bytes=admitted_capacity_bytes, model_key=model_key,
        board_target=board_target, subtype=subtype,
        expected_dcent_fingerprint=expected_dcent_fingerprint,
        stock_cimg=component, replace_existing_tail=replace_existing_tail,
        expected_staged_entry_sha256=expected_staged_entry_sha256,
    )
    artifact.verified()
    files = {
        PAYLOAD_FILE: artifact.payloads["minerfs"],
        ARTIFACT_FILE: _json({"manifest": artifact.manifest(),
                              "manifest_sha256": artifact.manifest_sha256}),
        BINDING_FILE: _json(binding),
    }
    # Exclusive mkdir claims a fresh directory. Each file is likewise no-clobber;
    # publish completion last and verify each actual host-file write by readback.
    output_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    for name, data in files.items():
        with (output_dir / name).open("xb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if _read_regular_file(output_dir / name, limit=len(data), exact=len(data)) != data:
            raise CvMinerfsArtifactError("host artifact readback differs: " + name)
    return artifact, binding


def load_cv_minerfs_artifact(
    artifact_dir: Path, *, before_image: Path, original_minerfs_sha256: str,
    admitted_capacity_bytes: int, stock_cimg: Path | None = None,
    replace_existing_tail: bool = False,
    expected_staged_entry_sha256: str | None = None,
) -> tuple[tx.CvInstallArtifact, dict]:
    """Reproduce and verify saved bytes using the supplied full p3 source again.

    Metadata and a self-consistent file digest cannot substitute for the exact
    supplied before-image. A future device transport must still rejoin that
    source digest to its independently captured before-image before writing.
    """
    artifact_dir = Path(artifact_dir)
    if artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise CvMinerfsArtifactError("regular host artifact directory required")
    original, component = _sources(before_image, admitted_capacity_bytes=admitted_capacity_bytes,
                                   stock_cimg=stock_cimg)
    artifact_bytes = _read_regular_file(artifact_dir / ARTIFACT_FILE, limit=_MAX_JSON_BYTES)
    try:
        saved = json.loads(artifact_bytes)
        manifest = saved["manifest"]
        targets = manifest["board_targets"]
        if type(targets) is not list or len(targets) != 1 or type(targets[0]) is not str:
            raise ValueError("one exact board target required")
        for key in ("model_key", "subtype", "expected_dcent_fingerprint"):
            if type(manifest[key]) is not str or not manifest[key]:
                raise ValueError("exact artifact identity required")
        artifact, binding = build_cv_minerfs_artifact(
            original_minerfs=original, original_minerfs_sha256=original_minerfs_sha256,
            admitted_capacity_bytes=admitted_capacity_bytes,
            model_key=manifest["model_key"], board_target=targets[0],
            subtype=manifest["subtype"], expected_dcent_fingerprint=manifest["expected_dcent_fingerprint"],
            stock_cimg=component, replace_existing_tail=replace_existing_tail,
            expected_staged_entry_sha256=expected_staged_entry_sha256,
        )
    except (ValueError, KeyError, TypeError) as error:
        raise CvMinerfsArtifactError("saved artifact/source binding differs: " + str(error)) from error
    if artifact_bytes != _json({"manifest": artifact.manifest(),
                               "manifest_sha256": artifact.manifest_sha256}):
        raise CvMinerfsArtifactError("saved transaction manifest differs from the reproduced artifact")
    payload = _read_regular_file(artifact_dir / PAYLOAD_FILE, limit=admitted_capacity_bytes)
    if payload != artifact.payloads["minerfs"]:
        raise CvMinerfsArtifactError("saved minerfs payload differs from the reproduced artifact")
    if _read_regular_file(artifact_dir / BINDING_FILE, limit=_MAX_JSON_BYTES) != _json(binding):
        raise CvMinerfsArtifactError("saved startup/source binding receipt differs")
    return artifact.verified(), binding
