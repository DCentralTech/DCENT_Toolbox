# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Experimental host-image construction for typed AM1 S11/S15/T15 bundles.

The companion evidence analyzer admits only a complete, hash-bound, exact
model/control-board bundle.  Admission is intentionally weaker than trust: the
bundle manifest is still self-declared and no cold boot has been witnessed.
This module therefore produces only a new regular-file FAT image plus a
sidecar manifest.  It never writes removable media, contacts a miner, invokes a
subprocess, authorizes operator boot, or mutates miner storage.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Final

from dcent_toolbox.core.am1_sibling_sd_evidence import (
    AM1_SIBLING_ARTIFACT_FILENAMES,
    MANIFEST_NAME,
    MAX_ARTIFACT_BYTES,
    Am1ArtifactInventory,
    Am1SiblingEvidenceError,
    analyze_am1_sibling_sd_bundle,
)
from dcent_toolbox.unlocks.sd_card_builder import (
    BACKEND_HANDROLLED,
    MAX_IMAGE_MB,
    SDCardImage,
    build_sd_image,
)


_MAX_IMAGE_BYTES: Final = MAX_IMAGE_MB * 1024 * 1024


class Am1SiblingExternalMediaError(ValueError):
    """Raised when a source or output cannot satisfy the host-only contract."""


def _is_reparse(metadata: os.stat_result) -> bool:
    flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(metadata, "st_file_attributes", 0) & flag)


def _resolve_bundle(bundle_dir: Path) -> Path:
    supplied = Path(bundle_dir)
    try:
        before = supplied.lstat()
        root = supplied.resolve(strict=True)
    except OSError as exc:
        raise Am1SiblingExternalMediaError(
            f"cannot resolve bundle directory: {exc}"
        ) from exc
    if (
        supplied.is_symlink()
        or not stat.S_ISDIR(before.st_mode)
        or _is_reparse(before)
        or not root.is_dir()
    ):
        raise Am1SiblingExternalMediaError(
            "bundle must be a real directory, not a symlink or reparse point"
        )
    return root


def _read_regular(
    path: Path,
    *,
    label: str,
    expected_size: int | None = None,
    expected_sha256: str = "",
    limit: int = MAX_ARTIFACT_BYTES,
) -> tuple[bytes, str]:
    try:
        before = path.lstat()
    except OSError as exc:
        raise Am1SiblingExternalMediaError(f"cannot inspect {label}: {exc}") from exc
    if path.is_symlink() or not stat.S_ISREG(before.st_mode) or _is_reparse(before):
        raise Am1SiblingExternalMediaError(
            f"{label} must be a regular non-symlink, non-reparse file"
        )
    if getattr(before, "st_nlink", 1) != 1:
        raise Am1SiblingExternalMediaError(f"{label} must not have hard-link aliases")
    if not 0 < before.st_size <= limit:
        raise Am1SiblingExternalMediaError(f"{label} size is outside the bounded policy")
    if expected_size is not None and before.st_size != expected_size:
        raise Am1SiblingExternalMediaError(
            f"{label} size changed after analysis: {before.st_size} != {expected_size}"
        )

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb", closefd=True) as handle:
            opened = os.fstat(handle.fileno())
            if not os.path.samestat(before, opened):
                raise Am1SiblingExternalMediaError(
                    f"{label} identity changed while opening"
                )
            payload = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
            if (
                not os.path.samestat(opened, after)
                or after.st_size != len(payload)
                or len(payload) > limit
            ):
                raise Am1SiblingExternalMediaError(
                    f"{label} identity or size changed while reading"
                )
    except OSError as exc:
        raise Am1SiblingExternalMediaError(f"cannot safely read {label}: {exc}") from exc

    digest = hashlib.sha256(payload).hexdigest()
    if expected_sha256 and digest != expected_sha256:
        raise Am1SiblingExternalMediaError(
            f"{label} changed after analysis; SHA256 {digest} != {expected_sha256}"
        )
    return payload, digest


def _refuse_new_output(output_path: Path, sources: tuple[Path, ...]) -> tuple[Path, Path]:
    output = Path(output_path).resolve(strict=False)
    manifest = output.with_suffix(output.suffix + ".manifest.json")
    for label, path in (("image", output), ("manifest", manifest)):
        if path.exists() or path.is_symlink():
            raise Am1SiblingExternalMediaError(
                f"refusing to overwrite existing {label} output: {path}"
            )
    for source in sources:
        try:
            resolved = source.resolve(strict=True)
        except OSError as exc:
            raise Am1SiblingExternalMediaError(
                f"cannot compare output and source: {exc}"
            ) from exc
        if output == resolved or manifest == resolved:
            raise Am1SiblingExternalMediaError(f"output aliases source artifact: {source}")
    return output, manifest


def _write_all(descriptor: int, payload: bytes) -> None:
    offset = 0
    while offset < len(payload):
        written = os.write(descriptor, payload[offset : offset + 1024 * 1024])
        if written <= 0:
            raise Am1SiblingExternalMediaError("short write while publishing AM1 image")
        offset += written


def _publish_exclusive_pair(
    image_path: Path,
    manifest_path: Path,
    image_payload: bytes,
    manifest_payload: bytes,
) -> None:
    image_path.parent.mkdir(parents=True, exist_ok=True)
    parent = image_path.parent.resolve(strict=True)
    parent_metadata = os.lstat(parent)
    if not stat.S_ISDIR(parent_metadata.st_mode) or _is_reparse(parent_metadata):
        raise Am1SiblingExternalMediaError(
            "output parent must be a real non-reparse directory"
        )

    outputs = (parent / image_path.name, parent / manifest_path.name)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    opened: list[tuple[Path, int, os.stat_result]] = []
    try:
        for path in outputs:
            descriptor = os.open(path, flags, 0o600)
            metadata = os.fstat(descriptor)
            current = os.lstat(path)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or getattr(metadata, "st_nlink", 1) != 1
                or _is_reparse(current)
                or not os.path.samestat(metadata, current)
            ):
                os.close(descriptor)
                try:
                    if os.path.samestat(metadata, os.lstat(path)):
                        os.unlink(path)
                except OSError:
                    pass
                raise Am1SiblingExternalMediaError(
                    f"exclusive output identity could not be retained: {path}"
                )
            opened.append((path, descriptor, metadata))

        _write_all(opened[0][1], image_payload)
        os.fsync(opened[0][1])
        _write_all(opened[1][1], manifest_payload)
        os.fsync(opened[1][1])
        for path, descriptor, metadata in opened:
            if not os.path.samestat(metadata, os.fstat(descriptor)) or not os.path.samestat(
                metadata, os.lstat(path)
            ):
                raise Am1SiblingExternalMediaError(
                    f"output identity changed during publication: {path}"
                )
    except (OSError, Am1SiblingExternalMediaError) as exc:
        for path, descriptor, metadata in reversed(opened):
            try:
                if os.path.samestat(metadata, os.lstat(path)):
                    os.unlink(path)
            except OSError:
                pass
            try:
                os.close(descriptor)
            except OSError:
                pass
        if isinstance(exc, Am1SiblingExternalMediaError):
            raise
        raise Am1SiblingExternalMediaError(
            f"cannot publish AM1 image exclusively: {exc}"
        ) from exc
    else:
        for _, descriptor, _ in opened:
            os.close(descriptor)


def _records_by_role(
    records: tuple[Am1ArtifactInventory, ...],
) -> dict[str, Am1ArtifactInventory]:
    by_role = {record.role: record for record in records}
    if set(by_role) != set(AM1_SIBLING_ARTIFACT_FILENAMES):
        raise Am1SiblingExternalMediaError(
            "analyzed artifact inventory is incomplete or contains duplicate roles"
        )
    return by_role


def build_am1_sibling_external_media(
    board_target: str,
    bundle_dir: Path,
    output_path: Path,
    *,
    control_board_id: str = "",
    image_size_mb: int = 64,
) -> dict[str, object]:
    """Build one Experimental regular-file image; never write removable media."""

    root = _resolve_bundle(bundle_dir)
    _, source_manifest_sha256 = _read_regular(
        root / MANIFEST_NAME,
        label=MANIFEST_NAME,
        limit=256 * 1024,
    )
    try:
        analysis = analyze_am1_sibling_sd_bundle(
            board_target,
            root,
            control_board_id=control_board_id,
        )
    except Am1SiblingEvidenceError as exc:
        raise Am1SiblingExternalMediaError(str(exc)) from exc
    if not analysis.builder_authorized or not analysis.bundle_candidate_complete:
        detail = "; ".join(analysis.missing_evidence or analysis.blockers)
        raise Am1SiblingExternalMediaError(f"AM1 sibling bundle refused: {detail}")

    records = _records_by_role(analysis.artifacts)
    source_paths = tuple(root / name for name in AM1_SIBLING_ARTIFACT_FILENAMES.values())
    output, sidecar = _refuse_new_output(
        Path(output_path),
        (root / MANIFEST_NAME,) + source_paths,
    )

    staged_payloads: dict[str, bytes] = {}
    source_hashes: dict[str, str] = {}
    for role, filename in AM1_SIBLING_ARTIFACT_FILENAMES.items():
        record = records[role]
        payload, digest = _read_regular(
            root / filename,
            label=f"{role} {filename}",
            expected_size=record.expected_bytes,
            expected_sha256=record.expected_sha256,
        )
        staged_payloads[filename] = payload
        source_hashes[filename] = digest
    _read_regular(
        root / MANIFEST_NAME,
        label=MANIFEST_NAME,
        expected_sha256=source_manifest_sha256,
        limit=256 * 1024,
    )

    with tempfile.TemporaryDirectory(prefix="dcent-am1-sibling-") as temporary:
        stage = Path(temporary)
        for name, payload in staged_payloads.items():
            (stage / name).write_bytes(payload)
        # SD-ADV-H3 pin law: sibling targets (am1-s11/s15/t15) sit outside the
        # builder's SHA-pinned S9 set, so the generic build refuses their
        # boot chain at the door. This flow pins the exact bundle bytes
        # itself above (per-role SHA256 inventory + manifest binding), so it
        # names the staged boot container for the deliberate admission.
        image: SDCardImage = build_sd_image(
            stage,
            stage / "dcent-am1-sibling.img",
            target_model=analysis.board_target,
            image_size_mb=image_size_mb,
            backend=BACKEND_HANDROLLED,
            verify=True,
            allow_unpinned_boot=AM1_SIBLING_ARTIFACT_FILENAMES["boot_container"],
        )
        if image.verified is not True:
            raise Am1SiblingExternalMediaError(
                "AM1 sibling image did not pass FAT readback"
            )
        image_payload, image_sha256 = _read_regular(
            stage / "dcent-am1-sibling.img",
            label="built image",
            limit=_MAX_IMAGE_BYTES,
        )
        document: dict[str, object] = {
            "schema": "dcentos.am1_sibling_external_media.v1",
            "board_target": analysis.board_target,
            "control_board_id": analysis.control_board_id,
            "soc_model": analysis.soc_model,
            "state": "experimental-host-artifact-built-untrusted-source",
            "image": output.name,
            "image_size_bytes": len(image_payload),
            "image_sha256": image_sha256,
            "boot_files": list(staged_payloads),
            "source_hashes": source_hashes,
            "source_manifest_sha256": source_manifest_sha256,
            "builder_backend": image.backend,
            "fat_readback_verified": image.verified,
            "fat_verify_method": image.verify_method,
            "source_analysis": analysis.to_dict(),
            "artifact_build_authorized": True,
            "external_media_write_authorized": False,
            "operator_boot_authorized": False,
            "persistent_install_authorized": False,
            "cold_boot_witnessed": False,
            "device_contact": "none",
            "network_contact": "none",
            "proof_scope": "self-declared-hash-bound-experimental-host-artifact-only",
        }
        manifest_payload = (json.dumps(document, indent=2, sort_keys=True) + "\n").encode(
            "utf-8"
        )
        _publish_exclusive_pair(output, sidecar, image_payload, manifest_payload)

    return {
        **document,
        "image_path": str(output),
        "manifest_path": str(sidecar),
    }


__all__ = [
    "Am1SiblingExternalMediaError",
    "build_am1_sibling_external_media",
]
