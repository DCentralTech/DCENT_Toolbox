# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""The Nano 3 recovery-payload medium writer and importer (round-5 gap G4).

The recovery-payload builder (:mod:`dcent_toolbox.core.nano3_recovery_payload`)
and the v1/v2 capsule / medium-receipt verifiers existed as pure libraries with
no way for an operator to actually produce or consume a recovery set — the
recovery-media catalog row honestly said ``dormant``.  This module is the desk
half of gap G4 (NANO3-NANO3S-GAPMAP.md §4): a PLANNER plus a host-file emitter
for the recoverable medium artifact, and the importer that reads a composed
set back, re-verifies it end to end, and extracts the artifacts the K230 rail
consumes.

What the medium IS (every fact desk-proven, nothing invented)
=============================================================

The medium image is exactly the format ``build_nano3_recovery_payload``
produces and ``inspect_nano3_recovery_payload`` verifies:

* an immutable payload prefix — a 128-byte binary header plus a canonical
  JSON index inside a fixed 8192-byte header region, then the seven
  role-ordered artifacts (rollback / loader / recovery-tool / instructions /
  three Ed25519 designated-public keys) at 4096-byte alignment with 0xFF
  padding, the whole prefix covered by its SHA-256;
* a separate trailing receipt-journal reservation, excluded from the prefix
  hash and opaque until a receipt verifier admits it.

The rail-consumption side is joined through the REAL rail planner, not a
narrative: the ``rollback`` entry is a V2 kdimg holding exactly the
``rootfs_1``/``rootfs_2`` partitions in the pinned Nano 3 NAND geometry
(``NANO3_ROOTFS_SLOTS``, mirrored by ``NANO3_IMAGE_MAP`` in
:mod:`dcent_toolbox.core.k230_image_build`), and the importer proves the
extracted container plans cleanly through
:func:`dcent_toolbox.core.k230_flasher.plan_flash` for model ``nano3`` (pure,
no device contact).  The ``loader`` entry is the SHA-pinned READ_LBA loader
(``TRUSTED_READ_LBA_LOADER_SHA256``) the KBURN transport
(:mod:`dcent_toolbox.transport.k230_kburn`) uploads.

Honesty laws
============

* Host files only.  The emitter creates ordinary regular files with
  exclusive-create semantics and refuses device-looking paths, symlinks,
  existing outputs, and path aliasing.  It NEVER opens a block device, never
  contacts a miner, and never writes physical media.
* Compose-then-inspect: after writing, the image is read back and re-verified
  through the full payload inspector before success is reported.
* Every physical-durability claim stays hard-false.  Writing a host file is
  not a physical medium write, flush, or readback; the fixture-latched
  two-medium receipt flow (verified by :mod:`dcent_toolbox.core.nano3_recovery_medium`
  and ``..._v2``) is bench-gated and is named as a refusal, not silently
  claimed.  Device flashing stays the separately-gated K230 KBURN rail.
* The manifest is a record, not authority.  Expected bindings are caller-owned
  typed trust anchors; a manifest's binding record only reconstructs them when
  the caller explicitly asks, and every result says where its bindings came
  from.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from dcent_toolbox.core.k230_flasher import K230FlashError, plan_flash
from dcent_toolbox.core.kdimg import KdImage, KdimgError
from dcent_toolbox.core.nano3_recovery_medium import (
    NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES,
)
from dcent_toolbox.core import nano3_recovery_payload as _payload_module
from dcent_toolbox.core.nano3_recovery_payload import (
    NANO3_RECOVERY_AUTHORITY_ROLE_ORDER,
    NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES,
    NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION,
    NANO3_RECOVERY_PAYLOAD_ROLE_ORDER,
    NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES,
    Nano3BuiltRecoveryPayload,
    Nano3RecoveryPayloadExpectedBindings,
    Nano3RecoveryPayloadInput,
    build_nano3_recovery_payload,
    inspect_nano3_recovery_payload,
)
from dcent_toolbox.core.native_sd_image import _open_regular, _regular, _unique


NANO3_RECOVERY_MEDIUM_SCHEMA = "dcentos.nano3-recovery-medium/v1"
NANO3_RECOVERY_BINDINGS_RECORD_SCHEMA = "dcent.nano3.recovery-bindings-record.v1"
NANO3_RECOVERY_MEDIUM_KIND = "nano3_recovery_payload_medium"
NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX = ".manifest.json"
NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES = 64 * 1024
NANO3_RECOVERY_MEDIUM_BOARD_TARGET = "nano3"
NANO3_RECOVERY_MEDIUM_RAIL = "k230-kburn-read-lba"
NANO3_RECOVERY_MEDIUM_RAIL_MODEL = "nano3"

# The named refusal set this writer always carries.  These are the two halves
# of G4 that are NOT desk-closable: the fixture-latched physical receipt flow
# and the separately-gated device writer.
NANO3_RECOVERY_MEDIUM_REFUSALS = (
    "physical_medium_write_flush_readback: the fixture-latched two-medium "
    "receipt flow (nano3_recovery_medium / nano3_recovery_medium_v2 verify "
    "here, produce nothing) is bench-gated — this writer emits host files "
    "and never writes or reads back a physical medium",
    "device_flashing: writing a K230 device is the separately-gated KBURN "
    "rail (k230_flasher.flash_image); the importer plans the rollback "
    "through plan_flash but never opens a device",
)

_DEVICE_PATH_MARKERS = (
    "/dev/",
    "rdisk",
    "\\\\.\\physicaldrive",
    "/devices/",
    "/sys/block/",
    "/dev/disk/",
)


class Nano3RecoveryMediumWriterError(RuntimeError):
    """A recovery-medium composition or import failed closed."""


# ---------------------------------------------------------------------------
# Small shared helpers
# ---------------------------------------------------------------------------


def _sha256_chunks(data: Union[bytes, memoryview]) -> str:
    view = memoryview(data)
    digest = hashlib.sha256()
    for offset in range(0, len(view), 1024 * 1024):
        digest.update(view[offset : offset + 1024 * 1024])
    return digest.hexdigest()


def _require_int(value: object, context: str, *, minimum: int = 0, maximum: int = (1 << 63) - 1) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3RecoveryMediumWriterError(
            f"{context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _require_hex(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3RecoveryMediumWriterError(
            f"{context} must be a nonzero lowercase SHA-256 hex digest"
        )
    return value


def _require_text(value: object, context: str, *, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise Nano3RecoveryMediumWriterError(f"{context} must be bounded text")
    return value


def _require_exact_keys(
    value: Mapping[str, object], expected: Sequence[str], context: str
) -> None:
    if set(value) != set(expected):
        missing = sorted(set(expected) - set(value))
        unknown = sorted(set(value) - set(expected))
        raise Nano3RecoveryMediumWriterError(
            f"{context} keys mismatch (missing={missing}, unknown={unknown})"
        )


def looks_like_device_path(path: Union[str, Path]) -> bool:
    """True when a path resembles a raw block device (refused before I/O)."""
    normalized = str(path).lower().replace("\\", "/")
    return any(marker in normalized for marker in _DEVICE_PATH_MARKERS)


def _refuse_device_path(path: Path, label: str) -> None:
    if looks_like_device_path(path):
        raise Nano3RecoveryMediumWriterError(
            f"REFUSED: {label} path {str(path)!r} looks like a raw block "
            "device. The Nano 3 recovery-medium writer only ever creates "
            "regular host files; writing physical media is a separate, "
            "explicitly gated operator step"
        )


def _refuse_existing(path: Path, label: str) -> None:
    if path.is_symlink():
        raise Nano3RecoveryMediumWriterError(
            f"REFUSED: {label} path {str(path)!r} is an existing symlink; "
            "the writer never follows or replaces output symlinks"
        )
    if path.exists():
        raise Nano3RecoveryMediumWriterError(
            f"REFUSED: {label} path {str(path)!r} already exists; the writer "
            "creates new files exclusively and never replaces"
        )


def _write_exclusive(path: Path, chunks: Iterable[bytes], *, mode: int = 0o644) -> str:
    """Create *path* exclusively and stream chunks through SHA-256.

    Any failure removes the partial file — a refused compose never leaves a
    half-written artifact that could be mistaken for a medium.
    """
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    digest = hashlib.sha256()
    descriptor = os.open(path, flags, mode)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            for chunk in chunks:
                digest.update(chunk)
                stream.write(chunk)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return digest.hexdigest()


def _read_bounded(path: Path, maximum: int, *, label: str) -> bytes:
    before = _regular(Path(path), maximum)
    with _open_regular(Path(path), before) as stream:
        data = stream.read(maximum + 1)
    if len(data) != before.st_size:
        raise Nano3RecoveryMediumWriterError(f"{label} changed while reading")
    return data


# ---------------------------------------------------------------------------
# Expected-bindings record (the manifest/CLI projection)
# ---------------------------------------------------------------------------

_BINDINGS_TOP_KEYS = ("schema", "payload_profile_revision", "artifacts", "rollback", "authorities")
_BINDINGS_ARTIFACT_KEYS = (
    "role",
    "filename",
    "sha256",
    "size_bytes",
    "provenance_label",
    "provenance_record_sha256",
)
_BINDINGS_ROLLBACK_KEYS = (
    "chip_info",
    "board_info",
    "image_info",
    "model_profile_revision",
    "donor_revision",
    "donor_sha256",
    "release_manifest_sha256",
    "rootfs_1_content_size_bytes",
    "rootfs_1_content_sha256",
    "rootfs_2_content_size_bytes",
    "rootfs_2_content_sha256",
)
_BINDINGS_AUTHORITY_KEYS = (
    "role",
    "algorithm",
    "key_id",
    "designated_public_key_hex",
    "designated_public_key_sha256",
)


def nano3_recovery_expected_bindings_record(
    bindings: Nano3RecoveryPayloadExpectedBindings,
) -> dict:
    """Project typed expected bindings into the canonical JSON record."""
    if type(bindings) is not Nano3RecoveryPayloadExpectedBindings:
        raise Nano3RecoveryMediumWriterError(
            "expected bindings must use the exact typed dataclass"
        )
    return {
        "schema": NANO3_RECOVERY_BINDINGS_RECORD_SCHEMA,
        "payload_profile_revision": bindings.payload_profile_revision,
        "artifacts": [
            {
                "role": item.role,
                "filename": item.filename,
                "sha256": item.sha256,
                "size_bytes": item.size_bytes,
                "provenance_label": item.provenance_label,
                "provenance_record_sha256": item.provenance_record_sha256,
            }
            for item in bindings.artifacts
        ],
        "rollback": {
            "chip_info": bindings.rollback.chip_info,
            "board_info": bindings.rollback.board_info,
            "image_info": bindings.rollback.image_info,
            "model_profile_revision": bindings.rollback.model_profile_revision,
            "donor_revision": bindings.rollback.donor_revision,
            "donor_sha256": bindings.rollback.donor_sha256,
            "release_manifest_sha256": bindings.rollback.release_manifest_sha256,
            "rootfs_1_content_size_bytes": bindings.rollback.rootfs_1_content_size_bytes,
            "rootfs_1_content_sha256": bindings.rollback.rootfs_1_content_sha256,
            "rootfs_2_content_size_bytes": bindings.rollback.rootfs_2_content_size_bytes,
            "rootfs_2_content_sha256": bindings.rollback.rootfs_2_content_sha256,
        },
        "authorities": [
            {
                "role": item.role,
                "algorithm": item.algorithm,
                "key_id": item.key_id,
                "designated_public_key_hex": item.designated_public_key_bytes.hex(),
                "designated_public_key_sha256": item.designated_public_key_sha256,
            }
            for item in bindings.authorities
        ],
    }


def nano3_recovery_expected_bindings_from_record(
    record: Mapping[str, object],
) -> Nano3RecoveryPayloadExpectedBindings:
    """Reconstruct typed expected bindings from the canonical record.

    Structural validation happens here; the full semantic law (role order,
    neutral provenance labels, Ed25519 encoding, slot bindings, loader pin)
    is re-enforced by the builder/inspector, which remain the authority.
    """
    from dcent_toolbox.core.nano3_recovery_payload import (
        Nano3RecoveryArtifactExpectedBindings,
        Nano3RecoveryAuthorityExpectedBindings,
        Nano3RecoveryRollbackExpectedBindings,
    )

    if not isinstance(record, dict):
        raise Nano3RecoveryMediumWriterError("bindings record must be an object")
    _require_exact_keys(record, _BINDINGS_TOP_KEYS, "bindings record")
    if record["schema"] != NANO3_RECOVERY_BINDINGS_RECORD_SCHEMA:
        raise Nano3RecoveryMediumWriterError(
            "bindings record schema is not admitted"
        )
    profile = _require_text(
        record["payload_profile_revision"], "bindings record payload_profile_revision"
    )
    if profile != NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION:
        raise Nano3RecoveryMediumWriterError(
            "bindings record payload_profile_revision is not admitted"
        )
    raw_artifacts = record["artifacts"]
    if not isinstance(raw_artifacts, list) or len(raw_artifacts) != len(
        NANO3_RECOVERY_PAYLOAD_ROLE_ORDER
    ):
        raise Nano3RecoveryMediumWriterError(
            "bindings record artifacts must be the exact seven-item array"
        )
    artifacts = []
    for index, raw in enumerate(raw_artifacts):
        if not isinstance(raw, dict):
            raise Nano3RecoveryMediumWriterError(f"bindings artifact[{index}] must be an object")
        _require_exact_keys(raw, _BINDINGS_ARTIFACT_KEYS, f"bindings artifact[{index}]")
        artifacts.append(
            Nano3RecoveryArtifactExpectedBindings(
                role=_require_text(raw["role"], f"bindings artifact[{index}].role", maximum=64),
                filename=_require_text(raw["filename"], f"bindings artifact[{index}].filename"),
                sha256=_require_hex(raw["sha256"], f"bindings artifact[{index}].sha256"),
                size_bytes=_require_int(
                    raw["size_bytes"], f"bindings artifact[{index}].size_bytes", minimum=1
                ),
                provenance_label=_require_text(
                    raw["provenance_label"], f"bindings artifact[{index}].provenance_label"
                ),
                provenance_record_sha256=_require_hex(
                    raw["provenance_record_sha256"],
                    f"bindings artifact[{index}].provenance_record_sha256",
                ),
            )
        )
    raw_rollback = record["rollback"]
    if not isinstance(raw_rollback, dict):
        raise Nano3RecoveryMediumWriterError("bindings rollback must be an object")
    _require_exact_keys(raw_rollback, _BINDINGS_ROLLBACK_KEYS, "bindings rollback")
    rollback = Nano3RecoveryRollbackExpectedBindings(
        chip_info=_require_text(raw_rollback["chip_info"], "bindings rollback.chip_info"),
        board_info=_require_text(raw_rollback["board_info"], "bindings rollback.board_info"),
        image_info=_require_text(raw_rollback["image_info"], "bindings rollback.image_info"),
        model_profile_revision=_require_text(
            raw_rollback["model_profile_revision"], "bindings rollback.model_profile_revision"
        ),
        donor_revision=_require_text(
            raw_rollback["donor_revision"], "bindings rollback.donor_revision"
        ),
        donor_sha256=_require_hex(raw_rollback["donor_sha256"], "bindings rollback.donor_sha256"),
        release_manifest_sha256=_require_hex(
            raw_rollback["release_manifest_sha256"], "bindings rollback.release_manifest_sha256"
        ),
        rootfs_1_content_size_bytes=_require_int(
            raw_rollback["rootfs_1_content_size_bytes"],
            "bindings rollback.rootfs_1_content_size_bytes",
            minimum=1,
        ),
        rootfs_1_content_sha256=_require_hex(
            raw_rollback["rootfs_1_content_sha256"], "bindings rollback.rootfs_1_content_sha256"
        ),
        rootfs_2_content_size_bytes=_require_int(
            raw_rollback["rootfs_2_content_size_bytes"],
            "bindings rollback.rootfs_2_content_size_bytes",
            minimum=1,
        ),
        rootfs_2_content_sha256=_require_hex(
            raw_rollback["rootfs_2_content_sha256"], "bindings rollback.rootfs_2_content_sha256"
        ),
    )
    raw_authorities = record["authorities"]
    if not isinstance(raw_authorities, list) or len(raw_authorities) != len(
        NANO3_RECOVERY_AUTHORITY_ROLE_ORDER
    ):
        raise Nano3RecoveryMediumWriterError(
            "bindings record authorities must be the exact three-item array"
        )
    authorities = []
    for index, raw in enumerate(raw_authorities):
        if not isinstance(raw, dict):
            raise Nano3RecoveryMediumWriterError(
                f"bindings authority[{index}] must be an object"
            )
        _require_exact_keys(raw, _BINDINGS_AUTHORITY_KEYS, f"bindings authority[{index}]")
        raw_key = raw["designated_public_key_hex"]
        if not isinstance(raw_key, str) or len(raw_key) != 64:
            raise Nano3RecoveryMediumWriterError(
                f"bindings authority[{index}].designated_public_key_hex must be 32 bytes hex"
            )
        try:
            key_bytes = bytes.fromhex(raw_key)
        except ValueError as exc:
            raise Nano3RecoveryMediumWriterError(
                f"bindings authority[{index}].designated_public_key_hex is not hex"
            ) from exc
        if len(key_bytes) != 32:
            raise Nano3RecoveryMediumWriterError(
                f"bindings authority[{index}].designated_public_key_hex must be 32 bytes hex"
            )
        authorities.append(
            Nano3RecoveryAuthorityExpectedBindings(
                role=_require_text(raw["role"], f"bindings authority[{index}].role"),
                algorithm=_require_text(raw["algorithm"], f"bindings authority[{index}].algorithm"),
                key_id=_require_text(raw["key_id"], f"bindings authority[{index}].key_id"),
                designated_public_key_bytes=key_bytes,
                designated_public_key_sha256=_require_hex(
                    raw["designated_public_key_sha256"],
                    f"bindings authority[{index}].designated_public_key_sha256",
                ),
            )
        )
    return Nano3RecoveryPayloadExpectedBindings(
        payload_profile_revision=profile,
        artifacts=tuple(artifacts),
        rollback=rollback,
        authorities=tuple(authorities),
    )


# ---------------------------------------------------------------------------
# Input loading (CLI side: a directory of role files + typed bindings)
# ---------------------------------------------------------------------------


def load_nano3_recovery_inputs(
    input_dir: Union[str, Path],
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
) -> Tuple[Nano3RecoveryPayloadInput, ...]:
    """Read the seven role files from a directory, in role order.

    Filenames come from the caller's bindings (already validated as portable
    basenames by the payload module); each file is read through the bounded
    regular-file path with its exact declared size as the bound.
    """
    directory = Path(input_dir)
    if directory.is_symlink() or not directory.is_dir():
        raise Nano3RecoveryMediumWriterError(
            "recovery input directory must be a real directory (no symlinks)"
        )
    if looks_like_device_path(directory):
        raise Nano3RecoveryMediumWriterError(
            "REFUSED: recovery input directory looks like a device path"
        )
    by_role = {item.role: item for item in expected_bindings.artifacts}
    inputs: List[Nano3RecoveryPayloadInput] = []
    for role in NANO3_RECOVERY_PAYLOAD_ROLE_ORDER:
        artifact = by_role[role]
        path = directory / artifact.filename
        if path.is_symlink() or not path.is_file():
            raise Nano3RecoveryMediumWriterError(
                f"recovery input for role {role!r} is missing or not a regular "
                f"file: {path}"
            )
        data = _read_bounded(path, artifact.size_bytes, label=f"recovery input {role}")
        if len(data) != artifact.size_bytes:
            raise Nano3RecoveryMediumWriterError(
                f"recovery input for role {role!r} ({artifact.filename}) is "
                f"{len(data)} bytes but its binding declares {artifact.size_bytes}"
            )
        inputs.append(Nano3RecoveryPayloadInput(role, artifact.filename, data))
    return tuple(inputs)


# ---------------------------------------------------------------------------
# The planner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Nano3RecoveryMediumPlan:
    """A pure composition plan; no file is touched to produce one."""

    built: Nano3BuiltRecoveryPayload
    medium_image_size_bytes: int
    medium_image_sha256: str
    meets_capsule_medium_floor: bool
    capsule_medium_floor_bytes: int
    refusals: Tuple[str, ...] = NANO3_RECOVERY_MEDIUM_REFUSALS
    physical_medium_written: bool = field(default=False, init=False)
    physical_flush_proven: bool = field(default=False, init=False)
    physical_readback_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    block_device_write: str = field(default="none", init=False)


def plan_nano3_recovery_medium(
    inputs: Tuple[Nano3RecoveryPayloadInput, ...],
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    receipt_journal_size_bytes: int = NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES,
) -> Nano3RecoveryMediumPlan:
    """Plan the medium without touching the filesystem.

    The plan runs the real builder (bounded, hash-bound, refusing every
    malformed input) and reports the exact bytes a compose would emit.
    """
    try:
        built = build_nano3_recovery_payload(
            inputs,
            expected_bindings=expected_bindings,
            receipt_journal_size_bytes=receipt_journal_size_bytes,
        )
    except Nano3RecoveryMediumWriterError:
        raise
    except Exception as exc:
        raise Nano3RecoveryMediumWriterError(
            f"recovery payload build refused the inputs: {exc}"
        ) from exc
    image = built.immutable_payload_prefix_bytes + built.blank_receipt_journal_bytes
    return Nano3RecoveryMediumPlan(
        built=built,
        medium_image_size_bytes=len(image),
        medium_image_sha256=_sha256_chunks(image),
        meets_capsule_medium_floor=len(image) >= NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES,
        capsule_medium_floor_bytes=NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES,
    )


# ---------------------------------------------------------------------------
# The manifest
# ---------------------------------------------------------------------------

_MANIFEST_KEYS = (
    "schema",
    "kind",
    "board_target",
    "produced_utc",
    "device_contact",
    "block_device_write",
    "device_write_authority",
    "physical_medium_written",
    "physical_flush_proven",
    "physical_readback_proven",
    "rail",
    "image",
    "immutable_prefix",
    "payload_profile_revision",
    "entries",
    "authorities",
    "expected_bindings",
    "capsule_medium_floor",
    "refusals",
)
_MANIFEST_IMAGE_KEYS = ("filename", "size_bytes", "sha256")
_MANIFEST_PREFIX_KEYS = (
    "size_bytes",
    "sha256",
    "receipt_journal_offset",
    "receipt_journal_size_bytes",
    "receipt_journal_status",
    "receipt_journal_hash_scope",
)
_MANIFEST_FLOOR_KEYS = ("minimum_image_bytes", "met")
_ENTRY_KEYS = (
    "role",
    "filename",
    "offset",
    "size_bytes",
    "sha256",
    "provenance_label",
    "provenance_record_sha256",
)
_AUTHORITY_KEYS = (
    "role",
    "algorithm",
    "key_id",
    "designated_public_key_sha256",
    "key_material_semantics",
)


def _manifest_document(
    plan: Nano3RecoveryMediumPlan,
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    image_filename: str,
    image_sha256: str,
) -> dict:
    built = plan.built
    return {
        "schema": NANO3_RECOVERY_MEDIUM_SCHEMA,
        "kind": NANO3_RECOVERY_MEDIUM_KIND,
        "board_target": NANO3_RECOVERY_MEDIUM_BOARD_TARGET,
        "produced_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_contact": "none",
        "block_device_write": "none",
        "device_write_authority": False,
        "physical_medium_written": False,
        "physical_flush_proven": False,
        "physical_readback_proven": False,
        "rail": {
            "name": NANO3_RECOVERY_MEDIUM_RAIL,
            "model": NANO3_RECOVERY_MEDIUM_RAIL_MODEL,
            "loader_sha256_pin": _payload_module.TRUSTED_READ_LBA_LOADER_SHA256,
            "note": "device flashing is the separately-gated KBURN rail; "
                    "this medium is composed and imported as host files only",
        },
        "image": {
            "filename": image_filename,
            "size_bytes": plan.medium_image_size_bytes,
            "sha256": image_sha256,
        },
        "immutable_prefix": {
            "size_bytes": built.immutable_payload_prefix_size_bytes,
            "sha256": built.immutable_payload_prefix_sha256,
            "receipt_journal_offset": built.receipt_journal_offset,
            "receipt_journal_size_bytes": built.receipt_journal_size_bytes,
            "receipt_journal_status": "blank-unverified-reservation",
            "receipt_journal_hash_scope": "excluded-opaque-unverified",
        },
        "payload_profile_revision": NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION,
        "entries": [
            {
                "role": entry.role,
                "filename": entry.filename,
                "offset": entry.offset,
                "size_bytes": entry.size_bytes,
                "sha256": entry.sha256,
                "provenance_label": entry.provenance_label,
                "provenance_record_sha256": entry.provenance_record_sha256,
            }
            for entry in built.entries
        ],
        "authorities": [
            {
                "role": item.role,
                "algorithm": item.algorithm,
                "key_id": item.key_id,
                "designated_public_key_sha256": item.designated_public_key_sha256,
                "key_material_semantics": item.key_material_semantics,
            }
            for item in built.authorities
        ],
        "expected_bindings": nano3_recovery_expected_bindings_record(
            expected_bindings
        ),
        "capsule_medium_floor": {
            "minimum_image_bytes": plan.capsule_medium_floor_bytes,
            "met": plan.meets_capsule_medium_floor,
        },
        "refusals": list(plan.refusals),
    }


def parse_nano3_recovery_medium_manifest(raw: bytes) -> dict:
    """Strictly parse and validate a medium manifest document."""
    if not isinstance(raw, bytes) or not (
        0 < len(raw) <= NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES
    ):
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest must be bounded bytes"
        )
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise Nano3RecoveryMediumWriterError(
            f"recovery medium manifest is not valid JSON: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise Nano3RecoveryMediumWriterError("recovery medium manifest must be an object")
    _require_exact_keys(document, _MANIFEST_KEYS, "recovery medium manifest")
    if document["schema"] != NANO3_RECOVERY_MEDIUM_SCHEMA:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest schema is not admitted"
        )
    if document["kind"] != NANO3_RECOVERY_MEDIUM_KIND:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest kind is not admitted"
        )
    if document["board_target"] != NANO3_RECOVERY_MEDIUM_BOARD_TARGET:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest board_target must be 'nano3'"
        )
    _require_text(document["produced_utc"], "manifest produced_utc", maximum=32)
    for key, expected in (
        ("device_contact", "none"),
        ("block_device_write", "none"),
    ):
        if document[key] != expected:
            raise Nano3RecoveryMediumWriterError(
                f"recovery medium manifest {key} must be {expected!r}"
            )
    for key in ("device_write_authority", "physical_medium_written", "physical_flush_proven", "physical_readback_proven"):
        if document[key] is not False:
            raise Nano3RecoveryMediumWriterError(
                f"recovery medium manifest {key} must be exactly false"
            )
    image = document["image"]
    if not isinstance(image, dict):
        raise Nano3RecoveryMediumWriterError("manifest image must be an object")
    _require_exact_keys(image, _MANIFEST_IMAGE_KEYS, "manifest image")
    _require_text(image["filename"], "manifest image.filename", maximum=255)
    if image["filename"] != Path(image["filename"]).name:
        raise Nano3RecoveryMediumWriterError("manifest image.filename must be a basename")
    _require_int(
        image["size_bytes"],
        "manifest image.size_bytes",
        minimum=8192,
        maximum=NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES,
    )
    _require_hex(image["sha256"], "manifest image.sha256")
    prefix = document["immutable_prefix"]
    if not isinstance(prefix, dict):
        raise Nano3RecoveryMediumWriterError("manifest immutable_prefix must be an object")
    _require_exact_keys(prefix, _MANIFEST_PREFIX_KEYS, "manifest immutable_prefix")
    prefix_size = _require_int(
        prefix["size_bytes"],
        "manifest immutable_prefix.size_bytes",
        minimum=8192,
        maximum=NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES,
    )
    _require_hex(prefix["sha256"], "manifest immutable_prefix.sha256")
    journal_offset = _require_int(
        prefix["receipt_journal_offset"], "manifest immutable_prefix.receipt_journal_offset"
    )
    journal_size = _require_int(
        prefix["receipt_journal_size_bytes"],
        "manifest immutable_prefix.receipt_journal_size_bytes",
        minimum=4096,
        maximum=8 * 1024 * 1024,
    )
    if journal_offset != prefix_size or prefix_size + journal_size != image["size_bytes"]:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest prefix/journal geometry mismatch"
        )
    if prefix["receipt_journal_status"] not in (
        "blank-unverified-reservation",
        "opaque-unverified",
    ):
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest journal status is not admitted"
        )
    if prefix["receipt_journal_hash_scope"] != "excluded-opaque-unverified":
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest journal hash scope is not admitted"
        )
    if document["payload_profile_revision"] != NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest payload profile revision is not admitted"
        )
    raw_entries = document["entries"]
    if not isinstance(raw_entries, list) or len(raw_entries) != len(
        NANO3_RECOVERY_PAYLOAD_ROLE_ORDER
    ):
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest entries must be the exact seven-item array"
        )
    for index, entry in enumerate(raw_entries):
        if not isinstance(entry, dict):
            raise Nano3RecoveryMediumWriterError(f"manifest entries[{index}] must be an object")
        _require_exact_keys(entry, _ENTRY_KEYS, f"manifest entries[{index}]")
        _require_text(entry["role"], f"manifest entries[{index}].role", maximum=64)
        _require_text(entry["filename"], f"manifest entries[{index}].filename")
        _require_int(entry["offset"], f"manifest entries[{index}].offset")
        _require_int(entry["size_bytes"], f"manifest entries[{index}].size_bytes", minimum=1)
        _require_hex(entry["sha256"], f"manifest entries[{index}].sha256")
    if tuple(item["role"] for item in raw_entries) != NANO3_RECOVERY_PAYLOAD_ROLE_ORDER:
        raise Nano3RecoveryMediumWriterError("manifest entry roles/order mismatch")
    raw_authorities = document["authorities"]
    if not isinstance(raw_authorities, list) or len(raw_authorities) != len(
        NANO3_RECOVERY_AUTHORITY_ROLE_ORDER
    ):
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest authorities must be the exact three-item array"
        )
    for index, authority in enumerate(raw_authorities):
        if not isinstance(authority, dict):
            raise Nano3RecoveryMediumWriterError(
                f"manifest authorities[{index}] must be an object"
            )
        _require_exact_keys(authority, _AUTHORITY_KEYS, f"manifest authorities[{index}]")
        _require_text(authority["role"], f"manifest authorities[{index}].role")
        _require_hex(
            authority["designated_public_key_sha256"],
            f"manifest authorities[{index}].designated_public_key_sha256",
        )
    floor = document["capsule_medium_floor"]
    if not isinstance(floor, dict):
        raise Nano3RecoveryMediumWriterError("manifest capsule_medium_floor must be an object")
    _require_exact_keys(floor, _MANIFEST_FLOOR_KEYS, "manifest capsule_medium_floor")
    if floor["minimum_image_bytes"] != NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest capsule floor is not the pinned value"
        )
    if type(floor["met"]) is not bool:
        raise Nano3RecoveryMediumWriterError("manifest capsule_medium_floor.met must be a bool")
    refusals = document["refusals"]
    if (
        not isinstance(refusals, list)
        or not refusals
        or any(not isinstance(item, str) or not item for item in refusals)
    ):
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest refusals must be a non-empty string array"
        )
    # The binding record is validated through its own strict reader.
    nano3_recovery_expected_bindings_from_record(document["expected_bindings"])
    return document


def _manifest_matches_bindings(
    document: Mapping[str, object],
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
) -> None:
    """Cross-check the manifest record against caller-owned bindings."""
    record = nano3_recovery_expected_bindings_record(expected_bindings)
    if document["expected_bindings"] != record:
        raise Nano3RecoveryMediumWriterError(
            "recovery medium manifest binding record differs from the "
            "caller-owned expected bindings"
        )


# ---------------------------------------------------------------------------
# Compose (the host-file emitter)
# ---------------------------------------------------------------------------


def compose_nano3_recovery_medium(
    inputs: Tuple[Nano3RecoveryPayloadInput, ...],
    output_path: Union[str, Path],
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    receipt_journal_size_bytes: int = NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES,
) -> dict:
    """Emit the medium image + manifest as new regular host files.

    Exclusive-create, compose-then-inspect, fail-closed cleanup.  Never a
    device writer.
    """
    output = Path(output_path)
    manifest_path = Path(str(output) + NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX)
    _refuse_device_path(output, "medium image output")
    _refuse_device_path(manifest_path, "medium manifest output")
    _refuse_existing(output, "medium image output")
    _refuse_existing(manifest_path, "medium manifest output")
    parent = output.parent if str(output.parent) else Path(".")
    if not parent.is_dir() or parent.is_symlink():
        raise Nano3RecoveryMediumWriterError(
            "medium image output parent must be an existing real directory"
        )
    if manifest_path.parent != output.parent:
        raise Nano3RecoveryMediumWriterError(
            "medium manifest must sit next to the image"
        )

    plan = plan_nano3_recovery_medium(
        inputs,
        expected_bindings=expected_bindings,
        receipt_journal_size_bytes=receipt_journal_size_bytes,
    )
    built = plan.built

    def image_chunks() -> Iterable[bytes]:
        view = memoryview(built.immutable_payload_prefix_bytes)
        for offset in range(0, len(view), 1024 * 1024):
            yield bytes(view[offset : offset + 1024 * 1024])
        view = memoryview(built.blank_receipt_journal_bytes)
        for offset in range(0, len(view), 1024 * 1024):
            yield bytes(view[offset : offset + 1024 * 1024])

    image_sha256 = _write_exclusive(output, image_chunks())

    try:
        manifest = _manifest_document(
            plan,
            expected_bindings=expected_bindings,
            image_filename=output.name,
            image_sha256=image_sha256,
        )
        encoded = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        if len(encoded) > NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES:
            raise Nano3RecoveryMediumWriterError(
                "recovery medium manifest exceeds its bound"
            )
        _write_exclusive(manifest_path, [encoded], mode=0o644)
    except BaseException:
        for partial in (manifest_path, output):
            try:
                partial.unlink(missing_ok=True)
            except OSError:
                pass
        raise

    # Compose-then-inspect: read the image back through the full inspector
    # before reporting success (never trust the write path alone).
    verified = inspect_nano3_recovery_medium(
        output,
        expected_bindings=expected_bindings,
        expected_prefix_size_bytes=built.immutable_payload_prefix_size_bytes,
        expected_prefix_sha256=built.immutable_payload_prefix_sha256,
        manifest_path=manifest_path,
    )
    return {
        "schema": NANO3_RECOVERY_MEDIUM_SCHEMA,
        "state": "composed",
        "image_path": str(output),
        "manifest_path": str(manifest_path),
        "image_bytes": plan.medium_image_size_bytes,
        "image_sha256": image_sha256,
        "manifest_sha256": hashlib.sha256(encoded).hexdigest(),
        "immutable_prefix": dict(manifest["immutable_prefix"]),
        "entries": list(manifest["entries"]),
        "capsule_medium_floor": dict(manifest["capsule_medium_floor"]),
        "verified_by_inspector": verified["state"] == "inspected",
        "device_contact": "none",
        "block_device_write": "none",
        "device_write_authority": False,
        "physical_medium_written": False,
        "physical_flush_proven": False,
        "physical_readback_proven": False,
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
        "rail_consumption": verified["rail_consumption"],
        "refusals": list(plan.refusals),
    }


# ---------------------------------------------------------------------------
# Inspect / import
# ---------------------------------------------------------------------------


def _inspect_payload(
    raw: bytes,
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    expected_prefix_size_bytes: int,
    expected_prefix_sha256: str,
):
    """Run the payload inspector, re-raising in this module's error type.

    The writer's public surface speaks one error class so CLI callers get a
    structured refusal instead of a traceback for every tampered medium.
    """
    try:
        return inspect_nano3_recovery_payload(
            raw,
            expected_bindings=expected_bindings,
            expected_immutable_payload_prefix_size_bytes=expected_prefix_size_bytes,
            expected_immutable_payload_prefix_sha256=expected_prefix_sha256,
        )
    except Nano3RecoveryMediumWriterError:
        raise
    except Exception as exc:
        raise Nano3RecoveryMediumWriterError(
            f"recovery payload verification refused the medium: {exc}"
        ) from exc


def inspect_nano3_recovery_medium(
    image_path: Union[str, Path],
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    expected_prefix_size_bytes: int,
    expected_prefix_sha256: str,
    manifest_path: Optional[Union[str, Path]] = None,
) -> dict:
    """Read a medium image (and optional manifest) and re-verify everything."""
    image = Path(image_path)
    _refuse_device_path(image, "medium image input")
    raw = _read_bounded(
        image, NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES, label="recovery medium image"
    )
    document: Optional[dict] = None
    if manifest_path is not None:
        manifest = Path(manifest_path)
        _refuse_device_path(manifest, "medium manifest input")
        raw_manifest = _read_bounded(
            manifest,
            NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES,
            label="recovery medium manifest",
        )
        document = parse_nano3_recovery_medium_manifest(raw_manifest)
        if (
            document["image"]["size_bytes"] != len(raw)
            or document["image"]["sha256"] != _sha256_chunks(raw)
        ):
            raise Nano3RecoveryMediumWriterError(
                "recovery medium image differs from its manifest"
            )
        if document["immutable_prefix"]["size_bytes"] != expected_prefix_size_bytes:
            raise Nano3RecoveryMediumWriterError(
                "manifest immutable prefix size differs from expectation"
            )
        _manifest_matches_bindings(document, expected_bindings)
    inspected = _inspect_payload(
        raw,
        expected_bindings=expected_bindings,
        expected_prefix_size_bytes=expected_prefix_size_bytes,
        expected_prefix_sha256=expected_prefix_sha256,
    )
    return _inspection_report(image, raw, inspected, document, manifest_path)


def _inspection_report(
    image: Path,
    raw: bytes,
    inspected,
    document: Optional[Mapping[str, object]],
    manifest_path: Optional[Union[str, Path]],
) -> dict:
    journal = inspected.opaque_unverified_receipt_journal_bytes
    journal_blank = journal == bytes([0xFF]) * len(journal)
    return {
        "schema": NANO3_RECOVERY_MEDIUM_SCHEMA,
        "state": "inspected",
        "image_path": str(image),
        "image_bytes": len(raw),
        "image_sha256": _sha256_chunks(raw),
        "manifest_path": str(manifest_path) if manifest_path is not None else None,
        "manifest_verified": document is not None,
        "immutable_prefix": {
            "size_bytes": inspected.immutable_payload_prefix_size_bytes,
            "sha256": inspected.immutable_payload_prefix_sha256,
            "receipt_journal_offset": inspected.receipt_journal_offset,
            "receipt_journal_size_bytes": inspected.receipt_journal_size_bytes,
            "receipt_journal_status": (
                "blank-unverified-reservation"
                if journal_blank
                else "opaque-unverified-nonblank"
            ),
            "receipt_journal_hash_scope": "excluded-opaque-unverified",
        },
        "entries": [
            {
                "role": entry.role,
                "filename": entry.filename,
                "offset": entry.offset,
                "size_bytes": entry.size_bytes,
                "sha256": entry.sha256,
            }
            for entry in inspected.entries
        ],
        "rail_consumption": _rail_consumption_facts(inspected),
        "device_contact": "none",
        "block_device_write": "none",
        "physical_medium_written": False,
        "physical_flush_proven": False,
        "physical_readback_proven": False,
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
        "refusals": list(NANO3_RECOVERY_MEDIUM_REFUSALS),
    }


def _rail_consumption_facts(
    inspected,
) -> dict:
    """Join the inspected rollback/loader to the real (pure) rail planner."""
    prefix = inspected.immutable_payload_prefix_bytes
    rollback_entry = next(e for e in inspected.entries if e.role == "rollback")
    loader_entry = next(e for e in inspected.entries if e.role == "loader")
    rollback_bytes = prefix[
        rollback_entry.offset : rollback_entry.offset + rollback_entry.size_bytes
    ]
    try:
        rollback_image = KdImage(rollback_bytes)
        rail_plan = plan_flash(rollback_image, NANO3_RECOVERY_MEDIUM_RAIL_MODEL)
    except (K230FlashError, KdimgError, ValueError, struct.error) as exc:
        raise Nano3RecoveryMediumWriterError(
            "rollback artifact does not plan onto the nano3 K230 rail "
            f"(plan_flash refused: {exc})"
        ) from exc
    return {
        "rail": NANO3_RECOVERY_MEDIUM_RAIL,
        "model": NANO3_RECOVERY_MEDIUM_RAIL_MODEL,
        "rollback": {
            "filename": rollback_entry.filename,
            "sha256": rollback_entry.sha256,
            "kdimg_version": rail_plan["kdimg_version"],
            "partitions": [write["name"] for write in rail_plan["write_set"]],
            "write_set": rail_plan["write_set"],
            "erase_set": rail_plan["erase_set"],
            "capacity_required": rail_plan["capacity_required"],
            "execution_profile": rail_plan["execution"]["profile"],
            "stages": rail_plan["stages"],
        },
        "loader": {
            "filename": loader_entry.filename,
            "sha256": loader_entry.sha256,
            "sha256_pin": _payload_module.TRUSTED_READ_LBA_LOADER_SHA256,
            "note": "READ_LBA loader consumed by the KBURN transport",
        },
        "plan_is_pure": True,
        "device_writing": "refused-here-separately-gated-kburn-rail",
    }


def import_nano3_recovery_medium(
    image_path: Union[str, Path],
    manifest_path: Union[str, Path],
    output_dir: Union[str, Path],
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    bindings_source: str = "caller-owned",
) -> dict:
    """Import a composed medium set: verify, then extract the rail artifacts.

    This is the G4 importer: it reads the image + manifest, re-verifies the
    full payload through the inspector, proves the rollback still plans onto
    the K230 rail, and materializes the seven role artifacts as new regular
    files for the separately-gated device path.
    """
    image = Path(image_path)
    manifest = Path(manifest_path)
    directory = Path(output_dir)
    _refuse_device_path(image, "medium image input")
    _refuse_device_path(manifest, "medium manifest input")
    _refuse_device_path(directory, "import output directory")
    if directory.is_symlink() or not directory.is_dir():
        raise Nano3RecoveryMediumWriterError(
            "import output directory must be an existing real directory"
        )
    raw_manifest = _read_bounded(
        manifest,
        NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES,
        label="recovery medium manifest",
    )
    document = parse_nano3_recovery_medium_manifest(raw_manifest)
    _manifest_matches_bindings(document, expected_bindings)

    raw = _read_bounded(
        image, NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES, label="recovery medium image"
    )
    if document["image"]["size_bytes"] != len(raw) or (
        document["image"]["sha256"] != _sha256_chunks(raw)
    ):
        raise Nano3RecoveryMediumWriterError(
            "recovery medium image differs from its manifest"
        )
    prefix_facts = document["immutable_prefix"]
    inspected = _inspect_payload(
        raw,
        expected_bindings=expected_bindings,
        expected_prefix_size_bytes=prefix_facts["size_bytes"],
        expected_prefix_sha256=prefix_facts["sha256"],
    )
    report = _inspection_report(image, raw, inspected, document, manifest)

    # The extraction set must not collide with anything that already exists
    # (checked before any file is created).
    for entry in inspected.entries:
        target = directory / entry.filename
        _refuse_device_path(target, f"extracted {entry.role}")
        _refuse_existing(target, f"extracted {entry.role}")

    image_bytes = inspected.immutable_payload_prefix_bytes
    extracted = []
    for entry in inspected.entries:
        if entry.filename != Path(entry.filename).name:
            raise Nano3RecoveryMediumWriterError(
                f"entry {entry.role!r} filename is not a portable basename"
            )
        data = image_bytes[entry.offset : entry.offset + entry.size_bytes]
        digest = _write_exclusive(directory / entry.filename, [data])
        if digest != entry.sha256:
            raise Nano3RecoveryMediumWriterError(
                f"extracted {entry.role!r} hash mismatch (medium corrupted mid-import)"
            )
        extracted.append(
            {
                "role": entry.role,
                "filename": entry.filename,
                "size_bytes": entry.size_bytes,
                "sha256": digest,
            }
        )
    return {
        "schema": NANO3_RECOVERY_MEDIUM_SCHEMA,
        "state": "imported",
        "image_path": str(image),
        "manifest_path": str(manifest),
        "output_dir": str(directory),
        "bindings_source": bindings_source,
        "extracted": extracted,
        "immutable_prefix": report["immutable_prefix"],
        "rail_consumption": report["rail_consumption"],
        "device_contact": "none",
        "block_device_write": "none",
        "device_write_authority": False,
        "physical_medium_written": False,
        "physical_flush_proven": False,
        "physical_readback_proven": False,
        "authorizes_device_contact": False,
        "authorizes_mutation": False,
        "refusals": list(NANO3_RECOVERY_MEDIUM_REFUSALS),
    }


__all__ = [
    "NANO3_RECOVERY_MEDIUM_SCHEMA",
    "NANO3_RECOVERY_BINDINGS_RECORD_SCHEMA",
    "NANO3_RECOVERY_MEDIUM_KIND",
    "NANO3_RECOVERY_MEDIUM_MANIFEST_SUFFIX",
    "NANO3_RECOVERY_MEDIUM_MANIFEST_MAX_BYTES",
    "NANO3_RECOVERY_MEDIUM_BOARD_TARGET",
    "NANO3_RECOVERY_MEDIUM_RAIL",
    "NANO3_RECOVERY_MEDIUM_REFUSALS",
    "Nano3RecoveryMediumWriterError",
    "Nano3RecoveryMediumPlan",
    "looks_like_device_path",
    "load_nano3_recovery_inputs",
    "plan_nano3_recovery_medium",
    "compose_nano3_recovery_medium",
    "inspect_nano3_recovery_medium",
    "import_nano3_recovery_medium",
    "parse_nano3_recovery_medium_manifest",
    "nano3_recovery_expected_bindings_record",
    "nano3_recovery_expected_bindings_from_record",
]
