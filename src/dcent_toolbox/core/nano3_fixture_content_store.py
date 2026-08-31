# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Content-addressed staging for a separately deployed Nano 3 fixture.

The store uses digest-derived paths only, stages through an exclusive temporary
file, hashes while writing, publishes with a no-overwrite hard link, and
rehashes every artifact when it is loaded for a mutation job.  Filesystem
durability and rollback resistance remain deployment properties and are never
claimed by the returned records.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Iterable, Mapping, Tuple

from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_ARTIFACT_MAX_BYTES,
    NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES,
    NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES,
    Nano3FixtureMutationArtifact,
)


NANO3_FIXTURE_CONTENT_STORE_SCHEMA = "dcent.nano3.fixture-content-store.v1"
NANO3_FIXTURE_CONTENT_STAGE_RECEIPT_SCHEMA = (
    "dcent.nano3.fixture-content-stage-receipt.v1"
)
NANO3_FIXTURE_CONTENT_STORE_MARKER = "store.json"
NANO3_FIXTURE_CONTENT_STORE_DIRECTORY = "sha256"
NANO3_FIXTURE_CONTENT_CHUNK_MAX_BYTES = 1024 * 1024


class Nano3FixtureContentStoreError(RuntimeError):
    """The fixture content store failed closed."""


@dataclass(frozen=True)
class Nano3FixtureContentStoreProfile:
    store_id: str
    fixture_asset_id: str
    root: Path


@dataclass(frozen=True)
class Nano3FixtureContentStageReceipt:
    store_id: str
    fixture_asset_id: str
    artifact: Nano3FixtureMutationArtifact
    object_path: Path
    already_present: bool
    bytes_hashed: int
    filesystem_durability_proven: bool = field(default=False, init=False)
    rollback_resistance_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _canonical(value: Mapping[str, object]) -> bytes:
    return (
        json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("ascii")


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureContentStoreError(f"{context} must be a UUID string")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureContentStoreError(f"{context} must be a UUID") from exc
    if str(parsed) != value or parsed.int == 0:
        raise Nano3FixtureContentStoreError(
            f"{context} must be a canonical nonzero UUID"
        )
    return value


def _token(value: object, context: str) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(
            character
            not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
            for character in value
        )
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureContentStoreError(
            f"{context} must be bounded non-placeholder ASCII"
        )
    lowered = value.lower()
    if any(
        marker in lowered
        for marker in ("dummy", "example", "placeholder", "unapproved", "unknown")
    ):
        raise Nano3FixtureContentStoreError(f"{context} contains a placeholder marker")
    return value


def _absolute_non_symlink_directory(path: Path, context: str) -> Path:
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise Nano3FixtureContentStoreError(
            f"{context} must be an absolute existing non-symlink directory"
        )
    return path


def _ensure_private_directory(path: Path, context: str) -> None:
    if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise Nano3FixtureContentStoreError(
            f"{context} must not be accessible by group or other users"
        )


def _artifact(value: Nano3FixtureMutationArtifact) -> Nano3FixtureMutationArtifact:
    if type(value) is not Nano3FixtureMutationArtifact:
        raise Nano3FixtureContentStoreError(
            "content store requires the exact mutation artifact type"
        )
    if value.role not in NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES:
        raise Nano3FixtureContentStoreError("content store artifact role is unsupported")
    if value.media_type != NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[value.role]:
        raise Nano3FixtureContentStoreError("content store artifact media type is invalid")
    if type(value.size_bytes) is not int or not (
        1 <= value.size_bytes <= NANO3_FIXTURE_MUTATION_ARTIFACT_MAX_BYTES[value.role]
    ):
        raise Nano3FixtureContentStoreError("content store artifact size is invalid")
    if (
        type(value.sha256) is not str
        or len(value.sha256) != 64
        or any(character not in "0123456789abcdef" for character in value.sha256)
        or value.sha256 == "0" * 64
    ):
        raise Nano3FixtureContentStoreError("content store artifact digest is invalid")
    return value


def provision_nano3_fixture_content_store(
    *, root: str | Path, store_id: str, fixture_asset_id: str
) -> Nano3FixtureContentStoreProfile:
    """Provision a new empty store; never adopt an existing unmarked tree."""

    root_path = Path(root)
    if not root_path.is_absolute() or root_path.exists():
        raise Nano3FixtureContentStoreError(
            "new content store root must be an absolute nonexistent path"
        )
    parsed_store_id = _uuid(store_id, "content store ID")
    parsed_fixture_id = _token(fixture_asset_id, "fixture asset ID")
    try:
        root_path.mkdir(mode=0o700, parents=False)
        object_root = root_path / NANO3_FIXTURE_CONTENT_STORE_DIRECTORY
        object_root.mkdir(mode=0o700)
        marker = _canonical(
            {
                "schema": NANO3_FIXTURE_CONTENT_STORE_SCHEMA,
                "store_id": parsed_store_id,
                "fixture_asset_id": parsed_fixture_id,
                "object_layout": "sha256-two-hex-shard-v1",
            }
        )
        marker_path = root_path / NANO3_FIXTURE_CONTENT_STORE_MARKER
        descriptor = os.open(
            marker_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as handle:
                handle.write(marker)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise Nano3FixtureContentStoreError(
            f"content store provisioning failed closed: {exc}"
        ) from exc
    return Nano3FixtureContentStoreProfile(
        store_id=parsed_store_id,
        fixture_asset_id=parsed_fixture_id,
        root=root_path,
    )


class Nano3FixtureContentStore:
    """Open and use one explicitly provisioned fixture content store."""

    def __init__(self, root: str | Path):
        root_path = _absolute_non_symlink_directory(
            Path(root), "content store root"
        )
        _ensure_private_directory(root_path, "content store root")
        marker_path = root_path / NANO3_FIXTURE_CONTENT_STORE_MARKER
        if marker_path.is_symlink() or not marker_path.is_file():
            raise Nano3FixtureContentStoreError(
                "content store marker must be a regular non-symlink file"
            )
        try:
            raw = marker_path.read_bytes()
            value = json.loads(raw.decode("ascii"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise Nano3FixtureContentStoreError(
                f"content store marker is unreadable: {exc}"
            ) from exc
        if not isinstance(value, dict) or _canonical(value) != raw:
            raise Nano3FixtureContentStoreError(
                "content store marker is not canonical JSON"
            )
        if set(value) != {
            "fixture_asset_id",
            "object_layout",
            "schema",
            "store_id",
        }:
            raise Nano3FixtureContentStoreError(
                "content store marker has unknown or missing fields"
            )
        if (
            value["schema"] != NANO3_FIXTURE_CONTENT_STORE_SCHEMA
            or value["object_layout"] != "sha256-two-hex-shard-v1"
        ):
            raise Nano3FixtureContentStoreError(
                "content store marker schema/layout mismatch"
            )
        object_root = _absolute_non_symlink_directory(
            root_path / NANO3_FIXTURE_CONTENT_STORE_DIRECTORY,
            "content store object root",
        )
        _ensure_private_directory(object_root, "content store object root")
        self._profile = Nano3FixtureContentStoreProfile(
            store_id=_uuid(value["store_id"], "content store ID"),
            fixture_asset_id=_token(value["fixture_asset_id"], "fixture asset ID"),
            root=root_path,
        )
        self._object_root = object_root

    @property
    def profile(self) -> Nano3FixtureContentStoreProfile:
        return self._profile

    def _object_path(self, digest: str, *, create_shard: bool) -> Path:
        if (
            type(digest) is not str
            or len(digest) != 64
            or any(character not in "0123456789abcdef" for character in digest)
        ):
            raise Nano3FixtureContentStoreError("object digest is invalid")
        shard = self._object_root / digest[:2]
        if create_shard and not shard.exists():
            try:
                shard.mkdir(mode=0o700)
            except FileExistsError:
                pass
        _absolute_non_symlink_directory(shard, "content store shard")
        _ensure_private_directory(shard, "content store shard")
        return shard / digest

    @staticmethod
    def _read_exact(path: Path, artifact: Nano3FixtureMutationArtifact) -> bytes:
        if path.is_symlink():
            raise Nano3FixtureContentStoreError(
                "content-addressed object must not be a symlink"
            )
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags)
        except OSError as exc:
            raise Nano3FixtureContentStoreError(
                f"content-addressed object cannot be opened: {exc}"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise Nano3FixtureContentStoreError(
                    "content-addressed object must be one regular link"
                )
            if metadata.st_size != artifact.size_bytes:
                raise Nano3FixtureContentStoreError(
                    "content-addressed object size differs from its request"
                )
            chunks = []
            digest = hashlib.sha256()
            total = 0
            while total < artifact.size_bytes:
                chunk = os.read(
                    descriptor,
                    min(NANO3_FIXTURE_CONTENT_CHUNK_MAX_BYTES, artifact.size_bytes - total),
                )
                if not chunk:
                    break
                total += len(chunk)
                digest.update(chunk)
                chunks.append(chunk)
            if total != artifact.size_bytes or os.read(descriptor, 1):
                raise Nano3FixtureContentStoreError(
                    "content-addressed object changed length while reading"
                )
            if digest.hexdigest() != artifact.sha256:
                raise Nano3FixtureContentStoreError(
                    "content-addressed object hash differs from its request"
                )
            return b"".join(chunks)
        finally:
            os.close(descriptor)

    def stage(
        self,
        *,
        artifact: Nano3FixtureMutationArtifact,
        chunks: Iterable[bytes],
    ) -> Nano3FixtureContentStageReceipt:
        expected = _artifact(artifact)
        if not isinstance(chunks, Iterable):
            raise Nano3FixtureContentStoreError("artifact chunks must be iterable")
        destination = self._object_path(expected.sha256, create_shard=True)
        if destination.exists() or destination.is_symlink():
            self._read_exact(destination, expected)
            return Nano3FixtureContentStageReceipt(
                store_id=self._profile.store_id,
                fixture_asset_id=self._profile.fixture_asset_id,
                artifact=expected,
                object_path=destination,
                already_present=True,
                bytes_hashed=expected.size_bytes,
            )

        descriptor = -1
        temporary_path: Path | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".stage-", dir=destination.parent
            )
            temporary_path = Path(temporary_name)
            if temporary_path.is_symlink():
                raise Nano3FixtureContentStoreError(
                    "content staging temporary path became a symlink"
                )
            digest = hashlib.sha256()
            total = 0
            for chunk in chunks:
                if type(chunk) is not bytes or not chunk:
                    raise Nano3FixtureContentStoreError(
                        "artifact chunks must be nonempty immutable bytes"
                    )
                if len(chunk) > NANO3_FIXTURE_CONTENT_CHUNK_MAX_BYTES:
                    raise Nano3FixtureContentStoreError(
                        "artifact chunk exceeds the fixed byte bound"
                    )
                total += len(chunk)
                if total > expected.size_bytes:
                    raise Nano3FixtureContentStoreError(
                        "staged artifact exceeds its declared size"
                    )
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise Nano3FixtureContentStoreError(
                            "content staging write made no progress"
                        )
                    view = view[written:]
            if total != expected.size_bytes:
                raise Nano3FixtureContentStoreError(
                    "staged artifact is shorter than its declared size"
                )
            if digest.hexdigest() != expected.sha256:
                raise Nano3FixtureContentStoreError(
                    "staged artifact hash differs from its declaration"
                )
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = -1
            try:
                os.link(temporary_path, destination)
            except FileExistsError:
                self._read_exact(destination, expected)
            temporary_path.unlink()
            temporary_path = None
            os.chmod(destination, 0o400)
            self._read_exact(destination, expected)
        except Nano3FixtureContentStoreError:
            raise
        except OSError as exc:
            raise Nano3FixtureContentStoreError(
                f"content staging failed closed: {exc}"
            ) from exc
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if temporary_path is not None:
                try:
                    temporary_path.unlink()
                except FileNotFoundError:
                    pass
        return Nano3FixtureContentStageReceipt(
            store_id=self._profile.store_id,
            fixture_asset_id=self._profile.fixture_asset_id,
            artifact=expected,
            object_path=destination,
            already_present=False,
            bytes_hashed=expected.size_bytes,
        )

    def load(self, artifact: Nano3FixtureMutationArtifact) -> bytes:
        expected = _artifact(artifact)
        return self._read_exact(
            self._object_path(expected.sha256, create_shard=False), expected
        )

    def load_job(
        self, artifacts: Tuple[Nano3FixtureMutationArtifact, ...]
    ) -> Mapping[str, bytes]:
        if (
            type(artifacts) is not tuple
            or tuple(item.role for item in artifacts)
            != NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
        ):
            raise Nano3FixtureContentStoreError(
                "content job requires the exact complete artifact role order"
            )
        loaded = {item.role: self.load(item) for item in artifacts}
        return MappingProxyType(loaded)


__all__ = [
    "NANO3_FIXTURE_CONTENT_STORE_SCHEMA",
    "NANO3_FIXTURE_CONTENT_STAGE_RECEIPT_SCHEMA",
    "NANO3_FIXTURE_CONTENT_CHUNK_MAX_BYTES",
    "Nano3FixtureContentStoreError",
    "Nano3FixtureContentStoreProfile",
    "Nano3FixtureContentStageReceipt",
    "provision_nano3_fixture_content_store",
    "Nano3FixtureContentStore",
]
