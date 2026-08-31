# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Atomic same-host replay barrier for factory-recovery authorizations.

The claim is intentionally narrow: exclusive creation prevents reuse by
cooperating toolbox processes in one OS profile.  It is not a fleet-wide or
tamper-resistant monotonic authority.  A production key must not issue a live
authorization unless that residual trust model has been explicitly reviewed.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
import stat


K230_FACTORY_RECOVERY_CONSUMPTION_SCHEMA = (
    "dcent.k230.factory-recovery-consumption.v1"
)


class K230FactoryRecoveryConsumptionError(RuntimeError):
    """A recovery authorization could not be claimed before USB."""


@dataclass(frozen=True)
class K230FactoryRecoveryConsumption:
    operation_nonce: str
    authorization_manifest_sha256: str
    artifact_sha256: str
    unit_asset_id: str
    fingerprint_sha256: str
    consumed_at_utc: int
    receipt_path: Path
    replay_scope: str = "same-host-ledger-only"


def default_k230_factory_recovery_ledger_root() -> Path:
    """Return a per-user state root without accepting environment overrides."""

    if os.name == "nt":
        try:
            import ctypes

            buffer = ctypes.create_unicode_buffer(32768)
            result = ctypes.windll.shell32.SHGetFolderPathW(  # type: ignore[attr-defined]
                None,
                0x001C,
                None,
                0,
                buffer,
            )
        except (AttributeError, OSError) as exc:
            raise K230FactoryRecoveryConsumptionError(
                "Windows Local AppData lookup failed"
            ) from exc
        if result != 0 or not buffer.value:
            raise K230FactoryRecoveryConsumptionError(
                "Windows Local AppData lookup failed"
            )
        base = Path(buffer.value) / "D-Central" / "DCENT_Toolbox"
    else:
        try:
            import pwd

            base = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local" / "state" / "dcent-toolbox"
        except (KeyError, OSError) as exc:
            raise K230FactoryRecoveryConsumptionError(
                "operating-system user profile lookup failed"
            ) from exc
    return base / "factory-recovery-consumption"


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise K230FactoryRecoveryConsumptionError(
            "cannot open factory-recovery ledger directory for fsync"
        ) from exc
    try:
        os.fsync(descriptor)
    except OSError as exc:
        raise K230FactoryRecoveryConsumptionError(
            "cannot durably sync factory-recovery ledger directory"
        ) from exc
    finally:
        os.close(descriptor)


def _is_directory_alias(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    return bool(is_junction is not None and is_junction())


def _require_private_ledger_root(root: Path) -> None:
    """Reject an aliased/non-private task root after creation or lookup."""

    if _is_directory_alias(root) or not root.is_dir():
        raise K230FactoryRecoveryConsumptionError(
            "factory-recovery ledger root is not a regular directory"
        )
    if os.name != "nt":
        try:
            mode = stat.S_IMODE(root.stat(follow_symlinks=False).st_mode)
        except OSError as exc:
            raise K230FactoryRecoveryConsumptionError(
                "cannot inspect factory-recovery ledger permissions"
            ) from exc
        if mode & 0o077:
            raise K230FactoryRecoveryConsumptionError(
                "factory-recovery ledger root must have mode 0700 or stricter"
            )


def _require_sha256(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise K230FactoryRecoveryConsumptionError(
            f"{label} must be lowercase SHA-256 hex"
        )
    return value


def _require_identity(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or value != value.strip()
        or "/" in value
        or "\\" in value
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
    ):
        raise K230FactoryRecoveryConsumptionError(
            f"{label} must be bounded printable path-free ASCII"
        )
    return value


def consume_k230_factory_recovery_once(
    *,
    operation_nonce: str,
    authorization_manifest_sha256: str,
    artifact_sha256: str,
    unit_asset_id: str,
    fingerprint_sha256: str,
    ledger_root: str | Path | None = None,
    consumed_at_utc: int | None = None,
) -> K230FactoryRecoveryConsumption:
    """Atomically burn one authorization before the first USB open."""

    nonce = _require_sha256(operation_nonce, "operation_nonce")
    manifest_digest = _require_sha256(
        authorization_manifest_sha256, "authorization_manifest_sha256"
    )
    artifact_digest = _require_sha256(artifact_sha256, "artifact_sha256")
    fingerprint_digest = _require_sha256(
        fingerprint_sha256, "fingerprint_sha256"
    )
    unit = _require_identity(unit_asset_id, "unit_asset_id")
    timestamp = int(time.time()) if consumed_at_utc is None else consumed_at_utc
    if not isinstance(timestamp, int) or isinstance(timestamp, bool) or timestamp <= 0:
        raise K230FactoryRecoveryConsumptionError(
            "consumed_at_utc must be a positive integer"
        )

    root = (
        Path(ledger_root)
        if ledger_root is not None
        else default_k230_factory_recovery_ledger_root()
    )
    missing_directories = []
    cursor = root
    while not cursor.exists() and cursor.parent != cursor:
        missing_directories.append(cursor)
        cursor = cursor.parent
    try:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise K230FactoryRecoveryConsumptionError(
            "cannot create factory-recovery consumption ledger"
        ) from exc
    for created_directory in reversed(missing_directories):
        if os.name != "nt":
            try:
                created_directory.chmod(0o700)
            except OSError as exc:
                raise K230FactoryRecoveryConsumptionError(
                    "cannot make factory-recovery ledger directory private"
                ) from exc
        _fsync_directory(created_directory)
        _fsync_directory(created_directory.parent)
    _require_private_ledger_root(root)

    receipt_name = hashlib.sha256(bytes.fromhex(nonce)).hexdigest() + ".json"
    receipt_path = root / receipt_name
    record = {
        "schema": K230_FACTORY_RECOVERY_CONSUMPTION_SCHEMA,
        "operation_nonce": nonce,
        "authorization_manifest_sha256": manifest_digest,
        "artifact_sha256": artifact_digest,
        "unit_asset_id": unit,
        "fingerprint_sha256": fingerprint_digest,
        "consumed_at_utc": timestamp,
        "replay_scope": "same-host-ledger-only",
    }
    payload = (
        json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        descriptor = os.open(receipt_path, flags, 0o600)
    except FileExistsError as exc:
        raise K230FactoryRecoveryConsumptionError(
            "factory-recovery operation nonce was already consumed on this host"
        ) from exc
    except OSError as exc:
        raise K230FactoryRecoveryConsumptionError(
            "cannot claim factory-recovery operation nonce"
        ) from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise K230FactoryRecoveryConsumptionError(
            "cannot durably record factory-recovery consumption"
        ) from exc
    _fsync_directory(root)
    return K230FactoryRecoveryConsumption(
        operation_nonce=nonce,
        authorization_manifest_sha256=manifest_digest,
        artifact_sha256=artifact_digest,
        unit_asset_id=unit,
        fingerprint_sha256=fingerprint_digest,
        consumed_at_utc=timestamp,
        receipt_path=receipt_path,
    )


__all__ = [
    "K230_FACTORY_RECOVERY_CONSUMPTION_SCHEMA",
    "K230FactoryRecoveryConsumption",
    "K230FactoryRecoveryConsumptionError",
    "consume_k230_factory_recovery_once",
    "default_k230_factory_recovery_ledger_root",
]
