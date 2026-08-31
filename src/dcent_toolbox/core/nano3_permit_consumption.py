# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Atomic same-host accidental-replay ledger for Nano 3 permits.

This is a defence-in-depth accidental-replay barrier, not a tamper-resistant
or online safety authority. Exclusive file creation makes concurrent or later
reuse fail in one per-user state directory. A different account/host, local
state deletion, or path redirection can evade it, so release policy must not
describe it as fleet-wide or fixture-enforced one-time authorization.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path


NANO3_PERMIT_CONSUMPTION_SCHEMA = "dcent.nano3.permit-consumption.v1"


class Nano3PermitConsumptionError(RuntimeError):
    """A deployment permit could not be claimed exactly once on this host."""


@dataclass(frozen=True)
class Nano3PermitConsumption:
    operation_nonce: str
    permit_sha256: str
    manifest_sha256: str
    unit_asset_id: str
    consumed_at_utc: int
    receipt_path: Path
    replay_scope: str = "same-host-ledger-only"


def default_nano3_permit_ledger_root() -> Path:
    """Return the conventional per-user ledger root.

    This function has no DCENT-specific override, but the operating system's
    user-profile location is not a security boundary. The ledger prevents
    accidental same-profile reuse only.
    """

    if os.name == "nt":
        try:
            import ctypes

            buffer = ctypes.create_unicode_buffer(32768)
            result = ctypes.windll.shell32.SHGetFolderPathW(  # type: ignore[attr-defined]
                None,
                0x001C,  # CSIDL_LOCAL_APPDATA
                None,
                0,
                buffer,
            )
        except (AttributeError, OSError) as exc:
            raise Nano3PermitConsumptionError(
                f"Windows Local AppData lookup failed: {exc}"
            ) from exc
        if result != 0 or not buffer.value:
            raise Nano3PermitConsumptionError(
                f"Windows Local AppData lookup failed with status {result}"
            )
        return (
            Path(buffer.value)
            / "D-Central"
            / "DCENT_Toolbox"
            / "permit-consumption"
        )
    else:
        try:
            import pwd

            base = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".local" / "state"
        except (KeyError, OSError) as exc:
            raise Nano3PermitConsumptionError(
                f"operating-system user profile lookup failed: {exc}"
            ) from exc
    return base / "dcent-toolbox" / "permit-consumption"


def _fsync_directory(path: Path) -> None:
    """Durably commit a directory entry where POSIX exposes that primitive."""

    if os.name == "nt":
        # O_EXCL still gives atomic same-profile process exclusion on Windows.
        # Python does not expose a portable directory FlushFileBuffers handle.
        return
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise Nano3PermitConsumptionError(
            f"cannot open Nano 3 permit ledger directory for fsync: {exc}"
        ) from exc
    try:
        os.fsync(descriptor)
    except OSError as exc:
        raise Nano3PermitConsumptionError(
            f"cannot durably sync Nano 3 permit ledger directory: {exc}"
        ) from exc
    finally:
        os.close(descriptor)


def _require_sha256(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3PermitConsumptionError(f"{label} must be lowercase SHA-256 hex")
    return value


def _require_identity(value: str, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 256
        or value != value.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
    ):
        raise Nano3PermitConsumptionError(
            f"{label} must be bounded printable ASCII without whitespace"
        )
    return value


def consume_nano3_deployment_permit_once(
    *,
    operation_nonce: str,
    permit_sha256: str,
    manifest_sha256: str,
    unit_asset_id: str,
    ledger_root: str | Path | None = None,
    consumed_at_utc: int | None = None,
) -> Nano3PermitConsumption:
    """Atomically consume a nonce on this host before the first NAND erase."""

    nonce = _require_sha256(operation_nonce, "operation_nonce")
    permit_digest = _require_sha256(permit_sha256, "permit_sha256")
    manifest_digest = _require_sha256(manifest_sha256, "manifest_sha256")
    unit = _require_identity(unit_asset_id, "unit_asset_id")
    timestamp = int(time.time()) if consumed_at_utc is None else consumed_at_utc
    if not isinstance(timestamp, int) or isinstance(timestamp, bool) or timestamp <= 0:
        raise Nano3PermitConsumptionError("consumed_at_utc must be a positive integer")

    root = Path(ledger_root) if ledger_root is not None else default_nano3_permit_ledger_root()
    missing_directories = []
    cursor = root
    while not cursor.exists() and cursor.parent != cursor:
        missing_directories.append(cursor)
        cursor = cursor.parent
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Nano3PermitConsumptionError(
            f"cannot create Nano 3 permit ledger {root}: {exc}"
        ) from exc
    for created_directory in reversed(missing_directories):
        _fsync_directory(created_directory)
        _fsync_directory(created_directory.parent)
    receipt_path = root / f"{hashlib.sha256(bytes.fromhex(nonce)).hexdigest()}.json"
    record = {
        "schema": NANO3_PERMIT_CONSUMPTION_SCHEMA,
        "operation_nonce": nonce,
        "permit_sha256": permit_digest,
        "manifest_sha256": manifest_digest,
        "unit_asset_id": unit,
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
        raise Nano3PermitConsumptionError(
            "deployment permit operation nonce was already consumed on this host"
        ) from exc
    except OSError as exc:
        raise Nano3PermitConsumptionError(
            f"cannot claim deployment permit operation nonce: {exc}"
        ) from exc
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise Nano3PermitConsumptionError(
            f"cannot durably record deployment permit consumption: {exc}"
        ) from exc
    _fsync_directory(root)
    return Nano3PermitConsumption(
        operation_nonce=nonce,
        permit_sha256=permit_digest,
        manifest_sha256=manifest_digest,
        unit_asset_id=unit,
        consumed_at_utc=timestamp,
        receipt_path=receipt_path,
    )


__all__ = [
    "NANO3_PERMIT_CONSUMPTION_SCHEMA",
    "Nano3PermitConsumptionError",
    "Nano3PermitConsumption",
    "default_nano3_permit_ledger_root",
    "consume_nano3_deployment_permit_once",
]
