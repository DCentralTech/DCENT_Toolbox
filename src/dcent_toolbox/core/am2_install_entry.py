# SPDX-License-Identifier: GPL-3.0-only
"""Offline preparation for the ordinary install command's AM2 capsule route."""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
import struct
import zlib

from dcent_toolbox.core.am2_first_install_executor import (
    Am2FirstInstallError, Am2FirstInstallInputs, _file_sha, _load_json,
    executable_capsule_members, validate_recovery_inputs, validate_first_install_config, _starter_binding,
)
from dcent_toolbox.core.am2_xil_first_install import canonical_first_install_target
from dcent_toolbox.core.am2_stock_recovery import (
    BACKUP_MANIFEST as STOCK8_BACKUP_MANIFEST, SOURCE_STOCK_8PART, validated_stock8_hwid,
)
from dcent_toolbox.core.am2_stock8_executor import Am2Stock8Inputs, executable_stock8_members
from dcent_toolbox.unlocks.firmware_backup import AM2_FULL_NAND_MANIFEST


def backup_hardware_id(environment: bytes) -> str:
    """Read identity from CRC-valid redundant128KiB records, never write env.

    Both valid records must agree on the hardware ID. Selecting the active
    firmware from redundant flags is unnecessary and would weaken this join.
    The held AM2 mtd4 capture confirms CRC32 over the data after the five-byte
    little-endian CRC/flag header; the remaining256KiB is not another record.
    """
    if len(environment) != 512 * 1024:
        raise Am2FirstInstallError("backup environment must be the exact512KiB partition")
    identities = set()
    for offset in (0, 128 * 1024):
        record = environment[offset:offset + 128 * 1024]
        if struct.unpack("<I", record[:4])[0] != zlib.crc32(record[5:]):
            continue
        body = record[5:]
        terminator = body.find(b"\0\0")
        if terminator < 0:
            raise Am2FirstInstallError("CRC-valid environment lacks its record terminator")
        values = []
        for field in body[:terminator].split(b"\0"):
            if field.startswith(b"miner_hwid="):
                values.append(field.partition(b"=")[2])
        if len(values) != 1 or not re.fullmatch(rb"[A-Za-z0-9_.:-]{1,128}", values[0]):
            raise Am2FirstInstallError("backup environment has missing or ambiguous hardware ID")
        identities.add(values[0].decode("ascii"))
    if len(identities) != 1:
        raise Am2FirstInstallError("backup environment has no consistent CRC-valid hardware ID")
    return identities.pop()


def _validate_config_and_recovery(recovery_image: Path, recovery_sha256: str | None,
                                  config: Path, **binding) -> str:
    """Validate the local recovery image + config and return the recovery digest.

    The manual hash receipt is no longer required: when the operator does not
    pin ``--recovery-sha256``, the digest is derived from the local recovery
    image here (automatic preflight). A supplied digest is still cross-checked.
    Either way the executor re-hashes the file immediately before its
    transaction, so recovery-image drift between preparation and execution is
    still refused — the control is retained, only the manual copying is gone.
    """
    if recovery_image.is_symlink() or not recovery_image.is_file() or recovery_image.stat().st_size == 0:
        raise Am2FirstInstallError("physical recovery image missing")
    if recovery_sha256 is None or not str(recovery_sha256).strip():
        recovery_sha256 = _file_sha(recovery_image)
    elif (not re.fullmatch(r"[0-9a-f]{64}", str(recovery_sha256))
            or _file_sha(recovery_image) != recovery_sha256):
        raise Am2FirstInstallError("recovery image does not match its supplied release SHA256")
    validate_first_install_config(config, **binding)
    return str(recovery_sha256)


def prepare_install_entry(*, capsule: Path, artifact_dir: Path,
                          recovery_image: Path, recovery_sha256: str | None,
                          config: Path) -> Am2FirstInstallInputs:
    """Derive unit/model/source from the actual backup and verify local inputs.

    No contact, staging, process or persistent write occurs here. The executor
    rechecks inputs and live identity immediately before its transaction.
    ``recovery_sha256`` may be ``None``: the recovery image is hashed
    automatically instead of requiring a manually copied digest.
    """
    stock_manifest = artifact_dir / STOCK8_BACKUP_MANIFEST
    if stock_manifest.exists() or stock_manifest.is_symlink():
        if (artifact_dir / AM2_FULL_NAND_MANIFEST).exists():
            raise Am2FirstInstallError("backup directory contains conflicting stock and dual-slot manifests")
        manifest = _load_json(stock_manifest)
        target = canonical_first_install_target(str(manifest.get("board_target", "")))
        mac = str(manifest.get("mac", "")).lower()
        try:
            # Derive only the unit UUID from the hash-bound stock serial and
            # exact MAC; model selection remains the validated backup target.
            hwid = validated_stock8_hwid(artifact_dir, target, mac)
        except ValueError as error:
            raise Am2FirstInstallError(str(error)) from error
        files, _digest = executable_stock8_members(capsule, target)
        recovery_sha256 = _validate_config_and_recovery(recovery_image, recovery_sha256, config, **_starter_binding(files))
        return Am2Stock8Inputs(capsule, target, SOURCE_STOCK_8PART, mac, hwid,
                               artifact_dir, recovery_image, recovery_sha256, config)
    manifest = _load_json(artifact_dir / AM2_FULL_NAND_MANIFEST)
    unit = manifest.get("miner")
    if not isinstance(unit, dict):
        raise Am2FirstInstallError("backup has no exact miner identity")
    target = canonical_first_install_target(str(unit.get("board_target", "")))
    mac = str(unit.get("mac", "")).lower()
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        raise Am2FirstInstallError("backup has no nonzero MAC identity")
    sources = {"braiinsos": "braiins-dual-ubi-mtd7-mtd8",
               "luxos": "luxos-dual-ubi-mtd7-mtd8"}
    source = sources.get(str(unit.get("firmware", "")))
    if source is None:
        raise Am2FirstInstallError("this capsule entry requires a supported dual-UBI source backup")
    # Verify every partition before deriving any operational identity from it.
    validate_recovery_inputs(artifact_dir, target, mac)
    matches = [r for r in manifest["partitions"] if r["dev"] == "/dev/mtd4"]
    if len(matches) != 1:
        raise Am2FirstInstallError("backup lacks one exact environment partition")
    row = matches[0]
    raw = Path(row["path"])
    candidates = [raw] if raw.is_absolute() else [artifact_dir / raw, raw]
    if (artifact_dir / "full_nand").is_symlink():
        raise Am2FirstInstallError("full-NAND backup directory cannot be a symlink")
    allowed = (artifact_dir / "full_nand").resolve()
    environment_path = None
    for candidate in candidates:
        if candidate.is_symlink():
            continue
        resolved = candidate.resolve()
        try:
            resolved.relative_to(allowed)
        except ValueError:
            continue
        if resolved.is_file():
            environment_path = resolved
            break
    if environment_path is None:
        raise Am2FirstInstallError("environment backup path escapes the full-NAND directory")
    environment = environment_path.read_bytes()
    if hashlib.sha256(environment).hexdigest() != row["sha256"]:
        raise Am2FirstInstallError("environment backup changed during preparation")
    hwid = backup_hardware_id(environment)
    files, _digest = executable_capsule_members(capsule, target, source)
    recovery_sha256 = _validate_config_and_recovery(recovery_image, recovery_sha256, config, **_starter_binding(files))
    return Am2FirstInstallInputs(capsule, target, source, mac, hwid, artifact_dir,
                                 recovery_image, recovery_sha256, config)
