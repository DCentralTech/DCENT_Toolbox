# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Packaged, read-only S19k Pro AML pre-install backup capture.

This module is intentionally narrower than the persistent-install executor.
It launches the byte-pinned dcentos ``--backup-only`` implementation and
admits its physical backup outputs.  It does not create, import, or claim the
independent stock-recovery rehearsal receipt required by production admission.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Final, Mapping, Optional, Union

from dcent_toolbox.core import s19k_aml_first_install as sfi

__all__ = [
    "BACKUP_BUNDLE_ID",
    "BACKUP_BUNDLE_MEMBERS",
    "S19kBackupCaptureError",
    "S19kBackupCapturePlan",
    "build_s19k_backup_capture_plan",
    "execute_s19k_backup_capture",
    "verify_packaged_s19k_backup_bundle",
]


BACKUP_BUNDLE_SCHEMA: Final = "dcent-toolbox.s19k-aml-backup-bundle/v1"
BACKUP_BUNDLE_MEMBERS: Final = (
    (
        "install_amlogic_persistent.sh",
        84_890,
        "028b64b9848589d1622eb702bc9aba81e4e4d158564b926406e78ce8704ce33e",
    ),
    (
        "lib/am3_geometry.sh",
        9_223,
        "4ab66a16d394082a4eab0f81ec95fc2e8e7bbddb87e89138ae594798d03f5f51",
    ),
    (
        "lib/amlogic_identity_guard.sh",
        21_824,
        "637160c5ddb44bc335670c29450136ce80ba6812f0a27af8f632556c76d9ba2e",
    ),
    (
        "s19k_nand_env_crc.py",
        2_020,
        "a007f22fa67f7d6e4c225d5f987bdd01431e3f36437e6cb2c795b52380b86ab5",
    ),
    (
        "recover_amlogic_to_stock.sh",
        19_837,
        "b7633ef4cc0bca8b3697ad0f9b4b83f8708a2008c6d38fc4bed57eae2299ee5a",
    ),
    (
        "s19k_write_recovery_flag.sh",
        11_494,
        "fcddf0e8de1ab78327da30c4e1364dac19759e967d1d470ab24e30f17ea0f507",
    ),
)
_BUNDLE_CANONICAL = json.dumps(
    {
        "schema": BACKUP_BUNDLE_SCHEMA,
        "members": [
            {"path": name, "bytes": size, "sha256": digest}
            for name, size, digest in BACKUP_BUNDLE_MEMBERS
        ],
    },
    sort_keys=True,
    separators=(",", ":"),
).encode("ascii")
BACKUP_BUNDLE_ID: Final = hashlib.sha256(_BUNDLE_CANONICAL).hexdigest()

_CAPTURE_REQUIRED_REGULAR: Final = (
    "BACKUP_LEDGER.txt",
    "FULL_RESCUE_LEDGER.txt",
    "identity_tuple_pre.txt",
    "proc_mtd.txt",
    "nand_env.bak",
    "mtd5_pre_install.bin",
    "nandrecovery_env.bin",
    "recovery_flag_eb.bin",
    "recovery_flag_eb.0x01.bin",
    "RECOVER_TO_STOCK_PLAN.txt",
    "RECOVER_EXECUTE_REFUSE.txt",
    "RECOVER_WALK.txt",
    "INSTALL_COMMIT_PLAN.txt",
    "INSTALL_COMMIT_WALK.txt",
    "nand_boot_dmesg.txt",
    "mtd0_bootloader.padbad.bin",
    "mtd1_tpl.padbad.bin",
    "mtd2_stock_system.padbad.bin",
    "mtd3_stock_config.padbad.bin",
    "mtd4_overlay.padbad.bin",
)
_INDEPENDENT_RECEIPT_NAME: Final = "stock-recovery-verification.json"
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
_UNSAFE_CHILD_ENV: Final = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "SHELLOPTS",
        "BASHOPTS",
        "CDPATH",
        "GLOBIGNORE",
        "PYTHONPATH",
        "PYTHONHOME",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "DCENT_SSH_KNOWN_HOSTS",
        "DCENT_S19K_RECOVERY_FLAG_EXECUTE",
        "DCENT_ALLOW_UNSIGNED_SYSUPGRADE",
        "DCENT_REQUIRE_INSTALLABLE_PACKAGE",
        # Additional inherited-shell surfaces. Exported Bash functions are
        # removed by prefix in _scrub_child_environment below.
        "IFS",
        "PS4",
        "PROMPT_COMMAND",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
    }
)


@dataclass(frozen=True)
class _RescuePartitionSpec:
    index: int
    name: str
    size: int
    filename: str


_RESCUE_PARTITIONS: Final = (
    _RescuePartitionSpec(0, "bootloader", 0x00200000, "mtd0_bootloader.padbad.bin"),
    _RescuePartitionSpec(1, "tpl", 0x00800000, "mtd1_tpl.padbad.bin"),
    _RescuePartitionSpec(2, "stock_system", 0x03200000, "mtd2_stock_system.padbad.bin"),
    _RescuePartitionSpec(3, "stock_config", 0x00500000, "mtd3_stock_config.padbad.bin"),
    _RescuePartitionSpec(4, "overlay", 0x02000000, "mtd4_overlay.padbad.bin"),
    _RescuePartitionSpec(5, "system", 0x09900000, "mtd5_pre_install.bin"),
)

_BACKUP_LEDGER_KEYS: Final = frozenset(
    {
        "schema",
        "board_target",
        "board_target_source",
        "board_target_package",
        "identity_proof_schema",
        "identity_proof_variant",
        "identity_proof_file",
        "identity_proof_sha256",
        "identity_proof_receipt",
        "clear_for_flash",
        "gpio437_value",
        "fw_printenv_present",
        "nand_env",
        "mtd5_window",
        "nandrecovery_env",
        "nandrecovery_env_local",
        "nandrecovery_env_sha256",
        "nandrecovery_env_crc_ok",
        "nand_env_crc_ok",
        "nand_env_bak_is_not_nandrecovery_env",
        "nand_env_len",
        "mtd5_len",
        "mtd5_dump_bad_blocks",
        "mtd5_dump_oob",
        "mtd5_duplicate_read",
        "mtd5_bad_block_count_before",
        "mtd5_bad_block_count_after",
        "mtd5_restore_bad_block_policy",
        "nand_env_sha256",
        "mtd5_sha256",
        "backup_scope",
        "complete_stock_byte_restore",
        "full_logical_six_mtd_capture",
        "factory_full_erase_capture_complete",
        "factory_full_erase_backup_ready",
        "factory_full_erase_backup_ready_blockers",
        "full_rescue_ledger",
        "full_rescue_ledger_sha256",
        "recovery_flag_eraseblock",
        "recovery_flag_eraseblock_sha256",
        "recovery_flag_eraseblock_byte0",
        "recovery_flag_eraseblock_tail_sha256",
        "recovery_flag_eraseblock_exclusive",
        "fw_setenv_present",
        "backup_tools_ok",
        "flash_tools_ok",
        "braiins_success_is_not_stock_go",
        "l3_hint",
        "proc_mtd",
        "mtd5_name",
        "nandrootfs_global",
        "recovery_flag_global",
        "recovery_flag_local",
        "rootfs_local",
        "computed_mtd5_base",
        "computed_rootfs_local",
        "computed_flag_local",
    }
)

_FULL_RESCUE_LEDGER_KEYS: Final = frozenset(
    {
        "schema",
        "capture",
        "execute",
        "clear_for_flash",
        "platform_observation",
        "identity_disposition",
        "package_target",
        "partition_count",
        "proc_mtd",
        "proc_mtd_sha256",
        "identity_proof",
        "identity_proof_sha256",
        "logical_data",
        "oob",
        "duplicate_streams",
        "bad_block_counts",
        "bad_block_positions",
        "nand_boot_dmesg",
        "nand_boot_dmesg_sha256",
        "raw_linux_restore",
        "padbad_nandwrite_replay",
        "physical_full_device_replay",
        "unit_specific_config_included",
        "sensitive_unit_data",
        "artifact_permissions",
        "offhost_encrypted_copy_required",
        *(f"mtd{index}" for index in range(6)),
    }
)


class S19kBackupCaptureError(ValueError):
    """The packaged backup transaction is unsafe, incomplete, or refused."""


@dataclass(frozen=True)
class S19kBackupCapturePlan:
    target: str
    artifact_dir: str
    known_hosts: str
    password_env: str
    command: tuple[str, ...]
    bundle_id: str = BACKUP_BUNDLE_ID
    bundle_schema: str = BACKUP_BUNDLE_SCHEMA
    bundle_bytes: int = sum(item[1] for item in BACKUP_BUNDLE_MEMBERS)
    backup_only: bool = True
    clear_for_flash: bool = False
    nand_write_authorized: bool = False
    creates_independent_recovery_receipt: bool = False
    executor_admitted: bool = False
    device_contact: str = "none (plan only)"
    # Operator-scoped Braiins dialect (2026-08-30): true only when the caller
    # explicitly opted in; the locked argv then carries the installer's
    # --accept-braiins-model-soc-identity so the identity receipt records
    # pcb_observation=unavailable-braiins honestly.
    accept_braiins_model_soc_identity: bool = False

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _package_root() -> Path:
    return Path(__file__).resolve().parents[1] / "_s19k_backup"


def verify_packaged_s19k_backup_bundle() -> Path:
    """Return the bundle directory only after every canonical byte is pinned."""

    root = _package_root()
    if root.is_symlink() or not root.is_dir():
        raise S19kBackupCaptureError("packaged S19k backup bundle is missing or indirect")
    for relative, expected_bytes, expected_sha256 in BACKUP_BUNDLE_MEMBERS:
        path = root / relative
        if path.is_symlink() or not path.is_file():
            raise S19kBackupCaptureError(f"packaged backup member is missing or indirect: {relative}")
        if path.stat().st_size != expected_bytes or _sha256_file(path) != expected_sha256:
            raise S19kBackupCaptureError(f"packaged backup member identity mismatch: {relative}")
    return root


def _exact_ipv4(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise S19kBackupCaptureError("target must be one exact IPv4 address") from exc
    if address.version != 4:
        raise S19kBackupCaptureError("target must be one exact IPv4 address")
    return str(address)


def _input_file(value: Union[str, os.PathLike[str]], label: str) -> Path:
    path = Path(value)
    if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
        raise S19kBackupCaptureError(f"{label} must be a non-empty regular non-symlink file")
    return path.resolve(strict=True)


def _new_artifact_path(value: Union[str, os.PathLike[str]]) -> Path:
    path = Path(value).absolute()
    if os.path.lexists(path):
        raise S19kBackupCaptureError("artifact-dir must not already exist (no-clobber)")
    parent = path.parent
    if parent.is_symlink() or not parent.is_dir():
        raise S19kBackupCaptureError("artifact-dir parent must be an existing real directory")
    return path


def _password_env_name(value: str) -> str:
    name = value.strip()
    if not name or any(not (char.isascii() and (char.isalnum() or char == "_")) for char in name):
        raise S19kBackupCaptureError("password-env must be one exact ASCII environment name")
    if name[0].isdigit():
        raise S19kBackupCaptureError("password-env must not begin with a digit")
    return name


def build_s19k_backup_capture_plan(
    target: str,
    artifact_dir: Union[str, os.PathLike[str]],
    known_hosts: Union[str, os.PathLike[str]],
    *,
    password_env: str = "DCENT_S19K_SSH_PASSWORD",
    accept_braiins_model_soc_identity: bool = False,
) -> S19kBackupCapturePlan:
    """Build an offline, non-authorizing invocation of the packaged bundle."""

    host = _exact_ipv4(target)
    artifacts = _new_artifact_path(artifact_dir)
    hosts = _input_file(known_hosts, "known-hosts")
    env_name = _password_env_name(password_env)
    if accept_braiins_model_soc_identity is not True:
        accept_braiins_model_soc_identity = False
    bundle = verify_packaged_s19k_backup_bundle()
    bash = shutil.which("bash") or "bash"
    command = [
        bash,
        str(bundle / "install_amlogic_persistent.sh"),
        host,
        "--artifact-dir",
        str(artifacts),
        "--known-hosts",
        str(hosts),
        "--variant",
        "s19kpro",
        "--backup-only",
    ]
    if accept_braiins_model_soc_identity:
        command.append("--accept-braiins-model-soc-identity")
    return S19kBackupCapturePlan(
        target=host,
        artifact_dir=str(artifacts),
        known_hosts=str(hosts),
        password_env=env_name,
        command=tuple(command),
        accept_braiins_model_soc_identity=accept_braiins_model_soc_identity,
    )


def _unique_ledger(path: Path, label: str) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise S19kBackupCaptureError(f"{label} is missing or indirect")
    try:
        raw = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as exc:
        raise S19kBackupCaptureError(f"{label} is not readable ASCII") from exc
    values: dict[str, str] = {}
    for line in raw.splitlines():
        if not line or "=" not in line:
            raise S19kBackupCaptureError(f"{label} contains a non-key=value line")
        key, value = line.split("=", 1)
        if not key or key in values:
            raise S19kBackupCaptureError(f"{label} has an empty or repeated key")
        values[key] = value
    return values


def _require_exact_keys(values: Mapping[str, str], expected: frozenset[str], label: str) -> None:
    observed = set(values)
    if observed != expected:
        raise S19kBackupCaptureError(
            f"{label} key set is inexact: missing={sorted(expected - observed)} "
            f"extra={sorted(observed - expected)}"
        )


def _lower_digest(value: str, label: str) -> str:
    if _HEX64.fullmatch(value) is None:
        raise S19kBackupCaptureError(f"{label} is not lowercase SHA-256")
    return value


def _canonical_uint(value: str, label: str) -> int:
    if not value or not value.isascii() or not value.isdecimal():
        raise S19kBackupCaptureError(f"{label} is not a canonical unsigned integer")
    if len(value) > 1 and value.startswith("0"):
        raise S19kBackupCaptureError(f"{label} has a forbidden leading zero")
    return int(value)


def _stat_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _measure_regular(
    path: Path,
    label: str,
    *,
    expected_bytes: Optional[int] = None,
    maximum_bytes: Optional[int] = None,
) -> tuple[int, str]:
    try:
        before = os.lstat(path)
    except OSError as exc:
        raise S19kBackupCaptureError(f"{label} cannot be inspected") from exc
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_size <= 0
        or (expected_bytes is not None and before.st_size != expected_bytes)
        or (maximum_bytes is not None and before.st_size > maximum_bytes)
    ):
        expectation = (
            f" exactly {expected_bytes} bytes"
            if expected_bytes is not None
            else " a bounded non-empty single-link regular file"
        )
        raise S19kBackupCaptureError(f"{label} must be{expectation}")
    digest = hashlib.sha256()
    observed = 0
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            observed += len(block)
            digest.update(block)
    try:
        after = os.lstat(path)
    except OSError as exc:
        raise S19kBackupCaptureError(f"{label} disappeared while measured") from exc
    if _stat_identity(before) != _stat_identity(after) or observed != before.st_size:
        raise S19kBackupCaptureError(f"{label} changed while measured")
    return observed, digest.hexdigest()


def _read_exact_regular(path: Path, label: str, expected_bytes: int) -> bytes:
    _size, expected_sha = _measure_regular(path, label, expected_bytes=expected_bytes)
    before = os.lstat(path)
    data = path.read_bytes()
    after = os.lstat(path)
    if (
        _stat_identity(before) != _stat_identity(after)
        or len(data) != expected_bytes
        or hashlib.sha256(data).hexdigest() != expected_sha
    ):
        raise S19kBackupCaptureError(f"{label} changed while read")
    return data


def _read_window(
    path: Path,
    label: str,
    *,
    offset: int,
    length: int,
    expected_file_bytes: int,
) -> bytes:
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode) or before.st_size != expected_file_bytes:
        raise S19kBackupCaptureError(f"{label} has the wrong backing-file size")
    with path.open("rb") as handle:
        handle.seek(offset)
        value = handle.read(length)
    after = os.lstat(path)
    if _stat_identity(before) != _stat_identity(after) or len(value) != length:
        raise S19kBackupCaptureError(f"{label} could not be read stably")
    return value


def _expected_proc_mtd_bytes() -> bytes:
    rows = ["dev:    size   erasesize  name"]
    rows.extend(
        f'mtd{part.index}: {part.size:08x} {sfi.S19K_AML_GEOMETRY.erase_size:08x} "{part.name}"'
        for part in _RESCUE_PARTITIONS
    )
    return ("\n".join(rows) + "\n").encode("ascii")


def _parse_rescue_row(value: str, part: _RescuePartitionSpec) -> tuple[str, int]:
    fields = value.split(",")
    label = f"FULL_RESCUE_LEDGER.txt mtd{part.index}"
    # Row shapes (2026-08-31 live .80 evidence widened both sides):
    #   name,size,sha,padbad,omitoob,duplicate-match,badblocks=N,locked_pages=P
    #   name,size,sha,padbad,omitoob,duplicate=mismatch-live-overlay,
    #   sha256_duplicate=D,badblocks=N,locked_pages=P   (mtd4 overlay only)
    # locked_pages is "none" or '+'-joined byte offsets (mtd0 factory SPL
    # pages are padded 0xFF by the reconstruct fallback).
    if len(fields) not in (8, 9):
        raise S19kBackupCaptureError(f"{label} row grammar is not exact")
    if fields[0] != part.name:
        raise S19kBackupCaptureError(f"{label} partition name is not exact")
    if _canonical_uint(fields[1], f"{label} size") != part.size:
        raise S19kBackupCaptureError(f"{label} partition size is not exact")
    digest = _lower_digest(fields[2], f"{label} sha256")
    if fields[3:5] != ["padbad", "omitoob"]:
        raise S19kBackupCaptureError(f"{label} capture semantics are not exact")
    index = 5
    if fields[index] == "duplicate-match":
        if len(fields) != 8:
            raise S19kBackupCaptureError(f"{label} row grammar is not exact")
    elif fields[index] == "duplicate=mismatch-live-overlay":
        if part.index != 4 or len(fields) != 9:
            raise S19kBackupCaptureError(f"{label} row grammar is not exact")
        if not fields[index + 1].startswith("sha256_duplicate="):
            raise S19kBackupCaptureError(f"{label} duplicate digest grammar is not exact")
        _lower_digest(
            fields[index + 1][len("sha256_duplicate=") :],
            f"{label} duplicate sha256",
        )
        index += 1
    else:
        raise S19kBackupCaptureError(f"{label} capture semantics are not exact")
    index += 1
    prefix = "badblocks="
    if not fields[index].startswith(prefix):
        raise S19kBackupCaptureError(f"{label} badblocks grammar is not exact")
    badblocks = _canonical_uint(fields[index][len(prefix) :], f"{label} badblocks")
    index += 1
    locked_prefix = "locked_pages="
    if not fields[index].startswith(locked_prefix):
        raise S19kBackupCaptureError(f"{label} locked pages grammar is not exact")
    locked_value = fields[index][len(locked_prefix) :]
    if locked_value != "none":
        for token in locked_value.split("+"):
            if not token.isdigit():
                raise S19kBackupCaptureError(
                    f"{label} locked pages offsets are not canonical"
                )
    return digest, badblocks


def _scrub_child_environment(source: Mapping[str, str]) -> dict[str, str]:
    child = dict(source)
    for name in tuple(child):
        if name in _UNSAFE_CHILD_ENV or name.startswith("BASH_FUNC_"):
            child.pop(name, None)
    child.pop("DCENT_PASSWORD", None)
    return child


def _admit_capture_candidate(artifact_dir: Path) -> Mapping[str, object]:
    if artifact_dir.is_symlink() or not artifact_dir.is_dir():
        raise S19kBackupCaptureError("backup command did not create a real artifact directory")
    if os.path.lexists(artifact_dir / _INDEPENDENT_RECEIPT_NAME):
        raise S19kBackupCaptureError(
            "backup-only capture must not create or import an independent recovery receipt"
        )
    for name in _CAPTURE_REQUIRED_REGULAR:
        path = artifact_dir / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size <= 0:
            raise S19kBackupCaptureError(f"backup capture output is missing or indirect: {name}")

    admitted, problems = sfi._admit_backup_artifact_dir(artifact_dir)
    if problems:
        raise S19kBackupCaptureError("physical backup capture refused: " + "; ".join(problems))
    ledger = _unique_ledger(artifact_dir / "BACKUP_LEDGER.txt", "BACKUP_LEDGER.txt")
    _require_exact_keys(ledger, _BACKUP_LEDGER_KEYS, "BACKUP_LEDGER.txt")
    geo = sfi.S19K_AML_GEOMETRY
    if (
        tuple(part.index for part in _RESCUE_PARTITIONS) != tuple(range(6))
        or tuple(part.name for part in _RESCUE_PARTITIONS) != geo.proc_mtd_names
        or tuple(part.size for part in _RESCUE_PARTITIONS) != geo.proc_mtd_sizes
        or _RESCUE_PARTITIONS[5].size != geo.mtd5_len
    ):
        raise S19kBackupCaptureError("packaged rescue partition contract diverges from geometry")
    expected = {
        "schema": "dcentos.amlogic-backup/v1",
        "board_target_package": "am3-s19k",
        "identity_proof_schema": "dcentos.amlogic-identity-tuple/v1",
        "identity_proof_file": "identity_tuple_pre.txt",
        "clear_for_flash": "false",
        "nand_env": "nand_env.bak",
        "mtd5_window": "mtd5_pre_install.bin",
        "nandrecovery_env": "nandrecovery_env.bin",
        "nandrecovery_env_local": f"0x{geo.nandrecovery_env_local_offset:08X}",
        "nand_env_bak_is_not_nandrecovery_env": "true",
        "mtd5_dump_bad_blocks": "padbad",
        "mtd5_dump_oob": "omitted",
        "full_logical_six_mtd_capture": "true",
        "backup_scope": "narrow-install-rollback-nand_env+mtd5",
        "complete_stock_byte_restore": "false",
        "factory_full_erase_capture_complete": "false",
        "factory_full_erase_backup_ready": "false",
        "full_rescue_ledger": "FULL_RESCUE_LEDGER.txt",
        "recovery_flag_eraseblock": "recovery_flag_eb.bin",
        "mtd5_duplicate_read": "true",
        "nandrecovery_env_crc_ok": "true",
        "nand_env_crc_ok": "true",
        "recovery_flag_eraseblock_exclusive": "true",
        "backup_tools_ok": "true",
        "braiins_success_is_not_stock_go": "true",
        "mtd5_name": "system",
        "nandrootfs_global": f"0x{geo.mtd5_base + geo.rootfs_local_offset:08X}",
        "recovery_flag_global": f"0x{geo.recovery_flag_global:08X}",
        "recovery_flag_local": f"0x{geo.recovery_flag_local_offset:08X}",
        "rootfs_local": f"0x{geo.rootfs_local_offset:08X}",
        "computed_mtd5_base": f"0x{geo.mtd5_base:08X}",
        "computed_rootfs_local": f"0x{geo.rootfs_local_offset:08X}",
        "computed_flag_local": f"0x{geo.recovery_flag_local_offset:08X}",
    }
    for key, value in expected.items():
        if ledger.get(key) != value:
            raise S19kBackupCaptureError(f"BACKUP_LEDGER.txt {key} is not exact")
    variant = ledger["identity_proof_variant"]
    if variant not in {"s19k", "s19kpro"}:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt identity variant is not exact S19k")
    if not ledger["identity_proof_receipt"]:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt identity receipt is empty")
    source = ledger["board_target_source"]
    if source == "live":
        if ledger["board_target"] not in {"am3-s19k", "am3-s19kpro", "am3-aml-s19kpro"}:
            raise S19kBackupCaptureError("BACKUP_LEDGER.txt live board target is not exact S19k")
    elif source == "package":
        if ledger["board_target"]:
            raise S19kBackupCaptureError("BACKUP_LEDGER.txt package source invents board target")
    else:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt board target source is not exact")
    for name in ("fw_printenv_present", "fw_setenv_present", "flash_tools_ok"):
        if ledger[name] not in {"true", "false"}:
            raise S19kBackupCaptureError(f"BACKUP_LEDGER.txt {name} is not boolean")
    if ledger["fw_setenv_present"] != ledger["flash_tools_ok"]:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt flash-tool booleans disagree")

    nand_env = artifact_dir / "nand_env.bak"
    nand_env_size, nand_env_sha = _measure_regular(
        nand_env, "nand_env.bak", expected_bytes=geo.nand_env_len
    )
    nandrecovery = artifact_dir / "nandrecovery_env.bin"
    nandrecovery_size, nandrecovery_sha = _measure_regular(
        nandrecovery,
        "nandrecovery_env.bin",
        expected_bytes=geo.nandrecovery_env_len,
    )
    mtd5 = artifact_dir / "mtd5_pre_install.bin"
    mtd5_size, mtd5_sha = _measure_regular(
        mtd5, "mtd5_pre_install.bin", expected_bytes=geo.mtd5_len
    )
    flag = artifact_dir / "recovery_flag_eb.bin"
    flag_bytes = _read_exact_regular(flag, "recovery_flag_eb.bin", geo.erase_size)
    flag_sha = hashlib.sha256(flag_bytes).hexdigest()
    candidate = _read_exact_regular(
        artifact_dir / "recovery_flag_eb.0x01.bin",
        "recovery_flag_eb.0x01.bin",
        geo.erase_size,
    )
    if (
        # Live .80 evidence (2026-08-31): a healthy booted stock unit carries
        # the successful-boot flag 0x03, a first boot carries 0x02 — both are
        # legitimate pre-install stock states for the flag byte.
        flag_bytes[0]
        not in (geo.recovery_flag_first_boot, geo.recovery_flag_successful)
        or any(value != 0xFF for value in flag_bytes[1:])
        or candidate
        != bytes((geo.recovery_flag_installed,)) + flag_bytes[1:]
    ):
        raise S19kBackupCaptureError("recovery-flag source/candidate bytes are not exact")
    if _read_window(
        mtd5,
        "mtd5 recovery-flag window",
        offset=geo.recovery_flag_local_offset,
        length=geo.erase_size,
        expected_file_bytes=geo.mtd5_len,
    ) != flag_bytes:
        raise S19kBackupCaptureError("recovery_flag_eb.bin differs from its mtd5 window")
    nandrecovery_bytes = _read_exact_regular(
        nandrecovery, "nandrecovery_env.bin", geo.nandrecovery_env_len
    )
    if _read_window(
        mtd5,
        "mtd5 nandrecovery_env window",
        offset=geo.nandrecovery_env_local_offset,
        length=geo.nandrecovery_env_len,
        expected_file_bytes=geo.mtd5_len,
    ) != nandrecovery_bytes:
        raise S19kBackupCaptureError("nandrecovery_env.bin differs from its mtd5 window")

    for field, actual in (
        ("nand_env_sha256", nand_env_sha),
        ("mtd5_sha256", mtd5_sha),
        ("nandrecovery_env_sha256", nandrecovery_sha),
        ("recovery_flag_eraseblock_sha256", flag_sha),
    ):
        if _lower_digest(ledger[field], f"BACKUP_LEDGER.txt {field}") != actual:
            raise S19kBackupCaptureError(f"BACKUP_LEDGER.txt {field} differs from file bytes")
    if _canonical_uint(ledger["nand_env_len"], "BACKUP_LEDGER.txt nand_env_len") != nand_env_size:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt nand_env_len differs from file bytes")
    if _canonical_uint(ledger["mtd5_len"], "BACKUP_LEDGER.txt mtd5_len") != mtd5_size:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt mtd5_len differs from file bytes")
    if nand_env_sha in {mtd5_sha, nandrecovery_sha} or mtd5_sha == nandrecovery_sha:
        raise S19kBackupCaptureError("backup leaf identities are not distinct")
    expected_flag_values = {
        f"0x{value:02x}"
        for value in (geo.recovery_flag_first_boot, geo.recovery_flag_successful)
    }
    if ledger["recovery_flag_eraseblock_byte0"] not in expected_flag_values:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt recovery flag byte is not exact")
    tail_sha = hashlib.sha256(flag_bytes[1:]).hexdigest()
    if (
        _lower_digest(
            ledger["recovery_flag_eraseblock_tail_sha256"],
            "BACKUP_LEDGER.txt recovery flag tail sha256",
        )
        != tail_sha
    ):
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt recovery flag tail differs")

    bad_before = _canonical_uint(
        ledger["mtd5_bad_block_count_before"],
        "BACKUP_LEDGER.txt mtd5 bad blocks before",
    )
    bad_after = _canonical_uint(
        ledger["mtd5_bad_block_count_after"],
        "BACKUP_LEDGER.txt mtd5 bad blocks after",
    )
    if bad_before != bad_after:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt mtd5 bad-block counts changed")
    expected_policy = "zero-only-admitted" if bad_after == 0 else "refused-unmeasured-or-nonzero"
    if ledger["mtd5_restore_bad_block_policy"] != expected_policy:
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt bad-block restore policy is not exact")

    identity = artifact_dir / "identity_tuple_pre.txt"
    _identity_size, identity_sha = _measure_regular(
        identity, "identity_tuple_pre.txt", maximum_bytes=64 * 1024
    )
    if _lower_digest(
        ledger["identity_proof_sha256"], "BACKUP_LEDGER.txt identity_proof_sha256"
    ) != identity_sha:
        raise S19kBackupCaptureError("backup ledger does not bind identity_tuple_pre.txt")
    rescue = _unique_ledger(
        artifact_dir / "FULL_RESCUE_LEDGER.txt", "FULL_RESCUE_LEDGER.txt"
    )
    _require_exact_keys(rescue, _FULL_RESCUE_LEDGER_KEYS, "FULL_RESCUE_LEDGER.txt")
    full_rescue_size, full_rescue_sha = _measure_regular(
        artifact_dir / "FULL_RESCUE_LEDGER.txt",
        "FULL_RESCUE_LEDGER.txt",
        maximum_bytes=2 * 1024 * 1024,
    )
    if _lower_digest(
        ledger["full_rescue_ledger_sha256"],
        "BACKUP_LEDGER.txt full_rescue_ledger_sha256",
    ) != full_rescue_sha:
        raise S19kBackupCaptureError(
            "BACKUP_LEDGER.txt full_rescue_ledger_sha256 does not bind "
            "FULL_RESCUE_LEDGER.txt"
        )
    if not re.fullmatch(r"am3-aml[a-z0-9._-]*", rescue["platform_observation"]):
        raise S19kBackupCaptureError("FULL_RESCUE_LEDGER.txt platform is not exact AML")
    # Honest dialect dispositions: the plain stock tuple, or the explicitly
    # operator-scoped Braiins model+SoC path whose identity receipt records
    # pcb_observation=unavailable-braiins.  Anything else is not exact.
    if rescue["identity_disposition"] not in {
        f"tuple-proven-{variant}",
        f"tuple-proven-{variant}-braiins-model-soc",
    }:
        raise S19kBackupCaptureError(
            "FULL_RESCUE_LEDGER.txt identity_disposition is not an exact "
            "tuple-proven S19k disposition"
        )
    for key, value in {
        "schema": "dcentos.s19k-aml-full-logical-rescue/v1",
        "capture": "read-only",
        "execute": "false",
        "clear_for_flash": "false",
        "package_target": "am3-s19k",
        "partition_count": "6",
        "proc_mtd": "proc_mtd.txt",
        "identity_proof": "identity_tuple_pre.txt",
        "logical_data": "padbad",
        "oob": "omitted",
        "duplicate_streams": "true",
        "bad_block_counts": "stable-per-partition",
        "bad_block_positions": "not-proven-by-count-only-sysfs",
        "nand_boot_dmesg": "nand_boot_dmesg.txt",
        "raw_linux_restore": "false",
        "padbad_nandwrite_replay": "false",
        "physical_full_device_replay": "false",
        "unit_specific_config_included": "true",
        "sensitive_unit_data": "true",
        "artifact_permissions": "0700-dir+0600-files",
        "offhost_encrypted_copy_required": "true",
    }.items():
        if rescue[key] != value:
            raise S19kBackupCaptureError(f"FULL_RESCUE_LEDGER.txt {key} is not exact")

    proc_mtd = artifact_dir / "proc_mtd.txt"
    expected_proc_mtd = _expected_proc_mtd_bytes()
    proc_bytes = _read_exact_regular(
        proc_mtd, "proc_mtd.txt", len(expected_proc_mtd)
    )
    if proc_bytes != expected_proc_mtd:
        raise S19kBackupCaptureError("proc_mtd.txt is not the exact six-row S19k map")
    proc_sha = hashlib.sha256(proc_bytes).hexdigest()
    if _lower_digest(rescue["proc_mtd_sha256"], "FULL_RESCUE_LEDGER proc_mtd_sha256") != proc_sha:
        raise S19kBackupCaptureError("FULL_RESCUE_LEDGER.txt does not bind proc_mtd.txt")
    if ledger["proc_mtd"] != proc_bytes.decode("ascii").replace("\n", "|"):
        raise S19kBackupCaptureError("BACKUP_LEDGER.txt does not exact-bind proc_mtd.txt")
    if (
        _lower_digest(
            rescue["identity_proof_sha256"],
            "FULL_RESCUE_LEDGER identity_proof_sha256",
        )
        != identity_sha
    ):
        raise S19kBackupCaptureError("FULL_RESCUE_LEDGER.txt does not bind identity proof")
    _dmesg_size, dmesg_sha = _measure_regular(
        artifact_dir / "nand_boot_dmesg.txt",
        "nand_boot_dmesg.txt",
        maximum_bytes=32 * 1024 * 1024,
    )
    if _lower_digest(
        rescue["nand_boot_dmesg_sha256"],
        "FULL_RESCUE_LEDGER nand_boot_dmesg_sha256",
    ) != dmesg_sha:
        raise S19kBackupCaptureError("FULL_RESCUE_LEDGER.txt does not bind NAND dmesg")

    partition_receipts: dict[str, dict[str, object]] = {}
    for part in _RESCUE_PARTITIONS:
        declared_sha, badblocks = _parse_rescue_row(rescue[f"mtd{part.index}"], part)
        size, actual_sha = _measure_regular(
            artifact_dir / part.filename,
            part.filename,
            expected_bytes=part.size,
        )
        if actual_sha != declared_sha:
            raise S19kBackupCaptureError(
                f"FULL_RESCUE_LEDGER.txt mtd{part.index} sha256 differs from file bytes"
            )
        if part.index == 5 and (
            declared_sha != mtd5_sha or size != mtd5_size or badblocks != bad_after
        ):
            raise S19kBackupCaptureError(
                "FULL_RESCUE_LEDGER.txt mtd5 row does not join BACKUP_LEDGER.txt"
            )
        partition_receipts[f"mtd{part.index}"] = {
            "name": part.name,
            "bytes": size,
            "sha256": actual_sha,
            "bad_blocks": badblocks,
        }
    return {
        **admitted,
        "identity_proof_sha256": identity_sha,
        "backup_ledger_sha256": _sha256_file(artifact_dir / "BACKUP_LEDGER.txt"),
        "full_rescue_ledger_sha256": full_rescue_sha,
        "full_rescue_ledger_bytes": full_rescue_size,
        "partition_receipts": partition_receipts,
    }


def execute_s19k_backup_capture(
    plan: S19kBackupCapturePlan,
    *,
    authorize_read_only_backup: bool = False,
) -> dict[str, object]:
    """Execute only the exact read-only capture after explicit operator consent."""

    if authorize_read_only_backup is not True:
        raise S19kBackupCaptureError("explicit read-only backup authority is required")
    # Rebuild and compare the complete plan immediately before contact.  A
    # caller cannot hand-construct a dataclass that changes the locked argv.
    current = build_s19k_backup_capture_plan(
        plan.target,
        plan.artifact_dir,
        plan.known_hosts,
        password_env=plan.password_env,
        accept_braiins_model_soc_identity=plan.accept_braiins_model_soc_identity,
    )
    if current != plan:
        raise S19kBackupCaptureError("backup plan changed before execution")
    bash = shutil.which("bash")
    ssh = shutil.which("ssh")
    if not bash or Path(plan.command[0]).resolve() != Path(bash).resolve():
        raise S19kBackupCaptureError("the planned bash executable is unavailable or changed")
    if not ssh:
        raise S19kBackupCaptureError("OpenSSH ssh is required for the backup-only route")

    password = os.environ.get(plan.password_env)
    child_env = _scrub_child_environment(os.environ)
    child_env.pop(plan.password_env, None)
    if password:
        child_env["DCENT_PASSWORD"] = password
    completed = subprocess.run(
        list(plan.command),
        check=False,
        shell=False,
        env=child_env,
        stdin=None,
        stdout=sys.stderr,
        stderr=sys.stderr,
    )
    if completed.returncode != 0:
        raise S19kBackupCaptureError(
            f"canonical backup-only script refused or failed (exit {completed.returncode})"
        )
    admitted = _admit_capture_candidate(Path(plan.artifact_dir))
    return {
        "state": "executor_physical_backup_candidate",
        "artifact_dir": plan.artifact_dir,
        "target": plan.target,
        "bundle_id": plan.bundle_id,
        "backup_only": True,
        "clear_for_flash": False,
        "nand_write_authorized": False,
        "device_contact": plan.target,
        "network_contact": "strict pinned-known-hosts root SSH",
        "independent_stock_recovery_receipt_present": False,
        "executor_admitted": False,
        "next_gate": (
            "separately authenticate the stock-recovery rehearsal receipt, then run "
            "capsule-bound executor admission; backup capture alone proves no restore rehearsal"
        ),
        **admitted,
    }
