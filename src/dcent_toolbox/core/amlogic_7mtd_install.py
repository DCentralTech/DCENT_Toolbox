# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""7-MTD Amlogic A113D nvdata UBIFS installer, geometry guard & rollback contract.

Physical NAND invariant (256 MiB NAND, 128 KiB EB 0x20000, 2 KiB page):
  - 6-MTD (Braiins / lab unit S19k / S21): mtd5 is 153 MiB `system` (rootfs window at +0x05100000).
  - 7-MTD (Stock / VNish A113D):      mtd5 is 5 MiB factory `config`, mtd6 is 185 MiB `nvdata`
                                      holding existing UBI0 volume `ubi0:nvdada_log` (LEB 126976).

HARD SAFETY INVARIANTS:
  1. Strict 6-MTD vs 7-MTD mutual exclusion — 7-MTD refuses 6-MTD and 6-MTD refuses 7-MTD.
  2. ZERO raw writes (`flash_erase` / `nandwrite`) to `mtd0..mtd5` (or raw `mtd6`) on 7-MTD.
  3. Backup-first: `mtd0..mtd5` + 64 KiB CRC32 `/dev/nand_env` + UBIFS metadata MUST be
     backed up and verified before staging into `mtd6` `ubi0:nvdada_log`.
  4. 16 MiB vendor headroom reserve on `ubi0:nvdada_log` enforced before and after staging.
  5. Deterministic rollback & revert via `/dev/nand_env` (`dcent_stock_bootcmd`, `dcent_slot`,
     `dcent_prev_slot`, `dcent_boot_pending`).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import shlex
import struct
import zlib
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.amlogic_window_geometry import (
    ERASE_BYTES,
    SEVEN_MTD_ROWS,
    SIX_MTD_ROWS,
    detect_amlogic_mtd_layout,
    seven_mtd_write_guard,
)
from dcent_toolbox.core.miner import Miner
from dcent_toolbox.transport.ssh import ssh_command, ssh_upload
from dcent_toolbox.utils.logging import log

AML_7MTD_INSTALL_MODE = "host_driven_7mtd_nvdata_ubifs"
AML_7MTD_SLOT_MANIFEST_SCHEMA = "dcentos.aml-7mtd-slot/v1"
AML_7MTD_BACKUP_MANIFEST_NAME = "amlogic_7mtd_backup_manifest.json"
AML_7MTD_BACKUP_SCHEMA_VERSION = 1
AML_7MTD_BACKUP_KIND = "amlogic_7mtd_pre_install_backup"

AML_7MTD_PROTECTED_RAW_MTDS: tuple[str, ...] = tuple(f"/dev/mtd{i}" for i in range(6))
AML_7MTD_UBI_MTD_DEV = "/dev/mtd6"
AML_7MTD_UBI_DEVICE_NUM = 0
AML_7MTD_UBI_MTD_NUM = 6
AML_7MTD_UBI_VOLUME_NAME = "nvdada_log"
AML_7MTD_UBI_MOUNT_SOURCE = "ubi0:nvdada_log"
AML_7MTD_UBI_LEB_SIZE = 126976
AML_7MTD_UBI_MIN_IO_SIZE = 2048

AML_7MTD_NVDATA_MOUNTPOINT = "/mnt/dcentos-nvdata"
AML_7MTD_NATIVE_BOOT_ROOT = "/mnt/dcentos-nvdata/dcentos/native-boot"
AML_7MTD_UBIFS_BOOT_PREFIX = "/dcentos/native-boot"
AML_7MTD_SLOT_AGNOSTIC_COPY_DIR = "/dcentos/native-boot/slot-${dcent_slot}"
AML_7MTD_ALLOWED_COPY_DIRS: tuple[str, ...] = (
    AML_7MTD_SLOT_AGNOSTIC_COPY_DIR,
    "/dcentos/native-boot/slot-a",
    "/dcentos/native-boot/slot-b",
)
AML_7MTD_VENDOR_RESERVE_BYTES = 16 * 1024 * 1024
AML_7MTD_VENDOR_RESERVE_KIB = AML_7MTD_VENDOR_RESERVE_BYTES // 1024
AML_7MTD_MAX_BUNDLE_BYTES = 64 * 1024 * 1024
AML_7MTD_MAX_FS_BLOCK_BYTES = 1024 * 1024

AML_7MTD_NAND_ENV_DEV = "/dev/nand_env"
AML_7MTD_NAND_ENV_LEN = 65536
AML_7MTD_FIRSTBOOT_WAL_PATH = "/data/.firstboot-pending"

AML_7MTD_ENV_BOOTCMD = "bootcmd"
AML_7MTD_ENV_STOCK_BOOTCMD = "dcent_stock_bootcmd"
AML_7MTD_ENV_SLOT = "dcent_slot"
AML_7MTD_ENV_PREV_SLOT = "dcent_prev_slot"
AML_7MTD_ENV_BOOT_PENDING = "dcent_boot_pending"
AML_7MTD_ENV_BOOT_SLOT_CMD = "dcent_boot_slot"

AML_7MTD_STAGE_OK_SENTINEL = "DCENT_7MTD_STAGE_OK"
AML_7MTD_REVERT_OK_SENTINEL = "DCENT_7MTD_REVERT_OK"

AML_7MTD_REQUIRED_BUNDLE_FILES: tuple[str, ...] = (
    "Image",
    "ramdisk.uimage",
    "final.dtb",
    "boot-guard.bin",
    "boot-ubifs.scr",
    "NATIVE_BOOT.json",
    "NATIVE_BOOT.sig",
)
AML_7MTD_OPTIONAL_BUNDLE_FILES: tuple[str, ...] = (
    "boot-sd.scr",
    "PUBLISHED.json",
    "MANIFEST.json",
    "MANIFEST.sig",
    "METADATA",
)

# Qualified 7-MTD Amlogic targets (all verified 0=ON, 1=OFF in amlogic-gpio437.json).
AML_7MTD_ADMITTED_TARGETS: dict[str, dict[str, object]] = {
    "am3-s19jpro-aml": {
        "platform": "am3-aml-s19jpro",
        "gpio437_on": 0,
        "gpio437_off": 1,
        "gpio437_off_dir": "high",
    },
    "am3-s19jproa": {
        "platform": "am3-aml-s19jproa",
        "gpio437_on": 0,
        "gpio437_off": 1,
        "gpio437_off_dir": "high",
    },
    "am3-s19jproplus": {
        "platform": "am3-aml-s19jproplus",
        "gpio437_on": 0,
        "gpio437_off": 1,
        "gpio437_off_dir": "high",
    },
    "am3-s19kpro": {
        "platform": "am3-aml-s19kpro",
        "gpio437_on": 0,
        "gpio437_off": 1,
        "gpio437_off_dir": "high",
    },
}

_CRC32_POLY = 0xEDB88320
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_RAW_MTD_RE = re.compile(r"^/dev/mtd(\d+)$")
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_FDT_MAGIC = bytes.fromhex("d00dfeed")
_BUNDLE_FILE_LIMITS: dict[str, int] = {
    "Image": 16 * 1024 * 1024,
    "ramdisk.uimage": 40 * 1024 * 1024,
    "final.dtb": 65536,
    "boot-guard.bin": 65536,
    "boot-ubifs.scr": 65536,
    "boot-sd.scr": 65536,
    "NATIVE_BOOT.json": 32768,
    "NATIVE_BOOT.sig": 64,
}


class Aml7MtdError(ValueError):
    """Fail-closed contract violation for 7-MTD Amlogic NAND operations."""


def crc32_iso_hdlc(data: bytes) -> int:
    """Compute ISO-HDLC CRC32 (U-Boot /dev/nand_env polynomial 0xEDB88320)."""
    import zlib

    return zlib.crc32(data) & 0xFFFFFFFF


def parse_nand_env_blob(blob: bytes) -> dict[str, str]:
    """Parse a 64 KiB /dev/nand_env blob and strictly verify its ISO-HDLC CRC32."""
    if len(blob) != AML_7MTD_NAND_ENV_LEN:
        raise Aml7MtdError(
            f"/dev/nand_env must be {AML_7MTD_NAND_ENV_LEN} bytes, got {len(blob)}"
        )
    stored = int.from_bytes(blob[:4], "little")
    body = blob[4:]
    computed = crc32_iso_hdlc(body)
    if stored != computed:
        raise Aml7MtdError(
            f"/dev/nand_env CRC32 mismatch: stored=0x{stored:08X} computed=0x{computed:08X}"
        )
    result: dict[str, str] = {}
    for raw_entry in body.split(b"\x00"):
        if not raw_entry:
            break
        try:
            text = raw_entry.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise Aml7MtdError("non-UTF-8 entry in /dev/nand_env") from exc
        if "=" not in text:
            raise Aml7MtdError(f"malformed /dev/nand_env entry without '=': {text!r}")
        key, value = text.split("=", 1)
        if not key:
            raise Aml7MtdError("empty key in /dev/nand_env")
        result[key] = value
    if not result:
        raise Aml7MtdError("/dev/nand_env contains no variables")
    return result


def encode_nand_env_blob(vars_map: Mapping[str, str]) -> bytes:
    """Encode a U-Boot env mapping into a CRC32-protected 64 KiB /dev/nand_env blob."""
    if not vars_map:
        raise Aml7MtdError("cannot encode empty /dev/nand_env")
    max_body = AML_7MTD_NAND_ENV_LEN - 4
    body = bytearray()
    for key in sorted(vars_map):
        value = vars_map[key]
        if not key or "=" in key or "\x00" in key or "\x00" in value:
            raise Aml7MtdError(f"invalid /dev/nand_env key/value: {key!r}")
        body.extend(key.encode("utf-8"))
        body.append(ord("="))
        body.extend(value.encode("utf-8"))
        body.append(0)
    body.append(0)
    if len(body) > max_body:
        raise Aml7MtdError(
            f"/dev/nand_env body {len(body)}B exceeds capacity {max_body}B"
        )
    body.extend(bytes(max_body - len(body)))
    crc = crc32_iso_hdlc(bytes(body))
    return crc.to_bytes(4, "little") + bytes(body)


def _proc_mtd_data_lines(proc_mtd_text: str) -> list[str]:
    lines = [line.strip() for line in proc_mtd_text.splitlines() if line.strip()]
    if not lines:
        return []
    if lines[0].startswith("dev:"):
        lines = lines[1:]
    return lines


def classify_mtd_layout(proc_mtd_text: str) -> str:
    """Classify a /proc/mtd text capture as '6mtd', '7mtd', or 'unknown'."""
    rows = _proc_mtd_data_lines(proc_mtd_text)
    if not rows:
        return "unknown"
    return detect_amlogic_mtd_layout(rows, len(rows))


def require_seven_mtd_layout(proc_mtd_text: str) -> None:
    """Fail-closed mutual-exclusion guard: admit ONLY exact 7-MTD stock/nvdata layout."""
    layout = classify_mtd_layout(proc_mtd_text)
    if layout == "6mtd":
        raise Aml7MtdError(
            "6-MTD Braiins/system layout refused by 7-MTD nvdata UBIFS installer "
            "(use the 6-MTD mtd5 rootfs-window rail)"
        )
    if layout != "7mtd":
        raise Aml7MtdError(
            "unrecognized /proc/mtd layout refused by 7-MTD nvdata UBIFS installer"
        )


def require_six_mtd_layout(proc_mtd_text: str) -> None:
    """Fail-closed mutual-exclusion guard: admit ONLY exact 6-MTD Braiins layout."""
    layout = classify_mtd_layout(proc_mtd_text)
    if layout == "7mtd":
        raise Aml7MtdError(
            "7-MTD stock/nvdata layout refused by 6-MTD mtd5 writer "
            "(mtd5 is 5 MiB factory config!)"
        )
    if layout != "6mtd":
        raise Aml7MtdError("unrecognized /proc/mtd layout refused by 6-MTD mtd5 writer")


def guard_no_raw_mtd_write(device: str) -> None:
    """Unconditionally refuse raw NAND erase/write against any /dev/mtdN on 7-MTD."""
    match = _RAW_MTD_RE.fullmatch(device.strip())
    if match:
        idx = int(match.group(1))
        if idx <= 5:
            raise Aml7MtdError(
                f"raw erase/write to protected /dev/mtd{idx} is unconditionally forbidden "
                "on 7-MTD Amlogic boards (mtd5 is 5 MiB factory config)"
            )
        if idx == AML_7MTD_UBI_MTD_NUM:
            raise Aml7MtdError(
                "raw erase/write to /dev/mtd6 (nvdata) is forbidden; stage files via "
                "mounted UBIFS ubi0:nvdada_log"
            )
    raise Aml7MtdError(
        f"raw MTD write to {device!r} is unconditionally forbidden on 7-MTD Amlogic boards"
    )


def admit_7mtd_target(board_target: str, platform: str | None = None) -> dict[str, object]:
    """Validate an admitted 7-MTD board_target (and optional exact platform match)."""
    target = board_target.strip()
    spec = AML_7MTD_ADMITTED_TARGETS.get(target)
    if spec is None:
        raise Aml7MtdError(
            f"board_target {target!r} is not an admitted 7-MTD Amlogic target "
            f"(admitted: {', '.join(sorted(AML_7MTD_ADMITTED_TARGETS))})"
        )
    if platform is not None and platform.strip() != spec["platform"]:
        raise Aml7MtdError(
            f"platform {platform.strip()!r} conflicts with 7-MTD board_target {target!r} "
            f"(expected {spec['platform']!r})"
        )
    return dict(spec)


def select_inactive_slot(active_slot: str | None) -> str:
    """Choose the inactive A/B UBIFS slot ('a' or 'b'). Initial install stages into 'a'."""
    norm = (active_slot or "").strip().lower()
    if norm in ("a", "slot-a"):
        return "b"
    if norm in ("b", "slot-b"):
        return "a"
    if norm == "":
        return "a"
    raise Aml7MtdError(f"invalid active 7-MTD slot value: {active_slot!r}")


def validate_copy_directory_for_slot(copy_directory: str, target_slot: str) -> None:
    """Enforce that signed `NATIVE_BOOT.json['copy_directory']` matches either the
    slot-agnostic dynamic U-Boot path `/dcentos/native-boot/slot-${dcent_slot}` or
    the exact target inactive slot `/dcentos/native-boot/slot-{a,b}`.
    """
    if target_slot not in ("a", "b"):
        raise Aml7MtdError(f"invalid target slot: {target_slot!r}")
    exact = f"{AML_7MTD_UBIFS_BOOT_PREFIX}/slot-{target_slot}"
    if copy_directory not in (AML_7MTD_SLOT_AGNOSTIC_COPY_DIR, exact):
        raise Aml7MtdError(
            f"signed NATIVE_BOOT.json copy_directory {copy_directory!r} is incompatible with "
            f"target slot-{target_slot} (expected {AML_7MTD_SLOT_AGNOSTIC_COPY_DIR!r} or {exact!r})"
        )


def parse_ed25519_public_keys(
    raw: bytes | str | Path,
    *,
    max_keys: int = 2,
) -> list[Ed25519PublicKey]:
    """Parse 1..max_keys Ed25519 public keys from PEM SPKI or 64-hex raw key bytes."""
    if isinstance(raw, Path):
        if not raw.is_file() or raw.is_symlink():
            raise Aml7MtdError(f"pinned release pubkey must be a non-symlink file: {raw}")
        data = raw.read_bytes()
    elif isinstance(raw, str):
        data = raw.encode("ascii")
    else:
        data = bytes(raw)

    if not data or len(data) > 16384 or b"\x00" in data:
        raise Aml7MtdError("pinned release public key is empty, oversized, or binary-corrupt")

    text = data.decode("ascii", errors="strict").strip()
    if _HEX64_RE.fullmatch(text):
        return [Ed25519PublicKey.from_public_bytes(bytes.fromhex(text))]

    pem_begin = "-----BEGIN PUBLIC KEY-----"
    pem_end = "-----END PUBLIC KEY-----"
    keys: list[Ed25519PublicKey] = []
    seen: set[bytes] = set()
    in_block = False
    body: list[str] = []
    for line in text.splitlines():
        s = line.strip()
        if not in_block:
            if not s:
                continue
            if s != pem_begin:
                raise Aml7MtdError("unexpected content outside Ed25519 PEM block")
            in_block, body = True, []
            continue
        if s == pem_end:
            if not body:
                raise Aml7MtdError("empty Ed25519 PEM block")
            try:
                der = base64.b64decode("".join(body).encode("ascii"), validate=True)
            except (binascii.Error, ValueError) as exc:
                raise Aml7MtdError("invalid base64 in Ed25519 PEM block") from exc
            if len(der) != len(_ED25519_SPKI_PREFIX) + 32 or not der.startswith(_ED25519_SPKI_PREFIX):
                raise Aml7MtdError("release public key is not Ed25519 SPKI")
            raw_key = der[len(_ED25519_SPKI_PREFIX) :]
            if raw_key in seen or len(keys) >= max_keys:
                raise Aml7MtdError("duplicate or excessive release public keys")
            seen.add(raw_key)
            key = serialization.load_der_public_key(der)
            if not isinstance(key, Ed25519PublicKey):
                raise Aml7MtdError("release public key is not Ed25519")
            keys.append(key)
            in_block, body = False, []
            continue
        body.append(s)
    if in_block or not keys:
        raise Aml7MtdError("unterminated or empty Ed25519 PEM release public key")
    return keys


def _verify_legacy_uimage(raw: bytes, expected_type: int, expected_comp: int, label: str) -> bytes:
    if len(raw) <= 64:
        raise Aml7MtdError(f"{label} legacy uImage is truncated")
    fields = struct.unpack(">7I4B32s", raw[:64])
    body = raw[64:]
    hdr_crc = zlib.crc32(raw[:4] + bytes(4) + raw[8:64]) & 0xFFFFFFFF
    data_crc = zlib.crc32(body) & 0xFFFFFFFF
    if (
        fields[0] != 0x27051956
        or fields[1] != hdr_crc
        or fields[3] != len(body)
        or fields[6] != data_crc
        or fields[7:11] != (5, 22, expected_type, expected_comp)
    ):
        raise Aml7MtdError(f"{label} legacy uImage header/CRC/type invalid")
    return body


def _verify_uboot_script_directory(raw_script: bytes, copy_dir: str, label: str) -> None:
    body = _verify_legacy_uimage(raw_script, 6, 0, label)
    if len(body) <= 8:
        raise Aml7MtdError(f"{label} U-Boot script payload truncated")
    script_len, zero_term = struct.unpack(">II", body[:8])
    if zero_term != 0 or script_len == 0 or 8 + script_len > len(body):
        raise Aml7MtdError(f"{label} U-Boot script length header invalid")
    try:
        text = body[8 : 8 + script_len].decode("ascii")
    except UnicodeDecodeError as exc:
        raise Aml7MtdError(f"{label} U-Boot script body is not valid ASCII") from exc
    for req_name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
        needle = f"{copy_dir}/{req_name}"
        if needle not in text:
            raise Aml7MtdError(f"{label} script body does not load {needle!r}")


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for k, v in pairs:
        if k in out:
            raise Aml7MtdError(f"duplicate JSON key in NATIVE_BOOT.json: {k!r}")
        out[k] = v
    return out


def verify_7mtd_signed_bundle(
    bundle_dir: Path,
    *,
    release_pubkey: bytes | str | Path,
    expected_board_target: str,
    target_slot: str | None = None,
    expected_manifest_sha256: str | None = None,
) -> dict[str, object]:
    """Cryptographically authenticate a local 7-MTD native-boot publish directory.

    Enforces (matching `classic-native-boot.py:110-150`):
      - All 7 required files exist as regular non-symlink files within strict bounds.
      - `NATIVE_BOOT.sig` (64B) verifies over exact canonical `NATIVE_BOOT.json` bytes
        using the caller-pinned Ed25519 `release_pubkey`.
      - `schema`, `board_target`, `authenticated_manifest_sha256`, posture flags, and
        `copy_directory` (slot-agnostic `slot-${dcent_slot}` or exact `slot-{target_slot}`).
      - Exact `bytes` + `sha256` match for `Image`, `ramdisk.uimage`, `final.dtb`,
        `boot-guard.bin`, `boot-ubifs.scr` (and `boot-sd.scr` when present).
      - Legacy uImage header/data CRCs, FDT header/totalsize, `boot-guard.bin` bounds/CRC,
        and `boot-ubifs.scr` load paths match `copy_directory`.
    """
    admit_7mtd_target(expected_board_target)
    pubkeys = parse_ed25519_public_keys(release_pubkey, max_keys=2)
    bundle_dir = Path(bundle_dir)
    if not bundle_dir.is_dir() or bundle_dir.is_symlink():
        raise Aml7MtdError(f"bundle_dir must be a non-symlink directory: {bundle_dir}")

    files: dict[str, bytes] = {}
    for req in AML_7MTD_REQUIRED_BUNDLE_FILES:
        path = bundle_dir / req
        if not path.is_file() or path.is_symlink():
            raise Aml7MtdError(f"7-MTD bundle missing required file: {req}")
        limit = _BUNDLE_FILE_LIMITS[req]
        size = path.stat().st_size
        if size <= 0 or size > limit:
            raise Aml7MtdError(f"7-MTD bundle file {req} size {size} out of bounds (max {limit})")
        files[req] = path.read_bytes()

    sd_path = bundle_dir / "boot-sd.scr"
    if sd_path.exists() or sd_path.is_symlink():
        if not sd_path.is_file() or sd_path.is_symlink():
            raise Aml7MtdError("7-MTD bundle boot-sd.scr must be a regular non-symlink file")
        sd_size = sd_path.stat().st_size
        if sd_size <= 0 or sd_size > _BUNDLE_FILE_LIMITS["boot-sd.scr"]:
            raise Aml7MtdError(f"7-MTD bundle boot-sd.scr size {sd_size} out of bounds")
        files["boot-sd.scr"] = sd_path.read_bytes()

    total_bytes = sum(len(b) for b in files.values())
    if total_bytes > AML_7MTD_MAX_BUNDLE_BYTES:
        raise Aml7MtdError(
            f"7-MTD bundle total size {total_bytes}B exceeds {AML_7MTD_MAX_BUNDLE_BYTES}B"
        )

    nb_raw = files["NATIVE_BOOT.json"]
    nb_sig = files["NATIVE_BOOT.sig"]
    if len(nb_sig) != 64:
        raise Aml7MtdError(f"NATIVE_BOOT.sig must be 64 bytes (got {len(nb_sig)})")

    sig_ok = False
    for key in pubkeys:
        try:
            key.verify(nb_sig, nb_raw)
            sig_ok = True
            break
        except InvalidSignature:
            continue
    if not sig_ok:
        raise Aml7MtdError("Ed25519 NATIVE_BOOT.sig verification failed against pinned release pubkey")

    try:
        nb = json.loads(nb_raw.decode("utf-8"), object_pairs_hook=_unique_json_pairs)
    except Exception as exc:
        raise Aml7MtdError(f"invalid NATIVE_BOOT.json: {exc}") from exc

    canonical_nb = (json.dumps(nb, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if canonical_nb != nb_raw:
        raise Aml7MtdError("NATIVE_BOOT.json is not canonical JSON")

    if nb.get("schema") != "dcentos.classic-native-boot/v1":
        raise Aml7MtdError(f"unexpected NATIVE_BOOT.json schema: {nb.get('schema')!r}")
    if nb.get("board_target") != expected_board_target:
        raise Aml7MtdError(
            f"NATIVE_BOOT.json board_target {nb.get('board_target')!r} != expected {expected_board_target!r}"
        )
    auth_sha = nb.get("authenticated_manifest_sha256")
    if not isinstance(auth_sha, str) or not _HEX64_RE.fullmatch(auth_sha):
        raise Aml7MtdError("NATIVE_BOOT.json authenticated_manifest_sha256 malformed")
    if expected_manifest_sha256 is not None and auth_sha != expected_manifest_sha256:
        raise Aml7MtdError(
            f"NATIVE_BOOT.json authenticated_manifest_sha256 {auth_sha!r} != expected {expected_manifest_sha256!r}"
        )
    if (
        nb.get("source_package_signature_verified") is not True
        or nb.get("boot_selector_changed") is not False
        or nb.get("vendor_data_reformatted") is not False
    ):
        raise Aml7MtdError("NATIVE_BOOT.json security posture flags rejected")

    copy_dir = nb.get("copy_directory")
    if not isinstance(copy_dir, str) or copy_dir not in AML_7MTD_ALLOWED_COPY_DIRS:
        raise Aml7MtdError(
            f"NATIVE_BOOT.json copy_directory {copy_dir!r} is not an admissible A/B slot path"
        )
    if target_slot is not None:
        validate_copy_directory_for_slot(copy_dir, target_slot)

    nb_members = nb.get("members")
    nb_scripts = nb.get("scripts")
    if not isinstance(nb_members, dict) or set(nb_members) != {
        "Image",
        "ramdisk.uimage",
        "final.dtb",
        "boot-guard.bin",
    }:
        raise Aml7MtdError("NATIVE_BOOT.json members roster invalid")
    if not isinstance(nb_scripts, dict) or "ubifs" not in nb_scripts:
        raise Aml7MtdError("NATIVE_BOOT.json scripts roster missing 'ubifs'")

    def _check_pin(entry: object, blob: bytes, label: str) -> tuple[int, str]:
        sha = hashlib.sha256(blob).hexdigest()
        if (
            not isinstance(entry, dict)
            or set(entry) != {"bytes", "sha256"}
            or type(entry["bytes"]) is not int
            or entry["bytes"] != len(blob)
            or entry["sha256"] != sha
        ):
            raise Aml7MtdError(f"NATIVE_BOOT.json digest/size mismatch for {label}")
        return len(blob), sha

    digests: dict[str, tuple[int, str]] = {}
    for name in ("Image", "ramdisk.uimage", "final.dtb", "boot-guard.bin"):
        digests[name] = _check_pin(nb_members[name], files[name], name)
    digests["boot-ubifs.scr"] = _check_pin(nb_scripts["ubifs"], files["boot-ubifs.scr"], "boot-ubifs.scr")
    if "boot-sd.scr" in files:
        if "sd" not in nb_scripts:
            raise Aml7MtdError("boot-sd.scr present in bundle but absent from signed NATIVE_BOOT.json")
        digests["boot-sd.scr"] = _check_pin(nb_scripts["sd"], files["boot-sd.scr"], "boot-sd.scr")
        _verify_legacy_uimage(files["boot-sd.scr"], 6, 0, "boot-sd.scr")
    digests["NATIVE_BOOT.json"] = (len(nb_raw), hashlib.sha256(nb_raw).hexdigest())
    digests["NATIVE_BOOT.sig"] = (len(nb_sig), hashlib.sha256(nb_sig).hexdigest())

    # Structural & CRC32 payload validation.
    _verify_legacy_uimage(files["ramdisk.uimage"], 3, 1, "ramdisk.uimage")
    _verify_uboot_script_directory(files["boot-ubifs.scr"], copy_dir, "boot-ubifs.scr")
    dtb_blob = files["final.dtb"]
    if len(dtb_blob) < 8 or dtb_blob[:4] != _FDT_MAGIC or struct.unpack_from(">I", dtb_blob, 4)[0] != len(dtb_blob):
        raise Aml7MtdError("final.dtb FDT magic or totalsize invalid")
    guard_blob = files["boot-guard.bin"]
    if not (0 < len(guard_blob) < 0x10000):
        raise Aml7MtdError("boot-guard.bin size exceeds guarded RAM span")
    if "guard_crc32" in nb:
        if nb["guard_crc32"] != f"{zlib.crc32(guard_blob) & 0xFFFFFFFF:08x}":
            raise Aml7MtdError("boot-guard.bin CRC32 does not match signed NATIVE_BOOT.json")

    return {
        "manifest": nb,
        "copy_directory": copy_dir,
        "authenticated_manifest_sha256": auth_sha,
        "version": str(nb.get("version", "")).strip(),
        "digests": digests,
    }


def check_nvdata_headroom(
    avail_bytes: int,
    fs_block_size: int,
    file_sizes: Sequence[int],
    *,
    new_directories: int = 2,
) -> int:
    """Enforce the 16 MiB vendor-data headroom invariant on ubi0:nvdada_log.

    Returns remaining free bytes strictly above the 16 MiB vendor reserve, or raises
    Aml7MtdError if staging would breach the reserve or exceed 64 MiB bundle bounds.
    """
    if not isinstance(fs_block_size, int) or isinstance(fs_block_size, bool) or not (
        0 < fs_block_size <= AML_7MTD_MAX_FS_BLOCK_BYTES
    ):
        raise Aml7MtdError(f"invalid UBIFS block size: {fs_block_size!r}")
    if not isinstance(avail_bytes, int) or isinstance(avail_bytes, bool) or avail_bytes < 0:
        raise Aml7MtdError(f"invalid UBIFS available space: {avail_bytes!r}")

    total_logical = 0
    payload_alloc = 0
    for sz in file_sizes:
        if not isinstance(sz, int) or isinstance(sz, bool) or sz < 0:
            raise Aml7MtdError(f"invalid payload size: {sz!r}")
        total_logical += sz
        if total_logical > AML_7MTD_MAX_BUNDLE_BYTES:
            raise Aml7MtdError(
                f"7-MTD bundle size {total_logical}B exceeds maximum {AML_7MTD_MAX_BUNDLE_BYTES}B"
            )
        payload_alloc += ((sz + fs_block_size - 1) // fs_block_size) * fs_block_size

    meta_alloc = (3 * len(file_sizes) + 2 * max(0, int(new_directories))) * fs_block_size
    required = payload_alloc + meta_alloc + AML_7MTD_VENDOR_RESERVE_BYTES
    if avail_bytes < required:
        raise Aml7MtdError(
            f"insufficient ubi0:nvdada_log headroom: available={avail_bytes}B < "
            f"required={required}B (includes {AML_7MTD_VENDOR_RESERVE_BYTES}B 16 MiB vendor reserve)"
        )
    return avail_bytes - required


def synthesize_boot_slot_cmd() -> str:
    """Exact U-Boot `dcent_boot_slot` command (matches Rust `aml_7mtd_install.rs`)."""
    return (
        "ubifsumount; setenv verify yes && ubi part nvdata && "
        "ubifsmount ubi0:nvdada_log && "
        "ubifsload 0x07c00000 /dcentos/native-boot/slot-${dcent_slot}/boot-ubifs.scr 0x10000 && "
        "autoscr 0x07c00000"
    )


def synthesize_rollback_bootcmd() -> str:
    """Exact rollback-safe U-Boot `bootcmd` (matches Rust `aml_7mtd_install.rs`)."""
    return (
        'if test "${dcent_boot_pending}" = "0"; then run dcent_boot_slot; '
        'elif test "${dcent_boot_pending}" = "1"; then '
        'setenv dcent_boot_pending 2; env save; run dcent_boot_slot; '
        'else echo DCENT_OS 7-MTD rollback triggered; '
        'if test -n "${dcent_prev_slot}"; then '
        'setenv dcent_slot ${dcent_prev_slot}; setenv dcent_prev_slot; '
        'setenv dcent_boot_pending 0; env save; run dcent_boot_slot; '
        'fi; fi; '
        'echo DCENT_OS 7-MTD fallback to stock; run dcent_stock_bootcmd'
    )


def _looks_like_dcent_managed_bootcmd(cmd: str) -> bool:
    return (
        AML_7MTD_ENV_STOCK_BOOTCMD in cmd
        or AML_7MTD_ENV_BOOT_SLOT_CMD in cmd
        or AML_7MTD_ENV_BOOT_PENDING in cmd
    )


def plan_nand_env_stage(current_vars: Mapping[str, str], target_slot: str) -> dict[str, str]:
    """Compute the exact updated /dev/nand_env map for staging `target_slot` ('a' or 'b')."""
    if target_slot not in ("a", "b"):
        raise Aml7MtdError(f"invalid target slot: {target_slot!r}")

    existing_stock = current_vars.get(AML_7MTD_ENV_STOCK_BOOTCMD, "").strip()
    if existing_stock:
        if _looks_like_dcent_managed_bootcmd(existing_stock):
            raise Aml7MtdError(
                "existing dcent_stock_bootcmd is recursive/DCENT-managed; refusing stage"
            )
        stock_bootcmd = existing_stock
    else:
        orig_bootcmd = current_vars.get(AML_7MTD_ENV_BOOTCMD, "").strip()
        if not orig_bootcmd:
            raise Aml7MtdError("missing stock bootcmd in /dev/nand_env; refusing stage")
        if _looks_like_dcent_managed_bootcmd(orig_bootcmd):
            raise Aml7MtdError(
                "refusing to record DCENT-managed bootcmd as dcent_stock_bootcmd"
            )
        stock_bootcmd = orig_bootcmd

    updated = dict(current_vars)
    cur_pending = current_vars.get(AML_7MTD_ENV_BOOT_PENDING, "").strip()
    cur_slot = current_vars.get(AML_7MTD_ENV_SLOT, "").strip()
    if cur_pending == "0" and cur_slot in ("a", "b") and cur_slot != target_slot:
        updated[AML_7MTD_ENV_PREV_SLOT] = cur_slot
    else:
        updated.pop(AML_7MTD_ENV_PREV_SLOT, None)

    updated[AML_7MTD_ENV_STOCK_BOOTCMD] = stock_bootcmd
    updated[AML_7MTD_ENV_SLOT] = target_slot
    updated[AML_7MTD_ENV_BOOT_PENDING] = "1"
    updated[AML_7MTD_ENV_BOOT_SLOT_CMD] = synthesize_boot_slot_cmd()
    updated[AML_7MTD_ENV_BOOTCMD] = synthesize_rollback_bootcmd()
    # Validate 64 KiB CRC-protected encoding capacity before admitting.
    encode_nand_env_blob(updated)
    return updated


def plan_nand_env_commit(current_vars: Mapping[str, str]) -> dict[str, str]:
    """Compute the committed /dev/nand_env map (`dcent_boot_pending=0`)."""
    stock = current_vars.get(AML_7MTD_ENV_STOCK_BOOTCMD, "").strip()
    if not stock or _looks_like_dcent_managed_bootcmd(stock):
        raise Aml7MtdError("valid dcent_stock_bootcmd required before commit")
    slot = current_vars.get(AML_7MTD_ENV_SLOT, "").strip()
    if slot not in ("a", "b"):
        raise Aml7MtdError(f"invalid dcent_slot before commit: {slot!r}")
    pending = current_vars.get(AML_7MTD_ENV_BOOT_PENDING, "").strip()
    if pending not in ("0", "1", "2"):
        raise Aml7MtdError(f"invalid dcent_boot_pending before commit: {pending!r}")
    updated = dict(current_vars)
    updated[AML_7MTD_ENV_BOOT_PENDING] = "0"
    encode_nand_env_blob(updated)
    return updated


def plan_nand_env_revert(current_vars: Mapping[str, str]) -> dict[str, str]:
    """Compute the deterministic stock-revert /dev/nand_env map (`bootcmd = dcent_stock_bootcmd`)."""
    stock = current_vars.get(AML_7MTD_ENV_STOCK_BOOTCMD, "").strip()
    if not stock:
        raise Aml7MtdError("dcent_stock_bootcmd is missing; cannot deterministically revert")
    if _looks_like_dcent_managed_bootcmd(stock):
        raise Aml7MtdError("dcent_stock_bootcmd is recursive/DCENT-managed; refusing revert")
    updated = dict(current_vars)
    updated[AML_7MTD_ENV_BOOTCMD] = stock
    for key in (
        AML_7MTD_ENV_STOCK_BOOTCMD,
        AML_7MTD_ENV_SLOT,
        AML_7MTD_ENV_PREV_SLOT,
        AML_7MTD_ENV_BOOT_PENDING,
        AML_7MTD_ENV_BOOT_SLOT_CMD,
    ):
        updated.pop(key, None)
    encode_nand_env_blob(updated)
    return updated


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _normalize_mac(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"[:\-\.\s]", "", str(value)).strip().lower()


def inspect_7mtd_backup_artifact(
    artifact_dir: Path,
    *,
    expected_mac: str | None = None,
    expected_board_target: str | None = None,
) -> tuple[bool, str]:
    """Verify a complete 7-MTD pre-install backup before allowing UBIFS staging.

    Requires:
      1. `amlogic_7mtd_backup_manifest.json` (`schema_version=1`, `kind=amlogic_7mtd_pre_install_backup`,
         `layout=7mtd`, `readback_verified=True`).
      2. All 6 read-only NAND partition dumps (`mtd0..mtd5`) present under `artifact_dir/mtd_backup/`,
         exact declared sizes matching `SEVEN_MTD_ROWS[:6]`, and matching SHA-256 digests.
      3. `nand_env.bak` (exact 65,536 bytes, valid ISO-HDLC CRC32, matching SHA-256).
      4. UBIFS metadata confirming `mtd6` -> `ubi0:nvdada_log` (`LEB=126976`, `min_io=2048`, `corrupted=0`).
      5. Identity check against `expected_mac` / `expected_board_target` when provided.
    """
    artifact_dir = Path(artifact_dir)
    manifest_path = artifact_dir / AML_7MTD_BACKUP_MANIFEST_NAME
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return (
            False,
            f"7-MTD pre-install backup manifest missing ({AML_7MTD_BACKUP_MANIFEST_NAME}); "
            "capture mtd0..mtd5 + /dev/nand_env + UBIFS metadata before staging.",
        )
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return False, "7-MTD pre-install backup manifest is unreadable."

    if not isinstance(data, dict):
        return False, "7-MTD pre-install backup manifest must be a JSON object."
    if data.get("schema_version") != AML_7MTD_BACKUP_SCHEMA_VERSION:
        return False, "7-MTD backup manifest schema_version mismatch."
    if data.get("kind") != AML_7MTD_BACKUP_KIND:
        return False, "7-MTD backup manifest kind mismatch."
    if data.get("layout") != "7mtd":
        return False, "7-MTD backup manifest layout must be '7mtd'."
    if data.get("readback_verified") is not True:
        return False, "7-MTD backup readback_verified is not true."

    miner_info = data.get("miner")
    if not isinstance(miner_info, dict):
        return False, "7-MTD backup manifest missing miner identity."
    if expected_mac:
        m_mac = _normalize_mac(miner_info.get("mac"))
        e_mac = _normalize_mac(expected_mac)
        if not m_mac or m_mac != e_mac:
            return False, "7-MTD backup manifest MAC does not match target miner."
    if expected_board_target:
        m_bt = str(miner_info.get("board_target", "")).strip()
        if m_bt and m_bt != expected_board_target.strip():
            return (
                False,
                f"7-MTD backup board_target {m_bt!r} != expected {expected_board_target!r}.",
            )

    backup_root = (artifact_dir / "mtd_backup").resolve(strict=False)
    partitions = data.get("partitions")
    if not isinstance(partitions, list):
        return False, "7-MTD backup manifest missing partitions list."
    by_dev: dict[str, dict] = {}
    for row in partitions:
        if not isinstance(row, dict):
            return False, "7-MTD backup partition entry is not an object."
        dev = str(row.get("dev", ""))
        if dev in by_dev:
            return False, f"duplicate partition row in 7-MTD backup manifest: {dev}"
        by_dev[dev] = row

    for idx, (exp_name, exp_size) in enumerate(SEVEN_MTD_ROWS[:6]):
        dev = f"/dev/mtd{idx}"
        part = by_dev.get(dev)
        if not part:
            return False, f"7-MTD backup is missing protected partition {dev} ({exp_name})."
        if part.get("name") != exp_name:
            return False, f"7-MTD backup {dev} name mismatch (expected {exp_name!r})."
        if part.get("ok") is not True:
            return False, f"7-MTD backup {dev} is not marked ok=true."
        sha = str(part.get("sha256", ""))
        if not _HEX64_RE.fullmatch(sha):
            return False, f"7-MTD backup {dev} has invalid sha256."
        rel_path = str(part.get("path", "")).strip()
        if not rel_path:
            return False, f"7-MTD backup {dev} missing file path."
        candidate = (artifact_dir / rel_path).resolve(strict=False)
        try:
            candidate.relative_to(backup_root)
        except ValueError:
            return False, f"7-MTD backup {dev} escapes mtd_backup directory."
        if not candidate.is_file() or candidate.is_symlink():
            return False, f"7-MTD backup {dev} file missing: {rel_path}."
        actual_size = candidate.stat().st_size
        if actual_size != exp_size or int(part.get("size_bytes", -1)) != exp_size:
            return (
                False,
                f"7-MTD backup {dev} size {actual_size} != declared {exp_size}.",
            )
        if _sha256_file(candidate) != sha:
            return False, f"7-MTD backup {dev} SHA-256 mismatch."

    nand_env = data.get("nand_env")
    if not isinstance(nand_env, dict):
        return False, "7-MTD backup manifest missing nand_env metadata."
    env_rel = str(nand_env.get("path", "")).strip()
    env_sha = str(nand_env.get("sha256", ""))
    if not env_rel or not _HEX64_RE.fullmatch(env_sha):
        return False, "7-MTD backup manifest has invalid nand_env path/sha256."
    env_file = (artifact_dir / env_rel).resolve(strict=False)
    try:
        env_file.relative_to(artifact_dir.resolve(strict=False))
    except ValueError:
        return False, "7-MTD backup nand_env path escapes artifact_dir."
    if not env_file.is_file() or env_file.is_symlink():
        return False, f"7-MTD backup nand_env file missing: {env_rel}."
    env_bytes = env_file.read_bytes()
    if len(env_bytes) != AML_7MTD_NAND_ENV_LEN:
        return False, f"7-MTD backup nand_env size {len(env_bytes)} != {AML_7MTD_NAND_ENV_LEN}."
    try:
        parse_nand_env_blob(env_bytes)
    except Aml7MtdError as exc:
        return False, f"7-MTD backup nand_env invalid: {exc}"
    if hashlib.sha256(env_bytes).hexdigest() != env_sha:
        return False, "7-MTD backup nand_env SHA-256 mismatch."

    ubifs = data.get("ubifs_metadata")
    if not isinstance(ubifs, dict):
        return False, "7-MTD backup manifest missing ubifs_metadata."
    if (
        str(ubifs.get("mtd_num", "")) != str(AML_7MTD_UBI_MTD_NUM)
        or ubifs.get("volume_name") != AML_7MTD_UBI_VOLUME_NAME
        or int(ubifs.get("leb_size", 0)) != AML_7MTD_UBI_LEB_SIZE
        or int(ubifs.get("min_io_size", 0)) != AML_7MTD_UBI_MIN_IO_SIZE
        or int(ubifs.get("corrupted", 1)) != 0
    ):
        return False, "7-MTD backup UBIFS metadata does not match qualified mtd6 ubi0:nvdada_log."

    return (
        True,
        "Verified 7-MTD pre-install backup (mtd0..mtd5 + CRC32 /dev/nand_env + mtd6 ubi0:nvdada_log metadata).",
    )


def build_7mtd_nvdata_mount_resolver_sh() -> str:
    """Return pure POSIX `sh` helpers (`dcent_resolve_7mtd_nvdata_mount` + cleanup)
    compatible with BusyBox Linux on stock/VNish A113D (ZERO `python3`!).

    Verifies `/sys/class/ubi/ubi0/{mtd_num=6,ro_mode=0}` and `ubi0_0/{name=nvdada_log,corrupted=0}`
    (attaching read-only via `ubiattach -m 6 -d 0` ONLY if unattached; NEVER `ubiformat`),
    inspects `/proc/self/mountinfo` for an existing live unshadowed `rw` `ubifs` mount of
    `ubi0:nvdada_log`/`ubi0_0`/`/dev/ubi0_0` with `root='/'`, or mounts `ubi0:nvdada_log`
    at `/mnt/dcentos-nvdata` WITHOUT formatting if genuinely unmounted, then re-verifies
    `/proc/self/mountinfo` readback. Sets `NVDATA_MNT` and `DCENT_WE_MOUNTED_NVDATA`.
    """
    return (
        'dcent_find_ubifs_mount() { '
        'awk -v pref="${DCENT_NVDATA_DEFAULT_MOUNT:-/mnt/dcentos-nvdata}" \''
        'function has_opt(opts, want, a, n, i) { '
        '  n = split(opts, a, ","); for (i = 1; i <= n; i++) if (a[i] == want) return 1; return 0 '
        '} '
        'function valid_src(s) { '
        '  return (s == "ubi0:nvdada_log" || s == "ubi0_0" || s == "/dev/ubi0_0") '
        '} '
        '{ '
        '  sep = 0; for (i = 1; i <= NF; i++) if ($i == "-") { sep = i; break } '
        '  if (sep < 7 || sep + 3 > NF) next; '
        '  root = $4; mp = $5; mopts = $6; fstype = $(sep + 1); src = $(sep + 2); sopts = $(sep + 3); '
        '  while (length(mp) > 1 && substr(mp, length(mp), 1) == "/") mp = substr(mp, 1, length(mp) - 1); '
        '  all_mp[++n_all] = mp; top_root[mp] = root; top_fs[mp] = fstype; '
        '  top_src[mp] = src; top_mopts[mp] = mopts; top_sopts[mp] = sopts; '
        '  if (fstype == "ubifs" && root == "/" && valid_src(src)) cand[++n_cand] = mp '
        '} '
        'END { '
        '  if (n_cand == 0) exit 3; '
        '  chosen = ""; '
        '  for (i = 1; i <= n_cand; i++) { '
        '    mp = cand[i]; '
        '    if (mp == pref && top_fs[mp] == "ubifs" && top_root[mp] == "/" && valid_src(top_src[mp])) { chosen = mp; break } '
        '  } '
        '  if (chosen == "") { '
        '    for (i = 1; i <= n_cand; i++) { '
        '      mp = cand[i]; '
        '      if (top_fs[mp] == "ubifs" && top_root[mp] == "/" && valid_src(top_src[mp])) { chosen = mp; break } '
        '    } '
        '  } '
        '  if (chosen == "") exit 7; '
        '  if (index(chosen, "\\\\") > 0) exit 4; '
        '  if (!has_opt(top_mopts[chosen], "rw") || has_opt(top_mopts[chosen], "ro")) exit 5; '
        '  if (!has_opt(top_sopts[chosen], "rw") || has_opt(top_sopts[chosen], "ro")) exit 5; '
        '  base = chosen "/dcentos/native-boot"; '
        '  for (i = 1; i <= n_all; i++) { '
        '    p = all_mp[i]; if (p == chosen) continue; '
        '    if (index(p, chosen "/") == 1) { '
        '      if (p == base || index(base, p "/") == 1 || index(p, base "/") == 1) exit 6 '
        '    } '
        '  } '
        '  print chosen '
        '}\' "${DCENT_MOUNTINFO:-/proc/self/mountinfo}"; '
        '}; '
        'dcent_resolve_7mtd_nvdata_mount() { '
        'DCENT_WE_MOUNTED_NVDATA=0; '
        'DCENT_UBI_SYS="${DCENT_SYS_CLASS_UBI:-/sys/class/ubi}"; '
        'if [ ! -d "$DCENT_UBI_SYS/ubi0" ]; then '
        '  command -v ubiattach >/dev/null 2>&1 || { echo "ERROR: ubi0 absent and ubiattach missing" >&2; return 1; }; '
        '  ubiattach -m 6 -d 0 >/dev/null || { echo "ERROR: ubiattach -m 6 -d 0 failed" >&2; return 1; }; '
        'fi; '
        '[ "$(cat "$DCENT_UBI_SYS/ubi0/mtd_num" 2>/dev/null)" = "6" ] || { echo "ERROR: ubi0 mtd_num != 6" >&2; return 1; }; '
        '[ "$(cat "$DCENT_UBI_SYS/ubi0/ro_mode" 2>/dev/null)" = "0" ] || { echo "ERROR: ubi0 ro_mode != 0" >&2; return 1; }; '
        '[ "$(cat "$DCENT_UBI_SYS/ubi0_0/name" 2>/dev/null)" = "nvdada_log" ] || { echo "ERROR: ubi0_0 name != nvdada_log" >&2; return 1; }; '
        '[ "$(cat "$DCENT_UBI_SYS/ubi0_0/corrupted" 2>/dev/null)" = "0" ] || { echo "ERROR: ubi0_0 corrupted != 0" >&2; return 1; }; '
        '[ -r "${DCENT_MOUNTINFO:-/proc/self/mountinfo}" ] || { echo "ERROR: unreadable mountinfo" >&2; return 1; }; '
        'dcent_mnt_rc=0; NVDATA_MNT=$(dcent_find_ubifs_mount) || dcent_mnt_rc=$?; '
        'if [ "$dcent_mnt_rc" -eq 3 ]; then '
        '  dcent_def="${DCENT_NVDATA_DEFAULT_MOUNT:-/mnt/dcentos-nvdata}"; '
        '  mkdir -p "$dcent_def" || return 1; '
        '  [ ! -L "$dcent_def" ] || { echo "ERROR: symlink mountpoint refused: $dcent_def" >&2; return 1; }; '
        '  mount -t ubifs ubi0:nvdada_log "$dcent_def" || { echo "ERROR: mount ubifs ubi0:nvdada_log failed (never formatting)" >&2; return 1; }; '
        '  DCENT_WE_MOUNTED_NVDATA=1; '
        '  NVDATA_MNT=$(dcent_find_ubifs_mount) || { echo "ERROR: post-mount mountinfo readback mismatch" >&2; return 1; }; '
        'elif [ "$dcent_mnt_rc" -ne 0 ]; then '
        '  echo "ERROR: live ubi0:nvdada_log mountinfo verification failed (rc=$dcent_mnt_rc)" >&2; return 1; '
        'fi; '
        '[ -n "$NVDATA_MNT" ] && [ -d "$NVDATA_MNT" ] && [ ! -L "$NVDATA_MNT" ] || { echo "ERROR: invalid resolved NVDATA_MNT" >&2; return 1; }; '
        '}; '
    )


def build_7mtd_stage_shell_command(
    *,
    remote_stage_dir: str,
    target_slot: str,
    board_target: str,
    version: str,
    manifest_sha256: str,
    expected_digests: Mapping[str, tuple[int, str]],
) -> str:
    """Build the fail-closed pure POSIX `sh` remote command (ZERO remote `python3`!)
    that verifies live `ubi0:nvdada_log` mountinfo, enforces 16 MiB vendor reserve,
    stages verified files into UBIFS `slot-{a,b}`, and flips `/dev/nand_env` —
    with ZERO writes to `mtd0..mtd5`.
    """
    if target_slot not in ("a", "b"):
        raise Aml7MtdError(f"invalid target slot: {target_slot!r}")
    spec = admit_7mtd_target(board_target)
    if not expected_digests:
        raise Aml7MtdError("expected_digests must not be empty")
    for req in AML_7MTD_REQUIRED_BUNDLE_FILES:
        if req not in expected_digests:
            raise Aml7MtdError(f"expected_digests missing required 7-MTD boot file: {req}")
    if not _HEX64_RE.fullmatch(manifest_sha256):
        raise Aml7MtdError("manifest_sha256 must be 64 lowercase hex chars")

    off_val = spec["gpio437_off"]
    off_dir = spec["gpio437_off_dir"]
    boot_slot_cmd = synthesize_boot_slot_cmd()
    rollback_bootcmd = synthesize_rollback_bootcmd()

    # Pre-build SLOT_MANIFEST.json on the host so the BusyBox target needs ZERO python3.
    manifest_files = [
        {"name": name, "bytes": int(sz), "sha256": sha}
        for name, (sz, sha) in sorted(expected_digests.items())
    ]
    slot_manifest_obj = {
        "schema": AML_7MTD_SLOT_MANIFEST_SCHEMA,
        "board_target": board_target,
        "slot": f"slot-{target_slot}",
        "version": version,
        "manifest_sha256": manifest_sha256,
        "files": manifest_files,
    }
    slot_manifest_text = json.dumps(slot_manifest_obj, indent=2, sort_keys=True) + "\n"
    slot_manifest_bytes = slot_manifest_text.encode("utf-8")
    slot_manifest_sha = hashlib.sha256(slot_manifest_bytes).hexdigest()

    # Conservative KiB headroom budget (4 KiB granularity + 3 blocks/file + 4 dir blocks + 16 MiB reserve).
    file_sizes = [int(sz) for sz, _ in expected_digests.values()] + [len(slot_manifest_bytes)]
    unit = 4096
    payload_alloc = sum(((sz + unit - 1) // unit) * unit for sz in file_sizes)
    meta_alloc = (3 * len(file_sizes) + 4) * unit
    required_kib = (payload_alloc + meta_alloc + AML_7MTD_VENDOR_RESERVE_BYTES + 1023) // 1024

    # Build POSIX sh digest verification rows ("sha256:bytes:filename") for uploaded & staged files.
    file_rows = " ".join(
        shlex.quote(f"{sha}:{int(sz)}:{name}") for name, (sz, sha) in sorted(expected_digests.items())
    )
    all_rows_with_sm = " ".join(
        [file_rows, shlex.quote(f"{slot_manifest_sha}:{len(slot_manifest_bytes)}:SLOT_MANIFEST.json")]
    )

    mount_resolver = build_7mtd_nvdata_mount_resolver_sh()
    return (
        'DCENT_WE_MOUNTED_NVDATA=0; TMP_SLOT=""; '
        f'dcent_cleanup() {{ rm -rf {shlex.quote(remote_stage_dir)} "$TMP_SLOT" 2>/dev/null || true; '
        'if [ "$DCENT_WE_MOUNTED_NVDATA" = "1" ] && [ -n "${NVDATA_MNT:-}" ]; then '
        'sync 2>/dev/null || true; umount "$NVDATA_MNT" 2>/dev/null || true; fi; }; '
        'trap dcent_cleanup 0; '
        f"{seven_mtd_write_guard()} || exit 1; "
        f"{mount_resolver}"
        "dcent_resolve_7mtd_nvdata_mount || exit 1; "
        # Quiesce miner + GPIO437 SafeOff readback BEFORE any UBIFS/env write.
        '[ -x /etc/init.d/S82dcentrald ] && /etc/init.d/S82dcentrald stop || true; '
        '[ -x /etc/init.d/S70cgminer ] && /etc/init.d/S70cgminer stop || true; '
        'DCENT_GPIO="${DCENT_GPIO_ROOT:-/sys/class/gpio}"; '
        'if [ -d "$DCENT_GPIO/gpio437" ] || printf 437 > "$DCENT_GPIO/export" 2>/dev/null; then '
        'printf 0 > "$DCENT_GPIO/gpio437/active_low" && '
        f'printf {shlex.quote(str(off_dir))} > "$DCENT_GPIO/gpio437/direction" && '
        '[ "$(cat "$DCENT_GPIO/gpio437/active_low")" = "0" ] && '
        '[ "$(cat "$DCENT_GPIO/gpio437/direction")" = "out" ] && '
        f'[ "$(cat "$DCENT_GPIO/gpio437/value")" = {shlex.quote(str(off_val))} ]; '
        'else exit 1; fi || exit 1; '
        # Verify uploaded file sizes + SHA-256 digests in pure POSIX sh.
        'dcent_verify_dir() { '
        '  vdir="$1"; shift; '
        '  for row in "$@"; do '
        '    exp_sha=${row%%:*}; rest=${row#*:}; exp_sz=${rest%%:*}; fname=${rest#*:}; '
        '    fpath="$vdir/$fname"; '
        '    [ -f "$fpath" ] && [ ! -L "$fpath" ] || { echo "ERROR: missing or symlink file: $fpath" >&2; return 1; }; '
        '    act_sz=$(wc -c < "$fpath" | tr -d " \\t\\r\\n"); '
        '    act_sha=$(sha256sum "$fpath" | awk \'{print $1}\'); '
        '    [ "$act_sz" = "$exp_sz" ] && [ "$act_sha" = "$exp_sha" ] || { echo "ERROR: digest/size mismatch for $fpath" >&2; return 1; }; '
        '  done; '
        '}; '
        f"dcent_verify_dir {shlex.quote(remote_stage_dir)} {file_rows} || exit 1; "
        # Check non-symlink directory chain & 16 MiB vendor-data reserve BEFORE writing to UBIFS.
        'NATIVE_ROOT="$NVDATA_MNT/dcentos/native-boot"; '
        '[ ! -L "$NVDATA_MNT/dcentos" ] && [ ! -L "$NATIVE_ROOT" ] || { echo "ERROR: symlink under nvdata refused" >&2; exit 1; }; '
        'mkdir -p "$NATIVE_ROOT" || exit 1; '
        '[ -d "$NATIVE_ROOT" ] && [ ! -L "$NATIVE_ROOT" ] || exit 1; '
        'dcent_avail_kib() { (df -kP "$1" 2>/dev/null || df -k "$1") | awk \'NR>1 && NF>=4 {a=$(NF-2)} END {print a}\'; }; '
        'avail_kib=$(dcent_avail_kib "$NATIVE_ROOT"); '
        f'[ -n "$avail_kib" ] && [ "$avail_kib" -ge {required_kib} ] || '
        f'{{ echo "ERROR: insufficient ubi0:nvdada_log headroom: ${{avail_kib:-0}}KiB < {required_kib}KiB" >&2; exit 1; }}; '
        # Stage atomically into hidden directory on the same UBIFS mount (pure POSIX sh).
        f'TMP_SLOT="$NATIVE_ROOT/.staging-slot-{target_slot}.$$"; '
        'rm -rf "$TMP_SLOT"; mkdir -m 0700 "$TMP_SLOT" || exit 1; '
        f'for row in {file_rows}; do '
        '  fname=${row##*:}; '
        f'  (umask 077; cat {shlex.quote(remote_stage_dir)}/"$fname" > "$TMP_SLOT/$fname") || exit 1; '
        'done; '
        f'(umask 077; printf %s {shlex.quote(slot_manifest_text)} > "$TMP_SLOT/SLOT_MANIFEST.json") || exit 1; '
        'sync || exit 1; '
        f'dcent_verify_dir "$TMP_SLOT" {all_rows_with_sm} || exit 1; '
        # Re-check 16 MiB vendor reserve AFTER staging completes.
        'avail_after_kib=$(dcent_avail_kib "$NATIVE_ROOT"); '
        f'[ -n "$avail_after_kib" ] && [ "$avail_after_kib" -ge {AML_7MTD_VENDOR_RESERVE_KIB} ] || '
        f'{{ echo "ERROR: post-stage headroom ${{avail_after_kib:-0}}KiB < {AML_7MTD_VENDOR_RESERVE_KIB}KiB reserve" >&2; exit 1; }}; '
        # Publish inactive slot atomically (preserving the opposite active slot untouched!).
        f'SLOT_DIR="$NATIVE_ROOT/slot-{target_slot}"; OLD_SLOT=""; '
        '[ ! -L "$SLOT_DIR" ] || { echo "ERROR: refusing symlink slot dir" >&2; exit 1; }; '
        'if [ -e "$SLOT_DIR" ]; then '
        f'  OLD_SLOT="$NATIVE_ROOT/.retire-slot-{target_slot}.$$"; '
        '  rm -rf "$OLD_SLOT"; mv "$SLOT_DIR" "$OLD_SLOT" || exit 1; '
        'fi; '
        'mv "$TMP_SLOT" "$SLOT_DIR" || exit 1; '
        'TMP_SLOT=""; sync || exit 1; '
        'if [ -n "$OLD_SLOT" ] && [ -e "$OLD_SLOT" ]; then rm -rf "$OLD_SLOT"; sync || exit 1; fi; '
        f'dcent_verify_dir "$SLOT_DIR" {all_rows_with_sm} || exit 1; '
        # Write durable WAL under /data/.firstboot-pending before env flip (best-effort if stock lacks /data).
        'DCENT_WAL_DIR="${DCENT_DATA_DIR:-/data}"; DCENT_WAL="$DCENT_WAL_DIR/.firstboot-pending"; '
        'if mkdir -p "$DCENT_WAL_DIR" 2>/dev/null; then '
        f'  (umask 077; printf "slot={target_slot}\\nboard={board_target}\\n" > "$DCENT_WAL.tmp.$$") && '
        '  sync && mv -f "$DCENT_WAL.tmp.$$" "$DCENT_WAL" && sync || exit 1; '
        'fi; '
        # Preserve original stock bootcmd verbatim (never clobber with DCENT bootcmd).
        'cur_stock=$(fw_printenv -n dcent_stock_bootcmd 2>/dev/null || fw_printenv dcent_stock_bootcmd 2>/dev/null | sed "s/^dcent_stock_bootcmd=//" || true); '
        'cur_boot=$(fw_printenv -n bootcmd 2>/dev/null || fw_printenv bootcmd 2>/dev/null | sed "s/^bootcmd=//" || true); '
        'cur_slot=$(fw_printenv -n dcent_slot 2>/dev/null || fw_printenv dcent_slot 2>/dev/null | sed "s/^dcent_slot=//" || true); '
        'cur_pend=$(fw_printenv -n dcent_boot_pending 2>/dev/null || fw_printenv dcent_boot_pending 2>/dev/null | sed "s/^dcent_boot_pending=//" || true); '
        'if [ -z "$cur_stock" ]; then '
        '  [ -n "$cur_boot" ] || exit 1; '
        '  case "$cur_boot" in *dcent_stock_bootcmd*|*dcent_boot_slot*|*dcent_boot_pending*) exit 1;; esac; '
        '  fw_setenv dcent_stock_bootcmd "$cur_boot" || exit 1; '
        'fi; '
        f'if [ "$cur_pend" = "0" ] && [ -n "$cur_slot" ] && [ "$cur_slot" != {shlex.quote(target_slot)} ]; then '
        '  fw_setenv dcent_prev_slot "$cur_slot" || exit 1; '
        'else '
        '  fw_setenv dcent_prev_slot || true; '
        'fi; '
        f"fw_setenv dcent_boot_slot {shlex.quote(boot_slot_cmd)} && "
        f"fw_setenv dcent_slot {shlex.quote(target_slot)} && "
        "fw_setenv dcent_boot_pending 1 && "
        f"fw_setenv bootcmd {shlex.quote(rollback_bootcmd)} && "
        'rb_slot=$(fw_printenv -n dcent_slot 2>/dev/null || fw_printenv dcent_slot 2>/dev/null | sed "s/^dcent_slot=//"); '
        'rb_pend=$(fw_printenv -n dcent_boot_pending 2>/dev/null || fw_printenv dcent_boot_pending 2>/dev/null | sed "s/^dcent_boot_pending=//"); '
        'rb_stock=$(fw_printenv -n dcent_stock_bootcmd 2>/dev/null || fw_printenv dcent_stock_bootcmd 2>/dev/null | sed "s/^dcent_stock_bootcmd=//"); '
        f'[ "$rb_slot" = {shlex.quote(target_slot)} ] && [ "$rb_pend" = "1" ] && [ -n "$rb_stock" ] && '
        f"sync && echo {AML_7MTD_STAGE_OK_SENTINEL}"
    )


def build_7mtd_revert_shell_command(*, clean_slots: bool = True) -> str:
    """Build deterministic pure POSIX `sh` stock-revert command: restores `bootcmd` from
    `dcent_stock_bootcmd` and resolves live `ubi0:nvdada_log` mountinfo before cleaning
    staged UBIFS slot directories (ZERO writes to `mtd0..mtd5`, ZERO remote `python3`).
    """
    mount_resolver = build_7mtd_nvdata_mount_resolver_sh()
    cleanup_step = (
        f"{mount_resolver}"
        "dcent_resolve_7mtd_nvdata_mount || exit 1; "
        'rm -rf "$NVDATA_MNT/dcentos/native-boot/slot-a" "$NVDATA_MNT/dcentos/native-boot/slot-b" '
        '"${DCENT_DATA_DIR:-/data}/.firstboot-pending" && '
        if clean_slots
        else 'rm -f "${DCENT_DATA_DIR:-/data}/.firstboot-pending" && '
    )
    return (
        'DCENT_WE_MOUNTED_NVDATA=0; '
        'dcent_revert_cleanup() { '
        'if [ "$DCENT_WE_MOUNTED_NVDATA" = "1" ] && [ -n "${NVDATA_MNT:-}" ]; then '
        'sync 2>/dev/null || true; umount "$NVDATA_MNT" 2>/dev/null || true; fi; }; '
        'trap dcent_revert_cleanup 0; '
        f"{seven_mtd_write_guard()} || exit 1; "
        'stock=$(fw_printenv -n dcent_stock_bootcmd 2>/dev/null || '
        'fw_printenv dcent_stock_bootcmd 2>/dev/null | sed "s/^dcent_stock_bootcmd=//" || true); '
        '[ -n "$stock" ] || exit 1; '
        'case "$stock" in *dcent_stock_bootcmd*|*dcent_boot_slot*|*dcent_boot_pending*) exit 1;; esac; '
        'fw_setenv bootcmd "$stock" && '
        "fw_setenv dcent_slot && "
        "fw_setenv dcent_prev_slot && "
        "fw_setenv dcent_boot_pending && "
        "fw_setenv dcent_boot_slot && "
        "fw_setenv dcent_stock_bootcmd && "
        'rb=$(fw_printenv -n bootcmd 2>/dev/null || fw_printenv bootcmd 2>/dev/null | sed "s/^bootcmd=//"); '
        '[ "$rb" = "$stock" ] && '
        f"{cleanup_step}"
        f"sync && echo {AML_7MTD_REVERT_OK_SENTINEL}"
    )


def _command_completed(output: str | None, sentinel: str) -> bool:
    return (output or "").strip().splitlines()[-1:] == [sentinel]


async def stage_7mtd_nvdata_bundle(
    miner: Miner,
    bundle_dir: Path,
    artifact_dir: Path,
    *,
    release_pubkey: bytes | str | Path,
    board_target: str,
    version: str,
    manifest_sha256: str,
    user: str,
    password: str,
    dry_run: bool = False,
) -> dict[str, object]:
    """Host-driven 7-MTD nvdata UBIFS staging transaction.

    Enforces:
      1. Verified pre-install backup in `artifact_dir` (mtd0..mtd5 + /dev/nand_env + UBIFS metadata).
      2. Cryptographic Ed25519 verification of `NATIVE_BOOT.sig` + all 7 boot payloads against
         caller-pinned `release_pubkey` (plus `board_target` + `authenticated_manifest_sha256`).
      3. Live 7-MTD `/proc/mtd` layout check (strictly refuses 6-MTD).
      4. Active-slot query -> stages strictly into inactive `slot-{a,b}`, enforcing exact
         `copy_directory` slot compatibility (`slot-${dcent_slot}` or `slot-{target_slot}`).
      5. Pure POSIX `sh` live UBIFS mount verification + atomic staging + SHA-256 readback +
         16 MiB reserve + `/dev/nand_env` rollback arm (ZERO remote `python3`, ZERO `mtd0..mtd5` writes).
    """
    admit_7mtd_target(board_target)
    backup_ok, backup_msg = inspect_7mtd_backup_artifact(
        artifact_dir,
        expected_mac=miner.mac or None,
        expected_board_target=board_target,
    )
    if not backup_ok:
        raise Aml7MtdError(f"backup-first gate refused 7-MTD stage: {backup_msg}")

    verified = verify_7mtd_signed_bundle(
        bundle_dir,
        release_pubkey=release_pubkey,
        expected_board_target=board_target,
        expected_manifest_sha256=manifest_sha256,
    )
    expected_digests: dict[str, tuple[int, str]] = verified["digests"]  # type: ignore[assignment]
    copy_dir = str(verified["copy_directory"])

    # Query live /proc/mtd and active slot before any upload or mutation.
    probe = await ssh_command(
        miner.ip,
        user,
        password,
        "cat /proc/mtd; echo '---DCENT_SLOT---'; "
        "(fw_printenv -n dcent_slot 2>/dev/null || fw_printenv dcent_slot 2>/dev/null | sed 's/^dcent_slot=//' || true)",
        timeout=30.0,
    )
    if not probe or "---DCENT_SLOT---" not in probe:
        raise Aml7MtdError("failed to probe live /proc/mtd and active slot on target")
    mtd_text, slot_text = probe.split("---DCENT_SLOT---", 1)
    require_seven_mtd_layout(mtd_text)
    target_slot = select_inactive_slot(slot_text.strip())
    validate_copy_directory_for_slot(copy_dir, target_slot)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "layout": "7mtd",
            "board_target": board_target,
            "target_slot": target_slot,
            "bundle_files": sorted(expected_digests),
            "raw_mtd0_to_mtd5_writes": 0,
        }

    remote_stage = f"/tmp/dcent-7mtd-stage-{uuid4().hex}"
    mk_out = await ssh_command(
        miner.ip, user, password, f"mkdir -m 0700 -p {shlex.quote(remote_stage)} && echo MKOK", timeout=20.0
    )
    if not _command_completed(mk_out, "MKOK"):
        raise Aml7MtdError("failed to create temporary upload staging directory on target")

    for name in sorted(expected_digests):
        ok = await ssh_upload(
            miner.ip, user, password, bundle_dir / name, f"{remote_stage}/{name}", timeout=300.0
        )
        if not ok:
            await ssh_command(miner.ip, user, password, f"rm -rf {shlex.quote(remote_stage)}", timeout=20.0)
            raise Aml7MtdError(f"failed to upload 7-MTD bundle file: {name}")

    cmd = build_7mtd_stage_shell_command(
        remote_stage_dir=remote_stage,
        target_slot=target_slot,
        board_target=board_target,
        version=version,
        manifest_sha256=manifest_sha256,
        expected_digests=expected_digests,
    )
    result = await ssh_command(miner.ip, user, password, cmd, timeout=300.0)
    if not _command_completed(result, AML_7MTD_STAGE_OK_SENTINEL):
        log.error(f"{miner.ip}: 7-MTD UBIFS staging failed (sentinel absent)")
        raise Aml7MtdError("7-MTD UBIFS staging did not confirm completion sentinel")

    receipt = {
        "schema_version": 1,
        "kind": "amlogic_7mtd_stage_receipt",
        "layout": "7mtd",
        "install_mode": AML_7MTD_INSTALL_MODE,
        "board_target": board_target,
        "version": version,
        "target_slot": f"slot-{target_slot}",
        "dcent_boot_pending": "1",
        "raw_mtd0_to_mtd5_writes": 0,
        "staged_at": datetime.now(timezone.utc).isoformat(),
        "files": {name: {"bytes": sz, "sha256": sha} for name, (sz, sha) in sorted(expected_digests.items())},
    }
    receipt_path = Path(artifact_dir) / "amlogic_7mtd_stage_receipt.json"
    receipt_path.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {**receipt, "receipt_path": str(receipt_path)}


async def revert_7mtd_nvdata_to_stock(
    miner: Miner,
    *,
    user: str,
    password: str,
    artifact_dir: Path | None = None,
    clean_slots: bool = True,
) -> dict[str, object]:
    """Deterministically revert a 7-MTD unit to stock (`bootcmd = dcent_stock_bootcmd`)."""
    cmd = build_7mtd_revert_shell_command(clean_slots=clean_slots)
    result = await ssh_command(miner.ip, user, password, cmd, timeout=60.0)
    if not _command_completed(result, AML_7MTD_REVERT_OK_SENTINEL):
        raise Aml7MtdError("7-MTD stock revert failed (sentinel absent)")
    receipt: dict[str, object] = {
        "schema_version": 1,
        "kind": "amlogic_7mtd_revert_receipt",
        "layout": "7mtd",
        "reverted_to_stock": True,
        "slots_cleaned": bool(clean_slots),
        "raw_mtd0_to_mtd5_writes": 0,
        "reverted_at": datetime.now(timezone.utc).isoformat(),
    }
    if artifact_dir is not None:
        rpath = Path(artifact_dir) / "amlogic_7mtd_revert_receipt.json"
        rpath.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        receipt["receipt_path"] = str(rpath)
    return receipt
