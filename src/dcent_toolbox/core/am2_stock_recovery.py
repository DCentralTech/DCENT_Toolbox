# SPDX-License-Identifier: GPL-3.0-only
"""Exact stock8 backup validation and a bounded original-kernel recovery asset.

These functions inspect retained files; they do not capture a device, contact
one, or authorize a write. The transaction must bind the live unit separately.
The eight-part source never passes through the ten-part dual-UBI validator.
"""
from __future__ import annotations

import gzip
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import zlib

from dcent_toolbox.core.am2_xil_first_install import (
    SOURCE_STOCK_8PART, canonical_first_install_target,
)

BACKUP_SCHEMA = "dcent-toolbox.am2-stock8-full-nand.v1"
BACKUP_MANIFEST = "am2_stock8_full_nand.json"
RECOVERY_SCHEMA = "dcentos.am2-stock8-kernel-recovery.v1"
MAGIC = b"DCAM2BK1"
MIB = 1048576
PARTITIONS = (
    ("BOOT.bin-dts-marker-kernel", 40*MIB), ("ramfs", 32*MIB),
    ("configs", 8*MIB), ("sig", 2*MIB), ("reserve1", 14*MIB),
    ("upgrade-ramfs", 16*MIB), ("upgrade-file", 56*MIB), ("reserve2", 88*MIB),
)
PROC_MTD = ("dev:    size   erasesize  name\n" + "".join(
    f'mtd{i}: {size:08x} 00020000 "{name}"\n'
    for i, (name, size) in enumerate(PARTITIONS)
)).encode("ascii")
PROC_MTD_SHA256 = "7aca7b8ac3114fd261b219c9b454025bd2e28fc786280f4eb146f27550facb93"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _file_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(MIB), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _identity(target: str, mac: str) -> str:
    target = canonical_first_install_target(target)
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        raise ValueError("exact nonzero lowercase stock MAC required")
    return target


def derive_stock8_hwid(serial_raw: bytes, mac: str) -> str:
    """Reproduce the held installer UUID derivation; this never selects a model."""
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        raise ValueError("exact nonzero lowercase stock MAC required")
    if not 0 < len(serial_raw) <= 4096:
        raise ValueError("stock serial is missing or exceeds its bound")
    serial = serial_raw.replace(b"\r", b"").replace(b"\n", b"").replace(b" ", b"")
    if not serial or not re.fullmatch(rb"[A-Za-z0-9_.:-]{1,256}", serial):
        raise ValueError("stock serial is not a bounded plain identifier")
    source = b"bitmain-serial-" + serial + b"-mac-" + mac.encode("ascii")
    # MD5 is the donor's stable UUID construction, not an authenticity check.
    digest = hashlib.md5(source, usedforsecurity=False).digest()[:12]
    return base64.b64encode(digest).decode("ascii").replace("+", "a").replace("/", "b")


def validated_stock8_hwid(directory: Path, target: str, mac: str) -> str:
    """Derive identity only from the checksum-bound original serial sidecar."""
    validate_stock8_backup(directory, target, mac)
    encoded = (directory / BACKUP_MANIFEST).read_bytes()
    data = json.loads(encoded, object_pairs_hook=_unique)
    identity = data.get("stock_identity")
    if not isinstance(identity, dict) or set(identity) != {"serial_path", "serial_sha256", "hwid"}:
        raise ValueError("stock8 backup needs its captured serial sidecar to derive HWID")
    path = directory / "stock/config-sn"
    if (identity["serial_path"] != "stock/config-sn" or (directory / "stock").is_symlink()
            or path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= 4096):
        raise ValueError("stock8 serial sidecar is missing or invalid")
    raw = path.read_bytes()
    hwid = derive_stock8_hwid(raw, mac)
    if _sha(raw) != identity["serial_sha256"] or hwid != identity["hwid"]:
        raise ValueError("stock8 serial sidecar identity changed")
    if (directory / BACKUP_MANIFEST).read_bytes() != encoded:
        raise ValueError("stock8 manifest changed during identity verification")
    return hwid


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate stock recovery field")
        result[key] = value
    return result


def validate_stock8_backup(directory: Path, target: str, mac: str) -> str:
    """Hash every exact-sized stock partition and validate its identity binding."""
    target = _identity(target, mac)
    manifest = directory / BACKUP_MANIFEST
    if manifest.is_symlink() or not manifest.is_file() or manifest.stat().st_size > MIB:
        raise ValueError("stock8 backup manifest missing or invalid")
    encoded = manifest.read_bytes()
    data = json.loads(encoded, object_pairs_hook=_unique)
    if (not isinstance(data, dict) or data.get("schema") != BACKUP_SCHEMA or data.get("source_layout") != SOURCE_STOCK_8PART
            or data.get("mac") != mac or data.get("board_target") != target
            or data.get("proc_mtd_sha256") != PROC_MTD_SHA256):
        raise ValueError("stock8 backup does not bind exact unit/layout")
    if _sha(PROC_MTD) != PROC_MTD_SHA256:
        raise ValueError("stock map differs from the held source")
    rows = data.get("partitions")
    if not isinstance(rows, list) or len(rows) != 8:
        raise ValueError("stock8 backup requires all eight partitions")
    full = directory / "full_nand"
    if full.is_symlink() or not full.is_dir():
        raise ValueError("stock8 full NAND directory invalid")
    for index, ((name, size), row) in enumerate(zip(PARTITIONS, rows)):
        filename = f"mtd{index}.bin"
        if not isinstance(row, dict) or (
            row.get("dev"), row.get("name"), row.get("size_bytes"), row.get("erasesize"), row.get("path")
        ) != (f"/dev/mtd{index}", name, size, 131072, "full_nand/" + filename):
            raise ValueError("stock8 backup partition geometry/order differs")
        path = full / filename
        if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
            raise ValueError("stock8 partition file missing or wrong size")
        if _file_sha(path) != row.get("sha256"):
            raise ValueError("stock8 partition SHA256 differs")
    if manifest.read_bytes() != encoded:
        raise ValueError("stock8 backup manifest changed during verification")
    return _sha(encoded)


def build_stock_kernel_recovery(directory: Path, target: str, mac: str,
                                destination: Path) -> dict:
    """Prepare the exact stock kernel in the 13 MiB persistent backup window."""
    target = _identity(target, mac)
    backup_sha = validate_stock8_backup(directory, target, mac)
    encoded = (directory / BACKUP_MANIFEST).read_bytes()
    if _sha(encoded) != backup_sha:
        raise ValueError("stock backup manifest changed before kernel extraction")
    snapshot = (directory / "full_nand/mtd0.bin").read_bytes()
    expected = json.loads(encoded)["partitions"][0]["sha256"]
    if len(snapshot) != 40*MIB or _sha(snapshot) != expected:
        raise ValueError("stock boot partition changed before kernel extraction")
    kernel = snapshot[32*MIB:40*MIB]
    if len(kernel) != 8*MIB:
        raise ValueError("stock kernel backup is truncated")
    compressed = gzip.compress(kernel, mtime=0)
    metadata = {
        "schema": RECOVERY_SCHEMA, "source_layout": SOURCE_STOCK_8PART,
        "board_target": target, "mac": mac, "backup_manifest_sha256": backup_sha,
        "kernel_sha256": _sha(kernel), "kernel_bytes": len(kernel),
        "compressed_sha256": _sha(compressed), "compressed_bytes": len(compressed),
        "stock_device": "/dev/mtd0", "stock_offset": 32*MIB,
        "recovery_device": "/dev/mtd6", "recovery_offset": 7*MIB,
    }
    header = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(header) > 4096 or len(compressed) > 12*MIB:
        raise ValueError("kernel recovery asset exceeds fixed window")
    payload = (MAGIC + struct.pack(">I", len(header)) + header).ljust(MIB, b"\xff") + compressed
    # Exclusive output preserves any prior recovery asset on a resumed build.
    with destination.open("xb") as file:
        file.write(payload)
        file.flush()
        os.fsync(file.fileno())
    return {"path": str(destination), "sha256": _sha(payload), "bytes": len(payload),
            "metadata": metadata}


def decode_stock_kernel_recovery(raw: bytes, target: str, mac: str) -> bytes:
    """Validate a retained/readback container before restoring its kernel bytes."""
    target = _identity(target, mac)
    if not MIB < len(raw) <= 13*MIB or raw[:8] != MAGIC:
        raise ValueError("stock kernel recovery container invalid")
    length = struct.unpack_from(">I", raw, 8)[0]
    if not 0 < length <= 4096 or any(value != 255 for value in raw[12+length:MIB]):
        raise ValueError("stock kernel recovery header/padding invalid")
    metadata = json.loads(raw[12:12+length], object_pairs_hook=_unique)
    if (not isinstance(metadata, dict) or metadata.get("schema") != RECOVERY_SCHEMA or metadata.get("source_layout") != SOURCE_STOCK_8PART
            or metadata.get("board_target") != target or metadata.get("mac") != mac
            or metadata.get("kernel_bytes") != 8*MIB
            or metadata.get("stock_device") != "/dev/mtd0" or metadata.get("stock_offset") != 32*MIB
            or metadata.get("recovery_device") != "/dev/mtd6" or metadata.get("recovery_offset") != 7*MIB):
        raise ValueError("stock recovery unit or exact restore window differs")
    count = metadata.get("compressed_bytes")
    if type(count) is not int or not 0 < count <= 12*MIB or MIB+count > len(raw):
        raise ValueError("stock recovery compressed extent invalid")
    if any(value != 255 for value in raw[MIB+count:]):
        raise ValueError("stock recovery trailing data differs")
    compressed = raw[MIB:MIB+count]
    if _sha(compressed) != metadata.get("compressed_sha256"):
        raise ValueError("stock recovery compressed SHA256 differs")
    decoder = zlib.decompressobj(31)
    try:
        kernel = decoder.decompress(compressed, 8*MIB+1)
    except zlib.error as error:
        raise ValueError("stock kernel compression invalid") from error
    if (len(kernel) != 8*MIB or not decoder.eof or decoder.unused_data
            or decoder.unconsumed_tail or _sha(kernel) != metadata.get("kernel_sha256")):
        raise ValueError("stock kernel expansion/length/SHA256 differs")
    return kernel
