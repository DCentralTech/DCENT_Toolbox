# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Firmware unpacker — extract and analyze Bitmain firmware packages.

Parses Bitmain firmware files (.tar.gz, BMU format) and extracts their
contents for analysis. No miner connection needed — works on files.

Capabilities:
  - Extract tar.gz firmware packages (official Bitmain updates)
  - Parse runme.sh for flash commands and partition layout
  - Extract embedded filesystem images (cpio, squashfs, ubifs)
  - Detect UPX-packed ELF binaries and decompress them
  - List and hash all files for forensic comparison
  - Identify firmware type, model, and version from metadata

Use cases:
  - Analyze Bitmain firmware before flashing
  - Compare firmware versions for changes
  - Extract CGMiner/BMMiner binaries for reverse engineering
  - Find hardcoded credentials, keys, or backdoors
  - Understand update mechanisms and partition layouts

D-Central Technologies, 2026
"""

from __future__ import annotations

import hashlib
import io
import logging
import struct
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

log = logging.getLogger(__name__)


def _is_safe_member(member: tarfile.TarInfo, output_dir: Path) -> bool:
    """Reject tar members that would escape ``output_dir``.

    Untrusted firmware tarballs (the threat model of ``dcent unpack
    extract``) can carry ``../../../`` members, absolute paths, or
    symlink/hardlink members that write outside the extraction root.
    Python <3.12 defaults ``tarfile`` extraction to the unsafe
    ``fully_trusted`` filter, so this guard is the pre-3.12-safe
    equivalent of ``filter='data'``:

    - reject absolute member names
    - reject symlink / hardlink / device members
    - reject any member whose resolved path is not contained in
      ``output_dir``
    """
    name = member.name
    # Absolute path (POSIX or drive-letter) — never trust.
    if name.startswith(("/", "\\")) or Path(name).is_absolute():
        return False
    # Only allow regular files + directories; no links/devices/fifos.
    if not (member.isfile() or member.isdir()):
        return False
    base = output_dir.resolve()
    target = (base / name).resolve()
    try:
        target.relative_to(base)
    except ValueError:
        return False
    return True


@dataclass
class FirmwareFile:
    """A single file within a firmware package."""
    path: str
    size: int
    mode: int
    sha256: str
    file_type: str = ""     # "script", "elf", "gzip", "cpio", "unknown"
    is_executable: bool = False
    is_upx_packed: bool = False
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "size": self.size,
            "mode": oct(self.mode),
            "sha256": self.sha256,
            "type": self.file_type,
            "executable": self.is_executable,
            "upx_packed": self.is_upx_packed,
            "description": self.description,
        }


@dataclass
class FirmwareAnalysis:
    """Complete analysis of a firmware package."""
    filename: str
    total_size: int = 0
    file_count: int = 0
    firmware_type: str = ""     # "stock", "braiinsos", "vnish", "dcentos"
    model: str = ""             # "S9", "S19", etc.
    version: str = ""
    has_signature: bool = False
    has_runme: bool = False
    has_ubi_info: bool = False
    partition_layout: list[str] = field(default_factory=list)
    files: list[FirmwareFile] = field(default_factory=list)
    scripts: dict[str, str] = field(default_factory=dict)  # filename -> content
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "total_size": self.total_size,
            "file_count": self.file_count,
            "firmware_type": self.firmware_type,
            "model": self.model,
            "version": self.version,
            "has_signature": self.has_signature,
            "has_runme": self.has_runme,
            "has_ubi_info": self.has_ubi_info,
            "partition_layout": self.partition_layout,
            "files": [f.to_dict() for f in self.files],
            "warnings": self.warnings,
        }


# ---------------------------------------------------------------------------
# File type detection
# ---------------------------------------------------------------------------

# Magic bytes for common file types
MAGIC_SIGNATURES = {
    b"\x7fELF": "elf",
    b"\x1f\x8b": "gzip",
    b"070701": "cpio_newc",
    b"070707": "cpio_odc",
    b"\x31\x18\x00\x00": "ubifs",
    b"UBI#": "ubi",  # 0x55424923 — also the UBI erase-counter header magic
    b"hsqs": "squashfs_le",
    b"sqsh": "squashfs_be",
    b"#!/": "script",
    b"#!": "script",
    b"\xd0\x0d\xfe\xed": "dtb",     # Flattened device tree
    b"\x27\x05\x19\x56": "uimage",  # U-Boot image
}

UPX_MAGIC = b"UPX!"


def detect_file_type(data: bytes) -> str:
    """Detect file type from magic bytes."""
    if not data:
        return "empty"

    for magic, ftype in MAGIC_SIGNATURES.items():
        if data[:len(magic)] == magic:
            return ftype

    # Check for ASCII text
    try:
        sample = data[:512]
        sample.decode("ascii")
        return "text"
    except (UnicodeDecodeError, ValueError):
        pass

    return "binary"


def is_upx_packed(data: bytes) -> bool:
    """Check if an ELF binary is UPX-packed."""
    return UPX_MAGIC in data[:4096]


# ---------------------------------------------------------------------------
# Firmware Analysis
# ---------------------------------------------------------------------------

def analyze_firmware(
    filepath: str | Path,
    extract_scripts: bool = True,
) -> FirmwareAnalysis:
    """Analyze a firmware file (.tar.gz or raw binary).

    Args:
        filepath: Path to firmware file
        extract_scripts: If True, extract and store script contents

    Returns:
        FirmwareAnalysis with full file listing and metadata
    """
    filepath = Path(filepath)
    analysis = FirmwareAnalysis(
        filename=filepath.name,
        total_size=filepath.stat().st_size,
    )

    # Try as tar.gz first
    try:
        with tarfile.open(str(filepath), "r:*") as tar:
            _analyze_tar(tar, analysis, extract_scripts)
    except (tarfile.TarError, EOFError):
        # Not a tar — analyze as raw binary
        data = filepath.read_bytes()
        _analyze_binary(data, filepath.name, analysis)

    # Post-analysis: detect firmware type and model
    _detect_firmware_type(analysis)
    _detect_model(analysis)

    return analysis


def analyze_firmware_bytes(
    data: bytes,
    filename: str = "firmware.tar.gz",
    extract_scripts: bool = True,
) -> FirmwareAnalysis:
    """Analyze firmware from bytes (in-memory)."""
    analysis = FirmwareAnalysis(
        filename=filename,
        total_size=len(data),
    )

    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            _analyze_tar(tar, analysis, extract_scripts)
    except (tarfile.TarError, EOFError):
        _analyze_binary(data, filename, analysis)

    _detect_firmware_type(analysis)
    _detect_model(analysis)

    return analysis


def _analyze_tar(
    tar: tarfile.TarFile,
    analysis: FirmwareAnalysis,
    extract_scripts: bool,
) -> None:
    """Analyze contents of a tar archive."""
    for member in tar.getmembers():
        if not member.isfile():
            continue

        analysis.file_count += 1

        # Extract file data
        f = tar.extractfile(member)
        if f is None:
            continue

        data = f.read()
        sha256 = hashlib.sha256(data).hexdigest()
        ftype = detect_file_type(data)
        upx = ftype == "elf" and is_upx_packed(data)

        fw_file = FirmwareFile(
            path=member.name,
            size=member.size,
            mode=member.mode,
            sha256=sha256,
            file_type=ftype,
            is_executable=bool(member.mode & 0o100),
            is_upx_packed=upx,
        )

        # Add descriptions for known files
        name_lower = member.name.lower()
        if "runme" in name_lower:
            fw_file.description = "Firmware installation script"
            analysis.has_runme = True
        elif "ubi_info" in name_lower:
            fw_file.description = "UBI partition metadata"
            analysis.has_ubi_info = True
        elif "upgrade" in name_lower and name_lower.endswith(".cgi"):
            fw_file.description = "Web upgrade CGI script"
        elif name_lower.endswith((".bin", ".img")):
            fw_file.description = f"Binary image ({ftype})"
        elif "signature" in name_lower or name_lower.endswith(".sig"):
            fw_file.description = "RSA signature file"
            analysis.has_signature = True

        if upx:
            fw_file.description += " [UPX PACKED]"
            analysis.warnings.append(f"UPX-packed binary: {member.name}")

        analysis.files.append(fw_file)

        # Extract script contents
        if extract_scripts and ftype == "script":
            try:
                content = data.decode("utf-8", errors="replace")
                analysis.scripts[member.name] = content
                _parse_script_metadata(content, analysis)
            except Exception:
                pass

    # Parse ubi_info if present
    if analysis.has_ubi_info:
        for f in analysis.files:
            if "ubi_info" in f.path:
                member = tar.getmember(f.path)
                ef = tar.extractfile(member)
                if ef:
                    ubi_data = ef.read().decode("utf-8", errors="replace")
                    analysis.partition_layout.append(f"ubi_info: {ubi_data.strip()}")


def _analyze_binary(
    data: bytes,
    filename: str,
    analysis: FirmwareAnalysis,
) -> None:
    """Analyze a raw binary file."""
    ftype = detect_file_type(data)
    sha256 = hashlib.sha256(data).hexdigest()
    upx = ftype == "elf" and is_upx_packed(data)

    analysis.file_count = 1
    analysis.files.append(FirmwareFile(
        path=filename,
        size=len(data),
        mode=0o644,
        sha256=sha256,
        file_type=ftype,
        is_upx_packed=upx,
        description=f"Raw {ftype} binary" + (" [UPX PACKED]" if upx else ""),
    ))

    if upx:
        analysis.warnings.append(f"UPX-packed binary detected: {filename}")

    # Check for embedded filesystems
    _scan_for_embedded(data, analysis)


def _scan_for_embedded(data: bytes, analysis: FirmwareAnalysis) -> None:
    """Scan binary data for embedded filesystem signatures."""
    signatures = {
        b"hsqs": "SquashFS filesystem",
        b"\x31\x18\x00\x00": "UBIFS superblock",
        b"UBI#": "UBI erase counter",
        b"\x27\x05\x19\x56": "U-Boot uImage",
        b"\xd0\x0d\xfe\xed": "Flattened Device Tree",
    }

    for magic, desc in signatures.items():
        offset = 0
        while True:
            idx = data.find(magic, offset)
            if idx == -1:
                break
            analysis.warnings.append(f"Embedded {desc} found at offset 0x{idx:X}")
            offset = idx + len(magic)


def _parse_script_metadata(content: str, analysis: FirmwareAnalysis) -> None:
    """Extract metadata from shell scripts (runme.sh, etc.)."""
    for line in content.split("\n"):
        stripped = line.strip()
        # Look for flash commands
        if "flash_erase" in stripped or "nandwrite" in stripped:
            analysis.partition_layout.append(f"flash: {stripped}")
        elif "ubiformat" in stripped or "ubimkvol" in stripped:
            analysis.partition_layout.append(f"ubi: {stripped}")
        elif "dd if=" in stripped or "dd of=" in stripped:
            analysis.partition_layout.append(f"dd: {stripped}")


def _detect_firmware_type(analysis: FirmwareAnalysis) -> None:
    """Detect firmware type from file contents."""
    all_paths = " ".join(f.path.lower() for f in analysis.files)
    script_content = " ".join(analysis.scripts.values()).lower()

    if "braiins" in all_paths or "bosminer" in all_paths:
        analysis.firmware_type = "braiinsos"
    elif "vnish" in all_paths or "dashd" in all_paths:
        analysis.firmware_type = "vnish"
    elif "dcent" in all_paths or "dcentos" in all_paths:
        analysis.firmware_type = "dcentos"
    elif "bmminer" in script_content or "antminer" in script_content:
        analysis.firmware_type = "stock_bitmain"
    else:
        analysis.firmware_type = "unknown"


def _detect_model(analysis: FirmwareAnalysis) -> None:
    """Detect miner model from firmware contents."""
    all_text = " ".join(f.path for f in analysis.files)
    all_text += " " + " ".join(analysis.scripts.values())

    model_patterns = [
        ("S21", ["s21", "S21"]),
        ("S19k Pro", ["s19k", "S19k", "s19kpro"]),
        ("S19j Pro", ["s19j", "S19j"]),
        ("S19 XP", ["s19xp", "S19XP", "s19 xp"]),
        ("S19 Pro", ["s19pro", "S19Pro", "s19 pro"]),
        ("S19", ["s19", "S19"]),
        ("S17 Pro", ["s17pro", "S17Pro"]),
        ("S17", ["s17", "S17"]),
        ("S9i", ["s9i", "S9i"]),
        ("S9", ["s9", "S9"]),
        ("T17", ["t17", "T17"]),
        ("L7", ["l7", "L7"]),
        ("L3+", ["l3+", "L3+"]),
    ]

    for model, patterns in model_patterns:
        for pattern in patterns:
            if pattern in all_text:
                analysis.model = model
                return


def extract_firmware(
    filepath: str | Path,
    output_dir: str | Path,
    filter_types: list[str] | None = None,
) -> list[str]:
    """Extract firmware files to a directory.

    Args:
        filepath: Path to firmware package
        output_dir: Directory to extract into
        filter_types: Only extract files of these types (e.g., ["elf", "script"])

    Returns:
        List of extracted file paths
    """
    filepath = Path(filepath)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    extracted = []

    try:
        with tarfile.open(str(filepath), "r:*") as tar:
            for member in tar.getmembers():
                if not member.isfile():
                    continue

                if filter_types:
                    f = tar.extractfile(member)
                    if f:
                        data = f.read()
                        ftype = detect_file_type(data)
                        if ftype not in filter_types:
                            continue
                        # Write manually to control output path
                        out_path = output_dir / Path(member.name).name
                        out_path.write_bytes(data)
                        extracted.append(str(out_path))
                        continue

                # Extract with directory structure. Untrusted-firmware
                # path-traversal hardening (M2): an explicit member-path
                # sanitiser (safe on Python 3.9-3.11 where tarfile
                # defaults to the unsafe `fully_trusted` filter) PLUS
                # `filter='data'` on 3.12+ for defence in depth.
                if not _is_safe_member(member, output_dir):
                    continue
                if sys.version_info >= (3, 12):
                    tar.extract(member, str(output_dir), filter="data")
                else:
                    tar.extract(member, str(output_dir))
                extracted.append(str(output_dir / member.name))
    except (tarfile.TarError, EOFError) as e:
        log.warning("extract_firmware: truncated or corrupt archive %s — %s (extracted %d file(s) before error)", filepath, e, len(extracted))

    return extracted
