# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""USB serial flashing transport — wraps espflash (preferred) or esptool (fallback)."""

from __future__ import annotations

import asyncio
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Callable


def list_esp_devices() -> list[dict]:
    """List connected ESP32 USB serial devices.

    Uses pyserial's port enumeration, filtering by known ESP32 VID/PIDs.
    On macOS, filters to /dev/cu.* ports only (not /dev/tty.* duplicates).

    Returns:
        List of dicts with keys: port, description, vid, pid, serial.
    """
    try:
        import serial.tools.list_ports  # type: ignore
    except ImportError:
        return []

    import platform

    # Known ESP32 USB VID/PID pairs
    esp_vids_pids = {
        (0x303A, 0x1001),  # Espressif USB JTAG/serial debug unit
        (0x303A, 0x0002),  # Espressif ESP32-S2/S3 USB-OTG
        (0x1A86, 0x7523),  # CH340 (common on dev boards)
        (0x1A86, 0x55D4),  # CH9102 (newer dev boards)
        (0x10C4, 0xEA60),  # CP2102 (common on ESP32 boards)
        (0x0403, 0x6001),  # FTDI FT232R
        (0x0403, 0x6015),  # FTDI FT231X
    }

    is_macos = platform.system() == "Darwin"

    devices = []
    for port_info in serial.tools.list_ports.comports():
        vid = port_info.vid
        pid = port_info.pid
        if vid is not None and pid is not None:
            if (vid, pid) in esp_vids_pids:
                # On macOS, each USB serial shows as both /dev/tty.* and /dev/cu.*
                # Skip /dev/tty.* to avoid duplicates — cu.* is correct for flashing
                if is_macos and port_info.device.startswith("/dev/tty."):
                    continue
                devices.append({
                    "port": port_info.device,
                    "description": port_info.description or "",
                    "vid": f"0x{vid:04X}",
                    "pid": f"0x{pid:04X}",
                    "serial": port_info.serial_number or "",
                })

    return devices


def detect_firmware_type(firmware_path: str) -> str:
    """Detect whether a firmware file is an ELF binary or ESP32 app image (.bin).

    Returns:
        'elf' — ELF binary (from cargo build, needs espflash)
        'bin' — ESP32 app image (from espflash save-image or esptool)
        'unknown' — unrecognized format
    """
    try:
        with open(firmware_path, "rb") as f:
            magic = f.read(4)
    except OSError:
        return "unknown"

    if magic[:4] == b"\x7fELF":
        return "elf"
    if len(magic) >= 1 and magic[0] == 0xE9:
        return "bin"
    return "unknown"


def _has_espflash() -> bool:
    """Check if espflash CLI is available on PATH."""
    return shutil.which("espflash") is not None


async def usb_flash(
    port: str,
    firmware_path: str,
    baud: int = 460800,
    erase_first: bool = False,
    partition_table: str | None = None,
    on_progress: Callable[[int, str], None] | None = None,
    expected_digest: str | None = None,
    accept_ds4432u_risk: tuple[str, ...] = (),
    accept_unsigned_esp_lab_only: bool = False,
    accept_elf_dev: bool = False,
) -> tuple[bool, str]:
    """Flash firmware to an ESP32 device via USB serial.

    Automatically selects the best tool:
    - ELF files: requires espflash (handles ELF→bin conversion + partition table)
    - .bin files: prefers espflash, falls back to esptool

    Args:
        port: Serial port (e.g., 'COM3', '/dev/ttyUSB0').
        firmware_path: Path to the firmware file (.elf or .bin).
        baud: Flash baud rate (default 460800).
        erase_first: If True, erase entire flash before writing.
        partition_table: Optional path to partitions.csv (for espflash).
        on_progress: Optional callback(percent, message).

    Returns:
        (success, message) tuple. ``success`` means the local write tool exited
        cleanly; it does not prove boot, rollback commitment, or mining health.
    """
    from hashlib import sha256
    from tempfile import TemporaryDirectory
    from dcent_toolbox.core.esp_rail_risk import electrical_warning
    from dcent_toolbox.core.firmware_validator import validate_dcentaxe_esp_flash
    import logging

    original = Path(firmware_path)
    try:
        data = original.read_bytes()
    except OSError as exc:
        return False, f"Unable to read USB payload: {exc}"
    digest = sha256(data).hexdigest()
    if expected_digest is not None and digest != expected_digest:
        return False, "USB payload changed after validation"
    if data.startswith(b"\x7fELF"):
        if not accept_elf_dev:
            return False, "Unverified ESP ELF requires --accept-elf-dev"
        gate = None
    else:
        gate = validate_dcentaxe_esp_flash(original, required_payload_name="factory",
                                           accept_unsigned_esp_lab_only=accept_unsigned_esp_lab_only)
        if not gate.ok:
            return False, gate.detail
        if gate.manifest_verified and gate.manifest.factory_payload["sha256"] != digest:
            return False, "Factory payload changed while validating"
    warning = electrical_warning(gate, "factory", port, accepted=accept_ds4432u_risk,
                                 payload_digest=digest)
    if warning:
        logging.getLogger(__name__).warning("%s", warning.detail())
        if warning.pending:
            return False, warning.detail()
    # The native flasher reopens its path, possibly after first erasing flash.
    with TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / original.name
        snapshot.write_bytes(data)
        return await _write_usb_image(port, str(snapshot), baud, erase_first, partition_table, on_progress,
                                      factory_verified=bool(gate and gate.manifest_verified))


async def _write_usb_image(port, firmware_path, baud, erase_first, partition_table, on_progress, *, factory_verified=False):
    fw_type = detect_firmware_type(firmware_path)
    has_espflash = _has_espflash()

    if fw_type == "elf":
        if not has_espflash:
            return False, (
                "Firmware is an ELF binary (from cargo build). "
                "Install espflash to flash ELF files: cargo install espflash\n"
                "Or convert to .bin first: espflash save-image --chip esp32s3 firmware.elf firmware.bin"
            )
        return await _flash_espflash(port, firmware_path, baud, erase_first, partition_table, on_progress, factory_verified=factory_verified)

    if fw_type == "bin":
        # Validate .bin
        from dcent_toolbox.core.firmware_validator import validate_esp32_binary
        valid, msg = validate_esp32_binary(firmware_path)
        if not valid:
            return False, f"Validation failed: {msg}"
        if on_progress:
            on_progress(5, f"Validated: {msg}")

        if has_espflash:
            return await _flash_espflash(port, firmware_path, baud, erase_first, partition_table, on_progress, factory_verified=factory_verified)
        else:
            return await _flash_esptool(port, firmware_path, baud, erase_first, on_progress, factory_verified=factory_verified)

    # Unknown format — try espflash first (it handles many formats)
    if has_espflash:
        return await _flash_espflash(port, firmware_path, baud, erase_first, partition_table, on_progress, factory_verified=factory_verified)
    return False, "Unrecognized firmware format. Install espflash for broader format support."


async def _flash_espflash(
    port: str,
    firmware_path: str,
    baud: int,
    erase_first: bool,
    partition_table: str | None,
    on_progress: Callable[[int, str], None] | None,
    *, factory_verified: bool = False,
) -> tuple[bool, str]:
    """Flash using espflash CLI (handles ELF, .bin, partition tables)."""
    if on_progress:
        on_progress(5, "Using espflash...")

    if erase_first:
        if on_progress:
            on_progress(10, "Erasing flash...")
        erase_cmd = ["espflash", "erase-flash", "--port", port]
        proc = await asyncio.create_subprocess_exec(
            *erase_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        stdout, _ = await proc.communicate()
        if proc.returncode != 0:
            return False, f"Erase failed: {stdout.decode(errors='replace')[-500:]}"
        if on_progress:
            on_progress(25, "Flash erased")

    fw_type = detect_firmware_type(firmware_path)
    if fw_type == "bin":
        file_size = Path(firmware_path).stat().st_size
        offset, offset_reason = ("0x0", "verified factory flash map") if factory_verified else _resolve_esptool_flash_offset(firmware_path, file_size)
        if offset is None:
            return False, offset_reason
        cmd = [
            "espflash", "write-bin",
            "--port", port,
            "--baud", str(baud),
            offset,
            firmware_path,
        ]
        flash_message = f"Flashing firmware at {offset} ({offset_reason})..."
    else:
        cmd = [
            "espflash", "flash",
            "--port", port,
            "--baud", str(baud),
        ]
        if partition_table:
            cmd.extend(["--partition-table", partition_table])
        cmd.append(firmware_path)
        flash_message = "Flashing firmware..."

    if on_progress:
        on_progress(15 if not erase_first else 30, flash_message)

    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )

    output_lines = []
    # espflash progress: "[00:00:01] [=====>          ] 123/456"
    progress_re = re.compile(r"\[=*>?\s*\]\s*(\d+)/(\d+)")

    while True:
        line = await proc.stdout.readline()  # type: ignore
        if not line:
            break
        decoded = line.decode(errors="replace").strip()
        output_lines.append(decoded)

        match = progress_re.search(decoded)
        if match and on_progress:
            current = int(match.group(1))
            total = int(match.group(2))
            if total > 0:
                pct = int(current * 100 / total)
                base = 30 if erase_first else 15
                scaled = base + int(pct * (95 - base) / 100)
                on_progress(scaled, f"Writing: {pct}%")

    await proc.wait()

    if proc.returncode == 0:
        if on_progress:
            on_progress(100, "Firmware image written; boot verification pending")
        return True, "Firmware image written via espflash; boot, rollback, and mining proof pending"
    else:
        tail = "\n".join(output_lines[-10:])
        return False, f"espflash failed (exit {proc.returncode}):\n{tail}"


async def _flash_esptool(
    port: str,
    firmware_path: str,
    baud: int,
    erase_first: bool,
    on_progress: Callable[[int, str], None] | None,
    *, factory_verified: bool = False,
) -> tuple[bool, str]:
    """Flash .bin firmware using esptool (fallback when espflash unavailable)."""
    if on_progress:
        on_progress(5, "Using esptool...")

    cmd = [
        sys.executable, "-m", "esptool",
        "--chip", "esp32s3",
        "--port", port,
        "--baud", str(baud),
    ]

    if erase_first:
        erase_cmd = cmd + ["erase_flash"]
        if on_progress:
            on_progress(10, "Erasing flash...")

        proc = await asyncio.create_subprocess_exec(
            *erase_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        stdout, _ = await proc.communicate()
        if proc.returncode != 0:
            return False, f"Erase failed (exit {proc.returncode}): {stdout.decode(errors='replace')[-500:]}"

        if on_progress:
            on_progress(30, "Flash erased, writing firmware...")

    # Detect the correct flash offset. DCENT_axe factory images are generated
    # by esptool merge_bin, but are not necessarily padded to the flash-chip
    # size, so the companion manifest is the authority when present.
    file_size = Path(firmware_path).stat().st_size
    offset, offset_reason = ("0x0", "verified factory flash map") if factory_verified else _resolve_esptool_flash_offset(firmware_path, file_size)
    if offset is None:
        return False, offset_reason
    write_cmd = cmd + ["write_flash", offset, firmware_path]

    if on_progress:
        on_progress(
            15 if not erase_first else 35,
            f"Flashing firmware at {offset} ({offset_reason})...",
        )

    proc = await asyncio.create_subprocess_exec(
        *write_cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )

    output_lines = []
    progress_re = re.compile(r"Writing at 0x[\da-fA-F]+\.\.\. \((\d+) %\)")

    while True:
        line = await proc.stdout.readline()  # type: ignore
        if not line:
            break
        decoded = line.decode(errors="replace").strip()
        output_lines.append(decoded)

        match = progress_re.search(decoded)
        if match and on_progress:
            pct = int(match.group(1))
            base = 35 if erase_first else 15
            scaled = base + int(pct * (95 - base) / 100)
            on_progress(scaled, f"Writing: {pct}%")

    await proc.wait()

    if proc.returncode == 0:
        if on_progress:
            on_progress(100, "Firmware image written; boot verification pending")
        return True, "Firmware image written via esptool; boot, rollback, and mining proof pending"
    else:
        tail = "\n".join(output_lines[-10:])
        return False, f"esptool failed (exit {proc.returncode}):\n{tail}"


def _resolve_esptool_flash_offset(firmware_path: str | Path, file_size: int) -> tuple[str | None, str]:
    """Return the esptool write offset and reason for an ESP32 .bin payload."""
    from dcent_toolbox.core.firmware_validator import (
        candidate_dcentaxe_manifest_path,
        is_merged_image,
        validate_dcentaxe_package_proof,
    )

    firmware_path = Path(firmware_path)
    manifest_path = candidate_dcentaxe_manifest_path(firmware_path)
    if manifest_path is not None:
        if not manifest_path.exists():
            return None, f"DCENT_axe payload requires companion manifest: {manifest_path.name}"
        valid, msg, proof = validate_dcentaxe_package_proof(
            manifest_path,
            selected_payload_path=firmware_path,
            require_payload_files=True,
            require_factory_flash_map=True,
            require_signatures=True,
        )
        if not valid or proof is None:
            return None, f"DCENT_axe manifest validation failed: {msg}"

        manifest_dir = proof.manifest.manifest_path.parent.resolve()
        selected = firmware_path.resolve()

        def payload_path(payload: dict) -> Path:
            return (manifest_dir / str(payload.get("path", ""))).resolve()

        if payload_path(proof.manifest.factory_payload) == selected:
            return "0x0", "DCENT_axe factoryFlashMap factory payload"
        if payload_path(proof.manifest.update_payload) == selected:
            update_offset = 0x20000
            for entry in proof.manifest.data.get("factoryFlashMap", []):
                if isinstance(entry, dict) and entry.get("name") == "update":
                    offset = entry.get("offset")
                    if isinstance(offset, int):
                        update_offset = offset
                    break
            return f"0x{update_offset:x}", "DCENT_axe factoryFlashMap update payload"
        return None, "Selected DCENT_axe payload is not the manifest factory/update payload"

    if is_merged_image(file_size):
        return "0x0", "full-size merged flash image"
    return "0x20000", "app-only image"
