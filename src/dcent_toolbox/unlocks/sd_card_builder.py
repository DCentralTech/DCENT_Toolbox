# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD card image builder — generate bootable SD cards for Zynq miners.

Creates bootable SD card images for Xilinx Zynq-based miners (S9, S19).
The SD-card boot path is the ~100% locked-Zynq install vector: on parts
whose RSA_EN eFuse is unburned (Antminer Zynq boards), the Zynq BootROM
loads an *unsigned* FSBL from the SD's FAT32 partition with no signature
verification.

How it works:
  1. SD card has FAT32 partition with: BOOT.bin + image.ub
  2. Set JP4 jumper on the control board to SD card boot mode
  3. Insert SD card and power on — boots custom firmware
  4. Zynq BootROM loads FSBL from SD instead of NAND
  5. No signature verification because RSA_EN eFuse is not burned

This tool:
  - Generates the FAT32 partition image with boot files
  - Packages BraiinsOS or DCENTos boot components
  - Creates ready-to-flash .img files for dd/Etcher/Rufus
  - Validates boot components before building
  - Reads the built image back and verifies the layout + that every
    boot file landed in the FAT32 root directory

Robustness — backend selection (UNLOCK-5, Wave-3 locked-install):
  Because this is the highest-reliability locked-Zynq vector, the builder
  prefers battle-tested external tooling when it is available on the host
  and silently falls back to a pure-Python no-dependency writer otherwise:

    1. ``mtools`` (``mkfs.vfat`` + ``mmd``/``mcopy``) — the most robust
       path; a real mkdosfs FAT32 + a real FAT driver copying files in.
    2. ``pyfatfs`` (pure-Python FAT driver, pip-installable) — robust,
       no external binaries.
    3. hand-rolled FAT32 writer — the always-available no-deps fallback
       that DCENT shipped originally; sufficient for the BootROM which
       only needs to find BOOT.bin in the FAT32 root.

  After any backend writes the image, a readback/verify pass re-opens the
  produced ``.img`` and confirms (a) the MBR partition table + signature,
  (b) the FAT32 VBR signature, and (c) that each requested boot file has a
  directory entry. ``fsck.fat`` / ``pyfatfs`` are used for the FAT check
  when present; the hand-rolled directory parser is the fallback. The
  verification result is recorded on :class:`SDCardImage`; a failed verify
  raises so the operator never trusts an image that did not read back.

Requirements:
  - Boot components must be provided (BOOT.bin, image.ub)
  - These come from BraiinsOS SDK or DCENTos build system
  - We cannot generate FSBL/bitstream from scratch (needs Vivado)

LIVE-EXECUTION BOUNDARY: this module only ever produces and reads back a
local ``.img`` file. It never contacts a miner and never writes to a raw
block device. Flashing the verified ``.img`` to physical SD media (and
booting it on real hardware) is a separate, operator-driven step handled
by ``dcent sdcard write`` / ``dd`` / Etcher — and the only thing that
proves the card actually boots a given board is a live bring-up, which
this module cannot and does not claim.

D-Central Technologies, 2026
"""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SDCardImage:
    """A bootable SD card image."""
    filename: str
    size_bytes: int
    boot_files: list[str]
    target_model: str = ""
    firmware_type: str = ""
    notes: list[str] = field(default_factory=list)
    # Which writer produced the image: "mtools" | "pyfatfs" | "handrolled".
    backend: str = "handrolled"
    # Readback/verify outcome. None = verify not run; True/False otherwise.
    # `verify_method` records which checker confirmed the FAT contents
    # ("fsck.fat" | "pyfatfs" | "handrolled").
    verified: bool | None = None
    verify_method: str = ""
    verify_detail: str = ""

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "size_mb": self.size_bytes // (1024 * 1024),
            "boot_files": self.boot_files,
            "target_model": self.target_model,
            "firmware_type": self.firmware_type,
            "notes": self.notes,
            "backend": self.backend,
            "verified": self.verified,
            "verify_method": self.verify_method,
            "verify_detail": self.verify_detail,
        }


# Zynq boot mode jumper positions
JUMPER_GUIDE = {
    "S15": {
        "jumper": "Exact S15 controller's SD boot selector",
        "location": "Verify the S15 Zynq controller PCB and SD socket markings",
        "nand_boot": "Remove SD and restore the original boot selection",
        "sd_boot": "Use the SD-labelled boot selection for this exact PCB revision",
        "notes": "Select only the qualified am1-s15 BM1391 full image and unchanged manifest. Physical selector positions and cold boot remain unverified. Optional SSH: copy an Ed25519 public key to DCENT_SSH_KEY.pub on FAT before first boot. Complete idle dashboard setup, save a pool and select Start Mining. Keep SD inserted; NAND is untouched.",
        "selector_positions_verified": False,
    },
    "T15": {
        "jumper": "Exact T15 controller's SD boot selector",
        "location": "Verify the T15 Zynq controller PCB and SD socket markings",
        "nand_boot": "Remove SD and restore the original boot selection",
        "sd_boot": "Use the SD-labelled boot selection for this exact PCB revision",
        "notes": "Select only the qualified am1-t15 BM1391 full image and unchanged manifest. Physical selector positions and cold boot remain unverified. Optional SSH: copy an Ed25519 public key to DCENT_SSH_KEY.pub on FAT before first boot. Complete idle dashboard setup, save a pool and select Start Mining. Keep SD inserted; NAND is untouched.",
        "selector_positions_verified": False,
    },
    "S9 SE": {
        "jumper": "C43 board-specific boot selector",
        "location": "Ctrl_C43 / XC7Z007S controller beside its TF/SD socket; verify the PCB markings",
        "nand_boot": "Restore the original selector position recorded before the SD trial",
        "sd_boot": "Select the SD-labelled boot position for this exact PCB revision",
        "notes": "Use only the am1-s9se C43 native image and manifest. The exact physical selector pin numbers remain unverified; do not use the classic S9 JP4 diagram. Optional SSH: put an Ed25519 public key in DCENT_SSH_KEY.pub on FAT before first boot. Keep the SD card inserted; NAND is untouched.",
        "selector_positions_verified": False,
    },
    "S9k": {
        "jumper": "C43 board-specific boot selector",
        "location": "Exact C43-compatible S9k controller; verify the PCB and TF/SD socket",
        "nand_boot": "Restore the original selector position recorded before the SD trial",
        "sd_boot": "Select the SD-labelled boot position for this exact PCB revision",
        "notes": "Use only the am1-s9k C43 native image and manifest. The exact physical selector pin numbers remain unverified; do not use the classic S9 JP4 diagram. Optional SSH: put an Ed25519 public key in DCENT_SSH_KEY.pub on FAT before first boot. Keep the SD card inserted; NAND is untouched.",
        "selector_positions_verified": False,
    },
    "S9j": {
        "jumper": "Exact S9j controller's SD boot selector",
        "location": "Verify the Zynq AM1 controller PCB marking",
        "nand_boot": "Restore the original position after removing the SD card",
        "sd_boot": "Use the SD-labelled position on the exact controller",
        "notes": "Select the am1-s9j native beta image and matching manifest, then complete dashboard setup and save a pool. Controller revision and cold boot still require tester qualification.",
        "selector_positions_verified": False,
    },
    "S9": {
        "jumper": "JP4",
        "location": "Near the Zynq SoC, 4-pin header",
        "nand_boot": "Pins 1-2 connected (default factory position)",
        "sd_boot": "Pins 3-4 connected (move jumper cap)",
        "notes": "Some S9 boards label it differently. Look for a 4-pin header near the Zynq chip.",
    },
    "S9i": {
        "jumper": "JP4",
        "location": "Same as S9",
        "nand_boot": "Pins 1-2",
        "sd_boot": "Pins 3-4",
        "notes": "Identical to S9.",
    },
    "S19 Pro": {
        "jumper": "JP4",
        "location": "Near Zynq-7020 SoC on C71 control board",
        "nand_boot": "Pins 1-2 (default)",
        "sd_boot": "Pins 3-4",
        "notes": "DCENT_OS S19 Pro SD support is lab-only; do not treat this as a NAND install path.",
    },
    "S19": {
        "jumper": "JP4",
        "location": "Near Zynq-7020 SoC on C71 control board",
        "nand_boot": "Pins 1-2 (default)",
        "sd_boot": "Pins 3-4",
        "notes": "C71 board uses Zynq-7020 (larger FPGA). Same jumper mechanism as S9.",
    },
}

# Known boot file requirements per platform
BOOT_FILES_REQUIRED = {
    "zynq": {
        "required": ["BOOT.bin"],    # FSBL + bitstream + U-Boot (Xilinx bootgen output)
        "optional": ["image.ub"],    # FIT image (kernel + DTB + ramdisk)
        "alt_kernel": ["uImage", "devicetree.dtb", "uramdisk.image.gz"],  # Alternative layout
        # Imported by the held 2014.01 U-Boot before its default ``sdboot``
        # K/R/D loads. ``system.bit`` is needed only when that environment
        # explicitly programs the PL (the S9 private-beta legacy flow does).
        "boot_environment": ["uEnv.txt"],
        "fpga_payload": ["system.bit"],
    },
}

# Standard SD-image geometry shared by every backend so the readback
# verifier knows where to look regardless of which writer ran.
SECTOR_SIZE = 512
PARTITION_START_SECTOR = 2048  # 1 MiB alignment
FAT32_PARTITION_TYPE = 0x0C    # FAT32 with LBA addressing
MIN_IMAGE_MB = 32
MAX_IMAGE_MB = 512
MAX_BOOT_FILE_BYTES = 128 * 1024 * 1024

# Exact BOOT.BIN carried by the repository's S9 private-beta release and the
# held model-specific S9i/S9j/S9D/T9+ SD-recovery trees. This pins the
# FSBL/DDR/pinmux/U-Boot chain to independently evidenced AM1 packages instead
# of accepting an arbitrary Zynq bootgen file with the same generic header.
S9_BOOT_CHAIN_SHA256 = frozenset(
    {"4004015bba6ff3d64c7626d3be2e24bf4486fe4bad1261be7b880ca6ef693e1c"}
)
S9_BOOT_CHAIN_TARGETS = frozenset(
    {
        "S9",
        "S9I",
        "S9J",
        "S9D",
        "S9 DUAL",
        "T9+",
        "T9PLUS",
        "AM1-S9",
        "AM1-S9I",
        "AM1-S9J",
        "AM1-S9D",
        "AM1-T9PLUS",
    }
)

# Backend identifiers (also the values stored on SDCardImage.backend).
BACKEND_MTOOLS = "mtools"
BACKEND_PYFATFS = "pyfatfs"
BACKEND_HANDROLLED = "handrolled"

# Allow tests / power users to force a backend without monkeypatching.
# Honoured only if the requested backend is actually available.
_FORCE_BACKEND_ENV = "DCENT_SD_BUILDER_BACKEND"


class SDImageVerifyError(RuntimeError):
    """Raised when a built SD image fails its readback/verify pass.

    A verify failure means the image must NOT be trusted/flashed — we never
    hand back an image that did not read back with the expected layout +
    boot files.
    """


class _BackendUnavailable(RuntimeError):
    """Internal: a robust backend declined/failed, fall back to hand-rolled.

    Never escapes :func:`build_sd_image` — it's caught and turned into a
    silent fallback to the no-dependency writer.
    """


@dataclass
class LayoutResult:
    """Outcome of :func:`validate_image_layout` (MBR + FAT VBR structure)."""
    ok: bool
    detail: str
    partition_start_sector: int = 0
    partition_type: int = 0
    fat_label: str = ""


@dataclass
class VerifyResult:
    """Outcome of :func:`verify_sd_image` (layout + boot-file readback)."""
    ok: bool
    method: str           # "fsck.fat" | "pyfatfs" | "handrolled"
    detail: str
    layout_ok: bool = False
    files_found: list[str] = field(default_factory=list)
    files_missing: list[str] = field(default_factory=list)


def _which(name: str) -> str | None:
    """shutil.which wrapper isolated so tests can monkeypatch cleanly."""
    return shutil.which(name)


def _pyfatfs_available() -> bool:
    """True iff the pyfatfs pure-Python FAT driver is importable."""
    try:  # pragma: no cover - import availability is environment-specific
        import pyfatfs  # noqa: F401
    except Exception:
        return False
    return True


def detect_sd_tools() -> dict[str, bool]:
    """Probe the host for robust SD-image tooling.

    Returns a dict of capability flags. ``mkfs.vfat`` + ``mcopy``/``mmd``
    together enable the mtools backend; ``fsck.fat`` enables the strongest
    readback FAT check; ``pyfatfs`` is a pure-Python alternative for both
    building and verifying. None of these are required — the hand-rolled
    fallback is always available.
    """
    has_mkfs = _which("mkfs.vfat") is not None or _which("mkfs.fat") is not None
    has_mcopy = _which("mcopy") is not None
    has_mmd = _which("mmd") is not None
    return {
        "mkfs_vfat": has_mkfs,
        "mcopy": has_mcopy,
        "mmd": has_mmd,
        "mtools": has_mcopy and has_mmd and has_mkfs,
        "fsck_fat": _which("fsck.fat") is not None or _which("fsck.vfat") is not None,
        "pyfatfs": _pyfatfs_available(),
    }


def select_builder_backend(
    tools: dict[str, bool] | None = None,
    *,
    force: str | None = None,
) -> str:
    """Choose the most robust *available* SD-image build backend.

    Preference order: mtools > pyfatfs > hand-rolled. ``force`` (or the
    ``DCENT_SD_BUILDER_BACKEND`` env var) pins a backend, but only when it
    is actually available — an unavailable forced backend is ignored and
    selection proceeds normally (we never claim to use a tool we don't
    have).
    """
    if tools is None:
        tools = detect_sd_tools()

    requested = force or os.environ.get(_FORCE_BACKEND_ENV) or ""
    requested = requested.strip().lower()
    if requested == BACKEND_MTOOLS and tools.get("mtools"):
        return BACKEND_MTOOLS
    if requested == BACKEND_PYFATFS and tools.get("pyfatfs"):
        return BACKEND_PYFATFS
    if requested == BACKEND_HANDROLLED:
        return BACKEND_HANDROLLED

    if tools.get("mtools"):
        return BACKEND_MTOOLS
    if tools.get("pyfatfs"):
        return BACKEND_PYFATFS
    return BACKEND_HANDROLLED


def validate_boot_files(
    boot_dir: str | Path,
    platform: str = "zynq",
) -> tuple[bool, list[str], list[str]]:
    """Validate that required boot files are present.

    Args:
        boot_dir: Directory containing boot files
        platform: Target platform ("zynq")

    Returns:
        (valid, found_files, missing_files)
    """
    boot_dir = Path(boot_dir)
    specs = BOOT_FILES_REQUIRED.get(platform, BOOT_FILES_REQUIRED["zynq"])

    found = []
    missing = []

    def valid_regular(name: str, magic: bytes, *, offset: int = 0) -> bool:
        path = boot_dir / name
        try:
            info = path.lstat()
            if path.is_symlink() or not stat.S_ISREG(info.st_mode):
                return False
            if info.st_size <= offset + len(magic) or info.st_size > MAX_BOOT_FILE_BYTES:
                return False
            with path.open("rb") as handle:
                handle.seek(offset)
                return handle.read(len(magic)) == magic
        except OSError:
            return False

    def valid_nonempty_regular(name: str) -> bool:
        path = boot_dir / name
        try:
            info = path.lstat()
            return (
                not path.is_symlink()
                and stat.S_ISREG(info.st_mode)
                and 0 < info.st_size <= MAX_BOOT_FILE_BYTES
            )
        except OSError:
            return False

    boot_name = next(
        (
            name
            for name in ("BOOT.bin", "BOOT.BIN")
            if valid_regular(name, b"\x66\x55\x99\xaa\x58\x4e\x4c\x58", offset=0x20)
        ),
        None,
    )
    if boot_name is None:
        missing.append("BOOT.bin (regular, non-empty Xilinx Zynq image)")
    else:
        found.append(boot_name)

    # Check optional files
    image_ub_valid = valid_regular("image.ub", b"\xd0\x0d\xfe\xed")
    if image_ub_valid:
        found.append("image.ub")

    # If image.ub is missing, check for alternative kernel layout
    if not image_ub_valid:
        alt_magic = {
            "uImage": b"\x27\x05\x19\x56",
            "devicetree.dtb": b"\xd0\x0d\xfe\xed",
            "uramdisk.image.gz": b"\x27\x05\x19\x56",
        }
        alt_found = [
            name
            for name in specs.get("alt_kernel", [])
            if valid_regular(name, alt_magic[name])
        ]
        if len(alt_found) == len(specs.get("alt_kernel", [])):
            found.extend(alt_found)
        else:
            missing.append(
                "image.ub (FIT) or complete uImage/devicetree.dtb/uramdisk.image.gz"
            )

    # Preserve boot-control inputs in the built FAT image. Before this gate the
    # builder validated the S9 legacy K/R/D payload yet silently omitted the
    # uEnv.txt and system.bit that make the evidenced private-beta flow work.
    # Their absence is allowed for BOOT.bin implementations whose compiled
    # ``sdboot`` needs only K/R/D; when supplied, they must be bounded regular
    # files and are included in readback verification like every other input.
    for name in specs.get("boot_environment", []) + specs.get("fpga_payload", []):
        path = boot_dir / name
        if path.exists() or path.is_symlink():
            if valid_nonempty_regular(name):
                found.append(name)
            else:
                missing.append(f"{name} (regular, non-empty boot-control artifact)")

    valid = len(missing) == 0
    return valid, found, missing


def validate_s9_boot_identity(boot_dir: str | Path) -> tuple[bool, str]:
    """Pin an otherwise valid bundle to the evidenced AM1/S9 boot chain."""
    root = Path(boot_dir)
    boot_path = next(
        (path for path in (root / "BOOT.bin", root / "BOOT.BIN") if path.exists()),
        None,
    )
    if boot_path is None or boot_path.is_symlink() or not boot_path.is_file():
        return False, "S9 BOOT.bin must be a regular non-symlink file"
    try:
        before = boot_path.stat()
        if before.st_size <= 0 or before.st_size > MAX_BOOT_FILE_BYTES:
            return False, "S9 BOOT.bin size is outside the bounded artifact policy"
        digest_state = hashlib.sha256()
        with boot_path.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size) != (
                before.st_dev,
                before.st_ino,
                before.st_size,
            ):
                return False, "S9 BOOT.bin identity changed while opening"
            while chunk := handle.read(1024 * 1024):
                digest_state.update(chunk)
        digest = digest_state.hexdigest()
    except OSError as exc:
        return False, f"cannot read S9 BOOT.bin: {exc}"
    if digest not in S9_BOOT_CHAIN_SHA256:
        return (
            False,
            "BOOT.bin is not the SHA256-pinned AM1/S9 private-beta recovery chain",
        )
    return True, digest


def build_sd_image(
    boot_dir: str | Path,
    output_path: str | Path,
    target_model: str = "S9",
    image_size_mb: int = 64,
    *,
    backend: str | None = None,
    verify: bool = True,
) -> SDCardImage:
    """Build a bootable SD card image from boot files.

    Creates a raw disk image with:
      - MBR partition table
      - Single FAT32 partition
      - Boot files copied to root

    The writer backend is auto-selected for robustness (mtools > pyfatfs >
    hand-rolled), but every backend produces the same on-disk geometry so
    the BootROM behaviour is identical. Pass ``backend=`` to pin one (e.g.
    ``"handrolled"`` for a fully deterministic no-deps build); an
    unavailable forced backend falls back to selection rather than failing.

    When ``verify`` is True (default) the produced image is re-opened and
    checked: MBR table + signature, FAT32 VBR signature, and a directory
    entry for every boot file. A failed verify raises ``SDImageVerifyError``
    — the operator never gets back an image that did not read back. The
    verification result is recorded on the returned :class:`SDCardImage`.

    The output .img can be flashed with:
      - Linux: dd if=output.img of=/dev/sdX bs=4M
      - Windows: Rufus, Etcher, or Win32DiskImager (or `dcent sdcard write`)
      - macOS: dd if=output.img of=/dev/diskX bs=4m

    Args:
        boot_dir: Directory containing BOOT.bin, image.ub, etc.
        output_path: Path for the output .img file
        target_model: Target miner model (for metadata)
        image_size_mb: Image size in MB (minimum 32)
        backend: Force a writer backend ("mtools"/"pyfatfs"/"handrolled").
        verify: Read the built image back and verify the layout + files.

    Returns:
        SDCardImage with details about the created image
    """
    boot_dir = Path(boot_dir)
    output_path = Path(output_path)

    if not boot_dir.is_dir():
        raise ValueError("boot_dir must be an existing directory")

    # Validate boot files
    valid, found, missing = validate_boot_files(boot_dir)
    if not valid:
        raise FileNotFoundError(
            f"Missing required boot files: {', '.join(missing)}\n"
            f"Found: {', '.join(found)}\n"
            "Need BOOT.bin plus image.ub, or the complete "
            "uImage/devicetree.dtb/uramdisk.image.gz layout"
        )

    if target_model.strip().upper() in S9_BOOT_CHAIN_TARGETS:
        identity_valid, identity_detail = validate_s9_boot_identity(boot_dir)
        if not identity_valid:
            raise ValueError(f"S9 boot-chain identity refused: {identity_detail}")

    try:
        requested_image_mb = int(image_size_mb)
    except (TypeError, ValueError) as exc:
        raise ValueError("image_size_mb must be an integer") from exc
    if requested_image_mb > MAX_IMAGE_MB:
        raise ValueError(
            f"image_size_mb exceeds the {MAX_IMAGE_MB} MiB safety limit"
        )
    image_size = max(requested_image_mb, MIN_IMAGE_MB) * 1024 * 1024  # bytes

    input_paths = [boot_dir / name for name in found]
    _refuse_unsafe_image_output(output_path, input_paths)

    tools = detect_sd_tools()
    chosen = select_builder_backend(tools, force=backend)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Build the byte payloads once; the hand-rolled + mtools/pyfatfs paths
    # both write the same set of files into the FAT32 root.
    file_payloads: list[tuple[str, bytes]] = []
    for boot_file in found:
        file_path = boot_dir / boot_file
        if file_path.is_file():
            try:
                if file_path.stat().st_size > MAX_BOOT_FILE_BYTES:
                    raise ValueError(
                        f"boot file exceeds {MAX_BOOT_FILE_BYTES} byte safety limit: "
                        f"{file_path}"
                    )
                with file_path.open("rb") as handle:
                    payload = handle.read(MAX_BOOT_FILE_BYTES + 1)
            except OSError as exc:
                raise ValueError(f"cannot safely read boot file {file_path}: {exc}") from exc
            if len(payload) > MAX_BOOT_FILE_BYTES:
                raise ValueError(
                    f"boot file exceeds {MAX_BOOT_FILE_BYTES} byte safety limit: {file_path}"
                )
            file_payloads.append((boot_file, payload))

    payload_bytes = sum(len(data) for _, data in file_payloads)
    conservative_capacity = image_size - PARTITION_START_SECTOR * SECTOR_SIZE - 4 * 1024 * 1024
    if payload_bytes > conservative_capacity:
        raise ValueError(
            f"boot files total {payload_bytes} bytes but the selected image has only "
            f"{conservative_capacity} conservatively usable bytes"
        )

    if chosen == BACKEND_MTOOLS:
        try:
            _build_image_mtools(output_path, image_size, file_payloads)
        except _BackendUnavailable:
            # Tool vanished between detect + invoke, or refused — fall back
            # to the always-available hand-rolled writer rather than fail.
            chosen = BACKEND_HANDROLLED
            _build_image_handrolled(output_path, image_size, file_payloads)
    elif chosen == BACKEND_PYFATFS:
        try:
            _build_image_pyfatfs(output_path, image_size, file_payloads)
        except _BackendUnavailable:
            chosen = BACKEND_HANDROLLED
            _build_image_handrolled(output_path, image_size, file_payloads)
    else:
        _build_image_handrolled(output_path, image_size, file_payloads)

    boot_files_written = [f"{name} ({len(data)} bytes)" for name, data in file_payloads]

    notes = [f"Backend: {chosen}"]
    jumper = JUMPER_GUIDE.get(target_model)
    if jumper is None:
        notes.extend(
            [
                "Host artifact only; no removable-media write authority is implied",
                "Physical boot selector is not pinned for this exact target model",
                "Cold boot remains unwitnessed until separately recorded on the target board",
            ]
        )
    else:
        notes.extend(
            [
                f"Flash with: dd if={output_path.name} of=/dev/sdX bs=4M",
                f"Jumper: Set {jumper['jumper']} to SD boot position",
                "Insert SD card and power on for the separately evidenced board route",
            ]
        )

    image = SDCardImage(
        filename=output_path.name,
        size_bytes=image_size,
        boot_files=boot_files_written,
        target_model=target_model,
        firmware_type="custom",
        notes=notes,
        backend=chosen,
    )

    if verify:
        result = verify_sd_image(output_path, [name for name, _ in file_payloads], tools=tools)
        image.verified = result.ok
        image.verify_method = result.method
        image.verify_detail = result.detail
        if not result.ok:
            raise SDImageVerifyError(
                f"Built {output_path.name} with backend '{chosen}' but readback "
                f"verify FAILED ({result.method}): {result.detail}"
            )

    return image


def _refuse_unsafe_image_output(output_path: Path, inputs: list[Path]) -> None:
    """Refuse any output shape that could truncate input/operator data."""

    if output_path.is_symlink():
        raise ValueError(f"refusing symlink SD image output: {output_path}")
    if output_path.exists() and not output_path.is_file():
        raise ValueError(f"refusing non-regular SD image output: {output_path}")
    if output_path.exists():
        try:
            if output_path.stat().st_nlink != 1:
                raise ValueError(
                    f"refusing multiply-linked SD image output: {output_path}"
                )
        except OSError as exc:
            raise ValueError(f"cannot inspect SD image output safely: {exc}") from exc

    try:
        output_resolved = output_path.resolve(strict=False)
    except OSError as exc:
        raise ValueError(f"cannot resolve SD image output safely: {exc}") from exc
    for source in inputs:
        if not source.is_file():
            continue
        try:
            if output_resolved == source.resolve(strict=True) or (
                output_path.exists() and output_path.samefile(source)
            ):
                raise ValueError(
                    f"refusing SD image output that aliases boot input: {source}"
                )
        except OSError as exc:
            raise ValueError(f"cannot compare SD image output safely: {exc}") from exc


def _build_image_handrolled(
    output_path: Path,
    image_size: int,
    file_payloads: list[tuple[str, bytes]],
) -> None:
    """No-dependency pure-Python FAT32 image writer (original DCENT path).

    Always available. Sufficient for the Zynq BootROM, which only needs to
    find BOOT.bin in the FAT32 root directory.
    """
    total_sectors = image_size // SECTOR_SIZE
    img = bytearray(image_size)

    partition_start_sector = PARTITION_START_SECTOR
    partition_sectors = total_sectors - partition_start_sector

    # MBR partition entry (at offset 446): bootable, FAT32 LBA.
    mbr_entry = struct.pack(
        "<BBBBBBBBII",
        0x80,                       # Status: bootable
        0, 0, 0,                    # CHS start (not used with LBA)
        FAT32_PARTITION_TYPE,       # Partition type: FAT32 LBA
        0, 0, 0,                    # CHS end (not used with LBA)
        partition_start_sector,     # LBA start
        partition_sectors,          # LBA size
    )
    img[446:446 + 16] = mbr_entry
    img[510] = 0x55  # MBR signature
    img[511] = 0xAA

    _build_fat32(img, partition_start_sector, partition_sectors, SECTOR_SIZE)

    for name, data in file_payloads:
        _write_fat32_file(img, partition_start_sector, SECTOR_SIZE, name, data)

    _refresh_fat32_fsinfo(img, partition_start_sector, SECTOR_SIZE)

    output_path.write_bytes(bytes(img))


def _write_mbr(img: bytearray, image_size: int) -> None:
    """Write the standard single-FAT32-partition MBR into ``img``."""
    total_sectors = image_size // SECTOR_SIZE
    partition_sectors = total_sectors - PARTITION_START_SECTOR
    mbr_entry = struct.pack(
        "<BBBBBBBBII",
        0x80, 0, 0, 0,
        FAT32_PARTITION_TYPE,
        0, 0, 0,
        PARTITION_START_SECTOR,
        partition_sectors,
    )
    img[446:446 + 16] = mbr_entry
    img[510] = 0x55
    img[511] = 0xAA


def _build_image_mtools(
    output_path: Path,
    image_size: int,
    file_payloads: list[tuple[str, bytes]],
) -> None:
    """Robust backend: mkfs.vfat formats the FAT32 partition, mcopy fills it.

    We carve a raw image, write the MBR ourselves (mtools doesn't manage
    partition tables), format the partition region into its own scratch
    file with ``mkfs.vfat -F 32``, ``mcopy`` the boot files into the FAT
    root, then splice the formatted partition back into the image at the
    partition offset. Raises ``_BackendUnavailable`` if any external tool
    is missing/fails so the caller can fall back to the hand-rolled writer.
    """
    mkfs = _which("mkfs.vfat") or _which("mkfs.fat")
    mcopy = _which("mcopy")
    if not mkfs or not mcopy:
        raise _BackendUnavailable("mkfs.vfat / mcopy not available")

    part_offset = PARTITION_START_SECTOR * SECTOR_SIZE
    part_bytes = image_size - part_offset
    part_sectors = part_bytes // SECTOR_SIZE

    with tempfile.TemporaryDirectory(prefix="dcent-sd-") as td:
        part_path = Path(td) / "part.fat"
        # Pre-size the partition scratch file.
        with open(part_path, "wb") as fh:
            fh.truncate(part_bytes)

        try:
            subprocess.run(
                [mkfs, "-F", "32", "-S", str(SECTOR_SIZE), str(part_path)],
                check=True, capture_output=True,
            )
        except (subprocess.CalledProcessError, OSError) as exc:
            raise _BackendUnavailable(f"mkfs.vfat failed: {exc}") from exc

        # mcopy writes into the FAT image (drive prefix "::" = the image).
        for name, data in file_payloads:
            src = Path(td) / name
            src.write_bytes(data)
            try:
                subprocess.run(
                    [mcopy, "-i", str(part_path), "-o", str(src), f"::{name}"],
                    check=True, capture_output=True,
                )
            except (subprocess.CalledProcessError, OSError) as exc:
                raise _BackendUnavailable(f"mcopy failed for {name}: {exc}") from exc

        formatted = part_path.read_bytes()

    # Assemble the full image: MBR + gap + formatted FAT partition.
    img = bytearray(image_size)
    _write_mbr(img, image_size)
    end = part_offset + min(len(formatted), part_sectors * SECTOR_SIZE)
    img[part_offset:end] = formatted[: end - part_offset]
    output_path.write_bytes(bytes(img))


def _build_image_pyfatfs(
    output_path: Path,
    image_size: int,
    file_payloads: list[tuple[str, bytes]],
) -> None:
    """Robust pure-Python backend using the pyfatfs FAT driver.

    Raises ``_BackendUnavailable`` if pyfatfs isn't importable or its API
    differs from what we expect, so the caller can fall back.
    """
    try:  # pragma: no cover - exercised only when pyfatfs is installed
        from pyfatfs.PyFat import PyFat
        from pyfatfs.PyFatFS import PyFatFS  # noqa: F401
    except Exception as exc:  # pragma: no cover
        raise _BackendUnavailable(f"pyfatfs import failed: {exc}") from exc

    part_offset = PARTITION_START_SECTOR * SECTOR_SIZE
    part_bytes = image_size - part_offset

    with tempfile.TemporaryDirectory(prefix="dcent-sd-") as td:  # pragma: no cover
        part_path = Path(td) / "part.fat"
        with open(part_path, "wb") as fh:
            fh.truncate(part_bytes)
        try:
            pf = PyFat()
            pf.mkfs(str(part_path), fat_type=PyFat.FAT_TYPE_FAT32,
                    sector_size=SECTOR_SIZE, size=part_bytes)
            pf.close()
            fs = PyFatFS(str(part_path))
            try:
                for name, data in file_payloads:
                    with fs.openbin(f"/{name}", "w") as fh:
                        fh.write(data)
            finally:
                fs.close()
        except Exception as exc:
            raise _BackendUnavailable(f"pyfatfs build failed: {exc}") from exc
        formatted = part_path.read_bytes()

    img = bytearray(image_size)  # pragma: no cover
    _write_mbr(img, image_size)
    img[part_offset:part_offset + len(formatted)] = formatted
    output_path.write_bytes(bytes(img))


def _build_fat32(
    img: bytearray,
    part_start: int,
    part_sectors: int,
    sector_size: int,
) -> None:
    """Build a minimal FAT32 filesystem in the image.

    This creates a simple but valid FAT32 structure that the Zynq
    BootROM can read. The BootROM only needs to find BOOT.bin in
    the root directory of a FAT32 partition.
    """
    offset = part_start * sector_size

    # BPB (BIOS Parameter Block) for FAT32
    sectors_per_cluster = 8  # 4KB clusters
    reserved_sectors = 32
    num_fats = 2
    fat_size = max((part_sectors * 4 // (sector_size * sectors_per_cluster)) + 1, 1)
    backup_boot_sector = 6

    # Volume Boot Record (VBR)
    vbr = bytearray(sector_size)
    vbr[0:3] = b"\xEB\x58\x90"           # Jump + NOP
    vbr[3:11] = b"DCENT   "              # OEM name
    struct.pack_into("<H", vbr, 11, sector_size)  # Bytes per sector
    vbr[13] = sectors_per_cluster
    struct.pack_into("<H", vbr, 14, reserved_sectors)
    vbr[16] = num_fats
    struct.pack_into("<H", vbr, 17, 0)    # Root entry count (0 for FAT32)
    struct.pack_into("<H", vbr, 19, 0)    # Total sectors 16 (0 for FAT32)
    vbr[21] = 0xF8                        # Media type (hard disk)
    struct.pack_into("<H", vbr, 22, 0)    # FAT size 16 (0 for FAT32)
    struct.pack_into("<H", vbr, 24, 63)   # Sectors per track
    struct.pack_into("<H", vbr, 26, 255)  # Number of heads
    struct.pack_into("<I", vbr, 28, part_start)  # Hidden sectors
    struct.pack_into("<I", vbr, 32, part_sectors)  # Total sectors 32
    struct.pack_into("<I", vbr, 36, fat_size)      # FAT size 32
    struct.pack_into("<I", vbr, 44, 2)    # Root cluster
    struct.pack_into("<H", vbr, 48, 1)    # FSInfo sector
    struct.pack_into("<H", vbr, 50, backup_boot_sector)  # Backup boot sector
    vbr[66] = 0x29                        # Extended boot signature
    struct.pack_into("<I", vbr, 67, 0x44434E54)  # Volume serial (DCNT)
    vbr[71:82] = b"DCENTOS SD "          # Volume label
    vbr[82:90] = b"FAT32   "             # FS type
    vbr[510] = 0x55
    vbr[511] = 0xAA

    img[offset:offset + sector_size] = vbr
    backup_offset = offset + backup_boot_sector * sector_size
    img[backup_offset:backup_offset + sector_size] = vbr

    # Initialize FAT tables (both copies)
    fat_offset = offset + reserved_sectors * sector_size
    for fat_num in range(num_fats):
        fat_base = fat_offset + fat_num * fat_size * sector_size
        # FAT32 first 3 entries
        struct.pack_into("<I", img, fat_base, 0x0FFFFFF8)      # Media descriptor
        struct.pack_into("<I", img, fat_base + 4, 0x0FFFFFFF)  # End of chain
        struct.pack_into("<I", img, fat_base + 8, 0x0FFFFFFF)  # Root dir cluster (end)

    data_sectors = max(part_sectors - (reserved_sectors + num_fats * fat_size), 0)
    data_clusters = data_sectors // sectors_per_cluster
    _write_fat32_fsinfo(
        img,
        offset + sector_size,
        free_clusters=max(data_clusters - 1, 0),
        next_free_cluster=3,
    )
    _write_fat32_fsinfo(
        img,
        offset + (backup_boot_sector + 1) * sector_size,
        free_clusters=max(data_clusters - 1, 0),
        next_free_cluster=3,
    )

    # Root volume-label entry matching the BPB label. Some FAT checkers
    # report a mismatch if the boot-sector label has no root-directory entry.
    data_start = offset + (reserved_sectors + num_fats * fat_size) * sector_size
    label = bytearray(32)
    label[0:11] = b"DCENTOS SD "
    label[11] = 0x08
    img[data_start:data_start + 32] = label


def _write_fat32_fsinfo(
    img: bytearray,
    fsinfo_offset: int,
    *,
    free_clusters: int,
    next_free_cluster: int,
) -> None:
    fsinfo = bytearray(SECTOR_SIZE)
    struct.pack_into("<I", fsinfo, 0, 0x41615252)
    struct.pack_into("<I", fsinfo, 484, 0x61417272)
    struct.pack_into("<I", fsinfo, 488, max(free_clusters, 0))
    struct.pack_into("<I", fsinfo, 492, max(next_free_cluster, 2))
    struct.pack_into("<I", fsinfo, 508, 0xAA550000)
    img[fsinfo_offset:fsinfo_offset + SECTOR_SIZE] = fsinfo


def _refresh_fat32_fsinfo(
    img: bytearray,
    part_start: int,
    sector_size: int,
) -> None:
    offset = part_start * sector_size
    sectors_per_cluster = img[offset + 13] or 1
    reserved_sectors = struct.unpack_from("<H", img, offset + 14)[0]
    num_fats = img[offset + 16] or 1
    part_sectors = struct.unpack_from("<I", img, offset + 32)[0]
    fat_size = struct.unpack_from("<I", img, offset + 36)[0]
    backup_boot_sector = struct.unpack_from("<H", img, offset + 50)[0]

    data_sectors = max(part_sectors - (reserved_sectors + num_fats * fat_size), 0)
    data_clusters = data_sectors // sectors_per_cluster
    fat_offset = offset + reserved_sectors * sector_size

    used = 0
    next_free = 0
    for cluster in range(2, data_clusters + 2):
        raw = struct.unpack_from("<I", img, fat_offset + cluster * 4)[0] & 0x0FFFFFFF
        if raw:
            used += 1
        elif next_free == 0:
            next_free = cluster

    free_clusters = max(data_clusters - used, 0)
    next_free = next_free or max(data_clusters + 2, 2)
    _write_fat32_fsinfo(
        img,
        offset + sector_size,
        free_clusters=free_clusters,
        next_free_cluster=next_free,
    )
    if backup_boot_sector:
        _write_fat32_fsinfo(
            img,
            offset + (backup_boot_sector + 1) * sector_size,
            free_clusters=free_clusters,
            next_free_cluster=next_free,
        )


def _write_fat32_file(
    img: bytearray,
    part_start: int,
    sector_size: int,
    filename: str,
    data: bytes,
) -> None:
    """Write a file to the FAT32 root directory.

    Simplified implementation that writes files to sequential clusters
    starting after the root directory. Sufficient for the Zynq BootROM
    which just needs to find BOOT.bin.
    """
    offset = part_start * sector_size

    # Read BPB parameters
    sectors_per_cluster = img[offset + 13]
    reserved_sectors = struct.unpack_from("<H", img, offset + 14)[0]
    num_fats = img[offset + 16]
    fat_size = struct.unpack_from("<I", img, offset + 36)[0]

    cluster_size = sectors_per_cluster * sector_size
    data_start = offset + (reserved_sectors + num_fats * fat_size) * sector_size

    # Root directory is at cluster 2
    root_dir_offset = data_start  # Cluster 2 starts at data_start

    # Find empty directory entry in root directory
    dir_entry_offset = root_dir_offset
    for i in range(cluster_size // 32):
        entry_off = root_dir_offset + i * 32
        if img[entry_off] == 0x00 or img[entry_off] == 0xE5:
            dir_entry_offset = entry_off
            break

    # Build 8.3 filename
    name_upper = filename.upper()
    if "." in name_upper:
        base, ext = name_upper.rsplit(".", 1)
        short_name = base[:8].ljust(8) + ext[:3].ljust(3)
    else:
        short_name = name_upper[:8].ljust(8) + "   "

    # Allocate clusters for file data
    clusters_needed = (len(data) + cluster_size - 1) // cluster_size
    first_cluster = 3  # Start at cluster 3 (cluster 2 is root dir)

    # Find first free cluster by scanning existing directory entries
    for i in range(dir_entry_offset - root_dir_offset):
        entry_off = root_dir_offset + (i // 32) * 32
        if entry_off < dir_entry_offset and img[entry_off] != 0x00:
            # This entry is used — its clusters are taken
            used_cluster = struct.unpack_from("<H", img, entry_off + 26)[0]
            used_size = struct.unpack_from("<I", img, entry_off + 28)[0]
            used_clusters = (used_size + cluster_size - 1) // cluster_size
            first_cluster = max(first_cluster, used_cluster + used_clusters)

    # Write FAT chain
    fat_offset = offset + reserved_sectors * sector_size
    for i in range(clusters_needed):
        cluster = first_cluster + i
        next_cluster = cluster + 1 if i < clusters_needed - 1 else 0x0FFFFFFF
        for fat_num in range(num_fats):
            fat_base = fat_offset + fat_num * fat_size * sector_size
            struct.pack_into("<I", img, fat_base + cluster * 4, next_cluster)

    # Write directory entry
    entry = bytearray(32)
    entry[0:11] = short_name.encode("ascii")[:11]
    entry[11] = 0x20  # Archive attribute
    # Creation time/date
    now = time.localtime()
    fat_time = (now.tm_hour << 11) | (now.tm_min << 5) | (now.tm_sec // 2)
    fat_date = ((now.tm_year - 1980) << 9) | (now.tm_mon << 5) | now.tm_mday
    struct.pack_into("<H", entry, 14, fat_time)
    struct.pack_into("<H", entry, 16, fat_date)
    struct.pack_into("<H", entry, 18, fat_date)
    struct.pack_into("<H", entry, 22, fat_time)
    struct.pack_into("<H", entry, 24, fat_date)
    struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
    struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<I", entry, 28, len(data))

    img[dir_entry_offset:dir_entry_offset + 32] = entry

    # Write file data to clusters
    file_offset = data_start + (first_cluster - 2) * cluster_size
    img[file_offset:file_offset + len(data)] = data


# ---------------------------------------------------------------------------
# Readback / verification
# ---------------------------------------------------------------------------


def _fat_short_name(filename: str) -> str:
    """Return the 11-byte 8.3 short name (upper, space-padded) for a file.

    Matches the encoding :func:`_write_fat32_file` stores so the hand-rolled
    directory parser can match files back. mkfs.vfat / pyfatfs also write a
    conforming 8.3 short-name entry alongside any LFN, so this matches their
    output too for the short names we use (BOOT.BIN, IMAGE.UB, ...).
    """
    name_upper = filename.upper()
    if "." in name_upper:
        base, ext = name_upper.rsplit(".", 1)
        return base[:8].ljust(8) + ext[:3].ljust(3)
    return name_upper[:8].ljust(8) + "   "


def validate_image_layout(image_path: str | Path) -> LayoutResult:
    """Verify the MBR partition table + FAT32 VBR structure of an .img.

    Pure local byte inspection — no external tools, no device contact.
    Checks:
      * MBR boot signature 0x55AA at offset 510-511.
      * The first partition entry is a FAT32-LBA type at the expected
        1 MiB-aligned start sector with a non-zero size.
      * The FAT32 Volume Boot Record at the partition start carries the
        0x55AA signature.
    """
    image_path = Path(image_path)
    try:
        with open(image_path, "rb") as fh:
            mbr = fh.read(SECTOR_SIZE)
            if len(mbr) < SECTOR_SIZE:
                return LayoutResult(False, f"image shorter than one sector ({len(mbr)}B)")
            if mbr[510] != 0x55 or mbr[511] != 0xAA:
                return LayoutResult(False, "missing MBR boot signature 0x55AA")

            entry = mbr[446:446 + 16]
            part_type = entry[4]
            start_sector = struct.unpack_from("<I", entry, 8)[0]
            size_sectors = struct.unpack_from("<I", entry, 12)[0]
            if part_type != FAT32_PARTITION_TYPE:
                return LayoutResult(
                    False,
                    f"partition type 0x{part_type:02X} != FAT32-LBA 0x{FAT32_PARTITION_TYPE:02X}",
                    partition_start_sector=start_sector,
                    partition_type=part_type,
                )
            if start_sector != PARTITION_START_SECTOR:
                return LayoutResult(
                    False,
                    f"partition start {start_sector} != expected {PARTITION_START_SECTOR}",
                    partition_start_sector=start_sector,
                    partition_type=part_type,
                )
            if size_sectors == 0:
                return LayoutResult(
                    False, "partition size is zero sectors",
                    partition_start_sector=start_sector, partition_type=part_type,
                )

            fh.seek(start_sector * SECTOR_SIZE)
            vbr = fh.read(SECTOR_SIZE)
            if len(vbr) < SECTOR_SIZE or vbr[510] != 0x55 or vbr[511] != 0xAA:
                return LayoutResult(
                    False, "missing FAT32 VBR signature 0x55AA at partition start",
                    partition_start_sector=start_sector, partition_type=part_type,
                )
            label = bytes(vbr[71:82]).decode("latin-1", "replace").strip()
            return LayoutResult(
                True,
                f"MBR + FAT32 VBR OK (start sector {start_sector}, {size_sectors} sectors)",
                partition_start_sector=start_sector,
                partition_type=part_type,
                fat_label=label,
            )
    except OSError as exc:
        return LayoutResult(False, f"cannot read image: {exc}")


def _list_fat_root_short_names(image_path: Path, part_start_sector: int) -> list[str]:
    """Parse the FAT32 root directory and return the 11-byte short names.

    Derives FAT geometry from the on-disk VBR/BPB so it works regardless of
    which backend formatted the partition (hand-rolled / mkfs.vfat /
    pyfatfs). Follows the root-directory cluster chain. LFN (0x0F attr) and
    deleted (0xE5) / volume-label (0x08) entries are skipped.
    """
    with open(image_path, "rb") as fh:
        part_off = part_start_sector * SECTOR_SIZE
        fh.seek(part_off)
        vbr = fh.read(SECTOR_SIZE)
        bytes_per_sector = struct.unpack_from("<H", vbr, 11)[0] or SECTOR_SIZE
        sectors_per_cluster = vbr[13] or 1
        reserved_sectors = struct.unpack_from("<H", vbr, 14)[0]
        num_fats = vbr[16] or 1
        fat_size = struct.unpack_from("<I", vbr, 36)[0]
        root_cluster = struct.unpack_from("<I", vbr, 44)[0] or 2

        cluster_bytes = sectors_per_cluster * bytes_per_sector
        fat_off = part_off + reserved_sectors * bytes_per_sector
        data_off = part_off + (reserved_sectors + num_fats * fat_size) * bytes_per_sector

        def cluster_offset(cluster: int) -> int:
            return data_off + (cluster - 2) * cluster_bytes

        def next_cluster(cluster: int) -> int:
            fh.seek(fat_off + cluster * 4)
            raw = fh.read(4)
            if len(raw) < 4:
                return 0x0FFFFFFF
            return struct.unpack("<I", raw)[0] & 0x0FFFFFFF

        names: list[str] = []
        cluster = root_cluster
        guard = 0
        while 2 <= cluster < 0x0FFFFFF8 and guard < 65536:
            guard += 1
            fh.seek(cluster_offset(cluster))
            chunk = fh.read(cluster_bytes)
            for off in range(0, len(chunk), 32):
                entry = chunk[off:off + 32]
                if len(entry) < 32:
                    break
                first = entry[0]
                if first == 0x00:
                    return names  # end of directory
                if first == 0xE5:
                    continue  # deleted
                attr = entry[11]
                if attr == 0x0F:
                    continue  # LFN component
                if attr & 0x08:
                    continue  # volume label
                names.append(entry[0:11].decode("latin-1", "replace"))
            cluster = next_cluster(cluster)
        return names


def _verify_files_handrolled(
    image_path: Path, layout: LayoutResult, expected_files: list[str],
) -> VerifyResult:
    try:
        present = set(_list_fat_root_short_names(image_path, layout.partition_start_sector))
    except (OSError, struct.error) as exc:
        return VerifyResult(
            False, BACKEND_HANDROLLED, f"failed to parse FAT root dir: {exc}",
            layout_ok=layout.ok,
        )
    found, missing = [], []
    for f in expected_files:
        if _fat_short_name(f) in present:
            found.append(f)
        else:
            missing.append(f)
    ok = not missing
    detail = (
        f"all {len(found)} boot file(s) present in FAT root"
        if ok else f"missing boot file(s) in FAT root: {', '.join(missing)}"
    )
    return VerifyResult(
        ok, BACKEND_HANDROLLED, detail,
        layout_ok=layout.ok, files_found=found, files_missing=missing,
    )


def _verify_with_fsck(image_path: Path, part_start_sector: int) -> tuple[bool, str] | None:
    """Run fsck.fat read-only on the partition. None if fsck unavailable."""
    fsck = _which("fsck.fat") or _which("fsck.vfat")
    if not fsck:
        return None
    part_off = part_start_sector * SECTOR_SIZE
    try:
        with tempfile.TemporaryDirectory(prefix="dcent-sd-fsck-") as td:
            part_path = Path(td) / "part.fat"
            with open(image_path, "rb") as src, open(part_path, "wb") as dst:
                src.seek(part_off)
                shutil.copyfileobj(src, dst)
            proc = subprocess.run(
                [fsck, "-n", str(part_path)], capture_output=True, text=True,
            )
        # fsck.fat: rc 0 = clean, 1 = corrected (n/a with -n), >1 = error.
        ok = proc.returncode == 0
        out = (proc.stdout or "").strip().splitlines()
        detail = out[-1] if out else f"fsck.fat returned {proc.returncode}"
        return ok, detail
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"fsck.fat invocation failed: {exc}"


def verify_sd_image(
    image_path: str | Path,
    expected_files: list[str] | None = None,
    *,
    tools: dict[str, bool] | None = None,
) -> VerifyResult:
    """Read a built SD image back and verify its layout + boot files.

    This is the post-build readback pass. It (1) validates the MBR + FAT32
    VBR layout, then (2) confirms every expected boot file is present in the
    FAT root directory. ``fsck.fat`` is run as an extra structural check
    when available; the hand-rolled FAT directory parser is always used for
    the per-file presence check (it is backend-agnostic and needs no root /
    loopback mount). No device is ever contacted.
    """
    image_path = Path(image_path)
    expected_files = list(expected_files or [])

    layout = validate_image_layout(image_path)
    if not layout.ok:
        return VerifyResult(
            False, BACKEND_HANDROLLED, f"layout invalid: {layout.detail}",
            layout_ok=False,
        )

    # Optional fsck.fat structural pass (extra confidence, not required).
    fsck = _verify_with_fsck(image_path, layout.partition_start_sector)
    if fsck is not None:
        ok_fsck, fsck_detail = fsck
        if not ok_fsck:
            return VerifyResult(
                False, "fsck.fat", f"fsck.fat reported a problem: {fsck_detail}",
                layout_ok=True,
            )

    result = _verify_files_handrolled(image_path, layout, expected_files)
    if fsck is not None and result.ok:
        result.method = "fsck.fat"
        result.detail = f"fsck.fat clean; {result.detail}"
    return result


def get_jumper_guide(model: str) -> dict:
    """Get SD card boot jumper instructions for a specific model.

    Args:
        model: Miner model (S9, S19, etc.)

    Returns:
        Dict with jumper location, positions, and notes
    """
    lowered = model.lower()
    normalized = lowered.replace("antminer", "").strip()
    compact = normalized.replace("am1-", "").replace("-", "").replace(" ", "")
    exact_native = {"s9se": "S9 SE", "s9k": "S9k", "s9j": "S9j", "s15": "S15", "t15": "T15"}.get(compact)
    if exact_native is not None:
        return dict(JUMPER_GUIDE[exact_native], model=exact_native, supported=True)
    if compact.startswith(("s15", "t15")):
        return {"model": model, "supported": False, "jumper": "", "location": "Unmapped S15/T15 variant",
                "nand_boot": "Keep the original boot selection", "sd_boot": "Exact model and controller required",
                "notes": "Only exact S15 and T15 BM1391 profiles have reviewed SD candidates; variants cannot inherit them."}
    if any(token in lowered for token in ("cv1835", "cvitek", "cvctrl")):
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Cvitek CV1835 control board",
            "nand_boot": "Vendor eMMC boot chain; DCENT_OS SD/eMMC recovery is not proven.",
            "sd_boot": "No supported DCENT_OS SD-card image path for CV1835 lanes.",
            "notes": "CV1835 is detection-only; no environment override unlocks an artifact, runtime, install, update, or recovery lane.",
        }
    if "s21" in lowered or "amlogic" in lowered:
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Amlogic control board",
            "nand_boot": "Vendor boot chain; DCENT_OS SD-card boot is not implemented.",
            "sd_boot": "No supported DCENT_OS SD-card image path.",
            "notes": "Use runtime-only or guarded rootfs-window lab readiness for Amlogic lanes.",
        }
    if "s19k" in lowered:
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "S19k Pro has AML/CV/XIL variants; exact board required.",
            "nand_boot": "Unknown until the unit is classified by control-board family.",
            "sd_boot": "No generic S19k Pro SD-card guide is safe.",
            "notes": "Use `dcent sdcard matrix` and live probe evidence before choosing any flash path.",
        }
    if "bb" in lowered or "am335" in lowered or "beaglebone" in lowered:
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "AM335x BeagleBone-class control board",
            "nand_boot": "Resident NAND SPL/U-Boot remains in control.",
            "sd_boot": "AM3-BB SD-first work is under investigation and is not a proven generic jumper recipe.",
            "notes": "Use `dcent support --flash-readiness` and the AM3-BB resident-U-Boot image workflow.",
        }
    if "s19j" in lowered:
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Control-board variant must be identified first.",
            "nand_boot": "Unknown until the unit is classified as XIL/Zynq, BB/AM335x, or Amlogic.",
            "sd_boot": "No generic S19j Pro SD-card guide is safe.",
            "notes": "Classify the control board first; S19j Pro variants have different boot chains.",
        }
    if normalized == "s19":
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Plain S19 control-board variant is not sufficient.",
            "nand_boot": "Unknown until the unit is classified as S19 XIL/C71, AML, or BB.",
            "sd_boot": "No generic plain-S19 SD-card guide is safe.",
            "notes": "Use an exact board label such as S19 XIL/C71 only after classification.",
        }

    # Normalize model name. Match longest keys first so "S19 Pro" does not
    # fall through to the generic "S19" entry.
    for key in sorted(JUMPER_GUIDE, key=len, reverse=True):
        if key in {"S15", "T15"}:
            continue
        if key.lower() in model.lower():
            guide = JUMPER_GUIDE[key].copy()
            guide["model"] = key
            guide["supported"] = True
            return guide

    # Default for unknown Zynq models
    return {
        "model": model,
        "supported": True,
        "jumper": "JP4 (typical)",
        "location": "Near the Zynq SoC on the control board",
        "nand_boot": "Default jumper position (pins 1-2)",
        "sd_boot": "Move jumper to alternate position (pins 3-4)",
        "notes": (
            "Look for a 4-pin header near the largest BGA chip on the control board. "
            "The Zynq SoC is usually the biggest chip. Consult your board's silkscreen "
            "markings or D-Central's hardware guide."
        ),
    }
