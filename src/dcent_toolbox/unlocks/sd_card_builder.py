# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""SD card image builder — generate bootable SD cards for Zynq miners.

Creates bootable SD card images for Xilinx Zynq-based miners (S9, S19).
The SD-card boot path is the ~100% locked-Zynq install vector: on parts
whose RSA_EN eFuse is unburned (Antminer Zynq boards), the Zynq BootROM
loads an *unsigned* FSBL from the SD's FAT partition with no signature
verification.

How it works:
  1. SD card has a FAT partition with: BOOT.bin + image.ub
  2. Set JP4 jumper on the control board to SD card boot mode
  3. Insert SD card and power on — boots custom firmware
  4. Zynq BootROM loads FSBL from SD instead of NAND
  5. No signature verification because RSA_EN eFuse is not burned

This tool:
  - Generates the FAT16/FAT32 partition image with boot files
  - Packages BraiinsOS or DCENTos boot components
  - Creates ready-to-flash .img files for dd/Etcher/Rufus
  - Validates boot components before building
  - Reads the built image back and verifies the layout + that every
    boot file landed in the FAT root directory

Robustness — backend selection (UNLOCK-5, Wave-3 locked-install):
  Because this is the highest-reliability locked-Zynq vector, the builder
  prefers battle-tested external tooling when it is available on the host
  and silently falls back to a pure-Python no-dependency writer otherwise:

    1. ``mtools`` (``mkfs.vfat`` + ``mmd``/``mcopy``) — the most robust
       path; a real mkdosfs filesystem + a real FAT driver copying files in.
    2. ``pyfatfs`` (pure-Python FAT driver, pip-installable) — robust,
       no external binaries.
    3. hand-rolled FAT16/FAT32 writer — the always-available no-deps fallback
       that DCENT shipped originally; sufficient for the BootROM which
       only needs to find BOOT.bin in the FAT root.

  After any backend writes the image, a readback/verify pass re-opens the
  produced ``.img`` and confirms (a) the MBR partition table + signature,
  (b) the FAT BPB geometry and VBR signature, and (c) that each requested
  boot file has a directory entry. ``fsck.fat`` is used for the FAT check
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

from dcent_toolbox.core.staging_preflight import (
    StagingSpaceError,
    require_local_staging_space,
)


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
        # SD-ADV-L5: the proven S9 selector discipline is JP4 LEFT (the
        # am1 evidence: build_sd_image.sh boot banner 'move JP4 jumper to
        # LEFT' + the boot_rail_atlas am1 row 'JP4 jumper LEFT …
        # boot-selection position per controller'). Fixed pin numbers
        # (1-2/3-4) were never independently established — do not state
        # them; record the original position before moving anything.
        "jumper": "JP4",
        "location": "4-pin header near the Zynq SoC; exact orientation is per controller revision",
        "nand_boot": "Restore the original JP4 position you recorded before the SD trial (the strapped-NAND + inserted-card fallback does NOT work)",
        "sd_boot": "Move the JP4 jumper to the LEFT position (the evidenced am1-s9 SD position; quickstart-native-am1-sd.md: position is per controller)",
        "notes": "JP4-LEFT is the proven SD position on the am1-s9 fleet; some S9 boards label the header differently. Do not trust fixed pin numbers — find the 4-pin header near the Zynq chip and follow the per-controller quickstart.",
        "selector_positions_verified": True,
    },
    "S9i": {
        "jumper": "JP4",
        "location": "Same JP4 4-pin header as S9; orientation per controller revision",
        "nand_boot": "Restore the original recorded JP4 position after the SD trial",
        "sd_boot": "JP4 LEFT (the evidenced am1 SD position)",
        "notes": "Identical controller class to S9 — same JP4-LEFT discipline, same per-controller caveat.",
        "selector_positions_verified": True,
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

# SD-ADV-H2 (round-5 adversarial): the S9/T9 family is NOT one control board.
# The held corpus proves a second board class inside the same model labels:
# the else-branch C5 board of the dual-board S9/T9-era stock packages is an
# Altera/Intel Cyclone V SoC-FPGA (socfpga_cyclone5 machine string,
# soc_system.rbf bitstream, u-boot.scr, FAT16 type-0x0B first partition), and
# the held Bitmain S9-20160607 recovery SD is ITS recovery media
# (sha256 f2472535d46f6f9e28a2e68dff57300779b3fa9b3f766903c4429220b7b29496).
# The C5 class left the S9 update set by 2019 (payload dirs empty in every
# held 2019 package, "this is not for c5"). A C5 board can never boot a Zynq
# BOOT.bin card, so the classic JP4 advice is wrong for it — the guide must
# refuse by board class, not green-light everything S9-shaped.
S9_C5_RECOVERY_IMAGE_SHA256 = "f2472535d46f6f9e28a2e68dff57300779b3fa9b3f766903c4429220b7b29496"
_C5_BOARD_MARKERS = ("cyclone", "altera", "socfpga", "c5 board", "c5-board")
_AM1_XILINX_MARKERS = ("xilinx", "zynq", "7010", "am1")

#: Model spellings that name the Xilinx Zynq-7010 (AM1) controller class of
#: the S9/T9 family, where the JP4 boot-selector advice is the evidenced one.
_S9_XILINX_CLASSIFIED_PREFIXES = ("am1-s9", "am1-t9")


def _s9_family_label(compact: str) -> bool:
    """True for S9/T9-family model shapes (s9, s9i, s9d, t9, t9plus, …).

    Substring semantics on the compacted label: anything S9-shaped routes
    through the C5/Xilinx discriminator, including vendor suffix spellings
    the exact tables never enumerated.
    """
    return "s9" in compact or "t9" in compact


def _c5_classified(lowered: str) -> bool:
    """The label itself names the Cyclone V (C5) control-board class.

    Only consulted for S9/T9-family labels, where a bare ``c5`` token or any
    explicit Cyclone/Altera/socfpga naming identifies the second board class.
    """
    compact = lowered.replace(" ", "").replace("-", "")
    return (
        any(marker in lowered for marker in _C5_BOARD_MARKERS)
        or "c5" in compact
    )


def _am1_xilinx_classified(normalized: str, lowered: str) -> bool:
    """The label names the Xilinx Zynq-7010 (AM1) controller class."""
    if normalized.startswith(_S9_XILINX_CLASSIFIED_PREFIXES):
        return True
    return any(marker in lowered for marker in _AM1_XILINX_MARKERS)


def _s9_c5_refusal(model: str) -> dict:
    """Refuse a C5/Cyclone-V S9-family board with the discriminator named."""
    return {
        "model": model,
        "supported": False,
        "discriminator": "s9-c5-cyclone-v",
        "jumper": "",
        "location": "Altera/Intel Cyclone V (C5) SoC-FPGA control board",
        "nand_boot": "Keep the existing boot selection; this board class has no JP4 Zynq selector.",
        "sd_boot": (
            "No DCENT_OS SD-card target exists for C5 boards: their boot chain is "
            "soc_system.rbf + u-boot.scr, never a Zynq BOOT.bin card."
        ),
        "notes": (
            "S9/T9-family units shipped on two control boards. This one is the C5 "
            "(Cyclone V) class — proven by the held Bitmain S9 recovery SD "
            f"(sha256 {S9_C5_RECOVERY_IMAGE_SHA256[:16]}…), which is C5-only recovery media. "
            "The Xilinx JP4 advice cannot ever boot it. The C5 class left the S9 "
            "update set by 2019 (empty payload dirs in every held 2019 package, "
            "'this is not for c5'). Classify the unit with dcent controlboard-route "
            "--fingerprint-json <controller-facts.json> before choosing any flash path."
        ),
        "selector_positions_verified": False,
    }


def _s9_classify_first_refusal(model: str) -> dict:
    """Refuse an unclassified S9/T9-family label until the board is known."""
    return {
        "model": model,
        "supported": False,
        "discriminator": "s9-board-class-required",
        "jumper": "",
        "location": "S9/T9 family has two control-board classes; identify the exact one first.",
        "nand_boot": "Unknown until the unit is classified as Xilinx AM1 (Zynq-7010) or C5 (Cyclone V).",
        "sd_boot": "No generic S9 SD-card guide is safe across both board classes.",
        "notes": (
            "A model label alone does not identify its control board: the S9/T9-era "
            "stock packages are dual-board, dispatching on /usr/bin/ctrl_bd 'XILINX', "
            "and the else-branch C5 (Cyclone V) board boots soc_system.rbf media a "
            "Zynq card can never satisfy. Use an AM1-classified label (for example "
            "am1-s9i) or dcent controlboard-route --fingerprint-json "
            "<controller-facts.json> for an exact route before any selector move."
        ),
        "selector_positions_verified": False,
    }


# Known boot file requirements per platform
BOOT_FILES_REQUIRED = {
    "zynq": {
        "required": ["BOOT.bin"],  # FSBL + bitstream + U-Boot (Xilinx bootgen output)
        "optional": ["image.ub"],  # FIT image (kernel + DTB + ramdisk)
        "alt_kernel": ["uImage", "devicetree.dtb", "uramdisk.image.gz"],  # Alternative layout
        # Imported by the held 2014.01 U-Boot before its default ``sdboot``
        # K/R/D loads. ``system.bit`` is needed only when that environment
        # explicitly programs the PL (the S9 private-beta legacy flow does).
        "boot_environment": ["uEnv.txt"],
        "fpga_payload": ["system.bit"],
    },
}

# All backends share the MBR alignment and FAT type selection. Filesystem
# metadata and allocation may differ; they are not byte-identical backends.
# SD-ADV-M2: none of them may bind the host wall clock. The hand-rolled
# writer is deterministic by construction (fixed 1980 FAT epoch, pinned
# volume id); mtools is normalized at invocation (--invariant, -i); the
# pyfatfs backend is normalized after the fact
# (_normalize_fat_backend_determinism) — a backend that cannot be made
# clock-free demotes itself rather than shipping time-derived bytes.
SECTOR_SIZE = 512
PARTITION_START_SECTOR = 2048  # 1 MiB alignment
FAT32_PARTITION_TYPE = 0x0C  # FAT32 with LBA addressing
FAT16_PARTITION_TYPE = 0x0E  # FAT16 with LBA addressing
FAT32_MIN_CLUSTERS = 65525
MIN_IMAGE_MB = 32
MAX_IMAGE_MB = 512
MAX_BOOT_FILE_BYTES = 128 * 1024 * 1024
_FAT_VOLUME_ID = 0x44434E54
_FAT_VOLUME_LABEL = b"DCENTOS SD "
_FAT_EPOCH = 315532800  # 1980-01-01 UTC, first representable FAT date.


def _fat_geometry(part_sectors: int, *, fat_bits: int | None = None) -> tuple[int, int, int]:
    """Return (FAT bits, sectors per cluster, sectors per FAT).

    FAT type is defined by the number of data clusters, not its BPB label.
    A 32 MiB disk minus its 1 MiB MBR gap cannot contain 65,525 FAT32
    clusters even at one sector per cluster. Use FAT16 there, preserving
    that supported image size instead of emitting a mislabeled FAT32.
    The two FAT copies and fixed FAT16 root directory count against space.
    """
    for bits in ((32, 16) if fat_bits is None else (fat_bits,)):
        reserved = 32 if bits == 32 else 1
        root_sectors = 0 if bits == 32 else 32
        entries_per_sector = SECTOR_SIZE * 8 // bits
        for sectors_per_cluster in ((8, 4, 2, 1) if bits == 32 else (1, 2, 4, 8)):
            numerator = part_sectors - reserved - root_sectors + 2 * sectors_per_cluster
            denominator = entries_per_sector * sectors_per_cluster + 2
            fat_sectors = max((numerator + denominator - 1) // denominator, 1)
            clusters = (
                part_sectors - reserved - root_sectors - 2 * fat_sectors
            ) // sectors_per_cluster
            if bits == 32 and clusters >= FAT32_MIN_CLUSTERS:
                return bits, sectors_per_cluster, fat_sectors
            if bits == 16 and 4085 <= clusters < FAT32_MIN_CLUSTERS:
                return bits, sectors_per_cluster, fat_sectors
        if fat_bits == 32:
            # The explicit low-level FAT32 formatter is also used by small
            # parser fixtures. Production type selection never takes this.
            return bits, sectors_per_cluster, fat_sectors
    raise ValueError("partition is too small for a FAT16/FAT32 boot filesystem")


def _fat_datetime() -> tuple[int, int]:
    """Stable UTC FAT timestamps, optionally selected by SOURCE_DATE_EPOCH."""
    try:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH", str(_FAT_EPOCH)))
    except ValueError as exc:
        raise ValueError("SOURCE_DATE_EPOCH must be an integer") from exc
    # FAT dates run from 1980 through 2107, in two-second increments.
    now = time.gmtime(min(max(epoch, _FAT_EPOCH), 4354819198))
    fat_time = (now.tm_hour << 11) | (now.tm_min << 5) | (now.tm_sec // 2)
    fat_date = ((now.tm_year - 1980) << 9) | (now.tm_mon << 5) | now.tm_mday
    return fat_time, fat_date

# Exact BOOT.BIN carried by the repository's S9 private-beta release and the
# held model-specific S9i/S9j/S9D/T9+ SD-recovery trees. This pins the
# FSBL/DDR/pinmux/U-Boot chain to independently evidenced AM1 packages instead
# of accepting an arbitrary Zynq bootgen file with the same generic header.
#
# Chain provenance (BC-05, BOOT-CHAIN-ADVERSARIAL §2.3/§2.4/§12.3; whole-file
# and partition shas re-verified against the held bytes 2026-11-05): the
# pinned monolith is VNish's own unsigned S9-class BOOT.bin (2,559,264 B;
# Zynq7010.elf + bm_btccv_fpga.bit + u-boot.elf), reused byte-identical
# across every held VNish S9-class SD kit — extractions/vnish-firmware/
# SD-S9-3.9/BOOT.bin ≡ SD-S9Dual-3.8.6/BOOT.bin ≡ SD-T9plus-3.9/BOOT.bin ≡
# extractions/s9/sd_recovery_BOOT.BIN (all four hash 4004015b…). Its
# 2,083,744-B bitstream partition (@0x1d740) is byte-identical to BraiinsOS's
# 2017 bitstream (both sha16 9192d7c9), and its FSBL partition is
# byte-identical to Braiins's 2017 FSBL as well (both sha16 fafd6946) — only
# the u-boot partition differs from Braiins's bos-2017-05-03 monolith
# (8d595fee…). Two vendors (Braiins, VNish) and our T4-witnessed fleet all
# run that same PL design on XIL S9 boards.
#
# Single-chain rationale (the deliberate refusal, BC-05): exactly ONE digest
# is admitted because the chain is T4-witnessed live on the fleet. Braiins's
# own 2022 am1 card boot.bin (79,263 B, 950d19c6…, FSBL-only, re-verified
# 2026-11-05 from firmware-archive/braiins-os_am1-s9_sd_2022-09-27-…-22.08.1-
# plus.img) is intentionally NOT admitted: it is the front half of a SPLIT
# chain whose u-boot.img/fit.itb companions BOOT_FILES_REQUIRED["zynq"] (the
# single-monolith "required": ["BOOT.bin"] contract above) does not carry —
# admitting it means admitting the split chain as a deliberate, tested second
# class, never silently appending a digest here. The stock 2019 S9 chain
# (112dce2e…) is equally unsigned (attr 0x10/0x20 — RSA_EN is unburned across
# this fleet class), so signature posture is not the discriminator between
# chains; live witness is.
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
    method: str  # "fsck.fat" | "pyfatfs" | "handrolled"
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
            name for name in specs.get("alt_kernel", []) if valid_regular(name, alt_magic[name])
        ]
        if len(alt_found) == len(specs.get("alt_kernel", [])):
            found.extend(alt_found)
        else:
            missing.append("image.ub (FIT) or complete uImage/devicetree.dtb/uramdisk.image.gz")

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


def _boot_container_sha256(boot_dir: str | Path) -> tuple[str | None, str]:
    """Locate and SHA256 the staged Zynq boot container (BOOT.bin/BOOT.BIN).

    Single stable fd for lstat/stat/open so a swapped file cannot pass. Used
    by the S9 identity pin and by the generic-builder pin law (SD-ADV-H3) so
    every admission decision names the exact bytes it judged.
    """
    root = Path(boot_dir)
    boot_path = next(
        (path for path in (root / "BOOT.bin", root / "BOOT.BIN") if path.exists()),
        None,
    )
    if boot_path is None or boot_path.is_symlink() or not boot_path.is_file():
        return None, "BOOT.bin must be a regular non-symlink file"
    try:
        before = boot_path.stat()
        if before.st_size <= 0 or before.st_size > MAX_BOOT_FILE_BYTES:
            return None, "BOOT.bin size is outside the bounded artifact policy"
        digest_state = hashlib.sha256()
        with boot_path.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size) != (
                before.st_dev,
                before.st_ino,
                before.st_size,
            ):
                return None, "BOOT.bin identity changed while opening"
            while chunk := handle.read(1024 * 1024):
                digest_state.update(chunk)
        return digest_state.hexdigest(), ""
    except OSError as exc:
        return None, f"cannot read BOOT.bin: {exc}"


def validate_s9_boot_identity(boot_dir: str | Path) -> tuple[bool, str]:
    """Pin an otherwise valid bundle to the evidenced AM1/S9 boot chain."""
    digest, problem = _boot_container_sha256(boot_dir)
    if digest is None:
        return False, "S9 " + problem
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
    allow_unpinned_boot: str | None = None,
) -> SDCardImage:
    """Build a bootable SD card image from boot files.

    Creates a raw disk image with:
      - MBR partition table
      - Single FAT partition (FAT16 at 32/33 MiB; FAT32 above that)
      - Boot files copied to root

    The writer backend is auto-selected for robustness (mtools > pyfatfs >
    hand-rolled). Backends share the partition alignment and FAT type;
    their allocation and filesystem metadata need not match. Mtools and
    hand-rolled output is reproducible with fixed inputs and tool versions,
    using SOURCE_DATE_EPOCH (default 1980-01-01 UTC). Pass ``backend=`` to
    pin one (e.g. ``"handrolled"`` for a deterministic no-deps build); an
    unavailable forced backend falls back to selection rather than failing.

    When ``verify`` is True (default) the produced image is re-opened and
    checked: MBR table + signature, FAT16/FAT32 BPB geometry, and a directory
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
        allow_unpinned_boot: SD-ADV-H3 pin law — for targets OUTSIDE the
            SHA-pinned ``S9_BOOT_CHAIN_TARGETS`` set the build refuses any
            Zynq-header BOOT.bin at the door by default (a green build plus a
            green FAT readback previously proved nothing about whether the
            chain could ever boot that board). Pass the exact staged boot
            file name (e.g. ``"BOOT.bin"``) to deliberately admit one named
            unpinned boot chain; the name must match the staged file. The
            pinned S9 set never admits an override.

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
    else:
        # SD-ADV-H3 pin law: outside the evidenced S9 boot set the generic
        # builder used to accept ANY Zynq-header BOOT.bin — an operator
        # supplying an S19/C71 chain for an "S19"-shaped target got a green
        # build and a green readback for a card that could never boot the
        # board. Refuse at the door unless an explicit override names the
        # exact unpinned boot file being admitted.
        staged_boot = next(
            (name for name in found if name.upper() == "BOOT.BIN"), ""
        )
        digest, _problem = _boot_container_sha256(boot_dir)
        named = allow_unpinned_boot.strip() if isinstance(allow_unpinned_boot, str) else ""
        if not staged_boot or named != staged_boot:
            raise ValueError(
                "unpinned boot chain refused at the door: target "
                f"{target_model!r} is outside the SHA-pinned AM1/S9 boot set "
                "(S9_BOOT_CHAIN_TARGETS), and a Zynq header alone does not "
                "prove this chain can boot that board. For a deliberate "
                "unpinned lab build, pass allow_unpinned_boot="
                f"{staged_boot!r} naming the exact staged boot file"
                + (f" (its sha256 is {digest})" if digest else "")
                + ". The pinned S9 targets are unaffected."
            )

    try:
        requested_image_mb = int(image_size_mb)
    except (TypeError, ValueError) as exc:
        raise ValueError("image_size_mb must be an integer") from exc
    if requested_image_mb > MAX_IMAGE_MB:
        raise ValueError(f"image_size_mb exceeds the {MAX_IMAGE_MB} MiB safety limit")
    image_size = max(requested_image_mb, MIN_IMAGE_MB) * 1024 * 1024  # bytes

    input_paths = [boot_dir / name for name in found]
    _refuse_unsafe_image_output(output_path, input_paths)

    # F-05 staging preflight: the builder materializes the FULL image
    # (image_size bytes) on the host before any backend can write it;
    # refuse with exact numbers when the output filesystem cannot hold
    # it. Conservative: an existing output file's freed bytes are NOT
    # credited (backends rebuild the image in place).
    try:
        require_local_staging_space(output_path.parent, image_size)
    except StagingSpaceError as exc:
        raise ValueError(str(exc)) from exc

    tools = detect_sd_tools()
    chosen = select_builder_backend(tools, force=backend)

    output_path.parent.mkdir(parents=True, exist_ok=True)

    # Build the byte payloads once; the hand-rolled + mtools/pyfatfs paths
    # both write the same set of files into the FAT root.
    file_payloads: list[tuple[str, bytes]] = []
    for boot_file in found:
        file_path = boot_dir / boot_file
        if file_path.is_file():
            try:
                if file_path.stat().st_size > MAX_BOOT_FILE_BYTES:
                    raise ValueError(
                        f"boot file exceeds {MAX_BOOT_FILE_BYTES} byte safety limit: {file_path}"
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
                raise ValueError(f"refusing multiply-linked SD image output: {output_path}")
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
                raise ValueError(f"refusing SD image output that aliases boot input: {source}")
        except OSError as exc:
            raise ValueError(f"cannot compare SD image output safely: {exc}") from exc


def _build_image_handrolled(
    output_path: Path,
    image_size: int,
    file_payloads: list[tuple[str, bytes]],
) -> None:
    """No-dependency pure-Python FAT16/FAT32 image writer.

    Always available. Sufficient for the Zynq BootROM, which only needs to
    find BOOT.bin in the FAT root directory.
    """
    total_sectors = image_size // SECTOR_SIZE
    img = bytearray(image_size)

    partition_start_sector = PARTITION_START_SECTOR
    partition_sectors = total_sectors - partition_start_sector

    # MBR partition entry (at offset 446): bootable FAT, LBA addressing.
    # SD-ADV-L3 (accepted divergence): the generic builder's MBR rows carry
    # CHS 00 00 00 while the native DCENT lanes pin fe:ff:ff and every
    # vendor card writes real CHS. Tolerated: all loaders here are LBA
    # (Zynq ROM + stock U-Boot read the LBA fields only) — do not "fix" the
    # bytes without re-proving boot on every consumer of this builder.
    fat_bits, _, _ = _fat_geometry(partition_sectors)
    mbr_entry = struct.pack(
        "<BBBBBBBBII",
        0x80,  # Status: bootable
        0,
        0,
        0,  # CHS start (not used with LBA)
        FAT32_PARTITION_TYPE if fat_bits == 32 else FAT16_PARTITION_TYPE,
        0,
        0,
        0,  # CHS end (not used with LBA)
        partition_start_sector,  # LBA start
        partition_sectors,  # LBA size
    )
    img[446 : 446 + 16] = mbr_entry
    img[510] = 0x55  # MBR signature
    img[511] = 0xAA

    if fat_bits == 32:
        _build_fat32(img, partition_start_sector, partition_sectors, SECTOR_SIZE)
    else:
        _build_fat16(img, partition_start_sector, partition_sectors)

    for name, data in file_payloads:
        _write_fat32_file(img, partition_start_sector, SECTOR_SIZE, name, data)

    if fat_bits == 32:
        _refresh_fat32_fsinfo(img, partition_start_sector, SECTOR_SIZE)

    output_path.write_bytes(bytes(img))


def _write_mbr(img: bytearray, image_size: int) -> None:
    """Write the standard single-FAT-partition MBR into ``img``.

    Same LBA-only law (CHS 00 00 00) as the hand-rolled writer — see the
    SD-ADV-L3 accepted-divergence comment there.
    """
    total_sectors = image_size // SECTOR_SIZE
    partition_sectors = total_sectors - PARTITION_START_SECTOR
    fat_bits, _, _ = _fat_geometry(partition_sectors)
    mbr_entry = struct.pack(
        "<BBBBBBBBII",
        0x80,
        0,
        0,
        0,
        FAT32_PARTITION_TYPE if fat_bits == 32 else FAT16_PARTITION_TYPE,
        0,
        0,
        0,
        PARTITION_START_SECTOR,
        partition_sectors,
    )
    img[446 : 446 + 16] = mbr_entry
    img[510] = 0x55
    img[511] = 0xAA


def _build_image_mtools(
    output_path: Path,
    image_size: int,
    file_payloads: list[tuple[str, bytes]],
) -> None:
    """Robust backend: mkfs.vfat formats the partition, mcopy fills it.

    We carve a raw image, write the MBR ourselves (mtools doesn't manage
    partition tables), format the partition region into its own scratch
    file with ``mkfs.vfat`` and a size-appropriate FAT type, ``mcopy`` the
    boot files into the FAT root, then splice the partition back at the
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
    fat_bits, sectors_per_cluster, _ = _fat_geometry(part_sectors)

    with tempfile.TemporaryDirectory(prefix="dcent-sd-") as td:
        part_path = Path(td) / "part.fat"
        # Pre-size the partition scratch file.
        with open(part_path, "wb") as fh:
            fh.truncate(part_bytes)

        try:
            subprocess.run(
                [
                    mkfs, "--invariant", "-F", str(fat_bits),
                    "-S", str(SECTOR_SIZE), "-s", str(sectors_per_cluster),
                    "-h", str(PARTITION_START_SECTOR), "-i", f"{_FAT_VOLUME_ID:08x}",
                    "-n", _FAT_VOLUME_LABEL.decode("ascii").strip(), str(part_path),
                ],
                check=True,
                capture_output=True,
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
                    check=True,
                    capture_output=True,
                )
            except (subprocess.CalledProcessError, OSError) as exc:
                raise _BackendUnavailable(f"mcopy failed for {name}: {exc}") from exc

        formatted = part_path.read_bytes()

    # Assemble the full image: MBR + gap + formatted FAT partition.
    img = bytearray(image_size)
    _write_mbr(img, image_size)
    end = part_offset + min(len(formatted), part_sectors * SECTOR_SIZE)
    img[part_offset:end] = formatted[: end - part_offset]
    _normalize_fat_root_timestamps(img, PARTITION_START_SECTOR)
    output_path.write_bytes(bytes(img))


def _build_image_pyfatfs(
    output_path: Path,
    image_size: int,
    file_payloads: list[tuple[str, bytes]],
) -> None:
    """Robust pure-Python backend using the pyfatfs FAT driver.

    SD-ADV-M2: this backend's raw output is wall-clock-bound (pyfatfs has
    no ``--invariant``), so the spliced image is passed through
    :func:`_normalize_fat_backend_determinism` — the same volume-id +
    root-timestamp law the mtools backend gets — before it reaches the
    disk. Backends remain deliberately non-byte-identical to each other
    (allocation differs; see the law above ``_build_image_handrolled``);
    this removes only the host wall clock.

    Raises ``_BackendUnavailable`` if pyfatfs isn't importable, its API
    differs from what we expect, or the normalization pass cannot parse
    its own output — so the caller can fall back.
    """
    try:  # pragma: no cover - exercised only when pyfatfs is installed
        from pyfatfs.PyFat import PyFat
        from pyfatfs.PyFatFS import PyFatFS  # noqa: F401
    except Exception as exc:  # pragma: no cover
        raise _BackendUnavailable(f"pyfatfs import failed: {exc}") from exc

    part_offset = PARTITION_START_SECTOR * SECTOR_SIZE
    part_bytes = image_size - part_offset
    fat_bits, _, _ = _fat_geometry(part_bytes // SECTOR_SIZE)

    with tempfile.TemporaryDirectory(prefix="dcent-sd-") as td:  # pragma: no cover
        part_path = Path(td) / "part.fat"
        with open(part_path, "wb") as fh:
            fh.truncate(part_bytes)
        try:
            pf = PyFat()
            pf.mkfs(
                str(part_path),
                fat_type=PyFat.FAT_TYPE_FAT32 if fat_bits == 32 else PyFat.FAT_TYPE_FAT16,
                sector_size=SECTOR_SIZE,
                size=part_bytes,
            )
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
    img[part_offset : part_offset + len(formatted)] = formatted
    # SD-ADV-M2: pyfatfs stamps a wall-clock volume serial and directory
    # timestamps; without this pass the same inputs would produce different
    # bytes on every run and every host. A structural surprise here demotes
    # the backend rather than shipping clock-bound bytes.
    try:
        _normalize_fat_backend_determinism(img, part_offset)
    except Exception as exc:  # noqa: BLE001 — any failure demotes, never ships
        raise _BackendUnavailable(f"pyfatfs output normalization failed: {exc}") from exc
    output_path.write_bytes(bytes(img))


def _normalize_fat_backend_determinism(img: bytearray, part_offset: int) -> None:
    """SD-ADV-M2: strip the host wall clock from a backend-written FAT volume.

    Stamps the pinned volume id into the type-correct BS_VolID slot
    (FAT12/16 carry it at VBR offset 39, FAT32 at 67) and rewrites the FAT
    root directory timestamps with the same SOURCE_DATE_EPOCH-derived
    values the mtools pass uses. This does not make backends
    byte-identical to each other (allocation and metadata differ by
    design); it makes each backend's output deterministic per host and
    inputs.
    """
    if not 0 <= part_offset or part_offset + 512 > len(img):
        raise ValueError("FAT partition offset outside the image")
    if img[part_offset + 54 : part_offset + 62] == b"FAT16   ":
        struct.pack_into("<I", img, part_offset + 39, _FAT_VOLUME_ID)
    elif img[part_offset + 82 : part_offset + 90] == b"FAT32   ":
        struct.pack_into("<I", img, part_offset + 67, _FAT_VOLUME_ID)
    else:
        raise ValueError("backend volume is not a FAT16/FAT32 filesystem")
    _normalize_fat_root_timestamps(img, part_offset // SECTOR_SIZE)


def _normalize_fat_root_timestamps(img: bytearray, part_start: int) -> None:
    """Remove mcopy wall-clock timestamps without changing VFAT name records."""
    offset = part_start * SECTOR_SIZE
    reserved = struct.unpack_from("<H", img, offset + 14)[0]
    num_fats = img[offset + 16]
    root_entries = struct.unpack_from("<H", img, offset + 17)[0]
    fat_size = struct.unpack_from("<H", img, offset + 22)[0]
    fat_size = fat_size or struct.unpack_from("<I", img, offset + 36)[0]
    data_start = offset + (reserved + num_fats * fat_size) * SECTOR_SIZE
    fat_time, fat_date = _fat_datetime()
    chunks: list[tuple[int, int]] = []
    if root_entries:
        chunks.append((data_start, root_entries * 32))
    else:
        cluster_bytes = img[offset + 13] * SECTOR_SIZE
        cluster = struct.unpack_from("<I", img, offset + 44)[0]
        seen: set[int] = set()
        while 2 <= cluster < 0x0FFFFFF8 and cluster not in seen:
            seen.add(cluster)
            chunks.append((data_start + (cluster - 2) * cluster_bytes, cluster_bytes))
            cluster = struct.unpack_from(
                "<I", img, offset + reserved * SECTOR_SIZE + cluster * 4
            )[0] & 0x0FFFFFFF
    for start, length in chunks:
        for entry_off in range(start, start + length, 32):
            first, attr = img[entry_off], img[entry_off + 11]
            if first == 0:
                return
            if first == 0xE5 or attr == 0x0F:
                continue
            img[entry_off + 13] = 0
            for field_offset, value in (
                (14, fat_time), (16, fat_date), (18, fat_date),
                (22, fat_time), (24, fat_date),
            ):
                struct.pack_into("<H", img, entry_off + field_offset, value)


def _build_fat16(img: bytearray, part_start: int, part_sectors: int) -> None:
    """Format the small-image FAT16 case, including its fixed root directory."""
    _, sectors_per_cluster, fat_size = _fat_geometry(part_sectors, fat_bits=16)
    offset = part_start * SECTOR_SIZE
    vbr = bytearray(SECTOR_SIZE)
    vbr[0:3] = b"\xeb\x3c\x90"
    vbr[3:11] = b"DCENT   "
    struct.pack_into("<H", vbr, 11, SECTOR_SIZE)
    vbr[13] = sectors_per_cluster
    struct.pack_into("<H", vbr, 14, 1)
    vbr[16] = 2
    struct.pack_into("<H", vbr, 17, 512)
    struct.pack_into("<H", vbr, 19, part_sectors if part_sectors < 65536 else 0)
    vbr[21] = 0xF8
    struct.pack_into("<H", vbr, 22, fat_size)
    struct.pack_into("<H", vbr, 24, 63)
    struct.pack_into("<H", vbr, 26, 255)
    struct.pack_into("<I", vbr, 28, part_start)
    struct.pack_into("<I", vbr, 32, part_sectors if part_sectors >= 65536 else 0)
    vbr[36] = 0x80
    vbr[38] = 0x29
    struct.pack_into("<I", vbr, 39, _FAT_VOLUME_ID)
    vbr[43:54] = _FAT_VOLUME_LABEL
    vbr[54:62] = b"FAT16   "
    vbr[510:512] = b"\x55\xaa"
    img[offset : offset + SECTOR_SIZE] = vbr
    for fat_num in range(2):
        fat_base = offset + (1 + fat_num * fat_size) * SECTOR_SIZE
        struct.pack_into("<HH", img, fat_base, 0xFFF8, 0xFFFF)
    root_offset = offset + (1 + 2 * fat_size) * SECTOR_SIZE
    img[root_offset : root_offset + 11] = _FAT_VOLUME_LABEL
    img[root_offset + 11] = 0x08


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
    _, sectors_per_cluster, fat_size = _fat_geometry(part_sectors, fat_bits=32)
    reserved_sectors = 32
    num_fats = 2
    backup_boot_sector = 6

    # Volume Boot Record (VBR)
    vbr = bytearray(sector_size)
    vbr[0:3] = b"\xeb\x58\x90"  # Jump + NOP
    vbr[3:11] = b"DCENT   "  # OEM name
    struct.pack_into("<H", vbr, 11, sector_size)  # Bytes per sector
    vbr[13] = sectors_per_cluster
    struct.pack_into("<H", vbr, 14, reserved_sectors)
    vbr[16] = num_fats
    struct.pack_into("<H", vbr, 17, 0)  # Root entry count (0 for FAT32)
    struct.pack_into("<H", vbr, 19, 0)  # Total sectors 16 (0 for FAT32)
    vbr[21] = 0xF8  # Media type (hard disk)
    struct.pack_into("<H", vbr, 22, 0)  # FAT size 16 (0 for FAT32)
    struct.pack_into("<H", vbr, 24, 63)  # Sectors per track
    struct.pack_into("<H", vbr, 26, 255)  # Number of heads
    struct.pack_into("<I", vbr, 28, part_start)  # Hidden sectors
    struct.pack_into("<I", vbr, 32, part_sectors)  # Total sectors 32
    struct.pack_into("<I", vbr, 36, fat_size)  # FAT size 32
    struct.pack_into("<I", vbr, 44, 2)  # Root cluster
    struct.pack_into("<H", vbr, 48, 1)  # FSInfo sector
    struct.pack_into("<H", vbr, 50, backup_boot_sector)  # Backup boot sector
    vbr[66] = 0x29  # Extended boot signature
    struct.pack_into("<I", vbr, 67, _FAT_VOLUME_ID)  # Volume serial (DCNT)
    vbr[71:82] = _FAT_VOLUME_LABEL
    vbr[82:90] = b"FAT32   "  # FS type
    vbr[510] = 0x55
    vbr[511] = 0xAA

    img[offset : offset + sector_size] = vbr
    backup_offset = offset + backup_boot_sector * sector_size
    img[backup_offset : backup_offset + sector_size] = vbr

    # Initialize FAT tables (both copies)
    fat_offset = offset + reserved_sectors * sector_size
    for fat_num in range(num_fats):
        fat_base = fat_offset + fat_num * fat_size * sector_size
        # FAT32 first 3 entries
        struct.pack_into("<I", img, fat_base, 0x0FFFFFF8)  # Media descriptor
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
    label[0:11] = _FAT_VOLUME_LABEL
    label[11] = 0x08
    img[data_start : data_start + 32] = label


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
    img[fsinfo_offset : fsinfo_offset + SECTOR_SIZE] = fsinfo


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
    """Write a file to a FAT16/FAT32 root directory (legacy helper name).

    Writes each file into sequential clusters after the root directory.
    Sufficient for the Zynq BootROM which just needs to find BOOT.bin.

    SD-VALIDATE (2026-11-03): names that do not round-trip through DOS 8.3
    (``devicetree.dtb``, ``uramdisk.image.gz``, ...) are now stored the same
    way the robust backends (mtools / pyfatfs) and every proven-booting
    vendor card store them: a VFAT long-file-name entry set (checksum-bound)
    followed by a generated numeric-tail 8.3 alias. Before this, the
    hand-rolled writer silently stored a truncated lossy name
    (``DEVICETDTB``) that no uEnv/boot script referencing the real name
    could ever load, and the mtools backend's correct LFN output then FAILED
    the hand-rolled readback matcher — i.e. the most robust backend could
    not build the documented alt-kernel layout at all.
    """
    offset = part_start * sector_size

    # Read BPB parameters
    sectors_per_cluster = img[offset + 13]
    reserved_sectors = struct.unpack_from("<H", img, offset + 14)[0]
    num_fats = img[offset + 16]
    root_entries = struct.unpack_from("<H", img, offset + 17)[0]
    fat_bits = 16 if root_entries else 32
    fat_size = struct.unpack_from("<H", img, offset + 22)[0]
    fat_size = fat_size or struct.unpack_from("<I", img, offset + 36)[0]
    root_sectors = (root_entries * 32 + sector_size - 1) // sector_size

    cluster_size = sectors_per_cluster * sector_size
    root_start = offset + (reserved_sectors + num_fats * fat_size) * sector_size
    data_start = root_start + root_sectors * sector_size
    fat_offset = offset + reserved_sectors * sector_size
    total_sectors = struct.unpack_from("<H", img, offset + 19)[0]
    total_sectors = total_sectors or struct.unpack_from("<I", img, offset + 32)[0]
    data_clusters = (
        total_sectors - reserved_sectors - num_fats * fat_size - root_sectors
    ) // sectors_per_cluster
    fat_entry_format = "<H" if fat_bits == 16 else "<I"
    fat_entry_bytes = fat_bits // 8

    def fat_entry(cluster: int) -> int:
        return struct.unpack_from(
            fat_entry_format, img, fat_offset + cluster * fat_entry_bytes
        )[0] & (0xFFFF if fat_bits == 16 else 0x0FFFFFFF)

    def set_fat_entry(cluster: int, value: int) -> None:
        for fat_num in range(num_fats):
            fat_base = fat_offset + fat_num * fat_size * sector_size
            struct.pack_into(
                fat_entry_format, img, fat_base + cluster * fat_entry_bytes, value
            )

    # FAT16 has a fixed directory. FAT32's root is a normal cluster chain;
    # it must grow when smaller, spec-correct clusters exhaust its first
    # 16 directory slots. Directory slots may span non-adjacent clusters.
    root_clusters: list[int] = []
    if root_entries:
        root_offsets = list(range(root_start, root_start + root_entries * 32, 32))
    else:
        cluster = struct.unpack_from("<I", img, offset + 44)[0]
        seen_clusters: set[int] = set()
        root_offsets = []
        while cluster < 0x0FFFFFF8:
            if cluster < 2 or cluster >= data_clusters + 2 or cluster in seen_clusters:
                raise ValueError("invalid FAT32 root directory chain")
            seen_clusters.add(cluster)
            root_clusters.append(cluster)
            start = data_start + (cluster - 2) * cluster_size
            root_offsets.extend(range(start, start + cluster_size, 32))
            cluster = fat_entry(cluster)

    # Collect the existing root names so a generated LFN alias stays unique.
    taken_short_names: set[str] = set()
    for entry_off in root_offsets:
        first = img[entry_off]
        if first in (0x00, 0xE5):
            continue
        attr = img[entry_off + 11]
        if attr == 0x0F or attr & 0x08:
            continue
        taken_short_names.add(bytes(img[entry_off : entry_off + 11]).decode("latin-1"))

    # Find empty directory slot(s) in the root directory for LFN + 8.3 entry.
    if _fits_short_name(filename):
        short_display = filename.upper()
        lfn_entries: list[bytes] = []
    else:
        short_display = _lfn_alias_for(filename, taken_short_names)
        lfn_entries = _encode_lfn_entries(filename, _fat_short_name(short_display).encode("ascii"))
    entries_needed = len(lfn_entries) + 1
    entry_offsets: list[int] = []
    while not entry_offsets:
        free_run: list[int] = []
        for entry_off in root_offsets:
            if img[entry_off] in (0x00, 0xE5):
                free_run.append(entry_off)
                if len(free_run) == entries_needed:
                    entry_offsets = free_run
                    break
            else:
                free_run = []
        if entry_offsets:
            break
        if root_entries:
            raise ValueError(f"FAT root directory has no contiguous free slot for {filename!r}")
        new_cluster = next(
            (cluster for cluster in range(2, data_clusters + 2) if fat_entry(cluster) == 0),
            None,
        )
        if new_cluster is None:
            raise ValueError(f"FAT filesystem has no free root-directory cluster for {filename!r}")
        set_fat_entry(root_clusters[-1], new_cluster)
        set_fat_entry(new_cluster, 0x0FFFFFFF)
        root_clusters.append(new_cluster)
        start = data_start + (new_cluster - 2) * cluster_size
        img[start : start + cluster_size] = bytes(cluster_size)
        root_offsets.extend(range(start, start + cluster_size, 32))

    # Build 8.3 filename
    name_upper = short_display
    if "." in name_upper:
        base, ext = name_upper.rsplit(".", 1)
        short_name = base[:8].ljust(8) + ext[:3].ljust(3)
    else:
        short_name = name_upper[:8].ljust(8) + "   "

    # Allocate clusters for file data
    clusters_needed = (len(data) + cluster_size - 1) // cluster_size
    first_cluster = 0
    free_run = 0
    for cluster in range(2, data_clusters + 2) if clusters_needed else ():
        used = fat_entry(cluster)
        free_run = 0 if used else free_run + 1
        if free_run == clusters_needed:
            first_cluster = cluster - clusters_needed + 1
            break
    if clusters_needed and not first_cluster:
        raise ValueError(f"FAT filesystem has no free cluster run for {filename!r}")

    # Scan the FAT instead of truncating prior directory cluster numbers
    # to 16 bits; FAT32 files can start beyond cluster 65535.
    for i in range(clusters_needed):
        cluster = first_cluster + i
        next_cluster = cluster + 1 if i < clusters_needed - 1 else (1 << fat_bits) - 1
        if fat_bits == 32:
            next_cluster &= 0x0FFFFFFF
        set_fat_entry(cluster, next_cluster)

    # Write directory entry
    entry = bytearray(32)
    entry[0:11] = short_name.encode("ascii")[:11]
    entry[11] = 0x20  # Archive attribute
    # Creation time/date
    fat_time, fat_date = _fat_datetime()
    struct.pack_into("<H", entry, 14, fat_time)
    struct.pack_into("<H", entry, 16, fat_date)
    struct.pack_into("<H", entry, 18, fat_date)
    struct.pack_into("<H", entry, 22, fat_time)
    struct.pack_into("<H", entry, 24, fat_date)
    struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
    struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<I", entry, 28, len(data))

    # LFN entries precede the 8.3 entry on disk.
    for entry_off, record in zip(entry_offsets, [*lfn_entries, bytes(entry)]):
        img[entry_off : entry_off + 32] = record

    # Write file data to clusters
    file_offset = data_start + (first_cluster - 2) * cluster_size
    img[file_offset : file_offset + len(data)] = data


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


def _fits_short_name(filename: str) -> bool:
    """True when ``filename`` round-trips losslessly through 8.3.

    A name that survives the :func:`_fat_short_name` transform unchanged
    (modulo case and a single trailing-dot extension) needs no LFN entry:
    every backend stores it as a plain short name, and readers that do not
    understand VFAT long names (some 2014-era U-Boot builds) still see it.
    """
    compact = filename.upper()
    if "." in compact:
        base, ext = compact.rsplit(".", 1)
    else:
        base, ext = compact, ""
    if len(base) > 8 or len(ext) > 3 or "." in base:
        return False
    return (base.ljust(8) + ext.ljust(3)) == _fat_short_name(filename)


# Characters legal in an SFN name part (FAT spec): upper-case letters,
# digits, and the symbol set below. Everything else is stripped when an LFN
# alias is generated.
_SFN_SYMBOLS = frozenset("!#$%&'()-@^_`{}~")


def _sfn_filter(text: str) -> str:
    return "".join(ch for ch in text.upper() if ch.isalnum() and ch.isascii() or ch in _SFN_SYMBOLS)


def _fat_short_name_checksum(short_name: bytes) -> int:
    """Classic VFAT checksum of the 11-byte short name (for LFN entries)."""
    checksum = 0
    for byte in short_name:
        checksum = (((checksum & 1) << 7) + (checksum >> 1) + byte) & 0xFF
    return checksum


def _lfn_alias_for(filename: str, taken: set[str]) -> str:
    """Return a unique DOS 8.3 alias for a long file name.

    Follows the standard numeric-tail algorithm (BASE~1.EXT): the first six
    legal characters of the base plus ``~N`` (N growing until unique against
    ``taken``), and the first three of the extension. This is the same shape
    mkfs.vfat / mtools generate, so a hand-rolled image and an mtools image
    carry the same names for the same inputs.
    """
    name_upper = filename.upper()
    if "." in name_upper:
        base, ext = name_upper.rsplit(".", 1)
    else:
        base, ext = name_upper, ""
    base = _sfn_filter(base)[:8] or "FILE"
    ext = _sfn_filter(ext)[:3]
    prefix = base[:6]
    for tail in range(1, 9):
        candidate = f"{prefix}~{tail}{('.' + ext) if ext else ''}"
        short = _fat_short_name(candidate)
        if short not in taken:
            return candidate
    for tail in range(10, 100):
        candidate = f"{prefix[:5]}~{tail}{('.' + ext) if ext else ''}"
        short = _fat_short_name(candidate)
        if short not in taken:
            return candidate
    raise ValueError(f"cannot derive a unique 8.3 alias for {filename!r}")


def _encode_lfn_entries(long_name: str, short_name_11: bytes) -> list[bytes]:
    """Encode one file's VFAT LFN entries (reverse-order, checksum-bound).

    Returns the 32-byte entries in DISK ORDER (highest sequence first, the
    0x40-terminated logical last entry leading), exactly as FAT specifies:
    LFN entries precede their 8.3 entry, ordered N..1.
    """
    if len(long_name) > 255:
        raise ValueError("long file name exceeds the 255-character FAT limit")
    utf16 = long_name.encode("utf-16-le") + b"\x00\x00"
    if len(utf16) % 26:  # pad final chunk with 0xFFFF
        utf16 += b"\xff\xff" * ((26 - (len(utf16) % 26)) // 2)
    chars = [utf16[i : i + 26] for i in range(0, len(utf16), 26)]
    sequence_total = len(chars)
    if sequence_total > 20:
        raise ValueError("long file name exceeds the 20-entry LFN limit")
    checksum = _fat_short_name_checksum(short_name_11)
    entries = []
    for sequence in range(sequence_total, 0, -1):
        chunk = chars[sequence - 1]
        entry = bytearray(32)
        entry[0] = sequence | (0x40 if sequence == sequence_total else 0)
        entry[1:11] = chunk[0:10]
        entry[11] = 0x0F
        entry[12] = 0
        entry[13] = checksum
        entry[14:26] = chunk[10:22]
        entry[26:28] = b"\x00\x00"
        entry[28:32] = chunk[22:26]
        entries.append(bytes(entry))
    return entries


def validate_image_layout(image_path: str | Path) -> LayoutResult:
    """Verify the MBR and FAT16/FAT32 BPB geometry of an .img.

    Pure local byte inspection — no external tools, no device contact.
    Checks:
      * MBR boot signature 0x55AA at offset 510-511.
      * The first partition entry is a FAT16/FAT32-LBA type at the expected
        1 MiB-aligned start sector with a non-zero size.
      * The FAT Volume Boot Record at the partition start carries the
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

            entry = mbr[446 : 446 + 16]
            part_type = entry[4]
            start_sector = struct.unpack_from("<I", entry, 8)[0]
            size_sectors = struct.unpack_from("<I", entry, 12)[0]
            if part_type not in (FAT16_PARTITION_TYPE, FAT32_PARTITION_TYPE):
                return LayoutResult(
                    False,
                    f"partition type 0x{part_type:02X} is neither FAT16-LBA nor FAT32-LBA",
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
                    False,
                    "partition size is zero sectors",
                    partition_start_sector=start_sector,
                    partition_type=part_type,
                )

            fh.seek(start_sector * SECTOR_SIZE)
            vbr = fh.read(SECTOR_SIZE)
            if len(vbr) < SECTOR_SIZE or vbr[510] != 0x55 or vbr[511] != 0xAA:
                return LayoutResult(
                    False,
                    "missing FAT VBR signature 0x55AA at partition start",
                    partition_start_sector=start_sector,
                    partition_type=part_type,
                )
            bytes_per_sector = struct.unpack_from("<H", vbr, 11)[0]
            sectors_per_cluster = vbr[13]
            reserved = struct.unpack_from("<H", vbr, 14)[0]
            num_fats = vbr[16]
            root_entries = struct.unpack_from("<H", vbr, 17)[0]
            total_sectors = struct.unpack_from("<H", vbr, 19)[0]
            total_sectors = total_sectors or struct.unpack_from("<I", vbr, 32)[0]
            fat_sectors = struct.unpack_from("<H", vbr, 22)[0]
            fat_bits = 16 if root_entries else 32
            fat_sectors = fat_sectors or struct.unpack_from("<I", vbr, 36)[0]
            if (
                bytes_per_sector != SECTOR_SIZE
                or sectors_per_cluster not in (1, 2, 4, 8, 16, 32, 64, 128)
                or reserved < 1 or num_fats not in (1, 2) or fat_sectors < 1
                or total_sectors < 1 or total_sectors > size_sectors
                or (start_sector + size_sectors) * SECTOR_SIZE > image_path.stat().st_size
            ):
                return LayoutResult(False, "invalid or truncated FAT BPB geometry")
            root_sectors = (root_entries * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE
            data_sectors = total_sectors - reserved - num_fats * fat_sectors - root_sectors
            clusters = data_sectors // sectors_per_cluster
            type_ok = (
                FAT32_MIN_CLUSTERS <= clusters < 0x0FFFFFF5
                if fat_bits == 32 else 4085 <= clusters < FAT32_MIN_CLUSTERS
            )
            expected_type = FAT32_PARTITION_TYPE if fat_bits == 32 else FAT16_PARTITION_TYPE
            if (
                not type_ok or part_type != expected_type
                or fat_sectors * SECTOR_SIZE // (fat_bits // 8) < clusters + 2
            ):
                return LayoutResult(False, f"FAT{fat_bits} cluster count/table mismatch ({clusters} clusters)")
            label_offset = 71 if fat_bits == 32 else 43
            label = bytes(vbr[label_offset : label_offset + 11]).decode("latin-1", "replace").strip()
            return LayoutResult(
                True,
                f"MBR + FAT{fat_bits} VBR OK (start sector {start_sector}, {clusters} clusters)",
                partition_start_sector=start_sector,
                partition_type=part_type,
                fat_label=label,
            )
    except OSError as exc:
        return LayoutResult(False, f"cannot read image: {exc}")


def _list_fat_root_names(image_path: Path, part_start_sector: int) -> list[tuple[str, str]]:
    """Parse the FAT16/FAT32 root directory and return ``(short, long)`` names.

    Derives FAT geometry from the on-disk VBR/BPB so it works regardless of
    which backend formatted the partition (hand-rolled / mkfs.vfat /
    pyfatfs). Follows the root-directory cluster chain. LFN (0x0F attr)
    sequences are reconstructed into the long name they encode (checksum
    validated against the following 8.3 entry); deleted (0xE5) and
    volume-label (0x08) entries are skipped.

    SD-VALIDATE (2026-11-03): the historical parser returned ONLY the 8.3
    short names, so images written by the mtools / pyfatfs backends (which
    store long names as VFAT LFN + generated alias — exactly like every
    proven-booting vendor card) could never match a long expected name such
    as ``devicetree.dtb``; the readback verifier then failed builds that
    were actually correct.
    """
    with open(image_path, "rb") as fh:
        part_off = part_start_sector * SECTOR_SIZE
        fh.seek(part_off)
        vbr = fh.read(SECTOR_SIZE)
        bytes_per_sector = struct.unpack_from("<H", vbr, 11)[0] or SECTOR_SIZE
        sectors_per_cluster = vbr[13] or 1
        reserved_sectors = struct.unpack_from("<H", vbr, 14)[0]
        num_fats = vbr[16] or 1
        root_entries = struct.unpack_from("<H", vbr, 17)[0]
        fat_size = struct.unpack_from("<H", vbr, 22)[0]
        fat_size = fat_size or struct.unpack_from("<I", vbr, 36)[0]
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

        names: list[tuple[str, str]] = []
        pending_lfn: dict[int, bytes] = {}
        pending_checksum: int | None = None

        def flush(short_entry: bytes) -> tuple[str, str]:
            nonlocal pending_lfn, pending_checksum
            short = short_entry[0:11].decode("latin-1", "replace")
            long_name = ""
            if pending_lfn and pending_checksum is not None:
                if _fat_short_name_checksum(short_entry[0:11]) == pending_checksum:
                    chunks = []
                    for sequence in sorted(pending_lfn):
                        chunks.append(pending_lfn[sequence])
                    decoded = b"".join(chunks).decode("utf-16-le", "replace")
                    long_name = decoded.split("\x00", 1)[0]
            pending_lfn, pending_checksum = {}, None
            return short, long_name

        cluster = root_cluster if not root_entries else 2
        guard = 0
        while 2 <= cluster < 0x0FFFFFF8 and guard < 65536:
            guard += 1
            fh.seek(data_off if root_entries else cluster_offset(cluster))
            chunk = fh.read(root_entries * 32 if root_entries else cluster_bytes)
            for off in range(0, len(chunk), 32):
                entry = chunk[off : off + 32]
                if len(entry) < 32:
                    break
                first = entry[0]
                if first == 0x00:
                    return names  # end of directory
                if first == 0xE5:
                    continue  # deleted
                attr = entry[11]
                if attr == 0x0F:
                    sequence = first & 0x1F
                    if 1 <= sequence <= 20:
                        pending_lfn[sequence] = entry[1:11] + entry[14:26] + entry[28:32]
                        pending_checksum = entry[13]
                    continue
                if attr & 0x08:
                    pending_lfn, pending_checksum = {}, None
                    continue  # volume label
                names.append(flush(entry))
            if root_entries:
                return names
            cluster = next_cluster(cluster)
        return names


def _list_fat_root_short_names(image_path: Path, part_start_sector: int) -> list[str]:
    """Back-compat shim: only the 8.3 short names of the FAT root entries."""
    return [short for short, _ in _list_fat_root_names(image_path, part_start_sector)]


def _verify_files_handrolled(
    image_path: Path,
    layout: LayoutResult,
    expected_files: list[str],
) -> VerifyResult:
    try:
        present = _list_fat_root_names(image_path, layout.partition_start_sector)
    except (OSError, struct.error) as exc:
        return VerifyResult(
            False,
            BACKEND_HANDROLLED,
            f"failed to parse FAT root dir: {exc}",
            layout_ok=layout.ok,
        )
    shorts = {short for short, _ in present}
    longs = {long.lower() for _, long in present if long}
    found, missing = [], []
    for f in expected_files:
        if _fat_short_name(f) in shorts or f.lower() in longs:
            found.append(f)
        else:
            missing.append(f)
    ok = not missing
    detail = (
        f"all {len(found)} boot file(s) present in FAT root"
        if ok
        else f"missing boot file(s) in FAT root: {', '.join(missing)}"
    )
    return VerifyResult(
        ok,
        BACKEND_HANDROLLED,
        detail,
        layout_ok=layout.ok,
        files_found=found,
        files_missing=missing,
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
                [fsck, "-n", str(part_path)],
                capture_output=True,
                text=True,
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

    This is the post-build readback pass. It (1) validates the MBR + FAT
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
            False,
            BACKEND_HANDROLLED,
            f"layout invalid: {layout.detail}",
            layout_ok=False,
        )

    # Optional fsck.fat structural pass (extra confidence, not required).
    fsck = _verify_with_fsck(image_path, layout.partition_start_sector)
    if fsck is not None:
        ok_fsck, fsck_detail = fsck
        if not ok_fsck:
            return VerifyResult(
                False,
                "fsck.fat",
                f"fsck.fat reported a problem: {fsck_detail}",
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
    # These exact labels name existing recovery-only Xilinx profiles. They
    # do not admit a DCENT_OS target or establish a physical boot selector.
    xilinx_recovery = {
        "s21 hydro xil": "am2-xil-s21-hydro",
        "s21 hydro xilinx": "am2-xil-s21-hydro",
        "s21-hydro-xil": "am2-xil-s21-hydro",
        "am2-xil-s21-hydro": "am2-xil-s21-hydro",
        "t21 xil": "am2-xil-t21",
        "t21 xilinx": "am2-xil-t21",
        "t21-xil": "am2-xil-t21",
        "am2-xil-t21": "am2-xil-t21",
    }.get(normalized)
    if xilinx_recovery is not None:
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Exact Xilinx Zynq recovery profile; physical controller must be verified",
            "nand_boot": "Keep the existing firmware and boot selection unchanged",
            "sd_boot": "Vendor recovery reference only; no DCENT_OS SD install target is registered",
            "recovery_profile": xilinx_recovery,
            "notes": (
                f"Inspect the exact held source without output: dcent recovery xilinx {xilinx_recovery} --json. "
                "This command checks host files only. Booting vendor recovery media may run its NAND installer; "
                "physical selector positions and cold boot are unverified. No card write or boot instruction is implied."
            ),
            "selector_positions_verified": False,
        }
    exact_native = {"s9se": "S9 SE", "s9k": "S9k", "s9j": "S9j", "s15": "S15", "t15": "T15"}.get(
        compact
    )
    if exact_native is not None:
        return dict(JUMPER_GUIDE[exact_native], model=exact_native, supported=True)
    if compact.startswith(("s15", "t15")):
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Unmapped S15/T15 variant",
            "nand_boot": "Keep the original boot selection",
            "sd_boot": "Exact model and controller required",
            "notes": "Only exact S15 and T15 BM1391 profiles have reviewed SD candidates; variants cannot inherit them.",
        }
    # SD-ADV-H2: S9/T9-family labels must pass the C5/Xilinx board-class
    # discriminator BEFORE any classic JP4 advice is handed out. The exact
    # reviewed profiles above (s9se/s9k/s9j/s15/t15) already name their board.
    if _s9_family_label(compact):
        if _c5_classified(lowered):
            return _s9_c5_refusal(model)
        if _am1_xilinx_classified(normalized, lowered):
            guide = JUMPER_GUIDE["S9"].copy()
            guide["model"] = "S9"
            guide["requested_model"] = model
            guide["supported"] = True
            guide["board_class"] = "xilinx-zynq-7010-am1"
            guide["notes"] = (
                guide["notes"]
                + " Scoped to the Xilinx Zynq-7010 (AM1) controller class named "
                "by this label. S9/T9-family C5 (Cyclone V) boards can never boot "
                "a Zynq BOOT.bin card; classify the unit before any selector move "
                "if the controller is not this one."
            )
            return guide
        return _s9_classify_first_refusal(model)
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
    if "s21" in lowered or "t21" in lowered or "amlogic" in lowered:
        return {
            "model": model,
            "supported": False,
            "jumper": "",
            "location": "Identify the exact control-board family before choosing an SD procedure",
            "nand_boot": "Keep the existing boot selection until the exact controller and boot chain are identified",
            "sd_boot": "No supported DCENT_OS SD-card image path is selected by this model label.",
            "notes": (
                "A model label alone does not identify its control board. Use dcent controlboard-route "
                "--evidence <controller-facts.json> --json for an exact route. Runtime-only or guarded "
                "rootfs-window lab readiness applies only to independently identified Amlogic lanes."
            ),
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

    # SD-ADV-H2: the previous unknown-model default green-lit "JP4 (typical)"
    # with supported=True for any unrecognized spelling. A Zynq-shaped guess is
    # not selector advice: an unknown model must classify its control board
    # first, exactly like the unclassified S9/S19j/S19k labels above.
    return {
        "model": model,
        "supported": False,
        "discriminator": "control-board-class-required",
        "jumper": "",
        "location": "Unknown model; no control-board class is identified.",
        "nand_boot": "Keep the existing boot selection until the exact controller is identified.",
        "sd_boot": "No DCENT_OS SD-card guide is selected by an unrecognized model label.",
        "notes": (
            "No verified selector entry exists for this model, and a generic JP4 "
            "position cannot be inferred safely (S9-family C5/Cyclone V boards, "
            "BB/AM335x, Amlogic and CV1835 controllers all need their own boot "
            "procedure). Classify the control board first: dcent controlboard-route "
            "--fingerprint-json <controller-facts.json> --json, or use an exact "
            "registered board target."
        ),
        "selector_positions_verified": False,
    }
