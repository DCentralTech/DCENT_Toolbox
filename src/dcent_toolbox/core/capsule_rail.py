# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Unified DCENT capsule rail — one mint → sign → verify → extract pipeline
for every board class (DCENT_OS wave 13, INSTALL SUPREMACY, capsule-sweep lane).

Five board classes, one rail.  Each class keeps its own byte-faithful shape —
OUR formats, informed by THEIR corpus-measured shapes (clean-room law) — and
an HONEST label of what a capsule of that class is and is not:

===============  ==========================  ==========================================
variant id        atlas board class           media truth (control-board atlas 2026-10-13)
===============  ==========================  ==========================================
``zynq-sd``       xilinx-zynq-7007s-am2       NAND + SD (sd-swap / toolbox-flash, T4)
``amlogic-…``     amlogic-axg-bhb56/-bhb42    RAW NAND mtd + SD burn kit (not-yet)
``bb-flasher``    ti-am335x-bbctrl            NAND ~12 parts + SD FAT alt (not-yet)
``cv1835-emmc``   cvitek-cv1835-cvctrl        eMMC 7-part GPT, SD impossible (not-yet)
``stm32mp15-sd``  stm32mp15-bcb100            eMMC + microSD (T1 public docs, unpinned)
===============  ==========================  ==========================================

Pipeline (:func:`mint_capsule` → :func:`sign_capsule` → :func:`verify_capsule`
→ :func:`extract_capsule`, composed by :func:`round_trip`):

* **mint** — deterministic by law: ``SOURCE_DATE_EPOCH`` is REQUIRED (no
  wall-clock fallback), tar members are sorted with mtime pinned to the
  epoch, the gzip header carries mtime 0 (``gzip -n`` semantics), and the
  manifest is canonical JSON (sorted keys, compact separators).  For the
  image classes the mint runs the class GEOMETRY gate fail-closed on the
  image bytes before wrapping, and derives the artifact table by reading
  the FAT / GPT with this module's own read-only parsers (the twin
  extraction discipline — ``extract_sd_capsule_s19*.sh`` — without root,
  loop devices, or host tools).
* **sign** — detached RAW 64-byte Ed25519 over the exact
  ``CAPSULE_MANIFEST.json`` bytes, emitted as the ``CAPSULE.sig`` member of
  the final capsule.  This is the twins' DEV-KEY lane pattern
  (``mint_runtime_image.sh``): the key is referenced by file path, must be
  mode 0600, and is never printed.  The operator production-key ceremony
  (``sign_release_artifact.py`` / the H5 OTA verify key) is a separate,
  operator-gated process this rail never touches.
* **verify** — five independent gates, each with its own typed error:

  - G1 container structure (member set, bounded counts/sizes, no path
    traversal, no duplicate members);
  - G2 manifest custody (canonical serialization, per-member sha256+bytes
    match the actual tar bytes);
  - G3 class geometry (DOS-MBR sector law for Zynq/BB, protective-MBR +
    CRC-verified 7-entry GPT for CV1835, honest *unpinned* declaration for
    STM32MP15);
  - G4 signature (raw Ed25519 over the manifest bytes under an EXPLICIT
    trusted pubkey — trust is never derived from the package, mirroring the
    AML transition-capsule contract);
  - G5 honesty (the manifest's labels block must equal the REGISTERED
    variant truth from the atlas — a valid signature over an inflated
    authority claim still fails).

* **extract** — verify-first, bounded, no-overwrite; every extracted member
  is re-hashed; for Zynq/BB the boot artifacts are read back OUT of the
  extracted image's FAT by offset and re-verified against the manifest, and
  the Zynq p2 raw-squashfs prefix is staged and hash-pinned exactly like the
  twin ``J3`` script.

Determinism scope, honestly: the capsule WRAPPER is fully deterministic for
every variant (mint→sign twice with the same epoch and inputs is
byte-identical).  Determinism of an embedded disk IMAGE rides that image's
own builder law (``build_sd_image.sh`` SOURCE_DATE_EPOCH mode, the
sd-determinism lane) — the rail labels this instead of claiming it.

This module never contacts a miner, executes payload content, mounts
anything, or authorizes an install.  A capsule of ANY class is a custody
unit, not install authority: the install-channel truth for each class stays
anchored to the registry/atlas rows quoted in each variant.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import stat
import struct
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Mapping, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

__all__ = [
    "CAPSULE_RAIL_VARIANTS",
    "CapsuleRailError",
    "DeterminismError",
    "ContainerError",
    "ManifestError",
    "GeometryError",
    "SignatureError",
    "HonestyError",
    "ExtractionError",
    "MANIFEST_MEMBER",
    "SIGNATURE_MEMBER",
    "RELEASE_TXT_MEMBER",
    "MAX_MEMBER_BYTES",
    "MAX_MEMBERS",
    "MAX_IMAGE_BYTES",
    "MAX_SDE",
    "UIMAGE_MAGIC",
    "DTB_MAGIC",
    "SQUASHFS_MAGIC",
    "GZIP_MAGIC",
    "FatFile",
    "read_fat_file",
    "list_fat_root",
    "parse_dos_mbr",
    "parse_gpt",
    "variant_spec",
    "mint_capsule",
    "sign_capsule",
    "verify_capsule",
    "extract_capsule",
    "round_trip",
]

# ---------------------------------------------------------------------------
# Limits (custody law: every read is bounded)
# ---------------------------------------------------------------------------

MAX_MEMBER_BYTES = 256 * 1024 * 1024
MAX_IMAGE_BYTES = 8 * 1024 * 1024 * 1024  # structural bound; reads are span-bounded
MAX_MEMBERS = 64
MAX_SDE = 4_102_444_800  # far-future guard: mint refuses absurd epochs

MANIFEST_MEMBER = "CAPSULE_MANIFEST.json"
SIGNATURE_MEMBER = "CAPSULE.sig"
RELEASE_TXT_MEMBER = "release.txt"

UIMAGE_MAGIC = 0x27051956
DTB_MAGIC = 0xD00DFEED
SQUASHFS_MAGIC = b"hsqs"
GZIP_MAGIC = b"\x1f\x8b"

SECTOR = 512


# ---------------------------------------------------------------------------
# Errors — one per gate, so a refusal always names its gate
# ---------------------------------------------------------------------------


class CapsuleRailError(RuntimeError):
    """Base class for every capsule-rail refusal."""


class DeterminismError(CapsuleRailError):
    """Mint determinism law violated (missing/invalid SOURCE_DATE_EPOCH)."""


class ContainerError(CapsuleRailError):
    """G1 — capsule container structure unsafe or unexpected."""


class ManifestError(CapsuleRailError):
    """G2 — manifest not canonical, or member bytes fail sha/size custody."""


class GeometryError(CapsuleRailError):
    """G3 — image bytes violate the board class's partition/medium law."""


class SignatureError(CapsuleRailError):
    """G4 — detached signature missing, malformed, or not verifying."""


class HonestyError(CapsuleRailError):
    """G5 — labels/authority claims drift from the registered variant truth."""


class ExtractionError(CapsuleRailError):
    """Extraction refused (verify-first, no-overwrite, re-hash failure)."""


# ---------------------------------------------------------------------------
# Variant registry — every fact pinned to the control-board atlas (2026-10-13)
# and the banked corpus findings.  Labels are REGISTERED TRUTH: a minted
# manifest's labels block must equal it byte-for-byte (G5).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MbrPartitionLaw:
    """One DOS-MBR partition expectation (LBA sectors, corpus-measured)."""

    slot: int  # 1..4
    start_lba: int
    type_byte: int
    bootable: bool
    min_sectors: int  # lower bound; end must not exceed the image
    purpose: str


@dataclass(frozen=True)
class CapsuleVariantSpec:
    variant_id: str
    atlas_board_class: str
    soc_family: str
    container: str  # "image-bundle" | "archive"
    media_law: str  # atlas boot-media truth, verbatim facts
    install_authority: str  # atlas install-channel truth (C1-anchored)
    evidence_tier: str
    what_this_is: str
    what_this_is_not: str
    image_member_suffix: str = ".img"
    image_filename_pattern: str = "dcentos-{board_target}{suffix}"
    mbr_law: tuple[MbrPartitionLaw, ...] = ()
    gpt_partition_count: Optional[int] = None
    gpt_purposes: tuple[str, ...] = ()
    geometry_pinned: bool = True
    fat_volume: str = "none"  # "fat32" | "fat16" | "none"
    fat_required_first: str = ""  # file-order law (BB: boot.bin first)
    fat_required_files: tuple[str, ...] = ()
    fat_optional_files: tuple[str, ...] = ()
    squashfs_partition_slot: int = 0  # zynq p2 raw squashfs law
    archive_required_members: tuple[str, ...] = ()
    archive_rootfs_member: str = ""
    archive_rootfs_window_bytes: int = 0
    mechanism: str = ""

    def image_member_name(self, board_target: str) -> str:
        return self.image_filename_pattern.format(
            board_target=board_target, suffix=self.image_member_suffix
        )

    def labels_block(self) -> dict:
        return {
            "variant_id": self.variant_id,
            "atlas_board_class": self.atlas_board_class,
            "soc_family": self.soc_family,
            "media_law": self.media_law,
            "install_authority": self.install_authority,
            "evidence_tier": self.evidence_tier,
            "geometry_pinned": self.geometry_pinned,
            "what_this_is": self.what_this_is,
            "what_this_is_not": self.what_this_is_not,
        }


ZYNQ_SD_LAW = (
    # The drop-1 SD-capsule geometry (extract_sd_capsule_s19*.sh, J3/W9A2):
    # p1 FAT32 LBA (type 0x0c) bootable at sector 2048 spanning 196608
    # sectors; p2 raw Linux (0x83) at sector 198656 holding the root
    # squashfs (98304 sectors in the capsule; the builder sizes p2 from the
    # squashfs, so the law pins the START and checks the end stays in-image).
    MbrPartitionLaw(1, 2048, 0x0C, True, 1, "fat32-boot"),
    MbrPartitionLaw(2, 198656, 0x83, False, 1, "raw-squashfs-root"),
)

BB_FLASHER_LAW = (
    # The PROVEN AM3-BB SD boot path — the VNish boot.bin flow
    # (build_am3_bb_sd_vnish_bootbin_image.sh): P1 FAT16 (LBA-mapped) at
    # LBA 1 spanning 65536 sectors with boot.bin FIRST in file order, P2/P3
    # linux scratch.  The resident-U-Boot MLO+u-boot.img chain boot-looped
    # lab unit (W24-SD-1) and is deliberately not this shape.
    MbrPartitionLaw(1, 1, 0x0C, False, 1, "fat16-bootbin"),
    MbrPartitionLaw(2, 65537, 0x83, False, 1, "linux-scratch"),
    MbrPartitionLaw(3, 69633, 0x83, False, 1, "linux-scratch"),
)

CV1835_GPT_PURPOSES = (
    # research/boot-chains/cv1835.md eMMC layout — 7 parts,
    # no A/B, SD structurally impossible.
    "boot-fat32 (U-Boot + uImage + DTB)",
    "kernel payload",
    "initramfs gzip+cpio",
    "reserved",
    "/config persistent",
    "/tmp/miner runtime",
    "/nvdata NVRAM",
)

AML_MECHANISM = "mtd5_rootfs_window_flag_commit"
AML_ROOTFS_WINDOW = 0x02800000  # the mtd5 system-window budget (NAND law)

CAPSULE_RAIL_VARIANTS: dict[str, CapsuleVariantSpec] = {
    "zynq-sd": CapsuleVariantSpec(
        variant_id="zynq-sd",
        atlas_board_class="xilinx-zynq-7007s-am2",
        soc_family="Xilinx Zynq-7007S (single A9)",
        container="image-bundle",
        media_law="nand+sd",
        install_authority="sd-swap, toolbox-flash (atlas row 4, T4 live-proven class)",
        evidence_tier="T4",
        what_this_is=(
            "SD boot/install medium capsule: whole-disk DOS-MBR image whose p1 "
            "FAT32 carries the boot files and whose p2 is the raw DCENT_OS "
            "root squashfs (kernel mounts /dev/mmcblk0p2 read-only)."
        ),
        what_this_is_not=(
            "Not a NAND sysupgrade capsule (that is the archive-class rail), "
            "not a signed-Bitmain-boot artifact, and not by itself install "
            "authority for any sku the registry does not admit."
        ),
        image_member_suffix="-sd.img",
        mbr_law=ZYNQ_SD_LAW,
        fat_volume="fat32",
        fat_required_files=("uImage", "devicetree.dtb", "uEnv.txt"),
        fat_optional_files=("system.bit.gz",),
        squashfs_partition_slot=2,
    ),
    "amlogic-sysupgrade": CapsuleVariantSpec(
        variant_id="amlogic-sysupgrade",
        atlas_board_class="amlogic-axg-bhb56 (s19k-class) + amlogic-axg-bhb42",
        soc_family="Amlogic Meson-AXG A113D-class (conf_platform 0x0811)",
        container="archive",
        media_law="raw-nand+sd-burn-kit",
        install_authority=(
            "not-yet — only the lab-flagged mtd5 rootfs-window route exists; "
            "lab unit remains a non-root evidence-gap target"
        ),
        evidence_tier="T2/T4",
        what_this_is=(
            "Sysupgrade/OTA transition bundle: a deterministic tar.gz capsule "
            "carrying the ONE transition mechanism (mtd5 rootfs window + "
            "recovery-flag commit), its stage1, and the DCENT rootfs bounded "
            "by the 0x02800000 NAND window."
        ),
        what_this_is_not=(
            "Not the vendor encrypted ANDROID!-carrier body (those stay "
            "encrypted, F6), not an Amlogic image-packer SD burn kit, and "
            "not an authorized install channel for any Amlogic sku."
        ),
        image_member_suffix="",
        archive_required_members=("transition/stage1.sh", "rootfs.uImage"),
        archive_rootfs_member="rootfs.uImage",
        archive_rootfs_window_bytes=AML_ROOTFS_WINDOW,
        mechanism=AML_MECHANISM,
    ),
    "bb-flasher": CapsuleVariantSpec(
        variant_id="bb-flasher",
        atlas_board_class="ti-am335x-bbctrl",
        soc_family="TI AM335x Sitara (single Cortex-A8)",
        container="image-bundle",
        media_law="nand-12parts+sd-fat-alt",
        install_authority=(
            "not-yet — SD-first cold boot DEFERRED "
            "(feedback_am3_bb_79_sd_first_deferred); /tmp staging only"
        ),
        evidence_tier="T4",
        what_this_is=(
            "BB flasher SD image capsule in the PROVEN VNish boot.bin flow "
            "shape: P1 FAT16 at LBA 1 with boot.bin first, then uEnv.txt and "
            "uImage; P2/P3 zero-filled linux scratch."
        ),
        what_this_is_not=(
            "Not the resident-U-Boot MLO+u-boot.img chain (that boot-looped "
            "lab unit, W24-SD-1), not a NAND writer, and not a boot-proven "
            "product image."
        ),
        image_member_suffix="-bb.img",
        mbr_law=BB_FLASHER_LAW,
        fat_volume="fat16",
        fat_required_first="boot.bin",
        fat_required_files=("boot.bin", "uEnv.txt", "uImage"),
    ),
    "cv1835-emmc": CapsuleVariantSpec(
        variant_id="cv1835-emmc",
        atlas_board_class="cvitek-cv1835-cvctrl",
        soc_family="Cvitek CV1835 (quad A53, ARM32 userspace)",
        container="image-bundle",
        media_law="emmc-gpt-7 (SD structurally impossible)",
        install_authority=(
            "not-yet — runtime-only routing until three bench round-trips "
            "(DCENT_CV1835_EMMC_PROVEN gate)"
        ),
        evidence_tier="T2",
        what_this_is=(
            "Evidence-only eMMC image capsule: protective MBR + CRC-verified "
            "GPT with exactly the seven pinned partitions (boot, kernel, "
            "initramfs, reserved, /config, /tmp/miner, /nvdata) in the "
            "single-slot layout — the boot-chain doc pins no redundant boot "
            "slot for this class."
        ),
        what_this_is_not=(
            "Not an SD image (the board cannot boot SD), not a writer "
            "contract, and not any claim that a bench round-trip happened."
        ),
        image_member_suffix="-emmc.img",
        gpt_partition_count=7,
        gpt_purposes=CV1835_GPT_PURPOSES,
    ),
    "stm32mp15-sd": CapsuleVariantSpec(
        variant_id="stm32mp15-sd",
        atlas_board_class="stm32mp15-bcb100",
        soc_family="ST STM32MP157CAB3 (dual A7, third-party Braiins board)",
        container="image-bundle",
        media_law="emmc+microsd",
        install_authority=(
            "not-yet — T1 public docs only, no held unit, no install channel"
        ),
        evidence_tier="T1",
        what_this_is=(
            "Format-study media capsule for a class whose exact partition "
            "geometry is UNPINNED: the rail carries the image opaque, "
            "verifies only custody (sha/bytes/signature), and asserts "
            "geometry_pinned=false so no layout claim can ride along."
        ),
        what_this_is_not=(
            "Not a pinned-geometry image, not a boot medium proof, and not "
            "evidence that any BCB100 unit exists in the fleet."
        ),
        image_member_suffix="-stm32mp15.img",
        geometry_pinned=False,
    ),
}


def variant_spec(variant_id: str) -> CapsuleVariantSpec:
    try:
        return CAPSULE_RAIL_VARIANTS[variant_id]
    except KeyError:
        known = ", ".join(sorted(CAPSULE_RAIL_VARIANTS))
        raise CapsuleRailError(f"unknown capsule variant {variant_id!r} (known: {known})") from None


# ---------------------------------------------------------------------------
# Disk-format parsers — pure-Python, read-only, bounded.  These encode the
# corpus-measured shapes the rail verifies against (clean-room: our reader of
# their boot media laws).
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MbrPartitionEntry:
    slot: int
    status: int
    type_byte: int
    start_lba: int
    sectors: int

    @property
    def bootable(self) -> bool:
        return self.status == 0x80


@dataclass(frozen=True)
class GptPartition:
    index: int  # 1-based
    type_guid_hex: str
    first_lba: int
    last_lba: int
    name: str


@dataclass(frozen=True)
class GptInfo:
    header_crc_ok: bool
    entries_crc_ok: bool
    entries: tuple[GptPartition, ...]


@dataclass(frozen=True)
class FatFile:
    name: str
    order: int  # root-dir creation order (0 = first entry)
    size: int
    data: bytes


def _slice(image: bytes, offset: int, length: int, *, what: str) -> bytes:
    if offset < 0 or length < 0 or offset + length > len(image):
        raise GeometryError(
            f"{what} span [{offset:#x}, {offset + length:#x}) exceeds image of {len(image)} bytes"
        )
    return image[offset : offset + length]


def parse_dos_mbr(image: bytes) -> tuple[int, list[MbrPartitionEntry]]:
    """Parse a DOS MBR (sector 0).  Returns (disk_id, entries incl. empty slots)."""
    mbr = _slice(image, 0, SECTOR, what="MBR")
    if mbr[510:512] != b"\x55\xaa":
        raise GeometryError("MBR signature 0x55AA missing at sector 0")
    disk_id = struct.unpack_from("<I", mbr, 440)[0]
    entries: list[MbrPartitionEntry] = []
    for slot in range(4):
        base = 446 + slot * 16
        status = mbr[base]
        type_byte = mbr[base + 4]
        start_lba, sectors = struct.unpack_from("<II", mbr, base + 8)
        entries.append(MbrPartitionEntry(slot + 1, status, type_byte, start_lba, sectors))
    return disk_id, entries


def _gpt_crc(image: bytes) -> GptInfo:
    header = _slice(image, SECTOR, 92, what="GPT header")
    if header[:8] != b"EFI PART":
        raise GeometryError("GPT header signature 'EFI PART' missing at LBA 1")
    (
        _revision,
        header_size,
        header_crc_field,
        _reserved,
        _my_lba,
        _alt_lba,
        _first_usable,
        _last_usable,
        _disk_guid,
        entries_lba,
        num_entries,
        entry_size,
        entries_crc_field,
    ) = struct.unpack_from("<IIIIQQQQ16sQIII", header, 8)
    if not (0 < entry_size <= 1024 and 0 < num_entries <= 256):
        raise GeometryError(f"implausible GPT entry geometry (n={num_entries}, sz={entry_size})")
    header_zeroed = bytearray(header[: min(header_size, SECTOR)])
    struct.pack_into("<I", header_zeroed, 16, 0)  # CRC field sits at byte 16
    header_crc_ok = zlib.crc32(bytes(header_zeroed)) & 0xFFFFFFFF == header_crc_field
    span = num_entries * entry_size
    raw_entries = _slice(image, entries_lba * SECTOR, span, what="GPT entries")
    entries_crc_ok = zlib.crc32(raw_entries) & 0xFFFFFFFF == entries_crc_field
    parsed: list[GptPartition] = []
    for i in range(num_entries):
        chunk = raw_entries[i * entry_size : (i + 1) * entry_size]
        type_guid = chunk[:16]
        if type_guid == b"\x00" * 16:
            continue
        first_lba, last_lba = struct.unpack_from("<QQ", chunk, 32)
        name = chunk[56:128].decode("utf-16-le", errors="replace").rstrip("\x00")
        parsed.append(GptPartition(len(parsed) + 1, type_guid.hex(), first_lba, last_lba, name))
    return GptInfo(header_crc_ok, entries_crc_ok, tuple(parsed))


def parse_gpt(image: bytes) -> GptInfo:
    """Parse + CRC-verify a GPT.  Requires the protective MBR entry first."""
    _, mbr_entries = parse_dos_mbr(image)
    protective = [e for e in mbr_entries if e.type_byte == 0xEE]
    if not protective:
        raise GeometryError("protective MBR entry (type 0xEE) missing — not a GPT disk")
    info = _gpt_crc(image)
    if not info.header_crc_ok:
        raise GeometryError("GPT header CRC32 mismatch")
    if not info.entries_crc_ok:
        raise GeometryError("GPT partition-entry array CRC32 mismatch")
    return info


class _FatVolume:
    """Minimal read-only FAT16/FAT32 parser (root directory + file reads)."""

    def __init__(self, volume: bytes, *, what: str) -> None:
        self.what = what
        self.volume = volume
        if len(volume) < SECTOR:
            raise GeometryError(f"{what}: volume smaller than one sector")
        bps = struct.unpack_from("<H", volume, 11)[0]
        if bps != SECTOR:
            raise GeometryError(f"{what}: non-512 bytes/sector FAT ({bps}) is outside the rail law")
        self.bps = bps
        self.spc = volume[13]
        if self.spc == 0 or self.spc & (self.spc - 1):
            raise GeometryError(f"{what}: sectors/cluster {self.spc} is not a power of two")
        self.reserved = struct.unpack_from("<H", volume, 14)[0]
        self.num_fats = volume[16]
        self.root_entries = struct.unpack_from("<H", volume, 17)[0]
        total16 = struct.unpack_from("<H", volume, 19)[0]
        self.fat_sectors_16 = struct.unpack_from("<H", volume, 22)[0]
        total32 = struct.unpack_from("<I", volume, 32)[0]
        self.fat_sectors_32 = struct.unpack_from("<I", volume, 36)[0]
        total = total16 or total32
        if total == 0 or len(volume) < total * bps:
            raise GeometryError(f"{what}: FAT total-sector count inconsistent with volume size")
        self.total_sectors = total
        self.fat_offset = self.reserved * bps
        fat_size = self.fat_sectors_16 or self.fat_sectors_32
        if fat_size == 0:
            raise GeometryError(f"{what}: zero-size FAT")
        self.fat_sectors = fat_size
        self.root_dir_offset = (self.reserved + self.num_fats * fat_size) * bps
        self.is_fat32 = self.fat_sectors_16 == 0
        if self.is_fat32:
            self.root_cluster = struct.unpack_from("<I", volume, 44)[0]
            self.data_offset = self.root_dir_offset  # root dir lives in a cluster chain
        else:
            self.root_cluster = 0
            self.data_offset = self.root_dir_offset + self.root_entries * 32
        fs_type = volume[54:62] if not self.is_fat32 else volume[82:90]
        if fs_type[:5] != b"FAT16"[:5] and fs_type[:5] != b"FAT32"[:5]:
            # mkfs.vfat always stamps the string; a missing stamp is not a
            # FAT this rail will vouch for.
            raise GeometryError(f"{what}: FAT type signature missing ({fs_type!r})")

    # -- FAT chain ---------------------------------------------------------
    def _fat_entry(self, cluster: int) -> int:
        if self.is_fat32:
            off = self.fat_offset + cluster * 4
            raw = struct.unpack_from("<I", self.volume, off)[0]
            return raw & 0x0FFFFFFF
        off = self.fat_offset + cluster * 2
        return struct.unpack_from("<H", self.volume, off)[0]

    def _cluster_offset(self, cluster: int) -> int:
        return self.data_offset + (cluster - 2) * self.spc * self.bps

    def _chain_bytes(self, start: int, limit_bytes: int) -> bytes:
        out = bytearray()
        cluster = start
        seen: set[int] = set()
        while 2 <= cluster < (0xFFF0 if not self.is_fat32 else 0x0FFFFFF8):
            if cluster in seen:
                raise GeometryError(f"{self.what}: FAT cluster chain loop at {cluster}")
            seen.add(cluster)
            out += self._slice(self._cluster_offset(cluster), self.spc * self.bps)
            cluster = self._fat_entry(cluster)
            if len(out) > limit_bytes:
                raise GeometryError(f"{self.what}: FAT chain exceeds {limit_bytes} byte bound")
        return bytes(out)

    def _slice(self, offset: int, length: int) -> bytes:
        if offset + length > len(self.volume):
            raise GeometryError(f"{self.what}: FAT structure runs past volume end")
        return self.volume[offset : offset + length]

    # -- root directory ----------------------------------------------------
    def _root_dir_bytes(self) -> bytes:
        if not self.is_fat32:
            return self._slice(self.root_dir_offset, self.root_entries * 32)
        return self._chain_bytes(self.root_cluster, 4 * 1024 * 1024)

    def list_root(self) -> list[FatFile]:
        """Return non-deleted root-dir files in DIRECTORY ORDER."""
        raw = self._root_dir_bytes()
        files: list[FatFile] = []
        lfn_parts: dict[int, bytes] = {}
        lfn_checksum: int = -1
        order = 0
        for base in range(0, len(raw), 32):
            entry = raw[base : base + 32]
            if len(entry) < 32:
                break
            first = entry[0]
            if first == 0x00:
                break
            if first == 0xE5:
                lfn_parts.clear()
                continue
            attr = entry[11]
            if attr == 0x0F:  # long-file-name fragment
                seq = first
                part = entry[1:11] + entry[14:26] + entry[28:32]
                lfn_parts[seq & 0x3F] = part
                lfn_checksum = entry[13]
                continue
            if attr & 0x08:  # volume label
                lfn_parts.clear()
                continue
            name = self._entry_name(entry, lfn_parts, lfn_checksum)
            lfn_parts = {}
            lfn_checksum = -1
            size = struct.unpack_from("<I", entry, 28)[0]
            start = struct.unpack_from("<H", entry, 26)[0] | (
                struct.unpack_from("<H", entry, 20)[0] << 16 if self.is_fat32 else 0
            )
            data = self._chain_bytes(start, MAX_MEMBER_BYTES)[:size]
            files.append(FatFile(name=name, order=order, size=size, data=data))
            order += 1
        return files

    @staticmethod
    def _sfn(entry: bytes) -> str:
        body = entry[0:8].decode("ascii", errors="replace").rstrip()
        ext = entry[8:11].decode("ascii", errors="replace").rstrip()
        return f"{body}.{ext}" if ext else body

    def _entry_name(
        self, entry: bytes, lfn_parts: dict[int, bytes], checksum: int
    ) -> str:
        if lfn_parts:
            chars = bytearray()
            for seq in sorted(lfn_parts):
                chars += lfn_parts[seq]
            text = bytes(chars).decode("utf-16-le", errors="replace")
            text = text.split("\x00", 1)[0]
            sfn_ck = self._sfn_checksum(entry)
            if text and sfn_ck == checksum:
                return text
        return self._sfn(entry).lower()

    @staticmethod
    def _sfn_checksum(entry: bytes) -> int:
        total = 0
        for byte in entry[0:11]:
            total = ((total & 1) << 7) + (total >> 1) + byte
            total &= 0xFF
        return total


def read_fat_file(volume: bytes, name: str, *, what: str = "fat") -> FatFile:
    """Read one root-dir file by (case-insensitive) name; KeyError-free refusal."""
    vol = _FatVolume(volume, what=what)
    target = name.lower()
    for file in vol.list_root():
        if file.name.lower() == target:
            return file
    raise GeometryError(f"{what}: file {name!r} not present in FAT root directory")


def list_fat_root(volume: bytes, *, what: str = "fat") -> list[FatFile]:
    return _FatVolume(volume, what=what).list_root()


# Attach late to dodge the forward attribute use in _FatVolume helpers.
_FatVolume.vol = None  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Canonical serialization + deterministic tarball
# ---------------------------------------------------------------------------


def canonical_json(payload: Mapping) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _deterministic_tar(members: Mapping[str, bytes], epoch: int) -> bytes:
    """Sorted, mtime-pinned tar -> gzip with mtime-0 header (no FNAME)."""
    if len(members) > MAX_MEMBERS:
        raise ContainerError(f"capsule member count {len(members)} exceeds bound {MAX_MEMBERS}")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in sorted(members):
            data = members[name]
            if len(data) > MAX_MEMBER_BYTES:
                raise ContainerError(f"member {name!r} exceeds {MAX_MEMBER_BYTES} bytes")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = epoch
            info.mode = 0o644
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz, compresslevel=9, mtime=0) as zf:
        zf.write(raw.getvalue())
    return gz.getvalue()


def _read_capsule_members(path: Path) -> dict[str, bytes]:
    """Open a capsule tar.gz with custody bounds; return member name → bytes."""
    data = path.read_bytes()
    if len(data) > MAX_MEMBER_BYTES:
        raise ContainerError(f"capsule {path} exceeds {MAX_MEMBER_BYTES} bytes")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as zf:
            raw = zf.read(MAX_MEMBER_BYTES + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise ContainerError(f"capsule gzip stream unreadable: {exc}") from exc
    if len(raw) > MAX_MEMBER_BYTES:
        raise ContainerError("decompressed capsule exceeds member-size bound")
    members: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        infos = tar.getmembers()
        if len(infos) > MAX_MEMBERS:
            raise ContainerError(f"capsule member count {len(infos)} exceeds bound {MAX_MEMBERS}")
        for info in infos:
            _validate_member_name(info.name)
            if not info.isreg():
                raise ContainerError(f"member {info.name!r} is not a regular file")
            if info.size > MAX_MEMBER_BYTES:
                raise ContainerError(f"member {info.name!r} exceeds size bound")
            if info.name in members:
                raise ContainerError(f"duplicate member {info.name!r}")
            fh = tar.extractfile(info)
            if fh is None:
                raise ContainerError(f"member {info.name!r} has no data stream")
            members[info.name] = fh.read(MAX_MEMBER_BYTES + 1)
            if len(members[info.name]) != info.size:
                raise ContainerError(f"member {info.name!r} truncated")
    if MANIFEST_MEMBER not in members:
        raise ContainerError(f"capsule missing {MANIFEST_MEMBER}")
    return members


def _validate_member_name(name: str) -> None:
    pure = PurePosixPath(name)
    if not name or pure.is_absolute() or ".." in pure.parts or name != str(pure):
        raise ContainerError(f"unsafe member name {name!r}")
    if name.startswith("/") or "\\" in name:
        raise ContainerError(f"unsafe member name {name!r}")


# ---------------------------------------------------------------------------
# Geometry gate (G3) — per class law on the image bytes
# ---------------------------------------------------------------------------


def _check_mbr_law(image: bytes, spec: CapsuleVariantSpec) -> dict:
    if len(image) > MAX_IMAGE_BYTES:
        raise GeometryError("image exceeds structural bound")
    _, entries = parse_dos_mbr(image)
    facts: dict = {"table": "dos-mbr", "partitions": []}
    by_slot = {e.slot: e for e in entries}
    for law in spec.mbr_law:
        entry = by_slot[law.slot]
        if entry.type_byte == 0 and entry.sectors == 0:
            raise GeometryError(
                f"{spec.variant_id}: MBR slot {law.slot} ({law.purpose}) is empty"
            )
        if entry.type_byte != law.type_byte:
            raise GeometryError(
                f"{spec.variant_id}: MBR slot {law.slot} type "
                f"{entry.type_byte:#04x} != law {law.type_byte:#04x} ({law.purpose})"
            )
        if entry.start_lba != law.start_lba:
            raise GeometryError(
                f"{spec.variant_id}: MBR slot {law.slot} start LBA {entry.start_lba} "
                f"!= law {law.start_lba} ({law.purpose})"
            )
        if entry.sectors < law.min_sectors:
            raise GeometryError(
                f"{spec.variant_id}: MBR slot {law.slot} has {entry.sectors} sectors, "
                f"law requires >= {law.min_sectors} ({law.purpose})"
            )
        end = entry.start_lba + entry.sectors
        if end * SECTOR > len(image):
            raise GeometryError(
                f"{spec.variant_id}: MBR slot {law.slot} spans past image end "
                f"({end} sectors > {len(image) // SECTOR})"
            )
        if law.bootable and not entry.bootable:
            raise GeometryError(
                f"{spec.variant_id}: MBR slot {law.slot} ({law.purpose}) must be bootable"
            )
        facts["partitions"].append(
            {
                "slot": law.slot,
                "purpose": law.purpose,
                "start_lba": entry.start_lba,
                "sectors": entry.sectors,
                "type": f"{entry.type_byte:#04x}",
                "bootable": entry.bootable,
            }
        )
    ordered = sorted(
        facts["partitions"], key=lambda p: p["start_lba"]
    )
    for prev, nxt in zip(ordered, ordered[1:]):
        prev_end = prev["start_lba"] + prev["sectors"]
        if nxt["start_lba"] < prev_end:
            raise GeometryError(
                f"{spec.variant_id}: MBR partitions overlap "
                f"(slot {prev['slot']} ends {prev_end}, slot {nxt['slot']} starts {nxt['start_lba']})"
            )
        if nxt["start_lba"] != prev_end:
            raise GeometryError(
                f"{spec.variant_id}: MBR partitions are not contiguous "
                f"(slot {prev['slot']} ends {prev_end}, slot {nxt['slot']} "
                f"starts {nxt['start_lba']} — corpus law pins contiguous spans)"
            )
    return facts


def _check_fat_law(image: bytes, spec: CapsuleVariantSpec, p1: MbrPartitionEntry) -> dict:
    volume = _slice(
        image, p1.start_lba * SECTOR, p1.sectors * SECTOR, what=f"{spec.variant_id} p1"
    )
    expected_kind = "FAT32" if spec.fat_volume == "fat32" else "FAT16"
    probe = _FatVolume(volume, what=f"{spec.variant_id}-p1")
    stamped = volume[82:87] if probe.is_fat32 else volume[54:59]
    if stamped.decode("ascii", errors="replace") != expected_kind:
        raise GeometryError(
            f"{spec.variant_id}: p1 carries {stamped!r}, class law requires {expected_kind}"
        )
    files = probe.list_root()
    names_in_order = [f.name for f in files]
    if spec.fat_required_first:
        first = names_in_order[0].lower() if names_in_order else ""
        if first != spec.fat_required_first:
            raise GeometryError(
                f"{spec.variant_id}: p1 file-order law violated — first root-dir "
                f"entry is {names_in_order[0] if names_in_order else '<empty>'!r}, "
                f"must be {spec.fat_required_first!r}"
            )
    present = {n.lower() for n in names_in_order}
    for required in spec.fat_required_files:
        if required.lower() not in present:
            raise GeometryError(
                f"{spec.variant_id}: p1 missing required boot file {required!r}"
            )
    # Boot-input magic census — the twin extraction scripts' law: a uImage
    # must carry legacy magic 0x27051956, a DTB 0xD00DFEED, a bitstream
    # container gzip magic.  A pinned sha alone does not prove the payload
    # is the right CLASS of artifact.
    magic_by_name = {
        "uimage": b"\x27\x05\x19\x56",  # legacy uImage magic (BE)
        "devicetree.dtb": b"\xd0\x0d\xfe\xed",  # FDT magic (BE)
        "system.bit.gz": GZIP_MAGIC,
    }
    for file in files:
        want = magic_by_name.get(file.name.lower())
        if want is not None and not file.data.startswith(want):
            raise GeometryError(
                f"{spec.variant_id}: p1 file {file.name!r} fails its boot-input "
                f"magic census (expected {want!r}, found {file.data[:4]!r})"
            )
    return {
        "kind": expected_kind,
        "files_in_order": names_in_order,
        "artifact_digests": {
            f.name: {"bytes": f.size, "sha256": hashlib.sha256(f.data).hexdigest()}
            for f in files
        },
    }


def check_variant_geometry(image: bytes, spec: CapsuleVariantSpec) -> dict:
    """G3 — enforce the class's partition/medium law on the image bytes.

    Returns the geometry facts the mint folds into the manifest and the
    verifier re-derives.  For the deliberately-unpinned STM32MP15 class this
    records honesty, not layout.
    """
    if not spec.geometry_pinned:
        return {
            "table": "unpinned",
            "note": (
                "STM32MP15/BCB100 geometry is unpinned (atlas T1: public docs "
                "only, no held unit). The rail verifies custody, never layout, "
                "for this class."
            ),
        }
    if spec.gpt_partition_count is not None:
        info = parse_gpt(image)
        if len(info.entries) != spec.gpt_partition_count:
            raise GeometryError(
                f"{spec.variant_id}: GPT carries {len(info.entries)} partitions, "
                f"class law pins exactly {spec.gpt_partition_count}"
            )
        for idx, entry in enumerate(info.entries):
            end = (entry.last_lba + 1) * SECTOR
            if end > len(image):
                raise GeometryError(
                    f"{spec.variant_id}: GPT partition {entry.index} spans past image end"
                )
        return {
            "table": "gpt",
            "partitions": [
                {
                    "index": e.index,
                    "purpose": spec.gpt_purposes[i],
                    "first_lba": e.first_lba,
                    "last_lba": e.last_lba,
                    "name": e.name,
                }
                for i, e in enumerate(info.entries)
            ],
        }
    facts = _check_mbr_law(image, spec)
    by_slot = {e.slot: e for e in parse_dos_mbr(image)[1]}
    if spec.fat_volume != "none":
        p1 = by_slot[1]
        facts["boot_volume"] = _check_fat_law(image, spec, p1)
    if spec.squashfs_partition_slot:
        p2 = by_slot[spec.squashfs_partition_slot]
        p2_start = p2.start_lba * SECTOR
        magic = _slice(image, p2_start, 4, what=f"{spec.variant_id} p2")
        if magic != SQUASHFS_MAGIC:
            raise GeometryError(
                f"{spec.variant_id}: p2 does not begin with squashfs magic "
                f"{SQUASHFS_MAGIC!r} (found {magic!r})"
            )
        facts["squashfs_partition"] = {
            "slot": p2.slot,
            "start_lba": p2.start_lba,
            "sectors": p2.sectors,
        }
    return facts


def _squashfs_used_bytes(image: bytes, spec: CapsuleVariantSpec) -> Optional[int]:
    """Best-effort size of the p2 squashfs (superblock bytes_used @0x28)."""
    if not spec.squashfs_partition_slot:
        return None
    _, entries = parse_dos_mbr(image)
    p2 = entries[spec.squashfs_partition_slot - 1]
    head = _slice(image, p2.start_lba * SECTOR, 96, what="squashfs superblock")
    if head[:4] != SQUASHFS_MAGIC:
        raise GeometryError("p2 superblock magic lost before bytes_used read")
    # squashfs_super_block: s_magic@0 ... root_inode@40 (u64), bytes_used@48 (u64)
    used = struct.unpack_from("<Q", head, 48)[0]
    # The release train pins the 4096-PADDED extent (the dd-block staging
    # law; proven on the real drop-1 s19 image: superblock 19,969,636 vs
    # manifest pin 19,972,096 = ceil/4096).  Hash the padded prefix so a
    # rail capsule and a release-train manifest agree byte-for-byte.
    padded = (used + 4095) // 4096 * 4096
    if not (0 < padded <= p2.sectors * SECTOR):
        raise GeometryError(f"p2 squashfs padded extent {padded} inconsistent with partition span")
    return padded


# ---------------------------------------------------------------------------
# Manifest custody (G2) + honesty (G5)
# ---------------------------------------------------------------------------


def _check_manifest(spec: CapsuleVariantSpec, members: dict[str, bytes]) -> dict:
    raw_manifest = members.get(MANIFEST_MEMBER)
    if raw_manifest is None:
        raise ManifestError(f"{MANIFEST_MEMBER} missing")
    if len(raw_manifest) > 4 * 1024 * 1024:
        raise ManifestError("manifest exceeds 4 MiB bound")
    try:
        manifest = json.loads(raw_manifest.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ManifestError(f"manifest is not ASCII JSON: {exc}") from exc
    if canonical_json(manifest) != raw_manifest:
        raise ManifestError("manifest is not canonical (sorted keys, compact separators)")
    if manifest.get("capsule_schema") != "dcent.capsule-rail/1":
        raise ManifestError("unexpected capsule_schema")
    if manifest.get("variant_id") != spec.variant_id:
        raise ManifestError(
            f"manifest declares variant {manifest.get('variant_id')!r}, "
            f"capsule was opened as {spec.variant_id!r}"
        )
    expected_keys = {
        "capsule_schema",
        "variant_id",
        "board_target",
        "version",
        "channel",
        "source_date_epoch",
        "labels",
        "members",
    }
    if spec.container == "image-bundle":
        expected_keys.add("geometry")
        if spec.squashfs_partition_slot:
            expected_keys.add("rootfs.squashfs")
    else:
        expected_keys.update({"mechanism", "rootfs_window_bytes"})
    if set(manifest) != expected_keys:
        raise ManifestError(
            f"manifest top-level keys drift: missing="
            f"{sorted(expected_keys - set(manifest))} extra="
            f"{sorted(set(manifest) - expected_keys)}"
        )
    table = manifest.get("members", {})
    if not isinstance(table, dict):
        raise ManifestError("manifest members table is not an object")
    expected = set(members) - {MANIFEST_MEMBER, SIGNATURE_MEMBER}
    listed = set(table)
    if expected != listed:
        raise ManifestError(
            f"manifest member table drift: unlisted={sorted(expected - listed)} "
            f"unknown={sorted(listed - expected)}"
        )
    for name in sorted(expected):
        pin = table[name]
        data = members[name]
        got_sha = hashlib.sha256(data).hexdigest()
        if not isinstance(pin, dict) or set(pin) != {"sha256", "bytes"}:
            raise ManifestError(f"member {name!r} pin malformed")
        if pin["bytes"] != len(data):
            raise ManifestError(f"member {name!r} byte-count drift ({pin['bytes']} != {len(data)})")
        if pin["sha256"] != got_sha:
            raise ManifestError(f"member {name!r} sha256 mismatch (tampered content)")
    _check_honesty(spec, manifest)
    return manifest


def _check_honesty(spec: CapsuleVariantSpec, manifest: dict) -> None:
    """G5 — labels must equal the REGISTERED variant truth, and the class's
    one-mechanism / media laws must hold.  This gate exists so that a VALID
    signature over a LYING manifest still fails."""
    labels = manifest.get("labels")
    if labels != spec.labels_block():
        raise HonestyError(
            f"labels block drift from registered truth for {spec.variant_id!r}: {labels!r}"
        )
    if spec.mechanism and manifest.get("mechanism") != spec.mechanism:
        raise HonestyError(
            f"{spec.variant_id}: mechanism must be exactly {spec.mechanism!r} "
            f"(one-mechanism law), found {manifest.get('mechanism')!r}"
        )
    text = json.dumps(manifest)
    lowered = text.lower()
    if spec.variant_id == "cv1835-emmc":
        for banned in ("a/b", '"ab"', "fallback", "sd card", "sdcard"):
            if banned in lowered:
                raise HonestyError(
                    "cv1835-emmc: no A/B fallback exists and SD is structurally "
                    f"impossible; banned claim {banned!r} in manifest"
                )
    if not spec.geometry_pinned:
        geo = manifest.get("geometry", {})
        if geo.get("table") != "unpinned":
            raise HonestyError(
                "stm32mp15-sd: geometry_pinned is false — any pinned layout "
                "claim is a lie this gate refuses"
            )


# ---------------------------------------------------------------------------
# Pipeline stage 1 — mint
# ---------------------------------------------------------------------------


def _require_epoch(source_date_epoch: int) -> int:
    if isinstance(source_date_epoch, bool) or not isinstance(source_date_epoch, int):
        raise DeterminismError("SOURCE_DATE_EPOCH must be an integer")
    if not (0 <= source_date_epoch <= MAX_SDE):
        raise DeterminismError(f"SOURCE_DATE_EPOCH {source_date_epoch} outside [0, {MAX_SDE}]")
    return source_date_epoch


def _mint_image_manifest_facts(spec: CapsuleVariantSpec, image: bytes) -> dict:
    geometry = check_variant_geometry(image, spec)
    facts: dict = {"geometry": geometry}
    if spec.squashfs_partition_slot:
        used = _squashfs_used_bytes(image, spec)
        facts["rootfs.squashfs"] = {
            "bytes": used,
            "sha256": hashlib.sha256(
                _slice(
                    image,
                    geometry["squashfs_partition"]["start_lba"] * SECTOR,
                    used,
                    what="rootfs prefix",
                )
            ).hexdigest(),
        }
    return facts


def mint_capsule(
    variant_id: str,
    payload: Mapping[str, bytes],
    out_path: Path,
    *,
    board_target: str,
    version: str,
    channel: str,
    source_date_epoch: int,
) -> dict:
    """Mint one deterministic unsigned capsule for a board class.

    ``payload`` maps member names to bytes.  Image classes take exactly one
    entry, ``image``; the archive class takes the variant's typed members
    (``transition/stage1.sh``, ``rootfs.uImage``, plus optional custody
    members).  The mint runs the class geometry gate fail-closed on image
    bytes BEFORE wrapping, so an unlawful image can never become a capsule.
    """
    spec = variant_spec(variant_id)
    epoch = _require_epoch(source_date_epoch)
    if not board_target or not all(c.isalnum() or c in "-_" for c in board_target):
        raise CapsuleRailError(f"board_target {board_target!r} is not a slug")
    if channel not in ("beta", "stable"):
        raise CapsuleRailError(f"channel must be beta|stable, got {channel!r}")
    if not version or len(version) > 64:
        raise CapsuleRailError(f"version {version!r} invalid")
    out_path = Path(out_path)
    if out_path.exists() or out_path.is_symlink():
        raise CapsuleRailError(f"refusing to replace existing path {out_path}")

    members: dict[str, bytes] = {}
    manifest: dict = {
        "capsule_schema": "dcent.capsule-rail/1",
        "variant_id": spec.variant_id,
        "board_target": board_target,
        "version": version,
        "channel": channel,
        "source_date_epoch": epoch,
        "labels": spec.labels_block(),
    }

    if spec.container == "image-bundle":
        if set(payload) != {"image"}:
            raise CapsuleRailError(
                f"{spec.variant_id} mint takes exactly one payload member 'image', "
                f"got {sorted(payload)}"
            )
        image = payload["image"]
        if len(image) < SECTOR:
            raise GeometryError("image smaller than one sector")
        facts = _mint_image_manifest_facts(spec, image)
        manifest.update(facts)
        image_name = spec.image_member_name(board_target)
        members[image_name] = image
        members[RELEASE_TXT_MEMBER] = (
            f"sha256={hashlib.sha256(image).hexdigest()}\n"
            f"board_target={board_target}\nvariant={spec.variant_id}\n"
        ).encode("ascii")
    else:
        missing = [m for m in spec.archive_required_members if m not in payload]
        if missing:
            raise CapsuleRailError(f"{spec.variant_id} mint missing members: {missing}")
        known = set(spec.archive_required_members) | {
            "target-authorizer.json",
            "install-custody.md",
            "recovery-notes.md",
        }
        unknown = [m for m in payload if m not in known]
        if unknown:
            raise CapsuleRailError(
                f"{spec.variant_id} mint refuses unknown members: {unknown}"
            )
        for name in payload:
            _validate_member_name(name)
        stage1 = payload[spec.archive_required_members[0]]
        if not stage1.startswith(b"#!"):
            raise CapsuleRailError("transition/stage1.sh must be a shell script (shebang)")
        rootfs = payload[spec.archive_rootfs_member]
        if len(rootfs) > spec.archive_rootfs_window_bytes:
            raise GeometryError(
                f"rootfs {len(rootfs)} bytes exceeds the "
                f"{spec.archive_rootfs_window_bytes:#x} NAND window law"
            )
        if struct.unpack_from(">I", rootfs, 0)[0] != UIMAGE_MAGIC:
            raise GeometryError("rootfs member must be a legacy uImage (magic 0x27051956)")
        manifest["mechanism"] = spec.mechanism
        manifest["rootfs_window_bytes"] = spec.archive_rootfs_window_bytes
        members.update(dict(payload))

    manifest["members"] = {
        name: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
        for name, data in members.items()
    }
    members[MANIFEST_MEMBER] = canonical_json(manifest)

    blob = _deterministic_tar(members, epoch)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return {
        "variant_id": spec.variant_id,
        "path": str(out_path),
        "capsule_sha256": hashlib.sha256(blob).hexdigest(),
        "capsule_bytes": len(blob),
        "signed": False,
        "members": sorted(members),
        "source_date_epoch": epoch,
    }


# ---------------------------------------------------------------------------
# Pipeline stage 2 — sign (dev-key lane; the production ceremony is untouched)
# ---------------------------------------------------------------------------


def _load_ed25519_private_key(key_pem_path: Path) -> Ed25519PrivateKey:
    key_path = Path(key_pem_path)
    try:
        mode = stat.S_IMODE(key_path.stat().st_mode)
    except OSError as exc:
        raise SignatureError(f"signing key unreadable: {exc}") from exc
    if mode & 0o077:
        raise SignatureError(
            f"dev-key custody law: signing key {key_path} must be mode 0600 "
            f"(found {mode:#o}) — group/other readable keys are refused"
        )
    try:
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except (ValueError, OSError) as exc:
        raise SignatureError(f"signing key is not an unencrypted PEM key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SignatureError("dev-key lane signs with Ed25519 only")
    return key


def sign_capsule(minted_path: Path, key_pem_path: Path, out_path: Path) -> dict:
    """Sign a minted (unsigned) capsule into the final shippable capsule.

    The signature is a detached RAW 64-byte Ed25519 over the exact
    ``CAPSULE_MANIFEST.json`` bytes, carried as the ``CAPSULE.sig`` member.
    Only the DEV-KEY lane pattern is honored here (twins'
    ``mint_runtime_image.sh``): the operator production-key ceremony (H5) is
    a separate process this rail never touches and never imports.
    """
    minted_path, out_path = Path(minted_path), Path(out_path)
    if out_path.exists() or out_path.is_symlink():
        raise SignatureError(f"refusing to replace existing path {out_path}")
    members = _read_capsule_members(minted_path)
    if SIGNATURE_MEMBER in members:
        raise SignatureError(f"{minted_path} is already signed")
    manifest = json.loads(members[MANIFEST_MEMBER].decode("ascii"))
    epoch = manifest.get("source_date_epoch")
    _require_epoch(epoch if isinstance(epoch, int) else -1)
    key = _load_ed25519_private_key(key_pem_path)
    signature = key.sign(members[MANIFEST_MEMBER])
    if len(signature) != 64:
        raise SignatureError(f"Ed25519 raw signature must be 64 bytes, got {len(signature)}")
    members[SIGNATURE_MEMBER] = signature
    blob = _deterministic_tar(members, epoch)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(blob)
    return {
        "variant_id": manifest["variant_id"],
        "path": str(out_path),
        "capsule_sha256": hashlib.sha256(blob).hexdigest(),
        "capsule_bytes": len(blob),
        "signed": True,
        "signature_member": SIGNATURE_MEMBER,
        "signature_sha256": hashlib.sha256(signature).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Pipeline stage 3 — verify (G1..G5)
# ---------------------------------------------------------------------------


def _load_trusted_pubkey(pubkey) -> Ed25519PublicKey:
    if isinstance(pubkey, (bytes, bytearray)):
        raw = bytes(pubkey)
        if len(raw) == 32:
            return Ed25519PublicKey.from_public_bytes(raw)
        try:
            key = serialization.load_pem_public_key(raw)
        except ValueError as exc:
            raise SignatureError(f"trusted pubkey is neither 32 raw bytes nor PEM: {exc}") from exc
    else:
        try:
            key = serialization.load_pem_public_key(Path(pubkey).read_bytes())
        except (OSError, ValueError) as exc:
            raise SignatureError(f"trusted pubkey file unreadable: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SignatureError("trusted pubkey must be Ed25519")
    return key


def verify_capsule(path: Path, *, pubkey, variant_id: Optional[str] = None) -> dict:
    """Run all five gates.  Returns per-gate pass report + manifest facts.

    ``variant_id`` may be passed to pin expectations; otherwise the variant
    is taken from the manifest (and its labels are checked against the
    REGISTERED truth, so a self-declared variant cannot drift).
    """
    path = Path(path)
    members = _read_capsule_members(path)  # G1 container bounds + names
    manifest_bytes = members[MANIFEST_MEMBER]
    try:
        declared = json.loads(manifest_bytes.decode("ascii"))
        declared_variant = declared["variant_id"]
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError) as exc:
        raise ManifestError(f"manifest unreadable before gate dispatch: {exc}") from exc
    spec = variant_spec(declared_variant)
    if variant_id is not None and variant_id != declared_variant:
        raise ManifestError(
            f"capsule declares {declared_variant!r}, caller pinned {variant_id!r}"
        )
    manifest = _check_manifest(spec, members)  # G2 (+ G5 labels fold-in)
    gates = {"g1_container": "pass", "g2_manifest": "pass", "g5_honesty": "pass"}

    # G3 geometry — re-derive on the image member bytes.
    geometry = {"table": manifest.get("geometry", {}).get("table", "archive")}
    if spec.container == "archive":
        rootfs = members.get(spec.archive_rootfs_member)
        if rootfs is None:
            raise GeometryError(f"rootfs member {spec.archive_rootfs_member!r} missing")
        if len(rootfs) > spec.archive_rootfs_window_bytes:
            raise GeometryError(
                f"rootfs {len(rootfs)} bytes exceeds the "
                f"{spec.archive_rootfs_window_bytes:#x} NAND window law"
            )
        if struct.unpack_from(">I", rootfs, 0)[0] != UIMAGE_MAGIC:
            raise GeometryError("rootfs member is not a legacy uImage (magic drift)")
    if spec.container == "image-bundle":
        image_name = spec.image_member_name(manifest["board_target"])
        if image_name not in members:
            raise ManifestError(f"image member {image_name!r} missing from capsule")
        geometry = check_variant_geometry(members[image_name], spec)
        minted_geometry = declared.get("geometry", {})
        if spec.geometry_pinned and geometry != minted_geometry:
            raise GeometryError(
                "image geometry drifted from the minted/signed manifest facts"
            )
        if spec.squashfs_partition_slot:
            used = _squashfs_used_bytes(members[image_name], spec)
            pinned = declared.get("rootfs.squashfs", {})
            prefix = _slice(
                members[image_name],
                geometry["squashfs_partition"]["start_lba"] * SECTOR,
                used,
                what="rootfs prefix",
            )
            if (
                pinned.get("bytes") != used
                or pinned.get("sha256") != hashlib.sha256(prefix).hexdigest()
            ):
                raise GeometryError("p2 squashfs prefix drifted from the signed pins")
        rel_sha_line = members.get(RELEASE_TXT_MEMBER, b"").decode("ascii", "replace")
        want = f"sha256={hashlib.sha256(members[image_name]).hexdigest()}"
        if want not in rel_sha_line.splitlines():
            raise GeometryError("release.txt sha256 line does not match the image bytes")
    gates["g3_geometry"] = "pass"

    # G4 signature — explicit trusted pubkey only.
    signature = members.get(SIGNATURE_MEMBER)
    if signature is None:
        raise SignatureError(f"capsule is unsigned ({SIGNATURE_MEMBER} missing)")
    if len(signature) != 64:
        raise SignatureError("signature member is not a raw 64-byte Ed25519 signature")
    trusted = _load_trusted_pubkey(pubkey)
    try:
        trusted.verify(signature, manifest_bytes)
    except Exception as exc:  # InvalidSignature and friends
        raise SignatureError(f"signature does not verify under the trusted pubkey: {exc}") from exc
    gates["g4_signature"] = "pass"

    return {
        "path": str(path),
        "variant_id": spec.variant_id,
        "gates": gates,
        "manifest": manifest,
        "geometry": geometry,
    }


# ---------------------------------------------------------------------------
# Pipeline stage 4 — extract (verify-first, no-overwrite, re-hash)
# ---------------------------------------------------------------------------


def extract_capsule(path: Path, out_dir: Path, *, pubkey) -> dict:
    """Verify (all gates) then extract every member with re-hashing.

    Zynq capsules additionally stage the boot artifacts read back OUT of the
    image FAT and the p2 rootfs.squashfs prefix, each re-verified against
    the signed manifest — the twin J3 discipline without loop mounts.
    """
    report = verify_capsule(path, pubkey=pubkey)
    spec = variant_spec(report["variant_id"])
    manifest = report["manifest"]
    members = _read_capsule_members(Path(path))
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    extracted: dict[str, dict] = {}

    def _stage(name: str, data: bytes, sha: str) -> None:
        target = out_dir / name
        if target.exists() or target.is_symlink():
            raise ExtractionError(f"refusing to overwrite {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        got = hashlib.sha256(data).hexdigest()
        if got != sha:
            raise ExtractionError(f"re-hash drift for {name}")
        extracted[name] = {"bytes": len(data), "sha256": got}

    for name, pin in manifest["members"].items():
        _stage(name, members[name], pin["sha256"])

    staged_from_image: dict[str, dict] = {}
    if spec.container == "image-bundle":
        image_name = spec.image_member_name(manifest["board_target"])
        image = members[image_name]
        if spec.fat_volume != "none":
            _, entries = parse_dos_mbr(image)
            volume = _slice(
                image, entries[0].start_lba * SECTOR, entries[0].sectors * SECTOR,
                what="p1 volume",
            )
            digests = manifest["geometry"]["boot_volume"]["artifact_digests"]
            for fat_name, pin in digests.items():
                if fat_name in ("README", "README.TXT"):
                    continue
                file = read_fat_file(volume, fat_name, what="p1")
                if (
                    file.size != pin["bytes"]
                    or hashlib.sha256(file.data).hexdigest() != pin["sha256"]
                ):
                    raise ExtractionError(
                        f"FAT artifact {fat_name!r} drifted from the signed digest table"
                    )
                staged_from_image[fat_name] = {
                    "bytes": file.size,
                    "sha256": hashlib.sha256(file.data).hexdigest(),
                }
        if spec.squashfs_partition_slot:
            geometry = report["geometry"]
            used = _squashfs_used_bytes(image, spec)
            prefix = _slice(
                image,
                geometry["squashfs_partition"]["start_lba"] * SECTOR,
                used,
                what="rootfs prefix",
            )
            pinned = manifest["rootfs.squashfs"]
            if (
                used != pinned["bytes"]
                or hashlib.sha256(prefix).hexdigest() != pinned["sha256"]
            ):
                raise ExtractionError("p2 rootfs.squashfs prefix drifted from signed pins")
            _stage("rootfs.squashfs", prefix, pinned["sha256"])

    return {
        "variant_id": report["variant_id"],
        "gates": report["gates"],
        "out_dir": str(out_dir),
        "extracted": extracted,
        "staged_from_image": staged_from_image,
    }


# ---------------------------------------------------------------------------
# Composition — the round-trip the tests and any future CLI ride
# ---------------------------------------------------------------------------


def round_trip(
    variant_id: str,
    payload: Mapping[str, bytes],
    work_dir: Path,
    *,
    board_target: str,
    version: str,
    channel: str,
    source_date_epoch: int,
    key_pem_path: Path,
    pubkey,
) -> dict:
    """mint → sign → verify → extract → verify-contents, one report."""
    work_dir = Path(work_dir)
    minted = work_dir / "capsule-minted.tar.gz"
    signed = work_dir / "capsule-signed.tar.gz"
    out_dir = work_dir / "extracted"
    mint_report = mint_capsule(
        variant_id,
        payload,
        minted,
        board_target=board_target,
        version=version,
        channel=channel,
        source_date_epoch=source_date_epoch,
    )
    sign_report = sign_capsule(minted, key_pem_path, signed)
    verify_report = verify_capsule(signed, pubkey=pubkey)
    extract_report = extract_capsule(signed, out_dir, pubkey=pubkey)
    return {
        "mint": mint_report,
        "sign": sign_report,
        "verify": verify_report,
        "extract": extract_report,
    }
