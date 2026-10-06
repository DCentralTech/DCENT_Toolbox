# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Host-only readback validator for the exact S17-family AM2 SD boot-media layout.

This completes the S17-family SD media contract join for the four joined
capsule targets (``am2-s17p``, ``am2-s17plus``, ``am2-t17``, ``am2-t17plus``):
capsule target -> SD media layout -> post-build readback.

Layout authority is dcentos/scripts/build_sd_s19pro.sh (the only
builder the four targets admit): a two-partition DOS-label image with

* p1 — FAT32 boot partition, offset 1 MiB, exactly 96 MiB, type 0x0c,
  bootable, volume label ``DCENTOS``, holding the exact flat boot-member set
  copied by the builder (``boot.bin``, ``u-boot.img``, ``system.bit.gz``,
  ``system_bm.bit.gz``, ``miner.btm``, ``miner.btm.sig``, ``uImage``,
  ``devicetree.dtb``, ``uEnv.txt``, ``am2-fabric.itb``); and
* p2 — type 0x83 immediately after p1, starting with a raw squashfs
  (``hsqs``), mounted read-only by the kernel (the proven lab unit/.109 NAND
  runtime model).

``uEnv.txt`` is verified against the builder's SD-TRIAL CONTRACT: the
squashfs-root bootargs, the ``sd_uenvcmd`` SD load chain, the stock
chain-load ``uenvcmd`` entry (the zero-NAND-write stock-unit trial path), and
the absence of any persistent-storage mutation command. The ``boot_stock``
flag file is the documented operator escape and is deliberately NOT a member
the builder writes, so readback never requires it.

This module reads local regular files only. It never opens a block device,
contacts a miner, writes removable media, or grants persistent-install or
NAND-mutation authority. A ``readback_verified`` result means "this local
image decodes to the exact builder layout", nothing more.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import struct

from dcent_toolbox.core.am2_x17_inner_media import _validate_zynq_boot


class Am2S17SdReadbackError(ValueError):
    """Raised when the readback input is absent, unreadable, or unsafe."""


MAX_IMAGE_BYTES = 4 * 1024 * 1024 * 1024
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_UENV_BYTES = 64 * 1024
_HASH_CHUNK = 4 * 1024 * 1024

# The four S17-family capsule targets share the builder layout (the builder
# header records: "all BM1397 17-series SKUs ride the same held Braiins am2-s17
# boot components per A2 section 3"). The manifest targets differ per row.
S17_SD_MEDIA_TARGETS: tuple[str, ...] = (
    "am2-s17p",
    "am2-s17plus",
    "am2-t17",
    "am2-t17plus",
)

_BOOT_PARTITION_OFFSET_SECTORS = 2048  # 1 MiB
_BOOT_PARTITION_SECTORS = 196608  # exactly 96 MiB (BOOT_SIZE_MB=96)
_BOOT_PARTITION_TYPE = 0x0C  # FAT32 LBA
_ROOTFS_PARTITION_TYPE = 0x83  # Linux (raw squashfs payload)
_FAT_VOLUME_LABEL = "DCENTOS"

# Exact flat boot-member set copied into the FAT root by the builder, with
# per-member readback size ceilings. ``boot_stock`` is intentionally absent:
# it is the documented operator-created escape, never a builder output.
REQUIRED_BOOT_MEMBERS: tuple[tuple[str, int], ...] = (
    ("boot.bin", 16 * 1024 * 1024),
    ("u-boot.img", 4 * 1024 * 1024),
    ("system.bit.gz", 64 * 1024 * 1024),
    ("system_bm.bit.gz", 64 * 1024 * 1024),
    ("miner.btm", 64 * 1024 * 1024),
    ("miner.btm.sig", 64 * 1024),
    ("uImage", 16 * 1024 * 1024),
    ("devicetree.dtb", 1024 * 1024),
    ("uEnv.txt", MAX_UENV_BYTES),
    ("am2-fabric.itb", 64 * 1024 * 1024),
)

# Load-bearing uEnv contract tokens, pinned to the builder's uEnv heredoc as of
# this dispatch (2026-09-11). Re-pin on any builder uEnv change.
UENV_REQUIRED_TOKENS: tuple[str, ...] = (
    "root=/dev/mmcblk0p2",
    "rootfstype=squashfs",
    "sd_uenvcmd=",
    "bm_load_sd_images=fatload mmc 0",
    "bootm ${bm_kernel_addr} - ${bm_devicetree_addr}",
    "uenvcmd=load mmc 0 0x3FFFFC0 u-boot.img",
    "bm_load_bitstream=load mmc 0",
)

# The SD-TRIAL CONTRACT is zero NAND writes: the FAT payload must not contain
# any command that mutates persistent storage on the miner.
UENV_FORBIDDEN_TOKENS: tuple[str, ...] = (
    "nand write",
    "nand erase",
    "nand scrub",
    "nandwrite",
    "saveenv",
    "sf write",
    "sf erase",
    "mmc write",
)

_UIMAGE_MAGIC = b"\x27\x05\x19\x56"  # U-Boot legacy image (big-endian word)
_DTB_MAGIC = b"\xd0\x0d\xfe\xed"  # flattened device tree
_GZIP_MAGIC = b"\x1f\x8b"
_SQUASHFS_MAGIC = b"hsqs"


@dataclass(frozen=True)
class Am2S17SdReadbackResult:
    """Readback outcome for one local SD image. Never an authority grant."""

    board_target: str
    state: str  # "readback_verified" | "readback_refused"
    message: str
    partitions: tuple[dict[str, object], ...] = ()
    fat_label: str = ""
    members: tuple[dict[str, object], ...] = ()
    uenv_state: str = ""
    rootfs_magic_state: str = ""
    checks: tuple[str, ...] = field(default=())
    image_sha256: str = ""
    proof_scope: str = "local_artifact_only"
    device_contact: str = "none"
    block_device_write: str = "none"
    persistent_install_authorized: bool = False
    nand_mutation_authorized: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "board_target": self.board_target,
            "state": self.state,
            "message": self.message,
            "partitions": [dict(p) for p in self.partitions],
            "fat_label": self.fat_label,
            "members": [dict(m) for m in self.members],
            "uenv_state": self.uenv_state,
            "rootfs_magic_state": self.rootfs_magic_state,
            "checks": list(self.checks),
            "image_sha256": self.image_sha256,
            "proof_scope": self.proof_scope,
            "device_contact": self.device_contact,
            "block_device_write": self.block_device_write,
            "persistent_install_authorized": self.persistent_install_authorized,
            "nand_mutation_authorized": self.nand_mutation_authorized,
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _read_partitions(mbr: bytes) -> list[dict[str, object]]:
    observed: list[dict[str, object]] = []
    for index in range(4):
        entry = mbr[446 + index * 16 : 446 + (index + 1) * 16]
        lba, sectors = struct.unpack_from("<II", entry, 8)
        observed.append(
            {
                "index": index,
                "bootable": entry[0] == 0x80,
                "type": entry[4],
                "start_sector": lba,
                "sectors": sectors,
            }
        )
    return observed


def _fat32_directory(partition: bytes, label: str) -> dict[str, bytes]:
    """Bounded read-only FAT32 root-directory walk of the boot partition.

    Requires 512-byte sectors, two identical FAT copies, a valid backup boot
    sector, and a flat root directory; returns member name -> exact bytes for
    the entries present (long names assembled with checksum verification).
    """
    if len(partition) != _BOOT_PARTITION_SECTORS * 512:
        raise Am2S17SdReadbackError("boot partition is not exactly 96 MiB")
    if partition[510:512] != b"\x55\xaa" or partition[6 * 512 + 510 : 6 * 512 + 512] != b"\x55\xaa":
        raise Am2S17SdReadbackError("FAT32 boot sector signature mismatch")
    bps, spc, reserved, fats = struct.unpack_from("<HBHB", partition, 11)
    root_entries = struct.unpack_from("<H", partition, 17)[0]
    total_16 = struct.unpack_from("<H", partition, 19)[0]
    fat16_sectors = struct.unpack_from("<H", partition, 22)[0]
    total_sectors, fat_sectors = struct.unpack_from("<II", partition, 32)
    root_cluster = struct.unpack_from("<I", partition, 44)[0]
    fsinfo_sector, backup_sector = struct.unpack_from("<HH", partition, 48)
    if (
        bps != 512
        or not 1 <= spc <= 128
        or not 8 <= reserved <= 128
        or fats != 2
        or root_entries
        or total_16
        or fat16_sectors
        or total_sectors * bps != len(partition)
        or not fat_sectors
        or 2 > root_cluster
        or partition[71:82] != label.encode().ljust(11, b" ")
        or partition[82:90] != b"FAT32   "
    ):
        raise Am2S17SdReadbackError("FAT32 geometry, label or filesystem type differs from the builder contract")
    if fsinfo_sector * bps + 512 > len(partition):
        raise Am2S17SdReadbackError("FAT32 FSInfo sector lies outside the boot partition")
    info = partition[fsinfo_sector * bps : (fsinfo_sector + 1) * bps]
    if (
        struct.unpack_from("<I", info)[0] != 0x41615252
        or struct.unpack_from("<I", info, 484)[0] != 0x61417272
        or struct.unpack_from("<I", info, 508)[0] != 0xAA550000
    ):
        raise Am2S17SdReadbackError("FAT32 FSInfo signatures differ")
    data_sector = reserved + fats * fat_sectors
    cluster_size = bps * spc
    clusters = (total_sectors - data_sector) // spc
    if clusters < 1 or fat_sectors * bps < (clusters + 2) * 4:
        raise Am2S17SdReadbackError("invalid FAT32 allocation geometry")
    fat = partition[reserved * bps : (reserved + fat_sectors) * bps]
    if fat != partition[(reserved + fat_sectors) * bps : data_sector * bps]:
        raise Am2S17SdReadbackError("FAT32 copies disagree")

    def chain(first: int, maximum: int) -> list[int]:
        values: list[int] = []
        seen: set[int] = set()
        while 2 <= first < 0x0FFFFFF8:
            if first > clusters + 1 or first in seen or len(values) >= maximum:
                raise Am2S17SdReadbackError("FAT32 chain loops, overruns or exceeds bound")
            seen.add(first)
            values.append(first)
            first = struct.unpack_from("<I", fat, first * 4)[0] & 0x0FFFFFFF
        if first < 0x0FFFFFF8:
            raise Am2S17SdReadbackError("invalid FAT32 chain terminator")
        return values

    def contents(clusters_chain: list[int]) -> bytes:
        return b"".join(
            partition[
                data_sector * bps
                + (value - 2) * cluster_size : data_sector * bps
                + (value - 1) * cluster_size
            ]
            for value in clusters_chain
        )

    directory = contents(chain(root_cluster, 1024))
    files: dict[str, bytes] = {}
    long_names: dict[int, bytes] = {}
    remaining = 0
    checksum: int | None = None
    for position in range(0, len(directory), 32):
        entry = directory[position : position + 32]
        if entry[0] == 0x00:
            break
        if entry[0] == 0xE5:
            raise Am2S17SdReadbackError("deleted directory entries are not builder output")
        if entry[11] == 0x0F:
            number = entry[0] & 0x1F
            if entry[0] & ~0x5F:
                raise Am2S17SdReadbackError("invalid long-name entry flags")
            if entry[0] & 0x40:
                if remaining or long_names or not 1 <= number <= 20:
                    raise Am2S17SdReadbackError("invalid long-name start entry")
                remaining, checksum = number, entry[13]
            if (
                not remaining
                or number != remaining
                or entry[13] != checksum
                or entry[12]
                or entry[26:28] != b"\x00\x00"
            ):
                raise Am2S17SdReadbackError("long-name order or checksum mismatch")
            long_names[number] = entry[1:11] + entry[14:26] + entry[28:32]
            remaining -= 1
            continue
        if entry[11] & 0x08:
            # Volume label entry: bind it to the exact builder label.
            if entry[:11] != label.encode().ljust(11, b" ") or entry[11] != 0x08:
                raise Am2S17SdReadbackError("FAT volume label differs from DCENTOS")
            continue
        if entry[11] & 0xD8 or remaining:
            raise Am2S17SdReadbackError("unexpected entry attributes or unfinished long name")
        base = entry[0:8].decode("ascii", errors="replace").rstrip()
        extension = entry[8:11].decode("ascii", errors="replace").rstrip()
        name = base + "." + extension if extension else base
        if long_names:
            actual = 0
            for value in entry[:11]:
                actual = (((actual & 1) << 7) + (actual >> 1) + value) & 255
            if actual != checksum:
                raise Am2S17SdReadbackError("short/long name checksum mismatch")
            encoded = b"".join(long_names[key] for key in sorted(long_names))
            try:
                decoded = encoded.decode("utf-16le")
            except UnicodeDecodeError as exc:
                raise Am2S17SdReadbackError("invalid UTF-16 long name") from exc
            name = decoded.split("\x00", 1)[0]
            long_names = {}
            remaining = 0
        cluster = (struct.unpack_from("<H", entry, 20)[0] << 16) | struct.unpack_from(
            "<H", entry, 26
        )[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        files[name.lower()] = contents(
            chain(cluster, (size + cluster_size - 1) // cluster_size + 1)
        )[:size]
    return files


def _member_records(files: dict[str, bytes]) -> tuple[dict[str, object], ...]:
    records: list[dict[str, object]] = []
    for name, ceiling in REQUIRED_BOOT_MEMBERS:
        data = files.get(name.lower())
        if data is None:
            continue
        record: dict[str, object] = {
            "name": name,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        if name == "boot.bin":
            try:
                record["format_state"] = _validate_zynq_boot(data, require_sd_contract=False)
            except ValueError as exc:
                record["format_state"] = f"refused: {exc}"
        elif name == "uImage":
            record["format_state"] = (
                "uimage-magic-verified" if data[:4] == _UIMAGE_MAGIC else "refused: uImage magic mismatch"
            )
        elif name == "devicetree.dtb":
            record["format_state"] = (
                "fdt-magic-verified" if data[:4] == _DTB_MAGIC else "refused: FDT magic mismatch"
            )
        elif name == "am2-fabric.itb":
            record["format_state"] = (
                "fit-magic-verified" if data[:4] == _DTB_MAGIC else "refused: FIT magic mismatch"
            )
        elif name == "system.bit.gz":
            record["format_state"] = (
                "gzip-magic-verified" if data[:2] == _GZIP_MAGIC else "refused: gzip magic mismatch"
            )
        elif name == "uEnv.txt":
            record["format_state"] = "uenv-contract-checked"
        else:
            record["format_state"] = "presence-and-ceiling-verified"
        records.append(record)
    return tuple(records)


def readback_am2_s17_sd_image(image_path: str | Path, board_target: str) -> Am2S17SdReadbackResult:
    """Decode one local S17-family SD image and verify the exact builder layout.

    ``board_target`` must be one of :data:`S17_SD_MEDIA_TARGETS`. The check is
    read-only and local-only: no block device, miner, or media is touched, and
    a verified result never authorizes a persistent install or NAND write.
    """
    target = (board_target or "").strip().lower()
    if target not in S17_SD_MEDIA_TARGETS:
        raise Am2S17SdReadbackError(
            f"unknown S17-family SD readback target: {board_target!r}; "
            f"expected one of {', '.join(S17_SD_MEDIA_TARGETS)}"
        )
    path = Path(image_path)
    if path.is_symlink() or not path.is_file():
        raise Am2S17SdReadbackError("SD image must be an existing regular non-symlink file")
    size = path.stat().st_size
    if size == 0 or size > MAX_IMAGE_BYTES:
        raise Am2S17SdReadbackError(
            f"SD image size {size} is outside the bounded readback range (1..{MAX_IMAGE_BYTES})"
        )

    checks: list[str] = []
    with path.open("rb") as handle:
        mbr = handle.read(512)
        if mbr[510:512] != b"\x55\xaa":
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="MBR signature mismatch",
            )
        observed = _read_partitions(mbr)
        boot = observed[0]
        rootfs = observed[1]
        if not boot["bootable"] or boot["type"] != _BOOT_PARTITION_TYPE:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="partition 1 is not the bootable FAT32 boot partition",
                partitions=tuple(observed),
            )
        if boot["start_sector"] != _BOOT_PARTITION_OFFSET_SECTORS:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message=(
                    "boot partition offset differs from the builder contract "
                    f"({boot['start_sector']} != {_BOOT_PARTITION_OFFSET_SECTORS})"
                ),
                partitions=tuple(observed),
            )
        if boot["sectors"] != _BOOT_PARTITION_SECTORS:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message=(
                    "boot partition size differs from the exact 96 MiB builder contract "
                    f"({boot['sectors']} != {_BOOT_PARTITION_SECTORS})"
                ),
                partitions=tuple(observed),
            )
        if rootfs["type"] != _ROOTFS_PARTITION_TYPE:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="partition 2 is not the Linux rootfs partition",
                partitions=tuple(observed),
            )
        if rootfs["start_sector"] != _BOOT_PARTITION_OFFSET_SECTORS + _BOOT_PARTITION_SECTORS:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="rootfs partition does not start immediately after the boot partition",
                partitions=tuple(observed),
            )
        if rootfs["sectors"] < 1:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="rootfs partition is empty",
                partitions=tuple(observed),
            )
        checks.append("mbr-partition-geometry-verified")

        handle.seek(_BOOT_PARTITION_OFFSET_SECTORS * 512)
        partition = handle.read(_BOOT_PARTITION_SECTORS * 512)
        try:
            files = _fat32_directory(partition, _FAT_VOLUME_LABEL)
        except Am2S17SdReadbackError as exc:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message=str(exc),
                partitions=tuple(observed),
            )
        checks.append("fat32-flat-directory-verified")

        missing = [name for name, _ in REQUIRED_BOOT_MEMBERS if name.lower() not in files]
        if missing:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="missing required boot members: " + ", ".join(missing),
                partitions=tuple(observed),
            )
        oversize = [
            name
            for name, ceiling in REQUIRED_BOOT_MEMBERS
            if name.lower() in files and len(files[name.lower()]) > ceiling
        ]
        if oversize:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="boot members exceed readback size ceilings: " + ", ".join(oversize),
                partitions=tuple(observed),
            )
        checks.append("boot-members-complete-within-ceilings")

        extra = sorted(set(files) - {name.lower() for name, _ in REQUIRED_BOOT_MEMBERS})
        if extra:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="unexpected FAT root entries outside the builder contract: "
                + ", ".join(extra),
                partitions=tuple(observed),
            )
        checks.append("no-unexpected-fat-root-entries")

        records = _member_records(files)
        bad_format = [
            str(record["name"])
            for record in records
            if str(record.get("format_state", "")).startswith("refused")
        ]
        if bad_format:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="boot member format verification failed: " + ", ".join(bad_format),
                partitions=tuple(observed),
                members=records,
            )
        checks.append("boot-member-formats-verified")

        uenv = files["uenv.txt"].decode("utf-8", errors="replace")
        missing_tokens = [token for token in UENV_REQUIRED_TOKENS if token not in uenv]
        if missing_tokens:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="uEnv.txt lacks required SD-TRIAL contract tokens: "
                + "; ".join(missing_tokens),
                partitions=tuple(observed),
                members=records,
            )
        lowered = uenv.lower()
        forbidden = [token for token in UENV_FORBIDDEN_TOKENS if token in lowered]
        if forbidden:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="uEnv.txt contains persistent-storage mutation commands: "
                + ", ".join(forbidden),
                partitions=tuple(observed),
                members=records,
            )
        uenv_state = "sd-trial-zero-nand-write-contract-verified"
        checks.append(uenv_state)

        handle.seek(rootfs["start_sector"] * 512)
        magic = handle.read(4)
        if magic != _SQUASHFS_MAGIC:
            return Am2S17SdReadbackResult(
                board_target=target,
                state="readback_refused",
                message="rootfs partition does not start with a raw squashfs (hsqs)",
                partitions=tuple(observed),
                members=records,
                uenv_state=uenv_state,
            )
        rootfs_magic_state = "squashfs-root-magic-verified"
        checks.append(rootfs_magic_state)

    return Am2S17SdReadbackResult(
        board_target=target,
        state="readback_verified",
        message="image decodes to the exact S17-family builder SD layout",
        partitions=tuple(observed),
        fat_label=_FAT_VOLUME_LABEL,
        members=records,
        uenv_state=uenv_state,
        rootfs_magic_state=rootfs_magic_state,
        checks=tuple(checks),
        image_sha256=_sha256_file(path),
    )
