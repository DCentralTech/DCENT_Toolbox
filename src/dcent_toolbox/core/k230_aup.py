# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""K230 Udisk update images — FAT32 container + K230 AUP package parser.

Canaan distributes home-line updates (Avalon Nano 3S …) as
``Avalon_<model>_release_Udisk_<ver>.aup.img.gz``: a gzip'd **FAT32 disk
image** (volume label ``K230_USB_UPFAT32``) that U-Boot boots as a USB
upgrade disk. The FAT filesystem carries:

* ``K230_USB._UP`` — empty marker,
* ``aupverinfo.txt`` — ``usb_up.aup=<original image name>``,
* ``USB_UP.AUP`` — the actual update package.

The K230 AUP package layout (decoded from the 2026-04-02 Nano 3S release,
all payload SHA-256s verified — see
research/avalon/K230_UDISK_AUP_FORMAT.md):

* 0x000..0x0B7 header: magic-ish u32 (BE ``0x10``), vendor ``canaan``,
  product (``Nano3s``), SoC (``k230``), build timestamp, firmware name,
  hardware tag (``N_MM1v1_X1``), software tag (``MM319``), ``USB``;
* six 0x48-byte item records at 0xB8: ``name[16]`` + **big-endian** u32
  ``(data_offset, data_size, nand_offset_a, nand_size_a, nand_offset_b,
  nand_size_b)`` + SHA-256 of the payload slice;
* payloads sequential from 0x800 — each item's end is the next item's
  start and the last ends exactly at EOF.

Item payloads: ``uboot`` / ``rtt`` / ``linux`` are Canaan ``"032K"`` boot
images; ``rootfs`` / ``app`` are raw UBI images; ``uboot_env`` is plaintext
U-Boot env. The (nand_offset, nand_size) pairs are the device partition map.
Some A/B targets are distinct (Nano 3S ``uboot`` and ``uboot_env``); others
are identical, meaning one write target receives the shared payload.

Distinct from the industrial K210 ``AUP format`` v0-v2 family
(``dcent-avalon-proto`` ``aup.rs``): shared magic lineage, different tail
layout and field endianness.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

K230_AUP_ITEM_SIZE = 0x48
K230_AUP_ITEM_COUNT_OFFSET_DEFAULT = 6
K230_AUP_ITEMS_OFFSET = 0xB8
K230_AUP_PAYLOAD_BASE = 0x800

UDISK_MARKER_FILE = "K230_USB._UP"
UDISK_PACKAGE_FILE = "USB_UP.AUP"
UDISK_VERSION_FILE = "aupverinfo.txt"


class K230AupError(ValueError):
    """A Udisk FAT32 image or K230 AUP package failed validation."""


# ------------------------------------------------------------- Udisk FAT32


def parse_udisk_fat32(data: bytes) -> Dict[str, bytes]:
    """Extract every file from a Udisk FAT32 image (minimal reader).

    Handles the stock layout: BPB located via the ``mkfs.fat`` OEM string
    (the stock image keeps LBA0 empty and boots from LBA1), FAT32 with LFN
    entries. Read-only; no external dependencies.
    """
    bpb = data.find(b"mkfs.fat")
    if bpb < 0:
        raise K230AupError("no FAT32 BPB (mkfs.fat OEM) found — not a Udisk image")
    bpb -= 3  # OEM name starts at BPB+3

    def u16(off: int) -> int:
        return struct.unpack_from("<H", data, bpb + off)[0]

    def u32(off: int) -> int:
        return struct.unpack_from("<I", data, bpb + off)[0]

    bytes_per_sec = u16(11)
    sec_per_clus = data[bpb + 13]
    reserved = u16(14)
    num_fats = data[bpb + 16]
    fat_size = u32(36)
    root_clus = u32(44)
    if bytes_per_sec not in (512, 1024, 2048, 4096) or sec_per_clus == 0:
        raise K230AupError(f"implausible FAT geometry: {bytes_per_sec=} {sec_per_clus=}")

    fat_start = (bpb // bytes_per_sec + reserved) * bytes_per_sec
    data_start = fat_start + num_fats * fat_size * bytes_per_sec
    clus_bytes = sec_per_clus * bytes_per_sec

    def chain(c: int) -> List[int]:
        out = []
        seen = set()
        while 2 <= c < 0x0FFFFFF8:
            if c in seen:
                raise K230AupError(f"FAT cluster chain loop at {c}")
            seen.add(c)
            out.append(c)
            c = struct.unpack_from("<I", data, fat_start + c * 4)[0] & 0x0FFFFFFF
        return out

    def read_chain(c: int) -> bytes:
        return b"".join(
            data[data_start + (x - 2) * clus_bytes : data_start + (x - 1) * clus_bytes]
            for x in chain(c)
        )

    files: Dict[str, bytes] = {}

    def walk(cluster: int, prefix: str) -> None:
        entries = read_chain(cluster)
        lfn = ""
        for i in range(0, len(entries), 32):
            e = entries[i : i + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                lfn = ""
                continue
            attr = e[11]
            if attr == 0x0F:  # long-file-name fragment (stored in reverse)
                part = e[1:11] + e[14:26] + e[28:32]
                lfn = bytes(b for b in part if b != 0xFF).decode("utf-16-le", "ignore") + lfn
                continue
            name = e[0:8].decode("ascii", "ignore").strip()
            ext = e[8:11].decode("ascii", "ignore").strip()
            short = name + ("." + ext if ext else "")
            display = (lfn or short).split("\x00")[0]
            lfn = ""
            first = struct.unpack_from("<H", e, 26)[0] | (struct.unpack_from("<H", e, 20)[0] << 16)
            size = struct.unpack_from("<I", e, 28)[0]
            if attr & 0x10:
                if not short.startswith("."):
                    walk(first, prefix + display + "/")
            elif display:
                files[prefix + display] = read_chain(first)[:size]

    walk(root_clus, "")
    return files


# ------------------------------------------------------------ K230 AUP


@dataclass
class K230AupItem:
    """One update item: named payload + where it lands on NAND."""

    name: str
    data_offset: int
    data_size: int
    nand_a: Tuple[int, int]  # (offset, size) — slot A write target
    nand_b: Tuple[int, int]  # slot B write target (same payload, both slots)
    sha256: bytes

    def payload(self, data: bytes) -> bytes:
        end = self.data_offset + self.data_size
        if end > len(data):
            raise K230AupError(
                f"item {self.name!r}: payload range [{self.data_offset:#x}, {end:#x}) "
                f"exceeds package size {len(data):#x}"
            )
        blob = data[self.data_offset : end]
        if hashlib.sha256(blob).digest() != self.sha256:
            raise K230AupError(f"item {self.name!r}: payload SHA-256 mismatch")
        return blob


@dataclass
class K230Aup:
    """A parsed raw K230 Udisk or OTA update package."""

    vendor: str
    product: str
    soc: str
    build_time: str
    firmware_name: str
    hardware_tag: str
    software_tag: str
    items: List[K230AupItem]

    def payloads(self, data: bytes) -> Dict[str, bytes]:
        return {item.name: item.payload(data) for item in self.items}

    def nand_map(self) -> List[dict]:
        """Device partition map from the item records (NAND-offset order)."""
        rows = []
        for it in self.items:
            off_a, size_a = it.nand_a
            off_b, size_b = it.nand_b
            rows.append(
                {
                    "name": it.name,
                    # Backward-compatible A aliases plus the complete pair.
                    "nand_offset": f"0x{off_a:08X}",
                    "nand_size": size_a,
                    "nand_offset_a": f"0x{off_a:08X}",
                    "nand_size_a": size_a,
                    "nand_offset_b": f"0x{off_b:08X}",
                    "nand_size_b": size_b,
                }
            )
        return sorted(rows, key=lambda r: int(r["nand_offset"], 16))


def parse_k230_aup(data: bytes) -> K230Aup:
    """Parse and structurally validate a raw K230 AUP package."""
    if len(data) < K230_AUP_ITEMS_OFFSET:
        raise K230AupError(f"truncated AUP: {len(data)} bytes")
    if struct.unpack_from(">I", data, 0)[0] != 0x10:
        raise K230AupError("unexpected AUP leading u32 (expected BE 0x10)")

    def ascii_field(off: int, size: int) -> str:
        return data[off : off + size].split(b"\x00", 1)[0].decode("ascii", "replace")

    items: List[K230AupItem] = []
    names = set()
    for i in range(K230_AUP_ITEM_COUNT_OFFSET_DEFAULT):
        base = K230_AUP_ITEMS_OFFSET + i * K230_AUP_ITEM_SIZE
        rec = data[base : base + K230_AUP_ITEM_SIZE]
        name = rec[:16].split(b"\x00", 1)[0].decode("ascii", "replace")
        if not name:
            break
        if len(rec) != K230_AUP_ITEM_SIZE:
            raise K230AupError(f"truncated AUP item record {i}")
        if name in names:
            raise K230AupError(f"duplicate AUP item name {name!r}")
        names.add(name)
        f = struct.unpack_from(">6I", rec, 0x10)
        items.append(
            K230AupItem(
                name=name,
                data_offset=f[0],
                data_size=f[1],
                nand_a=(f[2], f[3]),
                nand_b=(f[4], f[5]),
                sha256=rec[0x28:0x48],
            )
        )
    if not items:
        raise K230AupError("no item records parsed")

    # Payloads are sequential from 0x800 and the last ends at EOF.
    first = items[0]
    if first.data_offset != K230_AUP_PAYLOAD_BASE:
        raise K230AupError(
            f"first payload at {first.data_offset:#x}, expected {K230_AUP_PAYLOAD_BASE:#x}"
        )
    last_end = items[-1].data_offset + items[-1].data_size
    if last_end != len(data):
        raise K230AupError(f"last payload ends {last_end:#x} != package size {len(data):#x}")
    for a, b in zip(items, items[1:]):
        if a.data_offset + a.data_size != b.data_offset:
            raise K230AupError(
                f"payloads not sequential at {b.name!r} "
                f"({a.data_offset + a.data_size:#x} != {b.data_offset:#x})"
            )

    return K230Aup(
        vendor=ascii_field(0x04, 8),
        product=ascii_field(0x0C, 16),
        soc=ascii_field(0x1C, 16),
        build_time=ascii_field(0x2C, 20),
        firmware_name=ascii_field(0x48, 64),
        hardware_tag=ascii_field(0x88, 16),
        software_tag=ascii_field(0x98, 32),
        items=items,
    )


def load_udisk_package(path: str | Path) -> Tuple[K230Aup, bytes]:
    """FAT32 Udisk image (.aup.img) → (parsed AUP, AUP bytes).

    Fully verifies every payload SHA-256 via :meth:`K230Aup.payloads` —
    a tampered package raises before any bytes are used.
    """
    data = Path(path).read_bytes()
    files = parse_udisk_fat32(data)
    if UDISK_PACKAGE_FILE not in files:
        raise K230AupError(f"no {UDISK_PACKAGE_FILE} in Udisk image (files: {sorted(files)})")
    aup_bytes = files[UDISK_PACKAGE_FILE]
    aup = parse_k230_aup(aup_bytes)
    aup.payloads(aup_bytes)  # SHA-verify every payload
    return aup, aup_bytes


# --------------------------------------------------------------- builder


@dataclass
class K230AupItemSpec:
    """Builder input: one item's payload + NAND landing slots."""

    name: str
    data: bytes
    nand_a: Tuple[int, int]
    nand_b: Tuple[int, int]


def build_k230_aup(
    items: List[K230AupItemSpec],
    *,
    vendor: str = "canaan",
    product: str = "DCENT",
    soc: str = "k230",
    build_time: str = "2026-08-14 00:00:00",
    firmware_name: str = "DCENT_offline_test",
    hardware_tag: str = "DCENT_TEST",
    software_tag: str = "DCENT",
) -> bytes:
    """Assemble a byte-format-compatible K230 AUP package (round-trips)."""
    header = bytearray(K230_AUP_ITEMS_OFFSET)
    struct.pack_into(">I", header, 0, 0x10)

    def put(off: int, size: int, text: str) -> None:
        header[off : off + size] = text.encode("ascii")[: size - 1].ljust(size, b"\x00")

    put(0x04, 8, vendor)
    put(0x0C, 16, product)
    put(0x1C, 16, soc)
    put(0x2C, 20, build_time)
    put(0x48, 64, firmware_name)
    put(0x88, 16, hardware_tag)
    put(0x98, 32, software_tag)

    table = bytearray()
    cursor = K230_AUP_PAYLOAD_BASE
    for spec in items:
        rec = bytearray(K230_AUP_ITEM_SIZE)
        rec[0:16] = spec.name.encode("ascii")[:15].ljust(16, b"\x00")
        struct.pack_into(
            ">6I",
            rec,
            0x10,
            cursor,
            len(spec.data),
            spec.nand_a[0],
            spec.nand_a[1],
            spec.nand_b[0],
            spec.nand_b[1],
        )
        rec[0x28:0x48] = hashlib.sha256(spec.data).digest()
        table.extend(rec)
        cursor += len(spec.data)

    # Payloads begin at 0x800; the header+table end at 0x268 — the stock
    # package zero-pads that gap.
    gap = K230_AUP_PAYLOAD_BASE - (K230_AUP_ITEMS_OFFSET + len(items) * K230_AUP_ITEM_SIZE)
    return bytes(header) + bytes(table) + b"\x00" * gap + b"".join(s.data for s in items)


__all__ = [
    "K230Aup",
    "K230AupError",
    "K230AupItem",
    "K230AupItemSpec",
    "UDISK_MARKER_FILE",
    "UDISK_PACKAGE_FILE",
    "UDISK_VERSION_FILE",
    "build_k230_aup",
    "load_udisk_package",
    "parse_k230_aup",
    "parse_udisk_fat32",
]
