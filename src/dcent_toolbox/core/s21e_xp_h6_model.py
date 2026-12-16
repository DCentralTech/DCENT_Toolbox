# SPDX-License-Identifier: GPL-3.0-only
"""Signed model recipes and DATA identities for the two Zynq H6 releases."""

from dataclasses import dataclass
import hashlib
import re
import struct
from uuid import UUID

from . import s23e_model_layout as layout
from .zynq_stock_boot_inputs import S21E_XP_HYDRO_H6, S21E_XP_HYDRO_H6_FR156, StockBootProfile

TARGET = S21E_XP_HYDRO_H6.target
FIT_DESCRIPTION = "DCENT_OS S21e XP Hydro H6 Zynq QEMU-only signed development FIT"
STATE = "signed_s21e_xp_hydro_h6_qemu"


@dataclass(frozen=True)
class H6Release:
    stock: StockBootProfile
    name: str
    data_uuid: UUID
    marker: bytes
    kernel_sha256: str

    @property
    def producer_state(self):
        return f"signed_{self.name.replace('-', '_')}_qemu_idle_media_prepared"


JANUARY = H6Release(
    S21E_XP_HYDRO_H6, "s21e-xp-hydro-h6", UUID("83210602-2026-5000-8000-000000000002"),
    b"am2-xil-s21e-xp-hydro H6 signed idle management model SD\n",
    "1c32a4627aabb901ed5b49e1021bc439c606b0fb444cfc74034c21cf61cda7c5",
)
FR156 = H6Release(
    S21E_XP_HYDRO_H6_FR156, "s21e-xp-hydro-h6-fr156", UUID("83210656-2026-5000-8000-000000000002"),
    b"am2-xil-s21e-xp-hydro 20260227 signed idle management model SD\n",
    "8f7f6b078f2a6833a4e431bb4bb3a665f3c8c36805e7b5b842799c1d196cbcec",
)
RELEASES = (JANUARY, FR156)


def stock_release(source_pin):
    for release in RELEASES:
        if release.stock.source_pin == source_pin:
            return release
    raise ValueError("Exact authenticated S21e XP Hydro H6 stock release required")


def migrate_data(work, data, source_extent, current, replacement):
    """Translate model identity in a checked ordinary single-group EXT2 snapshot."""
    need = layout.need
    block_bytes = 1024
    superblock = data[1024:2048]
    first_data, shift = struct.unpack_from("<II", superblock, 20)
    group_blocks, = struct.unpack_from("<I", superblock, 32)
    need(len(data) == 8 * 1024 * 1024 and first_data == 1 and shift == 0
         and group_blocks >= len(data) // block_bytes - first_data,
         "H6 model migration requires one EXT2 block group")

    listing = layout._run(work, "debugfs", "-R", "ls -p /", source_extent)
    entries = re.findall(rb"^/([1-9]\d*)/10[0-7]{4}/\d+/\d+/model-tag/\d+/$", listing, re.MULTILINE)
    need(len(entries) == 1, "H6 DATA migration requires a direct regular model marker")
    # Resolve the inode number from the directory entry without following a link.
    raw = layout._run(work, "debugfs", "-R", f"imap <{int(entries[0])}>", source_extent)
    location = re.search(rb"located at block (\d+), offset 0x([0-9a-fA-F]+)", raw)
    need(location is not None, "H6 DATA marker inode location is unavailable")
    inode_block = int(location[1])
    inode_within_block = int(location[2], 16)
    inode_offset = inode_block * block_bytes + inode_within_block
    need(inode_block >= 3 and inode_within_block in (0, 256, 512, 768)
         and inode_offset + 256 <= len(data), "H6 DATA marker inode location is invalid")
    inode = data[inode_offset:inode_offset + 256]
    mode, = struct.unpack_from("<H", inode)
    size, = struct.unpack_from("<I", inode, 4)
    links, = struct.unpack_from("<H", inode, 26)
    sectors, flags = struct.unpack_from("<II", inode, 28)
    first_block, = struct.unpack_from("<I", inode, 40)
    high_size, = struct.unpack_from("<I", inode, 108)
    need(mode & 0xf000 == 0x8000 and size == len(current.marker) and high_size == 0
         and links == 1 and flags == 0 and sectors == 2 and not any(inode[44:100])
         and 3 <= first_block < len(data) // block_bytes and inode_block != first_block,
         "H6 DATA marker must be a singly linked regular file in one allocated block")
    marker_offset = first_block * block_bytes
    width = max(len(current.marker), len(replacement.marker))
    need(data[marker_offset:marker_offset + width] == current.marker.ljust(width, b"\0"),
         "H6 DATA marker bytes or padding differ")
    uuid_offset = 1024 + 104
    need(data[uuid_offset:uuid_offset + 16] == current.data_uuid.bytes,
         "H6 DATA source UUID differs")

    updated = bytearray(data)
    updated[uuid_offset:uuid_offset + 16] = replacement.data_uuid.bytes
    struct.pack_into("<I", updated, inode_offset + 4, len(replacement.marker))
    updated[marker_offset:marker_offset + width] = replacement.marker.ljust(width, b"\0")
    return bytes(updated), {
        "source_data_uuid": str(current.data_uuid),
        "replacement_data_uuid": str(replacement.data_uuid),
        "source_data_sha256": hashlib.sha256(data).hexdigest(),
        "identity_ranges": [
            {"offset": uuid_offset, "bytes": 16},
            {"offset": inode_offset + 4, "bytes": 4},
            {"offset": marker_offset, "bytes": width},
        ],
    }
