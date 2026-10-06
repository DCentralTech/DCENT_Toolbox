"""Complete immutable reader for the new 64 MiB empty SD data filesystem.

This deliberately admits one producer format: 4 KiB blocks, one group, 4096
256-byte inodes, empty root/lost+found, and a clean 4 MiB internal journal.
It checks every byte, including unused metadata, allocation padding, journal
slack and unallocated blocks. It is not a reader for retained runtime data.
The filesystem UUID must be bound by the enclosing board/image contract.

Format references: Linux ext4 documentation, superblock, inodes, extents,
directory and journal chapters. This module has no filesystem or process I/O.
"""

from __future__ import annotations

import hashlib
import struct
import uuid

IMAGE_BYTES = 64 * 1024 * 1024
BLOCK_BYTES = 4096
EPOCH = 1700000000


class PristineExt4Error(ValueError):
    """The immutable data bytes do not match the pristine producer contract."""


def _fields(size: int, values: dict[int, tuple[str, int]]) -> bytearray:
    result = bytearray(size)
    for offset, (encoding, value) in values.items():
        struct.pack_into(encoding, result, offset, value)
    return result


def _extent(start: int, length: int) -> bytes:
    # Inline extent tree: one initialized leaf, logical block zero, depth zero.
    return struct.pack("<HHHHIIHHI", 0xF30A, 1, 4, 0, 0, 0, length, 0, start) + bytes(36)


def _inode(mode: int, links: int, start: int, blocks: int) -> bytes:
    raw = _fields(
        256,
        {
            0: ("<H", mode),
            4: ("<I", blocks * BLOCK_BYTES),
            8: ("<I", EPOCH),
            12: ("<I", EPOCH),
            16: ("<I", EPOCH),
            26: ("<H", links),
            28: ("<I", blocks * 8),
            32: ("<I", 0x80000),
            128: ("<H", 32),
            144: ("<I", EPOCH),
        },
    )
    raw[40:100] = _extent(start, blocks)
    return bytes(raw)


def _directory(entries: list[tuple[int, bytes]]) -> bytes:
    raw = bytearray(BLOCK_BYTES)
    offset = 0
    for index, (inode, name) in enumerate(entries):
        length = (8 + len(name) + 3) & ~3
        if index == len(entries) - 1:
            length = BLOCK_BYTES - offset
        struct.pack_into("<IHBB", raw, offset, inode, length, len(name), 2)
        raw[offset + 8 : offset + 8 + len(name)] = name
        offset += length
    return bytes(raw)


def inspect_pristine_ext4(raw: bytes, *, expected_uuid: str) -> dict:
    """Verify a complete pristine data image, returning non-authorizing facts.

    No input field selects offsets, allocation sizes or host paths. Any future
    filesystem geometry or mkfs feature change needs a distinct format version.
    """
    if type(raw) is not bytes or len(raw) != IMAGE_BYTES:
        raise PristineExt4Error("immutable complete 64 MiB data bytes required")
    try:
        identity = uuid.UUID(expected_uuid)
    except (ValueError, TypeError, AttributeError) as exc:
        raise PristineExt4Error("canonical expected data UUID required") from exc
    if str(identity) != expected_uuid or identity.int == 0:
        raise PristineExt4Error("canonical nonzero expected data UUID required")

    # The allowed regions form a disjoint sparse byte schema. Every intervening
    # byte must be zero; a checksum of selected metadata cannot hide other data.
    regions: list[tuple[int, bytes, str]] = []
    superblock = _fields(
        1024,
        {
            0: ("<I", 4096),
            4: ("<I", 16384),
            12: ("<I", 15095),
            16: ("<I", 4085),
            24: ("<I", 2),
            28: ("<I", 2),
            32: ("<I", 32768),
            36: ("<I", 32768),
            40: ("<I", 4096),
            48: ("<I", EPOCH),
            54: ("<H", 0xFFFF),
            56: ("<H", 0xEF53),
            58: ("<H", 1),
            60: ("<H", 1),
            64: ("<I", EPOCH),
            76: ("<I", 1),
            84: ("<I", 11),
            88: ("<H", 256),
            # has_journal; filetype+extents; sparse_super+large_file+extra_isize.
            92: ("<I", 4),
            96: ("<I", 0x42),
            100: ("<I", 0x43),
            224: ("<I", 8),
            252: ("<B", 1),
            253: ("<B", 1),
            256: ("<I", 12),
            264: ("<I", EPOCH),
            332: ("<I", 4 * 1024 * 1024),
            348: ("<H", 32),
            350: ("<H", 32),
            352: ("<I", 1),
            376: ("<Q", 9),
            584: ("<I", 1284),
        },
    )
    superblock[104:120] = identity.bytes
    superblock[120:136] = b"DCENT_SD_DATA\0\0\0"
    superblock[236:252] = identity.bytes
    superblock[268:328] = _extent(265, 1024)
    regions.append((1024, bytes(superblock), "superblock, identity and journal backup"))

    group = struct.pack("<IIIHHHHIII", 2, 3, 4, 15095, 4085, 2, 4, 0, 0, 0)
    regions.append((BLOCK_BYTES, group, "group descriptor and counters"))
    # Blocks 0..1288 own metadata, root, lost+found and internal journal.
    block_bitmap = bytes([255]) * 161 + b"\x01" + bytes(2048 - 162) + bytes([255]) * 2048
    regions.append((2 * BLOCK_BYTES, block_bitmap, "complete block allocation bitmap"))
    # Reserved inodes 1..10 plus lost+found 11; remaining 4085 are free.
    inode_bitmap = b"\xff\x07" + bytes(512 - 2) + bytes([255]) * (BLOCK_BYTES - 512)
    regions.append((3 * BLOCK_BYTES, inode_bitmap, "complete inode allocation bitmap"))
    bad_blocks = _fields(256, {8: ("<I", EPOCH), 12: ("<I", EPOCH), 16: ("<I", EPOCH)})
    regions.extend(
        [
            (4 * BLOCK_BYTES, bytes(bad_blocks), "empty reserved bad-block inode"),
            (4 * BLOCK_BYTES + 256, _inode(0o40755, 3, 260, 1), "root inode"),
            (4 * BLOCK_BYTES + 7 * 256, _inode(0o100600, 1, 265, 1024), "internal journal inode"),
            (4 * BLOCK_BYTES + 10 * 256, _inode(0o40700, 2, 261, 4), "lost+found inode"),
            (
                260 * BLOCK_BYTES,
                _directory([(2, b"."), (2, b".."), (11, b"lost+found")]),
                "root directory",
            ),
            (261 * BLOCK_BYTES, _directory([(11, b"."), (2, b"..")]), "empty lost+found directory"),
        ]
    )
    for block in (262, 263, 264):
        # Preallocated unused directory blocks contain a single vacant entry.
        empty_dir = bytearray(BLOCK_BYTES)
        struct.pack_into("<H", empty_dir, 4, BLOCK_BYTES)
        regions.append((block * BLOCK_BYTES, bytes(empty_dir), "lost+found preallocation"))
    journal = _fields(
        1024,
        {
            0: (">I", 0xC03B3998),
            4: (">I", 4),
            12: (">I", BLOCK_BYTES),
            16: (">I", 1024),
            20: (">I", 1),
            24: (">I", 1),
            64: (">I", 1),
        },
    )
    journal[48:64] = identity.bytes
    regions.append((265 * BLOCK_BYTES, bytes(journal), "clean JBD2 superblock"))
    end = 0
    for offset, expected, label in sorted(regions):
        if offset < end:
            raise AssertionError("internal pristine schema regions overlap")
        if raw[end:offset].strip(b"\0"):
            raise PristineExt4Error(f"nonzero unowned bytes before {label}")
        if raw[offset : offset + len(expected)] != expected:
            raise PristineExt4Error(f"pristine ext4 {label} differs")
        end = offset + len(expected)
    if raw[end:].strip(b"\0"):
        raise PristineExt4Error("journal slack or unallocated data is nonzero")
    return {
        "schema": "dcentos.pristine_ext4_data.v1",
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "uuid": expected_uuid,
        "label": "DCENT_SD_DATA",
        "epoch": EPOCH,
        "block_bytes": BLOCK_BYTES,
        "blocks": 16384,
        "free_blocks": 15095,
        "inodes": 4096,
        "allocated_inodes": 11,
        "free_inodes": 4085,
        "directories": ["/", "/lost+found"],
        "regular_user_files": [],
        "journal_bytes": 4 * 1024 * 1024,
        "journal_replay_required": False,
        "complete_image_bytes_verified": True,
        "retained_runtime_data_verified": False,
        "mount_performed": False,
        "device_io": False,
        "install_authority": False,
        "physical_boot_verified": False,
    }
