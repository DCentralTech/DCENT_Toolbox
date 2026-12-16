# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
#
# Ported protocol constants and container logic from Canaan's MIT-licensed
# ``k230_flash`` package (kdimage.py), Copyright (c) 2025 Canaan INC.
# MIT notice: permission is granted free of charge to any person obtaining a
# copy of this software and associated documentation files (the "Software"),
# to deal in the Software without restriction. This file retains that notice;
# the combined dcent-toolbox work distributes under GPL-3.0-only.
#
# SPDX-License-Identifier: GPL-3.0-only

"""K230 ``.kdimg`` container — parser, verifier, and builder.

The ``.kdimg`` format is Canaan's whole-device SPI-NAND image container for
the K230 (Avalon Nano 3 / 3S / Mini 3 and Avalon Q). Layout (all fields
little-endian)::

    0x000  512-byte header
    0x200  partition table: part_tbl_num entries x 256 bytes
    ....   concatenated partition payloads (content_offset/content_size)

Header struct ``<6I 32s 32s 64s``:

    magic(0x27CB8F93) crc32 flag version part_tbl_num part_tbl_crc32
    image_info[32] chip_info[32] board_info[64]

``version >= 2`` selects the V2 partition entry (``part_flag`` widened from
u32 to u64 with 4 pad bytes); both entries are 256 bytes.

Verification mirrors the vendor flasher exactly: header CRC32 (computed with
the CRC field zeroed), partition-table CRC32 over the whole table, and a
per-partition SHA-256 over the raw ``content_size`` bytes. Partition payloads
are 0xFF-padded to ``part_size`` before they hit NAND.

The builder is the inverse of the parser: given partition specs it emits a
byte-identical-format container (V2 by default), which is how DCENT images
for the Nano 3/3S and Avalon Q get assembled for the KBURN USB flash path
(``transport/k230_kburn.py``). Build->parse round-trips are pinned by tests.

Format reference: Canaan ``k230_flash`` MIT source (``kdimage.py``);
cross-verified in D-Central's 2026-07-16 protocol RE (internal record).
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

KDIMG_HEADER_MAGIC = 0x27CB8F93
KDIMG_PART_MAGIC = 0x91DF6DA4
KDIMG_HEADER_SIZE = 512
KDIMG_PART_STRUCT_SIZE = 256
# Hard upper bound on decompressed .kdimg payloads (512 MiB covers 128 MiB
# Nano 3, 256 MiB Nano 3S, and 512 MiB Avalon Q NAND while failing closed
# against gzip bombs or oversized artifacts before full memory allocation).
KDIMG_MAX_BYTES = 512 * 1024 * 1024
GZIP_MAGIC = b"\x1f\x8b"

# struct formats (field prefix only; entries are zero-padded to 256 bytes)
_HEADER_FMT = "<6I 32s 32s 64s"
_PART_V1_FMT = "<8I 32s 32s"
_PART_V2_FMT = "<5I 4x Q I I 32s 32s"

# Offsets of the fixed leading fields inside a partition entry (V1 == V2).
_PART_MAGIC_OFF = 0x00
_PART_OFFSET_OFF = 0x04   # target NAND offset
_PART_SIZE_OFF = 0x08     # NAND partition size (payload is 0xFF-padded to it)
_PART_ERASE_OFF = 0x0C    # erase size; > 0 => full-range erase before write
_PART_MAX_OFF = 0x10      # max size


class KdimgError(ValueError):
    """A .kdimg container failed structural or integrity validation."""


@dataclass
class KdimgPartition:
    """One parsed/built partition entry."""

    nand_offset: int
    part_size: int
    erase_size: int
    max_size: int
    flag: int
    name: str
    content_offset: int
    content_size: int
    content_sha256: bytes
    version: int = 2

    @property
    def is_ubi(self) -> bool:
        """Partitions with ``erase_size > 0`` get the full-range erase."""
        return self.erase_size > 0

    def has_content(self) -> bool:
        return self.content_size > 0


@dataclass
class KdimgPartSpec:
    """Builder input for one partition."""

    name: str
    data: bytes
    nand_offset: int
    part_size: int
    erase_size: int = 0
    max_size: int = 0
    flag: int = 0

    def __post_init__(self) -> None:
        if not 0 < len(self.name) < 32:
            raise KdimgError(f"partition name must be 1..31 chars: {self.name!r}")
        if len(self.data) > self.part_size:
            raise KdimgError(
                f"partition {self.name!r}: content {len(self.data)} bytes exceeds "
                f"part_size {self.part_size}"
            )


def _ascii(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


class KdImage:
    """A parsed .kdimg container.

    Parse validates the header magic, the header CRC32 (with the CRC field
    zeroed), the partition-table CRC32, and every entry's part magic. Payload
    SHA-256s are verified lazily by :meth:`read_part_data` so a plan/inspect
    pass can list partitions without hashing every blob.
    """

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._parse()

    # ------------------------------------------------------------ parsing

    def _parse(self) -> None:
        data = self._data
        if len(data) < KDIMG_HEADER_SIZE:
            raise KdimgError(f"truncated kdimg: {len(data)} bytes < 512-byte header")

        hdr = struct.unpack_from(_HEADER_FMT, data, 0)
        (magic, hdr_crc, self.flag, self.version, part_tbl_num,
         part_tbl_crc, image_info, chip_info, board_info) = hdr

        if magic != KDIMG_HEADER_MAGIC:
            raise KdimgError(f"bad kdimg header magic {magic:#010x} != {KDIMG_HEADER_MAGIC:#010x}")

        # Header CRC is computed over the full 512 bytes with the CRC field
        # itself zeroed (vendor rule).
        zeroed = bytearray(data[:KDIMG_HEADER_SIZE])
        zeroed[4:8] = b"\x00\x00\x00\x00"
        actual = _crc32(bytes(zeroed))
        if actual != hdr_crc:
            raise KdimgError(f"kdimg header CRC32 mismatch: stored {hdr_crc:#010x}, computed {actual:#010x}")

        self.image_info = _ascii(image_info)
        self.chip_info = _ascii(chip_info)
        self.board_info = _ascii(board_info)

        table_size = part_tbl_num * KDIMG_PART_STRUCT_SIZE
        table_end = KDIMG_HEADER_SIZE + table_size
        if len(data) < table_end:
            raise KdimgError(
                f"truncated kdimg partition table: need {table_end} bytes, have {len(data)}"
            )

        table = data[KDIMG_HEADER_SIZE:table_end]
        actual_tbl_crc = _crc32(table)
        if actual_tbl_crc != part_tbl_crc:
            raise KdimgError(
                f"kdimg partition-table CRC32 mismatch: stored {part_tbl_crc:#010x}, "
                f"computed {actual_tbl_crc:#010x}"
            )

        use_v2 = self.version >= 2
        parts: List[KdimgPartition] = []
        for i in range(part_tbl_num):
            entry = table[i * KDIMG_PART_STRUCT_SIZE:(i + 1) * KDIMG_PART_STRUCT_SIZE]
            if struct.unpack_from("<I", entry, _PART_MAGIC_OFF)[0] != KDIMG_PART_MAGIC:
                raise KdimgError(f"kdimg partition {i}: bad entry magic")
            nand_offset = struct.unpack_from("<I", entry, _PART_OFFSET_OFF)[0]
            part_size = struct.unpack_from("<I", entry, _PART_SIZE_OFF)[0]
            erase_size = struct.unpack_from("<I", entry, _PART_ERASE_OFF)[0]
            max_size = struct.unpack_from("<I", entry, _PART_MAX_OFF)[0]
            if use_v2:
                (flag, content_offset, content_size,
                 sha, name) = struct.unpack_from("<Q I I 32s 32s", entry, 0x18)
            else:
                (flag, content_offset, content_size,
                 sha, name) = struct.unpack_from("<I I I 32s 32s", entry, 0x14)
            parts.append(
                KdimgPartition(
                    nand_offset=nand_offset,
                    part_size=part_size,
                    erase_size=erase_size,
                    max_size=max_size,
                    flag=flag,
                    name=_ascii(name),
                    content_offset=content_offset,
                    content_size=content_size,
                    content_sha256=sha,
                    version=self.version,
                )
            )

        # Vendor flashers walk partitions in ascending NAND-offset order.
        self.partitions: List[KdimgPartition] = sorted(parts, key=lambda p: p.nand_offset)

    # ------------------------------------------------------------ payloads

    def read_part_data(self, part: KdimgPartition) -> bytes:
        """Verified, NAND-ready payload for one partition.

        Slices the container, verifies the entry's SHA-256, and 0xFF-pads to
        ``part_size`` — this is the exact byte stream the flasher writes.
        """
        start = part.content_offset
        end = start + part.content_size
        if end > len(self._data):
            raise KdimgError(
                f"partition {part.name!r}: content range [{start:#x}, {end:#x}) "
                f"exceeds image size {len(self._data)}"
            )
        content = self._data[start:end]
        digest = hashlib.sha256(content).digest()
        if digest != part.content_sha256:
            raise KdimgError(
                f"partition {part.name!r}: SHA-256 mismatch (stored "
                f"{part.content_sha256.hex()[:16]}…, computed {digest.hex()[:16]}…)"
            )
        if len(content) < part.part_size:
            content = content + b"\xFF" * (part.part_size - len(content))
        return content

    def verify_all(self) -> None:
        """Verify every partition's payload SHA-256 eagerly."""
        for part in self.partitions:
            if part.has_content():
                self.read_part_data(part)

    # ------------------------------------------------------------ reporting

    @property
    def last_nand_end(self) -> int:
        """Highest NAND offset+size covered by any partition entry."""
        if not self.partitions:
            return 0
        return max(p.nand_offset + p.part_size for p in self.partitions)

    def describe(self) -> dict:
        """Plan/JSON-friendly summary (no payload hashing)."""
        return {
            "image_info": self.image_info,
            "chip_info": self.chip_info,
            "board_info": self.board_info,
            "version": self.version,
            "flag": self.flag,
            "partition_count": len(self.partitions),
            "last_nand_end": self.last_nand_end,
            "partitions": [
                {
                    "name": p.name,
                    "nand_offset": f"0x{p.nand_offset:08X}",
                    "part_size": p.part_size,
                    "erase_size": p.erase_size,
                    "max_size": p.max_size,
                    "content_size": p.content_size,
                    "is_ubi": p.is_ubi,
                }
                for p in self.partitions
            ],
        }


def decompress_kdimg_bytes(
    raw: bytes,
    *,
    max_bytes: int = KDIMG_MAX_BYTES,
) -> bytes:
    """Return raw ``.kdimg`` bytes, transparently bounded-decompressing gzip.

    Detects gzip magic (``0x1f 0x8b``) regardless of filename suffix and
    streams decompression up to ``max_bytes`` so truncated archives, corrupt
    gzip streams, and decompression bombs fail closed with :class:`KdimgError`.
    """
    if max_bytes <= 0:
        raise KdimgError(f"invalid KDIMG max_bytes bound: {max_bytes}")
    if not raw:
        raise KdimgError("empty kdimg payload")
    if raw[:2] != GZIP_MAGIC:
        if len(raw) > max_bytes:
            raise KdimgError(
                f"kdimg size {len(raw)} bytes exceeds KDIMG_MAX_BYTES ({max_bytes})"
            )
        return raw
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    chunks: List[bytes] = []
    total = 0
    chunk_size = 1024 * 1024
    try:
        mv = memoryview(raw)
        for pos in range(0, len(raw), chunk_size):
            piece = decompressor.decompress(mv[pos : pos + chunk_size], max_bytes - total + 1)
            total += len(piece)
            if total > max_bytes:
                raise KdimgError(
                    f"decompressed kdimg exceeds KDIMG_MAX_BYTES ({max_bytes} bytes)"
                )
            if piece:
                chunks.append(piece)
            while decompressor.unconsumed_tail:
                extra = decompressor.decompress(
                    decompressor.unconsumed_tail, max_bytes - total + 1
                )
                total += len(extra)
                if total > max_bytes:
                    raise KdimgError(
                        f"decompressed kdimg exceeds KDIMG_MAX_BYTES ({max_bytes} bytes)"
                    )
                if extra:
                    chunks.append(extra)
        tail = decompressor.flush()
        total += len(tail)
        if total > max_bytes:
            raise KdimgError(
                f"decompressed kdimg exceeds KDIMG_MAX_BYTES ({max_bytes} bytes)"
            )
        if tail:
            chunks.append(tail)
        if not decompressor.eof:
            raise KdimgError("truncated gzip-compressed kdimg stream")
    except zlib.error as exc:
        raise KdimgError(f"corrupt gzip-compressed kdimg: {exc}") from exc
    return b"".join(chunks)


def read_kdimg_file(path: str | Path, *, max_bytes: int = KDIMG_MAX_BYTES) -> Tuple[bytes, bytes]:
    """Read ``path`` once, returning ``(raw_on_disk_bytes, kdimg_bytes)``.

    Supports both raw ``.kdimg`` and gzip-compressed ``.kdimg.gz`` (detected
    by gzip magic ``1f 8b``) with bounded decompression up to ``max_bytes``.
    """
    src = Path(path)
    raw = src.read_bytes()
    kdimg_bytes = decompress_kdimg_bytes(raw, max_bytes=max_bytes)
    return raw, kdimg_bytes


def parse_kdimg(data: bytes) -> KdImage:
    """Parse + structurally verify a .kdimg container from bytes."""
    return KdImage(decompress_kdimg_bytes(data))


def load_kdimg(path: str | Path, *, max_bytes: int = KDIMG_MAX_BYTES) -> KdImage:
    _raw, kdimg_bytes = read_kdimg_file(path, max_bytes=max_bytes)
    return KdImage(kdimg_bytes)


def inspect_kdimg(path: str | Path) -> dict:
    """Load, fully verify (all payload SHA-256s), and summarize a .kdimg."""
    image = load_kdimg(path)
    image.verify_all()
    summary = image.describe()
    summary["all_sha256_verified"] = True
    return summary


# ----------------------------------------------------------------- builder


@dataclass
class KdimgBuildResult:
    data: bytes
    image: KdImage = field(init=False)

    def __post_init__(self) -> None:
        self.image = KdImage(self.data)


def build_kdimg(
    parts: List[KdimgPartSpec],
    image_info: str = "DCENT image",
    chip_info: str = "k230",
    board_info: str = "",
    version: int = 2,
    flag: int = 0,
) -> KdimgBuildResult:
    """Assemble a .kdimg container from partition specs.

    Emits the V2 layout by default (the current vendor format). The result
    round-trips through :class:`KdImage` — the returned ``image`` is a parse
    of the emitted bytes, proving header CRC, table CRC, and payload SHA
    correctness at build time.
    """
    if version not in (1, 2):
        raise KdimgError(f"unsupported kdimg version {version} (1 or 2)")

    # Content payloads are laid out back-to-back after the partition table.
    content_base = KDIMG_HEADER_SIZE + len(parts) * KDIMG_PART_STRUCT_SIZE
    offsets = []
    cursor = content_base
    for spec in parts:
        offsets.append(cursor)
        cursor += len(spec.data)

    table = bytearray()
    for spec, content_offset in zip(parts, offsets):
        entry = bytearray(KDIMG_PART_STRUCT_SIZE)
        struct.pack_into("<I", entry, _PART_MAGIC_OFF, KDIMG_PART_MAGIC)
        struct.pack_into("<I", entry, _PART_OFFSET_OFF, spec.nand_offset)
        struct.pack_into("<I", entry, _PART_SIZE_OFF, spec.part_size)
        struct.pack_into("<I", entry, _PART_ERASE_OFF, spec.erase_size)
        struct.pack_into("<I", entry, _PART_MAX_OFF,
                         spec.max_size or spec.part_size)
        sha = hashlib.sha256(spec.data).digest()
        name = spec.name.encode("ascii")[:31]
        if version >= 2:
            struct.pack_into("<Q", entry, 0x18, spec.flag)
            struct.pack_into("<I", entry, 0x20, content_offset)
            struct.pack_into("<I", entry, 0x24, len(spec.data))
            entry[0x28:0x48] = sha
            entry[0x48:0x48 + len(name)] = name
        else:
            struct.pack_into("<I", entry, 0x14, spec.flag)
            struct.pack_into("<I", entry, 0x18, content_offset)
            struct.pack_into("<I", entry, 0x1C, len(spec.data))
            entry[0x20:0x40] = sha
            entry[0x40:0x40 + len(name)] = name
        table.extend(entry)

    header = bytearray(KDIMG_HEADER_SIZE)
    struct.pack_into(
        _HEADER_FMT.replace(" ", ""),
        header,
        0,
        KDIMG_HEADER_MAGIC,
        0,  # CRC placeholder, zeroed for computation
        flag,
        version,
        len(parts),
        _crc32(bytes(table)),
        image_info.encode("ascii")[:31].ljust(32, b"\x00"),
        chip_info.encode("ascii")[:31].ljust(32, b"\x00"),
        board_info.encode("ascii")[:63].ljust(64, b"\x00"),
    )
    header[4:8] = b"\x00\x00\x00\x00"
    header_crc = _crc32(bytes(header))
    struct.pack_into("<I", header, 4, header_crc)

    blob = bytes(header) + bytes(table) + b"".join(spec.data for spec in parts)
    return KdimgBuildResult(blob)
