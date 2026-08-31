# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded, read-only structural verifier for immutable UBI firmware images.

The verifier operates on one exact byte snapshot. It validates erase-counter
headers, volume-identifier headers, the redundant volume-table copies, and all
applicable UBI CRC32 fields. It summarizes volumes without extracting or
materializing any payload and confers no install, runtime, or write authority.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import asdict, dataclass
from typing import Any


EC_MAGIC = b"UBI#"
VID_MAGIC = b"UBI!"
UBIFS_NODE_MAGIC = b"\x31\x18\x10\x06"
EC_HEADER_SIZE = 64
VID_HEADER_SIZE = 64
LAYOUT_VOLUME_ID = 0x7FFFEFFF
LAYOUT_VOLUME_COMPAT = 5
VOLUME_TABLE_RECORD_SIZE = 172
VOLUME_TABLE_RECORD_COUNT = 128
VOLUME_TABLE_SIZE = VOLUME_TABLE_RECORD_SIZE * VOLUME_TABLE_RECORD_COUNT
MAX_IMAGE_BYTES = 512 * 1024 * 1024
MAX_PHYSICAL_ERASEBLOCKS = 4096
_PEB_SIZE_CANDIDATES = tuple(1 << exponent for exponent in range(14, 23))
_VOLUME_TYPE_NAMES = {1: "dynamic", 2: "static"}


class UbiImageError(ValueError):
    """The byte snapshot cannot support a bounded UBI evidence result."""


@dataclass(frozen=True)
class UbiVolumeEvidence:
    """One volume-table record correlated with its VID headers."""

    volume_id: int
    name: str
    volume_type: str
    reserved_pebs: int
    alignment: int
    data_pad: int
    update_marker: int
    flags: int
    autoresize: bool
    physical_peb_count: int
    logical_block_min: int | None
    logical_block_max: int | None
    logical_blocks_contiguous_from_zero: bool
    leb_capacity_bytes: int
    first_payload_magic_hex: str | None
    payload_kind: str
    ubifs_min_io_size: int | None
    ubifs_leb_size: int | None
    ubifs_leb_count: int | None
    ubifs_max_leb_count: int | None
    static_data_crc_verified_count: int


@dataclass(frozen=True)
class UbiImageEvidence:
    """Deterministic non-authorizing evidence for one exact UBI image."""

    image_size: int
    image_sha256: str
    format: str
    ubi_version: int
    peb_size: int
    peb_count: int
    vid_header_offset: int
    data_offset: int
    leb_size: int
    image_sequence: int
    erase_counter_min: int
    erase_counter_max: int
    ec_header_crc_verified_count: int
    vid_header_crc_verified_count: int
    static_data_crc_verified_count: int
    empty_vid_peb_count: int
    layout_peb_indices: tuple[int, int]
    volume_table_copy_count: int
    volume_table_sha256: str
    volume_table_record_crc_verified_count: int
    volumes: tuple[UbiVolumeEvidence, ...]
    integrity_status: str
    authenticated: bool = False
    extraction_authority: bool = False
    install_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False
    device_io: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""
        return asdict(self)


@dataclass(frozen=True)
class _VidHeader:
    peb_index: int
    volume_type: int
    copy_flag: int
    compatibility: int
    volume_id: int
    logical_number: int
    data_size: int
    used_ebs: int
    data_pad: int
    data_crc: int
    sequence_number: int


@dataclass(frozen=True)
class _VolumeTableRecord:
    volume_id: int
    reserved_pebs: int
    alignment: int
    data_pad: int
    volume_type: int
    update_marker: int
    name: str
    flags: int


def _be32(data: bytes, offset: int) -> int:
    return struct.unpack_from(">I", data, offset)[0]


def _be64(data: bytes, offset: int) -> int:
    return struct.unpack_from(">Q", data, offset)[0]


def _ubi_crc32(data: bytes) -> int:
    """Return UBI's crc32_le result (initial 0xffffffff, no final xor)."""
    return (zlib.crc32(data) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _require_crc(header: bytes, *, stored_offset: int, label: str) -> None:
    stored = _be32(header, stored_offset)
    computed = _ubi_crc32(header[:stored_offset])
    if stored != computed:
        raise UbiImageError(
            f"{label} CRC32 mismatch: stored=0x{stored:08x}, computed=0x{computed:08x}"
        )


def _detect_peb_size(raw: bytes) -> int:
    candidates: list[int] = []
    for peb_size in _PEB_SIZE_CANDIDATES:
        if len(raw) < peb_size * 3 or len(raw) % peb_size != 0:
            continue
        peb_count = len(raw) // peb_size
        if peb_count > MAX_PHYSICAL_ERASEBLOCKS:
            continue
        if all(raw[offset : offset + 4] == EC_MAGIC for offset in range(0, len(raw), peb_size)):
            candidates.append(peb_size)
    if not candidates:
        raise UbiImageError(
            "cannot determine a bounded UBI PEB size from complete erase-counter headers"
        )
    return min(candidates)


def _parse_vid_header(
    block: bytes, *, peb_index: int, offset: int, data_offset: int
) -> _VidHeader | None:
    header = block[offset : offset + VID_HEADER_SIZE]
    if header == b"\xff" * VID_HEADER_SIZE:
        return None
    if header[:4] != VID_MAGIC:
        raise UbiImageError(f"PEB {peb_index} has invalid VID-header magic")
    if header[4] != 1:
        raise UbiImageError(f"PEB {peb_index} has unsupported VID-header version {header[4]}")
    if header[16:20] != b"\x00" * 4 or header[36:40] != b"\x00" * 4:
        raise UbiImageError(f"PEB {peb_index} has non-zero VID-header reserved bytes")
    if header[48:60] != b"\x00" * 12:
        raise UbiImageError(f"PEB {peb_index} has non-zero VID-header padding")
    _require_crc(header, stored_offset=60, label=f"PEB {peb_index} VID header")

    volume_type = header[5]
    copy_flag = header[6]
    compatibility = header[7]
    volume_id = _be32(header, 8)
    logical_number = _be32(header, 12)
    data_size = _be32(header, 20)
    used_ebs = _be32(header, 24)
    data_pad = _be32(header, 28)
    data_crc = _be32(header, 32)
    sequence_number = _be64(header, 40)

    if volume_type not in _VOLUME_TYPE_NAMES:
        raise UbiImageError(f"PEB {peb_index} has unsupported volume type {volume_type}")
    if copy_flag not in (0, 1):
        raise UbiImageError(f"PEB {peb_index} has invalid copy flag {copy_flag}")
    if compatibility > 5:
        raise UbiImageError(f"PEB {peb_index} has invalid compatibility value {compatibility}")
    if volume_id >= VOLUME_TABLE_RECORD_COUNT and volume_id != LAYOUT_VOLUME_ID:
        raise UbiImageError(f"PEB {peb_index} has out-of-range volume ID {volume_id}")
    if data_pad >= len(block) - data_offset:
        raise UbiImageError(f"PEB {peb_index} has invalid data padding {data_pad}")

    if volume_type == 1:
        if data_size != 0 or used_ebs != 0 or data_crc != 0:
            raise UbiImageError(
                f"PEB {peb_index} dynamic-volume VID carries static-only data fields"
            )
    else:
        if data_size > len(block) - data_offset:
            raise UbiImageError(f"PEB {peb_index} static data size exceeds its LEB")
        if used_ebs == 0 or logical_number >= used_ebs:
            raise UbiImageError(f"PEB {peb_index} has invalid static-volume used-EB count")
        computed = _ubi_crc32(block[data_offset : data_offset + data_size])
        if computed != data_crc:
            raise UbiImageError(
                f"PEB {peb_index} static data CRC32 mismatch: "
                f"stored=0x{data_crc:08x}, computed=0x{computed:08x}"
            )

    return _VidHeader(
        peb_index=peb_index,
        volume_type=volume_type,
        copy_flag=copy_flag,
        compatibility=compatibility,
        volume_id=volume_id,
        logical_number=logical_number,
        data_size=data_size,
        used_ebs=used_ebs,
        data_pad=data_pad,
        data_crc=data_crc,
        sequence_number=sequence_number,
    )


def _parse_volume_table(table: bytes) -> tuple[_VolumeTableRecord, ...]:
    if len(table) != VOLUME_TABLE_SIZE:
        raise UbiImageError("volume table is truncated")
    records: list[_VolumeTableRecord] = []
    for volume_id in range(VOLUME_TABLE_RECORD_COUNT):
        start = volume_id * VOLUME_TABLE_RECORD_SIZE
        record = table[start : start + VOLUME_TABLE_RECORD_SIZE]
        _require_crc(record, stored_offset=168, label=f"volume-table record {volume_id}")

        reserved_pebs = _be32(record, 0)
        alignment = _be32(record, 4)
        data_pad = _be32(record, 8)
        volume_type = record[12]
        update_marker = record[13]
        name_length = struct.unpack_from(">H", record, 14)[0]
        flags = record[144]
        if record[145:168] != b"\x00" * 23:
            raise UbiImageError(f"volume-table record {volume_id} has non-zero padding")

        if name_length == 0:
            if record[:168] != b"\x00" * 168:
                raise UbiImageError(f"empty volume-table record {volume_id} is not all zero")
            continue
        if not 1 <= name_length <= 127:
            raise UbiImageError(f"volume-table record {volume_id} has invalid name length")
        name_field = record[16:144]
        name_bytes = name_field[:name_length]
        if name_field[name_length:] != b"\x00" * (128 - name_length):
            raise UbiImageError(f"volume-table record {volume_id} has bytes after its name")
        if any(byte < 0x20 or byte >= 0x7F for byte in name_bytes):
            raise UbiImageError(f"volume-table record {volume_id} name is not printable ASCII")
        name = name_bytes.decode("ascii")
        if reserved_pebs == 0 or alignment == 0:
            raise UbiImageError(f"volume-table record {volume_id} has zero geometry")
        if volume_type not in _VOLUME_TYPE_NAMES:
            raise UbiImageError(f"volume-table record {volume_id} has invalid volume type")
        if update_marker not in (0, 1):
            raise UbiImageError(f"volume-table record {volume_id} has invalid update marker")
        if flags & ~1:
            raise UbiImageError(f"volume-table record {volume_id} has unknown flags 0x{flags:02x}")
        records.append(
            _VolumeTableRecord(
                volume_id=volume_id,
                reserved_pebs=reserved_pebs,
                alignment=alignment,
                data_pad=data_pad,
                volume_type=volume_type,
                update_marker=update_marker,
                name=name,
                flags=flags,
            )
        )
    return tuple(records)


def _parse_ubifs_superblock(
    payload: bytes,
    *,
    expected_leb_size: int,
    volume_name: str,
) -> tuple[int, int, int, int] | None:
    """Inspect a geometry-bearing UBIFS superblock prefix when complete.

    The generic UBI verifier historically classifies payloads by magic only,
    and several callers use deliberately minimal synthetic UBIFS markers. Keep
    that compatibility here; stricter model profiles require non-``None``
    geometry before admitting a donor or candidate.
    """
    if len(payload) < 48:
        return None
    node_length = struct.unpack_from("<I", payload, 16)[0]
    node_type = payload[20]
    group_type = payload[21]
    if (
        node_length < 48
        or node_length > len(payload)
        or node_type != 6
        or group_type != 0
        or payload[22:24] != b"\x00\x00"
    ):
        return None
    min_io_size, leb_size, leb_count, max_leb_count = struct.unpack_from("<4I", payload, 32)
    if (
        min_io_size == 0
        or min_io_size & (min_io_size - 1)
        or min_io_size > leb_size
        or leb_size != expected_leb_size
        or leb_count == 0
        or leb_count > max_leb_count
    ):
        return None
    return min_io_size, leb_size, leb_count, max_leb_count


def analyze_ubi_image(raw: bytes) -> UbiImageEvidence:
    """Verify an immutable complete UBI firmware image and summarize its volumes.

    No filesystem nodes are extracted and no path, flash target, or device is
    accepted. CRC32 matches establish structural integrity, not authenticity.
    """
    if type(raw) is not bytes:
        raise UbiImageError("image must be supplied as immutable bytes")
    if len(raw) > MAX_IMAGE_BYTES:
        raise UbiImageError(f"image exceeds the {MAX_IMAGE_BYTES}-byte analysis bound")
    peb_size = _detect_peb_size(raw)
    peb_count = len(raw) // peb_size

    vid_headers: list[_VidHeader] = []
    erase_counters: list[int] = []
    image_sequences: set[int] = set()
    vid_offsets: set[int] = set()
    data_offsets: set[int] = set()
    empty_vid_peb_count = 0

    for peb_index in range(peb_count):
        block = raw[peb_index * peb_size : (peb_index + 1) * peb_size]
        header = block[:EC_HEADER_SIZE]
        if header[:4] != EC_MAGIC:
            raise UbiImageError(f"PEB {peb_index} has invalid erase-counter magic")
        if header[4] != 1:
            raise UbiImageError(
                f"PEB {peb_index} has unsupported erase-counter version {header[4]}"
            )
        if header[5:8] != b"\x00" * 3 or header[28:60] != b"\x00" * 32:
            raise UbiImageError(f"PEB {peb_index} has non-zero erase-counter padding")
        _require_crc(header, stored_offset=60, label=f"PEB {peb_index} erase-counter header")

        erase_counters.append(_be64(header, 8))
        vid_header_offset = _be32(header, 16)
        data_offset = _be32(header, 20)
        image_sequences.add(_be32(header, 24))
        vid_offsets.add(vid_header_offset)
        data_offsets.add(data_offset)
        if (
            vid_header_offset < EC_HEADER_SIZE
            or vid_header_offset + VID_HEADER_SIZE > data_offset
            or data_offset >= peb_size
        ):
            raise UbiImageError(f"PEB {peb_index} has invalid VID/data offsets")
        vid = _parse_vid_header(
            block,
            peb_index=peb_index,
            offset=vid_header_offset,
            data_offset=data_offset,
        )
        if vid is None:
            empty_vid_peb_count += 1
        else:
            vid_headers.append(vid)

    if len(image_sequences) != 1:
        raise UbiImageError("eraseblocks do not share one image sequence")
    if len(vid_offsets) != 1 or len(data_offsets) != 1:
        raise UbiImageError("eraseblocks do not share one VID/data geometry")
    vid_header_offset = next(iter(vid_offsets))
    data_offset = next(iter(data_offsets))
    leb_size = peb_size - data_offset

    seen_logical_blocks: set[tuple[int, int]] = set()
    for vid in vid_headers:
        identity = (vid.volume_id, vid.logical_number)
        if identity in seen_logical_blocks:
            raise UbiImageError(
                f"duplicate volume/logical-block identity {vid.volume_id}:{vid.logical_number}"
            )
        seen_logical_blocks.add(identity)

    layout_headers = sorted(
        (vid for vid in vid_headers if vid.volume_id == LAYOUT_VOLUME_ID),
        key=lambda vid: vid.logical_number,
    )
    if len(layout_headers) != 2 or [vid.logical_number for vid in layout_headers] != [0, 1]:
        raise UbiImageError("image must contain exactly layout-volume logical blocks 0 and 1")
    for vid in layout_headers:
        if vid.volume_type != 1 or vid.compatibility != LAYOUT_VOLUME_COMPAT or vid.data_pad != 0:
            raise UbiImageError(f"layout PEB {vid.peb_index} has invalid type/compatibility")
    if VOLUME_TABLE_SIZE > leb_size:
        raise UbiImageError("volume table does not fit in one logical eraseblock")

    tables = tuple(
        raw[
            vid.peb_index * peb_size + data_offset : vid.peb_index * peb_size
            + data_offset
            + VOLUME_TABLE_SIZE
        ]
        for vid in layout_headers
    )
    if tables[0] != tables[1]:
        raise UbiImageError("redundant layout-volume tables differ")
    table_records = _parse_volume_table(tables[0])
    table_by_id = {record.volume_id: record for record in table_records}
    names = [record.name for record in table_records]
    if len(names) != len(set(names)):
        raise UbiImageError("volume-table names are not unique")
    if sum(bool(record.flags & 1) for record in table_records) > 1:
        raise UbiImageError("more than one volume-table record has the autoresize flag")
    # A ubinize update artifact may serialize only populated PEBs while its
    # volume table reserves the eventual on-device capacity. Nano 3S stock is
    # exactly this shape: 162 data PEBs are serialized for a 331-PEB
    # autoresizing volume. Bound the declared geometry independently, then
    # correlate every serialized logical block with that reservation below.
    if sum(record.reserved_pebs for record in table_records) > MAX_PHYSICAL_ERASEBLOCKS - 2:
        raise UbiImageError("volume-table reservations exceed the bounded UBI capacity")

    by_volume: dict[int, list[_VidHeader]] = {record.volume_id: [] for record in table_records}
    for vid in vid_headers:
        if vid.volume_id == LAYOUT_VOLUME_ID:
            continue
        if vid.compatibility != 0:
            raise UbiImageError(f"volume ID {vid.volume_id} has non-zero compatibility")
        record = table_by_id.get(vid.volume_id)
        if record is None:
            raise UbiImageError(f"volume ID {vid.volume_id} has no volume-table record")
        if vid.volume_type != record.volume_type:
            raise UbiImageError(f"volume ID {vid.volume_id} disagrees with its table type")
        if vid.data_pad != record.data_pad:
            raise UbiImageError(f"volume ID {vid.volume_id} disagrees with its table data padding")
        if vid.logical_number >= record.reserved_pebs:
            raise UbiImageError(
                f"volume ID {vid.volume_id} logical block {vid.logical_number} "
                f"exceeds reservation {record.reserved_pebs}"
            )
        by_volume[vid.volume_id].append(vid)

    volumes: list[UbiVolumeEvidence] = []
    static_data_crc_verified_count = 0
    for record in table_records:
        if record.alignment > leb_size or record.data_pad >= leb_size:
            raise UbiImageError(f"volume-table record {record.volume_id} has invalid data padding")
        if record.data_pad != leb_size % record.alignment:
            raise UbiImageError(
                f"volume-table record {record.volume_id} data padding disagrees with alignment"
            )
        headers = sorted(by_volume[record.volume_id], key=lambda vid: vid.logical_number)
        logical_numbers = [vid.logical_number for vid in headers]
        contiguous = logical_numbers == list(range(len(logical_numbers)))
        first_magic: str | None = None
        payload_kind = "absent"
        ubifs_geometry: tuple[int, int, int, int] | None = None
        if headers:
            first = headers[0]
            base = first.peb_index * peb_size + data_offset
            magic = raw[base : base + 4]
            first_magic = magic.hex()
            payload_kind = "ubifs" if magic == UBIFS_NODE_MAGIC else "unknown"
            if magic == UBIFS_NODE_MAGIC:
                ubifs_geometry = _parse_ubifs_superblock(
                    raw[base : base + leb_size - record.data_pad],
                    expected_leb_size=leb_size - record.data_pad,
                    volume_name=record.name,
                )
        static_count = sum(vid.volume_type == 2 for vid in headers)
        static_data_crc_verified_count += static_count
        volumes.append(
            UbiVolumeEvidence(
                volume_id=record.volume_id,
                name=record.name,
                volume_type=_VOLUME_TYPE_NAMES[record.volume_type],
                reserved_pebs=record.reserved_pebs,
                alignment=record.alignment,
                data_pad=record.data_pad,
                update_marker=record.update_marker,
                flags=record.flags,
                autoresize=bool(record.flags & 1),
                physical_peb_count=len(headers),
                logical_block_min=min(logical_numbers) if logical_numbers else None,
                logical_block_max=max(logical_numbers) if logical_numbers else None,
                logical_blocks_contiguous_from_zero=contiguous,
                leb_capacity_bytes=leb_size - record.data_pad,
                first_payload_magic_hex=first_magic,
                payload_kind=payload_kind,
                ubifs_min_io_size=ubifs_geometry[0] if ubifs_geometry else None,
                ubifs_leb_size=ubifs_geometry[1] if ubifs_geometry else None,
                ubifs_leb_count=ubifs_geometry[2] if ubifs_geometry else None,
                ubifs_max_leb_count=ubifs_geometry[3] if ubifs_geometry else None,
                static_data_crc_verified_count=static_count,
            )
        )

    return UbiImageEvidence(
        image_size=len(raw),
        image_sha256=hashlib.sha256(raw).hexdigest(),
        format="ubi",
        ubi_version=1,
        peb_size=peb_size,
        peb_count=peb_count,
        vid_header_offset=vid_header_offset,
        data_offset=data_offset,
        leb_size=leb_size,
        image_sequence=next(iter(image_sequences)),
        erase_counter_min=min(erase_counters),
        erase_counter_max=max(erase_counters),
        ec_header_crc_verified_count=peb_count,
        vid_header_crc_verified_count=len(vid_headers),
        static_data_crc_verified_count=static_data_crc_verified_count,
        empty_vid_peb_count=empty_vid_peb_count,
        layout_peb_indices=(layout_headers[0].peb_index, layout_headers[1].peb_index),
        volume_table_copy_count=2,
        volume_table_sha256=hashlib.sha256(tables[0]).hexdigest(),
        volume_table_record_crc_verified_count=VOLUME_TABLE_RECORD_COUNT * 2,
        volumes=tuple(volumes),
        integrity_status="ubi-ec-vid-vtbl-and-applicable-data-crcs-verified-not-authenticated",
    )


__all__ = [
    "UbiImageError",
    "UbiImageEvidence",
    "UbiVolumeEvidence",
    "analyze_ubi_image",
]
