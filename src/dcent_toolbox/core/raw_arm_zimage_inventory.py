# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Pure data inventory for one bounded LE ARM zImage with an appended FDT.

The gzip window is explicit; no magic scan selects code or data. Header words
are data, never machine instructions or physical-address authority. No path,
device, installer, boot loader or execution API exists in this module.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
import zlib

from dcent_toolbox.core.flattened_device_tree import (
    FdtDocument, FdtFormatError, FdtLimits, parse_fdt,
)

SCHEMA = "dcentos.raw-arm-zimage-appended-fdt-inventory/v1"
MAX_IMAGE_BYTES = 64 * 1024 * 1024
MAX_FDT_BYTES = 1024 * 1024
MAX_OPAQUE_BYTES = 2 * 1024 * 1024
# The following pure gzip functions retain the existing bounded-reader ASTs.
# Only the standalone input-byte ceiling is a new, explicit 32 MiB policy.
CANDIDATE_BYTES = 32 * 1024 * 1024
MAX_OUTPUT_BYTES = 128 * 1024 * 1024
MAX_HEADER_BYTES = 1024 * 1024
INPUT_CHUNK = 64 * 1024
OUTPUT_CHUNK = 1024 * 1024
MAX_DECOMPRESS_CALLS = 32768

class GzipInspectionError(ValueError):
    """Rejected data or finite-policy boundary; carries observations, not success."""

    def __init__(self, message: str, *, details=None, artifacts=None):
        super().__init__(message)
        self.details = {} if details is None else details
        self.artifacts = {} if artifacts is None else artifacts

def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()

def _header(snapshot: bytes):
    """Parse bounded wire fields without treating names/comments as paths."""
    if len(snapshot) < 10 or snapshot[:3] != b"\x1f\x8b\x08":
        raise GzipInspectionError("missing complete gzip/DEFLATE header")
    flags = snapshot[3]
    if flags & 0xE0:
        raise GzipInspectionError("reserved gzip flag bits are set")
    position = 10
    artifacts = {}
    fields = {"flags": flags, "mtime": struct.unpack_from("<I", snapshot, 4)[0],
              "xfl": snapshot[8], "os": snapshot[9]}

    def end_at(end):
        if end > len(snapshot) or end > MAX_HEADER_BYTES:
            raise GzipInspectionError("gzip optional header is truncated or exceeds policy")
        return end

    if flags & 4:
        end_at(position + 2)
        size = struct.unpack_from("<H", snapshot, position)[0]
        position += 2
        end = end_at(position + size)
        artifacts["OPTIONAL_EXTRA.bin"] = snapshot[position:end]
        fields["extra_bytes"] = size
        position = end
    for mask, key in ((8, "NAME"), (16, "COMMENT")):
        if flags & mask:
            end = snapshot.find(b"\x00", position, min(len(snapshot), MAX_HEADER_BYTES))
            if end < 0:
                raise GzipInspectionError("gzip optional text field is unterminated or exceeds policy")
            artifacts[f"OPTIONAL_{key}.bin"] = snapshot[position:end + 1]
            position = end + 1
    if flags & 2:
        end_at(position + 2)
        claimed = struct.unpack_from("<H", snapshot, position)[0]
        calculated = zlib.crc32(snapshot[:position]) & 0xFFFF
        if claimed != calculated:
            raise GzipInspectionError("gzip header CRC16 mismatch")
        fields["header_crc16"] = claimed
        position += 2
    artifacts["HEADER.bin"] = snapshot[:position]
    fields["bytes"] = position
    fields["optional_data_is_opaque"] = True
    return fields, artifacts

def inspect_first_member(snapshot: bytes, *, max_output_bytes=MAX_OUTPUT_BYTES):
    """Return observations and opaque slices; never retain decompressed bytes."""
    if not isinstance(snapshot, bytes) or not snapshot or len(snapshot) > CANDIDATE_BYTES:
        raise GzipInspectionError("input must be one nonempty bounded immutable bytes snapshot")
    if (isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int)
            or not 0 < max_output_bytes <= MAX_OUTPUT_BYTES):
        raise GzipInspectionError("output limit must be a positive integer within fixed policy")
    header, artifacts = _header(snapshot)
    digest = hashlib.sha256()
    crc = 0
    output_bytes = 0
    supplied = 0
    pending = b""
    calls = 0
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)

    def reject(message):
        raise GzipInspectionError(message, artifacts=artifacts, details={
            "header": header, "decompressed_prefix_only": True,
            "hashed_prefix_bytes": output_bytes, "hashed_prefix_sha256": digest.hexdigest(),
            "decompress_calls": calls, "input_supplied_bytes": supplied,
            "identified_member_trailer": False,
        })

    while not decoder.eof:
        if not pending and supplied < len(snapshot):
            end = min(len(snapshot), supplied + INPUT_CHUNK)
            pending = snapshot[supplied:end]
            supplied = end
        current = pending
        calls += 1
        if calls > MAX_DECOMPRESS_CALLS:
            reject("decompress-call policy exceeded")
        # Ask for at most one byte beyond remaining policy, never an unbounded flush.
        allowance = min(OUTPUT_CHUNK, max_output_bytes - output_bytes + 1)
        try:
            output = decoder.decompress(current, allowance)
        except zlib.error as exc:
            reject(f"zlib rejected gzip member: {exc}")
        if len(output) > max_output_bytes - output_bytes:
            reject("decompressed output exceeds fixed byte policy")
        digest.update(output)
        crc = zlib.crc32(output, crc)
        output_bytes += len(output)
        pending = decoder.unconsumed_tail
        if not decoder.eof and not output and pending == current:
            reject("gzip member is truncated or made no decoding progress")
        # Dropping each output reference is intentional: no decompressed file or full buffer.
        del output

    member_end = supplied - len(decoder.unused_data)
    if member_end < header["bytes"] + 8 or member_end > len(snapshot):
        reject("gzip member/trailer range is invalid")
    trailer = snapshot[member_end - 8:member_end]
    claimed_crc, claimed_size = struct.unpack("<II", trailer)
    if claimed_crc != (crc & 0xFFFFFFFF) or claimed_size != (output_bytes & 0xFFFFFFFF):
        reject("gzip trailer disagrees with independently accumulated CRC32/ISIZE")
    trailing = snapshot[member_end:]
    artifacts["TRAILER.bin"] = trailer
    artifacts["UNUSED_CANDIDATE_TAIL.bin"] = trailing
    return {
        "accepted": True, "first_member_only": True, "implicit_concatenation": False,
        "header": header, "candidate_bytes": len(snapshot), "candidate_sha256": _sha256(snapshot),
        "member_bytes": member_end, "member_sha256": _sha256(snapshot[:member_end]),
        "trailer_relative_offset": member_end - 8, "trailer_crc32": claimed_crc,
        "trailer_isize": claimed_size, "zlib_gzip_wrapper_validated": True,
        "independent_crc32_isize_match": True, "decompressed_bytes": output_bytes,
        "decompressed_sha256": digest.hexdigest(), "decompressed_crc32": crc & 0xFFFFFFFF,
        "decompressed_bytes_stored_or_executed": False, "decompress_calls": calls,
        "unused_candidate_bytes": len(trailing), "unused_candidate_sha256": _sha256(trailing),
        "unused_candidate_begins_gzip_magic": trailing.startswith(b"\x1f\x8b"),
        "unused_candidate_is_not_parsed_or_classified": True,
    }, artifacts


class RawArmZimageError(ValueError):
    """The bytes do not satisfy this explicit, non-authorizing data profile."""


@dataclass(frozen=True)
class RawArmZimageLimits:
    max_image_bytes: int = MAX_IMAGE_BYTES
    max_fdt_bytes: int = MAX_FDT_BYTES
    max_opaque_bytes: int = MAX_OPAQUE_BYTES
    max_output_bytes: int = MAX_OUTPUT_BYTES


@dataclass(frozen=True)
class OpaqueSpan:
    offset: int
    data: bytes
    sha256: str


@dataclass(frozen=True)
class GzipDataSummary:
    window_offset: int
    window_bytes: int
    window_sha256: str
    member_bytes: int
    member_sha256: str
    header: bytes
    trailer: bytes
    unused_window_bytes: int
    expanded_bytes: int
    expanded_sha256: str
    expanded_crc32: int
    decompress_calls: int


@dataclass(frozen=True)
class RawArmZimageInventory:
    schema: str
    image_bytes: int
    image_sha256: str
    header_prefix64: bytes
    start_word: int
    end_word: int
    declared_zimage_bytes: int
    additional_table_offset: int
    gzip: GzipDataSummary
    fdt_offset: int
    fdt_snapshot: bytes
    fdt: FdtDocument
    gap: OpaqueSpan
    tail: OpaqueSpan
    prefix_bytes: int
    prefix_sha256: str
    first_member_only: bool = True
    other_gzip_candidates_searched: bool = False
    additional_table_data_parsed: bool = False
    expanded_body_stored: bool = False
    physical_load_address_qualified: bool = False
    hardware_or_installation_qualified: bool = False


def inventory_raw_arm_zimage(
    snapshot: bytes, *, gzip_offset: int, gzip_candidate_bytes: int,
    limits: RawArmZimageLimits = RawArmZimageLimits(),
) -> RawArmZimageInventory:
    """Join explicit gzip data and one FDT at the relative header end.

    Supports the LE header extension with endianness/additional-table words.
    Requires an eight-byte-aligned relative zImage span and one complete v17
    FDT. This is an explicit inventory profile, not a universal bootability
    test. A nonzero start word is handled by end-start, never as a load command.
    All bytes after the first member and after the FDT stay opaque.
    """
    if type(snapshot) is not bytes:
        raise RawArmZimageError("image must be an immutable bytes snapshot")
    if type(limits) is not RawArmZimageLimits:
        raise RawArmZimageError("explicit RawArmZimageLimits required")
    for value, ceiling in (
        (limits.max_image_bytes, MAX_IMAGE_BYTES),
        (limits.max_fdt_bytes, MAX_FDT_BYTES),
        (limits.max_opaque_bytes, MAX_OPAQUE_BYTES),
        (limits.max_output_bytes, MAX_OUTPUT_BYTES),
    ):
        if type(value) is not int or not 0 < value <= ceiling:
            raise RawArmZimageError("limits must be positive integers within fixed policy")
    if not 64 <= len(snapshot) <= limits.max_image_bytes:
        raise RawArmZimageError("image is truncated or exceeds byte policy")
    magic, start, end, endian, extension, table = struct.unpack_from("<6I", snapshot, 0x24)
    if magic != 0x016F2818 or endian != 0x04030201 or extension != 0x45454545:
        raise RawArmZimageError("LE ARM zImage header/extension differs")
    if end <= start:
        raise RawArmZimageError("zImage end must exceed start")
    span = end - start
    if span < 64 or span % 8 or span > len(snapshot) - 40:
        raise RawArmZimageError("relative zImage span or appended FDT header is invalid")
    if table < 60 or table % 4 or table > span - 4:
        raise RawArmZimageError("additional-table offset is out of bounds or unaligned")
    if type(gzip_offset) is not int or type(gzip_candidate_bytes) is not int:
        raise RawArmZimageError("gzip window requires explicit integer offset and length")
    if (gzip_offset < 64 or not 0 < gzip_candidate_bytes <= CANDIDATE_BYTES
            or gzip_offset > span - gzip_candidate_bytes):
        raise RawArmZimageError("gzip window is outside the relative zImage span")
    fdt_magic, fdt_bytes = struct.unpack_from(">II", snapshot, span)
    if (fdt_magic != 0xD00DFEED or not 40 <= fdt_bytes <= limits.max_fdt_bytes
            or span > len(snapshot) - fdt_bytes):
        raise RawArmZimageError("appended FDT magic/size is invalid or truncated")
    fdt_snapshot = snapshot[span:span + fdt_bytes]
    try:
        tree = parse_fdt(fdt_snapshot, limits=FdtLimits(
            max_total_bytes=limits.max_fdt_bytes, max_nodes=4096,
            max_properties=10000, max_property_bytes=limits.max_fdt_bytes,
            max_reservations=256, max_depth=128, max_name_bytes=256,
            max_path_bytes=4096,
        ))
    except FdtFormatError as exc:
        raise RawArmZimageError("appended FDT structure rejected: " + str(exc)) from exc
    window = snapshot[gzip_offset:gzip_offset + gzip_candidate_bytes]
    try:
        member, wire = inspect_first_member(window, max_output_bytes=limits.max_output_bytes)
    except GzipInspectionError as exc:
        raise RawArmZimageError("explicit gzip member rejected: " + str(exc)) from exc
    gap_offset = gzip_offset + member["member_bytes"]
    tail_offset = span + fdt_bytes
    opaque_bytes = span - gap_offset + len(snapshot) - tail_offset
    if opaque_bytes > limits.max_opaque_bytes:
        raise RawArmZimageError("opaque gap plus tail exceeds byte policy")
    # Member end is derived from genuine gzip EOF/unused_data, never scanning.
    # This interval includes an unused part of the explicitly supplied window.
    gap = snapshot[gap_offset:span]
    tail = snapshot[tail_offset:]
    gzip = GzipDataSummary(
        window_offset=gzip_offset, window_bytes=len(window),
        window_sha256=member["candidate_sha256"], member_bytes=member["member_bytes"],
        member_sha256=member["member_sha256"], header=wire["HEADER.bin"],
        trailer=wire["TRAILER.bin"], unused_window_bytes=member["unused_candidate_bytes"],
        expanded_bytes=member["decompressed_bytes"],
        expanded_sha256=member["decompressed_sha256"],
        expanded_crc32=member["decompressed_crc32"],
        decompress_calls=member["decompress_calls"],
    )
    return RawArmZimageInventory(
        schema=SCHEMA, image_bytes=len(snapshot), image_sha256=_sha256(snapshot),
        header_prefix64=snapshot[:64], start_word=start, end_word=end,
        declared_zimage_bytes=span, additional_table_offset=table,
        gzip=gzip, fdt_offset=span, fdt_snapshot=fdt_snapshot, fdt=tree,
        gap=OpaqueSpan(gap_offset, gap, _sha256(gap)),
        tail=OpaqueSpan(tail_offset, tail, _sha256(tail)),
        prefix_bytes=gzip_offset, prefix_sha256=_sha256(snapshot[:gzip_offset]),
    )


__all__ = [
    "RawArmZimageError", "RawArmZimageLimits", "RawArmZimageInventory",
    "GzipDataSummary", "OpaqueSpan", "inventory_raw_arm_zimage",
]
