# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""MicroBT WhatsMiner stock firmware container parser (3 generations).

Authoritative spec: at the
repo root. Memory rule:.

Generations
-----------

* **Gen-1** — magic ``fe 0a 79 8c`` (LE u32 = 0x8C790AFE).
  32-byte plaintext header, payload is XOR(0x78) over gzip(tar).
  Fully recoverable without keys. 2017-2020 (BT1000 H3+Zynq, H6).

* **Gen-2 fat bundle** — magic ``3f 0a 64 ae`` (LE u32 = 0xAE640A3F),
  ``entry_count == 3`` at outer +0x14. 6,812-byte plaintext outer header
  followed by N x 104-byte entry slots. Each entry points to a sub-image
  starting with the shared 184-byte inner header (magic1 0x9A5BA57C,
  magic2 0x8C790AFE). Repeated 16-byte blocks and a shared first-block
  IOC prove an ECB-like/shared encrypted subregion, but the complete
  payload-region lengths are not AES-block aligned. The encrypted boundary,
  trailer, exact mode, key width, and checksum remain unresolved. 2022 M2x.

* **Gen-3 single-SoC dual-A/B** — same outer magic ``3f 0a 64 ae`` but
  ``entry_count == 4``. Same 104-byte entry stride and same inner-header
  shape. The held payloads have no repeated-block signal; that distinguishes
  them from the Gen-2 IOC class but does not by itself prove CBC, CTR, XTS, or
  any other exact mode. Sub-header variant byte
  at +0x08 BE u32: ``0x10`` = kernel/FIT, ``0x18`` = LUKS rootfs.
  2024-2025 M50/M60.

Decision tree
-------------
Read first 4 bytes of file::

    fe 0a 79 8c                          -> Generation.GEN1
    3f 0a 64 ae and outer +0x14 == 3     -> Generation.GEN2_FAT
    3f 0a 64 ae and outer +0x14 == 4     -> Generation.GEN3_SINGLE_SOC
    anything else                         -> Generation.UNKNOWN

Notes / corrections vs older docs
---------------------------------
* The earlier ``FIRMWARE_BIN_ANALYSIS.md`` claimed a 112-byte entry
  stride for Gen-3. The 2022 Gen-2 sample (entries cleanly readable at
  +0x18 / +0x80 / +0xE8) and re-verified Gen-3 sample (entries at
  +0x18 / +0x80 / +0xE8 / +0x150) both prove the packer uses
  **104-byte (0x68)** slots in both generations. See BIBLE §3.1 + §11.1.
* Inner-entry ``offset`` and ``size`` live at entry-relative
  ``+0x20`` / ``+0x24`` (LE u32). The BIBLE wording in §3.2 places them
  at +0x28 / +0x2C; the live byte dump shows +0x20 / +0x24 (the SoC tag
  occupies the first 16 bytes after family, ending at +0x20). Field
  names match the BIBLE.
* Inner-header ``+0x0C`` is a Unix-epoch ``build_ts`` LE u32 (BIBLE §5
  correction over ``FIRMWARE_BIN_ANALYSIS.md`` which called it CRC32).

Decoded laws (2026-11-06, WHATSMINER-M60-DESK-LANE §1.1 — verified on
8 independent held headers: all 4 inner headers of the held 2025 Gen-3
OTA container, all 3 of the held 2022 Gen-2 fat bundle, and the pinned
NeedUpgradeAgain H616 recovery header)
---------------------------------------------------------------------

* **Tail law** — ``tail(+0xB4, LE u32) == ~CRC32(header[0:0xB4])`` —
  the bitwise complement of the zlib-convention CRC-32 over the first
  180 header bytes. This construction explains the corpus observation
  ``whole_header_crc32 == 0xffffffff`` on every specimen: appending the
  complement of the running CRC-32 forces the whole-buffer CRC-32 to
  that constant under the zlib pass convention. The residue was never a
  coincidence — it is the checksum construction's residue. Formalized
  in :func:`compute_inner_tail` / :func:`verify_inner_tail` /
  :func:`whole_inner_header_crc32`.
* **Payload-hash law** — ``payload_hash16 == MD5(encrypted payload)`` —
  cross-rail (recovery + OTA) and cross-generation (2022 + 2025). This
  CORRECTS the record: research/whatsminer/
  STOCK_2025_H616_RE.md`` labels ``+0x24`` "SHA-256[0:16]" — tested and
  REFUTED on all four 2025 entries (sha256[0:16] != field on every
  entry). **Integrity only, never authentication**: the held tool's own
  parser never reads or compares the field
  (``microbt_h616_recovery_payload.py`` parse-selection contract).
  Formalized in :func:`verify_inner_payload_md5`.
* **Geometry law** — ``subimage_size == 0xB8 + enc_size`` exactly (the
  same layout-3 direct-inner geometry the WhatsMinerTool parser demands
  of the recovery member). All four OTA entries and all three 2022
  entries hold with diff = 0. Formalized in
  :func:`verify_subimage_geometry`.
* **Gen-3 outer-slot grammar** — in the 2025 Gen-3 entry table, slots
  0/1 carry the u32 struct-version word ``0x30`` where the Gen-2 parser
  reads "family" (and where Gen-2 carries ASCII ``"1920"``), slots 2/3
  carry the ASCII decimal model code ``"1011200000"`` (M60S =
  ``0x3C45B000``), and all four carry ASCII ``"h616"`` at slot ``+0x10``.
  Formalized in :func:`parse_gen3_outer_slots` (typed record + a
  per-slot ``grammar_matches`` conformance flag).

License: GPL-3.0 (D-Central Technologies).
"""

from __future__ import annotations

import dataclasses
import enum
import gzip
import hashlib
import io
import math
import os
import struct
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Optional, Sequence, Union


# ----- Magic constants (BIBLE §1, §2.1, §3.1, §5) ---------------------------

#: Gen-1 outer magic. First 4 bytes LE = 0x8C790AFE. BIBLE §2.1.
MAGIC_GEN1 = b"\xfe\x0a\x79\x8c"

#: Gen-2/Gen-3 outer magic. First 4 bytes LE = 0xAE640A3F. BIBLE §3.1, §4.1.
MAGIC_GEN2 = b"\x3f\x0a\x64\xae"

#: Inner sub-image magic1. Bytes 7c a5 5b 9a, LE u32 = 0x9A5BA57C. BIBLE §5.
#: (0x7CA55B9A is the big-endian/byte-string reading, not the LE u32.)
INNER_MAGIC1 = b"\x7c\xa5\x5b\x9a"

#: Inner sub-image magic2. Bytes fe 0a 79 8c, LE u32 = 0x8C790AFE — the
#: same 4 bytes as the Gen-1 outer magic (so the same LE u32), see BIBLE §1 + §5.
INNER_MAGIC2 = b"\xfe\x0a\x79\x8c"

#: Allwinner LiveSuite SD-image magic — surfaces in this decision tree
#: only so callers can distinguish a CHIPSENIMA / IMAGEWTY artifact from
#: a real WhatsMiner ``.bin`` upgrade payload. BIBLE §6.
MAGIC_IMAGEWTY = b"IMAGEWTY"


# ----- Layout constants -----------------------------------------------------

#: Gen-1 plaintext header size (BIBLE §2.1).
GEN1_HEADER_SIZE = 32

#: Gen-1 payload obfuscation byte (BIBLE §2.1, §2.6).
GEN1_XOR_KEY = 0x78

#: Outer plaintext header size for Gen-2 fat + Gen-3 single-SoC. The
#: relevant fields all live in the first 0x18 bytes; the rest is zero
#: pad up to the first sub-image which starts at 0x1A9C in every
#: specimen seen. BIBLE §3.1 / §4.1.
GEN2_OUTER_HEADER_SIZE = 0x1A9C

#: Per-entry stride in bytes (BIBLE §3.1 + §11.1 — overrides 112-byte
#: claim in older ``FIRMWARE_BIN_ANALYSIS.md``).
ENTRY_STRIDE = 0x68

#: Entry table starts at this file offset (BIBLE §3.1).
ENTRY_TABLE_OFFSET = 0x18

#: Sub-image inner header size (BIBLE §5).
INNER_HEADER_SIZE = 0xB8

#: Inner-header checksummed span: the tail word at +0xB4 covers exactly
#: the first 180 header bytes (the desk-lane tail law, 2026-11-06).
INNER_TAIL_OFFSET = 0xB4

#: Whole-header CRC-32 residue forced by the complement-tail construction:
#: appending ``~crc32(header[:0xB4])`` at +0xB4 makes
#: ``crc32(header[0:0xB8]) == 0xFFFFFFFF`` on every valid specimen. The
#: corpus observation "whole_header_crc32 == 0xffffffff" is this
#: construction's residue, not a coincidence.
INNER_TAIL_WHOLE_CRC_RESIDUE = 0xFFFFFFFF

#: Gen-3 outer entry-slot struct-version word: slots 0/1 of the 2025
#: Gen-3 entry table open with the LE u32 ``0x30`` where the Gen-2 parser
#: reads an ASCII family code (the legacy decode yields the string "0").
GEN3_SLOT_STRUCT_VERSION_WORD = 0x30

#: Gen-3 outer entry-slot ASCII decimal model code (slots 2/3 of the
#: 2025 Gen-3 table; M60S = 1011200000 = 0x3C45B000).
GEN3_SLOT_MODEL_CODE_ASCII = "1011200000"

#: Gen-2b inner-header variant codes (BIBLE §4.1, §5).
INNER_VARIANT_KERNEL = 0x10
INNER_VARIANT_ROOTFS = 0x18

#: M60S model code in Gen-3 inner headers. Decimal 1011200000 (BIBLE
#: §4.4, §5).
MODEL_CODE_M60S = 0x3C45B000


# ----- Errors ---------------------------------------------------------------

class ContainerError(Exception):
    """Base class for MicroBT container parsing errors."""


class UnknownContainerError(ContainerError):
    """First bytes did not match any known WhatsMiner container generation."""


class TruncatedContainerError(ContainerError):
    """File is too small for the claimed layout."""


class EncryptedPayloadError(ContainerError, NotImplementedError):
    """Caller asked for plaintext from an encrypted payload without a key.

    Multiple-inherits from ``NotImplementedError`` so callers can use
    either the parser-domain ``ContainerError`` taxonomy or the standard
    ``NotImplementedError`` "feature not yet wired" pattern when catching.
    Live use site: ``decrypt_gen2_fixed_key`` raises this because the held
    IOC/repetition evidence does not recover a key or establish the exact
    encrypted boundary, trailer, mode, key width, or checksum contract.
    """


# ----- Generation enum ------------------------------------------------------

class Generation(str, enum.Enum):
    """WhatsMiner stock firmware container generations.

    Subclasses ``str`` so the value flows through JSON / CSV envelopes
    cleanly without a custom encoder.
    """

    GEN1 = "gen1"             # 2017-2020, XOR/gzip plaintext
    GEN2_FAT = "gen2_fat"     # 2022 M2x, 3-SoC fat bundle, ECB-like signal
    GEN3_SINGLE_SOC = "gen3_single_soc"  # 2024-2025 M50/M60 dual-A/B
    GEN3_FAT_MIXED = "gen3_fat_mixed"    # ASICDip 7-entry mixed evidence classes
    UNKNOWN = "unknown"


# ----- Strongly typed headers ----------------------------------------------

@dataclass(frozen=True)
class Gen1Header:
    """Parsed 32-byte plaintext Gen-1 header (BIBLE §2.1).

    Fields after ``checksum`` are stored as raw bytes because their
    semantics are partially open questions (BIBLE §11.3). The header
    occupies bytes 0x00..0x20 of the file; the payload starts at 0x20.
    """

    magic: bytes                  # +0x00 4 B (= MAGIC_GEN1)
    build_unix: int               # +0x04 LE u32 (Unix epoch)
    payload_len: int              # +0x08 LE u32 (= file_size - 32)
    checksum: bytes               # +0x0C 4 B (algo open question)
    reserved_or_aux: bytes        # +0x10 16 B (mostly zero, occasional u32 at +0x1C)


@dataclass(frozen=True)
class Gen2Entry:
    """One entry of a Gen-2 fat bundle (BIBLE §3.2).

    Layout (104 bytes total, ``ENTRY_STRIDE``)::

        +0x00 16 B family_code   ASCII null-padded ("1920" for M2x)
        +0x10 16 B soc_tag       ASCII null-padded ("h3", "h6os", "h616")
        +0x20  4 B file_offset   LE u32 (offset of inner header in container file)
        +0x24  4 B subimage_size LE u32 (length of sub-image including 184 B inner header)
        +0x28  4 B variant_or_type LE u32 (Gen-3: 2 = kernel/FIT, 3 = rootfs;
                                           Gen-2: 0)
        +0x2C ... pad to 0x68    reserved (zero)
    """

    family_code: str
    soc_tag: str
    file_offset: int
    subimage_size: int
    variant_or_type: int


@dataclass(frozen=True)
class Gen2OuterHeader:
    """Parsed Gen-2 fat-bundle outer header (BIBLE §3.1).

    The plaintext outer header runs from 0x00 to 0x1A9C; the first
    sub-image follows immediately. Fat bundles always have
    ``entry_count == 3`` (h3 / h6os / h616).
    """

    magic: bytes                  # +0x00 4 B (= MAGIC_GEN2)
    build_unix: int               # +0x08 LE u32
    total_payload_size: int       # +0x10 LE u32 (= file_size - 0x1A9C)
    entry_count: int              # +0x14 LE u32 (= 3 for Gen-2 fat)
    entries: tuple[Gen2Entry, ...]


@dataclass(frozen=True)
class Gen3OuterHeader:
    """Parsed Gen-3 single-SoC dual-A/B outer header (BIBLE §4.1).

    Same wire shape as Gen-2 fat (outer plaintext header, 104-byte
    entries) but ``entry_count == 4`` and the entry slots map to a
    kernel-A / rootfs-A / kernel-B / rootfs-B layout. The four entries
    each carry a per-entry ``variant_or_type`` (2 = kernel, 3 = rootfs).
    """

    magic: bytes                  # +0x00 4 B (= MAGIC_GEN2)
    struct_version: int           # +0x18 LE u32 (= 0x30 in Gen-3; replaces ASCII family of Gen-2)
    build_unix: int               # +0x08 LE u32
    total_payload_size: int       # +0x10 LE u32
    entry_count: int              # +0x14 LE u32 (= 4 for Gen-3)
    entries: tuple[Gen2Entry, ...]


@dataclass(frozen=True)
class Gen3MixedEntry:
    """One classified entry from a Gen-3 fat-mixed (ASICDip ALL-Models)
    container.

    This is the per-entry shape produced by ``parse_gen3_fat_mixed``. It
    fuses the outer-table fields (``family_code``, ``soc``,
    ``file_offset``, ``sub_size``) with parsed inner-header fields
    (``inner_variant``, ``inner_model``, ``raw_size``, ``enc_size``,
    ``build_unix``, ``payload_size``), an entropy probe over the first
    16 KiB of ciphertext (``entropy_16k``), the suggested output filename
    (``out_filename``, mirroring the ``out`` field in
    ``_inner_payloads_index.json``), the IOC-anchor classification
    (``encryption_class``), and the first-16 ciphertext bytes the
    classifier consumed (``first16_ciphertext_hex``).

    The classifier is deterministic:

    * ``first16_ciphertext_hex == "775084c1cc367bccacc0530425c3aaf1"`` ->
      ``encryption_class = "gen2_ecb"``. This legacy label means only that
      the entry shares the first-block IOC of the ECB-like evidence class; it
      does not prove that the whole payload region is AES-ECB or that one key
      can decrypt every matching entry.
    * Else if ``inner_model != 0`` -> ``encryption_class = "gen3_chained"``
      (a legacy label for a model-coded entry without the Gen-2 first-block
      IOC; an exact chained mode is not established).
    * Else -> ``encryption_class = "unknown"`` (no Gen-2 first-block IOC
      and no model_code; observed for entry index 2 and unresolved).
    """

    index: int
    family_code: str
    soc: str
    file_offset: int
    sub_size: int
    inner_variant: int
    inner_model: int
    raw_size: int
    enc_size: int
    build_unix: int
    payload_size: int
    entropy_16k: float
    out_filename: str
    encryption_class: str
    first16_ciphertext_hex: str


@dataclass(frozen=True)
class Gen3FatMixedHeader:
    """Parsed Gen-3 fat-mixed (ASICDip ALL-Models) outer header.

    Mirrors ``Gen3OuterHeader`` but reflects the entry_count=7 mixed
    shape: 5 entries in the legacy ``gen2_ecb`` first-block-IOC class plus
    2 entries without that IOC. One of the latter has a model code at +0x14
    of the inner header. These labels do not establish whole-region cipher
    modes. The third-party origin is documented in memory rule
    and the live spec at
    research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/_inner_payloads_index.json.
    """

    magic: bytes                  # +0x00 4 B (= MAGIC_GEN2 == 0x3f0a64ae)
    struct_version: int           # +0x18 LE u32 (= 0x30 for ASICDip ALL-Models)
    build_unix: int               # +0x08 LE u32
    total_payload_size: int       # +0x10 LE u32
    entry_count: int              # +0x14 LE u32 (= 7 for ASICDip ALL-Models)
    entries: tuple[Gen3MixedEntry, ...]


@dataclass(frozen=True)
class InnerHeader:
    """Parsed 184-byte inner sub-image header shared by Gen-2 + Gen-3 (BIBLE §5)."""

    magic1: bytes                 # +0x00 4 B (= INNER_MAGIC1)
    magic2: bytes                 # +0x04 4 B (= INNER_MAGIC2)
    variant: int                  # +0x08 BE u32 (0 in Gen-2; 0x10 / 0x18 in Gen-3)
    build_unix: int               # +0x0C LE u32 (was mislabelled CRC32 in older doc)
    model_code: int               # +0x14 LE u32 (Gen-3 M60S = 0x3C45B000; Gen-2 = 0)
    raw_size: int                 # +0x1C LE u32 (unpadded payload byte count)
    enc_size: int                 # +0x20 LE u32 (encrypted payload byte count)
    payload_hash16: bytes         # +0x24 16 B == MD5(encrypted payload) — the
                                  # decoded payload-hash law (integrity only,
                                  # never authentication; see
                                  # verify_inner_payload_md5). CORRECTS the
                                  # "SHA-256[0:16]" label in STOCK_2025_H616_RE.
    version_flag: int             # +0x38 LE u32 (= 1 in observed builds)
    aux: bytes                    # +0x40 12 B raw auxiliary field; semantics unresolved


# Type alias for callers that want one of the four header shapes back.
ParsedHeader = Union[Gen1Header, Gen2OuterHeader, Gen3OuterHeader, Gen3FatMixedHeader]


# ----- Extracted-payload result type ---------------------------------------

@dataclass
class ExtractedSoc:
    """One sub-payload extracted from a Gen-2/Gen-3 container, or the
    single payload from a Gen-1 container.

    For Gen-1: ``soc_tag`` is the platform string read from the
    decompressed tar's ``package_type`` member when present (e.g.
    ``"ALLWINNER_H6"``); ``inner_header`` is None; ``encrypted`` is
    False; ``output_path`` points at the decompressed tar bytes (not
    the extracted directory) so callers stay in control of where the
    tar is unpacked.

    For Gen-2 fat / Gen-3 single-SoC: ``soc_tag`` comes from the entry
    slot's ASCII tag; ``inner_header`` is parsed; ``encrypted`` reports
    whether we wrote an opaque/high-entropy encrypted payload (True) or were
    able to decrypt to plaintext (False for the Gen-1-style XOR fallback
    only). It does not assert an exact cipher mode.
    """

    soc_tag: str
    family_code: str
    file_offset: int
    payload_size: int
    output_path: Path
    inner_header: Optional[InnerHeader]
    encrypted: bool
    build_unix: Optional[int]


# ----- Identification ------------------------------------------------------

def identify(data: bytes) -> Generation:
    """Identify the container generation from the first ~256 bytes.

    Caller should pass the first 256 bytes of the file (we only inspect
    the first ~0x18 in practice; the BIBLE decision tree at §6 needs
    nothing more). Returns ``Generation.UNKNOWN`` for anything we don't
    recognise — including an Allwinner LiveSuite ``IMAGEWTY`` SD image
    (which is a sibling format, not a stock upgrade ``.bin``).

    BIBLE §6 (decision tree).
    """
    if len(data) < 4:
        return Generation.UNKNOWN
    if data[:4] == MAGIC_GEN1:
        return Generation.GEN1
    if data[:4] == MAGIC_GEN2:
        if len(data) < 0x1C:
            return Generation.UNKNOWN
        entry_count = struct.unpack_from("<I", data, 0x14)[0]
        struct_version = struct.unpack_from("<I", data, 0x18)[0]
        if entry_count == 3:
            return Generation.GEN2_FAT
        if entry_count == 4:
            return Generation.GEN3_SINGLE_SOC
        if entry_count == 7 and struct_version == 0x30:
            # ASICDip ALL-Models third-party fat bundle: five entries share
            # the Gen-2 first-block IOC and two do not. This is an evidence
            # class, not an exact whole-region cipher classification. See
            # and
            # `_inner_payloads_index.json` in the extractions tree.
            return Generation.GEN3_FAT_MIXED
        # Outer magic matches but entry_count is something we've never
        # seen — refuse to guess.
        return Generation.UNKNOWN
    if data[:8] == MAGIC_IMAGEWTY:
        return Generation.UNKNOWN
    return Generation.UNKNOWN


def identify_path(path: Union[str, os.PathLike]) -> Generation:
    """Identify the container generation by reading the file head.

    Convenience wrapper for callers that have a path and don't want to
    open the file twice. Reads at most 256 bytes.
    """
    with open(path, "rb") as fh:
        head = fh.read(256)
    return identify(head)


# ----- Header parsing ------------------------------------------------------

def parse_header(data: bytes) -> ParsedHeader:
    """Parse the outer header for any of the three known generations.

    ``data`` must contain at least the bytes needed for the header:

    * Gen-1: 32 bytes (the entire header) — BIBLE §2.1
    * Gen-2/Gen-3: 0x150 bytes minimum (outer header + 4 entries) —
      BIBLE §3.1, §4.1

    Returns a strongly-typed ``Gen1Header``, ``Gen2OuterHeader``, or
    ``Gen3OuterHeader``. Raises ``UnknownContainerError`` if the first
    4 bytes match no known magic, or ``TruncatedContainerError`` if
    we don't have enough bytes for the layout.
    """
    gen = identify(data)
    if gen == Generation.GEN1:
        return _parse_gen1_header(data)
    if gen == Generation.GEN2_FAT:
        return _parse_gen2_outer(data, expect_count=3)
    if gen == Generation.GEN3_SINGLE_SOC:
        return _parse_gen3_outer(data, expect_count=4)
    if gen == Generation.GEN3_FAT_MIXED:
        # The fat-mixed header parse needs to reach across the whole
        # file to probe per-entry ciphertext + inner headers. Caller
        # must pass the full file bytes; we error out cleanly if the
        # input is only a head buffer.
        return parse_gen3_fat_mixed(data)
    raise UnknownContainerError(
        f"Unrecognised container magic: {data[:4].hex()!r}"
    )


def _parse_gen1_header(data: bytes) -> Gen1Header:
    if len(data) < GEN1_HEADER_SIZE:
        raise TruncatedContainerError(
            f"Gen-1 header needs {GEN1_HEADER_SIZE} bytes, got {len(data)}"
        )
    build_unix = struct.unpack_from("<I", data, 0x04)[0]
    payload_len = struct.unpack_from("<I", data, 0x08)[0]
    return Gen1Header(
        magic=data[0:4],
        build_unix=build_unix,
        payload_len=payload_len,
        checksum=bytes(data[0x0C:0x10]),
        reserved_or_aux=bytes(data[0x10:0x20]),
    )


def _parse_entry_slot(data: bytes, base: int) -> Gen2Entry:
    """Parse one 104-byte entry starting at file offset ``base`` in
    ``data``. BIBLE §3.2 (corrected offsets verified against live byte
    dumps of the 2022 and 2025 specimens)."""
    if len(data) < base + ENTRY_STRIDE:
        raise TruncatedContainerError(
            f"Entry at +0x{base:x} needs {ENTRY_STRIDE} bytes, "
            f"only {len(data) - base} available"
        )
    family = bytes(data[base:base + 16]).split(b"\x00", 1)[0]
    soc = bytes(data[base + 0x10:base + 0x20]).split(b"\x00", 1)[0]
    file_offset = struct.unpack_from("<I", data, base + 0x20)[0]
    subimage_size = struct.unpack_from("<I", data, base + 0x24)[0]
    variant_or_type = struct.unpack_from("<I", data, base + 0x28)[0]
    return Gen2Entry(
        family_code=family.decode("ascii", errors="replace"),
        soc_tag=soc.decode("ascii", errors="replace"),
        file_offset=file_offset,
        subimage_size=subimage_size,
        variant_or_type=variant_or_type,
    )


def _parse_gen2_outer(data: bytes, *, expect_count: int) -> Gen2OuterHeader:
    needed = ENTRY_TABLE_OFFSET + expect_count * ENTRY_STRIDE
    if len(data) < needed:
        raise TruncatedContainerError(
            f"Gen-2 outer needs {needed} bytes, got {len(data)}"
        )
    build_unix = struct.unpack_from("<I", data, 0x08)[0]
    total_size = struct.unpack_from("<I", data, 0x10)[0]
    entry_count = struct.unpack_from("<I", data, 0x14)[0]
    if entry_count != expect_count:
        # identify() already filtered, but stay defensive.
        raise UnknownContainerError(
            f"Gen-2 outer entry_count={entry_count}, expected {expect_count}"
        )
    entries = tuple(
        _parse_entry_slot(data, ENTRY_TABLE_OFFSET + i * ENTRY_STRIDE)
        for i in range(entry_count)
    )
    return Gen2OuterHeader(
        magic=data[0:4],
        build_unix=build_unix,
        total_payload_size=total_size,
        entry_count=entry_count,
        entries=entries,
    )


def _parse_gen3_outer(data: bytes, *, expect_count: int) -> Gen3OuterHeader:
    g2 = _parse_gen2_outer(data, expect_count=expect_count)
    # Gen-3 stores a struct version u32 at +0x18 (the Gen-2 entry[0]
    # family-code start). Per BIBLE §4.1 this is currently observed as
    # 0x30. We still parse the entry slot afterwards because the slot
    # parser tolerates the leading 4-byte family field (it gets read as
    # the family bytes and decoded; for Gen-3 the bytes are 0x30 + zero
    # pad so it round-trips as the ASCII string "0").
    struct_ver = struct.unpack_from("<I", data, 0x18)[0]
    return Gen3OuterHeader(
        magic=g2.magic,
        struct_version=struct_ver,
        build_unix=g2.build_unix,
        total_payload_size=g2.total_payload_size,
        entry_count=g2.entry_count,
        entries=g2.entries,
    )


# ----- Gen-3 fat-mixed (ASICDip ALL-Models) parsing ------------------------

#: First-16-byte IOC anchor for a legacy ``gen2_ecb`` evidence class in the
#: ASICDip ALL-Models fat-mixed container. The name is retained for API
#: compatibility. A shared first block and repeated-block signal establish an
#: ECB-like/shared encrypted subregion only; they do not establish the exact
#: boundary, trailer, mode, key width, checksum, or one-key decryptability.
GEN2_ECB_FIRST16_IOC_HEX = "775084c1cc367bccacc0530425c3aaf1"


def _shannon_entropy_bits_per_byte(buf: bytes) -> float:
    """Compute the Shannon entropy of ``buf`` in bits/byte.

    Used to flag ciphertext (high entropy ~7.9-8.0) vs structured /
    plaintext data. Output is rounded to 3 decimals to match the
    ``entropy_16k`` field shape in ``_inner_payloads_index.json``.
    """
    if not buf:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    n = len(buf)
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return round(h, 3)


def _classify_mixed_entry_encryption(
    first16_ciphertext_hex: str,
    inner_model: int,
) -> str:
    """Apply the legacy IOC-label classifier (W5-B spec, step 4).

    See ``Gen3MixedEntry`` for the deliberately narrow evidence ceiling.
    """
    if first16_ciphertext_hex == GEN2_ECB_FIRST16_IOC_HEX:
        return "gen2_ecb"
    if inner_model != 0:
        return "gen3_chained"
    return "unknown"


def parse_gen3_fat_mixed(data: bytes) -> Gen3FatMixedHeader:
    """Parse a Gen-3 fat-mixed (ASICDip ALL-Models) container.

    ``data`` must be the **full file bytes** — unlike ``parse_header``'s
    other branches we need to reach across the file to probe the
    first-16-byte ciphertext window per entry and to read each entry's
    inner header. This is the live spec at
    research/extractions/asicdip/whatsminer-m2x-m6x-1.6.0.1/_inner_payloads_index.json
    converted to a typed parser; the 7 entries map 1:1 to the
    ``_inner_payloads_index.json`` rows.

    Raises ``UnknownContainerError`` if magic, entry_count, or
    struct_version don't match the fat-mixed shape, and
    ``TruncatedContainerError`` if any entry's claimed file range
    exceeds ``len(data)``.
    """
    if len(data) < ENTRY_TABLE_OFFSET + 7 * ENTRY_STRIDE:
        raise TruncatedContainerError(
            f"Gen-3 fat-mixed needs at least "
            f"{ENTRY_TABLE_OFFSET + 7 * ENTRY_STRIDE} bytes for the "
            f"entry table, got {len(data)}"
        )
    if data[:4] != MAGIC_GEN2:
        raise UnknownContainerError(
            f"Gen-3 fat-mixed magic mismatch: "
            f"got {data[:4].hex()}, expected {MAGIC_GEN2.hex()}"
        )
    entry_count = struct.unpack_from("<I", data, 0x14)[0]
    struct_version = struct.unpack_from("<I", data, 0x18)[0]
    if entry_count != 7 or struct_version != 0x30:
        raise UnknownContainerError(
            f"Gen-3 fat-mixed: entry_count={entry_count} "
            f"struct_version=0x{struct_version:x} (expected 7 / 0x30)"
        )
    build_unix = struct.unpack_from("<I", data, 0x08)[0]
    total_payload_size = struct.unpack_from("<I", data, 0x10)[0]

    file_size = len(data)
    entries: list[Gen3MixedEntry] = []
    for idx in range(entry_count):
        slot_off = ENTRY_TABLE_OFFSET + idx * ENTRY_STRIDE
        slot = _parse_entry_slot(data, slot_off)
        # Defensive bounds checks.
        if slot.file_offset + INNER_HEADER_SIZE > file_size:
            raise TruncatedContainerError(
                f"entry[{idx}] inner header at +0x{slot.file_offset:x} "
                f"exceeds file size 0x{file_size:x}"
            )
        if slot.file_offset + slot.subimage_size > file_size:
            raise TruncatedContainerError(
                f"entry[{idx}] sub-image range "
                f"0x{slot.file_offset:x}..0x"
                f"{slot.file_offset + slot.subimage_size:x} exceeds "
                f"file size 0x{file_size:x}"
            )

        # Parse the 184-byte inner header.
        inner_buf = data[slot.file_offset:slot.file_offset + INNER_HEADER_SIZE]
        inner = parse_inner_header(inner_buf)

        # Encrypted payload starts immediately after the inner header.
        payload_start = slot.file_offset + INNER_HEADER_SIZE
        payload_size = slot.subimage_size - INNER_HEADER_SIZE
        if payload_size < 16:
            raise TruncatedContainerError(
                f"entry[{idx}] payload smaller than 16 bytes "
                f"({payload_size}), cannot probe ciphertext IOC"
            )
        first16 = data[payload_start:payload_start + 16]
        first16_hex = first16.hex()

        # 16 KiB entropy probe (best-effort; clamp to payload_size).
        sample_len = min(0x4000, payload_size)
        entropy = _shannon_entropy_bits_per_byte(
            data[payload_start:payload_start + sample_len]
        )

        encryption_class = _classify_mixed_entry_encryption(
            first16_hex, inner.model_code
        )

        # Suggested output filename mirrors the
        # ``_inner_payloads_index.json`` "out" field shape:
        # ``<idx>_fam<family>_<soc>_v<inner_variant:02x>.bin``.
        out_filename = (
            f"{idx}_fam{slot.family_code}_{slot.soc_tag}"
            f"_v{inner.variant:02x}.bin"
        )

        entries.append(
            Gen3MixedEntry(
                index=idx,
                family_code=slot.family_code,
                soc=slot.soc_tag,
                file_offset=slot.file_offset,
                sub_size=slot.subimage_size,
                inner_variant=inner.variant,
                inner_model=inner.model_code,
                raw_size=inner.raw_size,
                enc_size=inner.enc_size,
                build_unix=inner.build_unix,
                payload_size=payload_size,
                entropy_16k=entropy,
                out_filename=out_filename,
                encryption_class=encryption_class,
                first16_ciphertext_hex=first16_hex,
            )
        )

    return Gen3FatMixedHeader(
        magic=data[0:4],
        struct_version=struct_version,
        build_unix=build_unix,
        total_payload_size=total_payload_size,
        entry_count=entry_count,
        entries=tuple(entries),
    )


def decrypt_gen2_fixed_key(
    payload: bytes,
    master_key: Optional[bytes],
) -> bytes:
    """Refuse Gen-2 decryption until its exact cryptographic contract exists.

    Two distinct failure modes:

    * ``master_key is None`` — no verified key; raises
      ``EncryptedPayloadError``.

    * ``master_key`` supplied — still raises ``EncryptedPayloadError``.
      The held complete payload-region lengths are not multiples of 16, so a
      key alone cannot justify applying whole-region AES-ECB. Boundary,
      trailer, exact mode, key width, and checksum must all be recovered.
    """
    if master_key is None:
        raise EncryptedPayloadError(
            "Gen-2 decryption contract unresolved: no verified key, and "
            "the ECB-like subregion boundary, trailer, exact mode, key "
            "width, and checksum are not established."
        )
    # A key is insufficient: recover and validate the complete container
    # cryptographic contract before adding any decrypt path.
    _ = payload
    raise EncryptedPayloadError(
        "Gen-2 decrypt refused even with a supplied key: encrypted boundary, "
        "trailer, exact mode, key width, and checksum remain unresolved."
    )


# ----- Inner sub-image header parsing --------------------------------------

def parse_inner_header(buf: bytes) -> InnerHeader:
    """Parse the 184-byte inner sub-image header (BIBLE §5)."""
    if len(buf) < INNER_HEADER_SIZE:
        raise TruncatedContainerError(
            f"Inner header needs {INNER_HEADER_SIZE} bytes, got {len(buf)}"
        )
    if buf[0:4] != INNER_MAGIC1 or buf[4:8] != INNER_MAGIC2:
        raise UnknownContainerError(
            "Inner sub-image magic mismatch: "
            f"got {buf[0:4].hex()} {buf[4:8].hex()}, "
            f"expected {INNER_MAGIC1.hex()} {INNER_MAGIC2.hex()}"
        )
    variant = struct.unpack_from(">I", buf, 0x08)[0]   # BE per BIBLE §5
    build_unix = struct.unpack_from("<I", buf, 0x0C)[0]
    model_code = struct.unpack_from("<I", buf, 0x14)[0]
    raw_size = struct.unpack_from("<I", buf, 0x1C)[0]
    enc_size = struct.unpack_from("<I", buf, 0x20)[0]
    payload_hash16 = bytes(buf[0x24:0x34])
    version_flag = struct.unpack_from("<I", buf, 0x38)[0]
    aux = bytes(buf[0x40:0x4C])
    return InnerHeader(
        magic1=buf[0:4],
        magic2=buf[4:8],
        variant=variant,
        build_unix=build_unix,
        model_code=model_code,
        raw_size=raw_size,
        enc_size=enc_size,
        payload_hash16=payload_hash16,
        version_flag=version_flag,
        aux=aux,
    )


# ----- Decoded inner-header laws (WHATSMINER-M60-DESK-LANE §1.1) -------------
#
# Four laws formalized 2026-11-06 from read-only arithmetic over held bytes,
# verified on 8 independent inner headers: all four of the held 2025 Gen-3
# OTA container (HELD-BYTES), all three of the held 2022 Gen-2 fat bundle
# (HELD-BYTES), and the pinned NeedUpgradeAgain H616 recovery header
# (PINNED-HEX in ``microbt_h616_recovery_payload``). See the module
# docstring's "Decoded laws" section for the evidence narrative.


@dataclass(frozen=True)
class InnerTailCheck:
    """Typed verdict of the +0xB4 tail law on one inner header.

    ``matches`` — ``stored_tail == computed_tail`` (the law).
    ``residue_ok`` — ``whole_header_crc32 == 0xFFFFFFFF`` (the forced
    residue; follows from ``matches`` for any zlib-convention CRC).
    """

    stored_tail: int
    computed_tail: int
    whole_header_crc32: int
    matches: bool
    residue_ok: bool


def compute_inner_tail(header_head: bytes) -> int:
    """Compute the expected inner-header tail word (the tail law).

    Law (verified on 8 held headers, 2026-11-06)::

        tail(+0xB4, LE u32) == ~CRC32(header[0:0xB4]) & 0xFFFFFFFF

    — the bitwise complement of the zlib-convention CRC-32 over the first
    180 header bytes. A DCENT-built stock-shaped container (Strategy B)
    can therefore compute a valid tail offline today.

    Parameters
    ----------
    header_head:
        At least the first ``INNER_TAIL_OFFSET`` (0xB4) bytes of an
        inner sub-image header; only ``header_head[:0xB4]`` is read.
    """
    if len(header_head) < INNER_TAIL_OFFSET:
        raise TruncatedContainerError(
            f"tail computation needs {INNER_TAIL_OFFSET} header bytes, "
            f"got {len(header_head)}"
        )
    return ~zlib.crc32(header_head[:INNER_TAIL_OFFSET]) & 0xFFFFFFFF


def whole_inner_header_crc32(header: bytes) -> int:
    """CRC-32 (zlib convention) over the complete 184-byte inner header.

    On every valid specimen this is the constant ``0xFFFFFFFF`` — not a
    stored field but the forced residue of the complement-tail
    construction (see :func:`compute_inner_tail`). The historical corpus
    observation ``whole_header_crc32 == 0xffffffff`` is explained, not
    coincidental.
    """
    if len(header) < INNER_HEADER_SIZE:
        raise TruncatedContainerError(
            f"whole-header CRC needs {INNER_HEADER_SIZE} bytes, "
            f"got {len(header)}"
        )
    return zlib.crc32(header[:INNER_HEADER_SIZE]) & 0xFFFFFFFF


def verify_inner_tail(header: bytes) -> InnerTailCheck:
    """Verify the +0xB4 tail law on a complete 184-byte inner header.

    Returns a typed :class:`InnerTailCheck` (never raises on a mismatch —
    a failed checksum is data, not an error). Raises
    ``TruncatedContainerError`` if fewer than 184 bytes are supplied.
    """
    if len(header) < INNER_HEADER_SIZE:
        raise TruncatedContainerError(
            f"inner tail verify needs {INNER_HEADER_SIZE} bytes, "
            f"got {len(header)}"
        )
    stored = struct.unpack_from("<I", header, INNER_TAIL_OFFSET)[0]
    computed = compute_inner_tail(header)
    whole = whole_inner_header_crc32(header)
    return InnerTailCheck(
        stored_tail=stored,
        computed_tail=computed,
        whole_header_crc32=whole,
        matches=stored == computed,
        residue_ok=whole == INNER_TAIL_WHOLE_CRC_RESIDUE,
    )


def verify_inner_payload_md5(inner: InnerHeader, encrypted_payload: bytes) -> bool:
    """The +0x24 payload-hash law: ``payload_hash16 == MD5(enc payload)``.

    Verified on all seven file-held inner headers (4 x 2025 Gen-3 OTA +
    3 x 2022 Gen-2 fat) and previously on the five NeedUpgradeAgain
    recovery members. This CORRECTS the record: ``STOCK_2025_H616_RE.md``
    labels the field "SHA-256[0:16]" — tested and REFUTED (sha256[0:16]
    differs from the field on every held entry).

    **Integrity only, never authentication**: the held WhatsMinerTool
    parser never reads or compares this field, so it certifies nothing
    about payload origin. A match says the encrypted bytes are exactly
    the ones the packer hashed; it is not a signature.
    """
    return hashlib.md5(encrypted_payload).digest() == inner.payload_hash16


def verify_subimage_geometry(subimage_size: int, enc_size: int) -> bool:
    """The exact-geometry law: ``subimage_size == 0xB8 + enc_size``.

    Holds exactly (diff = 0) on all four 2025 Gen-3 entries and all
    three 2022 Gen-2 entries — the same layout-3 direct-inner geometry
    the WhatsMinerTool parser demands of the NeedUpgradeAgain recovery
    member. One geometry law, both rails.
    """
    return subimage_size == INNER_HEADER_SIZE + enc_size


@dataclass(frozen=True)
class Gen3OuterSlot:
    """One Gen-3 outer entry slot decoded under the pinned slot grammar.

    The 2025 Gen-3 entry table's grammar (WHATSMINER-M60-DESK-LANE
    §1.1, NEW-FINDING 3 addendum):

    * slots 0/1 (kernel-A / rootfs-A, the "base" pair) open with the LE
      u32 struct-version word ``0x30`` in the family field — the legacy
      ``Gen2Entry.family_code`` decode of those bytes is the string
      ``"0"`` (ASCII 0x30 + zero pad);
    * slots 2/3 (kernel-B / rootfs-B, the M60S pair) carry the ASCII
      decimal model code ``"1011200000"`` (= 0x3C45B000 = M60S);
    * all four carry ASCII ``"h616"`` at slot +0x10.

    ``grammar_matches`` flags per-slot conformance to that grammar.
    """

    index: int
    slot_offset: int
    family_word: int              # LE u32 of the slot's first 4 bytes
    family_ascii: str             # legacy Gen2Entry family_code decode
    soc_tag: str                  # slot +0x10 ASCII
    file_offset: int              # slot +0x20
    subimage_size: int            # slot +0x24
    variant_or_type: int          # slot +0x28 (2 = kernel, 3 = rootfs)
    grammar_matches: bool


def parse_gen3_outer_slots(data: bytes) -> tuple[Gen3OuterSlot, ...]:
    """Decode the Gen-3 outer entry table under the pinned slot grammar.

    ``data`` must start at the container head and cover the entry table
    (at least ``0x18 + 4 * 0x68`` bytes). Returns four :class:`Gen3OuterSlot`
    records with the per-slot ``grammar_matches`` conformance flag (slots
    0/1: family word ``0x30``; slots 2/3: ASCII ``"1011200000"``; all:
    ``soc_tag == "h616"``).

    Raises ``UnknownContainerError`` if the head does not identify as
    ``GEN3_SINGLE_SOC`` (the grammar is only pinned for that shape) or
    ``TruncatedContainerError`` if the table is short.
    """
    if identify(data) != Generation.GEN3_SINGLE_SOC:
        raise UnknownContainerError(
            "Gen-3 outer-slot grammar only pinned for the single-SoC "
            f"shape; head identifies as {identify(data)!r}"
        )
    needed = ENTRY_TABLE_OFFSET + 4 * ENTRY_STRIDE
    if len(data) < needed:
        raise TruncatedContainerError(
            f"Gen-3 entry table needs {needed} bytes, got {len(data)}"
        )
    slots: list[Gen3OuterSlot] = []
    for idx in range(4):
        base = ENTRY_TABLE_OFFSET + idx * ENTRY_STRIDE
        legacy = _parse_entry_slot(data, base)
        family_word = struct.unpack_from("<I", data, base)[0]
        expected_family = (
            GEN3_SLOT_STRUCT_VERSION_WORD
            if idx in (0, 1)
            else None
        )
        grammar_ok = legacy.soc_tag == "h616" and (
            (expected_family is not None and family_word == expected_family)
            or (
                expected_family is None
                and legacy.family_code == GEN3_SLOT_MODEL_CODE_ASCII
            )
        )
        slots.append(
            Gen3OuterSlot(
                index=idx,
                slot_offset=base,
                family_word=family_word,
                family_ascii=legacy.family_code,
                soc_tag=legacy.soc_tag,
                file_offset=legacy.file_offset,
                subimage_size=legacy.subimage_size,
                variant_or_type=legacy.variant_or_type,
                grammar_matches=grammar_ok,
            )
        )
    return tuple(slots)


# ----- Gen-1 decrypt + extract ---------------------------------------------

def decrypt_gen1(payload_bytes: bytes) -> bytes:
    """De-obfuscate a Gen-1 payload to a plaintext **tar** byte string.

    The Gen-1 obfuscation is XOR with a single byte (0x78) over a
    gzip-compressed tar. We undo both layers: XOR then gunzip. Returns
    the decompressed tar bytes (not yet untarred — caller uses
    ``tarfile.open(fileobj=BytesIO(...))`` to inspect).

    BIBLE §2.2 (one-liner reference impl).
    """
    deobf = bytes(b ^ GEN1_XOR_KEY for b in payload_bytes)
    return gzip.decompress(deobf)


def decrypt_gen2_socpayload(
    payload_bytes: bytes,
    soc_tag: str,
    key: Optional[bytes] = None,
) -> Optional[bytes]:
    """Try to recover plaintext for a Gen-2/Gen-3 sub-image payload.

    We do not have a verified key or complete cipher contract for Gen-2/3.
    Gen-2 has an ECB-like repeated-block/shared-first-block signal, while
    Gen-3 lacks that signal; neither observation proves a whole-region mode.
    This function is a structured placeholder: it returns ``None`` when the payload is
    encrypted and we have no key, so callers can branch cleanly without
    catching exceptions.

    Specifically:

    * If ``key is None`` and the payload looks like ciphertext (the
      common case), return ``None``.
    * If ``key is None`` and the payload happens to be a Gen-1-style
      XOR(0x78)-over-gzip blob (theoretically possible if a future stock
      build inlines a Gen-1 payload as a sub-image), fall back to
      ``decrypt_gen1`` and return the plaintext.
    * If ``key is not None``, raise ``NotImplementedError`` — wiring up
      decryption requires recovering the boundary, trailer, exact mode, key
      width, and checksum contract, which is out of scope for this parser.

    Parameters
    ----------
    payload_bytes:
        The sub-image payload **with** the 184-byte inner header
        stripped — i.e. ``buf[INNER_HEADER_SIZE:]``.
    soc_tag:
        ASCII SoC tag (``"h3"``, ``"h6os"``, ``"h616"``). Reserved for
        future per-SoC key selection; unused today.
    key:
        Optional AES key. Currently always raises if non-None.
    """
    if key is not None:
        raise NotImplementedError(
            "Gen-2/Gen-3 decryption is out of scope for this parser. "
            "Encrypted boundary, trailer, exact mode, key width, and "
            "checksum are unresolved."
        )

    # Gen-1 inline fallback: try XOR(0x78) -> gunzip and accept only if
    # the gzip layer parses cleanly. ``soc_tag`` accepted for symmetry
    # but currently unused in the heuristic.
    _ = soc_tag
    if not payload_bytes:
        return None
    try:
        candidate = decrypt_gen1(payload_bytes)
    except (OSError, EOFError, ValueError):
        return None
    return candidate


# ----- Top-level extraction --------------------------------------------------

def _read_outer(file_path: Path) -> bytes:
    """Read enough of the file to cover the largest plaintext outer
    header we ever expect (Gen-2/Gen-3 use 0x1A9C bytes + entry table)."""
    with open(file_path, "rb") as fh:
        return fh.read(GEN2_OUTER_HEADER_SIZE)


def _detect_gen1_platform(tar_bytes: bytes) -> str:
    """Best-effort: read ``package_type`` from a decompressed Gen-1 tar.

    BIBLE §2.3 documents this top-level text file. Returns the raw
    contents (whitespace-stripped) or an empty string if absent.
    """
    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes))
    except tarfile.TarError:
        return ""
    try:
        member = tf.getmember("package_type")
    except KeyError:
        return ""
    f = tf.extractfile(member)
    if f is None:
        return ""
    return f.read().decode("ascii", errors="replace").strip()


def extract_payloads(
    file_path: Union[str, os.PathLike],
    output_dir: Union[str, os.PathLike],
) -> list[ExtractedSoc]:
    """Extract every payload from a WhatsMiner container.

    For Gen-1: writes the decompressed tar bytes to
    ``<output_dir>/gen1_<basename>.tar`` and returns one
    ``ExtractedSoc`` describing it. The caller can then untar at will.

    For Gen-2 fat: writes each of the 3 SoC sub-images (encrypted
    ciphertext as it sits in the container, with the 184-byte inner
    header stripped) to ``<output_dir>/<soc_tag>.bin`` and returns 3
    ``ExtractedSoc`` records.

    For Gen-3 single-SoC: writes 4 partition payloads (kernel-A,
    rootfs-A, kernel-B, rootfs-B) named
    ``<output_dir>/<idx>_<variant>_<soc_tag>.bin`` where ``variant``
    reflects the inner-header byte (``kernel`` or ``rootfs``).

    Read-only on the input ``file_path``. The output directory is
    created if missing. Existing files in the output dir are
    overwritten without warning — callers that need atomicity should
    pass a fresh scratch dir.
    """
    file_path = Path(file_path)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    head = _read_outer(file_path)
    gen = identify(head)

    if gen == Generation.GEN1:
        return _extract_gen1(file_path, output_dir)
    if gen == Generation.GEN2_FAT:
        outer = _parse_gen2_outer(head, expect_count=3)
        return _extract_gen2_or_gen3(file_path, output_dir, outer.entries, gen)
    if gen == Generation.GEN3_SINGLE_SOC:
        outer = _parse_gen3_outer(head, expect_count=4)
        return _extract_gen2_or_gen3(file_path, output_dir, outer.entries, gen)
    raise UnknownContainerError(
        f"{file_path}: first bytes {head[:4].hex()} don't match any known "
        "WhatsMiner container generation"
    )


def _extract_gen1(file_path: Path, output_dir: Path) -> list[ExtractedSoc]:
    raw = file_path.read_bytes()
    header = _parse_gen1_header(raw[:GEN1_HEADER_SIZE])
    plaintext_tar = decrypt_gen1(raw[GEN1_HEADER_SIZE:])
    out = output_dir / f"gen1_{file_path.stem}.tar"
    out.write_bytes(plaintext_tar)
    platform = _detect_gen1_platform(plaintext_tar) or "unknown"
    return [
        ExtractedSoc(
            soc_tag=platform,
            family_code="",          # not present in Gen-1
            file_offset=GEN1_HEADER_SIZE,
            payload_size=len(plaintext_tar),
            output_path=out,
            inner_header=None,
            encrypted=False,
            build_unix=header.build_unix,
        )
    ]


def _extract_gen2_or_gen3(
    file_path: Path,
    output_dir: Path,
    entries: Sequence[Gen2Entry],
    gen: Generation,
) -> list[ExtractedSoc]:
    """Stream each entry's sub-image to disk and parse its inner header.

    We never load the whole ~43 MB Gen-3 file into RAM — we ``seek`` /
    ``read`` per entry. Outputs are written as the **encrypted**
    payload bytes (i.e. with the 184-byte inner header stripped) so
    callers can later run them through a working decryption oracle
    without re-parsing.
    """
    results: list[ExtractedSoc] = []
    file_size = file_path.stat().st_size
    with open(file_path, "rb") as fh:
        for idx, entry in enumerate(entries):
            if entry.subimage_size < INNER_HEADER_SIZE:
                raise TruncatedContainerError(
                    f"entry[{idx}] {entry.soc_tag}: subimage_size="
                    f"{entry.subimage_size} smaller than inner header "
                    f"({INNER_HEADER_SIZE})"
                )
            if entry.file_offset + entry.subimage_size > file_size:
                raise TruncatedContainerError(
                    f"entry[{idx}] {entry.soc_tag}: range "
                    f"0x{entry.file_offset:x}..0x"
                    f"{entry.file_offset + entry.subimage_size:x} "
                    f"exceeds file size 0x{file_size:x}"
                )
            fh.seek(entry.file_offset)
            inner_buf = fh.read(INNER_HEADER_SIZE)
            inner = parse_inner_header(inner_buf)
            payload_size = entry.subimage_size - INNER_HEADER_SIZE
            payload = fh.read(payload_size)
            if len(payload) != payload_size:
                raise TruncatedContainerError(
                    f"entry[{idx}] {entry.soc_tag}: short read "
                    f"({len(payload)} of {payload_size})"
                )

            if gen == Generation.GEN3_SINGLE_SOC:
                variant_name = {
                    INNER_VARIANT_KERNEL: "kernel",
                    INNER_VARIANT_ROOTFS: "rootfs",
                }.get(inner.variant, f"variant{inner.variant:02x}")
                out_name = f"{idx}_{variant_name}_{entry.soc_tag}.bin"
            else:
                out_name = f"{entry.soc_tag}.bin"

            out_path = output_dir / out_name
            out_path.write_bytes(payload)
            results.append(
                ExtractedSoc(
                    soc_tag=entry.soc_tag,
                    family_code=entry.family_code,
                    file_offset=entry.file_offset,
                    payload_size=payload_size,
                    output_path=out_path,
                    inner_header=inner,
                    # We never decrypted — even if a future caller hands
                    # us a key, the on-disk file is ciphertext.
                    encrypted=True,
                    build_unix=inner.build_unix,
                )
            )
    return results


# ----- Misc helpers --------------------------------------------------------

def asdict(obj) -> dict:
    """Convert any of this module's dataclasses to a plain dict.

    Inner ``bytes`` fields are hex-encoded so the result is JSON-safe.
    Designed for use by future ``dcent eeprom``-style structured-output
    CLI envelopes. Stable across Python versions.
    """
    if dataclasses.is_dataclass(obj):
        out: dict = {}
        for f in dataclasses.fields(obj):
            out[f.name] = asdict(getattr(obj, f.name))
        return out
    if isinstance(obj, (list, tuple)):
        return [asdict(x) for x in obj]
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, enum.Enum):
        return obj.value
    return obj


__all__ = [
    "Generation",
    "Gen1Header",
    "Gen2Entry",
    "Gen2OuterHeader",
    "Gen3OuterHeader",
    "Gen3MixedEntry",
    "Gen3FatMixedHeader",
    "InnerHeader",
    "ExtractedSoc",
    "ParsedHeader",
    "InnerTailCheck",
    "Gen3OuterSlot",
    "ContainerError",
    "UnknownContainerError",
    "TruncatedContainerError",
    "EncryptedPayloadError",
    "MAGIC_GEN1",
    "MAGIC_GEN2",
    "INNER_MAGIC1",
    "INNER_MAGIC2",
    "GEN1_HEADER_SIZE",
    "GEN1_XOR_KEY",
    "GEN2_OUTER_HEADER_SIZE",
    "ENTRY_STRIDE",
    "ENTRY_TABLE_OFFSET",
    "INNER_HEADER_SIZE",
    "INNER_TAIL_OFFSET",
    "INNER_TAIL_WHOLE_CRC_RESIDUE",
    "INNER_VARIANT_KERNEL",
    "INNER_VARIANT_ROOTFS",
    "MODEL_CODE_M60S",
    "GEN3_SLOT_STRUCT_VERSION_WORD",
    "GEN3_SLOT_MODEL_CODE_ASCII",
    "GEN2_ECB_FIRST16_IOC_HEX",
    "identify",
    "identify_path",
    "parse_header",
    "parse_inner_header",
    "parse_gen3_fat_mixed",
    "compute_inner_tail",
    "whole_inner_header_crc32",
    "verify_inner_tail",
    "verify_inner_payload_md5",
    "verify_subimage_geometry",
    "parse_gen3_outer_slots",
    "decrypt_gen1",
    "decrypt_gen2_socpayload",
    "decrypt_gen2_fixed_key",
    "extract_payloads",
    "asdict",
]
