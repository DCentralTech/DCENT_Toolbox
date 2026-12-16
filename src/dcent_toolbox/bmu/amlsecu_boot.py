# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""AMLSECU! boot-image header parser (metadata only, no decryption).

Parses the Amlogic secure-boot ``AMLSECU!`` record table that Bitmain's
aml-generation (and VNish AML kits) embed at offset ``0x400`` of the
encrypted ``datafile`` boot image inside stock ``.bmu`` merge containers
and SD-burn-kit ``PARTITION_boot`` images.

Format provenance (RE lane 2026-10-12, clean-room, evidence-cited in
research/security/2026-10-12-amlsecu-format-and-key-ladder.md;
identical layout previously pinned for the S19k kit in
research/s19k/S19K_PRO_STOCK_BMU_AND_AML_BOOT_RE_20260823.md
section 6.2):

=====================================  =========  ========================
image offset                           size       field
=====================================  =========  ========================
0x000                                   8          ``ANDROID!`` / ``MNUDAID!``
0x008                                   ...        Android boot v0 header
0x400                                   8          ``AMLSECU!``
0x408                                   u32        version (0x905 observed)
0x40c                                   u32        record count (3 observed)
0x410                                   16         ASCII build timestamp
0x420                                   3*0x60     records (see below)
0x540..0x600                            --         zero padding
0x600                                   0x200      RSA header signature
0x800..                                  --        regions (records chain)
=====================================  =========  ========================

Each 0x60-byte record (absolute image offsets for record ``i`` start at
``0x420 + i*0x60``):

======  =====  =====================================================
offset  size   field
======  =====  =====================================================
+0x00   u32    src offset (absolute; regions chain: first is 0x800)
+0x04   u32    rawLength (declared decoded output length)
+0x08   u32    sigLength (legacy region_size field)
+0x0c   u32    granularity (0x800 = 2048 observed)
+0x10   u32    totalLength (legacy region_size_repeat field)
+0x14   12     szPad (zero in held images)
+0x20   32     szSHA2IMG (zero in held images)
+0x40   32     key digest (SHA-256 of the on-device key structure)
======  =====  =====================================================

The word names also appear in the published Amlogic U-Boot packed layout
(``common/cmd_imgread.c`` at revision
``31fc67387a6d78371f0e8e20fe9cba76ad6357b2``). The independent public BMU
parser at revision ``31a46341a06045ee84e9242b01a9863fe65442be`` uses
``RawLength`` when saving decoded output. The compatibility attribute
``data_length`` therefore does not establish an encrypted byte extent.
``sigLength`` and ``totalLength`` happen to agree in the held export dialect;
that equality remains an export check, not a universal format identity.
The source also declares ``szPad[12]`` at +0x14 and ``szSHA2IMG[32]`` at
+0x20. Both were observed zero in held images; this parser currently skips
those bytes and does not require them to be zero. That handling is unchanged.

Semantics recovered from the BL31 dispatch (secureboot module v0.4,
``plat/amlogic/board/axg/secureboot/secureboot.c``): each region's first
``0x200`` bytes are an RSA-wrapped ``AMLC`` header carrying the per-region
AES key material; the key digest selects the platform RSA key structure by
SHA-256 match. This module surfaces all of that as metadata and never
attempts any decryption.

The key digest observed in EVERY held record 2021-2026 across Bitmain and
VNish images is :data:`FLEET_KEY_DIGEST_SHA256` — a fleet-global platform
key selector, not a per-device value.

Note: :mod:`dcent_toolbox.bmu.decrypt_s21` implements a different
(offset-zero, RSA-OAEP-at-0x10) grammar that predates this verification and
does not match any held image; this module is the verified parser for the
real container.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional

AMLSECU_MAGIC: bytes = b"AMLSECU!"
"""8-byte ASCII magic at image offset 0x400."""

AMLSECU_BLOCK_OFFSET: int = 0x400
"""Image offset of the AMLSECU! block (inside the header page)."""

AMLSECU_VERSION_OBSERVED: int = 0x905
"""Container version observed on every held image (2021-2026)."""

AMLSECU_RECORD_SIZE: int = 0x60
"""Size of one component record."""

AMLSECU_RECORDS_OFFSET_REL: int = 0x20
"""Offset of the record table relative to the AMLSECU! magic."""

AMLSECU_MAX_RECORDS: int = 16
"""Sanity bound on the record count field."""

AMLSECU_HEADER_SIGNATURE_OFFSET: int = 0x600
"""Image offset of the 0x200-byte RSA signature over image[0..0x600]."""

AMLSECU_HEADER_SIGNATURE_SIZE: int = 0x200

AMLSECU_REGION_GRANULARITY_OBSERVED: int = 0x800
"""Record granularity field (2048 = Android page size) observed throughout."""

KNOWN_BOOT_MAGICS: tuple = (b"ANDROID!", b"MNUDAID!")
"""Boot-image magics observed to carry the AMLSECU block at 0x400."""

FLEET_KEY_DIGEST_SHA256: str = (
    "5dc75d64bec75d4feb52c46d9bcc374cdb2f627fc6574b064d03f35032f925e8"
)
"""SHA-256 of the platform RSA key structure the BL31 dispatcher selects.

Observed as the key digest of every held AMLSECU record 2021-2026 across
Bitmain stock images (S19k Pro, S21Imm, S21++, S21 Pro, S21 Pro+) and
VNish AML SD kits — a fleet-global selector. See the module docstring for
the corpus pin list.
"""

FLEET_DIGEST_PREFIX_ENC_FILES: tuple = ("dtb_meson1_ENC",)
"""Standalone kit files that prefix their ciphertext with the same 32-byte
key digest (verified: s21 SD kit ``dtb_meson1_ENC``)."""


class AmlsecuBootParseError(ValueError):
    """Raised when an AMLSECU boot image is malformed or truncated."""


@dataclass(frozen=True)
class AmlsecuBootRecord:
    """One wrapped-region record from the AMLSECU table."""

    index: int
    src_offset: int
    """Absolute image offset of the region (first region is 0x800)."""
    data_length: int
    """Legacy name for rawLength; not an established ciphertext length."""
    region_size: int
    """Legacy sigLength; held Android-region span, not verified plaintext size."""
    granularity: int
    """Record const field (0x800 observed)."""
    region_size_repeat: int
    """Legacy name for totalLength; equal to sigLength in held export dialect."""
    key_digest: str
    """32-byte key digest (hex) selecting the platform RSA key structure."""

    @property
    def source_words(self) -> Dict:
        """Exact little-endian word interpretation; no body transformation.

        Keep legacy attributes unchanged for existing callers. These names
        describe the source header, not authenticated/decrypted content.
        """
        return {
            "offset": self.src_offset,
            "rawLength": self.data_length,
            "sigLength": self.region_size,
            "alignment": self.granularity,
            "totalLength": self.region_size_repeat,
        }

    @property
    def region_end(self) -> int:
        return self.src_offset + self.region_size

    @property
    def uses_fleet_digest(self) -> bool:
        return self.key_digest == FLEET_KEY_DIGEST_SHA256


@dataclass(frozen=True)
class AmlsecuBootHeader:
    """Parsed AMLSECU boot-image metadata (pure parsing, no decryption)."""

    boot_magic: bytes
    """Image magic at offset 0 (ANDROID! or MNUDAID!)."""
    version: int
    record_count: int
    build_timestamp: str
    """16-digit ASCII build timestamp (e.g. ``2024080612234318``)."""
    records: tuple
    header_signature_sha256: Optional[str]
    """SHA-256 of the 0x200-byte RSA signature blob at 0x600, if present."""
    records_chain: bool = field(default=False)
    """True when record[i+1].src_offset == record[i].region_end for all i."""
    all_records_fleet_digest: bool = field(default=False)
    """True when every record selects the fleet-global platform key."""

    def to_dict(self) -> Dict:
        """Flat JSON-friendly description for CLI/JSON output."""
        return {
            "boot_magic": self.boot_magic.decode("ascii", "replace"),
            "amlsecu_version": f"0x{self.version:x}",
            "record_count": self.record_count,
            "build_timestamp": self.build_timestamp,
            "records": [
                {
                    "index": r.index,
                    "src_offset": f"0x{r.src_offset:x}",
                    "data_length": f"0x{r.data_length:x}",
                    "region_size": f"0x{r.region_size:x}",
                    "granularity": f"0x{r.granularity:x}",
                    "region_size_repeat": f"0x{r.region_size_repeat:x}",
                    "key_digest": r.key_digest,
                    "uses_fleet_digest": r.uses_fleet_digest,
                    "source_words": {key: f"0x{value:x}" for key, value in r.source_words.items()},
                }
                for r in self.records
            ],
            "records_chain": self.records_chain,
            "all_records_fleet_digest": self.all_records_fleet_digest,
            "header_signature_offset": f"0x{AMLSECU_HEADER_SIGNATURE_OFFSET:x}",
            "header_signature_size": AMLSECU_HEADER_SIGNATURE_SIZE,
            "header_signature_sha256": self.header_signature_sha256,
            "fleet_key_digest": FLEET_KEY_DIGEST_SHA256,
            "payload_encrypted": True,
        }


def parse_amlsecu_boot(blob) -> AmlsecuBootHeader:
    """Parse the AMLSECU! block of an aml-generation boot image.

    Args:
        blob: The full ``datafile`` / ``PARTITION_boot`` image bytes.

    Returns:
        :class:`AmlsecuBootHeader` with every header field surfaced as
        metadata. No region bytes are transformed or decrypted.

    Raises:
        AmlsecuBootParseError: on wrong/truncated magic, out-of-bounds
            record table, or regions that overrun the image.
    """
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise AmlsecuBootParseError(
            f"expected bytes-like, got {type(blob).__name__}"
        )
    blob = bytes(blob)
    if len(blob) < AMLSECU_HEADER_SIGNATURE_OFFSET + AMLSECU_HEADER_SIGNATURE_SIZE:
        raise AmlsecuBootParseError(
            f"image too small for AMLSECU header+signature "
            f"({len(blob)} < 0x800)"
        )

    boot_magic = blob[0:8]
    if boot_magic not in KNOWN_BOOT_MAGICS:
        raise AmlsecuBootParseError(
            f"boot magic {boot_magic!r} at offset 0 is not one of "
            f"{[m.decode() for m in KNOWN_BOOT_MAGICS]}"
        )

    if blob[AMLSECU_BLOCK_OFFSET : AMLSECU_BLOCK_OFFSET + 8] != AMLSECU_MAGIC:
        raise AmlsecuBootParseError(
            "AMLSECU! magic absent at image offset 0x400"
        )

    version, record_count = struct.unpack_from(
        "<II", blob, AMLSECU_BLOCK_OFFSET + 8
    )
    if not 1 <= record_count <= AMLSECU_MAX_RECORDS:
        raise AmlsecuBootParseError(
            f"record count {record_count} outside 1..{AMLSECU_MAX_RECORDS}"
        )

    ts_raw = blob[AMLSECU_BLOCK_OFFSET + 0x10 : AMLSECU_BLOCK_OFFSET + 0x20]
    try:
        build_timestamp = ts_raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise AmlsecuBootParseError(
            f"build timestamp is not ASCII: {ts_raw!r}"
        ) from exc

    records = []
    table_end = (
        AMLSECU_BLOCK_OFFSET
        + AMLSECU_RECORDS_OFFSET_REL
        + record_count * AMLSECU_RECORD_SIZE
    )
    if table_end > AMLSECU_HEADER_SIGNATURE_OFFSET:
        raise AmlsecuBootParseError(
            f"record table (ends 0x{table_end:x}) overruns the signature slot"
        )
    for i in range(record_count):
        ro = AMLSECU_BLOCK_OFFSET + AMLSECU_RECORDS_OFFSET_REL + i * AMLSECU_RECORD_SIZE
        (
            src_offset,
            data_length,
            region_size,
            granularity,
            region_size_repeat,
        ) = struct.unpack_from("<5I", blob, ro)
        key_digest = blob[ro + 0x40 : ro + 0x60].hex()
        if src_offset < AMLSECU_HEADER_SIGNATURE_OFFSET + AMLSECU_HEADER_SIGNATURE_SIZE:
            raise AmlsecuBootParseError(
                f"record {i} src 0x{src_offset:x} starts inside the header"
            )
        if region_size == 0:
            raise AmlsecuBootParseError(f"record {i} has zero region size")
        if data_length > region_size:
            raise AmlsecuBootParseError(
                f"record {i} data length 0x{data_length:x} exceeds region "
                f"size 0x{region_size:x}"
            )
        if src_offset + region_size > len(blob):
            raise AmlsecuBootParseError(
                f"record {i} region 0x{src_offset:x}+0x{region_size:x} "
                f"overruns image ({len(blob)} B)"
            )
        records.append(
            AmlsecuBootRecord(
                index=i,
                src_offset=src_offset,
                data_length=data_length,
                region_size=region_size,
                granularity=granularity,
                region_size_repeat=region_size_repeat,
                key_digest=key_digest,
            )
        )

    chain = all(
        records[i + 1].src_offset == records[i].region_end
        for i in range(len(records) - 1)
    )
    header_signature_sha256 = None
    sig = blob[
        AMLSECU_HEADER_SIGNATURE_OFFSET : AMLSECU_HEADER_SIGNATURE_OFFSET
        + AMLSECU_HEADER_SIGNATURE_SIZE
    ]
    if any(sig):
        header_signature_sha256 = hashlib.sha256(sig).hexdigest()

    return AmlsecuBootHeader(
        boot_magic=boot_magic,
        version=version,
        record_count=record_count,
        build_timestamp=build_timestamp,
        records=tuple(records),
        header_signature_sha256=header_signature_sha256,
        records_chain=chain,
        all_records_fleet_digest=all(
            r.uses_fleet_digest for r in records
        ),
    )


def inspect_amlsecu_boot_layout(blob) -> Dict:
    """Join literal Android segment ranges to the secure-boot records.

    A successful join describes byte ranges within this file, never storage
    partitions, controller identity, signature validity or boot permission.
    Keep the base parser's lenient observations; inconsistent joins are
    reported rather than hidden or promoted into extraction authority.
    """
    header = parse_amlsecu_boot(blob)
    blob = bytes(blob)
    result = header.to_dict()
    result["source"] = {"bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}

    def span(offset: int, size: int) -> Dict:
        return {
            "offset": offset, "bytes": size,
            "sha256": hashlib.sha256(blob[offset:offset + size]).hexdigest(),
        }

    kernel, kernel_addr, ramdisk, ramdisk_addr, second, second_addr, tags, page, word28, word2c = (
        struct.unpack_from("<10I", blob, 8)
    )
    # Only the held 2048-byte-header dialect is eligible for an exact split.
    # Other page values remain visible observations through the base parser.
    issues = []
    if page != 0x800:
        issues.append("Android page size differs from the held 0x800-byte header dialect")
    if len(header.records) != 3:
        issues.append("secure-boot table does not have kernel/ramdisk/second records")
    if not header.records_chain:
        issues.append("secure-boot records do not form a contiguous chain")
    if header.version != AMLSECU_VERSION_OBSERVED:
        issues.append("secure-boot version differs from the held 0x905 dialect")

    android = {
        "page_size": page,
        "kernel_load_address": kernel_addr,
        "ramdisk_load_address": ramdisk_addr,
        "second_load_address": second_addr,
        "tags_address": tags,
        "raw_word_0x28": word28,
        "raw_word_0x2c": word2c,
        "segments": [],
    }
    sane_page = 512 <= page <= 65_536 and page & (page - 1) == 0
    if not sane_page:
        issues.append("Android page size is not a bounded power of two")
    else:
        cursor = page
        for index, (name, size) in enumerate(zip(("kernel", "ramdisk", "second"), (kernel, ramdisk, second))):
            padded = (size + page - 1) // page * page
            entry = {"name": name, "offset": cursor, "declared_bytes": size, "padded_bytes": padded}
            if cursor + padded > len(blob):
                issues.append(f"Android {name} span exceeds the input")
            if index < len(header.records):
                record = header.records[index]
                joined = cursor == record.src_offset and size == record.region_size
                entry["record_span_matches"] = joined
                if not joined:
                    issues.append(f"Android {name} span differs from secure-boot record {index}")
            android["segments"].append(entry)
            cursor += padded

    for record in header.records:
        if record.region_size_repeat != record.region_size:
            issues.append(f"record {record.index} repeated region size differs")
        if record.granularity != 0x800:
            issues.append(f"record {record.index} granularity differs from the held 0x800 dialect")
    if header.records[0].src_offset != 0x800:
        issues.append("first record does not begin immediately after the held header")

    result["android_mapping"] = {**android, "complete": not issues, "issues": issues}
    result["header_span"] = span(0, 0x800)
    result["region_spans"] = [
        {
            "index": record.index,
            "region": span(record.src_offset, record.region_size),
            "declared_data_prefix": span(record.src_offset, record.data_length),
            "first_0x200_bytes": span(record.src_offset, min(0x200, record.region_size)),
        }
        for record in header.records
    ]
    last_end = max(record.region_end for record in header.records)
    result["trailer_span"] = span(last_end, len(blob) - last_end)
    result["span_qualifications"] = {
        "declared_data_prefix": (
            "Legacy source-file slice of rawLength bytes from region start; "
            "not decoded output and not an established ciphertext extent."
        ),
        "ciphertext_extent": "unknown without verified inner AMLC metadata",
        "decoded_body_available": False,
    }
    result["proof_scope"] = "literal source-file spans; no storage map or boot authentication"
    result["signature_verification"] = "not attempted"
    return result


def extract_amlsecu_boot_regions(blob, output_dir: Path) -> Dict:
    """Split a joined image into exact research spans in a new directory.

    The manifest orders header, whole wrapped regions and trailer, allowing
    independent byte-for-byte reconstruction of the source. No payload bytes
    are transformed and no output is a newly authorized boot image.
    """
    description = inspect_amlsecu_boot_layout(blob)
    if not description["android_mapping"]["complete"]:
        raise AmlsecuBootParseError(
            "cannot split inconsistent Android/AMLSECU layout: "
            + "; ".join(description["android_mapping"]["issues"])
        )
    blob = bytes(blob)
    spans = [("header.bin", description["header_span"])]
    spans.extend(
        (f"region-{item['index']:02d}.wrapped.bin", item["region"])
        for item in description["region_spans"]
    )
    spans.append(("trailer.bin", description["trailer_span"]))
    manifest = {
        "schema": "dcent.amlsecu_research_split.v1",
        "source": description["source"],
        "files": [{"name": name, **record} for name, record in spans],
        "reconstruct_in_order": [name for name, _ in spans],
        "payload_transform": "none; wrapped regions remain wrapped",
        "proof_scope": description["proof_scope"],
        "signature_verification": "not attempted",
    }
    destination = Path(output_dir)
    # A new directory prevents replacement of prior evidence or following a
    # pre-existing child link. Only fixed, first-party filenames are written.
    destination.mkdir(parents=True, exist_ok=False)
    for name, record in spans:
        data = blob[record["offset"]:record["offset"] + record["bytes"]]
        with (destination / name).open("xb") as output:
            output.write(data)
    with (destination / "manifest.json").open("x", encoding="utf-8") as output:
        json.dump(manifest, output, indent=2)
        output.write("\n")
    return manifest


def parse_digest_prefixed_enc(blob) -> Dict:
    """Describe a digest-prefixed standalone ENC file (kit side-format).

    Verified shape (s21 SD kit ``dtb_meson1_ENC``): the file begins with
    the 32-byte platform key digest — the same selector the AMLSECU
    records carry — followed by ciphertext. Pure metadata; no decryption.

    Raises:
        AmlsecuBootParseError: if the file is shorter than the digest.
    """
    if not isinstance(blob, (bytes, bytearray, memoryview)):
        raise AmlsecuBootParseError(
            f"expected bytes-like, got {type(blob).__name__}"
        )
    blob = bytes(blob)
    if len(blob) < 32:
        raise AmlsecuBootParseError(
            f"ENC file too small for digest prefix ({len(blob)} < 32)"
        )
    digest = blob[:32].hex()
    return {
        "key_digest": digest,
        "matches_fleet_digest": digest == FLEET_KEY_DIGEST_SHA256,
        "ciphertext_offset": 32,
        "ciphertext_length": len(blob) - 32,
        "payload_encrypted": True,
    }
