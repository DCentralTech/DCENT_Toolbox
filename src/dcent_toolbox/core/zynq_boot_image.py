# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Bounded immutable-byte verifier for a held-proven Zynq Bootgen subset.

The parser verifies the Zynq-7000 boot header, image-header table, linked
image headers, partition-header table, and exact partition extents.  It
supports the unencrypted Bootgen forms represented by the held corpus,
including the legacy image-header partition-count encoding and optional
RSA-2048 authentication-certificate extents.

Authentication-certificate presence is structural evidence only.  This
module admits no key and performs no signature verification.  It accepts one
immutable byte snapshot and provides no path, extraction, device, boot,
install, recovery, materialization, or writer operation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import struct
from typing import Any, Optional


ZYNQ_WIDTH_DETECTION_WORD = 0xAA995566
ZYNQ_IDENTIFICATION_WORD = 0x584C4E58
ZYNQ_BOOT_HEADER_VERSION = 0x01010000
ZYNQ_IMAGE_HEADER_TABLE_VERSION = 0x01020000
ZYNQ_BOOT_HEADER_BYTES = 0xA0
ZYNQ_IMAGE_HEADER_TABLE_BYTES = 0x40
ZYNQ_PARTITION_HEADER_BYTES = 0x40
ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES = 0x6C0
ZYNQ_MAX_PARTITIONS = 14

_DUMMY_BOOT_VECTOR = 0xEAFFFFFE
_PARTITION_ATTRIBUTE_KNOWN_MASK = 0x0003F0FF
_DESTINATION_NAMES = {1: "processing-system", 2: "programmable-logic"}


class ZynqBootImageError(ValueError):
    """The supplied bytes violate the bounded Zynq Bootgen contract."""


@dataclass(frozen=True)
class ZynqBootImageLimits:
    """Resource limits applied before walking untrusted offset tables."""

    max_total_bytes: int = 64 * 1024 * 1024
    max_images: int = ZYNQ_MAX_PARTITIONS
    max_partitions: int = ZYNQ_MAX_PARTITIONS
    max_image_header_bytes: int = 1024
    max_image_name_bytes: int = 256


@dataclass(frozen=True)
class ZynqBootHeaderEvidence:
    """Verified Zynq boot-header fields and immutable identities."""

    size_bytes: int
    sha256: str
    header_version_hex: str
    source_offset: int
    fsbl_length_bytes: int
    fsbl_total_length_bytes: int
    fsbl_load_address_hex: str
    fsbl_execution_address_hex: str
    qspi_config_word_hex: str
    image_header_table_offset: int
    partition_header_table_offset: int
    header_checksum_hex: str
    header_checksum_verified: bool
    user_defined_area_sha256: str
    encryption_key_source: str


@dataclass(frozen=True)
class ZynqImageHeaderTableEvidence:
    """Verified top-level image-header table observations."""

    offset: int
    version_hex: str
    partition_count: int
    first_partition_header_offset: int
    first_image_header_offset: int
    header_auth_certificate_offset: Optional[int]
    header_auth_certificate_size: int
    header_auth_certificate_sha256: Optional[str]
    header_authentication_status: str
    reserved_words_verified: bool


@dataclass(frozen=True)
class ZynqImageHeaderEvidence:
    """One linked image header without semantic payload authority."""

    index: int
    offset: int
    next_image_header_offset: Optional[int]
    partition_header_offset: int
    partition_count: int
    partition_count_encoding: str
    declared_image_name_length: Optional[int]
    observed_name: str


@dataclass(frozen=True)
class ZynqPartitionEvidence:
    """One checksum-verified partition header and exact byte extent."""

    index: int
    image_index: int
    observed_image_name: str
    header_offset: int
    data_offset: int
    encrypted_length_bytes: int
    unencrypted_length_bytes: int
    total_length_bytes: int
    load_address_hex: str
    execution_address_hex: str
    attributes_hex: str
    destination_id: int
    destination_name: str
    owner_id: int
    data_section_count: int
    header_checksum_hex: str
    header_checksum_verified: bool
    payload_sha256: str
    total_region_sha256: str
    authentication_certificate_offset: Optional[int]
    authentication_certificate_size: int
    authentication_certificate_sha256: Optional[str]
    authentication_status: str
    signature_cryptographically_verified: bool
    trust_anchor_admitted: bool


@dataclass(frozen=True)
class ZynqBootImageEvidence:
    """Deterministic, non-authorizing evidence for one immutable BOOT.bin."""

    format: str
    image_size: int
    image_sha256: str
    boot_header: ZynqBootHeaderEvidence
    image_header_table: ZynqImageHeaderTableEvidence
    images: tuple[ZynqImageHeaderEvidence, ...]
    partitions: tuple[ZynqPartitionEvidence, ...]
    image_count: int
    partition_count: int
    partition_header_checksum_verified_count: int
    authentication_certificate_present_count: int
    signature_cryptographically_verified_count: int
    authenticated: bool
    trust_anchor_admitted: bool
    verification_status: str
    boot_authority: bool = False
    device_io: bool = False
    extraction_authority: bool = False
    install_authority: bool = False
    materialization_authority: bool = False
    network_io: bool = False
    payload_substitution_authority: bool = False
    recovery_authority: bool = False
    runtime_authority: bool = False
    write_authority: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Return a stable JSON-compatible representation."""

        return asdict(self)


@dataclass(frozen=True)
class _ImageHeader:
    evidence: ZynqImageHeaderEvidence
    partition_header_offset: int
    partition_count: int


def _is_positive_integer(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _validate_limits(limits: object) -> ZynqBootImageLimits:
    if not isinstance(limits, ZynqBootImageLimits):
        raise ZynqBootImageError("Zynq limits must use ZynqBootImageLimits")
    values = (
        limits.max_total_bytes,
        limits.max_images,
        limits.max_partitions,
        limits.max_image_header_bytes,
        limits.max_image_name_bytes,
    )
    if not all(_is_positive_integer(value) for value in values):
        raise ZynqBootImageError("Zynq resource limits must be positive integers")
    if limits.max_images > ZYNQ_MAX_PARTITIONS:
        raise ZynqBootImageError("Zynq image-count limit exceeds the format maximum")
    if limits.max_partitions > ZYNQ_MAX_PARTITIONS:
        raise ZynqBootImageError("Zynq partition-count limit exceeds the format maximum")
    return limits


def _words(data: bytes, offset: int, count: int, label: str) -> tuple[int, ...]:
    size = count * 4
    if offset < 0 or offset > len(data) - size:
        raise ZynqBootImageError(f"{label} is outside the immutable snapshot")
    return struct.unpack_from(f"<{count}I", data, offset)


def _word_offset(value: int, data_size: int, label: str) -> int:
    offset = value * 4
    if offset > data_size:
        raise ZynqBootImageError(f"{label} is outside the immutable snapshot")
    return offset


def _inverse_word_checksum(words: tuple[int, ...]) -> int:
    return (~sum(words)) & 0xFFFFFFFF


def _decode_image_name(
    raw: bytes,
    *,
    declared_length: Optional[int],
    limits: ZynqBootImageLimits,
) -> str:
    if len(raw) % 4:
        raise ZynqBootImageError("Zynq image-header name region is not word-aligned")
    decoded = b"".join(raw[index : index + 4][::-1] for index in range(0, len(raw), 4))
    terminator = decoded.find(b"\x00")
    if terminator < 0:
        raise ZynqBootImageError("Zynq image name is not NUL-terminated")
    if terminator == 0:
        raise ZynqBootImageError("Zynq image name is empty")
    if terminator > limits.max_image_name_bytes:
        raise ZynqBootImageError("Zynq image name exceeds the bounded name policy")
    if declared_length is not None and declared_length != terminator:
        raise ZynqBootImageError("Zynq declared image-name length disagrees with its terminator")
    tail = decoded[terminator + 1 :]
    remaining = tail.lstrip(b"\x00")
    if remaining and any(value != 0xFF for value in remaining):
        raise ZynqBootImageError("Zynq image header has hidden bytes after its name")
    try:
        name = decoded[:terminator].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ZynqBootImageError("Zynq image name is not ASCII") from exc
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in name):
        raise ZynqBootImageError("Zynq image name contains a non-printable character")
    return name


def _parse_boot_header(data: bytes) -> tuple[ZynqBootHeaderEvidence, tuple[int, ...]]:
    words = _words(data, 0, ZYNQ_BOOT_HEADER_BYTES // 4, "Zynq boot header")
    if words[:8] != (_DUMMY_BOOT_VECTOR,) * 8:
        raise ZynqBootImageError("Zynq dummy boot-vector contract mismatch")
    if words[8] != ZYNQ_WIDTH_DETECTION_WORD:
        raise ZynqBootImageError("Zynq width-detection word mismatch")
    if words[9] != ZYNQ_IDENTIFICATION_WORD:
        raise ZynqBootImageError("Zynq identification word mismatch")
    if words[10] != 0:
        raise ZynqBootImageError("encrypted Zynq Bootgen images are unsupported")
    if words[11] != ZYNQ_BOOT_HEADER_VERSION:
        raise ZynqBootImageError("unsupported Zynq boot-header version")
    if words[12] == 0 or words[13] == 0 or words[16] < words[13]:
        raise ZynqBootImageError("Zynq FSBL extent is invalid")
    expected_checksum = _inverse_word_checksum(words[8:18])
    if words[18] != expected_checksum:
        raise ZynqBootImageError("Zynq boot-header checksum mismatch")
    if words[38] % 4 or words[39] % 4:
        raise ZynqBootImageError("Zynq header-table offset is not word-aligned")
    if words[38] < ZYNQ_BOOT_HEADER_BYTES or words[39] <= words[38]:
        raise ZynqBootImageError("Zynq header-table ordering is invalid")
    if words[12] > len(data) or words[12] + words[16] > len(data):
        raise ZynqBootImageError("Zynq FSBL extent is outside the immutable snapshot")

    header_bytes = data[:ZYNQ_BOOT_HEADER_BYTES]
    evidence = ZynqBootHeaderEvidence(
        size_bytes=ZYNQ_BOOT_HEADER_BYTES,
        sha256=hashlib.sha256(header_bytes).hexdigest(),
        header_version_hex=f"0x{words[11]:08x}",
        source_offset=words[12],
        fsbl_length_bytes=words[13],
        fsbl_total_length_bytes=words[16],
        fsbl_load_address_hex=f"0x{words[14]:08x}",
        fsbl_execution_address_hex=f"0x{words[15]:08x}",
        qspi_config_word_hex=f"0x{words[17]:08x}",
        image_header_table_offset=words[38],
        partition_header_table_offset=words[39],
        header_checksum_hex=f"0x{words[18]:08x}",
        header_checksum_verified=True,
        user_defined_area_sha256=hashlib.sha256(header_bytes[0x4C:0x98]).hexdigest(),
        encryption_key_source="none",
    )
    return evidence, words


def _parse_image_header_table(
    data: bytes,
    boot_words: tuple[int, ...],
    limits: ZynqBootImageLimits,
) -> tuple[ZynqImageHeaderTableEvidence, tuple[int, ...]]:
    offset = boot_words[38]
    words = _words(
        data,
        offset,
        ZYNQ_IMAGE_HEADER_TABLE_BYTES // 4,
        "Zynq image-header table",
    )
    if words[0] != ZYNQ_IMAGE_HEADER_TABLE_VERSION:
        raise ZynqBootImageError("unsupported Zynq image-header-table version")
    if not 1 <= words[1] <= limits.max_partitions:
        raise ZynqBootImageError("Zynq partition count is outside bounded policy")
    first_partition_offset = _word_offset(words[2], len(data), "first partition header")
    first_image_offset = _word_offset(words[3], len(data), "first image header")
    if first_partition_offset != boot_words[39]:
        raise ZynqBootImageError("Zynq partition-table pointers disagree")
    if not offset + ZYNQ_IMAGE_HEADER_TABLE_BYTES <= first_image_offset < first_partition_offset:
        raise ZynqBootImageError("Zynq image-header-table ordering is invalid")
    if words[5:] != (0xFFFFFFFF,) * 11:
        raise ZynqBootImageError("Zynq image-header-table reserved words drifted")

    header_auth_offset: Optional[int]
    header_auth_size: int
    header_auth_sha: Optional[str]
    if words[4]:
        header_auth_offset = _word_offset(words[4], len(data), "header auth certificate")
        header_auth_size = ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES
        if header_auth_offset + header_auth_size != boot_words[12]:
            raise ZynqBootImageError("Zynq header auth-certificate extent is incoherent")
        header_auth_sha = hashlib.sha256(
            data[header_auth_offset : header_auth_offset + header_auth_size]
        ).hexdigest()
        status = "present-not-cryptographically-verified-no-admitted-key"
    else:
        header_auth_offset = None
        header_auth_size = 0
        header_auth_sha = None
        status = "absent"

    return (
        ZynqImageHeaderTableEvidence(
            offset=offset,
            version_hex=f"0x{words[0]:08x}",
            partition_count=words[1],
            first_partition_header_offset=first_partition_offset,
            first_image_header_offset=first_image_offset,
            header_auth_certificate_offset=header_auth_offset,
            header_auth_certificate_size=header_auth_size,
            header_auth_certificate_sha256=header_auth_sha,
            header_authentication_status=status,
            reserved_words_verified=True,
        ),
        words,
    )


def _parse_image_headers(
    data: bytes,
    iht_words: tuple[int, ...],
    limits: ZynqBootImageLimits,
) -> tuple[_ImageHeader, ...]:
    first_partition_offset = iht_words[2] * 4
    current = iht_words[3] * 4
    visited: set[int] = set()
    parsed: list[_ImageHeader] = []
    partition_total = 0

    while current:
        if current in visited:
            raise ZynqBootImageError("Zynq image-header chain contains a cycle")
        if len(parsed) >= limits.max_images:
            raise ZynqBootImageError("Zynq image count exceeds bounded policy")
        if current % 4 or not iht_words[3] * 4 <= current < first_partition_offset:
            raise ZynqBootImageError("Zynq image-header pointer is outside its table")
        visited.add(current)
        fields = _words(data, current, 4, "Zynq image header")
        next_offset = _word_offset(fields[0], len(data), "next image header") if fields[0] else 0
        region_end = next_offset or first_partition_offset
        if region_end <= current or region_end - current > limits.max_image_header_bytes:
            raise ZynqBootImageError("Zynq image-header extent is outside bounded policy")
        if region_end > first_partition_offset or (next_offset and next_offset % 4):
            raise ZynqBootImageError("Zynq image-header chain crosses the partition table")
        if fields[2]:
            partition_count = fields[2]
            declared_name_length: Optional[int] = fields[3]
            count_encoding = "data-section-count"
        else:
            partition_count = fields[3]
            declared_name_length = None
            count_encoding = "legacy-name-length-field"
        if not 1 <= partition_count <= limits.max_partitions:
            raise ZynqBootImageError("Zynq image partition count is outside bounded policy")
        partition_header_offset = _word_offset(
            fields[1], len(data), "image partition-header pointer"
        )
        name = _decode_image_name(
            data[current + 16 : region_end],
            declared_length=declared_name_length,
            limits=limits,
        )
        evidence = ZynqImageHeaderEvidence(
            index=len(parsed),
            offset=current,
            next_image_header_offset=next_offset or None,
            partition_header_offset=partition_header_offset,
            partition_count=partition_count,
            partition_count_encoding=count_encoding,
            declared_image_name_length=declared_name_length,
            observed_name=name,
        )
        parsed.append(
            _ImageHeader(
                evidence=evidence,
                partition_header_offset=partition_header_offset,
                partition_count=partition_count,
            )
        )
        partition_total += partition_count
        if partition_total > iht_words[1]:
            raise ZynqBootImageError("Zynq image headers exceed the declared partition count")
        current = next_offset

    if not parsed:
        raise ZynqBootImageError("Zynq image-header chain is empty")
    if partition_total != iht_words[1]:
        raise ZynqBootImageError("Zynq image/partition counts disagree")
    return tuple(parsed)


def _parse_partitions(
    data: bytes,
    boot_words: tuple[int, ...],
    iht_words: tuple[int, ...],
    image_headers: tuple[_ImageHeader, ...],
) -> tuple[tuple[ZynqPartitionEvidence, ...], int]:
    expected_header_offset = iht_words[2] * 4
    minimum_data_offset = boot_words[12]
    parsed: list[ZynqPartitionEvidence] = []

    for image in image_headers:
        if image.partition_header_offset != expected_header_offset:
            raise ZynqBootImageError("Zynq partition headers are not one coherent table")
        for _ in range(image.partition_count):
            words = _words(
                data,
                expected_header_offset,
                ZYNQ_PARTITION_HEADER_BYTES // 4,
                "Zynq partition header",
            )
            if words[15] != _inverse_word_checksum(words[:15]):
                raise ZynqBootImageError("Zynq partition-header checksum mismatch")
            if words[11:15] != (0, 0, 0, 0):
                raise ZynqBootImageError("Zynq partition-header reserved words drifted")
            encrypted_length = words[0] * 4
            unencrypted_length = words[1] * 4
            total_length = words[2] * 4
            data_offset = _word_offset(words[5], len(data), "Zynq partition data")
            if not encrypted_length or encrypted_length != unencrypted_length:
                raise ZynqBootImageError("encrypted Zynq partition layouts are unsupported")
            if total_length < encrypted_length:
                raise ZynqBootImageError("Zynq partition length ordering is invalid")
            if data_offset < minimum_data_offset:
                raise ZynqBootImageError("Zynq partition data extents overlap or regress")
            if any(value != 0xFF for value in data[minimum_data_offset:data_offset]):
                raise ZynqBootImageError("Zynq inter-partition padding is not canonical 0xff fill")
            if data_offset > len(data) - total_length:
                raise ZynqBootImageError("Zynq partition extent is outside the immutable snapshot")
            attributes = words[6]
            if attributes & ~_PARTITION_ATTRIBUTE_KNOWN_MASK:
                raise ZynqBootImageError("Zynq partition uses unknown attribute bits")
            destination = (attributes >> 4) & 0xF
            if destination not in _DESTINATION_NAMES:
                raise ZynqBootImageError("Zynq partition destination is unsupported")
            checksum_type = (attributes >> 12) & 0x7
            if checksum_type or words[8]:
                raise ZynqBootImageError("Zynq partition payload checksums are unsupported")
            owner = (attributes >> 16) & 0x3
            if owner == 3:
                raise ZynqBootImageError("Zynq partition owner value is reserved")
            if words[7] != 1:
                raise ZynqBootImageError("Zynq multi-section partition headers are unsupported")
            if words[9] * 4 != image.evidence.offset:
                raise ZynqBootImageError("Zynq partition/image-header back-reference mismatch")

            auth_present = bool((attributes >> 15) & 1)
            auth_offset: Optional[int]
            auth_size: int
            auth_sha: Optional[str]
            if auth_present:
                auth_offset = _word_offset(words[10], len(data), "partition auth certificate")
                auth_size = ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES
                payload_end = data_offset + encrypted_length
                if auth_offset < payload_end:
                    raise ZynqBootImageError("Zynq partition auth certificate overlaps payload")
                if any(value != 0xFF for value in data[payload_end:auth_offset]):
                    raise ZynqBootImageError(
                        "Zynq payload-to-auth-certificate padding is not canonical 0xff fill"
                    )
                if auth_offset + auth_size != data_offset + total_length:
                    raise ZynqBootImageError("Zynq partition auth-certificate extent is incoherent")
                auth_sha = hashlib.sha256(data[auth_offset : auth_offset + auth_size]).hexdigest()
                auth_status = "present-not-cryptographically-verified-no-admitted-key"
            else:
                if words[10] or total_length != encrypted_length:
                    raise ZynqBootImageError("unsigned Zynq partition has an unexplained extent")
                auth_offset = None
                auth_size = 0
                auth_sha = None
                auth_status = "absent"

            payload = data[data_offset : data_offset + encrypted_length]
            region = data[data_offset : data_offset + total_length]
            parsed.append(
                ZynqPartitionEvidence(
                    index=len(parsed),
                    image_index=image.evidence.index,
                    observed_image_name=image.evidence.observed_name,
                    header_offset=expected_header_offset,
                    data_offset=data_offset,
                    encrypted_length_bytes=encrypted_length,
                    unencrypted_length_bytes=unencrypted_length,
                    total_length_bytes=total_length,
                    load_address_hex=f"0x{words[3]:08x}",
                    execution_address_hex=f"0x{words[4]:08x}",
                    attributes_hex=f"0x{attributes:08x}",
                    destination_id=destination,
                    destination_name=_DESTINATION_NAMES[destination],
                    owner_id=owner,
                    data_section_count=words[7],
                    header_checksum_hex=f"0x{words[15]:08x}",
                    header_checksum_verified=True,
                    payload_sha256=hashlib.sha256(payload).hexdigest(),
                    total_region_sha256=hashlib.sha256(region).hexdigest(),
                    authentication_certificate_offset=auth_offset,
                    authentication_certificate_size=auth_size,
                    authentication_certificate_sha256=auth_sha,
                    authentication_status=auth_status,
                    signature_cryptographically_verified=False,
                    trust_anchor_admitted=False,
                )
            )
            expected_header_offset += ZYNQ_PARTITION_HEADER_BYTES
            minimum_data_offset = data_offset + total_length

    terminator = _words(
        data,
        expected_header_offset,
        ZYNQ_PARTITION_HEADER_BYTES // 4,
        "Zynq null partition-header terminator",
    )
    if terminator != (0,) * 15 + (0xFFFFFFFF,):
        raise ZynqBootImageError("Zynq null partition-header terminator mismatch")
    return tuple(parsed), expected_header_offset + ZYNQ_PARTITION_HEADER_BYTES


def _validate_cross_table_contract(
    data: bytes,
    boot_words: tuple[int, ...],
    image_header_table: ZynqImageHeaderTableEvidence,
    partitions: tuple[ZynqPartitionEvidence, ...],
    table_end: int,
) -> None:
    first = partitions[0]
    if first.data_offset != boot_words[12]:
        raise ZynqBootImageError("Zynq FSBL source offset disagrees with its partition")
    if first.unencrypted_length_bytes != boot_words[13]:
        raise ZynqBootImageError("Zynq FSBL length disagrees with its partition")
    if first.encrypted_length_bytes != boot_words[16]:
        raise ZynqBootImageError("Zynq total FSBL length disagrees with its partition")
    if first.load_address_hex != f"0x{boot_words[14]:08x}":
        raise ZynqBootImageError("Zynq FSBL load address disagrees with its partition")
    if first.execution_address_hex != f"0x{boot_words[15]:08x}":
        raise ZynqBootImageError("Zynq FSBL execution address disagrees with its partition")
    if first.destination_id != 1:
        raise ZynqBootImageError("Zynq first partition is not a processing-system FSBL")

    auth_states = {item.authentication_certificate_offset is not None for item in partitions}
    header_auth_present = image_header_table.header_auth_certificate_offset is not None
    if auth_states != {header_auth_present}:
        raise ZynqBootImageError("Zynq header/partition authentication declarations disagree")

    padding_end = image_header_table.header_auth_certificate_offset or boot_words[12]
    if table_end > padding_end or any(value != 0xFF for value in data[table_end:padding_end]):
        raise ZynqBootImageError("Zynq table padding is not canonical 0xff fill")
    final_end = partitions[-1].data_offset + partitions[-1].total_length_bytes
    if final_end != len(data):
        raise ZynqBootImageError("Zynq final partition extent does not equal image size")


def analyze_zynq_boot_image(
    data: bytes,
    *,
    limits: ZynqBootImageLimits = ZynqBootImageLimits(),
) -> ZynqBootImageEvidence:
    """Verify one immutable unencrypted Zynq-7000 Bootgen byte snapshot."""

    if type(data) is not bytes:
        raise ZynqBootImageError("Zynq BOOT.bin must be supplied as immutable bytes")
    checked_limits = _validate_limits(limits)
    if len(data) < ZYNQ_BOOT_HEADER_BYTES:
        raise ZynqBootImageError("Zynq BOOT.bin is truncated")
    if len(data) > checked_limits.max_total_bytes:
        raise ZynqBootImageError("Zynq BOOT.bin exceeds the bounded total-size policy")

    try:
        boot_header, boot_words = _parse_boot_header(data)
        image_header_table, iht_words = _parse_image_header_table(data, boot_words, checked_limits)
        private_images = _parse_image_headers(data, iht_words, checked_limits)
        partitions, table_end = _parse_partitions(
            data,
            boot_words,
            iht_words,
            private_images,
        )
        _validate_cross_table_contract(
            data,
            boot_words,
            image_header_table,
            partitions,
            table_end,
        )
    except ZynqBootImageError:
        raise
    except (OverflowError, struct.error, UnicodeError, ValueError) as exc:
        raise ZynqBootImageError(f"invalid Zynq Bootgen structure: {exc}") from exc

    certificate_count = sum(
        partition.authentication_certificate_offset is not None for partition in partitions
    )
    if image_header_table.header_auth_certificate_offset is not None:
        certificate_count += 1
    return ZynqBootImageEvidence(
        format="xilinx-zynq-7000-bootgen",
        image_size=len(data),
        image_sha256=hashlib.sha256(data).hexdigest(),
        boot_header=boot_header,
        image_header_table=image_header_table,
        images=tuple(item.evidence for item in private_images),
        partitions=partitions,
        image_count=len(private_images),
        partition_count=len(partitions),
        partition_header_checksum_verified_count=len(partitions),
        authentication_certificate_present_count=certificate_count,
        signature_cryptographically_verified_count=0,
        authenticated=False,
        trust_anchor_admitted=False,
        verification_status=(
            "boot-header-checksum-image-links-partition-header-checksums-and-"
            "exact-extents-verified-payloads-identity-hashed-certificates-"
            "if-present-not-cryptographically-verified"
        ),
    )


__all__ = [
    "ZYNQ_BOOT_HEADER_BYTES",
    "ZYNQ_BOOT_HEADER_VERSION",
    "ZYNQ_IDENTIFICATION_WORD",
    "ZYNQ_IMAGE_HEADER_TABLE_BYTES",
    "ZYNQ_IMAGE_HEADER_TABLE_VERSION",
    "ZYNQ_MAX_PARTITIONS",
    "ZYNQ_PARTITION_HEADER_BYTES",
    "ZYNQ_RSA2048_AUTH_CERTIFICATE_BYTES",
    "ZYNQ_WIDTH_DETECTION_WORD",
    "ZynqBootHeaderEvidence",
    "ZynqBootImageError",
    "ZynqBootImageEvidence",
    "ZynqBootImageLimits",
    "ZynqImageHeaderEvidence",
    "ZynqImageHeaderTableEvidence",
    "ZynqPartitionEvidence",
    "analyze_zynq_boot_image",
]
