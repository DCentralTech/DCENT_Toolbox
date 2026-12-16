# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only
"""Bounded fwtool INFO/signature reader and explicit-candidate usign verifier.

This implements the ordinary OpenWrt fwimage.h/fwtool.c trailer and usign
main.c public wire formats. Verification signs the 64 ASCII lowercase hex
characters of SHA256(image before the outer signature chunk), without LF,
as used by the held Braiins 26.10 verify-update.sh. No embedded key is trusted
automatically. A valid signature against a supplied key is not, by itself,
publisher identity, rollback policy, install admission or hardware authority.

Only immutable bytes are consumed. No file/network/device I/O, extraction,
script execution, writer, signer or installer is provided.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import struct
from dataclasses import dataclass
from typing import Any, Dict, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FWIMAGE_MAGIC = 0x46577830
TRAILER_BYTES = 16
INFO_HEADER_BYTES = 8


class FwtoolFormatError(ValueError):
    """The snapshot is outside the bounded INFO/outer-signature dialect."""


class FwtoolSignatureError(ValueError):
    """The signature does not verify against the explicit candidate key."""


@dataclass(frozen=True)
class FwtoolLimits:
    max_image_bytes: int = 128 * 1024 * 1024
    max_metadata_bytes: int = 30 * 1024
    max_signature_bytes: int = 1024
    max_json_depth: int = 32
    max_json_nodes: int = 4096


DEFAULT_LIMITS = FwtoolLimits()


@dataclass(frozen=True)
class FwtoolImage:
    payload: bytes
    metadata_json: bytes
    signature_text: bytes
    signature: bytes
    key_id_hex: str
    image_sha256: str
    signed_prefix_sha256: str
    signed_prefix_bytes: int
    metadata_chunk_bytes: int
    signature_chunk_bytes: int

    @property
    def metadata(self) -> Dict[str, Any]:
        """A fresh copy; modifying it cannot alter the checked signed bytes."""
        return json.loads(self.metadata_json)


@dataclass(frozen=True)
class VerifiedFwtoolImage:
    image: FwtoolImage
    candidate_key_file_sha256: str
    candidate_public_key_sha256: str
    signature_valid_against_candidate_key: bool = True


def _limits(limits: FwtoolLimits) -> None:
    if not isinstance(limits, FwtoolLimits) or any(
        type(value) is not int or value <= 0 for value in vars(limits).values()
    ):
        raise FwtoolFormatError("positive integer FwtoolLimits required")


def _chunk(data: bytes, end: int, kind: int, maximum: int) -> Tuple[int, bytes]:
    if end < TRAILER_BYTES:
        raise FwtoolFormatError("truncated fwtool trailer")
    magic, crc, observed_kind, padding, size = struct.unpack(
        ">IIB3sI", data[end - TRAILER_BYTES:end]
    )
    if magic != FWIMAGE_MAGIC or observed_kind != kind or padding != b"\0\0\0":
        raise FwtoolFormatError("fwtool magic, chunk order/type or reserved bytes differ")
    if not TRAILER_BYTES < size <= end or size - TRAILER_BYTES > maximum:
        raise FwtoolFormatError("fwtool chunk extent exceeds its bounded interval")
    # Upstream starts the reflected CRC at ~0 and does not complement its result.
    if ((~binascii.crc32(memoryview(data)[:end - TRAILER_BYTES])) & 0xFFFFFFFF) != crc:
        raise FwtoolFormatError("fwtool prefix CRC differs")
    start = end - size
    return start, data[start:end - TRAILER_BYTES]


def _usign(text: bytes, size: int, maximum: int) -> bytes:
    if type(text) is not bytes or not 0 < len(text) <= maximum:
        raise FwtoolFormatError("bounded immutable usign text required")
    lines = text.splitlines()
    if len(lines) != 2 or not lines[0].startswith(b"untrusted comment: "):
        raise FwtoolFormatError("usign requires one untrusted comment and one base64 line")
    try:
        raw = base64.b64decode(lines[1], validate=True)
    except binascii.Error as error:
        raise FwtoolFormatError("invalid usign base64") from error
    if len(raw) != size or raw[:2] != b"Ed" or base64.b64encode(raw) != lines[1]:
        raise FwtoolFormatError("usign algorithm, encoded length or canonical base64 differs")
    return raw


def _pairs(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise FwtoolFormatError("duplicate fwtool metadata key")
        result[key] = value
    return result


def _number(text: str, *, floating: bool = False) -> Any:
    if len(text) > 64:
        raise FwtoolFormatError("metadata number exceeds finite text budget")
    value = float(text) if floating else int(text)
    if floating and not math.isfinite(value):
        raise FwtoolFormatError("metadata number must be finite")
    return value


def _constant(_: str) -> None:
    raise FwtoolFormatError("non-JSON numeric constant")


def _metadata(raw: bytes, limits: FwtoolLimits) -> None:
    if not raw or len(raw) > limits.max_metadata_bytes:
        raise FwtoolFormatError("fwtool metadata exceeds byte budget")
    try:
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_pairs,
                           parse_int=_number, parse_float=lambda text: _number(text, floating=True),
                           parse_constant=_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise FwtoolFormatError("invalid bounded fwtool metadata JSON") from error
    if type(value) is not dict:
        raise FwtoolFormatError("fwtool metadata must be a JSON object")
    pending = [(value, 0)]
    count = 0
    while pending:
        item, depth = pending.pop()
        count += 1
        if count > limits.max_json_nodes or depth > limits.max_json_depth:
            raise FwtoolFormatError("fwtool metadata node/depth budget exceeded")
        if type(item) is dict:
            pending.extend((child, depth + 1) for pair in item.items() for child in pair)
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
        elif type(item) is str:
            try:
                item.encode("utf-8", errors="strict")
            except UnicodeEncodeError as error:
                raise FwtoolFormatError("metadata string contains an unpaired surrogate") from error
        if len(pending) > limits.max_json_nodes:
            raise FwtoolFormatError("fwtool metadata traversal budget exceeded")


def parse_fwtool_image(data: bytes, *, limits: FwtoolLimits = DEFAULT_LIMITS) -> FwtoolImage:
    """Check an INFO chunk followed by an outer signature; payload stays opaque."""
    _limits(limits)
    if type(data) is not bytes or not 0 < len(data) <= limits.max_image_bytes:
        raise FwtoolFormatError("bounded immutable fwtool image bytes required")
    signature_start, signature_text = _chunk(data, len(data), 0, limits.max_signature_bytes)
    signature = _usign(signature_text, 74, limits.max_signature_bytes)
    metadata_start, info = _chunk(data, signature_start, 1,
                                 INFO_HEADER_BYTES + limits.max_metadata_bytes)
    if len(info) < INFO_HEADER_BYTES or info[:INFO_HEADER_BYTES] != bytes(INFO_HEADER_BYTES):
        raise FwtoolFormatError("unsupported fwtool INFO version or flags")
    metadata_json = info[INFO_HEADER_BYTES:]
    _metadata(metadata_json, limits)
    if metadata_start == 0:
        raise FwtoolFormatError("fwtool payload is empty")
    return FwtoolImage(
        payload=data[:metadata_start], metadata_json=metadata_json,
        signature_text=signature_text, signature=signature[10:],
        key_id_hex=signature[2:10].hex(), image_sha256=hashlib.sha256(data).hexdigest(),
        signed_prefix_sha256=hashlib.sha256(memoryview(data)[:signature_start]).hexdigest(),
        signed_prefix_bytes=signature_start,
        metadata_chunk_bytes=signature_start - metadata_start,
        signature_chunk_bytes=len(data) - signature_start,
    )


def verify_fwtool_image(data: bytes, *, candidate_public_key: bytes,
                        limits: FwtoolLimits = DEFAULT_LIMITS) -> VerifiedFwtoolImage:
    """Verify against a caller-provided key; do not infer company/key authority."""
    image = parse_fwtool_image(data, limits=limits)
    key = _usign(candidate_public_key, 42, 1024)
    if key[2:10].hex() != image.key_id_hex:
        raise FwtoolSignatureError("usign key ID differs from the explicit candidate key")
    message = image.signed_prefix_sha256.encode("ascii")
    try:
        Ed25519PublicKey.from_public_bytes(key[10:]).verify(image.signature, message)
    except InvalidSignature as error:
        raise FwtoolSignatureError("signature invalid against explicit candidate public key") from error
    return VerifiedFwtoolImage(image, hashlib.sha256(candidate_public_key).hexdigest(),
                               hashlib.sha256(key[10:]).hexdigest())
