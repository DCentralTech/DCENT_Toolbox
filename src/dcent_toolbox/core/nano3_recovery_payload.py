# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure deterministic Nano 3 recovery-payload construction and inspection.

The immutable payload prefix and trailing receipt-journal reservation are
separate byte domains. The journal is always opaque until a separate receipt
verifier admits it. Structural inspection proves neither physical durability
nor absence of private material or configuration secrets.
"""

from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Sequence, Tuple, Union

from dcent_toolbox.core.k230_fingerprint import TRUSTED_READ_LBA_LOADER_SHA256
from dcent_toolbox.core.kdimg import KDIMG_HEADER_SIZE, KDIMG_PART_STRUCT_SIZE, KdImage, KdimgError
from dcent_toolbox.core.ubi_image import UbiImageError, analyze_ubi_image


NANO3_RECOVERY_PAYLOAD_MAGIC = b"DCN3RCVPAYLDv1\x00\x00"
NANO3_RECOVERY_PAYLOAD_VERSION = 1
NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA = "dcent.nano3.recovery-payload-index.v1"
NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION = "nano3-recovery-payload-rootfs-ab-v1"
NANO3_ROLLBACK_MODEL_PROFILE_REVISION = "nano3-kdimg-release-r1-recovery-master"
NANO3_RECOVERY_ROLLBACK_BOARD_INFO = "stock nano3"
NANO3_RECOVERY_PAYLOAD_ALIGNMENT = 4096
NANO3_RECOVERY_PAYLOAD_HEADER_SIZE = 128
NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE = 8192
NANO3_RECOVERY_PAYLOAD_PADDING_BYTE = 0xFF
NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES = 64 * 1024
NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES = 4096
NANO3_RECOVERY_RECEIPT_JOURNAL_MAX_BYTES = 8 * 1024 * 1024
NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES = 128 * 1024 * 1024
NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES = (
    NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES + NANO3_RECOVERY_RECEIPT_JOURNAL_MAX_BYTES
)
NANO3_ROOTFS_ERASE_BYTES = 0x00020000
NANO3_ROOTFS_SLOTS = (
    ("rootfs_1", 0x01400000, 0x01800000),
    ("rootfs_2", 0x02C00000, 0x01800000),
)
NANO3_ROOTFS_UBI_PEB_COUNT = 192
NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT = 127
NANO3_ROOTFS_UBI_RESERVED_PEBS = 182
NANO3_ROOTFS_UBI_VID_HEADER_OFFSET = 2048
NANO3_ROOTFS_UBI_DATA_OFFSET = 4096
NANO3_ROOTFS_UBI_VOLUME_NAMES = {
    "rootfs_1": "ubi_rootfs_part_a",
    "rootfs_2": "ubi_rootfs_part_b",
}
NANO3_RECOVERY_PAYLOAD_ROLE_ORDER = (
    "rollback",
    "loader",
    "recovery-tool",
    "instructions",
    "release-public-key",
    "safety-public-key",
    "fixture-public-key",
)
NANO3_RECOVERY_AUTHORITY_ROLE_ORDER = (
    "release-public-key",
    "safety-public-key",
    "fixture-public-key",
)
NANO3_RECOVERY_KEY_MATERIAL_SEMANTICS = (
    "caller-designated-ed25519-public-bytes-private-seed-indistinguishable"
)

_ROLE_MAX_BYTES = {
    "rollback": 64 * 1024 * 1024,
    "loader": 4 * 1024 * 1024,
    "recovery-tool": 32 * 1024 * 1024,
    "instructions": 256 * 1024,
    "release-public-key": 32,
    "safety-public-key": 32,
    "fixture-public-key": 32,
}
_PRIVATE_KEY_MARKERS = (
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
)
_WINDOWS_RESERVED_BASENAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{number}" for number in range(1, 10)}
    | {f"LPT{number}" for number in range(1, 10)}
)
_PLACEHOLDER_MARKERS = frozenset(
    {"placeholder", "changeme", "todo", "tbd", "unknown", "unset", "none", "null"}
)
_HASH_CHUNK_BYTES = 1024 * 1024
_MAX_JSON_DEPTH = 8
_HEADER = struct.Struct("<16sIIIIQQQQQII32s16s")


class Nano3RecoveryPayloadError(RuntimeError):
    """A recovery payload failed closed."""


@dataclass(frozen=True)
class Nano3RecoveryPayloadInput:
    role: str
    filename: str
    data: bytes


@dataclass(frozen=True)
class Nano3RecoveryArtifactExpectedBindings:
    role: str
    filename: str
    sha256: str
    size_bytes: int
    provenance_label: str
    provenance_record_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryRollbackExpectedBindings:
    chip_info: str
    board_info: str
    image_info: str
    model_profile_revision: str
    donor_revision: str
    donor_sha256: str
    release_manifest_sha256: str
    rootfs_1_content_size_bytes: int
    rootfs_1_content_sha256: str
    rootfs_2_content_size_bytes: int
    rootfs_2_content_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryAuthorityExpectedBindings:
    role: str
    algorithm: str
    key_id: str
    designated_public_key_bytes: bytes
    designated_public_key_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryPayloadExpectedBindings:
    payload_profile_revision: str
    artifacts: Tuple[Nano3RecoveryArtifactExpectedBindings, ...]
    rollback: Nano3RecoveryRollbackExpectedBindings
    authorities: Tuple[Nano3RecoveryAuthorityExpectedBindings, ...]


@dataclass(frozen=True)
class Nano3RecoveryPayloadEntry:
    role: str
    filename: str
    offset: int
    size_bytes: int
    sha256: str
    provenance_label: str
    provenance_record_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryPayloadAuthority:
    role: str
    algorithm: str
    key_id: str
    designated_public_key_sha256: str
    key_material_semantics: str


@dataclass(frozen=True)
class Nano3BuiltRecoveryPayload:
    immutable_payload_prefix_bytes: bytes
    immutable_payload_prefix_size_bytes: int
    immutable_payload_prefix_sha256: str
    receipt_journal_offset: int
    receipt_journal_size_bytes: int
    blank_receipt_journal_bytes: bytes
    entries: Tuple[Nano3RecoveryPayloadEntry, ...]
    authorities: Tuple[Nano3RecoveryPayloadAuthority, ...]
    receipt_journal_status: str = field(default="blank-unverified-reservation", init=False)
    receipt_journal_verified: bool = field(default=False, init=False)
    private_key_absence_proven: bool = field(default=False, init=False)
    secret_absence_proven: bool = field(default=False, init=False)
    authority_key_usability_proven: bool = field(default=False, init=False)
    authority_key_possession_proven: bool = field(default=False, init=False)
    authority_keys_trusted: bool = field(default=False, init=False)
    provenance_records_verified: bool = field(default=False, init=False)
    provenance_signatures_verified: bool = field(default=False, init=False)
    provenance_trusted: bool = field(default=False, init=False)
    physical_medium_written: bool = field(default=False, init=False)
    physical_flush_proven: bool = field(default=False, init=False)
    physical_readback_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


@dataclass(frozen=True)
class Nano3InspectedRecoveryPayload:
    immutable_payload_prefix_bytes: bytes
    immutable_payload_prefix_size_bytes: int
    immutable_payload_prefix_sha256: str
    receipt_journal_offset: int
    receipt_journal_size_bytes: int
    opaque_unverified_receipt_journal_bytes: bytes
    entries: Tuple[Nano3RecoveryPayloadEntry, ...]
    authorities: Tuple[Nano3RecoveryPayloadAuthority, ...]
    receipt_journal_status: str = field(default="opaque-unverified", init=False)
    receipt_journal_verified: bool = field(default=False, init=False)
    private_key_absence_proven: bool = field(default=False, init=False)
    secret_absence_proven: bool = field(default=False, init=False)
    authority_key_usability_proven: bool = field(default=False, init=False)
    authority_key_possession_proven: bool = field(default=False, init=False)
    authority_keys_trusted: bool = field(default=False, init=False)
    provenance_records_verified: bool = field(default=False, init=False)
    provenance_signatures_verified: bool = field(default=False, init=False)
    provenance_trusted: bool = field(default=False, init=False)
    physical_medium_written: bool = field(default=False, init=False)
    physical_flush_proven: bool = field(default=False, init=False)
    physical_readback_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _sha256_view(data: Union[bytes, memoryview]) -> str:
    view = memoryview(data)
    digest = hashlib.sha256()
    for offset in range(0, len(view), _HASH_CHUNK_BYTES):
        digest.update(view[offset : offset + _HASH_CHUNK_BYTES])
    return digest.hexdigest()


def _canonical_json_bytes(value: Mapping[str, object]) -> bytes:
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3RecoveryPayloadError(
            f"recovery payload index cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def _reject_duplicate_keys(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3RecoveryPayloadError(f"recovery payload index repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3RecoveryPayloadError(
        f"recovery payload index contains non-integer JSON number {value!r}"
    )


def _reject_excessive_json_depth(index_bytes: bytes) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in index_bytes:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in {0x7B, 0x5B}:
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise Nano3RecoveryPayloadError("recovery payload index nesting is excessive")
        elif byte in {0x7D, 0x5D}:
            depth -= 1


def _decode_canonical_index(index_bytes: bytes) -> Dict[str, object]:
    _reject_excessive_json_depth(index_bytes)
    try:
        text = index_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3RecoveryPayloadError(
            "recovery payload index must be canonical ASCII JSON"
        ) from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3RecoveryPayloadError:
        raise
    except (RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3RecoveryPayloadError(f"recovery payload index is invalid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise Nano3RecoveryPayloadError("recovery payload index must be an object")
    if _canonical_json_bytes(value) != index_bytes:
        raise Nano3RecoveryPayloadError("recovery payload index is not canonical ASCII JSON")
    return value


def _require_exact_keys(value: Mapping[str, object], expected: Sequence[str], context: str) -> None:
    if set(value) != set(expected):
        missing = sorted(set(expected) - set(value))
        unknown = sorted(set(value) - set(expected))
        raise Nano3RecoveryPayloadError(
            f"{context} keys mismatch (missing={missing}, unknown={unknown})"
        )


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int = 0,
    maximum: int = (1 << 63) - 1,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3RecoveryPayloadError(f"{context} must be an integer in {minimum}..{maximum}")
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3RecoveryPayloadError(f"{context} must be a nonzero lowercase SHA-256 hex digest")
    return value


def _require_text(value: object, context: str, *, maximum: int = 128) -> str:
    if not isinstance(value, str):
        raise Nano3RecoveryPayloadError(f"{context} must be text")
    normalized = value.lower().strip("-_ .")
    if (
        not value
        or len(value) > maximum
        or value != value.strip()
        or any(ord(character) < 0x20 or ord(character) > 0x7E for character in value)
        or normalized in _PLACEHOLDER_MARKERS
    ):
        raise Nano3RecoveryPayloadError(
            f"{context} must be bounded printable non-placeholder ASCII"
        )
    return value


def _portable_basename(value: object, context: str) -> str:
    filename = _require_text(value, context)
    device_stem = filename.split(".", 1)[0].upper()
    if (
        filename in {".", ".."}
        or filename.endswith(".")
        or any(character in '<>:"/\\|?*' for character in filename)
        or device_stem in _WINDOWS_RESERVED_BASENAMES
    ):
        raise Nano3RecoveryPayloadError(f"{context} must be a portable basename")
    return filename


def _align(value: int) -> int:
    alignment = NANO3_RECOVERY_PAYLOAD_ALIGNMENT
    return (value + alignment - 1) // alignment * alignment


def _reject_known_textual_private_key_markers(data: Union[bytes, memoryview], context: str) -> None:
    view = memoryview(data)
    overlap = max(len(marker) for marker in _PRIVATE_KEY_MARKERS) - 1
    carry = b""
    for offset in range(0, len(view), _HASH_CHUNK_BYTES):
        chunk = carry + bytes(view[offset : offset + _HASH_CHUNK_BYTES])
        if any(marker in chunk.upper() for marker in _PRIVATE_KEY_MARKERS):
            raise Nano3RecoveryPayloadError(
                f"{context} contains a known textual private-key marker"
            )
        carry = chunk[-overlap:]


def _validate_instructions(data: Union[bytes, memoryview]) -> None:
    raw = bytes(data)
    try:
        raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3RecoveryPayloadError("recovery payload instructions must be ASCII text") from exc
    if any(byte not in {0x09, 0x0A, 0x0D} and not 0x20 <= byte <= 0x7E for byte in raw):
        raise Nano3RecoveryPayloadError(
            "recovery payload instructions must be printable ASCII text"
        )


def _key_id(public_key_sha256: str) -> str:
    return "ed25519-sha256:" + public_key_sha256


def _require_neutral_provenance_label(value: object, role: str) -> str:
    label = _require_text(value, f"expected {role} provenance_label")
    expected = f"record-label:{role}"
    if label != expected:
        raise Nano3RecoveryPayloadError(
            f"expected {role} provenance_label must be the neutral label {expected!r}"
        )
    return label


_ED25519_FIELD = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    denominator_x = (1 + product) % _ED25519_FIELD
    denominator_y = (1 - product) % _ED25519_FIELD
    if denominator_x == 0 or denominator_y == 0:
        raise Nano3RecoveryPayloadError("Ed25519 public encoding has singular group arithmetic")
    x3 = (x1 * y2 + y1 * x2) * pow(denominator_x, _ED25519_FIELD - 2, _ED25519_FIELD)
    y3 = (y1 * y2 + x1 * x2) * pow(denominator_y, _ED25519_FIELD - 2, _ED25519_FIELD)
    return x3 % _ED25519_FIELD, y3 % _ED25519_FIELD


def _validate_ed25519_public_encoding(encoded: bytes, context: str) -> None:
    if type(encoded) is not bytes or len(encoded) != 32:
        raise Nano3RecoveryPayloadError(f"{context} must be exactly 32 raw bytes")
    encoded_value = int.from_bytes(encoded, "little")
    sign = encoded_value >> 255
    y = encoded_value & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3RecoveryPayloadError(f"{context} is a non-canonical Ed25519 encoding")
    y_squared = y * y % _ED25519_FIELD
    numerator = (y_squared - 1) % _ED25519_FIELD
    denominator = (_ED25519_D * y_squared + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3RecoveryPayloadError(f"{context} is not an Ed25519 curve point")
    x_squared = numerator * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x_squared, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x_squared:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x_squared:
        raise Nano3RecoveryPayloadError(f"{context} is not an Ed25519 curve point")
    if x == 0 and sign:
        raise Nano3RecoveryPayloadError(f"{context} uses a non-canonical Ed25519 sign bit")
    if x & 1 != sign:
        x = _ED25519_FIELD - x
    multiplied = (x, y)
    for _ in range(3):
        multiplied = _ed25519_add(multiplied, multiplied)
    if multiplied == (0, 1):
        raise Nano3RecoveryPayloadError(f"{context} is a small-order Ed25519 point")


def _validate_expected_bindings(
    expected: Nano3RecoveryPayloadExpectedBindings,
) -> Nano3RecoveryPayloadExpectedBindings:
    if type(expected) is not Nano3RecoveryPayloadExpectedBindings:
        raise Nano3RecoveryPayloadError(
            "recovery payload requires typed independent expected bindings"
        )
    if expected.payload_profile_revision != NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION:
        raise Nano3RecoveryPayloadError("recovery payload profile revision is not admitted")
    if type(expected.artifacts) is not tuple or len(expected.artifacts) != len(
        NANO3_RECOVERY_PAYLOAD_ROLE_ORDER
    ):
        raise Nano3RecoveryPayloadError(
            "expected artifacts must be the exact typed seven-item tuple"
        )
    if any(type(item) is not Nano3RecoveryArtifactExpectedBindings for item in expected.artifacts):
        raise Nano3RecoveryPayloadError("expected artifact binding is not typed")
    if tuple(item.role for item in expected.artifacts) != NANO3_RECOVERY_PAYLOAD_ROLE_ORDER:
        raise Nano3RecoveryPayloadError("expected artifact roles/order mismatch")
    filenames = set()
    for item in expected.artifacts:
        identity = _portable_basename(item.filename, f"expected {item.role} filename").casefold()
        if identity in filenames:
            raise Nano3RecoveryPayloadError("expected artifact filenames must be portably unique")
        filenames.add(identity)
        _require_sha256(item.sha256, f"expected {item.role} sha256")
        _require_integer(
            item.size_bytes,
            f"expected {item.role} size_bytes",
            minimum=1,
            maximum=_ROLE_MAX_BYTES[item.role],
        )
        _require_neutral_provenance_label(item.provenance_label, item.role)
        _require_sha256(
            item.provenance_record_sha256,
            f"expected {item.role} provenance_record_sha256",
        )
    rollback = expected.rollback
    if type(rollback) is not Nano3RecoveryRollbackExpectedBindings:
        raise Nano3RecoveryPayloadError("rollback binding is not typed")
    if rollback.chip_info != "k230":
        raise Nano3RecoveryPayloadError("rollback expected chip identity must be exactly k230")
    if rollback.board_info != NANO3_RECOVERY_ROLLBACK_BOARD_INFO:
        raise Nano3RecoveryPayloadError("rollback expected board_info is not exact Nano 3 profile")
    _require_text(rollback.image_info, "rollback image_info")
    if rollback.model_profile_revision != NANO3_ROLLBACK_MODEL_PROFILE_REVISION:
        raise Nano3RecoveryPayloadError("rollback model profile is not admitted")
    _require_text(rollback.donor_revision, "rollback donor_revision")
    _require_sha256(rollback.donor_sha256, "rollback donor_sha256")
    _require_sha256(rollback.release_manifest_sha256, "rollback release_manifest_sha256")
    for name, _, part_size in NANO3_ROOTFS_SLOTS:
        content_size = getattr(rollback, f"{name}_content_size_bytes")
        content_sha256 = getattr(rollback, f"{name}_content_sha256")
        if (
            _require_integer(
                content_size,
                f"rollback {name} content size",
                minimum=1,
                maximum=part_size,
            )
            != part_size
        ):
            raise Nano3RecoveryPayloadError(
                f"rollback {name} must bind the complete Nano 3 rootfs slot"
            )
        _require_sha256(content_sha256, f"rollback {name} content SHA-256")
    if expected.artifacts[0].provenance_record_sha256 != rollback.release_manifest_sha256:
        raise Nano3RecoveryPayloadError(
            "rollback artifact provenance must bind the expected release manifest"
        )
    if type(expected.authorities) is not tuple or len(expected.authorities) != len(
        NANO3_RECOVERY_AUTHORITY_ROLE_ORDER
    ):
        raise Nano3RecoveryPayloadError("authorities must be the exact typed three-item tuple")
    if any(
        type(item) is not Nano3RecoveryAuthorityExpectedBindings for item in expected.authorities
    ):
        raise Nano3RecoveryPayloadError("authority binding is not typed")
    if tuple(item.role for item in expected.authorities) != NANO3_RECOVERY_AUTHORITY_ROLE_ORDER:
        raise Nano3RecoveryPayloadError("authority roles/order mismatch")
    artifacts = {item.role: item for item in expected.artifacts}
    digests = set()
    for authority in expected.authorities:
        if authority.algorithm != "ed25519":
            raise Nano3RecoveryPayloadError("authority algorithm must be ed25519")
        _validate_ed25519_public_encoding(
            authority.designated_public_key_bytes,
            f"{authority.role} designated-public key",
        )
        digest = _sha256_view(authority.designated_public_key_bytes)
        if authority.designated_public_key_sha256 != digest:
            raise Nano3RecoveryPayloadError("designated-public key digest mismatch")
        if authority.key_id != _key_id(digest):
            raise Nano3RecoveryPayloadError("designated-public key ID mismatch")
        if artifacts[authority.role].sha256 != digest or artifacts[authority.role].size_bytes != 32:
            raise Nano3RecoveryPayloadError("authority bytes do not match expected artifact")
        digests.add(digest)
    if len(digests) != len(expected.authorities):
        raise Nano3RecoveryPayloadError("designated-public authority bytes must be distinct")
    if artifacts["loader"].sha256 != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3RecoveryPayloadError("expected loader does not match pinned READ_LBA loader")
    return expected


def _require_canonical_nul_padded_ascii(raw: bytes, context: str) -> str:
    try:
        terminator = raw.index(0)
    except ValueError as exc:
        raise Nano3RecoveryPayloadError(f"{context} lacks canonical NUL termination") from exc
    if raw[terminator:] != b"\x00" * (len(raw) - terminator):
        raise Nano3RecoveryPayloadError(f"{context} has nonzero bytes after its NUL terminator")
    try:
        return raw[:terminator].decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3RecoveryPayloadError(f"{context} is not canonical ASCII") from exc


_ERASED_NANO3_ROOTFS_PEB = b"\xff" * NANO3_ROOTFS_ERASE_BYTES


def _validate_nano3_rootfs_ubi(data: memoryview, partition_name: str) -> None:
    if len(data) != dict((name, size) for name, _, size in NANO3_ROOTFS_SLOTS)[partition_name]:
        raise Nano3RecoveryPayloadError(
            f"rollback KDIMG {partition_name} does not cover its complete rootfs slot"
        )
    if len(data) // NANO3_ROOTFS_ERASE_BYTES != NANO3_ROOTFS_UBI_PEB_COUNT:
        raise Nano3RecoveryPayloadError(
            f"rollback KDIMG {partition_name} has wrong Nano 3 UBI PEB count"
        )
    first_header = bytes(data[:64])
    normalized = bytearray(data)
    populated_count = 0
    erased_seen = False
    for peb_index in range(NANO3_ROOTFS_UBI_PEB_COUNT):
        start = peb_index * NANO3_ROOTFS_ERASE_BYTES
        end = start + NANO3_ROOTFS_ERASE_BYTES
        block = data[start:end]
        if block == _ERASED_NANO3_ROOTFS_PEB:
            erased_seen = True
            normalized[start : start + 64] = first_header
            continue
        if erased_seen:
            raise Nano3RecoveryPayloadError(
                f"rollback KDIMG {partition_name} has populated UBI PEB after erased tail"
            )
        if bytes(block[:4]) != b"UBI#":
            raise Nano3RecoveryPayloadError(
                f"rollback KDIMG {partition_name} has non-UBI populated PEB {peb_index}"
            )
        populated_count += 1
    if populated_count != NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT:
        raise Nano3RecoveryPayloadError(
            f"rollback KDIMG {partition_name} populated UBI PEB count differs from profile"
        )
    try:
        evidence = analyze_ubi_image(bytes(normalized))
    except UbiImageError as exc:
        raise Nano3RecoveryPayloadError(
            f"rollback KDIMG {partition_name} UBI structure is invalid: {exc}"
        ) from exc
    if (
        evidence.format != "ubi"
        or evidence.ubi_version != 1
        or evidence.peb_size != NANO3_ROOTFS_ERASE_BYTES
        or evidence.peb_count != NANO3_ROOTFS_UBI_PEB_COUNT
        or evidence.vid_header_offset != NANO3_ROOTFS_UBI_VID_HEADER_OFFSET
        or evidence.data_offset != NANO3_ROOTFS_UBI_DATA_OFFSET
        or evidence.layout_peb_indices != (0, 1)
        or evidence.volume_table_copy_count != 2
        or evidence.empty_vid_peb_count
        != NANO3_ROOTFS_UBI_PEB_COUNT - NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT
        or len(evidence.volumes) != 1
    ):
        raise Nano3RecoveryPayloadError(
            f"rollback KDIMG {partition_name} UBI container differs from exact Nano 3 profile"
        )
    volume = evidence.volumes[0]
    if (
        volume.volume_id != 0
        or volume.name != NANO3_ROOTFS_UBI_VOLUME_NAMES[partition_name]
        or volume.volume_type != "dynamic"
        or volume.reserved_pebs != NANO3_ROOTFS_UBI_RESERVED_PEBS
        or volume.alignment != 1
        or volume.data_pad != 0
        or volume.update_marker != 0
        or not volume.autoresize
        or volume.physical_peb_count != NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT - 2
        or volume.logical_block_min != 0
        or volume.logical_block_max != NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT - 3
        or not volume.logical_blocks_contiguous_from_zero
        or volume.payload_kind != "ubifs"
    ):
        raise Nano3RecoveryPayloadError(
            f"rollback KDIMG {partition_name} UBI volume differs from exact Nano 3 profile"
        )


def _validate_rollback_kdimg(data: bytes, expected: Nano3RecoveryRollbackExpectedBindings) -> None:
    if len(data) < KDIMG_HEADER_SIZE:
        raise Nano3RecoveryPayloadError("rollback entry is a truncated KDIMG")
    if (
        struct.unpack_from("<I", data, 8)[0] != 0
        or struct.unpack_from("<I", data, 12)[0] != 2
        or struct.unpack_from("<I", data, 16)[0] != 2
    ):
        raise Nano3RecoveryPayloadError("rollback KDIMG must declare exactly two V2 partitions")
    for start, size, label in (
        (24, 32, "image_info"),
        (56, 32, "chip_info"),
        (88, 64, "board_info"),
    ):
        _require_canonical_nul_padded_ascii(data[start : start + size], f"rollback KDIMG {label}")
    if data[152:KDIMG_HEADER_SIZE] != b"\x00" * (KDIMG_HEADER_SIZE - 152):
        raise Nano3RecoveryPayloadError("rollback KDIMG header reserved bytes are nonzero")
    raw_names = []
    for index in range(2):
        entry_offset = KDIMG_HEADER_SIZE + index * KDIMG_PART_STRUCT_SIZE
        entry = data[entry_offset : entry_offset + KDIMG_PART_STRUCT_SIZE]
        if entry[0x14:0x18] != b"\x00" * 4 or entry[0x68:] != b"\x00" * (0x100 - 0x68):
            raise Nano3RecoveryPayloadError(
                "rollback KDIMG partition-table reserved bytes are nonzero"
            )
        raw_names.append(
            _require_canonical_nul_padded_ascii(
                entry[0x48:0x68], f"rollback KDIMG partition {index} name"
            )
        )
    if tuple(raw_names) != ("rootfs_1", "rootfs_2"):
        raise Nano3RecoveryPayloadError("rollback KDIMG raw partition order is not admitted")
    try:
        image = KdImage(data)
    except (KdimgError, ValueError, struct.error) as exc:
        raise Nano3RecoveryPayloadError(f"rollback entry is not a valid KDIMG: {exc}") from exc
    if (
        image.flag != 0
        or image.chip_info != expected.chip_info
        or image.board_info != expected.board_info
        or image.image_info != expected.image_info
    ):
        raise Nano3RecoveryPayloadError("rollback KDIMG identity differs from expected bindings")
    if tuple(part.name for part in image.partitions) != ("rootfs_1", "rootfs_2"):
        raise Nano3RecoveryPayloadError("rollback KDIMG must contain rootfs_1/rootfs_2 only")
    content_cursor = KDIMG_HEADER_SIZE + 2 * KDIMG_PART_STRUCT_SIZE
    previous_nand_end = -1
    view = memoryview(data)
    for part, (name, nand_offset, part_size) in zip(image.partitions, NANO3_ROOTFS_SLOTS):
        if (
            part.name != name
            or part.nand_offset != nand_offset
            or part.part_size != part_size
            or part.erase_size != NANO3_ROOTFS_ERASE_BYTES
            or part.max_size != part_size
            or part.flag != 0
        ):
            raise Nano3RecoveryPayloadError(
                f"rollback KDIMG {name} geometry differs from exact Nano 3 profile"
            )
        if part.nand_offset < previous_nand_end:
            raise Nano3RecoveryPayloadError("rollback KDIMG NAND partitions overlap")
        previous_nand_end = part.nand_offset + part.part_size
        content_end = part.content_offset + part.content_size
        if (
            part.content_offset != content_cursor
            or not 0 < part.content_size <= part.part_size
            or content_end > len(data)
        ):
            raise Nano3RecoveryPayloadError(
                f"rollback KDIMG {name} content layout is non-deterministic or truncated"
            )
        if _sha256_view(view[part.content_offset : content_end]) != part.content_sha256.hex():
            raise Nano3RecoveryPayloadError(f"rollback KDIMG {name} content SHA-256 mismatch")
        expected_content_size = getattr(expected, f"{name}_content_size_bytes")
        expected_content_sha256 = getattr(expected, f"{name}_content_sha256")
        if (
            part.content_size != expected_content_size
            or part.content_sha256.hex() != expected_content_sha256
        ):
            raise Nano3RecoveryPayloadError(
                f"rollback KDIMG {name} content differs from independent slot binding"
            )
        _validate_nano3_rootfs_ubi(view[part.content_offset : content_end], name)
        content_cursor = content_end
    if content_cursor != len(data):
        raise Nano3RecoveryPayloadError("rollback KDIMG contains trailing or overlapping content")


def _normalize_inputs(
    inputs: Tuple[Nano3RecoveryPayloadInput, ...],
    expected: Nano3RecoveryPayloadExpectedBindings,
) -> Tuple[Nano3RecoveryPayloadInput, ...]:
    if type(inputs) is not tuple or len(inputs) != len(NANO3_RECOVERY_PAYLOAD_ROLE_ORDER):
        raise Nano3RecoveryPayloadError("inputs must be an exact seven-item tuple")
    if any(type(item) is not Nano3RecoveryPayloadInput for item in inputs):
        raise Nano3RecoveryPayloadError("recovery payload input is not typed")
    if tuple(item.role for item in inputs) != NANO3_RECOVERY_PAYLOAD_ROLE_ORDER:
        raise Nano3RecoveryPayloadError("recovery payload input roles/order mismatch")
    for item, artifact in zip(inputs, expected.artifacts):
        if item.filename != artifact.filename:
            raise Nano3RecoveryPayloadError(f"{item.role} filename differs from expectation")
        if type(item.data) is not bytes:
            raise Nano3RecoveryPayloadError(f"{item.role} data must be immutable bytes")
        if len(item.data) != artifact.size_bytes or _sha256_view(item.data) != artifact.sha256:
            raise Nano3RecoveryPayloadError(f"{item.role} hash/size differs from expectation")
        _reject_known_textual_private_key_markers(item.data, f"recovery payload {item.role}")
    by_role = {item.role: item for item in inputs}
    if _sha256_view(by_role["loader"].data) != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3RecoveryPayloadError("recovery payload pinned loader mismatch")
    _validate_instructions(by_role["instructions"].data)
    authorities = {item.role: item for item in expected.authorities}
    for role in NANO3_RECOVERY_AUTHORITY_ROLE_ORDER:
        if by_role[role].data != authorities[role].designated_public_key_bytes:
            raise Nano3RecoveryPayloadError(f"{role} differs from designated-public bytes")
    _validate_rollback_kdimg(by_role["rollback"].data, expected.rollback)
    return inputs


def _profile_mapping(expected: Nano3RecoveryPayloadExpectedBindings) -> Dict[str, object]:
    rollback = expected.rollback
    return {
        "payload_profile_revision": expected.payload_profile_revision,
        "rollback": {
            "chip_info": rollback.chip_info,
            "board_info": rollback.board_info,
            "image_info": rollback.image_info,
            "model_profile_revision": rollback.model_profile_revision,
            "donor_revision": rollback.donor_revision,
            "donor_sha256": rollback.donor_sha256,
            "release_manifest_sha256": rollback.release_manifest_sha256,
            "rootfs_slots": [
                {
                    "partition_name": name,
                    "content_size_bytes": getattr(rollback, f"{name}_content_size_bytes"),
                    "content_sha256": getattr(rollback, f"{name}_content_sha256"),
                }
                for name, _, _ in NANO3_ROOTFS_SLOTS
            ],
        },
    }


def _authority_facts(
    expected: Nano3RecoveryPayloadExpectedBindings,
) -> Tuple[Nano3RecoveryPayloadAuthority, ...]:
    return tuple(
        Nano3RecoveryPayloadAuthority(
            role=item.role,
            algorithm=item.algorithm,
            key_id=item.key_id,
            designated_public_key_sha256=item.designated_public_key_sha256,
            key_material_semantics=NANO3_RECOVERY_KEY_MATERIAL_SEMANTICS,
        )
        for item in expected.authorities
    )


def _index_for(
    entries: Sequence[Nano3RecoveryPayloadEntry],
    authorities: Sequence[Nano3RecoveryPayloadAuthority],
    expected: Nano3RecoveryPayloadExpectedBindings,
    *,
    immutable_prefix_size_bytes: int,
    receipt_journal_size_bytes: int,
) -> Dict[str, object]:
    return {
        "schema": NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA,
        "profile": _profile_mapping(expected),
        "layout": {
            "format_version": NANO3_RECOVERY_PAYLOAD_VERSION,
            "alignment_bytes": NANO3_RECOVERY_PAYLOAD_ALIGNMENT,
            "header_region_size_bytes": NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE,
            "padding_byte": NANO3_RECOVERY_PAYLOAD_PADDING_BYTE,
            "immutable_payload_prefix_size_bytes": immutable_prefix_size_bytes,
            "receipt_journal_offset": immutable_prefix_size_bytes,
            "receipt_journal_size_bytes": receipt_journal_size_bytes,
            "receipt_journal_hash_scope": "excluded-opaque-unverified",
        },
        "entries": [
            {
                "role": entry.role,
                "filename": entry.filename,
                "offset": entry.offset,
                "size_bytes": entry.size_bytes,
                "sha256": entry.sha256,
                "provenance_label": entry.provenance_label,
                "provenance_record_sha256": entry.provenance_record_sha256,
            }
            for entry in entries
        ],
        "authorities": [
            {
                "role": authority.role,
                "algorithm": authority.algorithm,
                "key_id": authority.key_id,
                "designated_public_key_sha256": authority.designated_public_key_sha256,
                "key_material_semantics": authority.key_material_semantics,
            }
            for authority in authorities
        ],
    }


def build_nano3_recovery_payload(
    inputs: Tuple[Nano3RecoveryPayloadInput, ...],
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    receipt_journal_size_bytes: int = NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES,
) -> Nano3BuiltRecoveryPayload:
    """Build a deterministic prefix plus a separate blank journal reservation."""

    expected = _validate_expected_bindings(expected_bindings)
    journal_size = _require_integer(
        receipt_journal_size_bytes,
        "receipt_journal_size_bytes",
        minimum=NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES,
        maximum=NANO3_RECOVERY_RECEIPT_JOURNAL_MAX_BYTES,
    )
    if journal_size % NANO3_RECOVERY_PAYLOAD_ALIGNMENT:
        raise Nano3RecoveryPayloadError("receipt journal size must be aligned")
    ordered = _normalize_inputs(inputs, expected)
    cursor = NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE
    entries = []
    for item, artifact in zip(ordered, expected.artifacts):
        entries.append(
            Nano3RecoveryPayloadEntry(
                item.role,
                item.filename,
                cursor,
                len(item.data),
                artifact.sha256,
                artifact.provenance_label,
                artifact.provenance_record_sha256,
            )
        )
        cursor = _align(cursor + len(item.data))
    prefix_size = cursor
    if prefix_size > NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES:
        raise Nano3RecoveryPayloadError("immutable prefix exceeds Nano 3 bound")
    authorities = _authority_facts(expected)
    index_bytes = _canonical_json_bytes(
        _index_for(
            entries,
            authorities,
            expected,
            immutable_prefix_size_bytes=prefix_size,
            receipt_journal_size_bytes=journal_size,
        )
    )
    index_offset = NANO3_RECOVERY_PAYLOAD_HEADER_SIZE
    if index_offset + len(index_bytes) > NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE:
        raise Nano3RecoveryPayloadError("canonical index exceeds fixed header region")
    header = _HEADER.pack(
        NANO3_RECOVERY_PAYLOAD_MAGIC,
        NANO3_RECOVERY_PAYLOAD_VERSION,
        NANO3_RECOVERY_PAYLOAD_HEADER_SIZE,
        NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE,
        NANO3_RECOVERY_PAYLOAD_ALIGNMENT,
        index_offset,
        len(index_bytes),
        prefix_size,
        prefix_size,
        journal_size,
        len(entries),
        NANO3_RECOVERY_PAYLOAD_PADDING_BYTE,
        bytes.fromhex(_sha256_view(index_bytes)),
        b"\x00" * 16,
    )
    prefix = bytearray([NANO3_RECOVERY_PAYLOAD_PADDING_BYTE]) * prefix_size
    prefix[: len(header)] = header
    prefix[index_offset : index_offset + len(index_bytes)] = index_bytes
    for entry, item in zip(entries, ordered):
        prefix[entry.offset : entry.offset + entry.size_bytes] = item.data
    immutable_prefix = bytes(prefix)
    return Nano3BuiltRecoveryPayload(
        immutable_payload_prefix_bytes=immutable_prefix,
        immutable_payload_prefix_size_bytes=prefix_size,
        immutable_payload_prefix_sha256=_sha256_view(immutable_prefix),
        receipt_journal_offset=prefix_size,
        receipt_journal_size_bytes=journal_size,
        blank_receipt_journal_bytes=(bytes([NANO3_RECOVERY_PAYLOAD_PADDING_BYTE]) * journal_size),
        entries=tuple(entries),
        authorities=authorities,
    )


def _parse_entry(value: object, index: int) -> Nano3RecoveryPayloadEntry:
    if not isinstance(value, dict):
        raise Nano3RecoveryPayloadError(f"entries[{index}] must be an object")
    keys = (
        "role",
        "filename",
        "offset",
        "size_bytes",
        "sha256",
        "provenance_label",
        "provenance_record_sha256",
    )
    _require_exact_keys(value, keys, f"entries[{index}]")
    return Nano3RecoveryPayloadEntry(
        role=_require_text(value["role"], f"entries[{index}].role", maximum=64),
        filename=_portable_basename(value["filename"], f"entries[{index}].filename"),
        offset=_require_integer(value["offset"], f"entries[{index}].offset"),
        size_bytes=_require_integer(value["size_bytes"], f"entries[{index}].size", minimum=1),
        sha256=_require_sha256(value["sha256"], f"entries[{index}].sha256"),
        provenance_label=_require_text(
            value["provenance_label"], f"entries[{index}].provenance_label"
        ),
        provenance_record_sha256=_require_sha256(
            value["provenance_record_sha256"], f"entries[{index}].provenance hash"
        ),
    )


def _parse_authority(value: object, index: int) -> Nano3RecoveryPayloadAuthority:
    if not isinstance(value, dict):
        raise Nano3RecoveryPayloadError(f"authorities[{index}] must be an object")
    keys = (
        "role",
        "algorithm",
        "key_id",
        "designated_public_key_sha256",
        "key_material_semantics",
    )
    _require_exact_keys(value, keys, f"authorities[{index}]")
    return Nano3RecoveryPayloadAuthority(
        role=_require_text(value["role"], f"authorities[{index}].role"),
        algorithm=_require_text(value["algorithm"], f"authorities[{index}].algorithm"),
        key_id=_require_text(value["key_id"], f"authorities[{index}].key_id"),
        designated_public_key_sha256=_require_sha256(
            value["designated_public_key_sha256"], f"authorities[{index}].sha256"
        ),
        key_material_semantics=_require_text(
            value["key_material_semantics"], f"authorities[{index}].semantics"
        ),
    )


def inspect_nano3_recovery_payload(
    recovery_medium_image_bytes: bytes,
    *,
    expected_bindings: Nano3RecoveryPayloadExpectedBindings,
    expected_immutable_payload_prefix_size_bytes: int,
    expected_immutable_payload_prefix_sha256: str,
) -> Nano3InspectedRecoveryPayload:
    """Inspect exact bytes while leaving the trailing journal explicitly opaque."""

    expected = _validate_expected_bindings(expected_bindings)
    if type(recovery_medium_image_bytes) is not bytes or not (
        NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE + NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES
        <= len(recovery_medium_image_bytes)
        <= NANO3_RECOVERY_PAYLOAD_MAX_IMAGE_BYTES
    ):
        raise Nano3RecoveryPayloadError("recovery medium image must be bounded bytes")
    (
        magic,
        version,
        header_size,
        header_region_size,
        alignment,
        index_offset,
        index_size,
        prefix_size,
        journal_offset,
        journal_size,
        entry_count,
        padding_byte,
        index_sha256,
        reserved,
    ) = _HEADER.unpack_from(recovery_medium_image_bytes)
    if magic != NANO3_RECOVERY_PAYLOAD_MAGIC or version != NANO3_RECOVERY_PAYLOAD_VERSION:
        raise Nano3RecoveryPayloadError("recovery payload magic/version is not admitted")
    if (
        header_size != NANO3_RECOVERY_PAYLOAD_HEADER_SIZE
        or header_region_size != NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE
        or alignment != NANO3_RECOVERY_PAYLOAD_ALIGNMENT
        or index_offset != NANO3_RECOVERY_PAYLOAD_HEADER_SIZE
        or entry_count != len(NANO3_RECOVERY_PAYLOAD_ROLE_ORDER)
        or padding_byte != NANO3_RECOVERY_PAYLOAD_PADDING_BYTE
        or reserved != b"\x00" * 16
    ):
        raise Nano3RecoveryPayloadError("recovery payload fixed header mismatch")
    if (
        prefix_size != journal_offset
        or prefix_size < header_region_size
        or prefix_size % alignment
        or prefix_size > NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES
        or journal_size < NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES
        or journal_size > NANO3_RECOVERY_RECEIPT_JOURNAL_MAX_BYTES
        or journal_size % alignment
        or prefix_size + journal_size != len(recovery_medium_image_bytes)
    ):
        raise Nano3RecoveryPayloadError("recovery payload prefix/journal geometry mismatch")
    expected_size = _require_integer(
        expected_immutable_payload_prefix_size_bytes,
        "expected immutable prefix size",
        minimum=NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE,
        maximum=NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES,
    )
    if prefix_size != expected_size:
        raise Nano3RecoveryPayloadError("immutable payload prefix size mismatch")
    expected_sha = _require_sha256(
        expected_immutable_payload_prefix_sha256, "expected immutable prefix sha256"
    )
    image_view = memoryview(recovery_medium_image_bytes)
    prefix_view = image_view[:prefix_size]
    prefix_sha = _sha256_view(prefix_view)
    if prefix_sha != expected_sha:
        raise Nano3RecoveryPayloadError("immutable payload prefix SHA-256 mismatch")
    if index_size <= 0 or index_offset + index_size > header_region_size:
        raise Nano3RecoveryPayloadError("recovery payload index geometry is invalid")
    index_bytes = bytes(prefix_view[index_offset : index_offset + index_size])
    if bytes.fromhex(_sha256_view(index_bytes)) != index_sha256:
        raise Nano3RecoveryPayloadError("recovery payload index SHA-256 mismatch")
    index = _decode_canonical_index(index_bytes)
    _require_exact_keys(
        index,
        ("schema", "profile", "layout", "entries", "authorities"),
        "recovery payload index",
    )
    if index["schema"] != NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA:
        raise Nano3RecoveryPayloadError("recovery payload index schema is not admitted")
    if index["profile"] != _profile_mapping(expected):
        raise Nano3RecoveryPayloadError("recovery payload profile binding mismatch")
    layout = index["layout"]
    if not isinstance(layout, dict):
        raise Nano3RecoveryPayloadError("recovery payload layout must be an object")
    layout_keys = (
        "format_version",
        "alignment_bytes",
        "header_region_size_bytes",
        "padding_byte",
        "immutable_payload_prefix_size_bytes",
        "receipt_journal_offset",
        "receipt_journal_size_bytes",
        "receipt_journal_hash_scope",
    )
    _require_exact_keys(layout, layout_keys, "recovery payload layout")
    expected_layout = {
        "format_version": version,
        "alignment_bytes": alignment,
        "header_region_size_bytes": header_region_size,
        "padding_byte": padding_byte,
        "immutable_payload_prefix_size_bytes": prefix_size,
        "receipt_journal_offset": journal_offset,
        "receipt_journal_size_bytes": journal_size,
        "receipt_journal_hash_scope": "excluded-opaque-unverified",
    }
    for key in layout_keys[:-1]:
        _require_integer(layout[key], f"layout.{key}")
    _require_text(layout["receipt_journal_hash_scope"], "layout.journal hash scope")
    if layout != expected_layout:
        raise Nano3RecoveryPayloadError("recovery payload index/header layout mismatch")
    raw_entries = index["entries"]
    if not isinstance(raw_entries, list) or len(raw_entries) != entry_count:
        raise Nano3RecoveryPayloadError("recovery payload entry count mismatch")
    entries = tuple(_parse_entry(value, number) for number, value in enumerate(raw_entries))
    expected_facts = tuple(
        (
            item.role,
            item.filename,
            item.size_bytes,
            item.sha256,
            item.provenance_label,
            item.provenance_record_sha256,
        )
        for item in expected.artifacts
    )
    actual_facts = tuple(
        (
            item.role,
            item.filename,
            item.size_bytes,
            item.sha256,
            item.provenance_label,
            item.provenance_record_sha256,
        )
        for item in entries
    )
    if actual_facts != expected_facts:
        raise Nano3RecoveryPayloadError("entries differ from expected artifacts")
    raw_authorities = index["authorities"]
    if not isinstance(raw_authorities, list):
        raise Nano3RecoveryPayloadError("recovery payload authorities must be an array")
    authorities = tuple(
        _parse_authority(value, number) for number, value in enumerate(raw_authorities)
    )
    if authorities != _authority_facts(expected):
        raise Nano3RecoveryPayloadError("recovery payload authority binding mismatch")
    cursor = header_region_size
    extracted: Dict[str, memoryview] = {}
    for entry in entries:
        if entry.offset != cursor or entry.offset % alignment:
            raise Nano3RecoveryPayloadError(
                f"entry {entry.role!r} overlaps or is non-deterministic"
            )
        if entry.size_bytes > _ROLE_MAX_BYTES[entry.role]:
            raise Nano3RecoveryPayloadError(f"entry {entry.role!r} exceeds its bound")
        end = entry.offset + entry.size_bytes
        if end > prefix_size:
            raise Nano3RecoveryPayloadError(f"entry {entry.role!r} is truncated")
        data_view = prefix_view[entry.offset : end]
        if _sha256_view(data_view) != entry.sha256:
            raise Nano3RecoveryPayloadError(f"entry {entry.role!r} SHA-256 mismatch")
        _reject_known_textual_private_key_markers(data_view, f"recovery payload {entry.role}")
        extracted[entry.role] = data_view
        next_cursor = _align(end)
        if any(byte != padding_byte for byte in prefix_view[end:next_cursor]):
            raise Nano3RecoveryPayloadError(f"padding after {entry.role!r} is non-deterministic")
        cursor = next_cursor
    if cursor != prefix_size:
        raise Nano3RecoveryPayloadError("entries do not exactly fill immutable prefix")
    if any(
        byte != padding_byte for byte in prefix_view[index_offset + index_size : header_region_size]
    ):
        raise Nano3RecoveryPayloadError("header padding is non-deterministic")
    for authority in expected.authorities:
        if extracted[authority.role] != authority.designated_public_key_bytes:
            raise Nano3RecoveryPayloadError(f"{authority.role} designated-public bytes mismatch")
    if _sha256_view(extracted["loader"]) != TRUSTED_READ_LBA_LOADER_SHA256:
        raise Nano3RecoveryPayloadError("recovery payload pinned loader mismatch")
    _validate_instructions(extracted["instructions"])
    _validate_rollback_kdimg(bytes(extracted["rollback"]), expected.rollback)
    return Nano3InspectedRecoveryPayload(
        immutable_payload_prefix_bytes=bytes(prefix_view),
        immutable_payload_prefix_size_bytes=prefix_size,
        immutable_payload_prefix_sha256=prefix_sha,
        receipt_journal_offset=journal_offset,
        receipt_journal_size_bytes=journal_size,
        opaque_unverified_receipt_journal_bytes=bytes(image_view[journal_offset:]),
        entries=entries,
        authorities=authorities,
    )


__all__ = [
    "NANO3_RECOVERY_PAYLOAD_MAGIC",
    "NANO3_RECOVERY_PAYLOAD_VERSION",
    "NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA",
    "NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION",
    "NANO3_ROLLBACK_MODEL_PROFILE_REVISION",
    "NANO3_RECOVERY_ROLLBACK_BOARD_INFO",
    "NANO3_RECOVERY_PAYLOAD_ALIGNMENT",
    "NANO3_RECOVERY_PAYLOAD_ROLE_ORDER",
    "NANO3_RECOVERY_AUTHORITY_ROLE_ORDER",
    "NANO3_RECOVERY_KEY_MATERIAL_SEMANTICS",
    "NANO3_ROOTFS_SLOTS",
    "NANO3_ROOTFS_ERASE_BYTES",
    "NANO3_ROOTFS_UBI_PEB_COUNT",
    "NANO3_ROOTFS_UBI_POPULATED_PEB_COUNT",
    "NANO3_ROOTFS_UBI_RESERVED_PEBS",
    "NANO3_ROOTFS_UBI_VID_HEADER_OFFSET",
    "NANO3_ROOTFS_UBI_DATA_OFFSET",
    "NANO3_ROOTFS_UBI_VOLUME_NAMES",
    "NANO3_RECOVERY_RECEIPT_JOURNAL_DEFAULT_BYTES",
    "Nano3RecoveryPayloadError",
    "Nano3RecoveryPayloadInput",
    "Nano3RecoveryArtifactExpectedBindings",
    "Nano3RecoveryRollbackExpectedBindings",
    "Nano3RecoveryAuthorityExpectedBindings",
    "Nano3RecoveryPayloadExpectedBindings",
    "Nano3RecoveryPayloadEntry",
    "Nano3RecoveryPayloadAuthority",
    "Nano3BuiltRecoveryPayload",
    "Nano3InspectedRecoveryPayload",
    "build_nano3_recovery_payload",
    "inspect_nano3_recovery_payload",
]
