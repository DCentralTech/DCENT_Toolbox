# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure Nano 3 recovery capsule and two-medium evidence verification.

Version two names the immutable payload prefix as an exact byte range and
keeps the trailing receipt journal explicitly opaque.  It verifies canonical
records and detached signatures without performing clock, storage, USB,
network, signing, or control I/O.  Successful verification grants no physical
or operational authority.  Recomputed attestation digests bind the claimed
evidence bytes; they do not authenticate the underlying attestation evidence.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_RECOVERY_CAPSULE_V2_SCHEMA = "dcent.nano3.recovery-capsule.v2"
NANO3_RECOVERY_RECEIPT_V2_SCHEMA = "dcent.nano3.recovery-medium-receipt.v2"
NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA = "dcent.nano3.recovery-predecessor-checkpoint.v2"
NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA = "dcent.nano3.recovery-current-checkpoint.v2"
NANO3_RECOVERY_MEDIUM_ATTESTATION_DOMAIN = "dcent.nano3.recovery-medium-attestation-binding.v2"
NANO3_RECOVERY_MEDIUM_CORRELATION_DOMAIN = "dcent.nano3.recovery-medium-correlation.v2"

NANO3_RECOVERY_CAPSULE_ROLE = "recovery-capsule-authority"
NANO3_RECOVERY_CAPSULE_PURPOSE = "recovery-capsule-structure"
NANO3_RECOVERY_CHECKPOINT_ROLE = "recovery-checkpoint-authority"
NANO3_RECOVERY_PREDECESSOR_PURPOSE = "recovery-predecessor-checkpoint"
NANO3_RECOVERY_CURRENT_PURPOSE = "recovery-current-checkpoint"
NANO3_RECOVERY_RECEIPT_PURPOSE = "immutable-prefix-readback-observation"
NANO3_RECOVERY_MEDIUM_ROLES = ("recovery-primary", "recovery-secondary")
NANO3_RECOVERY_RECEIPT_ROLES = (
    "recovery-primary-observer",
    "recovery-secondary-observer",
)

NANO3_RECOVERY_PAYLOAD_PROFILE = "nano3-recovery-payload-rootfs-ab-v1"
NANO3_RECOVERY_JOURNAL_STATUS = "opaque-unverified"
NANO3_RECOVERY_READ_RANGE_SEMANTICS = "immutable-prefix-only-offset-zero"
NANO3_RECOVERY_INDEPENDENCE_CLASS = "independent-removable-media"
NANO3_RECOVERY_ATTESTATION_METHOD = "fixture-claimed-controller-attestation-v2"
NANO3_RECOVERY_CORRELATION_METHOD = "campaign-scoped-medium-correlation-v2"
NANO3_RECOVERY_READBACK_STATE = "fixture-claimed-complete-bounded-read"
NANO3_RECOVERY_CHECKPOINT_OUTCOME = "fixture-claimed-durable-log-committed"

NANO3_RECOVERY_MAX_RECORD_BYTES = 64 * 1024
NANO3_RECOVERY_MAX_JSON_DEPTH = 10
NANO3_RECOVERY_SIGNATURE_BYTES = 64
NANO3_RECOVERY_PUBLIC_KEY_BYTES = 32
NANO3_RECOVERY_MAX_TTL_SECONDS = 900
NANO3_RECOVERY_ALIGNMENT_BYTES = 4096
NANO3_RECOVERY_PREFIX_MIN_BYTES = 8192
NANO3_RECOVERY_PREFIX_MAX_BYTES = 128 * 1024 * 1024
NANO3_RECOVERY_JOURNAL_MIN_BYTES = 4096
NANO3_RECOVERY_JOURNAL_MAX_BYTES = 8 * 1024 * 1024

_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF
_PLACEHOLDERS = frozenset(
    {"placeholder", "changeme", "todo", "tbd", "unknown", "unset", "none", "null"}
)
_ED25519_FIELD = (1 << 255) - 19
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)


class Nano3RecoveryMediumV2Error(RuntimeError):
    """A v2 recovery record or evidence set failed closed."""


@dataclass(frozen=True)
class Nano3RecoveryRoleAuthorizationV2:
    role: str
    purpose: str
    key_id: str
    public_key_sha256: str


@dataclass(frozen=True)
class Nano3RecoverySignerV2:
    algorithm: str
    key_id: str
    role: str
    purpose: str
    signature_format: str
    detached: bool


@dataclass(frozen=True)
class Nano3RecoveryValidityV2:
    issued_at_utc: int
    observed_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3RecoveryPayloadLayoutV2:
    profile: str
    immutable_payload_prefix_offset_bytes: int
    immutable_payload_prefix_size_bytes: int
    immutable_payload_prefix_sha256: str
    receipt_journal_offset: int
    receipt_journal_size_bytes: int
    receipt_journal_status: str
    read_range_semantics: str


@dataclass(frozen=True)
class Nano3RecoveryReleaseV2:
    manifest_sha256: str
    image_sha256: str
    qualification_record_sha256: str
    release_generation: int


@dataclass(frozen=True)
class Nano3RecoveryTargetV2:
    manufacturer: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_identity_evidence_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryCapsuleV2:
    schema: str
    domain: str
    capsule_id: str
    campaign_id: str
    host_challenge: str
    release: Nano3RecoveryReleaseV2
    target: Nano3RecoveryTargetV2
    payload: Nano3RecoveryPayloadLayoutV2
    independence_class: str
    minimum_verified_copies: int
    manual_brom_recovery_required: bool
    automatic_rollback_proven: bool
    validity: Nano3RecoveryValidityV2
    signer: Nano3RecoverySignerV2


@dataclass(frozen=True)
class Nano3RecoveryPredecessorCheckpointV2:
    schema: str
    domain: str
    checkpoint_id: str
    campaign_id: str
    host_challenge: str
    fixture_asset_id: str
    controller_asset_id: str
    counter_domain: str
    fixture_counter: int
    committed_at_utc: int
    outcome: str
    validity: Nano3RecoveryValidityV2
    signer: Nano3RecoverySignerV2


@dataclass(frozen=True)
class Nano3RecoveryCurrentCheckpointV2:
    schema: str
    domain: str
    checkpoint_id: str
    campaign_id: str
    host_challenge: str
    fixture_asset_id: str
    controller_asset_id: str
    counter_domain: str
    fixture_counter: int
    predecessor_checkpoint_id: str
    predecessor_checkpoint_sha256: str
    predecessor_counter: int
    covered_receipt_count: int
    receipt_sha256s: Tuple[str, str]
    committed_at_utc: int
    outcome: str
    validity: Nano3RecoveryValidityV2
    signer: Nano3RecoverySignerV2


@dataclass(frozen=True)
class Nano3RecoveryMediumIdentityV2:
    role: str
    asset_id: str
    serial: str
    manufacturer: str
    model: str
    correlation_method: str
    medium_correlation_sha256: str
    attestation_id: str
    attestation_method: str
    attestation_evidence_sha256: str
    attestation_binding_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryReadbackV2:
    acquisition_id: str
    acquired_at_utc: int
    acquisition_digest: str
    read_offset_bytes: int
    bytes_read_back: int
    readback_sha256: str
    immutable_payload_prefix_offset_bytes: int
    immutable_payload_prefix_size_bytes: int
    immutable_payload_prefix_sha256: str
    receipt_journal_offset: int
    receipt_journal_size_bytes: int
    receipt_journal_status: str
    completion_state: str


@dataclass(frozen=True)
class Nano3RecoveryCheckpointReferencesV2:
    predecessor_checkpoint_id: str
    predecessor_checkpoint_sha256: str
    current_checkpoint_id: str


@dataclass(frozen=True)
class Nano3RecoveryMediumReceiptV2:
    schema: str
    domain: str
    receipt_id: str
    capsule_sha256: str
    campaign_id: str
    medium: Nano3RecoveryMediumIdentityV2
    fixture_asset_id: str
    controller_asset_id: str
    counter_domain: str
    fixture_counter: int
    session_id: str
    host_challenge: str
    checkpoints: Nano3RecoveryCheckpointReferencesV2
    readback: Nano3RecoveryReadbackV2
    validity: Nano3RecoveryValidityV2
    signer: Nano3RecoverySignerV2


@dataclass(frozen=True)
class Nano3RecoveryMediumSetV2ExpectedBindings:
    capsule: Nano3RecoveryCapsuleV2
    capsule_authorization: Nano3RecoveryRoleAuthorizationV2
    predecessor_checkpoint: Nano3RecoveryPredecessorCheckpointV2
    predecessor_checkpoint_authorization: Nano3RecoveryRoleAuthorizationV2
    current_checkpoint: Nano3RecoveryCurrentCheckpointV2
    current_checkpoint_authorization: Nano3RecoveryRoleAuthorizationV2
    receipts: Tuple[Nano3RecoveryMediumReceiptV2, Nano3RecoveryMediumReceiptV2]
    receipt_authorizations: Tuple[
        Nano3RecoveryRoleAuthorizationV2,
        Nano3RecoveryRoleAuthorizationV2,
    ]


@dataclass(frozen=True)
class Nano3RecoveryMediumSetV2Verification:
    capsule: Nano3RecoveryCapsuleV2
    capsule_sha256: str
    predecessor_checkpoint: Nano3RecoveryPredecessorCheckpointV2
    predecessor_checkpoint_sha256: str
    current_checkpoint: Nano3RecoveryCurrentCheckpointV2
    current_checkpoint_sha256: str
    receipts: Tuple[Nano3RecoveryMediumReceiptV2, Nano3RecoveryMediumReceiptV2]
    receipt_sha256s: Tuple[str, str]
    verification_time_utc: int
    trusted_time_proven: bool = field(default=False, init=False)
    capsule_key_trusted: bool = field(default=False, init=False)
    checkpoint_key_trusted: bool = field(default=False, init=False)
    receipt_keys_trusted: bool = field(default=False, init=False)
    fixture_keys_trusted: bool = field(default=False, init=False)
    medium_attestation_evidence_authenticity_proven: bool = field(default=False, init=False)
    physical_medium_identity_proven: bool = field(default=False, init=False)
    physical_media_distinctness_proven: bool = field(default=False, init=False)
    immutable_prefix_readback_authenticity_proven: bool = field(default=False, init=False)
    physical_readback_proven: bool = field(default=False, init=False)
    physical_durability_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    checkpoint_persistence_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical(value: Mapping[str, object], context: str) -> bytes:
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3RecoveryMediumV2Error(f"{context} cannot be canonicalized: {exc}") from exc
    return (text + "\n").encode("ascii")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3RecoveryMediumV2Error(f"record repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3RecoveryMediumV2Error(f"record contains non-integer number {value!r}")


def _depth_guard(raw: bytes) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > NANO3_RECOVERY_MAX_JSON_DEPTH:
                raise Nano3RecoveryMediumV2Error("record nesting exceeds admitted depth")
        elif byte in (0x7D, 0x5D):
            depth -= 1


def _load(raw: bytes, context: str) -> Dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= NANO3_RECOVERY_MAX_RECORD_BYTES:
        raise Nano3RecoveryMediumV2Error(f"{context} must be bounded immutable bytes")
    _depth_guard(raw)
    try:
        value = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3RecoveryMediumV2Error:
        raise
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3RecoveryMediumV2Error(f"{context} is invalid canonical JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise Nano3RecoveryMediumV2Error(f"{context} must be an object")
    if _canonical(value, context) != raw:
        raise Nano3RecoveryMediumV2Error(f"{context} is not canonical ASCII JSON")
    return value


def _keys(value: Mapping[str, object], expected: Sequence[str], context: str) -> None:
    actual = set(value)
    wanted = set(expected)
    if actual != wanted:
        raise Nano3RecoveryMediumV2Error(
            f"{context} keys mismatch: missing={sorted(wanted - actual)}, "
            f"unknown={sorted(actual - wanted)}"
        )


def _object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3RecoveryMediumV2Error(f"{context} must be an object")
    return value


def _array(value: object, context: str, length: int) -> Sequence[object]:
    if not isinstance(value, list) or len(value) != length:
        raise Nano3RecoveryMediumV2Error(f"{context} must be an exact {length}-item array")
    return value


def _token(value: object, context: str, maximum: int = 160) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or any(ord(char) < 0x21 or ord(char) > 0x7E for char in value)
        or value.lower().strip("-_.") in _PLACEHOLDERS
    ):
        raise Nano3RecoveryMediumV2Error(
            f"{context} must be bounded printable non-placeholder ASCII without whitespace"
        )
    return value


def _claim(value: object, expected: str, context: str) -> str:
    result = _token(value, context)
    if result != expected:
        raise Nano3RecoveryMediumV2Error(f"{context} must be exactly {expected!r}")
    return result


def _sha(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or value == "0" * 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise Nano3RecoveryMediumV2Error(f"{context} must be nonzero lowercase SHA-256")
    return value


def _key_id(value: object, context: str) -> str:
    result = _token(value, context, 80)
    if not result.startswith("ed25519-sha256:"):
        raise Nano3RecoveryMediumV2Error(f"{context} must be an Ed25519 key ID")
    _sha(result.removeprefix("ed25519-sha256:"), context)
    return result


def _uuid(value: object, context: str) -> str:
    text = _token(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3RecoveryMediumV2Error(f"{context} must be a canonical UUID") from exc
    if not parsed.int or str(parsed) != text:
        raise Nano3RecoveryMediumV2Error(f"{context} must be a nonzero canonical UUID")
    return text


def _integer(value: object, context: str, minimum: int = 0, maximum: int = _MAX_INTEGER) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3RecoveryMediumV2Error(f"{context} must be an integer in {minimum}..{maximum}")
    return value


def _boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise Nano3RecoveryMediumV2Error(f"{context} must be a JSON boolean")
    return value


def _unique(values: Sequence[object], context: str) -> None:
    if len(values) != len(set(values)):
        raise Nano3RecoveryMediumV2Error(f"{context} must be pairwise distinct")


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    denominator_x = (1 + product) % _ED25519_FIELD
    denominator_y = (1 - product) % _ED25519_FIELD
    if denominator_x == 0 or denominator_y == 0:
        raise Nano3RecoveryMediumV2Error("Ed25519 public encoding has singular group arithmetic")
    x3 = (x1 * y2 + y1 * x2) * pow(denominator_x, _ED25519_FIELD - 2, _ED25519_FIELD)
    y3 = (y1 * y2 + x1 * x2) * pow(denominator_y, _ED25519_FIELD - 2, _ED25519_FIELD)
    return x3 % _ED25519_FIELD, y3 % _ED25519_FIELD


def _ed25519_multiply(scalar: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_ed25519_public_encoding(encoded: bytes, context: str) -> None:
    """Require a canonical nonidentity point in the prime-order subgroup."""

    if type(encoded) is not bytes or len(encoded) != NANO3_RECOVERY_PUBLIC_KEY_BYTES:
        raise Nano3RecoveryMediumV2Error(f"{context} must be exactly 32 raw bytes")
    encoded_value = int.from_bytes(encoded, "little")
    sign = encoded_value >> 255
    y = encoded_value & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3RecoveryMediumV2Error(f"{context} is a non-canonical Ed25519 encoding")
    y_squared = y * y % _ED25519_FIELD
    numerator = (y_squared - 1) % _ED25519_FIELD
    denominator = (_ED25519_D * y_squared + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3RecoveryMediumV2Error(f"{context} is not an Ed25519 curve point")
    x_squared = numerator * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x_squared, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x_squared:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x_squared:
        raise Nano3RecoveryMediumV2Error(f"{context} is not an Ed25519 curve point")
    if x == 0 and sign:
        raise Nano3RecoveryMediumV2Error(f"{context} uses a non-canonical Ed25519 sign bit")
    if x & 1 != sign:
        x = _ED25519_FIELD - x
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3RecoveryMediumV2Error(f"{context} is a small-order Ed25519 point")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3RecoveryMediumV2Error(f"{context} is not in the prime-order Ed25519 subgroup")


def _validate_ed25519_signature_encoding(signature: bytes, context: str) -> None:
    if type(signature) is not bytes or len(signature) != NANO3_RECOVERY_SIGNATURE_BYTES:
        raise Nano3RecoveryMediumV2Error(
            f"{context} must be exactly 64 raw bytes for a detached signature"
        )
    _validate_ed25519_public_encoding(signature[:32], f"{context}.R")
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3RecoveryMediumV2Error(f"{context}.S is not a canonical Ed25519 scalar")


def _signer_mapping(value: Nano3RecoverySignerV2) -> Dict[str, object]:
    return {
        "algorithm": value.algorithm,
        "key_id": value.key_id,
        "role": value.role,
        "purpose": value.purpose,
        "signature_format": value.signature_format,
        "detached": value.detached,
    }


def _parse_signer(value: object, context: str) -> Nano3RecoverySignerV2:
    item = _object(value, context)
    _keys(item, ("algorithm", "key_id", "role", "purpose", "signature_format", "detached"), context)
    result = Nano3RecoverySignerV2(
        algorithm=_claim(item["algorithm"], "ed25519", f"{context}.algorithm"),
        key_id=_key_id(item["key_id"], f"{context}.key_id"),
        role=_token(item["role"], f"{context}.role"),
        purpose=_token(item["purpose"], f"{context}.purpose"),
        signature_format=_claim(
            item["signature_format"], "detached-raw-64", f"{context}.signature_format"
        ),
        detached=_boolean(item["detached"], f"{context}.detached"),
    )
    if not result.detached:
        raise Nano3RecoveryMediumV2Error(f"{context} must declare detached=true")
    return result


def _validity_mapping(value: Nano3RecoveryValidityV2) -> Dict[str, object]:
    return {
        "issued_at_utc": value.issued_at_utc,
        "observed_at_utc": value.observed_at_utc,
        "expires_at_utc": value.expires_at_utc,
    }


def _parse_validity(value: object, context: str) -> Nano3RecoveryValidityV2:
    item = _object(value, context)
    _keys(item, ("issued_at_utc", "observed_at_utc", "expires_at_utc"), context)
    result = Nano3RecoveryValidityV2(
        issued_at_utc=_integer(item["issued_at_utc"], f"{context}.issued_at_utc", 1),
        observed_at_utc=_integer(item["observed_at_utc"], f"{context}.observed_at_utc", 1),
        expires_at_utc=_integer(item["expires_at_utc"], f"{context}.expires_at_utc", 1),
    )
    if not result.issued_at_utc <= result.observed_at_utc < result.expires_at_utc:
        raise Nano3RecoveryMediumV2Error(f"{context} must satisfy issued <= observed < expires")
    if result.expires_at_utc - result.issued_at_utc > NANO3_RECOVERY_MAX_TTL_SECONDS:
        raise Nano3RecoveryMediumV2Error(f"{context} TTL exceeds fixed maximum")
    return result


def _fresh(validity: Nano3RecoveryValidityV2, now: int, context: str) -> None:
    if now < validity.issued_at_utc or now < validity.observed_at_utc:
        raise Nano3RecoveryMediumV2Error(f"{context} is not yet valid")
    if now >= validity.expires_at_utc:
        raise Nano3RecoveryMediumV2Error(f"{context} is expired")


def _layout_mapping(value: Nano3RecoveryPayloadLayoutV2) -> Dict[str, object]:
    return {
        "profile": value.profile,
        "immutable_payload_prefix_offset_bytes": value.immutable_payload_prefix_offset_bytes,
        "immutable_payload_prefix_size_bytes": value.immutable_payload_prefix_size_bytes,
        "immutable_payload_prefix_sha256": value.immutable_payload_prefix_sha256,
        "receipt_journal_offset": value.receipt_journal_offset,
        "receipt_journal_size_bytes": value.receipt_journal_size_bytes,
        "receipt_journal_status": value.receipt_journal_status,
        "read_range_semantics": value.read_range_semantics,
    }


def _parse_layout(value: object, context: str) -> Nano3RecoveryPayloadLayoutV2:
    item = _object(value, context)
    _keys(item, tuple(Nano3RecoveryPayloadLayoutV2.__dataclass_fields__), context)
    result = Nano3RecoveryPayloadLayoutV2(
        profile=_claim(item["profile"], NANO3_RECOVERY_PAYLOAD_PROFILE, f"{context}.profile"),
        immutable_payload_prefix_offset_bytes=_integer(
            item["immutable_payload_prefix_offset_bytes"],
            f"{context}.immutable_payload_prefix_offset_bytes",
            0,
            0,
        ),
        immutable_payload_prefix_size_bytes=_integer(
            item["immutable_payload_prefix_size_bytes"],
            f"{context}.immutable_payload_prefix_size_bytes",
            NANO3_RECOVERY_PREFIX_MIN_BYTES,
            NANO3_RECOVERY_PREFIX_MAX_BYTES,
        ),
        immutable_payload_prefix_sha256=_sha(
            item["immutable_payload_prefix_sha256"],
            f"{context}.immutable_payload_prefix_sha256",
        ),
        receipt_journal_offset=_integer(
            item["receipt_journal_offset"], f"{context}.receipt_journal_offset", 1
        ),
        receipt_journal_size_bytes=_integer(
            item["receipt_journal_size_bytes"],
            f"{context}.receipt_journal_size_bytes",
            NANO3_RECOVERY_JOURNAL_MIN_BYTES,
            NANO3_RECOVERY_JOURNAL_MAX_BYTES,
        ),
        receipt_journal_status=_claim(
            item["receipt_journal_status"],
            NANO3_RECOVERY_JOURNAL_STATUS,
            f"{context}.receipt_journal_status",
        ),
        read_range_semantics=_claim(
            item["read_range_semantics"],
            NANO3_RECOVERY_READ_RANGE_SEMANTICS,
            f"{context}.read_range_semantics",
        ),
    )
    if (
        result.receipt_journal_offset != result.immutable_payload_prefix_size_bytes
        or result.immutable_payload_prefix_size_bytes % NANO3_RECOVERY_ALIGNMENT_BYTES
        or result.receipt_journal_size_bytes % NANO3_RECOVERY_ALIGNMENT_BYTES
    ):
        raise Nano3RecoveryMediumV2Error(
            f"{context} immutable-prefix/journal geometry is not admitted"
        )
    return result


def _release_mapping(value: Nano3RecoveryReleaseV2) -> Dict[str, object]:
    return {
        "manifest_sha256": value.manifest_sha256,
        "image_sha256": value.image_sha256,
        "qualification_record_sha256": value.qualification_record_sha256,
        "release_generation": value.release_generation,
    }


def _parse_release(value: object, context: str) -> Nano3RecoveryReleaseV2:
    item = _object(value, context)
    _keys(item, tuple(Nano3RecoveryReleaseV2.__dataclass_fields__), context)
    return Nano3RecoveryReleaseV2(
        manifest_sha256=_sha(item["manifest_sha256"], f"{context}.manifest_sha256"),
        image_sha256=_sha(item["image_sha256"], f"{context}.image_sha256"),
        qualification_record_sha256=_sha(
            item["qualification_record_sha256"], f"{context}.qualification_record_sha256"
        ),
        release_generation=_integer(item["release_generation"], f"{context}.release_generation", 1),
    )


def _target_mapping(value: Nano3RecoveryTargetV2) -> Dict[str, object]:
    return {
        "manufacturer": value.manufacturer,
        "model": value.model,
        "model_profile_revision": value.model_profile_revision,
        "hardware_revision": value.hardware_revision,
        "unit_asset_id": value.unit_asset_id,
        "manufacturer_identity_evidence_sha256": value.manufacturer_identity_evidence_sha256,
    }


def _parse_target(value: object, context: str) -> Nano3RecoveryTargetV2:
    item = _object(value, context)
    _keys(item, tuple(Nano3RecoveryTargetV2.__dataclass_fields__), context)
    manufacturer = _token(item["manufacturer"], f"{context}.manufacturer")
    model = _token(item["model"], f"{context}.model")
    if manufacturer != "canaan" or model != "avalon-nano3":
        raise Nano3RecoveryMediumV2Error(f"{context} is not the exact Canaan Avalon Nano 3")
    return Nano3RecoveryTargetV2(
        manufacturer=manufacturer,
        model=model,
        model_profile_revision=_token(
            item["model_profile_revision"], f"{context}.model_profile_revision"
        ),
        hardware_revision=_token(item["hardware_revision"], f"{context}.hardware_revision"),
        unit_asset_id=_token(item["unit_asset_id"], f"{context}.unit_asset_id"),
        manufacturer_identity_evidence_sha256=_sha(
            item["manufacturer_identity_evidence_sha256"],
            f"{context}.manufacturer_identity_evidence_sha256",
        ),
    )


def _capsule_mapping(value: Nano3RecoveryCapsuleV2) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "domain": value.domain,
        "capsule_id": value.capsule_id,
        "campaign_id": value.campaign_id,
        "host_challenge": value.host_challenge,
        "release": _release_mapping(value.release),
        "target": _target_mapping(value.target),
        "payload": _layout_mapping(value.payload),
        "independence_class": value.independence_class,
        "minimum_verified_copies": value.minimum_verified_copies,
        "manual_brom_recovery_required": value.manual_brom_recovery_required,
        "automatic_rollback_proven": value.automatic_rollback_proven,
        "validity": _validity_mapping(value.validity),
        "signer": _signer_mapping(value.signer),
    }


def parse_nano3_recovery_capsule_v2(raw: bytes) -> Nano3RecoveryCapsuleV2:
    root = _load(raw, "recovery capsule v2")
    if (
        root.get("schema") != NANO3_RECOVERY_CAPSULE_V2_SCHEMA
        or root.get("domain") != NANO3_RECOVERY_CAPSULE_V2_SCHEMA
    ):
        raise Nano3RecoveryMediumV2Error("legacy or unknown recovery capsule schema is refused")
    _keys(root, tuple(Nano3RecoveryCapsuleV2.__dataclass_fields__), "recovery capsule v2")
    signer = _parse_signer(root["signer"], "recovery capsule v2.signer")
    if (
        signer.role != NANO3_RECOVERY_CAPSULE_ROLE
        or signer.purpose != NANO3_RECOVERY_CAPSULE_PURPOSE
    ):
        raise Nano3RecoveryMediumV2Error("recovery capsule signer role/purpose mismatch")
    minimum = _integer(root["minimum_verified_copies"], "capsule.minimum_verified_copies", 2, 2)
    manual = _boolean(
        root["manual_brom_recovery_required"], "capsule.manual_brom_recovery_required"
    )
    automatic = _boolean(root["automatic_rollback_proven"], "capsule.automatic_rollback_proven")
    if not manual or automatic:
        raise Nano3RecoveryMediumV2Error(
            "capsule must require manual BROM and deny automatic rollback proof"
        )
    return Nano3RecoveryCapsuleV2(
        schema=NANO3_RECOVERY_CAPSULE_V2_SCHEMA,
        domain=NANO3_RECOVERY_CAPSULE_V2_SCHEMA,
        capsule_id=_uuid(root["capsule_id"], "capsule.capsule_id"),
        campaign_id=_uuid(root["campaign_id"], "capsule.campaign_id"),
        host_challenge=_sha(root["host_challenge"], "capsule.host_challenge"),
        release=_parse_release(root["release"], "capsule.release"),
        target=_parse_target(root["target"], "capsule.target"),
        payload=_parse_layout(root["payload"], "capsule.payload"),
        independence_class=_claim(
            root["independence_class"],
            NANO3_RECOVERY_INDEPENDENCE_CLASS,
            "capsule.independence_class",
        ),
        minimum_verified_copies=minimum,
        manual_brom_recovery_required=manual,
        automatic_rollback_proven=automatic,
        validity=_parse_validity(root["validity"], "capsule.validity"),
        signer=signer,
    )


def build_nano3_recovery_capsule_v2(*, capsule: Nano3RecoveryCapsuleV2) -> bytes:
    if type(capsule) is not Nano3RecoveryCapsuleV2:
        raise Nano3RecoveryMediumV2Error("typed recovery capsule v2 is required")
    raw = _canonical(_capsule_mapping(capsule), "recovery capsule v2")
    parse_nano3_recovery_capsule_v2(raw)
    return raw


def _predecessor_mapping(value: Nano3RecoveryPredecessorCheckpointV2) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "domain": value.domain,
        "checkpoint_id": value.checkpoint_id,
        "campaign_id": value.campaign_id,
        "host_challenge": value.host_challenge,
        "fixture_asset_id": value.fixture_asset_id,
        "controller_asset_id": value.controller_asset_id,
        "counter_domain": value.counter_domain,
        "fixture_counter": value.fixture_counter,
        "committed_at_utc": value.committed_at_utc,
        "outcome": value.outcome,
        "validity": _validity_mapping(value.validity),
        "signer": _signer_mapping(value.signer),
    }


def parse_nano3_recovery_predecessor_checkpoint_v2(
    raw: bytes,
) -> Nano3RecoveryPredecessorCheckpointV2:
    root = _load(raw, "recovery predecessor checkpoint v2")
    if (
        root.get("schema") != NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA
        or root.get("domain") != NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA
    ):
        raise Nano3RecoveryMediumV2Error("legacy or unknown predecessor checkpoint is refused")
    _keys(
        root,
        tuple(Nano3RecoveryPredecessorCheckpointV2.__dataclass_fields__),
        "recovery predecessor checkpoint v2",
    )
    signer = _parse_signer(root["signer"], "predecessor checkpoint.signer")
    if (
        signer.role != NANO3_RECOVERY_CHECKPOINT_ROLE
        or signer.purpose != NANO3_RECOVERY_PREDECESSOR_PURPOSE
    ):
        raise Nano3RecoveryMediumV2Error("predecessor checkpoint signer role/purpose mismatch")
    return Nano3RecoveryPredecessorCheckpointV2(
        schema=NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA,
        domain=NANO3_RECOVERY_PREDECESSOR_CHECKPOINT_V2_SCHEMA,
        checkpoint_id=_uuid(root["checkpoint_id"], "predecessor.checkpoint_id"),
        campaign_id=_uuid(root["campaign_id"], "predecessor.campaign_id"),
        host_challenge=_sha(root["host_challenge"], "predecessor.host_challenge"),
        fixture_asset_id=_token(root["fixture_asset_id"], "predecessor.fixture_asset_id"),
        controller_asset_id=_token(root["controller_asset_id"], "predecessor.controller_asset_id"),
        counter_domain=_token(root["counter_domain"], "predecessor.counter_domain"),
        fixture_counter=_integer(
            root["fixture_counter"], "predecessor.fixture_counter", 0, _MAX_INTEGER - 2
        ),
        committed_at_utc=_integer(root["committed_at_utc"], "predecessor.committed_at_utc", 1),
        outcome=_claim(root["outcome"], NANO3_RECOVERY_CHECKPOINT_OUTCOME, "predecessor.outcome"),
        validity=_parse_validity(root["validity"], "predecessor.validity"),
        signer=signer,
    )


def build_nano3_recovery_predecessor_checkpoint_v2(
    *, checkpoint: Nano3RecoveryPredecessorCheckpointV2
) -> bytes:
    if type(checkpoint) is not Nano3RecoveryPredecessorCheckpointV2:
        raise Nano3RecoveryMediumV2Error("typed predecessor checkpoint v2 is required")
    raw = _canonical(_predecessor_mapping(checkpoint), "recovery predecessor checkpoint v2")
    parse_nano3_recovery_predecessor_checkpoint_v2(raw)
    return raw


def _current_mapping(value: Nano3RecoveryCurrentCheckpointV2) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "domain": value.domain,
        "checkpoint_id": value.checkpoint_id,
        "campaign_id": value.campaign_id,
        "host_challenge": value.host_challenge,
        "fixture_asset_id": value.fixture_asset_id,
        "controller_asset_id": value.controller_asset_id,
        "counter_domain": value.counter_domain,
        "fixture_counter": value.fixture_counter,
        "predecessor_checkpoint_id": value.predecessor_checkpoint_id,
        "predecessor_checkpoint_sha256": value.predecessor_checkpoint_sha256,
        "predecessor_counter": value.predecessor_counter,
        "covered_receipt_count": value.covered_receipt_count,
        "receipt_sha256s": list(value.receipt_sha256s),
        "committed_at_utc": value.committed_at_utc,
        "outcome": value.outcome,
        "validity": _validity_mapping(value.validity),
        "signer": _signer_mapping(value.signer),
    }


def parse_nano3_recovery_current_checkpoint_v2(raw: bytes) -> Nano3RecoveryCurrentCheckpointV2:
    root = _load(raw, "recovery current checkpoint v2")
    if (
        root.get("schema") != NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA
        or root.get("domain") != NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA
    ):
        raise Nano3RecoveryMediumV2Error("legacy or unknown current checkpoint is refused")
    _keys(
        root,
        tuple(Nano3RecoveryCurrentCheckpointV2.__dataclass_fields__),
        "recovery current checkpoint v2",
    )
    signer = _parse_signer(root["signer"], "current checkpoint.signer")
    if (
        signer.role != NANO3_RECOVERY_CHECKPOINT_ROLE
        or signer.purpose != NANO3_RECOVERY_CURRENT_PURPOSE
    ):
        raise Nano3RecoveryMediumV2Error("current checkpoint signer role/purpose mismatch")
    hashes = tuple(
        _sha(item, f"current.receipt_sha256s[{index}]")
        for index, item in enumerate(_array(root["receipt_sha256s"], "current.receipt_sha256s", 2))
    )
    _unique(hashes, "current checkpoint receipt hashes")
    return Nano3RecoveryCurrentCheckpointV2(
        schema=NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA,
        domain=NANO3_RECOVERY_CURRENT_CHECKPOINT_V2_SCHEMA,
        checkpoint_id=_uuid(root["checkpoint_id"], "current.checkpoint_id"),
        campaign_id=_uuid(root["campaign_id"], "current.campaign_id"),
        host_challenge=_sha(root["host_challenge"], "current.host_challenge"),
        fixture_asset_id=_token(root["fixture_asset_id"], "current.fixture_asset_id"),
        controller_asset_id=_token(root["controller_asset_id"], "current.controller_asset_id"),
        counter_domain=_token(root["counter_domain"], "current.counter_domain"),
        fixture_counter=_integer(root["fixture_counter"], "current.fixture_counter", 2),
        predecessor_checkpoint_id=_uuid(
            root["predecessor_checkpoint_id"], "current.predecessor_checkpoint_id"
        ),
        predecessor_checkpoint_sha256=_sha(
            root["predecessor_checkpoint_sha256"], "current.predecessor_checkpoint_sha256"
        ),
        predecessor_counter=_integer(root["predecessor_counter"], "current.predecessor_counter", 0),
        covered_receipt_count=_integer(
            root["covered_receipt_count"], "current.covered_receipt_count", 2, 2
        ),
        receipt_sha256s=(hashes[0], hashes[1]),
        committed_at_utc=_integer(root["committed_at_utc"], "current.committed_at_utc", 1),
        outcome=_claim(root["outcome"], NANO3_RECOVERY_CHECKPOINT_OUTCOME, "current.outcome"),
        validity=_parse_validity(root["validity"], "current.validity"),
        signer=signer,
    )


def build_nano3_recovery_current_checkpoint_v2(
    *, checkpoint: Nano3RecoveryCurrentCheckpointV2
) -> bytes:
    if type(checkpoint) is not Nano3RecoveryCurrentCheckpointV2:
        raise Nano3RecoveryMediumV2Error("typed current checkpoint v2 is required")
    raw = _canonical(_current_mapping(checkpoint), "recovery current checkpoint v2")
    parse_nano3_recovery_current_checkpoint_v2(raw)
    return raw


def nano3_recovery_medium_attestation_binding_sha256(
    *,
    campaign_id: str,
    role: str,
    asset_id: str,
    serial: str,
    manufacturer: str,
    model: str,
    attestation_id: str,
    attestation_evidence_sha256: str,
) -> str:
    value = {
        "campaign_id": campaign_id,
        "role": role,
        "asset_id": asset_id,
        "serial": serial,
        "manufacturer": manufacturer,
        "model": model,
        "attestation_id": attestation_id,
        "attestation_method": NANO3_RECOVERY_ATTESTATION_METHOD,
        "attestation_evidence_sha256": attestation_evidence_sha256,
    }
    return hashlib.sha256(
        (NANO3_RECOVERY_MEDIUM_ATTESTATION_DOMAIN + "\x00").encode("ascii")
        + _canonical(value, NANO3_RECOVERY_MEDIUM_ATTESTATION_DOMAIN)
    ).hexdigest()


def nano3_recovery_medium_correlation_sha256(
    *,
    campaign_id: str,
    role: str,
    asset_id: str,
    serial: str,
    manufacturer: str,
    model: str,
    attestation_binding_sha256: str,
) -> str:
    value = {
        "campaign_id": campaign_id,
        "role": role,
        "asset_id": asset_id,
        "serial": serial,
        "manufacturer": manufacturer,
        "model": model,
        "correlation_method": NANO3_RECOVERY_CORRELATION_METHOD,
        "attestation_binding_sha256": attestation_binding_sha256,
    }
    return hashlib.sha256(
        (NANO3_RECOVERY_MEDIUM_CORRELATION_DOMAIN + "\x00").encode("ascii")
        + _canonical(value, NANO3_RECOVERY_MEDIUM_CORRELATION_DOMAIN)
    ).hexdigest()


def _medium_mapping(value: Nano3RecoveryMediumIdentityV2) -> Dict[str, object]:
    return {
        "role": value.role,
        "asset_id": value.asset_id,
        "serial": value.serial,
        "manufacturer": value.manufacturer,
        "model": value.model,
        "correlation_method": value.correlation_method,
        "medium_correlation_sha256": value.medium_correlation_sha256,
        "attestation_id": value.attestation_id,
        "attestation_method": value.attestation_method,
        "attestation_evidence_sha256": value.attestation_evidence_sha256,
        "attestation_binding_sha256": value.attestation_binding_sha256,
    }


def _parse_medium(value: object, context: str) -> Nano3RecoveryMediumIdentityV2:
    item = _object(value, context)
    _keys(item, tuple(Nano3RecoveryMediumIdentityV2.__dataclass_fields__), context)
    role = _token(item["role"], f"{context}.role")
    if role not in NANO3_RECOVERY_MEDIUM_ROLES:
        raise Nano3RecoveryMediumV2Error(f"{context}.role is not admitted")
    result = Nano3RecoveryMediumIdentityV2(
        role=role,
        asset_id=_token(item["asset_id"], f"{context}.asset_id"),
        serial=_token(item["serial"], f"{context}.serial"),
        manufacturer=_token(item["manufacturer"], f"{context}.manufacturer"),
        model=_token(item["model"], f"{context}.model"),
        correlation_method=_claim(
            item["correlation_method"],
            NANO3_RECOVERY_CORRELATION_METHOD,
            f"{context}.correlation_method",
        ),
        medium_correlation_sha256=_sha(
            item["medium_correlation_sha256"], f"{context}.medium_correlation_sha256"
        ),
        attestation_id=_uuid(item["attestation_id"], f"{context}.attestation_id"),
        attestation_method=_claim(
            item["attestation_method"],
            NANO3_RECOVERY_ATTESTATION_METHOD,
            f"{context}.attestation_method",
        ),
        attestation_evidence_sha256=_sha(
            item["attestation_evidence_sha256"], f"{context}.attestation_evidence_sha256"
        ),
        attestation_binding_sha256=_sha(
            item["attestation_binding_sha256"], f"{context}.attestation_binding_sha256"
        ),
    )
    return result


def _readback_mapping(value: Nano3RecoveryReadbackV2) -> Dict[str, object]:
    return {
        "acquisition_id": value.acquisition_id,
        "acquired_at_utc": value.acquired_at_utc,
        "acquisition_digest": value.acquisition_digest,
        "read_offset_bytes": value.read_offset_bytes,
        "bytes_read_back": value.bytes_read_back,
        "readback_sha256": value.readback_sha256,
        "immutable_payload_prefix_offset_bytes": value.immutable_payload_prefix_offset_bytes,
        "immutable_payload_prefix_size_bytes": value.immutable_payload_prefix_size_bytes,
        "immutable_payload_prefix_sha256": value.immutable_payload_prefix_sha256,
        "receipt_journal_offset": value.receipt_journal_offset,
        "receipt_journal_size_bytes": value.receipt_journal_size_bytes,
        "receipt_journal_status": value.receipt_journal_status,
        "completion_state": value.completion_state,
    }


def _parse_readback(value: object, context: str) -> Nano3RecoveryReadbackV2:
    item = _object(value, context)
    _keys(item, tuple(Nano3RecoveryReadbackV2.__dataclass_fields__), context)
    result = Nano3RecoveryReadbackV2(
        acquisition_id=_uuid(item["acquisition_id"], f"{context}.acquisition_id"),
        acquired_at_utc=_integer(item["acquired_at_utc"], f"{context}.acquired_at_utc", 1),
        acquisition_digest=_sha(item["acquisition_digest"], f"{context}.acquisition_digest"),
        read_offset_bytes=_integer(item["read_offset_bytes"], f"{context}.read_offset_bytes", 0, 0),
        bytes_read_back=_integer(
            item["bytes_read_back"],
            f"{context}.bytes_read_back",
            NANO3_RECOVERY_PREFIX_MIN_BYTES,
            NANO3_RECOVERY_PREFIX_MAX_BYTES,
        ),
        readback_sha256=_sha(item["readback_sha256"], f"{context}.readback_sha256"),
        immutable_payload_prefix_offset_bytes=_integer(
            item["immutable_payload_prefix_offset_bytes"],
            f"{context}.immutable_payload_prefix_offset_bytes",
            0,
            0,
        ),
        immutable_payload_prefix_size_bytes=_integer(
            item["immutable_payload_prefix_size_bytes"],
            f"{context}.immutable_payload_prefix_size_bytes",
            NANO3_RECOVERY_PREFIX_MIN_BYTES,
            NANO3_RECOVERY_PREFIX_MAX_BYTES,
        ),
        immutable_payload_prefix_sha256=_sha(
            item["immutable_payload_prefix_sha256"], f"{context}.immutable_payload_prefix_sha256"
        ),
        receipt_journal_offset=_integer(
            item["receipt_journal_offset"], f"{context}.receipt_journal_offset", 1
        ),
        receipt_journal_size_bytes=_integer(
            item["receipt_journal_size_bytes"],
            f"{context}.receipt_journal_size_bytes",
            NANO3_RECOVERY_JOURNAL_MIN_BYTES,
            NANO3_RECOVERY_JOURNAL_MAX_BYTES,
        ),
        receipt_journal_status=_claim(
            item["receipt_journal_status"],
            NANO3_RECOVERY_JOURNAL_STATUS,
            f"{context}.receipt_journal_status",
        ),
        completion_state=_claim(
            item["completion_state"], NANO3_RECOVERY_READBACK_STATE, f"{context}.completion_state"
        ),
    )
    if not (
        result.read_offset_bytes == result.immutable_payload_prefix_offset_bytes == 0
        and result.bytes_read_back == result.immutable_payload_prefix_size_bytes
        and result.readback_sha256 == result.immutable_payload_prefix_sha256
        and result.receipt_journal_offset == result.immutable_payload_prefix_size_bytes
        and result.immutable_payload_prefix_size_bytes % NANO3_RECOVERY_ALIGNMENT_BYTES == 0
        and result.receipt_journal_size_bytes % NANO3_RECOVERY_ALIGNMENT_BYTES == 0
    ):
        raise Nano3RecoveryMediumV2Error(
            f"{context} must describe exactly bounded immutable-prefix read [0,prefix_size)"
        )
    return result


def _checkpoint_refs_mapping(value: Nano3RecoveryCheckpointReferencesV2) -> Dict[str, object]:
    return {
        "predecessor_checkpoint_id": value.predecessor_checkpoint_id,
        "predecessor_checkpoint_sha256": value.predecessor_checkpoint_sha256,
        "current_checkpoint_id": value.current_checkpoint_id,
    }


def _parse_checkpoint_refs(value: object, context: str) -> Nano3RecoveryCheckpointReferencesV2:
    item = _object(value, context)
    _keys(item, tuple(Nano3RecoveryCheckpointReferencesV2.__dataclass_fields__), context)
    return Nano3RecoveryCheckpointReferencesV2(
        predecessor_checkpoint_id=_uuid(
            item["predecessor_checkpoint_id"], f"{context}.predecessor_checkpoint_id"
        ),
        predecessor_checkpoint_sha256=_sha(
            item["predecessor_checkpoint_sha256"], f"{context}.predecessor_checkpoint_sha256"
        ),
        current_checkpoint_id=_uuid(
            item["current_checkpoint_id"], f"{context}.current_checkpoint_id"
        ),
    )


def _receipt_mapping(value: Nano3RecoveryMediumReceiptV2) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "domain": value.domain,
        "receipt_id": value.receipt_id,
        "capsule_sha256": value.capsule_sha256,
        "campaign_id": value.campaign_id,
        "medium": _medium_mapping(value.medium),
        "fixture_asset_id": value.fixture_asset_id,
        "controller_asset_id": value.controller_asset_id,
        "counter_domain": value.counter_domain,
        "fixture_counter": value.fixture_counter,
        "session_id": value.session_id,
        "host_challenge": value.host_challenge,
        "checkpoints": _checkpoint_refs_mapping(value.checkpoints),
        "readback": _readback_mapping(value.readback),
        "validity": _validity_mapping(value.validity),
        "signer": _signer_mapping(value.signer),
    }


def parse_nano3_recovery_medium_receipt_v2(raw: bytes) -> Nano3RecoveryMediumReceiptV2:
    root = _load(raw, "recovery medium receipt v2")
    if (
        root.get("schema") != NANO3_RECOVERY_RECEIPT_V2_SCHEMA
        or root.get("domain") != NANO3_RECOVERY_RECEIPT_V2_SCHEMA
    ):
        raise Nano3RecoveryMediumV2Error("legacy or unknown recovery medium receipt is refused")
    _keys(
        root, tuple(Nano3RecoveryMediumReceiptV2.__dataclass_fields__), "recovery medium receipt v2"
    )
    campaign_id = _uuid(root["campaign_id"], "receipt.campaign_id")
    medium = _parse_medium(root["medium"], "receipt.medium")
    signer = _parse_signer(root["signer"], "receipt.signer")
    role_index = NANO3_RECOVERY_MEDIUM_ROLES.index(medium.role)
    if (
        signer.role != NANO3_RECOVERY_RECEIPT_ROLES[role_index]
        or signer.purpose != NANO3_RECOVERY_RECEIPT_PURPOSE
    ):
        raise Nano3RecoveryMediumV2Error("receipt signer role/purpose mismatch")
    expected_attestation = nano3_recovery_medium_attestation_binding_sha256(
        campaign_id=campaign_id,
        role=medium.role,
        asset_id=medium.asset_id,
        serial=medium.serial,
        manufacturer=medium.manufacturer,
        model=medium.model,
        attestation_id=medium.attestation_id,
        attestation_evidence_sha256=medium.attestation_evidence_sha256,
    )
    expected_correlation = nano3_recovery_medium_correlation_sha256(
        campaign_id=campaign_id,
        role=medium.role,
        asset_id=medium.asset_id,
        serial=medium.serial,
        manufacturer=medium.manufacturer,
        model=medium.model,
        attestation_binding_sha256=expected_attestation,
    )
    if (
        medium.attestation_binding_sha256 != expected_attestation
        or medium.medium_correlation_sha256 != expected_correlation
    ):
        raise Nano3RecoveryMediumV2Error("medium attestation/correlation digest mismatch")
    return Nano3RecoveryMediumReceiptV2(
        schema=NANO3_RECOVERY_RECEIPT_V2_SCHEMA,
        domain=NANO3_RECOVERY_RECEIPT_V2_SCHEMA,
        receipt_id=_uuid(root["receipt_id"], "receipt.receipt_id"),
        capsule_sha256=_sha(root["capsule_sha256"], "receipt.capsule_sha256"),
        campaign_id=campaign_id,
        medium=medium,
        fixture_asset_id=_token(root["fixture_asset_id"], "receipt.fixture_asset_id"),
        controller_asset_id=_token(root["controller_asset_id"], "receipt.controller_asset_id"),
        counter_domain=_token(root["counter_domain"], "receipt.counter_domain"),
        fixture_counter=_integer(root["fixture_counter"], "receipt.fixture_counter", 1),
        session_id=_uuid(root["session_id"], "receipt.session_id"),
        host_challenge=_sha(root["host_challenge"], "receipt.host_challenge"),
        checkpoints=_parse_checkpoint_refs(root["checkpoints"], "receipt.checkpoints"),
        readback=_parse_readback(root["readback"], "receipt.readback"),
        validity=_parse_validity(root["validity"], "receipt.validity"),
        signer=signer,
    )


def build_nano3_recovery_medium_receipt_v2(*, receipt: Nano3RecoveryMediumReceiptV2) -> bytes:
    if type(receipt) is not Nano3RecoveryMediumReceiptV2:
        raise Nano3RecoveryMediumV2Error("typed recovery medium receipt v2 is required")
    raw = _canonical(_receipt_mapping(receipt), "recovery medium receipt v2")
    parse_nano3_recovery_medium_receipt_v2(raw)
    return raw


def _validate_authorization_inputs(
    signature: bytes,
    public_key: bytes,
    authorization: Nano3RecoveryRoleAuthorizationV2,
    expected_role: str,
    expected_purpose: str,
) -> Tuple[str, str]:
    if type(authorization) is not Nano3RecoveryRoleAuthorizationV2:
        raise Nano3RecoveryMediumV2Error("typed independent role authorization is required")
    if authorization.role != expected_role or authorization.purpose != expected_purpose:
        raise Nano3RecoveryMediumV2Error("independent authorization role/purpose mismatch")
    _validate_ed25519_signature_encoding(signature, "detached signature")
    _validate_ed25519_public_encoding(public_key, "public key")
    digest = hashlib.sha256(public_key).hexdigest()
    key_id = "ed25519-sha256:" + digest
    if (
        _key_id(authorization.key_id, "authorization.key_id") != key_id
        or _sha(authorization.public_key_sha256, "authorization.public_key_sha256") != digest
    ):
        raise Nano3RecoveryMediumV2Error("public key differs from independent authorization")
    return key_id, digest


def _verify_signature(
    raw: bytes,
    signature: bytes,
    public_key: bytes,
) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, raw)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3RecoveryMediumV2Error("detached Ed25519 signature is invalid") from exc


def verify_nano3_recovery_medium_set_v2(
    *,
    capsule_record_bytes: bytes,
    capsule_signature: bytes,
    capsule_public_key: bytes,
    predecessor_checkpoint_record_bytes: bytes,
    predecessor_checkpoint_signature: bytes,
    predecessor_checkpoint_public_key: bytes,
    current_checkpoint_record_bytes: bytes,
    current_checkpoint_signature: bytes,
    current_checkpoint_public_key: bytes,
    receipt_record_bytes: Sequence[bytes],
    receipt_signatures: Sequence[bytes],
    receipt_public_keys: Sequence[bytes],
    expected_bindings: Nano3RecoveryMediumSetV2ExpectedBindings,
    verification_time_utc: int,
) -> Nano3RecoveryMediumSetV2Verification:
    """Verify exact raw v2 evidence while returning no authority."""

    if type(expected_bindings) is not Nano3RecoveryMediumSetV2ExpectedBindings:
        raise Nano3RecoveryMediumV2Error("typed independent v2 expected bindings are required")
    if (
        type(receipt_record_bytes) is not tuple
        or type(receipt_signatures) is not tuple
        or type(receipt_public_keys) is not tuple
        or type(expected_bindings.receipts) is not tuple
        or type(expected_bindings.receipt_authorizations) is not tuple
        or not (
            len(receipt_record_bytes)
            == len(receipt_signatures)
            == len(receipt_public_keys)
            == len(expected_bindings.receipts)
            == len(expected_bindings.receipt_authorizations)
            == 2
        )
    ):
        raise Nano3RecoveryMediumV2Error("exactly two aligned raw medium receipt sets are required")

    # Parse every raw record and validate all key inputs before any crypto.
    capsule = parse_nano3_recovery_capsule_v2(capsule_record_bytes)
    predecessor = parse_nano3_recovery_predecessor_checkpoint_v2(
        predecessor_checkpoint_record_bytes
    )
    current = parse_nano3_recovery_current_checkpoint_v2(current_checkpoint_record_bytes)
    receipts = tuple(parse_nano3_recovery_medium_receipt_v2(raw) for raw in receipt_record_bytes)
    expected_capsule_bytes = build_nano3_recovery_capsule_v2(capsule=expected_bindings.capsule)
    expected_predecessor_bytes = build_nano3_recovery_predecessor_checkpoint_v2(
        checkpoint=expected_bindings.predecessor_checkpoint
    )
    expected_current_bytes = build_nano3_recovery_current_checkpoint_v2(
        checkpoint=expected_bindings.current_checkpoint
    )
    expected_receipt_bytes = tuple(
        build_nano3_recovery_medium_receipt_v2(receipt=receipt)
        for receipt in expected_bindings.receipts
    )
    if (
        capsule_record_bytes != expected_capsule_bytes
        or predecessor_checkpoint_record_bytes != expected_predecessor_bytes
        or current_checkpoint_record_bytes != expected_current_bytes
        or tuple(receipt_record_bytes) != expected_receipt_bytes
    ):
        raise Nano3RecoveryMediumV2Error("raw evidence differs from independent expected bindings")

    authorization_inputs = (
        (
            capsule_signature,
            capsule_public_key,
            expected_bindings.capsule_authorization,
            NANO3_RECOVERY_CAPSULE_ROLE,
            NANO3_RECOVERY_CAPSULE_PURPOSE,
        ),
        (
            predecessor_checkpoint_signature,
            predecessor_checkpoint_public_key,
            expected_bindings.predecessor_checkpoint_authorization,
            NANO3_RECOVERY_CHECKPOINT_ROLE,
            NANO3_RECOVERY_PREDECESSOR_PURPOSE,
        ),
        (
            current_checkpoint_signature,
            current_checkpoint_public_key,
            expected_bindings.current_checkpoint_authorization,
            NANO3_RECOVERY_CHECKPOINT_ROLE,
            NANO3_RECOVERY_CURRENT_PURPOSE,
        ),
        *tuple(
            (
                receipt_signatures[index],
                receipt_public_keys[index],
                expected_bindings.receipt_authorizations[index],
                NANO3_RECOVERY_RECEIPT_ROLES[index],
                NANO3_RECOVERY_RECEIPT_PURPOSE,
            )
            for index in range(2)
        ),
    )
    key_facts = tuple(_validate_authorization_inputs(*item) for item in authorization_inputs)
    if (
        key_facts[1] != key_facts[2]
        or predecessor_checkpoint_public_key != current_checkpoint_public_key
    ):
        raise Nano3RecoveryMediumV2Error(
            "predecessor/current checkpoints require one exact authority"
        )
    _unique(
        (key_facts[0][0], key_facts[1][0], key_facts[3][0], key_facts[4][0]),
        "capsule/checkpoint/medium role key IDs",
    )

    now = _integer(verification_time_utc, "verification_time_utc", 1)
    _fresh(capsule.validity, now, "recovery capsule")
    _fresh(predecessor.validity, now, "predecessor checkpoint")
    _fresh(current.validity, now, "current checkpoint")
    for index, receipt in enumerate(receipts):
        _fresh(receipt.validity, now, f"receipt[{index}]")

    capsule_sha = hashlib.sha256(capsule_record_bytes).hexdigest()
    predecessor_sha = hashlib.sha256(predecessor_checkpoint_record_bytes).hexdigest()
    current_sha = hashlib.sha256(current_checkpoint_record_bytes).hexdigest()
    receipt_hashes = tuple(hashlib.sha256(raw).hexdigest() for raw in receipt_record_bytes)
    campaign_facts = (
        capsule.campaign_id,
        predecessor.campaign_id,
        current.campaign_id,
        *(receipt.campaign_id for receipt in receipts),
    )
    challenge_facts = (
        capsule.host_challenge,
        predecessor.host_challenge,
        current.host_challenge,
        *(receipt.host_challenge for receipt in receipts),
    )
    fixture_facts = (
        predecessor.fixture_asset_id,
        current.fixture_asset_id,
        *(receipt.fixture_asset_id for receipt in receipts),
    )
    controller_facts = (
        predecessor.controller_asset_id,
        current.controller_asset_id,
        *(receipt.controller_asset_id for receipt in receipts),
    )
    counter_domains = (
        predecessor.counter_domain,
        current.counter_domain,
        *(receipt.counter_domain for receipt in receipts),
    )
    if any(
        len(set(values)) != 1
        for values in (
            campaign_facts,
            challenge_facts,
            fixture_facts,
            controller_facts,
            counter_domains,
        )
    ):
        raise Nano3RecoveryMediumV2Error(
            "campaign/challenge/fixture/controller/counter domain mismatch"
        )
    if tuple(receipt.medium.role for receipt in receipts) != NANO3_RECOVERY_MEDIUM_ROLES:
        raise Nano3RecoveryMediumV2Error(
            "medium receipts are not in canonical primary/secondary order"
        )
    if any(receipt.capsule_sha256 != capsule_sha for receipt in receipts):
        raise Nano3RecoveryMediumV2Error("receipt does not bind exact capsule bytes")
    if any(
        receipt.readback
        != Nano3RecoveryReadbackV2(
            acquisition_id=receipt.readback.acquisition_id,
            acquired_at_utc=receipt.readback.acquired_at_utc,
            acquisition_digest=receipt.readback.acquisition_digest,
            read_offset_bytes=0,
            bytes_read_back=capsule.payload.immutable_payload_prefix_size_bytes,
            readback_sha256=capsule.payload.immutable_payload_prefix_sha256,
            immutable_payload_prefix_offset_bytes=0,
            immutable_payload_prefix_size_bytes=capsule.payload.immutable_payload_prefix_size_bytes,
            immutable_payload_prefix_sha256=capsule.payload.immutable_payload_prefix_sha256,
            receipt_journal_offset=capsule.payload.receipt_journal_offset,
            receipt_journal_size_bytes=capsule.payload.receipt_journal_size_bytes,
            receipt_journal_status=NANO3_RECOVERY_JOURNAL_STATUS,
            completion_state=NANO3_RECOVERY_READBACK_STATE,
        )
        for receipt in receipts
    ):
        raise Nano3RecoveryMediumV2Error(
            "receipt readback differs from exact capsule prefix/journal layout"
        )
    expected_refs = Nano3RecoveryCheckpointReferencesV2(
        predecessor_checkpoint_id=predecessor.checkpoint_id,
        predecessor_checkpoint_sha256=predecessor_sha,
        current_checkpoint_id=current.checkpoint_id,
    )
    if any(receipt.checkpoints != expected_refs for receipt in receipts):
        raise Nano3RecoveryMediumV2Error(
            "receipt checkpoint references mismatch raw signed checkpoints"
        )
    _unique(
        (predecessor.checkpoint_id, current.checkpoint_id),
        "predecessor/current checkpoint IDs",
    )
    if not (
        receipts[0].fixture_counter == predecessor.fixture_counter + 1
        and receipts[1].fixture_counter == receipts[0].fixture_counter + 1
        and current.predecessor_counter == predecessor.fixture_counter
        and current.fixture_counter == receipts[1].fixture_counter
        and current.predecessor_checkpoint_id == predecessor.checkpoint_id
        and current.predecessor_checkpoint_sha256 == predecessor_sha
        and current.covered_receipt_count == 2
        and current.receipt_sha256s == receipt_hashes
    ):
        raise Nano3RecoveryMediumV2Error(
            "checkpoint/receipt counter chain is not exact +1 progression"
        )
    if not (
        capsule.validity.observed_at_utc
        <= predecessor.validity.issued_at_utc
        <= predecessor.committed_at_utc
        <= predecessor.validity.observed_at_utc
        <= receipts[0].validity.issued_at_utc
        <= receipts[0].readback.acquired_at_utc
        <= receipts[0].validity.observed_at_utc
        <= receipts[1].validity.issued_at_utc
        <= receipts[1].readback.acquired_at_utc
        <= receipts[1].validity.observed_at_utc
        <= current.validity.issued_at_utc
        <= current.committed_at_utc
        <= current.validity.observed_at_utc
        <= now
    ):
        raise Nano3RecoveryMediumV2Error("checkpoint/receipt chronology is not admitted")
    _unique(tuple(receipt.receipt_id for receipt in receipts), "receipt IDs")
    _unique(receipt_hashes, "receipt hashes")
    _unique(tuple(receipt.session_id for receipt in receipts), "receipt session IDs")
    _unique(tuple(receipt.medium.asset_id for receipt in receipts), "medium asset IDs")
    _unique(tuple(receipt.medium.serial for receipt in receipts), "medium serials")
    _unique(
        tuple(receipt.medium.medium_correlation_sha256 for receipt in receipts),
        "medium correlations",
    )
    _unique(tuple(receipt.medium.attestation_id for receipt in receipts), "medium attestation IDs")
    _unique(
        tuple(receipt.medium.attestation_evidence_sha256 for receipt in receipts),
        "attestation evidence",
    )
    _unique(
        tuple(receipt.medium.attestation_binding_sha256 for receipt in receipts),
        "attestation bindings",
    )
    _unique(
        tuple(receipt.readback.acquisition_id for receipt in receipts), "readback acquisition IDs"
    )
    _unique(
        tuple(receipt.readback.acquisition_digest for receipt in receipts),
        "readback acquisition digests",
    )

    signer_key_ids = (
        capsule.signer.key_id,
        predecessor.signer.key_id,
        current.signer.key_id,
        receipts[0].signer.key_id,
        receipts[1].signer.key_id,
    )
    expected_signer_key_ids = (
        key_facts[0][0],
        key_facts[1][0],
        key_facts[2][0],
        key_facts[3][0],
        key_facts[4][0],
    )
    if signer_key_ids != expected_signer_key_ids:
        raise Nano3RecoveryMediumV2Error(
            "signed record key IDs differ from independent authorizations"
        )

    # Cryptography is intentionally last, after all raw records and relationships parse.
    _verify_signature(capsule_record_bytes, capsule_signature, capsule_public_key)
    _verify_signature(
        predecessor_checkpoint_record_bytes,
        predecessor_checkpoint_signature,
        predecessor_checkpoint_public_key,
    )
    _verify_signature(
        current_checkpoint_record_bytes,
        current_checkpoint_signature,
        current_checkpoint_public_key,
    )
    for raw, signature, key in zip(receipt_record_bytes, receipt_signatures, receipt_public_keys):
        _verify_signature(raw, signature, key)

    return Nano3RecoveryMediumSetV2Verification(
        capsule=capsule,
        capsule_sha256=capsule_sha,
        predecessor_checkpoint=predecessor,
        predecessor_checkpoint_sha256=predecessor_sha,
        current_checkpoint=current,
        current_checkpoint_sha256=current_sha,
        receipts=(receipts[0], receipts[1]),
        receipt_sha256s=(receipt_hashes[0], receipt_hashes[1]),
        verification_time_utc=now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("build_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("verify_nano3_")
    or name.startswith("nano3_recovery_")
]
