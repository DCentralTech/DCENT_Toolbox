# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification for Nano 3 global-consumption receipt v2.

The receipt is signed by a role-separated global authority and binds one
operation nonce, one monotonically adjacent ledger sequence, one exact target,
and the complete immediate pre-erase evidence set.  It is ordered after fresh
safety acquisition and before exclusive live-USB custody.

This module performs no network or ledger I/O.  A valid signature proves the
exact authority bytes were signed; it does not prove the claimed online
authority, durable append, rollback protection, or global nonce uniqueness
actually existed.  Verification therefore grants no device or erase authority.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA = (
    "dcent.nano3.global-consumption-receipt.v2"
)
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_ROLE = "global-consumption-authority"
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_PURPOSE = (
    "one-shot-protected-rootfs-consumption-receipt"
)
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_OUTCOME = (
    "consumed-for-nano3-protected-rootfs-deployment-no-refund-v2"
)
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCOPE = "signed-global-ledger-claims-only"
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_BYTES = 64 * 1024
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_DEPTH = 12
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_TTL_SECONDS = 5
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_AGE_SECONDS = 2
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SIGNATURE_BYTES = 64
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_PUBLIC_KEY_BYTES = 32
NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_SEQUENCE = 0x7FFF_FFFF_FFFF_FFFF

_ED25519_FIELD = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493
_PLACEHOLDERS = frozenset(
    {
        "candidate",
        "changeme",
        "dummy",
        "example",
        "pending",
        "placeholder",
        "sample",
        "tbd",
        "unknown",
        "unverified",
    }
)


class Nano3GlobalConsumptionV2Error(RuntimeError):
    """A v2 consumption receipt failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Trust:
    profile_id: str
    revision: str
    profile_sha256: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Authority:
    authority_domain: str
    authority_instance_id: str
    authority_key_id: str
    ledger_epoch: str
    predecessor_sequence: int
    consumption_sequence: int
    predecessor_receipt_sha256: str
    online_authority_reached: bool
    nonce_index_unique_claimed: bool
    durable_append_committed: bool
    rollback_protected: bool


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Session:
    session_id: str
    campaign_id: str
    host_challenge: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Target:
    unit_asset_id: str
    manufacturer: str
    model: str
    hardware_revision: str
    manufacturer_evidence_sha256: str
    nand_fingerprint_sha256: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Bindings:
    release_manifest_sha256: str
    deployment_permit_sha256: str
    production_qualification_sha256: str
    protected_coexistence_proof_sha256: str
    candidate_image_sha256: str
    rollback_image_sha256: str
    recovery_set_binding_sha256: str
    first_usb_observation_sha256: str
    live_fingerprint_sha256: str
    fresh_safety_acquisition_sha256: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Timing:
    issued_at_utc: int
    observed_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionReceiptV2:
    schema: str
    receipt_id: str
    request_id: str
    request_sha256: str
    trust: Nano3GlobalConsumptionV2Trust
    authority: Nano3GlobalConsumptionV2Authority
    session: Nano3GlobalConsumptionV2Session
    target: Nano3GlobalConsumptionV2Target
    bindings: Nano3GlobalConsumptionV2Bindings
    outcome: str
    timing: Nano3GlobalConsumptionV2Timing
    signer: Nano3GlobalConsumptionV2Signer


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2ExpectedBindings:
    receipt_id: str
    request_id: str
    request_sha256: str
    trust: Nano3GlobalConsumptionV2Trust
    authority: Nano3GlobalConsumptionV2Authority
    session: Nano3GlobalConsumptionV2Session
    target: Nano3GlobalConsumptionV2Target
    bindings: Nano3GlobalConsumptionV2Bindings
    outcome: str
    timing: Nano3GlobalConsumptionV2Timing


@dataclass(frozen=True)
class Nano3GlobalConsumptionV2Verification:
    receipt: Nano3GlobalConsumptionReceiptV2
    receipt_sha256: str
    authority_public_key_sha256: str
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    adjacent_sequence_attested: bool = field(default=True, init=False)
    online_authority_attested: bool = field(default=True, init=False)
    durable_append_attested: bool = field(default=True, init=False)
    nonce_uniqueness_attested: bool = field(default=True, init=False)
    global_uniqueness_proven: bool = field(default=False, init=False)
    ledger_durability_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    physical_target_identity_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(
        default=NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCOPE, init=False
    )


def _canonical(value: Mapping[str, object], context: str) -> bytes:
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3GlobalConsumptionV2Error(
            f"{context} cannot be canonically serialized: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_global_consumption_receipt_v2_bytes(
    value: Mapping[str, object],
) -> bytes:
    """Return deterministic ASCII JSON for one v2 receipt mapping."""

    return _canonical(value, "global-consumption receipt v2")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3GlobalConsumptionV2Error(
                f"global-consumption receipt v2 repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3GlobalConsumptionV2Error(
        f"global-consumption receipt v2 contains non-integer number {value!r}"
    )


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
            if depth > NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_DEPTH:
                raise Nano3GlobalConsumptionV2Error(
                    "global-consumption receipt v2 nesting is excessive"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise Nano3GlobalConsumptionV2Error(
                    "global-consumption receipt v2 delimiters are unbalanced"
                )
    if depth != 0 or in_string:
        raise Nano3GlobalConsumptionV2Error(
            "global-consumption receipt v2 delimiters are unbalanced"
        )


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3GlobalConsumptionV2Error(f"{context} must be an exact JSON object")
    return value


def _keys(value: Mapping[str, object], expected: Tuple[str, ...], context: str) -> None:
    if set(value) != set(expected):
        raise Nano3GlobalConsumptionV2Error(f"{context} keys differ from the exact schema")


def _text(value: object, context: str, maximum: int = 128) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or not value.isascii()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or value.lower() in _PLACEHOLDERS
    ):
        raise Nano3GlobalConsumptionV2Error(
            f"{context} must be bounded non-placeholder ASCII"
        )
    return value


def _uuid(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except (AttributeError, ValueError) as exc:
        raise Nano3GlobalConsumptionV2Error(f"{context} must be a canonical UUID") from exc
    if str(parsed) != text or parsed.version != 4:
        raise Nano3GlobalConsumptionV2Error(f"{context} must be a canonical UUIDv4")
    return text


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or any(character not in "0123456789abcdef" for character in text):
        raise Nano3GlobalConsumptionV2Error(f"{context} must be lowercase SHA-256 hex")
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    prefix = "ed25519-sha256:"
    if not text.startswith(prefix):
        raise Nano3GlobalConsumptionV2Error(f"{context} must use ed25519-sha256")
    _sha(text[len(prefix) :], context)
    return text


def _integer(value: object, context: str, minimum: int = 0) -> int:
    if (
        type(value) is not int
        or value < minimum
        or value > NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_SEQUENCE
    ):
        raise Nano3GlobalConsumptionV2Error(f"{context} is outside the admitted integer range")
    return value


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3GlobalConsumptionV2Error(f"{context} must be exactly true")
    return True


def _parse_trust(value: object) -> Nano3GlobalConsumptionV2Trust:
    item = _object(value, "trust")
    _keys(item, ("profile_id", "revision", "profile_sha256"), "trust")
    return Nano3GlobalConsumptionV2Trust(
        _text(item["profile_id"], "trust.profile_id"),
        _text(item["revision"], "trust.revision", 32),
        _sha(item["profile_sha256"], "trust.profile_sha256"),
    )


def _parse_authority(value: object) -> Nano3GlobalConsumptionV2Authority:
    item = _object(value, "authority")
    names = tuple(Nano3GlobalConsumptionV2Authority.__dataclass_fields__)
    _keys(item, names, "authority")
    authority = Nano3GlobalConsumptionV2Authority(
        authority_domain=_text(item["authority_domain"], "authority.authority_domain"),
        authority_instance_id=_text(
            item["authority_instance_id"], "authority.authority_instance_id"
        ),
        authority_key_id=_key_id(item["authority_key_id"], "authority.authority_key_id"),
        ledger_epoch=_uuid(item["ledger_epoch"], "authority.ledger_epoch"),
        predecessor_sequence=_integer(
            item["predecessor_sequence"], "authority.predecessor_sequence"
        ),
        consumption_sequence=_integer(
            item["consumption_sequence"], "authority.consumption_sequence", 1
        ),
        predecessor_receipt_sha256=_sha(
            item["predecessor_receipt_sha256"], "authority.predecessor_receipt_sha256"
        ),
        online_authority_reached=_true(
            item["online_authority_reached"], "authority.online_authority_reached"
        ),
        nonce_index_unique_claimed=_true(
            item["nonce_index_unique_claimed"], "authority.nonce_index_unique_claimed"
        ),
        durable_append_committed=_true(
            item["durable_append_committed"], "authority.durable_append_committed"
        ),
        rollback_protected=_true(
            item["rollback_protected"], "authority.rollback_protected"
        ),
    )
    if authority.predecessor_sequence >= NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_SEQUENCE:
        raise Nano3GlobalConsumptionV2Error("authority predecessor sequence cannot advance")
    if authority.consumption_sequence != authority.predecessor_sequence + 1:
        raise Nano3GlobalConsumptionV2Error(
            "global authority consumption sequence must advance by exactly one"
        )
    return authority


def _parse_session(value: object) -> Nano3GlobalConsumptionV2Session:
    item = _object(value, "session")
    _keys(item, ("session_id", "campaign_id", "host_challenge", "operation_nonce"), "session")
    return Nano3GlobalConsumptionV2Session(
        _uuid(item["session_id"], "session.session_id"),
        _uuid(item["campaign_id"], "session.campaign_id"),
        _sha(item["host_challenge"], "session.host_challenge"),
        _sha(item["operation_nonce"], "session.operation_nonce"),
    )


def _parse_target(value: object) -> Nano3GlobalConsumptionV2Target:
    item = _object(value, "target")
    names = tuple(Nano3GlobalConsumptionV2Target.__dataclass_fields__)
    _keys(item, names, "target")
    return Nano3GlobalConsumptionV2Target(
        _text(item["unit_asset_id"], "target.unit_asset_id"),
        _text(item["manufacturer"], "target.manufacturer", 64),
        _text(item["model"], "target.model", 64),
        _text(item["hardware_revision"], "target.hardware_revision", 64),
        _sha(item["manufacturer_evidence_sha256"], "target.manufacturer_evidence_sha256"),
        _sha(item["nand_fingerprint_sha256"], "target.nand_fingerprint_sha256"),
    )


def _parse_bindings(value: object) -> Nano3GlobalConsumptionV2Bindings:
    item = _object(value, "bindings")
    names = tuple(Nano3GlobalConsumptionV2Bindings.__dataclass_fields__)
    _keys(item, names, "bindings")
    return Nano3GlobalConsumptionV2Bindings(
        *(_sha(item[name], f"bindings.{name}") for name in names)
    )


def _parse_timing(value: object) -> Nano3GlobalConsumptionV2Timing:
    item = _object(value, "timing")
    _keys(item, ("issued_at_utc", "observed_at_utc", "expires_at_utc"), "timing")
    timing = Nano3GlobalConsumptionV2Timing(
        _integer(item["issued_at_utc"], "timing.issued_at_utc", 1),
        _integer(item["observed_at_utc"], "timing.observed_at_utc", 1),
        _integer(item["expires_at_utc"], "timing.expires_at_utc", 1),
    )
    if not timing.issued_at_utc <= timing.observed_at_utc < timing.expires_at_utc:
        raise Nano3GlobalConsumptionV2Error("global-consumption receipt chronology is invalid")
    if (
        timing.expires_at_utc - timing.observed_at_utc
        > NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_TTL_SECONDS
    ):
        raise Nano3GlobalConsumptionV2Error("global-consumption receipt TTL exceeds policy")
    return timing


def _parse_signer(value: object) -> Nano3GlobalConsumptionV2Signer:
    item = _object(value, "signer")
    names = tuple(Nano3GlobalConsumptionV2Signer.__dataclass_fields__)
    _keys(item, names, "signer")
    if (
        item["algorithm"] != "ed25519"
        or item["detached"] is not True
        or item["role"] != NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_ROLE
        or item["purpose"] != NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_PURPOSE
    ):
        raise Nano3GlobalConsumptionV2Error("global-consumption signer policy differs")
    return Nano3GlobalConsumptionV2Signer(
        "ed25519",
        _key_id(item["key_id"], "signer.key_id"),
        True,
        NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_ROLE,
        NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_PURPOSE,
    )


def parse_nano3_global_consumption_receipt_v2(
    record_bytes: bytes,
) -> Nano3GlobalConsumptionReceiptV2:
    """Parse exact canonical v2 receipt bytes without cryptography."""

    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_BYTES
    ):
        raise Nano3GlobalConsumptionV2Error(
            "global-consumption receipt v2 must be bounded immutable bytes"
        )
    _depth_guard(record_bytes)
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3GlobalConsumptionV2Error:
        raise
    except (UnicodeDecodeError, RecursionError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3GlobalConsumptionV2Error(
            f"cannot parse global-consumption receipt v2: {exc}"
        ) from exc
    root = _object(root, "root")
    names = tuple(Nano3GlobalConsumptionReceiptV2.__dataclass_fields__)
    _keys(root, names, "root")
    if canonical_nano3_global_consumption_receipt_v2_bytes(root) != record_bytes:
        raise Nano3GlobalConsumptionV2Error(
            "global-consumption receipt v2 is not canonical deterministic ASCII JSON"
        )
    if root["schema"] != NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA:
        raise Nano3GlobalConsumptionV2Error("unsupported global-consumption receipt schema")
    authority = _parse_authority(root["authority"])
    signer = _parse_signer(root["signer"])
    if signer.key_id != authority.authority_key_id:
        raise Nano3GlobalConsumptionV2Error("authority and signer key IDs differ")
    outcome = _text(root["outcome"], "outcome")
    if outcome != NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_OUTCOME:
        raise Nano3GlobalConsumptionV2Error("global-consumption outcome differs from policy")
    return Nano3GlobalConsumptionReceiptV2(
        NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA,
        _uuid(root["receipt_id"], "receipt_id"),
        _uuid(root["request_id"], "request_id"),
        _sha(root["request_sha256"], "request_sha256"),
        _parse_trust(root["trust"]),
        authority,
        _parse_session(root["session"]),
        _parse_target(root["target"]),
        _parse_bindings(root["bindings"]),
        outcome,
        _parse_timing(root["timing"]),
        signer,
    )


def build_nano3_global_consumption_receipt_v2(
    *, expected_bindings: Nano3GlobalConsumptionV2ExpectedBindings
) -> bytes:
    """Build and reparse exact unsigned receipt bytes for authority signing."""

    if type(expected_bindings) is not Nano3GlobalConsumptionV2ExpectedBindings:
        raise Nano3GlobalConsumptionV2Error(
            "expected bindings must use the exact global-consumption v2 class"
        )
    receipt = Nano3GlobalConsumptionReceiptV2(
        NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA,
        expected_bindings.receipt_id,
        expected_bindings.request_id,
        expected_bindings.request_sha256,
        expected_bindings.trust,
        expected_bindings.authority,
        expected_bindings.session,
        expected_bindings.target,
        expected_bindings.bindings,
        expected_bindings.outcome,
        expected_bindings.timing,
        Nano3GlobalConsumptionV2Signer(
            "ed25519",
            expected_bindings.authority.authority_key_id,
            True,
            NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_ROLE,
            NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_PURPOSE,
        ),
    )
    raw = canonical_nano3_global_consumption_receipt_v2_bytes(asdict(receipt))
    parse_nano3_global_consumption_receipt_v2(raw)
    return raw


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    return (
        (x1 * y2 + y1 * x2)
        * pow((1 + product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD)
        % _ED25519_FIELD,
        (y1 * y2 + x1 * x2)
        * pow((1 - product) % _ED25519_FIELD, _ED25519_FIELD - 2, _ED25519_FIELD)
        % _ED25519_FIELD,
    )


def _ed25519_multiply(scalar: int, point: Tuple[int, int]) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_public_key(public_key: object) -> bytes:
    if type(public_key) is not bytes or len(public_key) != 32:
        raise Nano3GlobalConsumptionV2Error(
            "global authority public key must be exactly 32 immutable bytes"
        )
    encoded = int.from_bytes(public_key, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3GlobalConsumptionV2Error("global authority key encoding is non-canonical")
    y2 = y * y % _ED25519_FIELD
    denominator = (_ED25519_D * y2 + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3GlobalConsumptionV2Error("global authority key is off-curve")
    x2 = (y2 - 1) * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x2, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x2:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x2:
        raise Nano3GlobalConsumptionV2Error("global authority key is off-curve")
    if x & 1 != sign:
        x = (-x) % _ED25519_FIELD
    if x == 0 and sign:
        raise Nano3GlobalConsumptionV2Error("global authority key sign bit is non-canonical")
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise Nano3GlobalConsumptionV2Error("global authority key is small-order")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise Nano3GlobalConsumptionV2Error("global authority key is not prime-order")
    return public_key


def _validate_signature(signature: object) -> bytes:
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3GlobalConsumptionV2Error(
            "global authority signature must be exactly 64 immutable bytes"
        )
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise Nano3GlobalConsumptionV2Error(
            "global authority signature scalar is non-canonical"
        )
    return signature


def verify_nano3_global_consumption_receipt_v2(
    *,
    record_bytes: bytes,
    signature: bytes,
    authority_public_key: bytes,
    expected_bindings: Nano3GlobalConsumptionV2ExpectedBindings,
    verification_time_utc: int,
) -> Nano3GlobalConsumptionV2Verification:
    """Verify exact v2 receipt bytes and detached authority signature."""

    receipt = parse_nano3_global_consumption_receipt_v2(record_bytes)
    expected_raw = build_nano3_global_consumption_receipt_v2(
        expected_bindings=expected_bindings
    )
    if record_bytes != expected_raw:
        raise Nano3GlobalConsumptionV2Error(
            "global-consumption receipt differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1)
    if not (
        receipt.timing.observed_at_utc <= now < receipt.timing.expires_at_utc
        and now - receipt.timing.observed_at_utc
        < NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_MAX_AGE_SECONDS
    ):
        raise Nano3GlobalConsumptionV2Error(
            "global-consumption receipt is not live within the strict two-second boundary"
        )
    key = _validate_public_key(authority_public_key)
    detached_signature = _validate_signature(signature)
    key_sha256 = hashlib.sha256(key).hexdigest()
    if receipt.authority.authority_key_id != "ed25519-sha256:" + key_sha256:
        raise Nano3GlobalConsumptionV2Error(
            "global authority key ID differs from the supplied public key"
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(detached_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3GlobalConsumptionV2Error(
            "global authority detached signature is invalid"
        ) from exc
    return Nano3GlobalConsumptionV2Verification(
        receipt=receipt,
        receipt_sha256=hashlib.sha256(record_bytes).hexdigest(),
        authority_public_key_sha256=key_sha256,
        verification_time_utc=now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("canonical_nano3_")
    or name.startswith("build_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("verify_nano3_")
]
