# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verifier for Nano 3 global-consumption request v2 records."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import nano3_global_consumption_v2 as receipt_v2
from dcent_toolbox.core.nano3_global_consumption_v2 import (
    Nano3GlobalConsumptionV2Bindings,
    Nano3GlobalConsumptionV2Session,
    Nano3GlobalConsumptionV2Target,
    Nano3GlobalConsumptionV2Trust,
)


NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA = (
    "dcent.nano3.global-consumption-request.v2"
)
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_ROLE = "fixture-consumption-requester"
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_PURPOSE = (
    "request-one-shot-protected-rootfs-consumption"
)
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION = (
    "consume-once-for-nano3-protected-rootfs-no-refund-v2"
)
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCOPE = "signed-request-claims-only"
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_BYTES = 64 * 1024
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_DEPTH = 12
NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_TTL_SECONDS = 5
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


class Nano3GlobalConsumptionRequestV2Error(RuntimeError):
    """A global-consumption request v2 failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2Authority:
    authority_domain: str
    authority_instance_id: str
    authority_key_id: str
    ledger_epoch: str
    expected_predecessor_sequence: int
    requested_consumption_sequence: int
    predecessor_receipt_sha256: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2Intent:
    operation: str
    no_refund_acknowledged: bool
    online_authority_required: bool
    reject_replay_required: bool
    durable_receipt_required: bool
    rollback_protection_required: bool


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2Timing:
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2:
    schema: str
    request_id: str
    requester_key_id: str
    trust: Nano3GlobalConsumptionV2Trust
    authority: Nano3GlobalConsumptionRequestV2Authority
    session: Nano3GlobalConsumptionV2Session
    target: Nano3GlobalConsumptionV2Target
    bindings: Nano3GlobalConsumptionV2Bindings
    intent: Nano3GlobalConsumptionRequestV2Intent
    timing: Nano3GlobalConsumptionRequestV2Timing
    signer: Nano3GlobalConsumptionRequestV2Signer


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2ExpectedBindings:
    request_id: str
    requester_key_id: str
    trust: Nano3GlobalConsumptionV2Trust
    authority: Nano3GlobalConsumptionRequestV2Authority
    session: Nano3GlobalConsumptionV2Session
    target: Nano3GlobalConsumptionV2Target
    bindings: Nano3GlobalConsumptionV2Bindings
    intent: Nano3GlobalConsumptionRequestV2Intent
    timing: Nano3GlobalConsumptionRequestV2Timing


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestV2Verification:
    request: Nano3GlobalConsumptionRequestV2
    request_sha256: str
    requester_public_key_sha256: str
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    adjacent_sequence_requested: bool = field(default=True, init=False)
    no_refund_intent_verified: bool = field(default=True, init=False)
    request_transmitted_online: bool = field(default=False, init=False)
    authority_response_proven: bool = field(default=False, init=False)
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
        default=NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCOPE,
        init=False,
    )


def _duplicates(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3GlobalConsumptionRequestV2Error(
                f"global-consumption request repeats JSON key {key}"
            )
        result[key] = value
    return result


def _depth(value: object, level: int = 0) -> None:
    if level > NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_DEPTH:
        raise Nano3GlobalConsumptionRequestV2Error("request nesting exceeds bound")
    if type(value) is dict:
        for item in value.values():
            _depth(item, level + 1)
    elif type(value) is list:
        for item in value:
            _depth(item, level + 1)


def canonical_nano3_global_consumption_request_v2_bytes(
    value: Mapping[str, object],
) -> bytes:
    if type(value) is not dict:
        raise Nano3GlobalConsumptionRequestV2Error(
            "canonical request input must be an exact dict"
        )
    try:
        return (
            json.dumps(
                value,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise Nano3GlobalConsumptionRequestV2Error(
            "request is not canonically serializable"
        ) from exc


def _load(raw: bytes) -> Dict[str, object]:
    if type(raw) is not bytes or not (
        0 < len(raw) <= NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_BYTES
    ):
        raise Nano3GlobalConsumptionRequestV2Error(
            "request must be bounded immutable bytes"
        )
    try:
        root = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicates,
            parse_float=lambda _value: (_ for _ in ()).throw(
                Nano3GlobalConsumptionRequestV2Error(
                    "floating-point JSON is forbidden"
                )
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                Nano3GlobalConsumptionRequestV2Error(
                    "non-finite JSON is forbidden"
                )
            ),
        )
    except Nano3GlobalConsumptionRequestV2Error:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3GlobalConsumptionRequestV2Error(
            "request is not strict ASCII JSON"
        ) from exc
    if type(root) is not dict:
        raise Nano3GlobalConsumptionRequestV2Error("request root must be an object")
    _depth(root)
    if canonical_nano3_global_consumption_request_v2_bytes(root) != raw:
        raise Nano3GlobalConsumptionRequestV2Error("request is not canonical JSON")
    return root


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} must be an object")
    return value


def _keys(value: Dict[str, object], names: Tuple[str, ...], context: str) -> None:
    if set(value) != set(names):
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} fields differ from v2 contract"
        )


def _text(value: object, context: str, maximum: int = 128) -> str:
    if type(value) is not str or not 0 < len(value) <= maximum:
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} must be bounded text"
        )
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} must be ASCII") from exc
    if value.strip() != value or any(ord(char) < 0x21 for char in value):
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} contains forbidden whitespace"
        )
    if value.lower() in _PLACEHOLDERS:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} is a placeholder")
    return value


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or text != text.lower():
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} must be lowercase SHA-256"
        )
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} is not SHA-256") from exc
    if len(raw) != 32 or raw == b"\x00" * 32:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} is zero or malformed")
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    if not text.startswith("ed25519-sha256:"):
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} is not an Ed25519 key ID"
        )
    _sha(text.split(":", 1)[1], context)
    return text


def _uuid4(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} must be a UUID") from exc
    if parsed.version != 4 or str(parsed) != text:
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} must be canonical UUIDv4"
        )
    return text


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3GlobalConsumptionRequestV2Error(
            f"{context} is outside its integer bound"
        )
    return value


def _true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3GlobalConsumptionRequestV2Error(f"{context} must be exactly true")
    return True


def _typed(value: object, cls: type[object], context: str) -> Dict[str, object]:
    item = _object(value, context)
    _keys(item, tuple(cls.__dataclass_fields__), context)  # type: ignore[attr-defined]
    return item


def _parse_trust(value: object) -> Nano3GlobalConsumptionV2Trust:
    item = _typed(value, Nano3GlobalConsumptionV2Trust, "trust")
    return Nano3GlobalConsumptionV2Trust(
        _text(item["profile_id"], "trust.profile_id"),
        _text(item["revision"], "trust.revision", 32),
        _sha(item["profile_sha256"], "trust.profile_sha256"),
    )


def _parse_authority(value: object) -> Nano3GlobalConsumptionRequestV2Authority:
    item = _typed(value, Nano3GlobalConsumptionRequestV2Authority, "authority")
    result = Nano3GlobalConsumptionRequestV2Authority(
        _text(item["authority_domain"], "authority.authority_domain"),
        _text(item["authority_instance_id"], "authority.authority_instance_id"),
        _key_id(item["authority_key_id"], "authority.authority_key_id"),
        _uuid4(item["ledger_epoch"], "authority.ledger_epoch"),
        _integer(
            item["expected_predecessor_sequence"],
            "authority.expected_predecessor_sequence",
            0,
            2**63 - 2,
        ),
        _integer(
            item["requested_consumption_sequence"],
            "authority.requested_consumption_sequence",
            1,
            2**63 - 1,
        ),
        _sha(
            item["predecessor_receipt_sha256"],
            "authority.predecessor_receipt_sha256",
        ),
    )
    if (
        result.requested_consumption_sequence
        != result.expected_predecessor_sequence + 1
    ):
        raise Nano3GlobalConsumptionRequestV2Error(
            "requested consumption sequence is not predecessor plus one"
        )
    return result


def _parse_session(value: object) -> Nano3GlobalConsumptionV2Session:
    item = _typed(value, Nano3GlobalConsumptionV2Session, "session")
    result = Nano3GlobalConsumptionV2Session(
        _uuid4(item["session_id"], "session.session_id"),
        _uuid4(item["campaign_id"], "session.campaign_id"),
        _sha(item["host_challenge"], "session.host_challenge"),
        _sha(item["operation_nonce"], "session.operation_nonce"),
    )
    if result.host_challenge == result.operation_nonce:
        raise Nano3GlobalConsumptionRequestV2Error(
            "host challenge and operation nonce must differ"
        )
    return result


def _parse_target(value: object) -> Nano3GlobalConsumptionV2Target:
    item = _typed(value, Nano3GlobalConsumptionV2Target, "target")
    result = Nano3GlobalConsumptionV2Target(
        _text(item["unit_asset_id"], "target.unit_asset_id"),
        _text(item["manufacturer"], "target.manufacturer", 64),
        _text(item["model"], "target.model", 64),
        _text(item["hardware_revision"], "target.hardware_revision"),
        _sha(
            item["manufacturer_evidence_sha256"],
            "target.manufacturer_evidence_sha256",
        ),
        _sha(item["nand_fingerprint_sha256"], "target.nand_fingerprint_sha256"),
    )
    if result.manufacturer != result.manufacturer.lower() or result.model != "nano3":
        raise Nano3GlobalConsumptionRequestV2Error(
            "request target must be lowercase manufacturer and nano3"
        )
    return result


def _parse_bindings(value: object) -> Nano3GlobalConsumptionV2Bindings:
    item = _typed(value, Nano3GlobalConsumptionV2Bindings, "bindings")
    values = tuple(
        _sha(item[name], f"bindings.{name}")
        for name in Nano3GlobalConsumptionV2Bindings.__dataclass_fields__
    )
    if len(set(values)) != len(values):
        raise Nano3GlobalConsumptionRequestV2Error(
            "global-consumption request binding digests must be distinct"
        )
    return Nano3GlobalConsumptionV2Bindings(*values)


def _parse_intent(value: object) -> Nano3GlobalConsumptionRequestV2Intent:
    item = _typed(value, Nano3GlobalConsumptionRequestV2Intent, "intent")
    result = Nano3GlobalConsumptionRequestV2Intent(
        _text(item["operation"], "intent.operation"),
        *(
            _true(item[name], f"intent.{name}")
            for name in (
                "no_refund_acknowledged",
                "online_authority_required",
                "reject_replay_required",
                "durable_receipt_required",
                "rollback_protection_required",
            )
        ),
    )
    if result.operation != NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION:
        raise Nano3GlobalConsumptionRequestV2Error("request operation differs")
    return result


def _parse_timing(value: object) -> Nano3GlobalConsumptionRequestV2Timing:
    item = _typed(value, Nano3GlobalConsumptionRequestV2Timing, "timing")
    result = Nano3GlobalConsumptionRequestV2Timing(
        _integer(item["issued_at_utc"], "timing.issued_at_utc", 1, 2**63 - 1),
        _integer(item["expires_at_utc"], "timing.expires_at_utc", 1, 2**63 - 1),
    )
    if not result.issued_at_utc < result.expires_at_utc:
        raise Nano3GlobalConsumptionRequestV2Error("request timing is empty or reversed")
    if (
        result.expires_at_utc - result.issued_at_utc
        > NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_MAX_TTL_SECONDS
    ):
        raise Nano3GlobalConsumptionRequestV2Error("request TTL exceeds five seconds")
    return result


def _parse_signer(
    value: object,
    requester_key_id: str,
) -> Nano3GlobalConsumptionRequestV2Signer:
    item = _typed(value, Nano3GlobalConsumptionRequestV2Signer, "signer")
    result = Nano3GlobalConsumptionRequestV2Signer(
        _text(item["algorithm"], "signer.algorithm"),
        _key_id(item["key_id"], "signer.key_id"),
        _true(item["detached"], "signer.detached"),
        _text(item["role"], "signer.role"),
        _text(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != requester_key_id
        or result.role != NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_ROLE
        or result.purpose != NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_PURPOSE
    ):
        raise Nano3GlobalConsumptionRequestV2Error(
            "global-consumption request signer contract differs"
        )
    return result


def parse_nano3_global_consumption_request_v2(
    record_bytes: bytes,
) -> Nano3GlobalConsumptionRequestV2:
    root = _load(record_bytes)
    _keys(root, tuple(Nano3GlobalConsumptionRequestV2.__dataclass_fields__), "request")
    if root["schema"] != NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA:
        raise Nano3GlobalConsumptionRequestV2Error("unsupported request schema")
    requester_key_id = _key_id(root["requester_key_id"], "requester_key_id")
    return Nano3GlobalConsumptionRequestV2(
        NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA,
        _uuid4(root["request_id"], "request_id"),
        requester_key_id,
        _parse_trust(root["trust"]),
        _parse_authority(root["authority"]),
        _parse_session(root["session"]),
        _parse_target(root["target"]),
        _parse_bindings(root["bindings"]),
        _parse_intent(root["intent"]),
        _parse_timing(root["timing"]),
        _parse_signer(root["signer"], requester_key_id),
    )


def build_nano3_global_consumption_request_v2(
    *,
    expected_bindings: Nano3GlobalConsumptionRequestV2ExpectedBindings,
) -> bytes:
    if type(expected_bindings) is not Nano3GlobalConsumptionRequestV2ExpectedBindings:
        raise Nano3GlobalConsumptionRequestV2Error(
            "request builder requires exact expected bindings"
        )
    request = Nano3GlobalConsumptionRequestV2(
        NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA,
        expected_bindings.request_id,
        expected_bindings.requester_key_id,
        expected_bindings.trust,
        expected_bindings.authority,
        expected_bindings.session,
        expected_bindings.target,
        expected_bindings.bindings,
        expected_bindings.intent,
        expected_bindings.timing,
        Nano3GlobalConsumptionRequestV2Signer(
            "ed25519",
            expected_bindings.requester_key_id,
            True,
            NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_ROLE,
            NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_PURPOSE,
        ),
    )
    raw = canonical_nano3_global_consumption_request_v2_bytes(asdict(request))
    parse_nano3_global_consumption_request_v2(raw)
    return raw


def verify_nano3_global_consumption_request_v2(
    *,
    record_bytes: bytes,
    signature: bytes,
    requester_public_key: bytes,
    expected_bindings: Nano3GlobalConsumptionRequestV2ExpectedBindings,
    verification_time_utc: int,
) -> Nano3GlobalConsumptionRequestV2Verification:
    request = parse_nano3_global_consumption_request_v2(record_bytes)
    expected_raw = build_nano3_global_consumption_request_v2(
        expected_bindings=expected_bindings
    )
    if record_bytes != expected_raw:
        raise Nano3GlobalConsumptionRequestV2Error(
            "request differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if not request.timing.issued_at_utc <= now < request.timing.expires_at_utc:
        raise Nano3GlobalConsumptionRequestV2Error(
            "global-consumption request is not live at verification time"
        )
    try:
        key = receipt_v2._validate_public_key(requester_public_key)
        admitted_signature = receipt_v2._validate_signature(signature)
    except receipt_v2.Nano3GlobalConsumptionV2Error as exc:
        raise Nano3GlobalConsumptionRequestV2Error(
            f"request Ed25519 admission failed: {exc}"
        ) from exc
    key_sha256 = hashlib.sha256(key).hexdigest()
    if request.requester_key_id != "ed25519-sha256:" + key_sha256:
        raise Nano3GlobalConsumptionRequestV2Error(
            "requester key ID differs from supplied public key"
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(admitted_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3GlobalConsumptionRequestV2Error(
            "requester detached signature is invalid"
        ) from exc
    return Nano3GlobalConsumptionRequestV2Verification(
        request,
        hashlib.sha256(record_bytes).hexdigest(),
        key_sha256,
        now,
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
