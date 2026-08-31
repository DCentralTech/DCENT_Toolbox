# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification primitives for Nano 3 fixture consumption records.

These schemas bind an exact deployment request to an exact, detached-signed
fixture receipt.  They intentionally do not implement a global authority or a
fixture transport.  In particular, a valid offline receipt cannot establish
that no other authority has consumed the same nonce.  Every result is
therefore explicitly non-authorizing and records zero device contact.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA = "dcent.nano3.global-consumption-request.v1"
NANO3_GLOBAL_CONSUMPTION_RECEIPT_SCHEMA = "dcent.nano3.global-consumption-receipt.v1"
NANO3_FIXTURE_AUTHORITY_MODE = "fixture-secure-ledger-v1"
NANO3_GLOBAL_CONSUMPTION_SCOPE = "nano3-protected-rootfs-deployment-v1"
NANO3_GLOBAL_CONSUMPTION_OUTCOME = "consumed-for-nano3-protected-rootfs-deployment-no-refund-v1"
NANO3_NAND_FINGERPRINT_CONTRACT = "dcent.nano3.nand-fingerprint.v1"
NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD = "canaan-avalon-nano3-manufacturer-evidence-sha256-v1"
NANO3_GLOBAL_CONSUMPTION_MAX_BYTES = 64 * 1024
NANO3_GLOBAL_CONSUMPTION_MAX_TTL_SECONDS = 120
NANO3_FIXTURE_SIGNATURE_BYTES = 64
NANO3_FIXTURE_PUBLIC_KEY_BYTES = 32

_MAX_INTEGER = 0x7FFF_FFFF_FFFF_FFFF
_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "dummy",
    "example",
    "not-approved",
    "not_approved",
    "pending",
    "placeholder",
    "sample",
    "tbd",
    "to-be-determined",
    "to_be_determined",
    "unapproved",
    "unknown",
    "unverified",
)


class Nano3FixtureAuthorityError(RuntimeError):
    """A fixture-authority record failed closed without device contact."""


@dataclass(frozen=True)
class Nano3ConsumptionRelease:
    manifest_sha256: str
    image_sha256: str
    qualification_record_sha256: str


@dataclass(frozen=True)
class Nano3ConsumptionRecovery:
    capsule_sha256: str
    medium_receipt_sha256: str
    loader_sha256: str


@dataclass(frozen=True)
class Nano3NandFingerprint:
    contract: str
    manufacturer: str
    manufacturer_id_hex: str
    device_id_hex: str
    capacity_bytes: int
    page_size_bytes: int
    erase_block_size_bytes: int
    probe_evidence_sha256: str
    fingerprint_sha256: str


@dataclass(frozen=True)
class Nano3ConsumptionTarget:
    manufacturer: str
    manufacturer_identity_method: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_identity_evidence_sha256: str
    nand_fingerprint: Nano3NandFingerprint


@dataclass(frozen=True)
class Nano3ConsumptionAssets:
    fixture_asset_id: str
    charger_asset_id: str
    cable_asset_id: str


@dataclass(frozen=True)
class Nano3ConsumptionAuthority:
    mode: str
    authority_key_id: str
    counter_domain: str


@dataclass(frozen=True)
class Nano3ConsumptionSession:
    session_id: str
    host_challenge: str


@dataclass(frozen=True)
class Nano3ConsumptionValidity:
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequest:
    schema: str
    request_id: str
    operation_nonce: str
    authorization_scope: str
    session: Nano3ConsumptionSession
    permit_sha256: str
    release: Nano3ConsumptionRelease
    recovery: Nano3ConsumptionRecovery
    target: Nano3ConsumptionTarget
    assets: Nano3ConsumptionAssets
    authority: Nano3ConsumptionAuthority
    validity: Nano3ConsumptionValidity


@dataclass(frozen=True)
class Nano3GlobalConsumptionExpectedBindings:
    request_id: str
    operation_nonce: str
    authorization_scope: str
    session: Nano3ConsumptionSession
    permit_sha256: str
    release: Nano3ConsumptionRelease
    recovery: Nano3ConsumptionRecovery
    target: Nano3ConsumptionTarget
    assets: Nano3ConsumptionAssets
    authority: Nano3ConsumptionAuthority
    validity: Nano3ConsumptionValidity


@dataclass(frozen=True)
class Nano3ConsumptionReceiptAuthority:
    mode: str
    authority_key_id: str
    counter_domain: str
    fixture_counter: int


@dataclass(frozen=True)
class Nano3ConsumptionDurableCommits:
    nonce_rollback_protected: bool
    fixture_secure_log_committed: bool
    recovery_medium_receipt_committed: bool
    interlock_session_latched: bool


@dataclass(frozen=True)
class Nano3ConsumptionApproval:
    algorithm: str
    fixture_key_id: str
    detached: bool


@dataclass(frozen=True)
class Nano3GlobalConsumptionReceipt:
    schema: str
    receipt_id: str
    request_sha256: str
    operation_nonce: str
    authorization_scope: str
    session: Nano3ConsumptionSession
    permit_sha256: str
    release: Nano3ConsumptionRelease
    recovery: Nano3ConsumptionRecovery
    target: Nano3ConsumptionTarget
    assets: Nano3ConsumptionAssets
    authority: Nano3ConsumptionReceiptAuthority
    outcome: str
    durable_commits: Nano3ConsumptionDurableCommits
    issued_at_utc: int
    approval: Nano3ConsumptionApproval


@dataclass(frozen=True)
class Nano3GlobalConsumptionRequestVerification:
    request: Nano3GlobalConsumptionRequest
    request_sha256: str
    verification_time_utc: int
    trusted_time_proven: bool = field(default=False, init=False)
    global_uniqueness_proven: bool = field(default=False, init=False)
    physical_target_identity_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


@dataclass(frozen=True)
class Nano3GlobalConsumptionReceiptVerification:
    request: Nano3GlobalConsumptionRequest
    receipt: Nano3GlobalConsumptionReceipt
    request_sha256: str
    receipt_sha256: str
    fixture_public_key_sha256: str
    verification_time_utc: int
    trusted_time_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    global_uniqueness_proven: bool = field(default=False, init=False)
    physical_target_identity_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical_bytes(record: Mapping[str, object], label: str) -> bytes:
    try:
        encoded = json.dumps(
            record,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureAuthorityError(
            f"{label} cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_global_consumption_request_bytes(
    request: Mapping[str, object],
) -> bytes:
    """Serialize a global-consumption request as deterministic ASCII JSON."""

    return _canonical_bytes(request, "global-consumption request")


def canonical_nano3_global_consumption_receipt_bytes(
    receipt: Mapping[str, object],
) -> bytes:
    """Serialize a global-consumption receipt as deterministic ASCII JSON."""

    return _canonical_bytes(receipt, "global-consumption receipt")


def _reject_duplicate_keys(
    pairs: Iterable[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureAuthorityError(f"fixture-authority record repeats JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3FixtureAuthorityError(
        f"fixture-authority record contains non-integer number {value!r}"
    )


def _load_record(
    record_bytes: bytes,
    *,
    schema: str,
    label: str,
) -> dict[str, object]:
    if not isinstance(record_bytes, bytes):
        raise Nano3FixtureAuthorityError(f"{label} must be supplied as bytes")
    if not 0 < len(record_bytes) <= NANO3_GLOBAL_CONSUMPTION_MAX_BYTES:
        raise Nano3FixtureAuthorityError(f"{label} size is outside the admitted bound")
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3FixtureAuthorityError(f"cannot parse {label}: {exc}") from exc
    root = _require_object(root, label)
    if _canonical_bytes(root, label) != record_bytes:
        raise Nano3FixtureAuthorityError(f"{label} is not canonical deterministic ASCII JSON")
    if root.get("schema") != schema:
        raise Nano3FixtureAuthorityError(f"unsupported {label} schema {root.get('schema')!r}")
    return root


def _require_object(value: object, context: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3FixtureAuthorityError(f"{context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], expected: Iterable[str], context: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3FixtureAuthorityError(
            f"{context} keys mismatch: missing={sorted(expected_set - actual)}, "
            f"unknown={sorted(actual - expected_set)}"
        )


def _require_text(
    value: object,
    context: str,
    *,
    maximum: int = 256,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or value != value.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or any(marker in value.lower() for marker in _PLACEHOLDER_MARKERS)
    ):
        raise Nano3FixtureAuthorityError(
            f"{context} must be bounded printable non-placeholder ASCII without whitespace"
        )
    return value


def _require_sha256(value: object, context: str, *, nonzero: bool = True) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or (nonzero and value == "0" * 64)
    ):
        qualifier = " nonzero" if nonzero else ""
        raise Nano3FixtureAuthorityError(f"{context} must be{qualifier} lowercase SHA-256 hex")
    return value


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int = 1,
    maximum: int = _MAX_INTEGER,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum or value > maximum:
        raise Nano3FixtureAuthorityError(f"{context} must be an integer in {minimum}..{maximum}")
    return value


def _require_true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3FixtureAuthorityError(f"{context} must be exactly true")
    return True


def _require_key_id(value: object, context: str) -> str:
    key_id = _require_text(value, context, maximum=80)
    prefix = "ed25519-sha256:"
    if not key_id.startswith(prefix):
        raise Nano3FixtureAuthorityError(f"{context} must be an Ed25519 SHA-256 key ID")
    _require_sha256(key_id[len(prefix) :], context)
    return key_id


def _require_uuid(value: object, context: str) -> str:
    text_value = _require_text(value, context, maximum=36)
    try:
        parsed = uuid.UUID(text_value)
    except ValueError as exc:
        raise Nano3FixtureAuthorityError(f"{context} must be a canonical UUID") from exc
    if parsed.int == 0 or str(parsed) != text_value:
        raise Nano3FixtureAuthorityError(f"{context} must be a nonzero lowercase canonical UUID")
    return text_value


def _require_hex_identifier(value: object, context: str, *, maximum_bytes: int) -> str:
    if (
        not isinstance(value, str)
        or len(value) < 2
        or len(value) > maximum_bytes * 2
        or len(value) % 2
        or any(character not in "0123456789abcdef" for character in value)
        or set(value) == {"0"}
    ):
        raise Nano3FixtureAuthorityError(
            f"{context} must be bounded nonzero lowercase even-length hex"
        )
    return value


def canonical_nano3_nand_fingerprint_preimage_bytes(
    facts: Mapping[str, object],
) -> bytes:
    """Encode the closed v1 NAND identity preimage used by the digest contract."""

    _require_exact_keys(
        facts,
        (
            "contract",
            "manufacturer",
            "manufacturer_id_hex",
            "device_id_hex",
            "capacity_bytes",
            "page_size_bytes",
            "erase_block_size_bytes",
            "probe_evidence_sha256",
        ),
        "nand fingerprint preimage",
    )
    if facts["contract"] != NANO3_NAND_FINGERPRINT_CONTRACT:
        raise Nano3FixtureAuthorityError("NAND fingerprint contract is unsupported")
    _require_text(facts["manufacturer"], "nand fingerprint manufacturer")
    _require_hex_identifier(
        facts["manufacturer_id_hex"],
        "nand fingerprint manufacturer_id_hex",
        maximum_bytes=4,
    )
    _require_hex_identifier(
        facts["device_id_hex"],
        "nand fingerprint device_id_hex",
        maximum_bytes=8,
    )
    _require_integer(facts["capacity_bytes"], "nand fingerprint capacity_bytes")
    _require_integer(facts["page_size_bytes"], "nand fingerprint page_size_bytes")
    _require_integer(facts["erase_block_size_bytes"], "nand fingerprint erase_block_size_bytes")
    _require_sha256(facts["probe_evidence_sha256"], "nand fingerprint probe_evidence_sha256")
    return _canonical_bytes(facts, "NAND fingerprint preimage")


def compute_nano3_nand_fingerprint_sha256(
    facts: Mapping[str, object],
) -> str:
    """Recompute the domain-separated v1 fingerprint from exact observed facts."""

    return hashlib.sha256(canonical_nano3_nand_fingerprint_preimage_bytes(facts)).hexdigest()


def _parse_release(value: object, context: str) -> Nano3ConsumptionRelease:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        ("manifest_sha256", "image_sha256", "qualification_record_sha256"),
        context,
    )
    return Nano3ConsumptionRelease(
        manifest_sha256=_require_sha256(item["manifest_sha256"], f"{context}.manifest_sha256"),
        image_sha256=_require_sha256(item["image_sha256"], f"{context}.image_sha256"),
        qualification_record_sha256=_require_sha256(
            item["qualification_record_sha256"],
            f"{context}.qualification_record_sha256",
        ),
    )


def _parse_recovery(value: object, context: str) -> Nano3ConsumptionRecovery:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        ("capsule_sha256", "medium_receipt_sha256", "loader_sha256"),
        context,
    )
    return Nano3ConsumptionRecovery(
        capsule_sha256=_require_sha256(item["capsule_sha256"], f"{context}.capsule_sha256"),
        medium_receipt_sha256=_require_sha256(
            item["medium_receipt_sha256"], f"{context}.medium_receipt_sha256"
        ),
        loader_sha256=_require_sha256(item["loader_sha256"], f"{context}.loader_sha256"),
    )


def _parse_nand_fingerprint(value: object, context: str) -> Nano3NandFingerprint:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        (
            "contract",
            "manufacturer",
            "manufacturer_id_hex",
            "device_id_hex",
            "capacity_bytes",
            "page_size_bytes",
            "erase_block_size_bytes",
            "probe_evidence_sha256",
            "fingerprint_sha256",
        ),
        context,
    )
    preimage = {key: value for key, value in item.items() if key != "fingerprint_sha256"}
    fingerprint_sha256 = _require_sha256(
        item["fingerprint_sha256"], f"{context}.fingerprint_sha256"
    )
    if compute_nano3_nand_fingerprint_sha256(preimage) != fingerprint_sha256:
        raise Nano3FixtureAuthorityError(
            f"{context}.fingerprint_sha256 does not match the v1 contract preimage"
        )
    return Nano3NandFingerprint(
        contract=NANO3_NAND_FINGERPRINT_CONTRACT,
        manufacturer=_require_text(item["manufacturer"], f"{context}.manufacturer"),
        manufacturer_id_hex=_require_hex_identifier(
            item["manufacturer_id_hex"],
            f"{context}.manufacturer_id_hex",
            maximum_bytes=4,
        ),
        device_id_hex=_require_hex_identifier(
            item["device_id_hex"], f"{context}.device_id_hex", maximum_bytes=8
        ),
        capacity_bytes=_require_integer(item["capacity_bytes"], f"{context}.capacity_bytes"),
        page_size_bytes=_require_integer(item["page_size_bytes"], f"{context}.page_size_bytes"),
        erase_block_size_bytes=_require_integer(
            item["erase_block_size_bytes"], f"{context}.erase_block_size_bytes"
        ),
        probe_evidence_sha256=_require_sha256(
            item["probe_evidence_sha256"], f"{context}.probe_evidence_sha256"
        ),
        fingerprint_sha256=fingerprint_sha256,
    )


def _parse_target(value: object, context: str) -> Nano3ConsumptionTarget:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        (
            "manufacturer",
            "manufacturer_identity_method",
            "model",
            "model_profile_revision",
            "hardware_revision",
            "unit_asset_id",
            "manufacturer_identity_evidence_sha256",
            "nand_fingerprint",
        ),
        context,
    )
    manufacturer = _require_text(item["manufacturer"], f"{context}.manufacturer")
    if manufacturer != "canaan":
        raise Nano3FixtureAuthorityError(f"{context}.manufacturer must be exactly 'canaan'")
    manufacturer_identity_method = _require_text(
        item["manufacturer_identity_method"],
        f"{context}.manufacturer_identity_method",
    )
    if manufacturer_identity_method != NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD:
        raise Nano3FixtureAuthorityError(f"{context}.manufacturer_identity_method is unsupported")
    model = _require_text(item["model"], f"{context}.model")
    if model != "nano3":
        raise Nano3FixtureAuthorityError(f"{context}.model must be exactly 'nano3'")
    return Nano3ConsumptionTarget(
        manufacturer=manufacturer,
        manufacturer_identity_method=manufacturer_identity_method,
        model=model,
        model_profile_revision=_require_text(
            item["model_profile_revision"], f"{context}.model_profile_revision"
        ),
        hardware_revision=_require_text(item["hardware_revision"], f"{context}.hardware_revision"),
        unit_asset_id=_require_text(item["unit_asset_id"], f"{context}.unit_asset_id"),
        manufacturer_identity_evidence_sha256=_require_sha256(
            item["manufacturer_identity_evidence_sha256"],
            f"{context}.manufacturer_identity_evidence_sha256",
        ),
        nand_fingerprint=_parse_nand_fingerprint(
            item["nand_fingerprint"], f"{context}.nand_fingerprint"
        ),
    )


def _parse_assets(value: object, context: str) -> Nano3ConsumptionAssets:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        ("fixture_asset_id", "charger_asset_id", "cable_asset_id"),
        context,
    )
    return Nano3ConsumptionAssets(
        fixture_asset_id=_require_text(item["fixture_asset_id"], f"{context}.fixture_asset_id"),
        charger_asset_id=_require_text(item["charger_asset_id"], f"{context}.charger_asset_id"),
        cable_asset_id=_require_text(item["cable_asset_id"], f"{context}.cable_asset_id"),
    )


def _parse_authority(value: object, context: str) -> Nano3ConsumptionAuthority:
    item = _require_object(value, context)
    _require_exact_keys(item, ("mode", "authority_key_id", "counter_domain"), context)
    mode = _require_text(item["mode"], f"{context}.mode")
    if mode != NANO3_FIXTURE_AUTHORITY_MODE:
        raise Nano3FixtureAuthorityError(f"{context}.mode is unsupported")
    return Nano3ConsumptionAuthority(
        mode=mode,
        authority_key_id=_require_key_id(item["authority_key_id"], f"{context}.authority_key_id"),
        counter_domain=_require_text(item["counter_domain"], f"{context}.counter_domain"),
    )


def _parse_session(value: object, context: str) -> Nano3ConsumptionSession:
    item = _require_object(value, context)
    _require_exact_keys(item, ("session_id", "host_challenge"), context)
    return Nano3ConsumptionSession(
        session_id=_require_uuid(item["session_id"], f"{context}.session_id"),
        host_challenge=_require_sha256(item["host_challenge"], f"{context}.host_challenge"),
    )


def _parse_validity(value: object, context: str) -> Nano3ConsumptionValidity:
    item = _require_object(value, context)
    _require_exact_keys(item, ("issued_at_utc", "expires_at_utc"), context)
    issued_at = _require_integer(item["issued_at_utc"], f"{context}.issued_at_utc")
    expires_at = _require_integer(item["expires_at_utc"], f"{context}.expires_at_utc")
    ttl = expires_at - issued_at
    if ttl <= 0 or ttl > NANO3_GLOBAL_CONSUMPTION_MAX_TTL_SECONDS:
        raise Nano3FixtureAuthorityError(
            "global-consumption validity TTL must be in 1..120 seconds"
        )
    return Nano3ConsumptionValidity(
        issued_at_utc=issued_at,
        expires_at_utc=expires_at,
    )


def parse_nano3_global_consumption_request(
    record_bytes: bytes,
) -> Nano3GlobalConsumptionRequest:
    """Parse strict canonical request bytes into non-authorizing facts."""

    root = _load_record(
        record_bytes,
        schema=NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA,
        label="global-consumption request",
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "request_id",
            "operation_nonce",
            "authorization_scope",
            "session",
            "permit_sha256",
            "release",
            "recovery",
            "target",
            "assets",
            "authority",
            "validity",
        ),
        "global-consumption request",
    )
    authorization_scope = _require_text(
        root["authorization_scope"],
        "global-consumption request.authorization_scope",
    )
    if authorization_scope != NANO3_GLOBAL_CONSUMPTION_SCOPE:
        raise Nano3FixtureAuthorityError(
            "global-consumption request authorization scope is unsupported"
        )
    return Nano3GlobalConsumptionRequest(
        schema=NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA,
        request_id=_require_uuid(root["request_id"], "global-consumption request.request_id"),
        operation_nonce=_require_sha256(
            root["operation_nonce"],
            "global-consumption request.operation_nonce",
            nonzero=True,
        ),
        authorization_scope=authorization_scope,
        session=_parse_session(root["session"], "global-consumption request.session"),
        permit_sha256=_require_sha256(
            root["permit_sha256"], "global-consumption request.permit_sha256"
        ),
        release=_parse_release(root["release"], "global-consumption request.release"),
        recovery=_parse_recovery(root["recovery"], "global-consumption request.recovery"),
        target=_parse_target(root["target"], "global-consumption request.target"),
        assets=_parse_assets(root["assets"], "global-consumption request.assets"),
        authority=_parse_authority(root["authority"], "global-consumption request.authority"),
        validity=_parse_validity(root["validity"], "global-consumption request.validity"),
    )


def _parse_receipt_authority(value: object, context: str) -> Nano3ConsumptionReceiptAuthority:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        ("mode", "authority_key_id", "counter_domain", "fixture_counter"),
        context,
    )
    base = _parse_authority(
        {
            "mode": item["mode"],
            "authority_key_id": item["authority_key_id"],
            "counter_domain": item["counter_domain"],
        },
        context,
    )
    return Nano3ConsumptionReceiptAuthority(
        mode=base.mode,
        authority_key_id=base.authority_key_id,
        counter_domain=base.counter_domain,
        fixture_counter=_require_integer(item["fixture_counter"], f"{context}.fixture_counter"),
    )


def parse_nano3_global_consumption_receipt(
    record_bytes: bytes,
) -> Nano3GlobalConsumptionReceipt:
    """Parse strict canonical signed-receipt bytes into non-authorizing facts."""

    root = _load_record(
        record_bytes,
        schema=NANO3_GLOBAL_CONSUMPTION_RECEIPT_SCHEMA,
        label="global-consumption receipt",
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "receipt_id",
            "request_sha256",
            "operation_nonce",
            "authorization_scope",
            "session",
            "permit_sha256",
            "release",
            "recovery",
            "target",
            "assets",
            "authority",
            "outcome",
            "durable_commits",
            "issued_at_utc",
            "approval",
        ),
        "global-consumption receipt",
    )
    commits = _require_object(root["durable_commits"], "global-consumption receipt.durable_commits")
    _require_exact_keys(
        commits,
        (
            "nonce_rollback_protected",
            "fixture_secure_log_committed",
            "recovery_medium_receipt_committed",
            "interlock_session_latched",
        ),
        "global-consumption receipt.durable_commits",
    )
    approval = _require_object(root["approval"], "global-consumption receipt.approval")
    _require_exact_keys(
        approval,
        ("algorithm", "fixture_key_id", "detached"),
        "global-consumption receipt.approval",
    )
    algorithm = _require_text(
        approval["algorithm"], "global-consumption receipt.approval.algorithm"
    )
    if algorithm != "ed25519":
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt approval.algorithm must be ed25519"
        )
    fixture_key_id = _require_key_id(
        approval["fixture_key_id"],
        "global-consumption receipt.approval.fixture_key_id",
    )
    authority = _parse_receipt_authority(root["authority"], "global-consumption receipt.authority")
    if authority.authority_key_id != fixture_key_id:
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt authority and approval key IDs disagree"
        )
    outcome = _require_text(root["outcome"], "global-consumption receipt.outcome")
    if outcome != NANO3_GLOBAL_CONSUMPTION_OUTCOME:
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt outcome is outside the protected Nano 3 scope"
        )
    authorization_scope = _require_text(
        root["authorization_scope"],
        "global-consumption receipt.authorization_scope",
    )
    if authorization_scope != NANO3_GLOBAL_CONSUMPTION_SCOPE:
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt authorization scope is unsupported"
        )
    return Nano3GlobalConsumptionReceipt(
        schema=NANO3_GLOBAL_CONSUMPTION_RECEIPT_SCHEMA,
        receipt_id=_require_uuid(root["receipt_id"], "global-consumption receipt.receipt_id"),
        request_sha256=_require_sha256(
            root["request_sha256"], "global-consumption receipt.request_sha256"
        ),
        operation_nonce=_require_sha256(
            root["operation_nonce"],
            "global-consumption receipt.operation_nonce",
            nonzero=True,
        ),
        authorization_scope=authorization_scope,
        session=_parse_session(root["session"], "global-consumption receipt.session"),
        permit_sha256=_require_sha256(
            root["permit_sha256"], "global-consumption receipt.permit_sha256"
        ),
        release=_parse_release(root["release"], "global-consumption receipt.release"),
        recovery=_parse_recovery(root["recovery"], "global-consumption receipt.recovery"),
        target=_parse_target(root["target"], "global-consumption receipt.target"),
        assets=_parse_assets(root["assets"], "global-consumption receipt.assets"),
        authority=authority,
        outcome=outcome,
        durable_commits=Nano3ConsumptionDurableCommits(
            nonce_rollback_protected=_require_true(
                commits["nonce_rollback_protected"],
                "global-consumption receipt.durable_commits.nonce_rollback_protected",
            ),
            fixture_secure_log_committed=_require_true(
                commits["fixture_secure_log_committed"],
                "global-consumption receipt.durable_commits.fixture_secure_log_committed",
            ),
            recovery_medium_receipt_committed=_require_true(
                commits["recovery_medium_receipt_committed"],
                "global-consumption receipt.durable_commits.recovery_medium_receipt_committed",
            ),
            interlock_session_latched=_require_true(
                commits["interlock_session_latched"],
                "global-consumption receipt.durable_commits.interlock_session_latched",
            ),
        ),
        issued_at_utc=_require_integer(
            root["issued_at_utc"], "global-consumption receipt.issued_at_utc"
        ),
        approval=Nano3ConsumptionApproval(
            algorithm=algorithm,
            fixture_key_id=fixture_key_id,
            detached=_require_true(
                approval["detached"],
                "global-consumption receipt.approval.detached",
            ),
        ),
    )


def verify_nano3_global_consumption_request(
    *,
    record_bytes: bytes,
    expected_bindings: Nano3GlobalConsumptionExpectedBindings,
    verification_time_utc: int,
) -> Nano3GlobalConsumptionRequestVerification:
    """Verify an exact request binding without granting mutation authority."""

    if not isinstance(expected_bindings, Nano3GlobalConsumptionExpectedBindings):
        raise Nano3FixtureAuthorityError(
            "global-consumption request requires typed independent expected bindings"
        )
    projection = {
        "schema": NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA,
        **asdict(expected_bindings),
    }
    expected_request = parse_nano3_global_consumption_request(
        canonical_nano3_global_consumption_request_bytes(projection)
    )
    request = parse_nano3_global_consumption_request(record_bytes)
    if request != expected_request:
        raise Nano3FixtureAuthorityError("global-consumption request exact binding mismatch")
    verification_time = _require_integer(verification_time_utc, "verification_time_utc")
    if not (request.validity.issued_at_utc <= verification_time < request.validity.expires_at_utc):
        raise Nano3FixtureAuthorityError(
            "global-consumption request is not fresh at verification time"
        )
    return Nano3GlobalConsumptionRequestVerification(
        request=request,
        request_sha256=hashlib.sha256(record_bytes).hexdigest(),
        verification_time_utc=verification_time,
    )


def verify_nano3_global_consumption_receipt(
    *,
    request_bytes: bytes,
    receipt_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_request_bindings: Nano3GlobalConsumptionExpectedBindings,
    trusted_previous_fixture_counter: int,
    verification_time_utc: int,
) -> Nano3GlobalConsumptionReceiptVerification:
    """Verify one exact signed durable receipt, never global uniqueness.

    The exact prior counter must come from caller-controlled trusted state.
    This pure verifier neither reads nor advances that state.
    """

    if not isinstance(receipt_bytes, bytes) or not (
        0 < len(receipt_bytes) <= NANO3_GLOBAL_CONSUMPTION_MAX_BYTES
    ):
        raise Nano3FixtureAuthorityError("global-consumption receipt must be bounded raw bytes")
    if not isinstance(signature, bytes) or len(signature) != NANO3_FIXTURE_SIGNATURE_BYTES:
        raise Nano3FixtureAuthorityError(
            "global-consumption signature must be exactly 64 raw bytes"
        )
    if (
        not isinstance(fixture_public_key, bytes)
        or len(fixture_public_key) != NANO3_FIXTURE_PUBLIC_KEY_BYTES
    ):
        raise Nano3FixtureAuthorityError("fixture public key must be exactly 32 raw bytes")
    if not isinstance(expected_request_bindings, Nano3GlobalConsumptionExpectedBindings):
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt requires typed independent request bindings"
        )
    expected_key_id = _require_key_id(
        expected_request_bindings.authority.authority_key_id,
        "expected_request_bindings.authority.authority_key_id",
    )
    derived_key_id = "ed25519-sha256:" + hashlib.sha256(fixture_public_key).hexdigest()
    if derived_key_id != expected_key_id:
        raise Nano3FixtureAuthorityError(
            "fixture public key does not match expected fixture key ID"
        )
    try:
        Ed25519PublicKey.from_public_bytes(fixture_public_key).verify(signature, receipt_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureAuthorityError("global-consumption receipt signature is invalid") from exc

    request_verification = verify_nano3_global_consumption_request(
        record_bytes=request_bytes,
        expected_bindings=expected_request_bindings,
        verification_time_utc=verification_time_utc,
    )
    request = request_verification.request
    receipt = parse_nano3_global_consumption_receipt(receipt_bytes)
    request_sha256 = hashlib.sha256(request_bytes).hexdigest()
    if receipt.request_sha256 != request_sha256:
        raise Nano3FixtureAuthorityError("global-consumption receipt request hash mismatch")
    if receipt.approval.fixture_key_id != expected_key_id:
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt signed fixture key ID mismatch"
        )
    expected_receipt_authority = Nano3ConsumptionReceiptAuthority(
        mode=request.authority.mode,
        authority_key_id=request.authority.authority_key_id,
        counter_domain=request.authority.counter_domain,
        fixture_counter=receipt.authority.fixture_counter,
    )
    if receipt.authority != expected_receipt_authority:
        raise Nano3FixtureAuthorityError("global-consumption receipt authority binding mismatch")
    if request.authority.authority_key_id != expected_key_id:
        raise Nano3FixtureAuthorityError("global-consumption request authority key ID mismatch")
    if (
        receipt.operation_nonce != request.operation_nonce
        or receipt.authorization_scope != request.authorization_scope
        or receipt.session != request.session
        or receipt.permit_sha256 != request.permit_sha256
        or receipt.release != request.release
        or receipt.recovery != request.recovery
        or receipt.target != request.target
        or receipt.assets != request.assets
    ):
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt exact request binding mismatch"
        )
    if (
        type(trusted_previous_fixture_counter) is not int
        or trusted_previous_fixture_counter < 0
        or trusted_previous_fixture_counter >= _MAX_INTEGER
    ):
        raise Nano3FixtureAuthorityError(
            "trusted_previous_fixture_counter is outside the admitted range"
        )
    if receipt.authority.fixture_counter != trusted_previous_fixture_counter + 1:
        raise Nano3FixtureAuthorityError(
            "global-consumption fixture counter must advance trusted state by exactly one"
        )
    verification_time = request_verification.verification_time_utc
    if not (
        request.validity.issued_at_utc
        <= receipt.issued_at_utc
        <= verification_time
        < request.validity.expires_at_utc
    ):
        raise Nano3FixtureAuthorityError(
            "global-consumption receipt is outside the fresh request window"
        )
    return Nano3GlobalConsumptionReceiptVerification(
        request=request,
        receipt=receipt,
        request_sha256=request_sha256,
        receipt_sha256=hashlib.sha256(receipt_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(fixture_public_key).hexdigest(),
        verification_time_utc=verification_time,
    )


__all__ = [
    "NANO3_GLOBAL_CONSUMPTION_REQUEST_SCHEMA",
    "NANO3_GLOBAL_CONSUMPTION_RECEIPT_SCHEMA",
    "NANO3_FIXTURE_AUTHORITY_MODE",
    "NANO3_GLOBAL_CONSUMPTION_SCOPE",
    "NANO3_GLOBAL_CONSUMPTION_OUTCOME",
    "NANO3_NAND_FINGERPRINT_CONTRACT",
    "NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD",
    "Nano3FixtureAuthorityError",
    "Nano3ConsumptionRelease",
    "Nano3ConsumptionRecovery",
    "Nano3NandFingerprint",
    "Nano3ConsumptionTarget",
    "Nano3ConsumptionAssets",
    "Nano3ConsumptionAuthority",
    "Nano3ConsumptionSession",
    "Nano3ConsumptionValidity",
    "Nano3GlobalConsumptionRequest",
    "Nano3GlobalConsumptionExpectedBindings",
    "Nano3GlobalConsumptionReceipt",
    "Nano3GlobalConsumptionRequestVerification",
    "Nano3GlobalConsumptionReceiptVerification",
    "canonical_nano3_global_consumption_request_bytes",
    "canonical_nano3_global_consumption_receipt_bytes",
    "canonical_nano3_nand_fingerprint_preimage_bytes",
    "compute_nano3_nand_fingerprint_sha256",
    "parse_nano3_global_consumption_request",
    "parse_nano3_global_consumption_receipt",
    "verify_nano3_global_consumption_request",
    "verify_nano3_global_consumption_receipt",
]
