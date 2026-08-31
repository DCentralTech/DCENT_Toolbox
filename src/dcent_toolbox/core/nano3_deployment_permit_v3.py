# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verifier for short-lived Nano 3 deployment permits v3."""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core import k230_release_manifest_v6 as release_v6


NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA = "dcent.nano3.deployment-permit.v3"
NANO3_DEPLOYMENT_PERMIT_V3_AUTHORIZATION_CLASS = (
    "nano3-protected-rootfs-install-v3"
)
NANO3_DEPLOYMENT_PERMIT_V3_ROLE = "nano3-deployment-safety-authority"
NANO3_DEPLOYMENT_PERMIT_V3_PURPOSE = "approve-exact-attended-pre-erase-session"
NANO3_DEPLOYMENT_PERMIT_V3_SCOPE = "signed-attended-preflight-claim-only"
NANO3_DEPLOYMENT_PERMIT_V3_MAX_BYTES = 96 * 1024
NANO3_DEPLOYMENT_PERMIT_V3_MAX_DEPTH = 16
NANO3_DEPLOYMENT_PERMIT_V3_MAX_TTL_SECONDS = 900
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


class Nano3DeploymentPermitV3Error(RuntimeError):
    """A v3 permit failed closed without external I/O."""


@dataclass(frozen=True)
class Nano3PermitV3Trust:
    admitted_erase_trust_profile_sha256: str
    safety_authority_key_id: str


@dataclass(frozen=True)
class Nano3PermitV3Release:
    release_manifest_sha256: str
    candidate_image_sha256: str
    rollback_image_sha256: str
    loader_sha256: str
    production_qualification_sha256: str
    protected_coexistence_proof_sha256: str


@dataclass(frozen=True)
class Nano3PermitV3Target:
    manufacturer: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_evidence_sha256: str
    nand_fingerprint_sha256: str


@dataclass(frozen=True)
class Nano3PermitV3Fixture:
    fixture_id: str
    station_id: str
    controller_id: str
    controller_firmware_sha256: str
    charger_asset_id: str
    charger_identity_sha256: str
    cable_asset_id: str
    cable_identity_sha256: str


@dataclass(frozen=True)
class Nano3PermitV3Session:
    session_id: str
    campaign_id: str
    host_challenge: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3PermitV3RecoveryCounter:
    recovery_set_binding_sha256: str
    counter_domain: str
    predecessor_counter: int
    required_current_counter: int


@dataclass(frozen=True)
class Nano3PermitV3Preflight:
    attended: bool
    exact_assets_confirmed: bool
    independent_interlock_armed: bool
    normally_open_deenergized_test_passed: bool
    edm_healthy: bool
    e_stop_tested: bool
    hashing_disabled_at_issue: bool
    two_recovery_media_confirmed: bool
    online_consumption_authority_reachable: bool


@dataclass(frozen=True)
class Nano3PermitV3Validity:
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3PermitV3Approval:
    authorization_class: str
    destructive_flash_under_interlock_authorized: bool


@dataclass(frozen=True)
class Nano3PermitV3Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3DeploymentPermitV3:
    schema: str
    permit_id: str
    trust: Nano3PermitV3Trust
    release: Nano3PermitV3Release
    target: Nano3PermitV3Target
    fixture: Nano3PermitV3Fixture
    session: Nano3PermitV3Session
    recovery_counter: Nano3PermitV3RecoveryCounter
    preflight: Nano3PermitV3Preflight
    validity: Nano3PermitV3Validity
    approval: Nano3PermitV3Approval
    signer: Nano3PermitV3Signer


@dataclass(frozen=True)
class Nano3DeploymentPermitV3ExpectedBindings:
    permit_id: str
    trust: Nano3PermitV3Trust
    release: Nano3PermitV3Release
    target: Nano3PermitV3Target
    fixture: Nano3PermitV3Fixture
    session: Nano3PermitV3Session
    recovery_counter: Nano3PermitV3RecoveryCounter
    preflight: Nano3PermitV3Preflight
    validity: Nano3PermitV3Validity
    approval: Nano3PermitV3Approval


@dataclass(frozen=True)
class Nano3DeploymentPermitV3Verification:
    permit: Nano3DeploymentPermitV3
    permit_sha256: str
    safety_public_key_sha256: str
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    attended_preflight_claim_verified: bool = field(default=True, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    physical_preflight_proven: bool = field(default=False, init=False)
    recovery_media_durability_proven: bool = field(default=False, init=False)
    global_consumption_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(default=NANO3_DEPLOYMENT_PERMIT_V3_SCOPE, init=False)


def _duplicates(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3DeploymentPermitV3Error(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _depth(value: object, level: int = 0) -> None:
    if level > NANO3_DEPLOYMENT_PERMIT_V3_MAX_DEPTH:
        raise Nano3DeploymentPermitV3Error("permit nesting exceeds bound")
    if type(value) is dict:
        for item in value.values():
            _depth(item, level + 1)
    elif type(value) is list:
        for item in value:
            _depth(item, level + 1)


def canonical_nano3_deployment_permit_v3_bytes(value: Mapping[str, object]) -> bytes:
    if type(value) is not dict:
        raise Nano3DeploymentPermitV3Error("canonical permit input must be an exact dict")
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
        raise Nano3DeploymentPermitV3Error("permit is not canonically serializable") from exc


def _load(raw: bytes) -> Dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= NANO3_DEPLOYMENT_PERMIT_V3_MAX_BYTES:
        raise Nano3DeploymentPermitV3Error("permit must be bounded immutable bytes")
    try:
        root = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicates,
            parse_float=lambda _value: (_ for _ in ()).throw(
                Nano3DeploymentPermitV3Error("floating-point JSON is forbidden")
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                Nano3DeploymentPermitV3Error("non-finite JSON is forbidden")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3DeploymentPermitV3Error("permit is not strict ASCII JSON") from exc
    if type(root) is not dict:
        raise Nano3DeploymentPermitV3Error("permit root must be an object")
    _depth(root)
    if canonical_nano3_deployment_permit_v3_bytes(root) != raw:
        raise Nano3DeploymentPermitV3Error("permit is not canonical JSON")
    return root


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise Nano3DeploymentPermitV3Error(f"{context} must be an object")
    return value


def _keys(value: Dict[str, object], names: Tuple[str, ...], context: str) -> None:
    if set(value) != set(names):
        raise Nano3DeploymentPermitV3Error(f"{context} fields differ from v3 contract")


def _text(value: object, context: str, maximum: int = 128) -> str:
    if type(value) is not str or not 0 < len(value) <= maximum:
        raise Nano3DeploymentPermitV3Error(f"{context} must be bounded text")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise Nano3DeploymentPermitV3Error(f"{context} must be ASCII") from exc
    if value.strip() != value or any(ord(char) < 0x21 for char in value):
        raise Nano3DeploymentPermitV3Error(f"{context} contains forbidden whitespace")
    if value.lower() in _PLACEHOLDERS:
        raise Nano3DeploymentPermitV3Error(f"{context} is a placeholder")
    return value


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or text != text.lower():
        raise Nano3DeploymentPermitV3Error(f"{context} must be lowercase SHA-256")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise Nano3DeploymentPermitV3Error(f"{context} is not SHA-256 hex") from exc
    if len(raw) != 32 or raw == b"\x00" * 32:
        raise Nano3DeploymentPermitV3Error(f"{context} is zero or malformed")
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    if not text.startswith("ed25519-sha256:"):
        raise Nano3DeploymentPermitV3Error(f"{context} is not an Ed25519 key ID")
    _sha(text.split(":", 1)[1], context)
    return text


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3DeploymentPermitV3Error(f"{context} is outside its integer bound")
    return value


def _boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise Nano3DeploymentPermitV3Error(f"{context} must be boolean")
    return value


def _uuid4(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3DeploymentPermitV3Error(f"{context} must be a UUID") from exc
    if parsed.version != 4 or str(parsed) != text:
        raise Nano3DeploymentPermitV3Error(f"{context} must be canonical UUIDv4")
    return text


def _dataclass_object(
    value: object,
    cls: type[object],
    context: str,
) -> Dict[str, object]:
    item = _object(value, context)
    _keys(item, tuple(cls.__dataclass_fields__), context)  # type: ignore[attr-defined]
    return item


def _parse_trust(value: object) -> Nano3PermitV3Trust:
    item = _dataclass_object(value, Nano3PermitV3Trust, "trust")
    return Nano3PermitV3Trust(
        _sha(item["admitted_erase_trust_profile_sha256"], "trust.profile_sha256"),
        _key_id(item["safety_authority_key_id"], "trust.safety_authority_key_id"),
    )


def _parse_release(value: object) -> Nano3PermitV3Release:
    item = _dataclass_object(value, Nano3PermitV3Release, "release")
    values = tuple(_sha(item[name], f"release.{name}") for name in Nano3PermitV3Release.__dataclass_fields__)
    if len(set(values)) != len(values):
        raise Nano3DeploymentPermitV3Error("permit release digests must be distinct")
    return Nano3PermitV3Release(*values)


def _parse_target(value: object) -> Nano3PermitV3Target:
    item = _dataclass_object(value, Nano3PermitV3Target, "target")
    result = Nano3PermitV3Target(
        _text(item["manufacturer"], "target.manufacturer", 64),
        _text(item["model"], "target.model", 64),
        _text(item["model_profile_revision"], "target.model_profile_revision"),
        _text(item["hardware_revision"], "target.hardware_revision"),
        _text(item["unit_asset_id"], "target.unit_asset_id"),
        _sha(item["manufacturer_evidence_sha256"], "target.manufacturer_evidence_sha256"),
        _sha(item["nand_fingerprint_sha256"], "target.nand_fingerprint_sha256"),
    )
    if result.manufacturer != result.manufacturer.lower():
        raise Nano3DeploymentPermitV3Error("target manufacturer must be lowercase")
    return result


def _parse_fixture(value: object) -> Nano3PermitV3Fixture:
    item = _dataclass_object(value, Nano3PermitV3Fixture, "fixture")
    return Nano3PermitV3Fixture(
        _text(item["fixture_id"], "fixture.fixture_id"),
        _text(item["station_id"], "fixture.station_id"),
        _text(item["controller_id"], "fixture.controller_id"),
        _sha(item["controller_firmware_sha256"], "fixture.controller_firmware_sha256"),
        _text(item["charger_asset_id"], "fixture.charger_asset_id"),
        _sha(item["charger_identity_sha256"], "fixture.charger_identity_sha256"),
        _text(item["cable_asset_id"], "fixture.cable_asset_id"),
        _sha(item["cable_identity_sha256"], "fixture.cable_identity_sha256"),
    )


def _parse_session(value: object) -> Nano3PermitV3Session:
    item = _dataclass_object(value, Nano3PermitV3Session, "session")
    result = Nano3PermitV3Session(
        _uuid4(item["session_id"], "session.session_id"),
        _uuid4(item["campaign_id"], "session.campaign_id"),
        _sha(item["host_challenge"], "session.host_challenge"),
        _sha(item["operation_nonce"], "session.operation_nonce"),
    )
    if result.host_challenge == result.operation_nonce:
        raise Nano3DeploymentPermitV3Error("challenge and operation nonce must differ")
    return result


def _parse_recovery(value: object) -> Nano3PermitV3RecoveryCounter:
    item = _dataclass_object(value, Nano3PermitV3RecoveryCounter, "recovery_counter")
    result = Nano3PermitV3RecoveryCounter(
        _sha(item["recovery_set_binding_sha256"], "recovery_counter.recovery_set"),
        _text(item["counter_domain"], "recovery_counter.counter_domain"),
        _integer(item["predecessor_counter"], "recovery_counter.predecessor_counter", 0, 2**63 - 2),
        _integer(item["required_current_counter"], "recovery_counter.required_current_counter", 1, 2**63 - 1),
    )
    if result.required_current_counter != result.predecessor_counter + 1:
        raise Nano3DeploymentPermitV3Error("permit counter is not predecessor plus one")
    return result


def _parse_preflight(value: object) -> Nano3PermitV3Preflight:
    item = _dataclass_object(value, Nano3PermitV3Preflight, "preflight")
    values = tuple(_boolean(item[name], f"preflight.{name}") for name in Nano3PermitV3Preflight.__dataclass_fields__)
    if not all(values):
        raise Nano3DeploymentPermitV3Error("all attended preflight claims must be true")
    return Nano3PermitV3Preflight(*values)


def _parse_validity(value: object) -> Nano3PermitV3Validity:
    item = _dataclass_object(value, Nano3PermitV3Validity, "validity")
    result = Nano3PermitV3Validity(
        _integer(item["issued_at_utc"], "validity.issued_at_utc", 1, 2**63 - 1),
        _integer(item["expires_at_utc"], "validity.expires_at_utc", 1, 2**63 - 1),
    )
    if not result.issued_at_utc < result.expires_at_utc:
        raise Nano3DeploymentPermitV3Error("permit validity is empty or reversed")
    if result.expires_at_utc - result.issued_at_utc > NANO3_DEPLOYMENT_PERMIT_V3_MAX_TTL_SECONDS:
        raise Nano3DeploymentPermitV3Error("permit TTL exceeds 900 seconds")
    return result


def _parse_approval(value: object) -> Nano3PermitV3Approval:
    item = _dataclass_object(value, Nano3PermitV3Approval, "approval")
    result = Nano3PermitV3Approval(
        _text(item["authorization_class"], "approval.authorization_class"),
        _boolean(item["destructive_flash_under_interlock_authorized"], "approval.authorized"),
    )
    if (
        result.authorization_class != NANO3_DEPLOYMENT_PERMIT_V3_AUTHORIZATION_CLASS
        or result.destructive_flash_under_interlock_authorized is not True
    ):
        raise Nano3DeploymentPermitV3Error("permit approval is not fixed v3")
    return result


def _parse_signer(value: object, trust: Nano3PermitV3Trust) -> Nano3PermitV3Signer:
    item = _dataclass_object(value, Nano3PermitV3Signer, "signer")
    result = Nano3PermitV3Signer(
        _text(item["algorithm"], "signer.algorithm"),
        _key_id(item["key_id"], "signer.key_id"),
        _boolean(item["detached"], "signer.detached"),
        _text(item["role"], "signer.role"),
        _text(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != trust.safety_authority_key_id
        or result.detached is not True
        or result.role != NANO3_DEPLOYMENT_PERMIT_V3_ROLE
        or result.purpose != NANO3_DEPLOYMENT_PERMIT_V3_PURPOSE
    ):
        raise Nano3DeploymentPermitV3Error("permit signer contract is not fixed v3")
    return result


def parse_nano3_deployment_permit_v3(record_bytes: bytes) -> Nano3DeploymentPermitV3:
    root = _load(record_bytes)
    _keys(root, tuple(Nano3DeploymentPermitV3.__dataclass_fields__), "permit")
    if root["schema"] != NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA:
        raise Nano3DeploymentPermitV3Error("unsupported permit schema")
    trust = _parse_trust(root["trust"])
    return Nano3DeploymentPermitV3(
        NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA,
        _uuid4(root["permit_id"], "permit_id"),
        trust,
        _parse_release(root["release"]),
        _parse_target(root["target"]),
        _parse_fixture(root["fixture"]),
        _parse_session(root["session"]),
        _parse_recovery(root["recovery_counter"]),
        _parse_preflight(root["preflight"]),
        _parse_validity(root["validity"]),
        _parse_approval(root["approval"]),
        _parse_signer(root["signer"], trust),
    )


def build_nano3_deployment_permit_v3(
    *, expected_bindings: Nano3DeploymentPermitV3ExpectedBindings
) -> bytes:
    if type(expected_bindings) is not Nano3DeploymentPermitV3ExpectedBindings:
        raise Nano3DeploymentPermitV3Error("permit builder requires exact expected bindings")
    permit = Nano3DeploymentPermitV3(
        NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA,
        expected_bindings.permit_id,
        expected_bindings.trust,
        expected_bindings.release,
        expected_bindings.target,
        expected_bindings.fixture,
        expected_bindings.session,
        expected_bindings.recovery_counter,
        expected_bindings.preflight,
        expected_bindings.validity,
        expected_bindings.approval,
        Nano3PermitV3Signer(
            "ed25519",
            expected_bindings.trust.safety_authority_key_id,
            True,
            NANO3_DEPLOYMENT_PERMIT_V3_ROLE,
            NANO3_DEPLOYMENT_PERMIT_V3_PURPOSE,
        ),
    )
    raw = canonical_nano3_deployment_permit_v3_bytes(asdict(permit))
    parse_nano3_deployment_permit_v3(raw)
    return raw


def verify_nano3_deployment_permit_v3(
    *,
    record_bytes: bytes,
    signature: bytes,
    safety_public_key: bytes,
    expected_bindings: Nano3DeploymentPermitV3ExpectedBindings,
    verification_time_utc: int,
) -> Nano3DeploymentPermitV3Verification:
    permit = parse_nano3_deployment_permit_v3(record_bytes)
    expected_raw = build_nano3_deployment_permit_v3(expected_bindings=expected_bindings)
    if record_bytes != expected_raw:
        raise Nano3DeploymentPermitV3Error(
            "permit differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if not permit.validity.issued_at_utc <= now < permit.validity.expires_at_utc:
        raise Nano3DeploymentPermitV3Error("permit is not valid at verification time")
    try:
        key = release_v6._validate_public_key(safety_public_key)
        admitted_signature = release_v6._validate_signature(signature)
    except release_v6.K230ReleaseManifestV6Error as exc:
        raise Nano3DeploymentPermitV3Error(f"permit Ed25519 admission failed: {exc}") from exc
    key_sha256 = hashlib.sha256(key).hexdigest()
    if permit.trust.safety_authority_key_id != "ed25519-sha256:" + key_sha256:
        raise Nano3DeploymentPermitV3Error("permit safety key ID differs from public key")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(admitted_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3DeploymentPermitV3Error("permit safety detached signature is invalid") from exc
    return Nano3DeploymentPermitV3Verification(
        permit,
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
