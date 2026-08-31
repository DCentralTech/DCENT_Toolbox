# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verifier for the K230 production release-manifest v6 boundary.

This module verifies a release authority's exact promoted artifact and
physical-evidence projection. It performs no device, fixture, file, clock-
source, key-discovery, or network I/O and deliberately returns no runtime
authority.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import asdict, dataclass, field
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


K230_RELEASE_MANIFEST_V6_SCHEMA = "dcent.k230.release-manifest.v6"
K230_RELEASE_MANIFEST_V6_SCOPE = "nano3-production-release-v6"
K230_RELEASE_MANIFEST_V6_PHASE = "production-promotion"
K230_RELEASE_MANIFEST_V6_EXECUTION_PROFILE = (
    "nano3-protected-rootfs-recovery-b-then-active-a-v1"
)
K230_RELEASE_MANIFEST_V6_WRITE_ORDER = "recovery-b-then-active-a"
K230_RELEASE_MANIFEST_V6_DATA_POLICY = "preserve-data-no-erase-no-write"
K230_RELEASE_MANIFEST_V6_ROLE = "k230-production-release-authority"
K230_RELEASE_MANIFEST_V6_PURPOSE = "approve-exact-promoted-k230-release"
K230_RELEASE_MANIFEST_V6_VERIFICATION_SCOPE = (
    "signed-release-and-physical-evidence-projection-only"
)
K230_RELEASE_MANIFEST_V6_MAX_BYTES = 128 * 1024
K230_RELEASE_MANIFEST_V6_MAX_DEPTH = 16
K230_RELEASE_MANIFEST_V6_MAX_VALIDITY_SECONDS = 365 * 24 * 60 * 60
K230_RELEASE_MANIFEST_V6_MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024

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


class K230ReleaseManifestV6Error(RuntimeError):
    """A release-manifest v6 record failed closed without external I/O."""


@dataclass(frozen=True)
class K230ReleaseV6Trust:
    admitted_erase_trust_profile_sha256: str
    release_authority_key_id: str


@dataclass(frozen=True)
class K230ReleaseV6Target:
    manufacturer: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_evidence_sha256: str
    nand_fingerprint_sha256: str


@dataclass(frozen=True)
class K230ReleaseV6Artifacts:
    candidate_image_size_bytes: int
    candidate_image_sha256: str
    rollback_image_size_bytes: int
    rollback_image_sha256: str
    loader_size_bytes: int
    loader_sha256: str
    recovery_set_binding_sha256: str


@dataclass(frozen=True)
class K230ReleaseV6PhysicalEvidence:
    production_qualification_sha256: str
    protected_coexistence_proof_sha256: str
    qualification_measurement_summary_sha256: str
    measurement_record_sha256: str
    acquisition_envelope_sha256: str
    cutoff_trace_set_sha256: str
    fault_matrix_sha256: str
    calibration_manifest_sha256: str
    charger_qualification_sha256: str
    cable_qualification_sha256: str
    thermal_soak_sha256: str
    factory_restore_sha256: str
    evidence_manifest_sha256: str


@dataclass(frozen=True)
class K230ReleaseV6Execution:
    plan_profile: str
    plan_sha256: str
    write_order: str
    persistent_data_policy: str


@dataclass(frozen=True)
class K230ReleaseV6Promotion:
    predecessor_generation: int
    predecessor_manifest_sha256: str
    predecessor_permit_sha256: str
    promotion_receipt_sha256: str


@dataclass(frozen=True)
class K230ReleaseV6Approval:
    scope: str
    production_release_authorized: bool
    issued_at_utc: int
    valid_until_utc: int


@dataclass(frozen=True)
class K230ReleaseV6Signer:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class K230ReleaseManifestV6:
    schema: str
    release_id: str
    generation: int
    phase: str
    trust: K230ReleaseV6Trust
    target: K230ReleaseV6Target
    artifacts: K230ReleaseV6Artifacts
    physical_evidence: K230ReleaseV6PhysicalEvidence
    execution: K230ReleaseV6Execution
    promotion: K230ReleaseV6Promotion
    approval: K230ReleaseV6Approval
    signer: K230ReleaseV6Signer


@dataclass(frozen=True)
class K230ReleaseManifestV6ExpectedBindings:
    release_id: str
    generation: int
    phase: str
    trust: K230ReleaseV6Trust
    target: K230ReleaseV6Target
    artifacts: K230ReleaseV6Artifacts
    physical_evidence: K230ReleaseV6PhysicalEvidence
    execution: K230ReleaseV6Execution
    promotion: K230ReleaseV6Promotion
    approval: K230ReleaseV6Approval


@dataclass(frozen=True)
class K230ReleaseManifestV6Verification:
    manifest: K230ReleaseManifestV6
    manifest_sha256: str
    release_public_key_sha256: str
    verification_time_utc: int
    signature_verified: bool = field(default=True, init=False)
    exact_expected_bindings_verified: bool = field(default=True, init=False)
    promotion_projection_verified: bool = field(default=True, init=False)
    physical_evidence_files_reverified: bool = field(default=False, init=False)
    physical_qualification_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    production_key_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    authorizes_native_tx: bool = field(default=False, init=False)
    authorizes_energization: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)
    verification_scope: str = field(
        default=K230_RELEASE_MANIFEST_V6_VERIFICATION_SCOPE,
        init=False,
    )


def _duplicate_keys(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise K230ReleaseManifestV6Error(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _depth(value: object, level: int = 0) -> int:
    if level > K230_RELEASE_MANIFEST_V6_MAX_DEPTH:
        raise K230ReleaseManifestV6Error("release manifest nesting exceeds bound")
    if type(value) is dict:
        return max((_depth(item, level + 1) for item in value.values()), default=level)
    if type(value) is list:
        return max((_depth(item, level + 1) for item in value), default=level)
    return level


def _load(raw: bytes) -> Dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= K230_RELEASE_MANIFEST_V6_MAX_BYTES:
        raise K230ReleaseManifestV6Error(
            "release manifest must be bounded immutable bytes"
        )
    try:
        text = raw.decode("ascii")
        root = json.loads(
            text,
            object_pairs_hook=_duplicate_keys,
            parse_float=lambda _value: (_ for _ in ()).throw(
                K230ReleaseManifestV6Error("floating-point JSON is forbidden")
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                K230ReleaseManifestV6Error("non-finite JSON is forbidden")
            ),
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise K230ReleaseManifestV6Error(
            "release manifest is not strict ASCII JSON"
        ) from exc
    if type(root) is not dict:
        raise K230ReleaseManifestV6Error("release manifest root must be an object")
    _depth(root)
    if canonical_k230_release_manifest_v6_bytes(root) != raw:
        raise K230ReleaseManifestV6Error("release manifest is not canonical JSON")
    return root


def canonical_k230_release_manifest_v6_bytes(value: Mapping[str, object]) -> bytes:
    if type(value) is not dict:
        raise K230ReleaseManifestV6Error("canonical release input must be an exact dict")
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
        raise K230ReleaseManifestV6Error(
            "release manifest cannot be serialized canonically"
        ) from exc


def _object(value: object, context: str) -> Dict[str, object]:
    if type(value) is not dict:
        raise K230ReleaseManifestV6Error(f"{context} must be an object")
    return value


def _keys(value: Dict[str, object], names: Tuple[str, ...], context: str) -> None:
    if set(value) != set(names):
        raise K230ReleaseManifestV6Error(f"{context} fields differ from v6 contract")


def _text(value: object, context: str, maximum: int = 128) -> str:
    if type(value) is not str or not 0 < len(value) <= maximum:
        raise K230ReleaseManifestV6Error(f"{context} must be bounded text")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise K230ReleaseManifestV6Error(f"{context} must be ASCII") from exc
    if value.strip() != value or any(ord(char) < 0x21 for char in value):
        raise K230ReleaseManifestV6Error(f"{context} contains forbidden whitespace")
    if value.lower() in _PLACEHOLDERS:
        raise K230ReleaseManifestV6Error(f"{context} is a placeholder")
    return value


def _sha(value: object, context: str) -> str:
    text = _text(value, context, 64)
    if len(text) != 64 or text != text.lower():
        raise K230ReleaseManifestV6Error(f"{context} must be lowercase SHA-256")
    try:
        decoded = bytes.fromhex(text)
    except ValueError as exc:
        raise K230ReleaseManifestV6Error(f"{context} is not SHA-256 hex") from exc
    if len(decoded) != 32 or decoded == b"\x00" * 32:
        raise K230ReleaseManifestV6Error(f"{context} is zero or malformed")
    return text


def _key_id(value: object, context: str) -> str:
    text = _text(value, context, 80)
    prefix = "ed25519-sha256:"
    if not text.startswith(prefix):
        raise K230ReleaseManifestV6Error(f"{context} must be an Ed25519 SHA-256 ID")
    _sha(text[len(prefix) :], context)
    return text


def _integer(value: object, context: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise K230ReleaseManifestV6Error(f"{context} is outside its integer bound")
    return value


def _boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise K230ReleaseManifestV6Error(f"{context} must be boolean")
    return value


def _uuid4(value: object, context: str) -> str:
    text = _text(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise K230ReleaseManifestV6Error(f"{context} must be a UUID") from exc
    if parsed.version != 4 or str(parsed) != text:
        raise K230ReleaseManifestV6Error(f"{context} must be canonical UUIDv4")
    return text


def _parse_trust(value: object) -> K230ReleaseV6Trust:
    item = _object(value, "trust")
    names = tuple(K230ReleaseV6Trust.__dataclass_fields__)
    _keys(item, names, "trust")
    return K230ReleaseV6Trust(
        _sha(
            item["admitted_erase_trust_profile_sha256"],
            "trust.admitted_erase_trust_profile_sha256",
        ),
        _key_id(item["release_authority_key_id"], "trust.release_authority_key_id"),
    )


def _parse_target(value: object) -> K230ReleaseV6Target:
    item = _object(value, "target")
    names = tuple(K230ReleaseV6Target.__dataclass_fields__)
    _keys(item, names, "target")
    target = K230ReleaseV6Target(
        _text(item["manufacturer"], "target.manufacturer", 64),
        _text(item["model"], "target.model", 64),
        _text(item["model_profile_revision"], "target.model_profile_revision", 96),
        _text(item["hardware_revision"], "target.hardware_revision", 96),
        _text(item["unit_asset_id"], "target.unit_asset_id", 128),
        _sha(item["manufacturer_evidence_sha256"], "target.manufacturer_evidence_sha256"),
        _sha(item["nand_fingerprint_sha256"], "target.nand_fingerprint_sha256"),
    )
    if target.manufacturer != target.manufacturer.lower():
        raise K230ReleaseManifestV6Error("target manufacturer must be lowercase")
    return target


def _parse_artifacts(value: object) -> K230ReleaseV6Artifacts:
    item = _object(value, "artifacts")
    names = tuple(K230ReleaseV6Artifacts.__dataclass_fields__)
    _keys(item, names, "artifacts")
    result = K230ReleaseV6Artifacts(
        _integer(
            item["candidate_image_size_bytes"],
            "artifacts.candidate_image_size_bytes",
            1,
            K230_RELEASE_MANIFEST_V6_MAX_ARTIFACT_BYTES,
        ),
        _sha(item["candidate_image_sha256"], "artifacts.candidate_image_sha256"),
        _integer(
            item["rollback_image_size_bytes"],
            "artifacts.rollback_image_size_bytes",
            1,
            K230_RELEASE_MANIFEST_V6_MAX_ARTIFACT_BYTES,
        ),
        _sha(item["rollback_image_sha256"], "artifacts.rollback_image_sha256"),
        _integer(
            item["loader_size_bytes"],
            "artifacts.loader_size_bytes",
            1,
            K230_RELEASE_MANIFEST_V6_MAX_ARTIFACT_BYTES,
        ),
        _sha(item["loader_sha256"], "artifacts.loader_sha256"),
        _sha(
            item["recovery_set_binding_sha256"],
            "artifacts.recovery_set_binding_sha256",
        ),
    )
    if len(
        {
            result.candidate_image_sha256,
            result.rollback_image_sha256,
            result.loader_sha256,
            result.recovery_set_binding_sha256,
        }
    ) != 4:
        raise K230ReleaseManifestV6Error("release artifact digests must be distinct")
    return result


def _parse_physical_evidence(value: object) -> K230ReleaseV6PhysicalEvidence:
    item = _object(value, "physical_evidence")
    names = tuple(K230ReleaseV6PhysicalEvidence.__dataclass_fields__)
    _keys(item, names, "physical_evidence")
    values = tuple(_sha(item[name], f"physical_evidence.{name}") for name in names)
    if len(set(values)) != len(values):
        raise K230ReleaseManifestV6Error("physical-evidence digests must be distinct")
    return K230ReleaseV6PhysicalEvidence(*values)


def _parse_execution(value: object) -> K230ReleaseV6Execution:
    item = _object(value, "execution")
    names = tuple(K230ReleaseV6Execution.__dataclass_fields__)
    _keys(item, names, "execution")
    result = K230ReleaseV6Execution(
        _text(item["plan_profile"], "execution.plan_profile"),
        _sha(item["plan_sha256"], "execution.plan_sha256"),
        _text(item["write_order"], "execution.write_order"),
        _text(item["persistent_data_policy"], "execution.persistent_data_policy"),
    )
    if (
        result.plan_profile != K230_RELEASE_MANIFEST_V6_EXECUTION_PROFILE
        or result.write_order != K230_RELEASE_MANIFEST_V6_WRITE_ORDER
        or result.persistent_data_policy != K230_RELEASE_MANIFEST_V6_DATA_POLICY
    ):
        raise K230ReleaseManifestV6Error("release execution policy is not fixed v6")
    return result


def _parse_promotion(value: object) -> K230ReleaseV6Promotion:
    item = _object(value, "promotion")
    names = tuple(K230ReleaseV6Promotion.__dataclass_fields__)
    _keys(item, names, "promotion")
    result = K230ReleaseV6Promotion(
        _integer(item["predecessor_generation"], "promotion.predecessor_generation", 1, 2**31),
        _sha(item["predecessor_manifest_sha256"], "promotion.predecessor_manifest_sha256"),
        _sha(item["predecessor_permit_sha256"], "promotion.predecessor_permit_sha256"),
        _sha(item["promotion_receipt_sha256"], "promotion.promotion_receipt_sha256"),
    )
    if len(
        {
            result.predecessor_manifest_sha256,
            result.predecessor_permit_sha256,
            result.promotion_receipt_sha256,
        }
    ) != 3:
        raise K230ReleaseManifestV6Error("promotion-history digests must be distinct")
    return result


def _parse_approval(value: object) -> K230ReleaseV6Approval:
    item = _object(value, "approval")
    names = tuple(K230ReleaseV6Approval.__dataclass_fields__)
    _keys(item, names, "approval")
    result = K230ReleaseV6Approval(
        _text(item["scope"], "approval.scope"),
        _boolean(
            item["production_release_authorized"],
            "approval.production_release_authorized",
        ),
        _integer(item["issued_at_utc"], "approval.issued_at_utc", 1, 2**63 - 1),
        _integer(item["valid_until_utc"], "approval.valid_until_utc", 1, 2**63 - 1),
    )
    if result.scope != K230_RELEASE_MANIFEST_V6_SCOPE:
        raise K230ReleaseManifestV6Error("release approval scope is not fixed v6")
    if result.production_release_authorized is not True:
        raise K230ReleaseManifestV6Error("production release approval must be explicit")
    if not result.issued_at_utc < result.valid_until_utc:
        raise K230ReleaseManifestV6Error("release validity is empty or reversed")
    if (
        result.valid_until_utc - result.issued_at_utc
        > K230_RELEASE_MANIFEST_V6_MAX_VALIDITY_SECONDS
    ):
        raise K230ReleaseManifestV6Error("release validity exceeds one year")
    return result


def _parse_signer(value: object, trust: K230ReleaseV6Trust) -> K230ReleaseV6Signer:
    item = _object(value, "signer")
    names = tuple(K230ReleaseV6Signer.__dataclass_fields__)
    _keys(item, names, "signer")
    result = K230ReleaseV6Signer(
        _text(item["algorithm"], "signer.algorithm"),
        _key_id(item["key_id"], "signer.key_id"),
        _boolean(item["detached"], "signer.detached"),
        _text(item["role"], "signer.role"),
        _text(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.key_id != trust.release_authority_key_id
        or result.detached is not True
        or result.role != K230_RELEASE_MANIFEST_V6_ROLE
        or result.purpose != K230_RELEASE_MANIFEST_V6_PURPOSE
    ):
        raise K230ReleaseManifestV6Error("release signer contract is not fixed v6")
    return result


def parse_k230_release_manifest_v6(record_bytes: bytes) -> K230ReleaseManifestV6:
    root = _load(record_bytes)
    names = tuple(K230ReleaseManifestV6.__dataclass_fields__)
    _keys(root, names, "release manifest")
    if root["schema"] != K230_RELEASE_MANIFEST_V6_SCHEMA:
        raise K230ReleaseManifestV6Error("unsupported release-manifest schema")
    release_id = _uuid4(root["release_id"], "release_id")
    generation = _integer(root["generation"], "generation", 2, 2)
    if root["phase"] != K230_RELEASE_MANIFEST_V6_PHASE:
        raise K230ReleaseManifestV6Error("release phase is not production promotion")
    trust = _parse_trust(root["trust"])
    promotion = _parse_promotion(root["promotion"])
    if promotion.predecessor_generation + 1 != generation:
        raise K230ReleaseManifestV6Error("release generation is not predecessor plus one")
    return K230ReleaseManifestV6(
        K230_RELEASE_MANIFEST_V6_SCHEMA,
        release_id,
        generation,
        K230_RELEASE_MANIFEST_V6_PHASE,
        trust,
        _parse_target(root["target"]),
        _parse_artifacts(root["artifacts"]),
        _parse_physical_evidence(root["physical_evidence"]),
        _parse_execution(root["execution"]),
        promotion,
        _parse_approval(root["approval"]),
        _parse_signer(root["signer"], trust),
    )


def build_k230_release_manifest_v6(
    *,
    expected_bindings: K230ReleaseManifestV6ExpectedBindings,
) -> bytes:
    if type(expected_bindings) is not K230ReleaseManifestV6ExpectedBindings:
        raise K230ReleaseManifestV6Error(
            "release builder requires exact independent expected bindings"
        )
    manifest = K230ReleaseManifestV6(
        K230_RELEASE_MANIFEST_V6_SCHEMA,
        expected_bindings.release_id,
        expected_bindings.generation,
        expected_bindings.phase,
        expected_bindings.trust,
        expected_bindings.target,
        expected_bindings.artifacts,
        expected_bindings.physical_evidence,
        expected_bindings.execution,
        expected_bindings.promotion,
        expected_bindings.approval,
        K230ReleaseV6Signer(
            "ed25519",
            expected_bindings.trust.release_authority_key_id,
            True,
            K230_RELEASE_MANIFEST_V6_ROLE,
            K230_RELEASE_MANIFEST_V6_PURPOSE,
        ),
    )
    raw = canonical_k230_release_manifest_v6_bytes(asdict(manifest))
    parse_k230_release_manifest_v6(raw)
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
        raise K230ReleaseManifestV6Error(
            "release public key must be exactly 32 immutable bytes"
        )
    encoded = int.from_bytes(public_key, "little")
    sign = encoded >> 255
    y = encoded & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise K230ReleaseManifestV6Error("release public key is non-canonical")
    y2 = y * y % _ED25519_FIELD
    denominator = (_ED25519_D * y2 + 1) % _ED25519_FIELD
    if denominator == 0:
        raise K230ReleaseManifestV6Error("release public key is off-curve")
    x2 = (y2 - 1) * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD) % _ED25519_FIELD
    x = pow(x2, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x2:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x2:
        raise K230ReleaseManifestV6Error("release public key is off-curve")
    if x & 1 != sign:
        x = (-x) % _ED25519_FIELD
    if x == 0 and sign:
        raise K230ReleaseManifestV6Error("release public-key sign bit is non-canonical")
    point = (x, y)
    if _ed25519_multiply(8, point) == (0, 1):
        raise K230ReleaseManifestV6Error("release public key is small-order")
    if _ed25519_multiply(_ED25519_SUBGROUP_ORDER, point) != (0, 1):
        raise K230ReleaseManifestV6Error("release public key is not prime-order")
    return public_key


def _validate_signature(signature: object) -> bytes:
    if type(signature) is not bytes or len(signature) != 64:
        raise K230ReleaseManifestV6Error(
            "release signature must be exactly 64 immutable bytes"
        )
    if int.from_bytes(signature[32:], "little") >= _ED25519_SUBGROUP_ORDER:
        raise K230ReleaseManifestV6Error("release signature scalar is non-canonical")
    return signature


def verify_k230_release_manifest_v6(
    *,
    record_bytes: bytes,
    signature: bytes,
    release_public_key: bytes,
    expected_bindings: K230ReleaseManifestV6ExpectedBindings,
    verification_time_utc: int,
) -> K230ReleaseManifestV6Verification:
    manifest = parse_k230_release_manifest_v6(record_bytes)
    expected_raw = build_k230_release_manifest_v6(expected_bindings=expected_bindings)
    if record_bytes != expected_raw:
        raise K230ReleaseManifestV6Error(
            "release manifest differs from complete independent expected bindings"
        )
    now = _integer(verification_time_utc, "verification_time_utc", 1, 2**63 - 1)
    if not manifest.approval.issued_at_utc <= now < manifest.approval.valid_until_utc:
        raise K230ReleaseManifestV6Error(
            "release manifest is not valid at the verification time"
        )
    key = _validate_public_key(release_public_key)
    admitted_signature = _validate_signature(signature)
    key_sha256 = hashlib.sha256(key).hexdigest()
    if manifest.trust.release_authority_key_id != "ed25519-sha256:" + key_sha256:
        raise K230ReleaseManifestV6Error(
            "release authority key ID differs from supplied public key"
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(admitted_signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise K230ReleaseManifestV6Error(
            "release authority detached signature is invalid"
        ) from exc
    return K230ReleaseManifestV6Verification(
        manifest=manifest,
        manifest_sha256=hashlib.sha256(record_bytes).hexdigest(),
        release_public_key_sha256=key_sha256,
        verification_time_utc=now,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("K230_")
    or name.startswith("K230")
    or name.startswith("canonical_k230_")
    or name.startswith("build_k230_")
    or name.startswith("parse_k230_")
    or name.startswith("verify_k230_")
]
