# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure Nano 3 immediate pre-erase boundary v2 structural verification.

This module deliberately does not implement a destructive runtime admission.
It joins the raw schema generations which exist today, verifies the implemented
fresh-safety and live-USB roles, and hash-binds opaque references to the other
future generations required by production policy.  Remaining opaque future
references are never interpreted, trusted, or signature-verified.

No normal return grants contact, USB custody, erase, write, mutation, trusted
time, durable counters, physical identity, or physical safety.  The verifier
performs no filesystem, USB, network, persistence, private-key, or control I/O.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.k230_fingerprint import (
    FINGERPRINT_SCHEMA,
    K230_FINGERPRINT_PROFILES,
    MAX_FINGERPRINT_TOTAL_BYTES,
    MAX_FINGERPRINT_WINDOW_BYTES,
    MAX_FINGERPRINT_WINDOWS,
    TRUSTED_READ_LBA_LOADER_SHA256,
)
from dcent_toolbox.core.k230_release_manifest_v6 import (
    K230_RELEASE_MANIFEST_V6_SCHEMA,
    K230_RELEASE_MANIFEST_V6_SCOPE,
    K230ReleaseManifestV6,
    K230ReleaseManifestV6Error,
    K230ReleaseManifestV6ExpectedBindings,
    parse_k230_release_manifest_v6,
    verify_k230_release_manifest_v6,
)
from dcent_toolbox.core.nano3_global_consumption_v2 import (
    NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA,
    Nano3GlobalConsumptionReceiptV2,
    Nano3GlobalConsumptionV2Error,
    Nano3GlobalConsumptionV2ExpectedBindings,
    parse_nano3_global_consumption_receipt_v2,
    verify_nano3_global_consumption_receipt_v2,
)
from dcent_toolbox.core.nano3_global_consumption_request_v2 import (
    NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION,
    NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA,
    Nano3GlobalConsumptionRequestV2,
    Nano3GlobalConsumptionRequestV2Error,
    Nano3GlobalConsumptionRequestV2ExpectedBindings,
    parse_nano3_global_consumption_request_v2,
    verify_nano3_global_consumption_request_v2,
)
from dcent_toolbox.core.nano3_deployment_permit_v3 import (
    NANO3_DEPLOYMENT_PERMIT_V3_AUTHORIZATION_CLASS,
    NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA,
    Nano3DeploymentPermitV3,
    Nano3DeploymentPermitV3Error,
    Nano3DeploymentPermitV3ExpectedBindings,
    parse_nano3_deployment_permit_v3,
    verify_nano3_deployment_permit_v3,
)
from dcent_toolbox.core.nano3_production_qualification_v2 import (
    NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA,
    NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE,
    Nano3ProductionQualificationV2,
    Nano3ProductionQualificationV2Error,
    Nano3ProductionQualificationV2ExpectedBindings,
    canonical_nano3_production_qualification_v2_measurement_bytes,
    parse_nano3_production_qualification_v2,
    verify_nano3_production_qualification_v2,
)
from dcent_toolbox.core.nano3_protected_coexistence_proof_v3 import (
    NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA,
    NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE,
    Nano3ProtectedCoexistenceProofV3,
    Nano3ProtectedCoexistenceProofV3Error,
    Nano3ProtectedCoexistenceProofV3ExpectedBindings,
    canonical_nano3_protected_coexistence_run_summary_v2_bytes,
    parse_nano3_protected_coexistence_proof_v3,
    verify_nano3_protected_coexistence_proof_v3,
)
from dcent_toolbox.core.nano3_protected_coexistence_evidence_v2 import (
    NANO3_PROTECTED_EVIDENCE_V2_SCHEMA,
    Nano3ProtectedEvidenceV2,
    Nano3ProtectedEvidenceV2Error,
    Nano3ProtectedEvidenceV2ExpectedBindings,
    canonical_nano3_protected_evidence_v2_manifest_bytes,
    parse_nano3_protected_evidence_v2,
    verify_nano3_protected_evidence_v2,
)
from dcent_toolbox.core.nano3_fixture_contact_readiness import (
    NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE,
    NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE,
    NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA,
    NANO3_FIXTURE_CONTACT_IDENTITY_SCOPE,
    NANO3_FIXTURE_CONTACT_READINESS_SCHEMA,
    Nano3FixtureContactReadinessError,
    Nano3FixtureContactReadinessExpectedBindings,
    Nano3FixtureContactRoleAuthorization,
    parse_nano3_fixture_contact_checkpoint,
    parse_nano3_fixture_contact_evidence,
    parse_nano3_fixture_contact_readiness,
    verify_nano3_fixture_contact_readiness,
)
from dcent_toolbox.core.nano3_fixture_first_usb import (
    NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE,
    NANO3_FIXTURE_FIRST_USB_OBSERVATION_SCHEMA,
    Nano3FirstUsbFingerprintProjection,
    Nano3FirstUsbFingerprintWindow,
    Nano3FixtureFirstUsbError,
    Nano3FixtureFirstUsbExpectedBindings,
    compute_k230_fingerprint_projection_sha256,
    parse_nano3_fixture_first_usb_observation,
    verify_nano3_fixture_first_usb_observation,
)
from dcent_toolbox.core.nano3_fixture_fresh_safety import (
    NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA,
    Nano3FixtureFreshSafetyAcquisition,
    Nano3FixtureFreshSafetyError,
    Nano3FixtureFreshSafetyExpectedBindings,
    parse_nano3_fixture_fresh_safety_acquisition,
    verify_nano3_fixture_fresh_safety_acquisition,
)
from dcent_toolbox.core.nano3_fixture_live_usb_custody import (
    NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA,
    Nano3FixtureLiveUsbCustody,
    Nano3FixtureLiveUsbCustodyError,
    Nano3FixtureLiveUsbCustodyExpectedBindings,
    parse_nano3_fixture_live_usb_custody,
    verify_nano3_fixture_live_usb_custody,
)
from dcent_toolbox.core.nano3_fixture_run_receipt_v2 import (
    NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA,
    Nano3FixtureRunReceiptV2,
    Nano3FixtureRunReceiptV2Error,
    Nano3FixtureRunReceiptV2ExpectedBindings,
    parse_nano3_fixture_run_receipt_v2,
    verify_nano3_fixture_run_receipt_v2,
)
from dcent_toolbox.core.nano3_recovery_set_binding import (
    NANO3_RECOVERY_SET_BINDING_SCHEMA,
    Nano3RecoverySetBindingError,
    nano3_recovery_set_binding_sha256,
    parse_nano3_recovery_set_binding,
)
from dcent_toolbox.core.nano3_runtime_schema_policy import (
    NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES,
)
from dcent_toolbox.transport.k230_kburn import K230_PID, K230_VID, MEDIUM_SPI_NAND


NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA = "dcent.nano3.fixture-erase-boundary.v2"
NANO3_FIXTURE_ERASE_BOUNDARY_DOMAIN = NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA
NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_ROLE = "fixture-erase-boundary-observer"
NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_PURPOSE = "immediate-pre-erase-structural-observation"
NANO3_FIXTURE_ERASE_BOUNDARY_SCOPE = "structural-existing-schemas-only"
NANO3_FIXTURE_ERASE_BOUNDARY_RUNTIME_STATE = "blocked-required-future-schemas-unimplemented"
NANO3_FIXTURE_ERASE_BOUNDARY_IDENTITY_SCOPE = "fixture-label-correlation-only"
NANO3_FIXTURE_ERASE_BOUNDARY_CUSTODY_LABEL = "fixture-claimed-continuous-usb-topology-only-v1"
NANO3_FIXTURE_ERASE_BOUNDARY_PLAN_PROFILE = "nano3-protected-rootfs-recovery-b-then-active-a-v1"
NANO3_FIXTURE_ERASE_BOUNDARY_TRUST_PROFILE_ID = "nano3-fixture-erase-trust-v2"
NANO3_FIXTURE_ERASE_BOUNDARY_TRUST_PROFILE_REVISION = "r1"

NANO3_FIXTURE_ERASE_BOUNDARY_MAX_RECORD_BYTES = 256 * 1024
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES = 64 * 1024
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_JSON_DEPTH = 18
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_TTL_SECONDS = 5
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_FINGERPRINT_AGE_SECONDS = 5
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_SAFETY_AGE_SECONDS = 2
NANO3_FIXTURE_ERASE_BOUNDARY_MIN_PERMIT_REMAINING_SECONDS = 300
NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES = 64
NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES = 32
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
NANO3_FIXTURE_ERASE_BOUNDARY_MAX_COUNTER = 0x7FFF_FFFF_FFFF_FFFF
NANO3_FIXTURE_ERASE_BOUNDARY_LOADER_SIZE_BYTES = 427_000
NANO3_FIXTURE_ERASE_BOUNDARY_CAPACITY = 0x08000000
NANO3_FIXTURE_ERASE_BOUNDARY_BLOCK_SIZE = 0x800
NANO3_FIXTURE_ERASE_BOUNDARY_ERASE_SIZE = 0x20000
_ED25519_FIELD = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_FIELD - 2, _ED25519_FIELD)) % _ED25519_FIELD
_ED25519_SQRT_M1 = pow(2, (_ED25519_FIELD - 1) // 4, _ED25519_FIELD)
_ED25519_SUBGROUP_ORDER = (1 << 252) + 27742317777372353535851937790883648493

NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS: Tuple[Tuple[str, str], ...] = (
    ("release-manifest", "dcent.k230.release-manifest.v6"),
    ("deployment-permit", "dcent.nano3.deployment-permit.v3"),
    (
        "production-qualification",
        "dcent.nano3.production-safety-qualification.v2",
    ),
    (
        "protected-coexistence-evidence",
        "dcent.nano3.protected-coexistence-evidence.v2",
    ),
    ("fixture-run-receipt", "dcent.nano3.fixture-run-receipt.v2"),
    (
        "protected-coexistence-proof",
        "dcent.nano3.protected-coexistence-live-proof.v3",
    ),
    (
        "global-consumption-request",
        "dcent.nano3.global-consumption-request.v2",
    ),
    (
        "global-consumption-receipt",
        "dcent.nano3.global-consumption-receipt.v2",
    ),
    (
        "fresh-safety-acquisition",
        "dcent.nano3.fixture-fresh-safety-acquisition.v2",
    ),
    ("live-usb-custody", "dcent.nano3.fixture-live-usb-custody.v1"),
)

NANO3_FIXTURE_ERASE_BOUNDARY_REJECTED_LEGACY_RUNTIME_SCHEMAS = frozenset(
    NANO3_RUNTIME_HISTORICAL_SCHEMA_ROLES
)

_ARTIFACT_ORDER = ("candidate-image", "rollback-image", "loader")
_WRITE_LAYOUT = (
    (0, "rootfs_2", 0x02C00000, 0x01800000, 0x00000000),
    (1, "rootfs_1", 0x01400000, 0x01800000, 0x01800000),
)
_ERASE_LAYOUT = (
    (0, "erase-rootfs_2", 0x02C00000, 0x01800000),
    (1, "erase-rootfs_1", 0x01400000, 0x01800000),
)
_PRESERVE_LAYOUT = (
    ("factory-boot-chain", 0x00000000, 0x01400000),
    ("factory-app-slots", 0x04400000, 0x02000000),
    ("persistent-data", 0x06400000, 0x01C00000),
)
_PLACEHOLDERS = frozenset(
    {"candidate", "changeme", "dummy", "example", "placeholder", "tbd", "unknown"}
)


class Nano3FixtureEraseBoundaryError(RuntimeError):
    """A v2 structural pre-erase boundary failed closed."""


@dataclass(frozen=True)
class Nano3EraseBoundaryObserverAuthorization:
    role: str
    purpose: str
    key_id: str
    public_key_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryTrustProfile:
    profile_id: str
    revision: str
    fixture_id: str
    fixture_firmware_sha256: str
    station_id: str
    station_firmware_sha256: str
    controller_id: str
    controller_firmware_sha256: str
    observer: Nano3EraseBoundaryObserverAuthorization
    role_key_bindings_sha256: str
    trust_profile_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundarySession:
    session_id: str
    campaign_id: str
    host_challenge: str
    operation_nonce: str


@dataclass(frozen=True)
class Nano3EraseBoundaryIdentity:
    scope: str
    target_profile: str
    fixture_label_id: str
    contact_label_correlation_sha256: str
    operator_asset_id: str
    first_usb_label_correlation_sha256: str
    hardware_revision: str
    manufacturer: str
    manufacturer_evidence_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryArtifact:
    name: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryWrite:
    order: int
    name: str
    offset: int
    size: int
    source_offset: int
    payload_sha256: str
    source_artifact_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryRange:
    order: int
    name: str
    offset: int
    size: int


@dataclass(frozen=True)
class Nano3EraseBoundaryPlan:
    profile: str
    writes: Tuple[Nano3EraseBoundaryWrite, ...]
    preserves: Tuple[Nano3EraseBoundaryRange, ...]
    erases: Tuple[Nano3EraseBoundaryRange, ...]
    plan_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryUsb:
    vid: int
    pid: int
    bus: int
    port_numbers: Tuple[int, ...]
    loader_sha256: str
    custody_session_id: str
    custody_controller_id: str
    custody_label: str
    topology_binding_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryFingerprintWindow:
    name: str
    offset: int
    size: int
    sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryFingerprintProjection:
    schema: str
    model: str
    display_name: str
    profile_revision: str
    verdict: str
    accepted: bool
    accepted_revision: str
    fingerprint_sha256: str
    capacity: int
    block_size: int
    erase_size: int
    media_type: int
    bytes_read: int
    windows: Tuple[Nano3EraseBoundaryFingerprintWindow, ...]
    read_only: bool
    persistent_media_mutated: bool


@dataclass(frozen=True)
class Nano3EraseBoundaryFingerprintEvidence:
    raw_record_size_bytes: int
    raw_record_sha256: str
    observed_at_utc: int
    projection: Nano3EraseBoundaryFingerprintProjection


@dataclass(frozen=True)
class Nano3EraseBoundarySafetyReference:
    contact_readiness_sha256: str
    contact_safety_evidence_sha256: str
    contact_observed_at_utc: int
    contact_latest_policy_acquisition_at_utc: int
    fresh_safety_acquisition_sha256: str
    fresh_safety_acquired_at_utc: int
    threshold_acquisition_profile_sha256: str
    anti_swap_binding_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryEvidence:
    first_usb_sha256: str
    recovery_set_raw_sha256: str
    recovery_set_binding_sha256: str
    recovery_capsule_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundaryCounter:
    counter_domain: str
    predecessor_checkpoint_id: str
    predecessor_checkpoint_sha256: str
    predecessor_counter: int
    current_checkpoint_id: str
    current_checkpoint_sha256: str
    current_counter: int


@dataclass(frozen=True)
class Nano3EraseBoundaryTiming:
    issued_at_utc: int
    observed_at_utc: int
    expires_at_utc: int
    claimed_permit_expires_at_utc: int


@dataclass(frozen=True)
class Nano3EraseBoundaryFutureReference:
    role: str
    required_schema: str
    record_size_bytes: int
    record_sha256: str
    signature_size_bytes: int
    signature_sha256: str
    public_key_size_bytes: int
    public_key_sha256: str


@dataclass(frozen=True)
class Nano3EraseBoundarySigner:
    algorithm: str
    key_id: str
    detached: bool
    role: str
    purpose: str


@dataclass(frozen=True)
class Nano3FixtureEraseBoundary:
    schema: str
    boundary_id: str
    trust_profile: Nano3EraseBoundaryTrustProfile
    session: Nano3EraseBoundarySession
    identity: Nano3EraseBoundaryIdentity
    artifacts: Tuple[Nano3EraseBoundaryArtifact, ...]
    plan: Nano3EraseBoundaryPlan
    usb: Nano3EraseBoundaryUsb
    fingerprint: Nano3EraseBoundaryFingerprintEvidence
    safety: Nano3EraseBoundarySafetyReference
    evidence: Nano3EraseBoundaryEvidence
    counter: Nano3EraseBoundaryCounter
    timing: Nano3EraseBoundaryTiming
    future_requirements: Tuple[Nano3EraseBoundaryFutureReference, ...]
    signer: Nano3EraseBoundarySigner


@dataclass(frozen=True)
class Nano3FixtureEraseBoundaryExpectedBindings:
    boundary_id: str
    trust_profile: Nano3EraseBoundaryTrustProfile
    session: Nano3EraseBoundarySession
    identity: Nano3EraseBoundaryIdentity
    artifacts: Tuple[Nano3EraseBoundaryArtifact, ...]
    plan: Nano3EraseBoundaryPlan
    usb: Nano3EraseBoundaryUsb
    fingerprint: Nano3EraseBoundaryFingerprintEvidence
    safety: Nano3EraseBoundarySafetyReference
    evidence: Nano3EraseBoundaryEvidence
    counter: Nano3EraseBoundaryCounter
    timing: Nano3EraseBoundaryTiming
    future_requirements: Tuple[Nano3EraseBoundaryFutureReference, ...]


@dataclass(frozen=True)
class Nano3EraseBoundaryContactRawInputs:
    record_bytes: bytes
    signature: bytes
    public_key: bytes
    expected_bindings: Nano3FixtureContactReadinessExpectedBindings
    predecessor_checkpoint_bytes: bytes
    predecessor_checkpoint_signature: bytes
    predecessor_checkpoint_public_key: bytes
    safety_evidence_bytes: bytes
    safety_evidence_signature: bytes
    safety_evidence_public_key: bytes
    recovery_set_binding_bytes: bytes
    recovery_medium_evidence_bytes: Tuple[bytes, ...]
    recovery_medium_evidence_signatures: Tuple[bytes, ...]
    recovery_medium_evidence_public_keys: Tuple[bytes, ...]


@dataclass(frozen=True)
class Nano3EraseBoundaryFirstUsbRawInputs:
    record_bytes: bytes
    signature: bytes
    public_key: bytes
    expected_bindings: Nano3FixtureFirstUsbExpectedBindings


@dataclass(frozen=True)
class Nano3EraseBoundaryCheckpointRawInput:
    record_bytes: bytes
    signature: bytes
    public_key: bytes


@dataclass(frozen=True)
class Nano3EraseBoundaryFutureRawInput:
    role: str
    record_bytes: bytes
    signature: bytes
    public_key: bytes
    expected_bindings: object = None


@dataclass(frozen=True)
class Nano3FixtureEraseBoundaryVerification:
    boundary: Nano3FixtureEraseBoundary
    boundary_sha256: str
    observer_public_key_sha256: str
    verification_time_utc: int
    verification_scope: str = field(default=NANO3_FIXTURE_ERASE_BOUNDARY_SCOPE, init=False)
    runtime_admission: str = field(default=NANO3_FIXTURE_ERASE_BOUNDARY_RUNTIME_STATE, init=False)
    required_future_schemas: Tuple[Tuple[str, str], ...] = field(
        default=NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS,
        init=False,
    )
    trusted_time_proven: bool = field(default=False, init=False)
    trust_profile_trusted: bool = field(default=False, init=False)
    physical_state_proven: bool = field(default=False, init=False)
    physical_identity_proven: bool = field(default=False, init=False)
    cryptographic_exact_unit_identity_proven: bool = field(default=False, init=False)
    physical_usb_topology_proven: bool = field(default=False, init=False)
    independent_usb_custody_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    current_counter_durability_proven: bool = field(default=False, init=False)
    artifact_bytes_semantically_verified: bool = field(default=False, init=False)
    recovery_media_durability_proven: bool = field(default=False, init=False)
    release_v6_verified: bool = False
    deployment_permit_v3_verified: bool = False
    production_qualification_v2_verified: bool = False
    protected_evidence_v2_verified: bool = False
    fixture_run_receipt_v2_verified: bool = False
    protected_proof_v3_verified: bool = False
    global_consumption_request_v2_verified: bool = False
    global_consumption_v2_verified: bool = False
    live_usb_custody_verified: bool = False
    global_consumption_chronology_proven: bool = field(default=False, init=False)
    fresh_safety_signature_verified: bool = False
    fresh_safety_physical_state_proven: bool = field(default=False, init=False)
    future_signatures_verified: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_erase: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical(value: Mapping[str, object], context: str, *, newline: bool = True) -> bytes:
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (RecursionError, TypeError, ValueError) as exc:
        raise Nano3FixtureEraseBoundaryError(
            f"{context} cannot be serialized canonically: {exc}"
        ) from exc
    return (text + ("\n" if newline else "")).encode("ascii")


def canonical_nano3_fixture_erase_boundary_bytes(value: Mapping[str, object]) -> bytes:
    return _canonical(value, "fixture erase boundary")


def _duplicate_rejector(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureEraseBoundaryError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_non_integer(value: str) -> object:
    raise Nano3FixtureEraseBoundaryError(f"non-integer JSON number {value!r} is forbidden")


def _depth_guard(raw: bytes, maximum: int = NANO3_FIXTURE_ERASE_BOUNDARY_MAX_JSON_DEPTH) -> None:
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
            if depth > maximum:
                raise Nano3FixtureEraseBoundaryError("JSON nesting exceeds the fixed bound")
        elif byte in (0x7D, 0x5D):
            depth -= 1


def _load_canonical(raw: bytes, maximum: int, context: str) -> Dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be bounded immutable nonempty bytes")
    _depth_guard(raw)
    try:
        value = json.loads(
            raw.decode("ascii"),
            object_pairs_hook=_duplicate_rejector,
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3FixtureEraseBoundaryError:
        raise
    except (
        UnicodeDecodeError,
        RecursionError,
        json.JSONDecodeError,
        TypeError,
        ValueError,
    ) as exc:
        raise Nano3FixtureEraseBoundaryError(f"cannot parse {context}: {exc}") from exc
    if not isinstance(value, dict):
        raise Nano3FixtureEraseBoundaryError(f"{context} root must be an object")
    if _canonical(value, context) != raw:
        raise Nano3FixtureEraseBoundaryError(f"{context} is not canonical deterministic ASCII JSON")
    return value


def _keys(value: Mapping[str, object], names: Sequence[str], context: str) -> None:
    if set(value) != set(names) or len(value) != len(names):
        raise Nano3FixtureEraseBoundaryError(f"{context} requires exactly keys {tuple(names)!r}")


def _object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3FixtureEraseBoundaryError(f"{context} must be an object")
    return value


def _array(value: object, context: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise Nano3FixtureEraseBoundaryError(f"{context} must be an array")
    return value


def _text(value: object, context: str, maximum: int = 160) -> str:
    if type(value) is not str or not 1 <= len(value) <= maximum:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be bounded text")
    if not value.isascii() or value.strip() != value or value.lower() in _PLACEHOLDERS:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be exact non-placeholder ASCII")
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
        raise Nano3FixtureEraseBoundaryError(f"{context} contains forbidden characters")
    return value


def _token(value: object, context: str, maximum: int = 160) -> str:
    result = _text(value, context, maximum)
    if any(character not in "abcdefghijklmnopqrstuvwxyz0123456789.-_" for character in result):
        raise Nano3FixtureEraseBoundaryError(f"{context} must be a lowercase ASCII token")
    return result


def _sha(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3FixtureEraseBoundaryError(f"{context} must be lowercase SHA-256")
    return value


def _key_id(value: object, context: str) -> str:
    result = _text(value, context, 80)
    if not result.startswith("ed25519-sha256:"):
        raise Nano3FixtureEraseBoundaryError(f"{context} must be an Ed25519 SHA-256 key ID")
    _sha(result.removeprefix("ed25519-sha256:"), context)
    return result


def _uuid(value: object, context: str) -> str:
    result = _text(value, context, 36)
    try:
        parsed = uuid.UUID(result)
    except ValueError as exc:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be a canonical UUID") from exc
    if not parsed.int or str(parsed) != result:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be a nonzero canonical UUID")
    return result


def _integer(
    value: object,
    context: str,
    minimum: int = 0,
    maximum: int = NANO3_FIXTURE_ERASE_BOUNDARY_MAX_COUNTER,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3FixtureEraseBoundaryError(
            f"{context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _boolean(value: object, context: str) -> bool:
    if type(value) is not bool:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be a boolean")
    return value


def _unique(values: Sequence[object], context: str) -> None:
    if len(values) != len(set(values)):
        raise Nano3FixtureEraseBoundaryError(f"{context} must be pairwise distinct")


def _domain_sha256(domain: str, value: Mapping[str, object]) -> str:
    return hashlib.sha256(
        (domain + "\x00").encode("ascii") + _canonical(value, domain, newline=False)
    ).hexdigest()


def _observer_mapping(value: Nano3EraseBoundaryObserverAuthorization) -> Dict[str, object]:
    return {
        "role": value.role,
        "purpose": value.purpose,
        "key_id": value.key_id,
        "public_key_sha256": value.public_key_sha256,
    }


def _trust_preimage(value: Nano3EraseBoundaryTrustProfile) -> Dict[str, object]:
    return {
        "profile_id": value.profile_id,
        "revision": value.revision,
        "fixture_id": value.fixture_id,
        "fixture_firmware_sha256": value.fixture_firmware_sha256,
        "station_id": value.station_id,
        "station_firmware_sha256": value.station_firmware_sha256,
        "controller_id": value.controller_id,
        "controller_firmware_sha256": value.controller_firmware_sha256,
        "observer": _observer_mapping(value.observer),
        "role_key_bindings_sha256": value.role_key_bindings_sha256,
    }


def compute_nano3_fixture_erase_boundary_trust_profile_sha256(
    value: Nano3EraseBoundaryTrustProfile,
) -> str:
    if type(value) is not Nano3EraseBoundaryTrustProfile:
        raise Nano3FixtureEraseBoundaryError("trust profile must use its exact typed class")
    return _domain_sha256(
        "dcent.nano3.fixture-erase-boundary-trust-profile.v2",
        _trust_preimage(value),
    )


def _trust_mapping(value: Nano3EraseBoundaryTrustProfile) -> Dict[str, object]:
    result = _trust_preimage(value)
    result["trust_profile_sha256"] = value.trust_profile_sha256
    return result


def _parse_observer(value: object) -> Nano3EraseBoundaryObserverAuthorization:
    item = _object(value, "trust_profile.observer")
    _keys(item, ("role", "purpose", "key_id", "public_key_sha256"), "trust_profile.observer")
    result = Nano3EraseBoundaryObserverAuthorization(
        role=_token(item["role"], "trust_profile.observer.role"),
        purpose=_token(item["purpose"], "trust_profile.observer.purpose"),
        key_id=_key_id(item["key_id"], "trust_profile.observer.key_id"),
        public_key_sha256=_sha(
            item["public_key_sha256"], "trust_profile.observer.public_key_sha256"
        ),
    )
    if (
        result.role != NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_ROLE
        or result.purpose != NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_PURPOSE
    ):
        raise Nano3FixtureEraseBoundaryError("boundary observer role/purpose is not fixed v2")
    return result


def _parse_trust(value: object) -> Nano3EraseBoundaryTrustProfile:
    item = _object(value, "trust_profile")
    names = (
        "profile_id",
        "revision",
        "fixture_id",
        "fixture_firmware_sha256",
        "station_id",
        "station_firmware_sha256",
        "controller_id",
        "controller_firmware_sha256",
        "observer",
        "role_key_bindings_sha256",
        "trust_profile_sha256",
    )
    _keys(item, names, "trust_profile")
    result = Nano3EraseBoundaryTrustProfile(
        profile_id=_token(item["profile_id"], "trust_profile.profile_id"),
        revision=_token(item["revision"], "trust_profile.revision"),
        fixture_id=_token(item["fixture_id"], "trust_profile.fixture_id"),
        fixture_firmware_sha256=_sha(
            item["fixture_firmware_sha256"], "trust_profile.fixture_firmware_sha256"
        ),
        station_id=_token(item["station_id"], "trust_profile.station_id"),
        station_firmware_sha256=_sha(
            item["station_firmware_sha256"], "trust_profile.station_firmware_sha256"
        ),
        controller_id=_token(item["controller_id"], "trust_profile.controller_id"),
        controller_firmware_sha256=_sha(
            item["controller_firmware_sha256"],
            "trust_profile.controller_firmware_sha256",
        ),
        observer=_parse_observer(item["observer"]),
        role_key_bindings_sha256=_sha(
            item["role_key_bindings_sha256"], "trust_profile.role_key_bindings_sha256"
        ),
        trust_profile_sha256=_sha(
            item["trust_profile_sha256"], "trust_profile.trust_profile_sha256"
        ),
    )
    if (
        compute_nano3_fixture_erase_boundary_trust_profile_sha256(result)
        != result.trust_profile_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("trust profile digest mismatch")
    if (
        result.profile_id != NANO3_FIXTURE_ERASE_BOUNDARY_TRUST_PROFILE_ID
        or result.revision != NANO3_FIXTURE_ERASE_BOUNDARY_TRUST_PROFILE_REVISION
    ):
        raise Nano3FixtureEraseBoundaryError(
            "trust profile ID/revision is not the pinned v2 profile"
        )
    _unique((result.fixture_id, result.station_id, result.controller_id), "trust asset IDs")
    return result


def _session_mapping(value: Nano3EraseBoundarySession) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_session(value: object) -> Nano3EraseBoundarySession:
    item = _object(value, "session")
    _keys(item, ("session_id", "campaign_id", "host_challenge", "operation_nonce"), "session")
    result = Nano3EraseBoundarySession(
        session_id=_uuid(item["session_id"], "session.session_id"),
        campaign_id=_uuid(item["campaign_id"], "session.campaign_id"),
        host_challenge=_sha(item["host_challenge"], "session.host_challenge"),
        operation_nonce=_sha(item["operation_nonce"], "session.operation_nonce"),
    )
    if result.host_challenge == result.operation_nonce:
        raise Nano3FixtureEraseBoundaryError("host challenge and operation nonce must differ")
    return result


def _identity_mapping(value: Nano3EraseBoundaryIdentity) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_identity(value: object) -> Nano3EraseBoundaryIdentity:
    item = _object(value, "identity")
    names = tuple(Nano3EraseBoundaryIdentity.__dataclass_fields__)
    _keys(item, names, "identity")
    result = Nano3EraseBoundaryIdentity(
        scope=_token(item["scope"], "identity.scope"),
        target_profile=_token(item["target_profile"], "identity.target_profile"),
        fixture_label_id=_token(item["fixture_label_id"], "identity.fixture_label_id"),
        contact_label_correlation_sha256=_sha(
            item["contact_label_correlation_sha256"],
            "identity.contact_label_correlation_sha256",
        ),
        operator_asset_id=_token(item["operator_asset_id"], "identity.operator_asset_id"),
        first_usb_label_correlation_sha256=_sha(
            item["first_usb_label_correlation_sha256"],
            "identity.first_usb_label_correlation_sha256",
        ),
        hardware_revision=_token(item["hardware_revision"], "identity.hardware_revision"),
        manufacturer=_token(item["manufacturer"], "identity.manufacturer"),
        manufacturer_evidence_sha256=_sha(
            item["manufacturer_evidence_sha256"],
            "identity.manufacturer_evidence_sha256",
        ),
    )
    if result.scope != NANO3_FIXTURE_ERASE_BOUNDARY_IDENTITY_SCOPE:
        raise Nano3FixtureEraseBoundaryError("identity scope must remain label correlation only")
    if result.target_profile != "canaan-avalon-nano3" or result.manufacturer != "canaan":
        raise Nano3FixtureEraseBoundaryError("identity is not exact non-S Canaan Nano 3")
    if result.fixture_label_id != result.operator_asset_id:
        raise Nano3FixtureEraseBoundaryError("contact and first-USB fixture labels differ")
    return result


def _artifact_mapping(value: Nano3EraseBoundaryArtifact) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_artifact(value: object, index: int) -> Nano3EraseBoundaryArtifact:
    context = f"artifacts[{index}]"
    item = _object(value, context)
    _keys(item, ("name", "size_bytes", "sha256"), context)
    result = Nano3EraseBoundaryArtifact(
        name=_token(item["name"], f"{context}.name"),
        size_bytes=_integer(
            item["size_bytes"],
            f"{context}.size_bytes",
            1,
            NANO3_FIXTURE_ERASE_BOUNDARY_MAX_ARTIFACT_BYTES,
        ),
        sha256=_sha(item["sha256"], f"{context}.sha256"),
    )
    if result.name == "candidate-image" and result.size_bytes != sum(
        write[3] for write in _WRITE_LAYOUT
    ):
        raise Nano3FixtureEraseBoundaryError(
            "candidate image must be exactly the two contiguous write payload spans"
        )
    if result.name == "loader" and (
        result.size_bytes != NANO3_FIXTURE_ERASE_BOUNDARY_LOADER_SIZE_BYTES
        or result.sha256 != TRUSTED_READ_LBA_LOADER_SHA256
    ):
        raise Nano3FixtureEraseBoundaryError("loader artifact differs from the reviewed loader")
    return result


def _write_mapping(value: Nano3EraseBoundaryWrite) -> Dict[str, object]:
    return dict(value.__dict__)


def _range_mapping(value: Nano3EraseBoundaryRange) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_write(value: object, index: int) -> Nano3EraseBoundaryWrite:
    context = f"plan.writes[{index}]"
    item = _object(value, context)
    _keys(item, tuple(Nano3EraseBoundaryWrite.__dataclass_fields__), context)
    result = Nano3EraseBoundaryWrite(
        order=_integer(item["order"], f"{context}.order", 0, 63),
        name=_token(item["name"], f"{context}.name"),
        offset=_integer(item["offset"], f"{context}.offset", 0),
        size=_integer(item["size"], f"{context}.size", 1),
        source_offset=_integer(item["source_offset"], f"{context}.source_offset", 0),
        payload_sha256=_sha(item["payload_sha256"], f"{context}.payload_sha256"),
        source_artifact_sha256=_sha(
            item["source_artifact_sha256"], f"{context}.source_artifact_sha256"
        ),
    )
    _validate_span(result.offset, result.size, context)
    return result


def _parse_range(value: object, context: str) -> Nano3EraseBoundaryRange:
    item = _object(value, context)
    _keys(item, tuple(Nano3EraseBoundaryRange.__dataclass_fields__), context)
    result = Nano3EraseBoundaryRange(
        order=_integer(item["order"], f"{context}.order", 0, 63),
        name=_token(item["name"], f"{context}.name"),
        offset=_integer(item["offset"], f"{context}.offset", 0),
        size=_integer(item["size"], f"{context}.size", 1),
    )
    _validate_span(result.offset, result.size, context)
    return result


def _validate_span(offset: int, size: int, context: str) -> None:
    if offset > NANO3_FIXTURE_ERASE_BOUNDARY_CAPACITY - size:
        raise Nano3FixtureEraseBoundaryError(f"{context} overflows Nano 3 capacity")


def _plan_preimage(value: Nano3EraseBoundaryPlan) -> Dict[str, object]:
    return {
        "profile": value.profile,
        "writes": [_write_mapping(item) for item in value.writes],
        "preserves": [_range_mapping(item) for item in value.preserves],
        "erases": [_range_mapping(item) for item in value.erases],
    }


def compute_nano3_fixture_erase_boundary_plan_sha256(
    value: Nano3EraseBoundaryPlan,
) -> str:
    if type(value) is not Nano3EraseBoundaryPlan:
        raise Nano3FixtureEraseBoundaryError("erase plan must use its exact typed class")
    return _domain_sha256("dcent.nano3.fixture-erase-plan.v2", _plan_preimage(value))


def _plan_mapping(value: Nano3EraseBoundaryPlan) -> Dict[str, object]:
    result = _plan_preimage(value)
    result["plan_sha256"] = value.plan_sha256
    return result


def _overlap(left_offset: int, left_size: int, right_offset: int, right_size: int) -> bool:
    return left_offset < right_offset + right_size and right_offset < left_offset + left_size


def _parse_plan(value: object) -> Nano3EraseBoundaryPlan:
    item = _object(value, "plan")
    _keys(item, ("profile", "writes", "preserves", "erases", "plan_sha256"), "plan")
    raw_writes = _array(item["writes"], "plan.writes")
    raw_preserves = _array(item["preserves"], "plan.preserves")
    raw_erases = _array(item["erases"], "plan.erases")
    result = Nano3EraseBoundaryPlan(
        profile=_token(item["profile"], "plan.profile"),
        writes=tuple(_parse_write(entry, index) for index, entry in enumerate(raw_writes)),
        preserves=tuple(
            _parse_range(entry, f"plan.preserves[{index}]")
            for index, entry in enumerate(raw_preserves)
        ),
        erases=tuple(
            _parse_range(entry, f"plan.erases[{index}]") for index, entry in enumerate(raw_erases)
        ),
        plan_sha256=_sha(item["plan_sha256"], "plan.plan_sha256"),
    )
    if result.profile != NANO3_FIXTURE_ERASE_BOUNDARY_PLAN_PROFILE:
        raise Nano3FixtureEraseBoundaryError("erase plan profile is not protected B-then-A")
    if (
        tuple((x.order, x.name, x.offset, x.size, x.source_offset) for x in result.writes)
        != _WRITE_LAYOUT
    ):
        raise Nano3FixtureEraseBoundaryError("write plan is not exact recovery-B then active-A")
    if tuple((x.order, x.name, x.offset, x.size) for x in result.erases) != _ERASE_LAYOUT:
        raise Nano3FixtureEraseBoundaryError("erase plan is not exact recovery-B then active-A")
    if tuple((x.name, x.offset, x.size) for x in result.preserves) != _PRESERVE_LAYOUT:
        raise Nano3FixtureEraseBoundaryError("preserve plan does not cover exact protected ranges")
    if tuple(x.order for x in result.preserves) != tuple(range(len(result.preserves))):
        raise Nano3FixtureEraseBoundaryError("preserve plan order is not contiguous")
    for span in (*result.writes, *result.erases):
        alignment = (
            NANO3_FIXTURE_ERASE_BOUNDARY_BLOCK_SIZE
            if isinstance(span, Nano3EraseBoundaryWrite)
            else NANO3_FIXTURE_ERASE_BOUNDARY_ERASE_SIZE
        )
        if span.offset % alignment or span.size % alignment:
            raise Nano3FixtureEraseBoundaryError("write/erase plan is not geometry aligned")
    for write in result.writes:
        if write.source_offset % NANO3_FIXTURE_ERASE_BOUNDARY_BLOCK_SIZE:
            raise Nano3FixtureEraseBoundaryError("write source span is not block aligned")
    for index, left in enumerate(result.writes):
        for right in result.writes[index + 1 :]:
            if _overlap(left.source_offset, left.size, right.source_offset, right.size):
                raise Nano3FixtureEraseBoundaryError("write source spans overlap")
    all_ranges = tuple(result.preserves)
    for index, left in enumerate(all_ranges):
        for right in all_ranges[index + 1 :]:
            if _overlap(left.offset, left.size, right.offset, right.size):
                raise Nano3FixtureEraseBoundaryError("preserve ranges overlap")
    for preserved in result.preserves:
        for erased in result.erases:
            if _overlap(preserved.offset, preserved.size, erased.offset, erased.size):
                raise Nano3FixtureEraseBoundaryError("erase plan overlaps a protected range")
    for write, erased in zip(result.writes, result.erases):
        if write.offset != erased.offset or write.size != erased.size:
            raise Nano3FixtureEraseBoundaryError("each write must equal its ordered erase span")
    _unique(tuple(item.payload_sha256 for item in result.writes), "write payload digests")
    if compute_nano3_fixture_erase_boundary_plan_sha256(result) != result.plan_sha256:
        raise Nano3FixtureEraseBoundaryError("erase plan digest mismatch")
    return result


def _usb_preimage(
    value: Nano3EraseBoundaryUsb,
    session: Nano3EraseBoundarySession,
    first_usb_sha256: str,
    fingerprint: Nano3EraseBoundaryFingerprintEvidence,
) -> Dict[str, object]:
    return {
        "session": _session_mapping(session),
        "first_usb_sha256": first_usb_sha256,
        "vid": value.vid,
        "pid": value.pid,
        "bus": value.bus,
        "port_numbers": list(value.port_numbers),
        "loader_sha256": value.loader_sha256,
        "custody_session_id": value.custody_session_id,
        "custody_controller_id": value.custody_controller_id,
        "custody_label": value.custody_label,
        "live_fingerprint_raw_sha256": fingerprint.raw_record_sha256,
        "live_fingerprint_observed_at_utc": fingerprint.observed_at_utc,
    }


def compute_nano3_fixture_erase_boundary_topology_sha256(
    value: Nano3EraseBoundaryUsb,
    session: Nano3EraseBoundarySession,
    first_usb_sha256: str,
    fingerprint: Nano3EraseBoundaryFingerprintEvidence,
) -> str:
    return _domain_sha256(
        "dcent.nano3.fixture-erase-usb-topology.v2",
        _usb_preimage(value, session, first_usb_sha256, fingerprint),
    )


def _usb_mapping(value: Nano3EraseBoundaryUsb) -> Dict[str, object]:
    return {
        "vid": value.vid,
        "pid": value.pid,
        "bus": value.bus,
        "port_numbers": list(value.port_numbers),
        "loader_sha256": value.loader_sha256,
        "custody_session_id": value.custody_session_id,
        "custody_controller_id": value.custody_controller_id,
        "custody_label": value.custody_label,
        "topology_binding_sha256": value.topology_binding_sha256,
    }


def _parse_usb(value: object) -> Nano3EraseBoundaryUsb:
    item = _object(value, "usb")
    _keys(
        item,
        (
            "vid",
            "pid",
            "bus",
            "port_numbers",
            "loader_sha256",
            "custody_session_id",
            "custody_controller_id",
            "custody_label",
            "topology_binding_sha256",
        ),
        "usb",
    )
    ports = _array(item["port_numbers"], "usb.port_numbers")
    if not ports or len(ports) > 32:
        raise Nano3FixtureEraseBoundaryError("USB physical port path must be nonempty and bounded")
    result = Nano3EraseBoundaryUsb(
        vid=_integer(item["vid"], "usb.vid", 0, 0xFFFF),
        pid=_integer(item["pid"], "usb.pid", 0, 0xFFFF),
        bus=_integer(item["bus"], "usb.bus", 1, 0xFFFF),
        port_numbers=tuple(
            _integer(port, f"usb.port_numbers[{index}]", 1, 255) for index, port in enumerate(ports)
        ),
        loader_sha256=_sha(item["loader_sha256"], "usb.loader_sha256"),
        custody_session_id=_uuid(item["custody_session_id"], "usb.custody_session_id"),
        custody_controller_id=_token(item["custody_controller_id"], "usb.custody_controller_id"),
        custody_label=_token(item["custody_label"], "usb.custody_label"),
        topology_binding_sha256=_sha(
            item["topology_binding_sha256"], "usb.topology_binding_sha256"
        ),
    )
    if (
        result.vid != K230_VID
        or result.pid != K230_PID
        or result.loader_sha256 != TRUSTED_READ_LBA_LOADER_SHA256
        or result.custody_label != NANO3_FIXTURE_ERASE_BOUNDARY_CUSTODY_LABEL
    ):
        raise Nano3FixtureEraseBoundaryError("USB topology is not the pinned structural contract")
    return result


def _fingerprint_window_mapping(
    value: Nano3EraseBoundaryFingerprintWindow,
) -> Dict[str, object]:
    return dict(value.__dict__)


def _fingerprint_projection_mapping(
    value: Nano3EraseBoundaryFingerprintProjection,
) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "model": value.model,
        "display_name": value.display_name,
        "profile_revision": value.profile_revision,
        "verdict": value.verdict,
        "accepted": value.accepted,
        "accepted_revision": value.accepted_revision,
        "fingerprint_sha256": value.fingerprint_sha256,
        "geometry": {
            "capacity": value.capacity,
            "block_size": value.block_size,
            "erase_size": value.erase_size,
            "media_type": value.media_type,
        },
        "bytes_read": value.bytes_read,
        "windows": [_fingerprint_window_mapping(item) for item in value.windows],
        "read_only": value.read_only,
        "persistent_media_mutated": value.persistent_media_mutated,
    }


def canonical_nano3_k230_live_fingerprint_bytes(
    value: Nano3EraseBoundaryFingerprintProjection,
) -> bytes:
    if type(value) is not Nano3EraseBoundaryFingerprintProjection:
        raise Nano3FixtureEraseBoundaryError("live fingerprint must use its exact typed class")
    return _canonical(_fingerprint_projection_mapping(value), "live K230 fingerprint")


def _parse_fp_window(value: object, index: int) -> Nano3EraseBoundaryFingerprintWindow:
    context = f"fingerprint.windows[{index}]"
    item = _object(value, context)
    _keys(item, ("name", "offset", "size", "sha256"), context)
    return Nano3EraseBoundaryFingerprintWindow(
        name=_token(item["name"], f"{context}.name"),
        offset=_integer(item["offset"], f"{context}.offset", 0),
        size=_integer(item["size"], f"{context}.size", 1, MAX_FINGERPRINT_WINDOW_BYTES),
        sha256=_sha(item["sha256"], f"{context}.sha256"),
    )


def _parse_fingerprint_projection(value: object) -> Nano3EraseBoundaryFingerprintProjection:
    item = _object(value, "fingerprint projection")
    _keys(
        item,
        (
            "schema",
            "model",
            "display_name",
            "profile_revision",
            "verdict",
            "accepted",
            "accepted_revision",
            "fingerprint_sha256",
            "geometry",
            "bytes_read",
            "windows",
            "read_only",
            "persistent_media_mutated",
        ),
        "fingerprint projection",
    )
    geometry = _object(item["geometry"], "fingerprint.geometry")
    _keys(geometry, ("capacity", "block_size", "erase_size", "media_type"), "fingerprint.geometry")
    raw_windows = _array(item["windows"], "fingerprint.windows")
    if not raw_windows or len(raw_windows) > MAX_FINGERPRINT_WINDOWS:
        raise Nano3FixtureEraseBoundaryError("fingerprint window count is outside the bound")
    result = Nano3EraseBoundaryFingerprintProjection(
        schema=_token(item["schema"], "fingerprint.schema"),
        model=_token(item["model"], "fingerprint.model"),
        display_name=_text(item["display_name"], "fingerprint.display_name"),
        profile_revision=_token(item["profile_revision"], "fingerprint.profile_revision"),
        verdict=_token(item["verdict"], "fingerprint.verdict"),
        accepted=_boolean(item["accepted"], "fingerprint.accepted"),
        accepted_revision=_token(item["accepted_revision"], "fingerprint.accepted_revision"),
        fingerprint_sha256=_sha(item["fingerprint_sha256"], "fingerprint.fingerprint_sha256"),
        capacity=_integer(geometry["capacity"], "fingerprint.capacity", 1),
        block_size=_integer(geometry["block_size"], "fingerprint.block_size", 1),
        erase_size=_integer(geometry["erase_size"], "fingerprint.erase_size", 1),
        media_type=_integer(geometry["media_type"], "fingerprint.media_type", 0, 0xFFFF),
        bytes_read=_integer(
            item["bytes_read"], "fingerprint.bytes_read", 1, MAX_FINGERPRINT_TOTAL_BYTES
        ),
        windows=tuple(_parse_fp_window(entry, index) for index, entry in enumerate(raw_windows)),
        read_only=_boolean(item["read_only"], "fingerprint.read_only"),
        persistent_media_mutated=_boolean(
            item["persistent_media_mutated"], "fingerprint.persistent_media_mutated"
        ),
    )
    profile = K230_FINGERPRINT_PROFILES["nano3"]
    if (
        result.schema != FINGERPRINT_SCHEMA
        or result.model != profile.model
        or result.display_name != profile.display_name
        or result.profile_revision != profile.profile_revision
        or result.verdict != "accepted_stock_revision"
        or result.accepted is not True
        or result.capacity != profile.capacity
        or result.block_size not in profile.block_sizes
        or result.erase_size not in profile.erase_sizes
        or result.media_type != MEDIUM_SPI_NAND
        or result.read_only is not True
        or result.persistent_media_mutated is not False
    ):
        raise Nano3FixtureEraseBoundaryError(
            "live fingerprint is not an accepted Nano 3 projection"
        )
    expected_layout = tuple((x.name, x.offset, x.size) for x in profile.windows)
    actual_layout = tuple((x.name, x.offset, x.size) for x in result.windows)
    if actual_layout != expected_layout:
        raise Nano3FixtureEraseBoundaryError(
            "live fingerprint windows differ from the pinned profile"
        )
    revision = next(
        (entry for entry in profile.accepted_revisions if entry.key == result.accepted_revision),
        None,
    )
    if (
        revision is None
        or tuple((x.name, x.sha256) for x in result.windows) != revision.window_sha256
    ):
        raise Nano3FixtureEraseBoundaryError(
            "live fingerprint revision/window hashes are not pinned"
        )
    if result.bytes_read != sum(window.size for window in result.windows):
        raise Nano3FixtureEraseBoundaryError("live fingerprint bytes_read is inconsistent")
    first_projection = _to_first_usb_fingerprint(result)
    if compute_k230_fingerprint_projection_sha256(first_projection) != result.fingerprint_sha256:
        raise Nano3FixtureEraseBoundaryError("live fingerprint canonical digest mismatch")
    return result


def _to_first_usb_fingerprint(
    value: Nano3EraseBoundaryFingerprintProjection,
) -> Nano3FirstUsbFingerprintProjection:
    return Nano3FirstUsbFingerprintProjection(
        schema=value.schema,
        model=value.model,
        profile_revision=value.profile_revision,
        verdict=value.verdict,
        accepted_revision=value.accepted_revision,
        fingerprint_sha256=value.fingerprint_sha256,
        capacity=value.capacity,
        block_size=value.block_size,
        erase_size=value.erase_size,
        media_type=value.media_type,
        bytes_read=value.bytes_read,
        windows=tuple(
            Nano3FirstUsbFingerprintWindow(x.name, x.offset, x.size, x.sha256)
            for x in value.windows
        ),
    )


def parse_nano3_k230_live_fingerprint(
    record_bytes: bytes,
) -> Nano3EraseBoundaryFingerprintProjection:
    root = _load_canonical(
        record_bytes,
        NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
        "live K230 fingerprint",
    )
    return _parse_fingerprint_projection(root)


def _fingerprint_evidence_mapping(
    value: Nano3EraseBoundaryFingerprintEvidence,
) -> Dict[str, object]:
    return {
        "raw_record_size_bytes": value.raw_record_size_bytes,
        "raw_record_sha256": value.raw_record_sha256,
        "observed_at_utc": value.observed_at_utc,
        "projection": _fingerprint_projection_mapping(value.projection),
    }


def _parse_fingerprint_evidence(value: object) -> Nano3EraseBoundaryFingerprintEvidence:
    item = _object(value, "fingerprint")
    _keys(
        item,
        ("raw_record_size_bytes", "raw_record_sha256", "observed_at_utc", "projection"),
        "fingerprint",
    )
    return Nano3EraseBoundaryFingerprintEvidence(
        raw_record_size_bytes=_integer(
            item["raw_record_size_bytes"],
            "fingerprint.raw_record_size_bytes",
            1,
            NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
        ),
        raw_record_sha256=_sha(item["raw_record_sha256"], "fingerprint.raw_record_sha256"),
        observed_at_utc=_integer(item["observed_at_utc"], "fingerprint.observed_at_utc", 1),
        projection=_parse_fingerprint_projection(item["projection"]),
    )


def _safety_mapping(value: Nano3EraseBoundarySafetyReference) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_safety(value: object) -> Nano3EraseBoundarySafetyReference:
    item = _object(value, "safety")
    _keys(item, tuple(Nano3EraseBoundarySafetyReference.__dataclass_fields__), "safety")
    return Nano3EraseBoundarySafetyReference(
        contact_readiness_sha256=_sha(
            item["contact_readiness_sha256"], "safety.contact_readiness_sha256"
        ),
        contact_safety_evidence_sha256=_sha(
            item["contact_safety_evidence_sha256"],
            "safety.contact_safety_evidence_sha256",
        ),
        contact_observed_at_utc=_integer(
            item["contact_observed_at_utc"], "safety.contact_observed_at_utc", 1
        ),
        contact_latest_policy_acquisition_at_utc=_integer(
            item["contact_latest_policy_acquisition_at_utc"],
            "safety.contact_latest_policy_acquisition_at_utc",
            1,
        ),
        fresh_safety_acquisition_sha256=_sha(
            item["fresh_safety_acquisition_sha256"],
            "safety.fresh_safety_acquisition_sha256",
        ),
        fresh_safety_acquired_at_utc=_integer(
            item["fresh_safety_acquired_at_utc"],
            "safety.fresh_safety_acquired_at_utc",
            1,
        ),
        threshold_acquisition_profile_sha256=_sha(
            item["threshold_acquisition_profile_sha256"],
            "safety.threshold_acquisition_profile_sha256",
        ),
        anti_swap_binding_sha256=_sha(
            item["anti_swap_binding_sha256"], "safety.anti_swap_binding_sha256"
        ),
    )


def _evidence_mapping(value: Nano3EraseBoundaryEvidence) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_evidence(value: object) -> Nano3EraseBoundaryEvidence:
    item = _object(value, "evidence")
    _keys(item, tuple(Nano3EraseBoundaryEvidence.__dataclass_fields__), "evidence")
    return Nano3EraseBoundaryEvidence(
        first_usb_sha256=_sha(item["first_usb_sha256"], "evidence.first_usb_sha256"),
        recovery_set_raw_sha256=_sha(
            item["recovery_set_raw_sha256"], "evidence.recovery_set_raw_sha256"
        ),
        recovery_set_binding_sha256=_sha(
            item["recovery_set_binding_sha256"],
            "evidence.recovery_set_binding_sha256",
        ),
        recovery_capsule_sha256=_sha(
            item["recovery_capsule_sha256"], "evidence.recovery_capsule_sha256"
        ),
    )


def _counter_mapping(value: Nano3EraseBoundaryCounter) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_counter(value: object) -> Nano3EraseBoundaryCounter:
    item = _object(value, "counter")
    _keys(item, tuple(Nano3EraseBoundaryCounter.__dataclass_fields__), "counter")
    result = Nano3EraseBoundaryCounter(
        counter_domain=_text(item["counter_domain"], "counter.counter_domain"),
        predecessor_checkpoint_id=_uuid(
            item["predecessor_checkpoint_id"], "counter.predecessor_checkpoint_id"
        ),
        predecessor_checkpoint_sha256=_sha(
            item["predecessor_checkpoint_sha256"],
            "counter.predecessor_checkpoint_sha256",
        ),
        predecessor_counter=_integer(
            item["predecessor_counter"],
            "counter.predecessor_counter",
            0,
            NANO3_FIXTURE_ERASE_BOUNDARY_MAX_COUNTER - 1,
        ),
        current_checkpoint_id=_uuid(item["current_checkpoint_id"], "counter.current_checkpoint_id"),
        current_checkpoint_sha256=_sha(
            item["current_checkpoint_sha256"], "counter.current_checkpoint_sha256"
        ),
        current_counter=_integer(item["current_counter"], "counter.current_counter", 1),
    )
    if result.current_counter != result.predecessor_counter + 1:
        raise Nano3FixtureEraseBoundaryError("boundary counter must advance exactly once")
    if result.predecessor_checkpoint_id == result.current_checkpoint_id:
        raise Nano3FixtureEraseBoundaryError("boundary checkpoint IDs must differ")
    if result.predecessor_checkpoint_sha256 == result.current_checkpoint_sha256:
        raise Nano3FixtureEraseBoundaryError("boundary checkpoint digests must differ")
    return result


def _timing_mapping(value: Nano3EraseBoundaryTiming) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_timing(value: object) -> Nano3EraseBoundaryTiming:
    item = _object(value, "timing")
    _keys(item, tuple(Nano3EraseBoundaryTiming.__dataclass_fields__), "timing")
    result = Nano3EraseBoundaryTiming(
        issued_at_utc=_integer(item["issued_at_utc"], "timing.issued_at_utc", 1),
        observed_at_utc=_integer(item["observed_at_utc"], "timing.observed_at_utc", 1),
        expires_at_utc=_integer(item["expires_at_utc"], "timing.expires_at_utc", 1),
        claimed_permit_expires_at_utc=_integer(
            item["claimed_permit_expires_at_utc"],
            "timing.claimed_permit_expires_at_utc",
            1,
        ),
    )
    if not result.issued_at_utc <= result.observed_at_utc < result.expires_at_utc:
        raise Nano3FixtureEraseBoundaryError("boundary chronology is invalid")
    if result.expires_at_utc - result.issued_at_utc > NANO3_FIXTURE_ERASE_BOUNDARY_MAX_TTL_SECONDS:
        raise Nano3FixtureEraseBoundaryError("boundary TTL exceeds five seconds")
    return result


def _future_mapping(value: Nano3EraseBoundaryFutureReference) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_future(value: object, index: int) -> Nano3EraseBoundaryFutureReference:
    context = f"future_requirements[{index}]"
    item = _object(value, context)
    _keys(item, tuple(Nano3EraseBoundaryFutureReference.__dataclass_fields__), context)
    return Nano3EraseBoundaryFutureReference(
        role=_token(item["role"], f"{context}.role"),
        required_schema=_token(item["required_schema"], f"{context}.required_schema"),
        record_size_bytes=_integer(
            item["record_size_bytes"],
            f"{context}.record_size_bytes",
            1,
            NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
        ),
        record_sha256=_sha(item["record_sha256"], f"{context}.record_sha256"),
        signature_size_bytes=_integer(
            item["signature_size_bytes"],
            f"{context}.signature_size_bytes",
            NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        signature_sha256=_sha(item["signature_sha256"], f"{context}.signature_sha256"),
        public_key_size_bytes=_integer(
            item["public_key_size_bytes"],
            f"{context}.public_key_size_bytes",
            NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        public_key_sha256=_sha(item["public_key_sha256"], f"{context}.public_key_sha256"),
    )


def _signer_mapping(value: Nano3EraseBoundarySigner) -> Dict[str, object]:
    return dict(value.__dict__)


def _parse_signer(value: object) -> Nano3EraseBoundarySigner:
    item = _object(value, "signer")
    _keys(item, tuple(Nano3EraseBoundarySigner.__dataclass_fields__), "signer")
    result = Nano3EraseBoundarySigner(
        algorithm=_token(item["algorithm"], "signer.algorithm"),
        key_id=_key_id(item["key_id"], "signer.key_id"),
        detached=_boolean(item["detached"], "signer.detached"),
        role=_token(item["role"], "signer.role"),
        purpose=_token(item["purpose"], "signer.purpose"),
    )
    if (
        result.algorithm != "ed25519"
        or result.detached is not True
        or result.role != NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_ROLE
        or result.purpose != NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_PURPOSE
    ):
        raise Nano3FixtureEraseBoundaryError("boundary signer contract is unsupported")
    return result


def _record_mapping(value: Nano3FixtureEraseBoundary) -> Dict[str, object]:
    return {
        "schema": value.schema,
        "boundary_id": value.boundary_id,
        "trust_profile": _trust_mapping(value.trust_profile),
        "session": _session_mapping(value.session),
        "identity": _identity_mapping(value.identity),
        "artifacts": [_artifact_mapping(item) for item in value.artifacts],
        "plan": _plan_mapping(value.plan),
        "usb": _usb_mapping(value.usb),
        "fingerprint": _fingerprint_evidence_mapping(value.fingerprint),
        "safety": _safety_mapping(value.safety),
        "evidence": _evidence_mapping(value.evidence),
        "counter": _counter_mapping(value.counter),
        "timing": _timing_mapping(value.timing),
        "future_requirements": [_future_mapping(item) for item in value.future_requirements],
        "signer": _signer_mapping(value.signer),
    }


def parse_nano3_fixture_erase_boundary(
    record_bytes: bytes,
) -> Nano3FixtureEraseBoundary:
    root = _load_canonical(
        record_bytes,
        NANO3_FIXTURE_ERASE_BOUNDARY_MAX_RECORD_BYTES,
        "fixture erase boundary",
    )
    names = (
        "schema",
        "boundary_id",
        "trust_profile",
        "session",
        "identity",
        "artifacts",
        "plan",
        "usb",
        "fingerprint",
        "safety",
        "evidence",
        "counter",
        "timing",
        "future_requirements",
        "signer",
    )
    _keys(root, names, "root")
    if root["schema"] != NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA:
        raise Nano3FixtureEraseBoundaryError("fixture erase boundary schema is not exact v2")
    artifacts_raw = _array(root["artifacts"], "artifacts")
    future_raw = _array(root["future_requirements"], "future_requirements")
    result = Nano3FixtureEraseBoundary(
        schema=NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA,
        boundary_id=_uuid(root["boundary_id"], "boundary_id"),
        trust_profile=_parse_trust(root["trust_profile"]),
        session=_parse_session(root["session"]),
        identity=_parse_identity(root["identity"]),
        artifacts=tuple(_parse_artifact(item, index) for index, item in enumerate(artifacts_raw)),
        plan=_parse_plan(root["plan"]),
        usb=_parse_usb(root["usb"]),
        fingerprint=_parse_fingerprint_evidence(root["fingerprint"]),
        safety=_parse_safety(root["safety"]),
        evidence=_parse_evidence(root["evidence"]),
        counter=_parse_counter(root["counter"]),
        timing=_parse_timing(root["timing"]),
        future_requirements=tuple(
            _parse_future(item, index) for index, item in enumerate(future_raw)
        ),
        signer=_parse_signer(root["signer"]),
    )
    if tuple(item.name for item in result.artifacts) != _ARTIFACT_ORDER:
        raise Nano3FixtureEraseBoundaryError("artifact order is not the exact v2 contract")
    _unique(tuple(item.sha256 for item in result.artifacts), "artifact digests")
    if tuple((item.role, item.required_schema) for item in result.future_requirements) != (
        NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS
    ):
        raise Nano3FixtureEraseBoundaryError("future requirements are not the exact ordered set")
    _unique(
        tuple(item.record_sha256 for item in result.future_requirements), "future record digests"
    )
    _unique(
        tuple(item.public_key_sha256 for item in result.future_requirements),
        "future public-key digests",
    )
    if result.signer.key_id != result.trust_profile.observer.key_id:
        raise Nano3FixtureEraseBoundaryError("boundary signer differs from trust profile observer")
    if (
        compute_nano3_fixture_erase_boundary_topology_sha256(
            result.usb,
            result.session,
            result.evidence.first_usb_sha256,
            result.fingerprint,
        )
        != result.usb.topology_binding_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("USB topology/custody join digest mismatch")
    candidate = result.artifacts[0]
    if any(item.source_artifact_sha256 != candidate.sha256 for item in result.plan.writes):
        raise Nano3FixtureEraseBoundaryError("write plan source is not the exact candidate image")
    return result


def _expected_record(
    expected: Nano3FixtureEraseBoundaryExpectedBindings,
) -> Nano3FixtureEraseBoundary:
    if type(expected) is not Nano3FixtureEraseBoundaryExpectedBindings:
        raise Nano3FixtureEraseBoundaryError("complete exact typed expected bindings are required")
    exact = (
        (expected.trust_profile, Nano3EraseBoundaryTrustProfile, "trust_profile"),
        (expected.session, Nano3EraseBoundarySession, "session"),
        (expected.identity, Nano3EraseBoundaryIdentity, "identity"),
        (expected.plan, Nano3EraseBoundaryPlan, "plan"),
        (expected.usb, Nano3EraseBoundaryUsb, "usb"),
        (expected.fingerprint, Nano3EraseBoundaryFingerprintEvidence, "fingerprint"),
        (expected.safety, Nano3EraseBoundarySafetyReference, "safety"),
        (expected.evidence, Nano3EraseBoundaryEvidence, "evidence"),
        (expected.counter, Nano3EraseBoundaryCounter, "counter"),
        (expected.timing, Nano3EraseBoundaryTiming, "timing"),
    )
    for value, expected_type, name in exact:
        if type(value) is not expected_type:
            raise Nano3FixtureEraseBoundaryError(
                f"expected_bindings.{name} must use its exact typed class"
            )
    tuple_fields = (
        (expected.artifacts, Nano3EraseBoundaryArtifact, "artifacts"),
        (expected.plan.writes, Nano3EraseBoundaryWrite, "plan.writes"),
        (expected.plan.preserves, Nano3EraseBoundaryRange, "plan.preserves"),
        (expected.plan.erases, Nano3EraseBoundaryRange, "plan.erases"),
        (
            expected.fingerprint.projection.windows,
            Nano3EraseBoundaryFingerprintWindow,
            "fingerprint.projection.windows",
        ),
        (
            expected.future_requirements,
            Nano3EraseBoundaryFutureReference,
            "future_requirements",
        ),
    )
    for values, expected_type, name in tuple_fields:
        if type(values) is not tuple or any(type(item) is not expected_type for item in values):
            raise Nano3FixtureEraseBoundaryError(
                f"expected_bindings.{name} must be an exact typed tuple"
            )
    record = Nano3FixtureEraseBoundary(
        schema=NANO3_FIXTURE_ERASE_BOUNDARY_SCHEMA,
        boundary_id=expected.boundary_id,
        trust_profile=expected.trust_profile,
        session=expected.session,
        identity=expected.identity,
        artifacts=expected.artifacts,
        plan=expected.plan,
        usb=expected.usb,
        fingerprint=expected.fingerprint,
        safety=expected.safety,
        evidence=expected.evidence,
        counter=expected.counter,
        timing=expected.timing,
        future_requirements=expected.future_requirements,
        signer=Nano3EraseBoundarySigner(
            algorithm="ed25519",
            key_id=expected.trust_profile.observer.key_id,
            detached=True,
            role=NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_ROLE,
            purpose=NANO3_FIXTURE_ERASE_BOUNDARY_OBSERVER_PURPOSE,
        ),
    )
    return parse_nano3_fixture_erase_boundary(
        canonical_nano3_fixture_erase_boundary_bytes(_record_mapping(record))
    )


def build_nano3_fixture_erase_boundary(
    *, expected_bindings: Nano3FixtureEraseBoundaryExpectedBindings
) -> bytes:
    return canonical_nano3_fixture_erase_boundary_bytes(
        _record_mapping(_expected_record(expected_bindings))
    )


def _validate_bytes(value: object, length: int, context: str) -> bytes:
    if type(value) is not bytes or len(value) != length:
        raise Nano3FixtureEraseBoundaryError(f"{context} must be exactly {length} raw bytes")
    return value


def _ed25519_add(first: Tuple[int, int], second: Tuple[int, int]) -> Tuple[int, int]:
    x1, y1 = first
    x2, y2 = second
    product = (_ED25519_D * x1 * x2 * y1 * y2) % _ED25519_FIELD
    denominator_x = (1 + product) % _ED25519_FIELD
    denominator_y = (1 - product) % _ED25519_FIELD
    if denominator_x == 0 or denominator_y == 0:
        raise Nano3FixtureEraseBoundaryError(
            "Ed25519 public encoding has singular group arithmetic"
        )
    x3 = (x1 * y2 + y1 * x2) * pow(denominator_x, _ED25519_FIELD - 2, _ED25519_FIELD)
    y3 = (y1 * y2 + x1 * x2) * pow(denominator_y, _ED25519_FIELD - 2, _ED25519_FIELD)
    return x3 % _ED25519_FIELD, y3 % _ED25519_FIELD


def _ed25519_scalar_multiply(point: Tuple[int, int], scalar: int) -> Tuple[int, int]:
    result = (0, 1)
    addend = point
    while scalar:
        if scalar & 1:
            result = _ed25519_add(result, addend)
        addend = _ed25519_add(addend, addend)
        scalar >>= 1
    return result


def _validate_ed25519_public_encoding(public_key: object, context: str) -> bytes:
    """Reject non-canonical, off-curve, torsion, and mixed-order encodings."""

    encoded = _validate_bytes(public_key, NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES, context)
    encoded_value = int.from_bytes(encoded, "little")
    sign = encoded_value >> 255
    y = encoded_value & ((1 << 255) - 1)
    if y >= _ED25519_FIELD:
        raise Nano3FixtureEraseBoundaryError(f"{context} is a non-canonical Ed25519 encoding")
    y_squared = y * y % _ED25519_FIELD
    numerator = (y_squared - 1) % _ED25519_FIELD
    denominator = (_ED25519_D * y_squared + 1) % _ED25519_FIELD
    if denominator == 0:
        raise Nano3FixtureEraseBoundaryError(f"{context} is not an Ed25519 curve point")
    x_squared = numerator * pow(denominator, _ED25519_FIELD - 2, _ED25519_FIELD)
    x_squared %= _ED25519_FIELD
    x = pow(x_squared, (_ED25519_FIELD + 3) // 8, _ED25519_FIELD)
    if x * x % _ED25519_FIELD != x_squared:
        x = x * _ED25519_SQRT_M1 % _ED25519_FIELD
    if x * x % _ED25519_FIELD != x_squared:
        raise Nano3FixtureEraseBoundaryError(f"{context} is not an Ed25519 curve point")
    if x == 0 and sign:
        raise Nano3FixtureEraseBoundaryError(f"{context} uses a non-canonical Ed25519 sign bit")
    if x & 1 != sign:
        x = _ED25519_FIELD - x
    multiplied = (x, y)
    for _ in range(3):
        multiplied = _ed25519_add(multiplied, multiplied)
    if multiplied == (0, 1):
        raise Nano3FixtureEraseBoundaryError(f"{context} is a small-order Ed25519 point")
    if _ed25519_scalar_multiply((x, y), _ED25519_SUBGROUP_ORDER) != (0, 1):
        raise Nano3FixtureEraseBoundaryError(
            f"{context} is not in the prime-order Ed25519 subgroup"
        )
    return encoded


def _validate_ed25519_signature_encoding(signature: object, context: str) -> bytes:
    """Admit only strict prime-subgroup R and canonical scalar S encodings."""

    encoded = _validate_bytes(signature, NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES, context)
    _validate_ed25519_public_encoding(encoded[:32], f"{context} R")
    scalar = int.from_bytes(encoded[32:], "little")
    if scalar >= _ED25519_SUBGROUP_ORDER:
        raise Nano3FixtureEraseBoundaryError(f"{context} S scalar is not canonical Ed25519")
    return encoded


def _validate_public_key(
    public_key: bytes, expected_key_id: str, expected_sha256: str, context: str
) -> None:
    _validate_ed25519_public_encoding(public_key, context)
    digest = hashlib.sha256(public_key).hexdigest()
    if digest != expected_sha256 or "ed25519-sha256:" + digest != expected_key_id:
        raise Nano3FixtureEraseBoundaryError(f"{context} differs from independent key pins")


def _verify_signature(
    record_bytes: bytes,
    signature: bytes,
    public_key: bytes,
    expected_key_id: str,
    expected_sha256: str,
    context: str,
) -> None:
    _validate_ed25519_signature_encoding(signature, f"{context} signature")
    _validate_public_key(public_key, expected_key_id, expected_sha256, f"{context} public key")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, record_bytes)
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise Nano3FixtureEraseBoundaryError(f"{context} detached signature is invalid") from exc


def _parse_opaque_future(raw: bytes, role: str, required_schema: str) -> None:
    root = _load_canonical(
        raw,
        NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
        f"opaque future {role}",
    )
    schema = root.get("schema")
    if type(schema) is not str:
        raise Nano3FixtureEraseBoundaryError(f"opaque future {role} has no exact schema")
    if schema in NANO3_FIXTURE_ERASE_BOUNDARY_REJECTED_LEGACY_RUNTIME_SCHEMAS:
        raise Nano3FixtureEraseBoundaryError(
            f"opaque future {role} uses explicitly rejected legacy runtime schema {schema!r}"
        )
    if schema != required_schema:
        raise Nano3FixtureEraseBoundaryError(
            f"opaque future {role} schema differs from required unimplemented generation"
        )


def _artifact_by_name(boundary: Nano3FixtureEraseBoundary, name: str) -> Nano3EraseBoundaryArtifact:
    return next(item for item in boundary.artifacts if item.name == name)


def _latest_safety_acquisition(contact: object) -> int:
    safety = contact.safety
    return max(
        safety.rail.sampled_at_utc,
        safety.current.sampled_at_utc,
        safety.estop.sampled_at_utc,
        safety.watchdog_a.heartbeat_at_utc,
        safety.watchdog_b.heartbeat_at_utc,
        safety.fixture_temperature.sampled_at_utc,
        safety.charger_temperature.sampled_at_utc,
        safety.cable_temperature.sampled_at_utc,
        safety.anti_swap_sampled_at_utc,
        safety.usb_latch.sampled_at_utc,
    )


def _role_key_bindings_sha256(
    contact_expected: Nano3FixtureContactReadinessExpectedBindings,
    first_usb_public_key_sha256: str,
    observer: Nano3EraseBoundaryObserverAuthorization,
    future: Sequence[Nano3EraseBoundaryFutureReference],
) -> str:
    authorizations = (
        contact_expected.readiness_key_authorization,
        contact_expected.checkpoint_key_authorization,
        contact_expected.safety_key_authorization,
        *contact_expected.recovery_medium_key_authorizations,
    )
    return _domain_sha256(
        "dcent.nano3.fixture-erase-role-key-bindings.v2",
        {
            "observer": _observer_mapping(observer),
            "contact": [dict(item.__dict__) for item in authorizations],
            "first_usb_public_key_sha256": first_usb_public_key_sha256,
            "future": [
                {
                    "role": item.role,
                    "required_schema": item.required_schema,
                    "public_key_sha256": item.public_key_sha256,
                }
                for item in future
            ],
        },
    )


def _translate(exc: Exception, context: str) -> Nano3FixtureEraseBoundaryError:
    return Nano3FixtureEraseBoundaryError(f"{context} failed closed: {exc}")


def verify_nano3_fixture_erase_boundary(
    *,
    record_bytes: bytes,
    signature: bytes,
    observer_public_key: bytes,
    expected_bindings: Nano3FixtureEraseBoundaryExpectedBindings,
    verification_time_utc: int,
    candidate_image_bytes: bytes,
    rollback_image_bytes: bytes,
    loader_bytes: bytes,
    contact_inputs: Nano3EraseBoundaryContactRawInputs,
    first_usb_inputs: Nano3EraseBoundaryFirstUsbRawInputs,
    live_fingerprint_bytes: bytes,
    predecessor_checkpoint: Nano3EraseBoundaryCheckpointRawInput,
    current_checkpoint: Nano3EraseBoundaryCheckpointRawInput,
    future_inputs: Tuple[Nano3EraseBoundaryFutureRawInput, ...],
) -> Nano3FixtureEraseBoundaryVerification:
    """Verify a blocked structural boundary; never return erase authority."""

    # Parse and type-check every attacker-controlled raw input before the first
    # Ed25519 operation.  Existing nested verifiers repeat their own parsing.
    boundary = parse_nano3_fixture_erase_boundary(record_bytes)
    expected = _expected_record(expected_bindings)
    if boundary != expected:
        raise Nano3FixtureEraseBoundaryError(
            "boundary differs from complete independent expected bindings"
        )
    if type(contact_inputs) is not Nano3EraseBoundaryContactRawInputs:
        raise Nano3FixtureEraseBoundaryError("contact_inputs must use its exact raw carrier")
    if type(first_usb_inputs) is not Nano3EraseBoundaryFirstUsbRawInputs:
        raise Nano3FixtureEraseBoundaryError("first_usb_inputs must use its exact raw carrier")
    if type(predecessor_checkpoint) is not Nano3EraseBoundaryCheckpointRawInput:
        raise Nano3FixtureEraseBoundaryError("predecessor checkpoint raw carrier is required")
    if type(current_checkpoint) is not Nano3EraseBoundaryCheckpointRawInput:
        raise Nano3FixtureEraseBoundaryError("current checkpoint raw carrier is required")
    if type(future_inputs) is not tuple or any(
        type(item) is not Nano3EraseBoundaryFutureRawInput for item in future_inputs
    ):
        raise Nano3FixtureEraseBoundaryError("future inputs must be an exact typed tuple")
    if len(future_inputs) != len(boundary.future_requirements):
        raise Nano3FixtureEraseBoundaryError("future input cardinality differs from v2 contract")
    if (
        type(contact_inputs.recovery_medium_evidence_bytes) is not tuple
        or type(contact_inputs.recovery_medium_evidence_signatures) is not tuple
        or type(contact_inputs.recovery_medium_evidence_public_keys) is not tuple
        or not (
            len(contact_inputs.recovery_medium_evidence_bytes)
            == len(contact_inputs.recovery_medium_evidence_signatures)
            == len(contact_inputs.recovery_medium_evidence_public_keys)
            == 2
        )
    ):
        raise Nano3FixtureEraseBoundaryError(
            "contact recovery evidence/signatures/keys require exactly two aligned tuples"
        )

    try:
        contact = parse_nano3_fixture_contact_readiness(contact_inputs.record_bytes)
        parse_nano3_fixture_contact_checkpoint(contact_inputs.predecessor_checkpoint_bytes)
        parse_nano3_fixture_contact_evidence(contact_inputs.safety_evidence_bytes)
        for raw in contact_inputs.recovery_medium_evidence_bytes:
            parse_nano3_fixture_contact_evidence(raw)
        recovery_set = parse_nano3_recovery_set_binding(contact_inputs.recovery_set_binding_bytes)
        first_usb = parse_nano3_fixture_first_usb_observation(first_usb_inputs.record_bytes)
        live_fingerprint = parse_nano3_k230_live_fingerprint(live_fingerprint_bytes)
        predecessor = parse_nano3_fixture_contact_checkpoint(predecessor_checkpoint.record_bytes)
        current = parse_nano3_fixture_contact_checkpoint(current_checkpoint.record_bytes)
    except (
        Nano3FixtureContactReadinessError,
        Nano3FixtureFirstUsbError,
        Nano3RecoverySetBindingError,
    ) as exc:
        raise _translate(exc, "existing raw evidence") from exc

    release_input: Nano3EraseBoundaryFutureRawInput | None = None
    release_manifest: K230ReleaseManifestV6 | None = None
    permit_input: Nano3EraseBoundaryFutureRawInput | None = None
    permit: Nano3DeploymentPermitV3 | None = None
    qualification_input: Nano3EraseBoundaryFutureRawInput | None = None
    qualification: Nano3ProductionQualificationV2 | None = None
    protected_evidence_input: Nano3EraseBoundaryFutureRawInput | None = None
    protected_evidence: Nano3ProtectedEvidenceV2 | None = None
    run_receipt_input: Nano3EraseBoundaryFutureRawInput | None = None
    run_receipt: Nano3FixtureRunReceiptV2 | None = None
    protected_proof_input: Nano3EraseBoundaryFutureRawInput | None = None
    protected_proof: Nano3ProtectedCoexistenceProofV3 | None = None
    global_request_input: Nano3EraseBoundaryFutureRawInput | None = None
    global_request: Nano3GlobalConsumptionRequestV2 | None = None
    global_consumption_input: Nano3EraseBoundaryFutureRawInput | None = None
    global_consumption_receipt: Nano3GlobalConsumptionReceiptV2 | None = None
    fresh_safety_input: Nano3EraseBoundaryFutureRawInput | None = None
    fresh_safety_acquisition: Nano3FixtureFreshSafetyAcquisition | None = None
    live_usb_input: Nano3EraseBoundaryFutureRawInput | None = None
    live_usb_receipt: Nano3FixtureLiveUsbCustody | None = None
    for raw_input, reference in zip(future_inputs, boundary.future_requirements):
        if raw_input.role != reference.role:
            raise Nano3FixtureEraseBoundaryError("future raw input role/order mismatch")
        _parse_opaque_future(
            raw_input.record_bytes,
            reference.role,
            reference.required_schema,
        )
        if reference.role == "release-manifest":
            if reference.required_schema != K230_RELEASE_MANIFEST_V6_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "release-manifest reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                K230ReleaseManifestV6ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "release manifest requires exact independent expected bindings"
                )
            try:
                release_manifest = parse_k230_release_manifest_v6(
                    raw_input.record_bytes
                )
            except K230ReleaseManifestV6Error as exc:
                raise _translate(exc, "release-manifest raw evidence") from exc
            release_input = raw_input
        elif reference.role == "deployment-permit":
            if reference.required_schema != NANO3_DEPLOYMENT_PERMIT_V3_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "deployment-permit reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3DeploymentPermitV3ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "deployment permit requires exact independent expected bindings"
                )
            try:
                permit = parse_nano3_deployment_permit_v3(raw_input.record_bytes)
            except Nano3DeploymentPermitV3Error as exc:
                raise _translate(exc, "deployment-permit raw evidence") from exc
            permit_input = raw_input
        elif reference.role == "production-qualification":
            if reference.required_schema != NANO3_PRODUCTION_QUALIFICATION_V2_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "production-qualification reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3ProductionQualificationV2ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "production qualification requires exact independent expected bindings"
                )
            try:
                qualification = parse_nano3_production_qualification_v2(
                    raw_input.record_bytes
                )
            except Nano3ProductionQualificationV2Error as exc:
                raise _translate(exc, "production-qualification raw evidence") from exc
            qualification_input = raw_input
        elif reference.role == "protected-coexistence-evidence":
            if reference.required_schema != NANO3_PROTECTED_EVIDENCE_V2_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "protected evidence reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3ProtectedEvidenceV2ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "protected evidence requires exact independent expected bindings"
                )
            try:
                protected_evidence = parse_nano3_protected_evidence_v2(
                    raw_input.record_bytes
                )
            except Nano3ProtectedEvidenceV2Error as exc:
                raise _translate(exc, "protected evidence raw input") from exc
            protected_evidence_input = raw_input
        elif reference.role == "fixture-run-receipt":
            if reference.required_schema != NANO3_FIXTURE_RUN_RECEIPT_V2_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "fixture-run receipt reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3FixtureRunReceiptV2ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "fixture-run receipt requires exact independent expected bindings"
                )
            try:
                run_receipt = parse_nano3_fixture_run_receipt_v2(
                    raw_input.record_bytes
                )
            except Nano3FixtureRunReceiptV2Error as exc:
                raise _translate(exc, "fixture-run receipt raw evidence") from exc
            run_receipt_input = raw_input
        elif reference.role == "protected-coexistence-proof":
            if reference.required_schema != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "protected-proof reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3ProtectedCoexistenceProofV3ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "protected proof requires exact independent expected bindings"
                )
            try:
                protected_proof = parse_nano3_protected_coexistence_proof_v3(
                    raw_input.record_bytes
                )
            except Nano3ProtectedCoexistenceProofV3Error as exc:
                raise _translate(exc, "protected-proof raw evidence") from exc
            protected_proof_input = raw_input
        elif reference.role == "global-consumption-request":
            if reference.required_schema != NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "global-consumption request reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3GlobalConsumptionRequestV2ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "global-consumption request requires exact independent expected bindings"
                )
            try:
                global_request = parse_nano3_global_consumption_request_v2(
                    raw_input.record_bytes
                )
            except Nano3GlobalConsumptionRequestV2Error as exc:
                raise _translate(exc, "global-consumption request raw evidence") from exc
            global_request_input = raw_input
        elif reference.role == "global-consumption-receipt":
            if reference.required_schema != NANO3_GLOBAL_CONSUMPTION_RECEIPT_V2_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "global-consumption reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3GlobalConsumptionV2ExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "global-consumption receipt requires exact independent expected bindings"
                )
            try:
                global_consumption_receipt = parse_nano3_global_consumption_receipt_v2(
                    raw_input.record_bytes
                )
            except Nano3GlobalConsumptionV2Error as exc:
                raise _translate(exc, "global-consumption raw evidence") from exc
            global_consumption_input = raw_input
        elif reference.role == "fresh-safety-acquisition":
            if reference.required_schema != NANO3_FIXTURE_FRESH_SAFETY_ACQUISITION_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "fresh-safety reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3FixtureFreshSafetyExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "fresh-safety acquisition requires exact independent expected bindings"
                )
            try:
                fresh_safety_acquisition = parse_nano3_fixture_fresh_safety_acquisition(
                    raw_input.record_bytes
                )
            except Nano3FixtureFreshSafetyError as exc:
                raise _translate(exc, "fresh-safety raw evidence") from exc
            fresh_safety_input = raw_input
        elif reference.role == "live-usb-custody":
            if reference.required_schema != NANO3_FIXTURE_LIVE_USB_CUSTODY_SCHEMA:
                raise Nano3FixtureEraseBoundaryError(
                    "live-USB custody reference does not require its implemented schema"
                )
            if type(raw_input.expected_bindings) is not (
                Nano3FixtureLiveUsbCustodyExpectedBindings
            ):
                raise Nano3FixtureEraseBoundaryError(
                    "live-USB custody requires exact independent expected bindings"
                )
            try:
                live_usb_receipt = parse_nano3_fixture_live_usb_custody(
                    raw_input.record_bytes
                )
            except Nano3FixtureLiveUsbCustodyError as exc:
                raise _translate(exc, "live-USB custody raw evidence") from exc
            live_usb_input = raw_input
        else:
            continue
    if release_input is None or release_manifest is None:
        raise Nano3FixtureEraseBoundaryError("release manifest input is missing")
    if permit_input is None or permit is None:
        raise Nano3FixtureEraseBoundaryError("deployment permit input is missing")
    if qualification_input is None or qualification is None:
        raise Nano3FixtureEraseBoundaryError("production qualification input is missing")
    if protected_evidence_input is None or protected_evidence is None:
        raise Nano3FixtureEraseBoundaryError("protected evidence input is missing")
    if run_receipt_input is None or run_receipt is None:
        raise Nano3FixtureEraseBoundaryError("fixture-run receipt input is missing")
    if protected_proof_input is None or protected_proof is None:
        raise Nano3FixtureEraseBoundaryError("protected proof input is missing")
    if global_request_input is None or global_request is None:
        raise Nano3FixtureEraseBoundaryError("global-consumption request input is missing")
    if global_consumption_input is None or global_consumption_receipt is None:
        raise Nano3FixtureEraseBoundaryError("global-consumption receipt input is missing")
    if fresh_safety_input is None or fresh_safety_acquisition is None:
        raise Nano3FixtureEraseBoundaryError("fresh-safety acquisition input is missing")
    if live_usb_input is None or live_usb_receipt is None:
        raise Nano3FixtureEraseBoundaryError("live-USB custody input is missing")

    for value, context in (
        (signature, "boundary signature"),
        (contact_inputs.signature, "contact signature"),
        (contact_inputs.predecessor_checkpoint_signature, "contact checkpoint signature"),
        (contact_inputs.safety_evidence_signature, "contact safety signature"),
        (first_usb_inputs.signature, "first-USB signature"),
        (predecessor_checkpoint.signature, "boundary predecessor signature"),
        (current_checkpoint.signature, "boundary current signature"),
    ):
        _validate_bytes(value, NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES, context)
    for value, context in (
        (observer_public_key, "boundary observer public key"),
        (contact_inputs.public_key, "contact public key"),
        (contact_inputs.predecessor_checkpoint_public_key, "contact checkpoint public key"),
        (contact_inputs.safety_evidence_public_key, "contact safety public key"),
        (first_usb_inputs.public_key, "first-USB public key"),
        (predecessor_checkpoint.public_key, "boundary predecessor public key"),
        (current_checkpoint.public_key, "boundary current public key"),
    ):
        _validate_bytes(value, NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES, context)
    for value in contact_inputs.recovery_medium_evidence_signatures:
        _validate_bytes(value, NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES, "recovery signature")
    for value in contact_inputs.recovery_medium_evidence_public_keys:
        _validate_bytes(value, NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES, "recovery public key")

    for raw_input, reference in zip(future_inputs, boundary.future_requirements):
        _validate_bytes(
            raw_input.signature,
            NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            f"opaque future {reference.role} signature",
        )
        _validate_bytes(
            raw_input.public_key,
            NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            f"opaque future {reference.role} public key",
        )
        if (
            len(raw_input.record_bytes) != reference.record_size_bytes
            or hashlib.sha256(raw_input.record_bytes).hexdigest() != reference.record_sha256
            or len(raw_input.signature) != reference.signature_size_bytes
            or hashlib.sha256(raw_input.signature).hexdigest() != reference.signature_sha256
            or len(raw_input.public_key) != reference.public_key_size_bytes
            or hashlib.sha256(raw_input.public_key).hexdigest() != reference.public_key_sha256
        ):
            raise Nano3FixtureEraseBoundaryError(
                f"opaque future {reference.role} bytes differ from exact reference"
            )

    artifact_values = (
        (candidate_image_bytes, _artifact_by_name(boundary, "candidate-image")),
        (rollback_image_bytes, _artifact_by_name(boundary, "rollback-image")),
        (loader_bytes, _artifact_by_name(boundary, "loader")),
    )
    for raw, artifact in artifact_values:
        if (
            type(raw) is not bytes
            or not 0 < len(raw) <= NANO3_FIXTURE_ERASE_BOUNDARY_MAX_ARTIFACT_BYTES
        ):
            raise Nano3FixtureEraseBoundaryError(f"{artifact.name} must be bounded immutable bytes")
        if len(raw) != artifact.size_bytes or hashlib.sha256(raw).hexdigest() != artifact.sha256:
            raise Nano3FixtureEraseBoundaryError(f"{artifact.name} size/hash mismatch")
    candidate = _artifact_by_name(boundary, "candidate-image")
    for write in boundary.plan.writes:
        if write.source_artifact_sha256 != candidate.sha256:
            raise Nano3FixtureEraseBoundaryError("write source artifact digest mismatch")
        source_end = write.source_offset + write.size
        if source_end > len(candidate_image_bytes):
            raise Nano3FixtureEraseBoundaryError("write source span exceeds candidate bytes")
        if (
            hashlib.sha256(candidate_image_bytes[write.source_offset : source_end]).hexdigest()
            != write.payload_sha256
        ):
            raise Nano3FixtureEraseBoundaryError(
                "write payload digest does not derive from exact candidate source span"
            )

    if (
        len(live_fingerprint_bytes) != boundary.fingerprint.raw_record_size_bytes
        or hashlib.sha256(live_fingerprint_bytes).hexdigest()
        != boundary.fingerprint.raw_record_sha256
        or live_fingerprint != boundary.fingerprint.projection
    ):
        raise Nano3FixtureEraseBoundaryError("live fingerprint bytes/projection mismatch")
    if (
        hashlib.sha256(contact_inputs.record_bytes).hexdigest()
        != boundary.safety.contact_readiness_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("contact readiness digest mismatch")
    if (
        hashlib.sha256(contact_inputs.safety_evidence_bytes).hexdigest()
        != boundary.safety.contact_safety_evidence_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("historical contact safety evidence digest mismatch")
    if (
        hashlib.sha256(first_usb_inputs.record_bytes).hexdigest()
        != boundary.evidence.first_usb_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("first-USB evidence digest mismatch")
    _unique(
        (
            boundary.evidence.first_usb_sha256,
            boundary.fingerprint.raw_record_sha256,
            boundary.safety.contact_safety_evidence_sha256,
            boundary.safety.fresh_safety_acquisition_sha256,
        ),
        "first-USB/fingerprint/historical/fresh safety evidence digests",
    )
    if (
        hashlib.sha256(contact_inputs.recovery_set_binding_bytes).hexdigest()
        != boundary.evidence.recovery_set_raw_sha256
        or nano3_recovery_set_binding_sha256(contact_inputs.recovery_set_binding_bytes)
        != boundary.evidence.recovery_set_binding_sha256
        or recovery_set.capsule_sha256 != boundary.evidence.recovery_capsule_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("recovery-set raw/domain/capsule join mismatch")

    trust = boundary.trust_profile
    if (
        trust.fixture_id != contact.fixture.fixture_asset_id
        or trust.fixture_id != first_usb.fixture.fixture_id
        or trust.fixture_firmware_sha256 != contact.fixture.fixture_firmware_sha256
        or trust.fixture_firmware_sha256 != first_usb.fixture.fixture_firmware_sha256
        or trust.station_id != contact.fixture.station_asset_id
        or trust.station_id != first_usb.fixture.station_id
        or trust.station_firmware_sha256 != contact.fixture.station_firmware_sha256
        or trust.station_firmware_sha256 != first_usb.fixture.station_firmware_sha256
        or trust.controller_id != contact.fixture.controller_asset_id
        or trust.controller_id != first_usb.fixture.controller_id
        or trust.controller_firmware_sha256 != contact.fixture.controller_firmware_sha256
        or trust.controller_firmware_sha256 != first_usb.fixture.controller_firmware_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("fixture/station/controller trust join mismatch")
    first_usb_key_sha = hashlib.sha256(first_usb_inputs.public_key).hexdigest()
    fresh_measurement_public_key = bytes.fromhex(
        fresh_safety_acquisition.measurement_proof.public_key_hex
    )
    fresh_measurement_key_sha = hashlib.sha256(fresh_measurement_public_key).hexdigest()
    qualification_measurement_public_key = bytes.fromhex(
        qualification.measurement_proof.public_key_hex
    )
    qualification_measurement_key_sha = hashlib.sha256(
        qualification_measurement_public_key
    ).hexdigest()
    protected_run_public_key = bytes.fromhex(
        protected_proof.run_proof.public_key_hex
    )
    protected_run_key_sha = hashlib.sha256(protected_run_public_key).hexdigest()
    if fresh_safety_acquisition.fixture.measurement_key_id != (
        "ed25519-sha256:" + fresh_measurement_key_sha
    ):
        raise Nano3FixtureEraseBoundaryError(
            "fresh-safety measurement key ID differs from its embedded public key"
        )
    if qualification.trust.measurement_authority_key_id != (
        "ed25519-sha256:" + qualification_measurement_key_sha
    ):
        raise Nano3FixtureEraseBoundaryError(
            "qualification measurement key ID differs from its embedded public key"
        )
    if protected_proof.trust.run_receipt_authority_key_id != (
        "ed25519-sha256:" + protected_run_key_sha
    ):
        raise Nano3FixtureEraseBoundaryError(
            "protected-proof run key ID differs from its embedded public key"
        )
    if trust.role_key_bindings_sha256 != _role_key_bindings_sha256(
        contact_inputs.expected_bindings,
        first_usb_key_sha,
        trust.observer,
        boundary.future_requirements,
    ):
        raise Nano3FixtureEraseBoundaryError("role-key trust-profile binding mismatch")
    contact_authorizations = (
        contact_inputs.expected_bindings.readiness_key_authorization,
        contact_inputs.expected_bindings.checkpoint_key_authorization,
        contact_inputs.expected_bindings.safety_key_authorization,
        *contact_inputs.expected_bindings.recovery_medium_key_authorizations,
    )
    _unique(
        (
            trust.observer.public_key_sha256,
            first_usb_key_sha,
            fresh_measurement_key_sha,
            qualification_measurement_key_sha,
            *(item.public_key_sha256 for item in contact_authorizations),
            *(item.public_key_sha256 for item in boundary.future_requirements),
        ),
        "all role-separated public keys",
    )

    session = boundary.session
    if (
        session.session_id != contact.session.session_id
        or session.session_id != first_usb.session.session_id
        or session.campaign_id != contact.session.campaign_id
        or session.host_challenge != contact.session.host_challenge
        or session.host_challenge != first_usb.session.host_challenge
        or session.operation_nonce != contact.release.permit_nonce
        or session.operation_nonce != first_usb.bindings.operation_nonce
        or recovery_set.campaign.campaign_id != session.campaign_id
        or recovery_set.campaign.host_challenge != session.host_challenge
    ):
        raise Nano3FixtureEraseBoundaryError("session/challenge/operation/recovery join mismatch")
    identity = boundary.identity
    if (
        identity.scope != contact.target.identity_scope
        or identity.scope != first_usb.target.identity_assurance
        or identity.target_profile != contact.target.target_profile
        or identity.fixture_label_id != contact.target.fixture_label_id
        or identity.contact_label_correlation_sha256
        != contact.target.fixture_label_correlation_sha256
        or identity.operator_asset_id != first_usb.target.operator_asset_id
        or identity.first_usb_label_correlation_sha256 != first_usb.target.device_identity_digest
        or identity.hardware_revision != first_usb.target.hardware_revision
        or identity.manufacturer != first_usb.target.manufacturer.lower()
        or identity.manufacturer_evidence_sha256 != first_usb.target.manufacturer_evidence_sha256
        or contact.target.identity_scope != NANO3_FIXTURE_CONTACT_IDENTITY_SCOPE
        or first_usb.target.identity_assurance != NANO3_FIXTURE_FIRST_USB_IDENTITY_ASSURANCE
    ):
        raise Nano3FixtureEraseBoundaryError("label-only target identity join mismatch")

    candidate = _artifact_by_name(boundary, "candidate-image")
    rollback = _artifact_by_name(boundary, "rollback-image")
    loader = _artifact_by_name(boundary, "loader")
    future_by_role = {item.role: item for item in boundary.future_requirements}
    if (
        contact.release.image_sha256 != candidate.sha256
        or first_usb.bindings.image_sha256 != candidate.sha256
        or contact.release.rollback_sha256 != rollback.sha256
        or first_usb.bindings.rollback_sha256 != rollback.sha256
        or contact.release.loader_sha256 != loader.sha256
        or first_usb.usb.loader_sha256 != loader.sha256
        or first_usb.bindings.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or contact.recovery.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or first_usb.bindings.contact_readiness_sha256 != boundary.safety.contact_readiness_sha256
        or contact.release.release_manifest_sha256
        != future_by_role["release-manifest"].record_sha256
        or first_usb.bindings.manifest_sha256 != future_by_role["release-manifest"].record_sha256
        or contact.release.permit_sha256 != future_by_role["deployment-permit"].record_sha256
        or first_usb.bindings.permit_sha256 != future_by_role["deployment-permit"].record_sha256
        or contact.release.qualification_record_sha256
        != future_by_role["production-qualification"].record_sha256
        or contact.release.protected_evidence_sha256
        != future_by_role["protected-coexistence-evidence"].record_sha256
        or contact.release.fixture_run_receipt_sha256
        != future_by_role["fixture-run-receipt"].record_sha256
        or contact.release.protected_proof_sha256
        != future_by_role["protected-coexistence-proof"].record_sha256
        or boundary.safety.fresh_safety_acquisition_sha256
        != future_by_role["fresh-safety-acquisition"].record_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("artifact/future-reference joins differ")

    now = _integer(verification_time_utc, "verification_time_utc", 1)
    timing = boundary.timing
    if not (
        timing.issued_at_utc
        <= timing.observed_at_utc
        <= now
        < timing.expires_at_utc
        and boundary.fingerprint.observed_at_utc
        <= boundary.safety.fresh_safety_acquired_at_utc
    ):
        raise Nano3FixtureEraseBoundaryError("immediate pre-erase chronology is invalid")
    if now - boundary.fingerprint.observed_at_utc >= (
        NANO3_FIXTURE_ERASE_BOUNDARY_MAX_FINGERPRINT_AGE_SECONDS
    ):
        raise Nano3FixtureEraseBoundaryError(
            "live fingerprint age is not strictly below five seconds"
        )
    if now - boundary.safety.fresh_safety_acquired_at_utc >= (
        NANO3_FIXTURE_ERASE_BOUNDARY_MAX_SAFETY_AGE_SECONDS
    ):
        raise Nano3FixtureEraseBoundaryError(
            "post-first-USB safety claim age is not strictly below two seconds"
        )
    if timing.claimed_permit_expires_at_utc - now < (
        NANO3_FIXTURE_ERASE_BOUNDARY_MIN_PERMIT_REMAINING_SECONDS
    ):
        raise Nano3FixtureEraseBoundaryError("claimed permit lifetime is below 300 seconds")

    release_reference = future_by_role["release-manifest"]
    release_key_id = "ed25519-sha256:" + release_reference.public_key_sha256
    release_evidence = release_manifest.physical_evidence
    qualification_measurement = qualification.measurement
    qualification_measurement_sha256 = hashlib.sha256(
        canonical_nano3_production_qualification_v2_measurement_bytes(
            qualification_measurement
        )
    ).hexdigest()
    if (
        hashlib.sha256(release_input.record_bytes).hexdigest()
        != release_reference.record_sha256
        or release_manifest.trust.admitted_erase_trust_profile_sha256
        != trust.trust_profile_sha256
        or release_manifest.trust.release_authority_key_id != release_key_id
        or release_manifest.target.manufacturer != identity.manufacturer
        or release_manifest.target.model != boundary.fingerprint.projection.model
        or release_manifest.target.model_profile_revision != identity.target_profile
        or release_manifest.target.hardware_revision != identity.hardware_revision
        or release_manifest.target.unit_asset_id != identity.operator_asset_id
        or release_manifest.target.manufacturer_evidence_sha256
        != identity.manufacturer_evidence_sha256
        or release_manifest.target.nand_fingerprint_sha256
        != boundary.fingerprint.projection.fingerprint_sha256
        or release_manifest.artifacts.candidate_image_size_bytes != candidate.size_bytes
        or release_manifest.artifacts.candidate_image_sha256 != candidate.sha256
        or release_manifest.artifacts.rollback_image_size_bytes != rollback.size_bytes
        or release_manifest.artifacts.rollback_image_sha256 != rollback.sha256
        or release_manifest.artifacts.loader_size_bytes != loader.size_bytes
        or release_manifest.artifacts.loader_sha256 != loader.sha256
        or release_manifest.artifacts.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or release_evidence.production_qualification_sha256
        != future_by_role["production-qualification"].record_sha256
        or release_evidence.protected_coexistence_proof_sha256
        != future_by_role["protected-coexistence-proof"].record_sha256
        or release_evidence.qualification_measurement_summary_sha256
        != qualification_measurement_sha256
        or release_evidence.measurement_record_sha256
        != qualification_measurement.measurement_record_sha256
        or release_evidence.acquisition_envelope_sha256
        != qualification_measurement.acquisition_envelope_sha256
        or release_evidence.cutoff_trace_set_sha256
        != qualification_measurement.cutoff_trace_set_sha256
        or release_evidence.fault_matrix_sha256
        != qualification_measurement.fault_matrix_sha256
        or release_evidence.calibration_manifest_sha256
        != qualification_measurement.calibration_manifest_sha256
        or release_evidence.charger_qualification_sha256
        != qualification_measurement.charger_qualification_sha256
        or release_evidence.cable_qualification_sha256
        != qualification_measurement.cable_qualification_sha256
        or release_evidence.thermal_soak_sha256
        != qualification_measurement.thermal_soak_sha256
        or release_evidence.factory_restore_sha256
        != qualification_measurement.factory_restore_sha256
        or release_evidence.evidence_manifest_sha256
        != qualification_measurement.evidence_manifest_sha256
        or release_manifest.execution.plan_profile != boundary.plan.profile
        or release_manifest.execution.plan_sha256 != boundary.plan.plan_sha256
        or release_manifest.approval.scope != K230_RELEASE_MANIFEST_V6_SCOPE
    ):
        raise Nano3FixtureEraseBoundaryError(
            "release manifest differs from the exact pre-erase boundary"
        )

    permit_reference = future_by_role["deployment-permit"]
    permit_key_id = "ed25519-sha256:" + permit_reference.public_key_sha256
    if (
        hashlib.sha256(permit_input.record_bytes).hexdigest()
        != permit_reference.record_sha256
        or permit.trust.admitted_erase_trust_profile_sha256
        != trust.trust_profile_sha256
        or permit.trust.safety_authority_key_id != permit_key_id
        or permit.release.release_manifest_sha256 != release_reference.record_sha256
        or permit.release.candidate_image_sha256 != candidate.sha256
        or permit.release.rollback_image_sha256 != rollback.sha256
        or permit.release.loader_sha256 != loader.sha256
        or permit.release.production_qualification_sha256
        != future_by_role["production-qualification"].record_sha256
        or permit.release.protected_coexistence_proof_sha256
        != future_by_role["protected-coexistence-proof"].record_sha256
        or permit.target.manufacturer != identity.manufacturer
        or permit.target.model != boundary.fingerprint.projection.model
        or permit.target.model_profile_revision != identity.target_profile
        or permit.target.hardware_revision != identity.hardware_revision
        or permit.target.unit_asset_id != identity.operator_asset_id
        or permit.target.manufacturer_evidence_sha256
        != identity.manufacturer_evidence_sha256
        or permit.target.nand_fingerprint_sha256
        != boundary.fingerprint.projection.fingerprint_sha256
        or permit.fixture.fixture_id != trust.fixture_id
        or permit.fixture.station_id != trust.station_id
        or permit.fixture.controller_id != trust.controller_id
        or permit.fixture.controller_firmware_sha256
        != trust.controller_firmware_sha256
        or permit.fixture.charger_asset_id != qualification.power_chain.charger_asset_id
        or permit.fixture.charger_identity_sha256
        != qualification.power_chain.charger_identity_sha256
        or permit.fixture.cable_asset_id != qualification.power_chain.cable_asset_id
        or permit.fixture.cable_identity_sha256
        != qualification.power_chain.cable_identity_sha256
        or permit.session.session_id != session.session_id
        or permit.session.campaign_id != session.campaign_id
        or permit.session.host_challenge != session.host_challenge
        or permit.session.operation_nonce != session.operation_nonce
        or permit.recovery_counter.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or permit.recovery_counter.counter_domain != boundary.counter.counter_domain
        or permit.recovery_counter.predecessor_counter
        != boundary.counter.predecessor_counter
        or permit.recovery_counter.required_current_counter
        != boundary.counter.current_counter
        or permit.validity.expires_at_utc
        != boundary.timing.claimed_permit_expires_at_utc
        or permit.approval.authorization_class
        != NANO3_DEPLOYMENT_PERMIT_V3_AUTHORIZATION_CLASS
    ):
        raise Nano3FixtureEraseBoundaryError(
            "deployment permit differs from the exact pre-erase boundary"
        )

    live_usb_reference = future_by_role["live-usb-custody"]
    live_usb_key_id = "ed25519-sha256:" + live_usb_reference.public_key_sha256
    qualification_reference = future_by_role["production-qualification"]
    qualification_safety_key_id = (
        "ed25519-sha256:" + qualification_reference.public_key_sha256
    )
    if (
        hashlib.sha256(qualification_input.record_bytes).hexdigest()
        != qualification_reference.record_sha256
        or qualification.trust.admitted_erase_trust_profile_sha256
        != trust.trust_profile_sha256
        or qualification.trust.safety_authority_key_id
        != qualification_safety_key_id
        or qualification.target.manufacturer != identity.manufacturer
        or qualification.target.model != boundary.fingerprint.projection.model
        or qualification.target.model_profile_revision != identity.target_profile
        or qualification.target.hardware_revision != identity.hardware_revision
        or qualification.power_chain.fixture_id != trust.fixture_id
        or qualification.power_chain.station_id != trust.station_id
        or qualification.power_chain.controller_id != trust.controller_id
        or qualification.power_chain.controller_firmware_sha256
        != trust.controller_firmware_sha256
        or qualification.approval.scope
        != NANO3_PRODUCTION_QUALIFICATION_V2_SCOPE
    ):
        raise Nano3FixtureEraseBoundaryError(
            "production qualification differs from the exact pre-erase boundary"
        )
    protected_proof_reference = future_by_role["protected-coexistence-proof"]
    protected_proof_key_id = (
        "ed25519-sha256:" + protected_proof_reference.public_key_sha256
    )
    protected_run = protected_proof.run_summary
    run_receipt_reference = future_by_role["fixture-run-receipt"]
    run_receipt_key_id = "ed25519-sha256:" + run_receipt_reference.public_key_sha256
    if (
        hashlib.sha256(run_receipt_input.record_bytes).hexdigest()
        != run_receipt_reference.record_sha256
        or run_receipt.trust.admitted_erase_trust_profile_sha256
        != trust.trust_profile_sha256
        or run_receipt.trust.run_receipt_authority_key_id != run_receipt_key_id
        or run_receipt.trust.run_receipt_authority_key_id
        != protected_proof.trust.run_receipt_authority_key_id
        or run_receipt_reference.public_key_sha256 != protected_run_key_sha
        or run_receipt.release.candidate_manifest_sha256
        != protected_proof.promotion.candidate_manifest_sha256
        or run_receipt.release.deployment_permit_sha256
        != protected_proof.promotion.deployment_permit_sha256
        or run_receipt.release.production_qualification_sha256
        != qualification_reference.record_sha256
        or run_receipt.release.candidate_image_sha256 != candidate.sha256
        or run_receipt.target != protected_proof.target
        or run_receipt.fixture != protected_proof.fixture
        or run_receipt.session.session_id != session.session_id
        or run_receipt.session.campaign_id != session.campaign_id
        or run_receipt.session.host_challenge != session.host_challenge
        or run_receipt.session.operation_nonce != session.operation_nonce
        or run_receipt.run_summary != protected_run
        or run_receipt.commit.counter_domain != protected_run.counter_domain
        or run_receipt.commit.predecessor_counter != protected_run.predecessor_counter
        or run_receipt.commit.receipt_counter != protected_run.receipt_counter
        or protected_proof.promotion.post_run_receipt_sha256
        != run_receipt_reference.record_sha256
        or release_manifest.promotion.promotion_receipt_sha256
        != run_receipt_reference.record_sha256
    ):
        raise Nano3FixtureEraseBoundaryError(
            "fixture-run receipt differs from the exact protected proof and boundary"
        )
    protected_evidence_reference = future_by_role["protected-coexistence-evidence"]
    protected_evidence_key_id = (
        "ed25519-sha256:" + protected_evidence_reference.public_key_sha256
    )
    protected_run_bytes = (
        canonical_nano3_protected_coexistence_run_summary_v2_bytes(protected_run)
    )
    evidence_manifest_sha256 = hashlib.sha256(
        canonical_nano3_protected_evidence_v2_manifest_bytes(
            protected_evidence.manifest
        )
    ).hexdigest()
    evidence_item_sha256 = tuple(
        item.sha256 for item in protected_evidence.manifest.items
    )
    run_evidence_sha256 = (
        protected_run.boot_identity_sha256,
        protected_run.mining_share_window_sha256,
        protected_run.payout_address_validation_sha256,
        protected_run.post_hash_ssh_management_sha256,
        protected_run.stock_btcminer_runtime_sha256,
        protected_run.thermal_fan_snapshot_sha256,
    )
    if (
        hashlib.sha256(protected_evidence_input.record_bytes).hexdigest()
        != protected_evidence_reference.record_sha256
        or protected_evidence.trust.admitted_erase_trust_profile_sha256
        != trust.trust_profile_sha256
        or protected_evidence.trust.evidence_authority_key_id
        != protected_evidence_key_id
        or protected_evidence.release != run_receipt.release
        or protected_evidence.target != protected_proof.target
        or protected_evidence.fixture != protected_proof.fixture
        or protected_evidence.session != run_receipt.session
        or protected_evidence.run_summary_sha256
        != hashlib.sha256(protected_run_bytes).hexdigest()
        or protected_evidence.manifest.bundle_id != protected_evidence.bundle_id
        or evidence_manifest_sha256 != protected_run.evidence_manifest_sha256
        or evidence_item_sha256 != run_evidence_sha256
    ):
        raise Nano3FixtureEraseBoundaryError(
            "protected evidence differs from the exact run receipt and proof"
        )
    if (
        hashlib.sha256(protected_proof_input.record_bytes).hexdigest()
        != protected_proof_reference.record_sha256
        or protected_proof.trust.admitted_erase_trust_profile_sha256
        != trust.trust_profile_sha256
        or protected_proof.trust.safety_authority_key_id
        != protected_proof_key_id
        or protected_proof.promotion.candidate_manifest_sha256
        != release_manifest.promotion.predecessor_manifest_sha256
        or protected_proof.promotion.deployment_permit_sha256
        != release_manifest.promotion.predecessor_permit_sha256
        or protected_proof.promotion.production_qualification_sha256
        != qualification_reference.record_sha256
        or protected_proof.promotion.candidate_image_sha256 != candidate.sha256
        or protected_proof.promotion.post_run_receipt_sha256
        != release_manifest.promotion.promotion_receipt_sha256
        or protected_proof.target.manufacturer != identity.manufacturer
        or protected_proof.target.model != boundary.fingerprint.projection.model
        or protected_proof.target.model_profile_revision != identity.target_profile
        or protected_proof.target.hardware_revision != identity.hardware_revision
        or protected_proof.target.unit_asset_id != identity.operator_asset_id
        or protected_proof.target.manufacturer_evidence_sha256
        != identity.manufacturer_evidence_sha256
        or protected_proof.target.nand_fingerprint_sha256
        != boundary.fingerprint.projection.fingerprint_sha256
        or protected_proof.fixture.fixture_id != trust.fixture_id
        or protected_proof.fixture.station_id != trust.station_id
        or protected_proof.fixture.controller_id != trust.controller_id
        or protected_proof.fixture.controller_firmware_sha256
        != trust.controller_firmware_sha256
        or protected_proof.fixture.charger_asset_id
        != qualification.power_chain.charger_asset_id
        or protected_proof.fixture.charger_identity_sha256
        != qualification.power_chain.charger_identity_sha256
        or protected_proof.fixture.cable_asset_id
        != qualification.power_chain.cable_asset_id
        or protected_proof.fixture.cable_identity_sha256
        != qualification.power_chain.cable_identity_sha256
        or protected_run.fan_rpm < qualification.operating_envelope.minimum_fan_rpm
        or protected_run.inlet_temperature_millic
        > qualification.operating_envelope.maximum_inlet_temperature_millic
        or protected_run.outlet_temperature_millic
        > qualification.operating_envelope.maximum_outlet_temperature_millic
        or protected_proof.approval.scope
        != NANO3_PROTECTED_COEXISTENCE_PROOF_V3_SCOPE
    ):
        raise Nano3FixtureEraseBoundaryError(
            "protected proof differs from the exact pre-erase boundary"
        )
    global_request_reference = future_by_role["global-consumption-request"]
    global_request_key_id = "ed25519-sha256:" + global_request_reference.public_key_sha256
    if (
        hashlib.sha256(global_request_input.record_bytes).hexdigest()
        != global_request_reference.record_sha256
        or global_request.requester_key_id != global_request_key_id
        or global_request.trust.profile_id != trust.profile_id
        or global_request.trust.revision != trust.revision
        or global_request.trust.profile_sha256 != trust.trust_profile_sha256
        or global_request.session.session_id != session.session_id
        or global_request.session.campaign_id != session.campaign_id
        or global_request.session.host_challenge != session.host_challenge
        or global_request.session.operation_nonce != session.operation_nonce
        or global_request.target.unit_asset_id != identity.operator_asset_id
        or global_request.target.manufacturer != identity.manufacturer
        or global_request.target.model != boundary.fingerprint.projection.model
        or global_request.target.hardware_revision != identity.hardware_revision
        or global_request.target.manufacturer_evidence_sha256
        != identity.manufacturer_evidence_sha256
        or global_request.target.nand_fingerprint_sha256
        != boundary.fingerprint.projection.fingerprint_sha256
        or global_request.bindings.release_manifest_sha256
        != future_by_role["release-manifest"].record_sha256
        or global_request.bindings.deployment_permit_sha256
        != future_by_role["deployment-permit"].record_sha256
        or global_request.bindings.production_qualification_sha256
        != future_by_role["production-qualification"].record_sha256
        or global_request.bindings.protected_coexistence_proof_sha256
        != future_by_role["protected-coexistence-proof"].record_sha256
        or global_request.bindings.candidate_image_sha256 != candidate.sha256
        or global_request.bindings.rollback_image_sha256 != rollback.sha256
        or global_request.bindings.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or global_request.bindings.first_usb_observation_sha256
        != boundary.evidence.first_usb_sha256
        or global_request.bindings.live_fingerprint_sha256
        != boundary.fingerprint.raw_record_sha256
        or global_request.bindings.fresh_safety_acquisition_sha256
        != boundary.safety.fresh_safety_acquisition_sha256
        or global_request.intent.operation
        != NANO3_GLOBAL_CONSUMPTION_REQUEST_V2_OPERATION
    ):
        raise Nano3FixtureEraseBoundaryError(
            "global-consumption request differs from the exact pre-erase boundary"
        )
    global_consumption_reference = future_by_role["global-consumption-receipt"]
    global_consumption_key_id = (
        "ed25519-sha256:" + global_consumption_reference.public_key_sha256
    )
    if (
        hashlib.sha256(global_consumption_input.record_bytes).hexdigest()
        != global_consumption_reference.record_sha256
        or global_consumption_receipt.trust.profile_id != trust.profile_id
        or global_consumption_receipt.trust.revision != trust.revision
        or global_consumption_receipt.trust.profile_sha256 != trust.trust_profile_sha256
        or global_consumption_receipt.authority.authority_key_id
        != global_consumption_key_id
        or global_consumption_receipt.request_id != global_request.request_id
        or global_consumption_receipt.request_sha256
        != global_request_reference.record_sha256
        or global_consumption_receipt.trust != global_request.trust
        or global_consumption_receipt.authority.authority_domain
        != global_request.authority.authority_domain
        or global_consumption_receipt.authority.authority_instance_id
        != global_request.authority.authority_instance_id
        or global_consumption_receipt.authority.authority_key_id
        != global_request.authority.authority_key_id
        or global_consumption_receipt.authority.ledger_epoch
        != global_request.authority.ledger_epoch
        or global_consumption_receipt.authority.predecessor_sequence
        != global_request.authority.expected_predecessor_sequence
        or global_consumption_receipt.authority.consumption_sequence
        != global_request.authority.requested_consumption_sequence
        or global_consumption_receipt.authority.predecessor_receipt_sha256
        != global_request.authority.predecessor_receipt_sha256
        or global_consumption_receipt.session != global_request.session
        or global_consumption_receipt.target != global_request.target
        or global_consumption_receipt.bindings != global_request.bindings
        or global_consumption_receipt.session.session_id != session.session_id
        or global_consumption_receipt.session.campaign_id != session.campaign_id
        or global_consumption_receipt.session.host_challenge != session.host_challenge
        or global_consumption_receipt.session.operation_nonce != session.operation_nonce
        or global_consumption_receipt.target.unit_asset_id != identity.operator_asset_id
        or global_consumption_receipt.target.manufacturer != identity.manufacturer
        or global_consumption_receipt.target.model != boundary.fingerprint.projection.model
        or global_consumption_receipt.target.hardware_revision != identity.hardware_revision
        or global_consumption_receipt.target.manufacturer_evidence_sha256
        != identity.manufacturer_evidence_sha256
        or global_consumption_receipt.target.nand_fingerprint_sha256
        != boundary.fingerprint.projection.fingerprint_sha256
        or global_consumption_receipt.bindings.release_manifest_sha256
        != future_by_role["release-manifest"].record_sha256
        or global_consumption_receipt.bindings.deployment_permit_sha256
        != future_by_role["deployment-permit"].record_sha256
        or global_consumption_receipt.bindings.production_qualification_sha256
        != future_by_role["production-qualification"].record_sha256
        or global_consumption_receipt.bindings.protected_coexistence_proof_sha256
        != future_by_role["protected-coexistence-proof"].record_sha256
        or global_consumption_receipt.bindings.candidate_image_sha256 != candidate.sha256
        or global_consumption_receipt.bindings.rollback_image_sha256 != rollback.sha256
        or global_consumption_receipt.bindings.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or global_consumption_receipt.bindings.first_usb_observation_sha256
        != boundary.evidence.first_usb_sha256
        or global_consumption_receipt.bindings.live_fingerprint_sha256
        != boundary.fingerprint.raw_record_sha256
        or global_consumption_receipt.bindings.fresh_safety_acquisition_sha256
        != boundary.safety.fresh_safety_acquisition_sha256
    ):
        raise Nano3FixtureEraseBoundaryError(
            "global-consumption receipt differs from the exact pre-erase boundary"
        )
    fresh_safety_reference = future_by_role["fresh-safety-acquisition"]
    fresh_safety_acquisition_key_id = (
        "ed25519-sha256:" + fresh_safety_reference.public_key_sha256
    )
    if (
        hashlib.sha256(fresh_safety_input.record_bytes).hexdigest()
        != fresh_safety_reference.record_sha256
        or fresh_safety_acquisition.trust.profile_id != trust.profile_id
        or fresh_safety_acquisition.trust.revision != trust.revision
        or fresh_safety_acquisition.trust.profile_sha256 != trust.trust_profile_sha256
        or fresh_safety_acquisition.fixture.fixture_id != trust.fixture_id
        or fresh_safety_acquisition.fixture.station_id != trust.station_id
        or fresh_safety_acquisition.fixture.controller_id != trust.controller_id
        or fresh_safety_acquisition.fixture.controller_firmware_sha256
        != trust.controller_firmware_sha256
        or fresh_safety_acquisition.fixture.acquisition_key_id
        != fresh_safety_acquisition_key_id
        or fresh_safety_acquisition.session.session_id != session.session_id
        or fresh_safety_acquisition.session.campaign_id != session.campaign_id
        or fresh_safety_acquisition.session.host_challenge != session.host_challenge
        or fresh_safety_acquisition.session.operation_nonce != session.operation_nonce
        or fresh_safety_acquisition.bindings.first_usb_observation_sha256
        != boundary.evidence.first_usb_sha256
        or fresh_safety_acquisition.bindings.live_fingerprint_sha256
        != boundary.fingerprint.raw_record_sha256
        or fresh_safety_acquisition.bindings.contact_readiness_sha256
        != boundary.safety.contact_readiness_sha256
        or fresh_safety_acquisition.bindings.cutoff_qualification_sha256
        != future_by_role["production-qualification"].record_sha256
        or fresh_safety_acquisition.bindings.threshold_acquisition_profile_sha256
        != boundary.safety.threshold_acquisition_profile_sha256
        or fresh_safety_acquisition.bindings.anti_swap_binding_sha256
        != boundary.safety.anti_swap_binding_sha256
        or fresh_safety_acquisition.bindings.topology_binding_sha256
        != boundary.usb.topology_binding_sha256
        or fresh_safety_acquisition.timing.acquired_at_utc
        != boundary.safety.fresh_safety_acquired_at_utc
        or fresh_safety_acquisition.timing.observed_at_utc
        != boundary.safety.fresh_safety_acquired_at_utc
    ):
        raise Nano3FixtureEraseBoundaryError(
            "fresh-safety acquisition differs from the exact pre-erase boundary"
        )
    if (
        hashlib.sha256(live_usb_input.record_bytes).hexdigest()
        != live_usb_reference.record_sha256
        or live_usb_receipt.trust.profile_id != trust.profile_id
        or live_usb_receipt.trust.revision != trust.revision
        or live_usb_receipt.trust.profile_sha256 != trust.trust_profile_sha256
        or live_usb_receipt.fixture.fixture_id != trust.fixture_id
        or live_usb_receipt.fixture.station_id != trust.station_id
        or live_usb_receipt.fixture.controller_id != trust.controller_id
        or live_usb_receipt.fixture.controller_firmware_sha256
        != trust.controller_firmware_sha256
        or live_usb_receipt.fixture.fixture_key_id != live_usb_key_id
        or live_usb_receipt.session.session_id != session.session_id
        or live_usb_receipt.session.campaign_id != session.campaign_id
        or live_usb_receipt.session.host_challenge != session.host_challenge
        or live_usb_receipt.session.operation_nonce != session.operation_nonce
        or live_usb_receipt.usb.vid != boundary.usb.vid
        or live_usb_receipt.usb.pid != boundary.usb.pid
        or live_usb_receipt.usb.bus != boundary.usb.bus
        or live_usb_receipt.usb.port_numbers != boundary.usb.port_numbers
        or live_usb_receipt.usb.physical_path_sha256
        != boundary.usb.topology_binding_sha256
        or live_usb_receipt.usb.loader_sha256 != boundary.usb.loader_sha256
        or live_usb_receipt.bindings.plan_profile != boundary.plan.profile
        or live_usb_receipt.bindings.write_set_sha256 != boundary.plan.plan_sha256
        or live_usb_receipt.bindings.candidate_image_sha256 != candidate.sha256
        or live_usb_receipt.bindings.rollback_image_sha256 != rollback.sha256
        or live_usb_receipt.bindings.recovery_set_binding_sha256
        != boundary.evidence.recovery_set_binding_sha256
        or live_usb_receipt.bindings.release_manifest_sha256
        != future_by_role["release-manifest"].record_sha256
        or live_usb_receipt.bindings.deployment_permit_sha256
        != future_by_role["deployment-permit"].record_sha256
        or live_usb_receipt.bindings.global_consumption_receipt_sha256
        != future_by_role["global-consumption-receipt"].record_sha256
        or live_usb_receipt.bindings.first_usb_observation_sha256
        != boundary.evidence.first_usb_sha256
        or live_usb_receipt.bindings.live_fingerprint_sha256
        != boundary.fingerprint.raw_record_sha256
        or live_usb_receipt.bindings.fresh_safety_acquisition_sha256
        != boundary.safety.fresh_safety_acquisition_sha256
        or live_usb_receipt.counter.counter_domain != boundary.counter.counter_domain
        or live_usb_receipt.counter.predecessor_counter
        != boundary.counter.predecessor_counter
        or live_usb_receipt.counter.custody_counter != boundary.counter.current_counter
        or live_usb_receipt.timing.issued_at_utc != boundary.timing.issued_at_utc
        or live_usb_receipt.timing.observed_at_utc != boundary.timing.observed_at_utc
        or live_usb_receipt.timing.expires_at_utc != boundary.timing.expires_at_utc
    ):
        raise Nano3FixtureEraseBoundaryError(
            "live-USB custody receipt differs from the exact pre-erase boundary"
        )

    if (
        boundary.usb.bus != first_usb.usb.bus
        or boundary.usb.port_numbers != first_usb.usb.port_numbers
        or boundary.usb.vid != first_usb.usb.vid
        or boundary.usb.pid != first_usb.usb.pid
        or boundary.usb.loader_sha256 != first_usb.usb.loader_sha256
        or boundary.usb.custody_session_id != session.session_id
        or boundary.usb.custody_session_id != contact.session.session_id
        or boundary.usb.custody_session_id != first_usb.session.session_id
        or boundary.usb.custody_controller_id != trust.controller_id
    ):
        raise Nano3FixtureEraseBoundaryError("continuous USB topology claim was spliced")
    if _to_first_usb_fingerprint(live_fingerprint) != first_usb.fingerprint:
        raise Nano3FixtureEraseBoundaryError("live fingerprint differs from first-USB projection")

    latest_safety = _latest_safety_acquisition(contact)
    if (
        boundary.safety.contact_observed_at_utc != contact.validity.observed_at_utc
        or boundary.safety.contact_latest_policy_acquisition_at_utc != latest_safety
        or boundary.safety.threshold_acquisition_profile_sha256
        != contact.safety.threshold_acquisition_profile_sha256
        or boundary.safety.anti_swap_binding_sha256 != contact.safety.anti_swap_binding_sha256
    ):
        raise Nano3FixtureEraseBoundaryError("fresh safety acquisition reference mismatch")

    checkpoint_auth = contact_inputs.expected_bindings.checkpoint_key_authorization
    if type(checkpoint_auth) is not Nano3FixtureContactRoleAuthorization:
        raise Nano3FixtureEraseBoundaryError("checkpoint authorization must be exact typed facts")
    predecessor_sha = hashlib.sha256(predecessor_checkpoint.record_bytes).hexdigest()
    current_sha = hashlib.sha256(current_checkpoint.record_bytes).hexdigest()
    for checkpoint, raw_sha in ((predecessor, predecessor_sha), (current, current_sha)):
        if (
            checkpoint.schema != NANO3_FIXTURE_CONTACT_CHECKPOINT_SCHEMA
            or checkpoint.session.session_id != session.session_id
            or checkpoint.session.campaign_id != session.campaign_id
            or checkpoint.session.host_challenge != session.host_challenge
            or checkpoint.fixture_asset_id != trust.fixture_id
            or checkpoint.controller_asset_id != trust.controller_id
            or checkpoint.fixture_key_id != contact.fixture.fixture_key_id
            or checkpoint.counter_domain != boundary.counter.counter_domain
            or checkpoint.signer.role != NANO3_FIXTURE_CONTACT_CHECKPOINT_ROLE
            or checkpoint.signer.purpose != NANO3_FIXTURE_CONTACT_CHECKPOINT_PURPOSE
            or checkpoint.signer.fixture_key_id != checkpoint_auth.key_id
            or checkpoint.outcome != "fixture-claimed-durable-log-committed"
            or raw_sha
            not in (
                boundary.counter.predecessor_checkpoint_sha256,
                boundary.counter.current_checkpoint_sha256,
            )
        ):
            raise Nano3FixtureEraseBoundaryError("boundary checkpoint structural join mismatch")
    if (
        boundary.counter.predecessor_checkpoint_id == boundary.counter.current_checkpoint_id
        or boundary.counter.predecessor_checkpoint_sha256
        == boundary.counter.current_checkpoint_sha256
        or predecessor.checkpoint_id == current.checkpoint_id
        or predecessor_sha == current_sha
        or boundary.counter.counter_domain != contact.counter.counter_domain
        or boundary.counter.counter_domain != first_usb.counter.counter_domain
        or first_usb.counter.predecessor_counter != contact.counter.current_counter
        or boundary.counter.predecessor_counter != first_usb.counter.observation_counter
        or predecessor.predecessor_counter != boundary.counter.predecessor_counter
        or current.predecessor_counter != boundary.counter.current_counter
        or boundary.counter.predecessor_checkpoint_id != predecessor.checkpoint_id
        or boundary.counter.predecessor_checkpoint_sha256 != predecessor_sha
        or boundary.counter.current_checkpoint_id != current.checkpoint_id
        or boundary.counter.current_checkpoint_sha256 != current_sha
    ):
        raise Nano3FixtureEraseBoundaryError("counter chain is not exact contact/USB/+1 sequence")

    if not (
        latest_safety
        <= contact.validity.observed_at_utc
        < first_usb.timing.issued_at_utc
        <= first_usb.timing.observed_at_utc
        <= boundary.fingerprint.observed_at_utc
        <= boundary.safety.fresh_safety_acquired_at_utc
        <= global_request.timing.issued_at_utc
        <= global_consumption_receipt.timing.issued_at_utc
        <= global_consumption_receipt.timing.observed_at_utc
        <= predecessor.committed_at_utc
        < current.committed_at_utc
        <= timing.issued_at_utc
        <= timing.observed_at_utc
        <= now
        < timing.expires_at_utc
    ):
        raise Nano3FixtureEraseBoundaryError("immediate pre-erase chronology is invalid")
    if global_consumption_receipt.timing.observed_at_utc >= global_request.timing.expires_at_utc:
        raise Nano3FixtureEraseBoundaryError(
            "global-consumption receipt does not consume a live request"
        )
    if not (
        protected_run.observation_ended_at_utc
        <= run_receipt.commit.committed_at_utc
        <= protected_proof.approval.issued_at_utc
        <= now
        < protected_proof.approval.expires_at_utc
    ):
        raise Nano3FixtureEraseBoundaryError(
            "fixture-run receipt and protected-proof chronology is invalid"
        )
    # All raw records, artifacts, joins, sizes, and schemas have now been
    # parsed and checked.  Curve admission and cryptographic work start only
    # here; this avoids attacker-selected expensive group operations before
    # all bounded byte/hash/chronology checks have failed closed.
    public_keys = (
        (observer_public_key, "boundary observer public key"),
        (contact_inputs.public_key, "contact public key"),
        (contact_inputs.predecessor_checkpoint_public_key, "contact checkpoint public key"),
        (contact_inputs.safety_evidence_public_key, "contact safety public key"),
        (first_usb_inputs.public_key, "first-USB public key"),
        (predecessor_checkpoint.public_key, "boundary predecessor public key"),
        (current_checkpoint.public_key, "boundary current public key"),
        (fresh_measurement_public_key, "fresh-safety measurement public key"),
        (
            qualification_measurement_public_key,
            "production-qualification measurement public key",
        ),
        (protected_run_public_key, "protected-proof run-receipt public key"),
        *(
            (value, "recovery public key")
            for value in contact_inputs.recovery_medium_evidence_public_keys
        ),
        *(
            (raw_input.public_key, f"opaque future {reference.role} public key")
            for raw_input, reference in zip(future_inputs, boundary.future_requirements)
        ),
    )
    for public_key, context in public_keys:
        _validate_ed25519_public_encoding(public_key, context)
    detached_signatures = (
        (signature, "boundary signature"),
        (contact_inputs.signature, "contact signature"),
        (
            contact_inputs.predecessor_checkpoint_signature,
            "contact predecessor checkpoint signature",
        ),
        (contact_inputs.safety_evidence_signature, "contact safety signature"),
        (first_usb_inputs.signature, "first-USB signature"),
        (predecessor_checkpoint.signature, "boundary predecessor signature"),
        (current_checkpoint.signature, "boundary current signature"),
        (
            bytes.fromhex(fresh_safety_acquisition.measurement_proof.signature_hex),
            "fresh-safety measurement signature",
        ),
        (
            bytes.fromhex(qualification.measurement_proof.signature_hex),
            "production-qualification measurement signature",
        ),
        (
            bytes.fromhex(protected_proof.run_proof.signature_hex),
            "protected-proof run-receipt signature",
        ),
        *(
            (value, "recovery evidence signature")
            for value in contact_inputs.recovery_medium_evidence_signatures
        ),
        *(
            (raw_input.signature, f"opaque future {reference.role} signature")
            for raw_input, reference in zip(future_inputs, boundary.future_requirements)
        ),
    )
    for detached_signature, context in detached_signatures:
        _validate_ed25519_signature_encoding(detached_signature, context)

    try:
        verify_nano3_fixture_contact_readiness(
            record_bytes=contact_inputs.record_bytes,
            signature=contact_inputs.signature,
            fixture_public_key=contact_inputs.public_key,
            expected_bindings=contact_inputs.expected_bindings,
            verification_time_utc=now,
            predecessor_checkpoint_bytes=contact_inputs.predecessor_checkpoint_bytes,
            predecessor_checkpoint_signature=contact_inputs.predecessor_checkpoint_signature,
            predecessor_checkpoint_public_key=contact_inputs.predecessor_checkpoint_public_key,
            safety_evidence_bytes=contact_inputs.safety_evidence_bytes,
            safety_evidence_signature=contact_inputs.safety_evidence_signature,
            safety_evidence_public_key=contact_inputs.safety_evidence_public_key,
            recovery_set_binding_bytes=contact_inputs.recovery_set_binding_bytes,
            recovery_medium_evidence_bytes=contact_inputs.recovery_medium_evidence_bytes,
            recovery_medium_evidence_signatures=(
                contact_inputs.recovery_medium_evidence_signatures
            ),
            recovery_medium_evidence_public_keys=(
                contact_inputs.recovery_medium_evidence_public_keys
            ),
        )
        verify_nano3_fixture_first_usb_observation(
            record_bytes=first_usb_inputs.record_bytes,
            signature=first_usb_inputs.signature,
            fixture_public_key=first_usb_inputs.public_key,
            expected_bindings=first_usb_inputs.expected_bindings,
            verification_time_utc=now,
        )
        verify_k230_release_manifest_v6(
            record_bytes=release_input.record_bytes,
            signature=release_input.signature,
            release_public_key=release_input.public_key,
            expected_bindings=release_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_deployment_permit_v3(
            record_bytes=permit_input.record_bytes,
            signature=permit_input.signature,
            safety_public_key=permit_input.public_key,
            expected_bindings=permit_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_production_qualification_v2(
            record_bytes=qualification_input.record_bytes,
            signature=qualification_input.signature,
            safety_public_key=qualification_input.public_key,
            expected_bindings=qualification_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_protected_evidence_v2(
            record_bytes=protected_evidence_input.record_bytes,
            signature=protected_evidence_input.signature,
            authority_public_key=protected_evidence_input.public_key,
            expected_bindings=protected_evidence_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_fixture_run_receipt_v2(
            record_bytes=run_receipt_input.record_bytes,
            signature=run_receipt_input.signature,
            authority_public_key=run_receipt_input.public_key,
            expected_bindings=run_receipt_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_protected_coexistence_proof_v3(
            record_bytes=protected_proof_input.record_bytes,
            signature=protected_proof_input.signature,
            safety_public_key=protected_proof_input.public_key,
            expected_bindings=protected_proof_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_fixture_fresh_safety_acquisition(
            record_bytes=fresh_safety_input.record_bytes,
            signature=fresh_safety_input.signature,
            acquisition_public_key=fresh_safety_input.public_key,
            expected_bindings=fresh_safety_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_global_consumption_request_v2(
            record_bytes=global_request_input.record_bytes,
            signature=global_request_input.signature,
            requester_public_key=global_request_input.public_key,
            expected_bindings=global_request_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_global_consumption_receipt_v2(
            record_bytes=global_consumption_input.record_bytes,
            signature=global_consumption_input.signature,
            authority_public_key=global_consumption_input.public_key,
            expected_bindings=global_consumption_input.expected_bindings,
            verification_time_utc=now,
        )
        verify_nano3_fixture_live_usb_custody(
            record_bytes=live_usb_input.record_bytes,
            signature=live_usb_input.signature,
            fixture_public_key=live_usb_input.public_key,
            expected_bindings=live_usb_input.expected_bindings,
            verification_time_utc=now,
        )
    except (
        Nano3FixtureContactReadinessError,
        Nano3FixtureFirstUsbError,
        K230ReleaseManifestV6Error,
        Nano3DeploymentPermitV3Error,
        Nano3ProductionQualificationV2Error,
        Nano3ProtectedEvidenceV2Error,
        Nano3FixtureRunReceiptV2Error,
        Nano3ProtectedCoexistenceProofV3Error,
        Nano3FixtureFreshSafetyError,
        Nano3GlobalConsumptionRequestV2Error,
        Nano3GlobalConsumptionV2Error,
        Nano3FixtureLiveUsbCustodyError,
    ) as exc:
        raise _translate(exc, "nested signed evidence") from exc

    _verify_signature(
        predecessor_checkpoint.record_bytes,
        predecessor_checkpoint.signature,
        predecessor_checkpoint.public_key,
        checkpoint_auth.key_id,
        checkpoint_auth.public_key_sha256,
        "boundary predecessor checkpoint",
    )
    _verify_signature(
        current_checkpoint.record_bytes,
        current_checkpoint.signature,
        current_checkpoint.public_key,
        checkpoint_auth.key_id,
        checkpoint_auth.public_key_sha256,
        "boundary current checkpoint",
    )
    _verify_signature(
        record_bytes,
        signature,
        observer_public_key,
        trust.observer.key_id,
        trust.observer.public_key_sha256,
        "boundary observer",
    )
    return Nano3FixtureEraseBoundaryVerification(
        boundary=boundary,
        boundary_sha256=hashlib.sha256(record_bytes).hexdigest(),
        observer_public_key_sha256=hashlib.sha256(observer_public_key).hexdigest(),
        verification_time_utc=now,
        release_v6_verified=True,
        deployment_permit_v3_verified=True,
        production_qualification_v2_verified=True,
        protected_evidence_v2_verified=True,
        fixture_run_receipt_v2_verified=True,
        protected_proof_v3_verified=True,
        global_consumption_request_v2_verified=True,
        live_usb_custody_verified=True,
        fresh_safety_signature_verified=True,
        global_consumption_v2_verified=True,
    )


__all__ = [
    name
    for name in tuple(globals())
    if name.startswith("NANO3_")
    or name.startswith("Nano3")
    or name.startswith("canonical_nano3_")
    or name.startswith("compute_nano3_")
    or name.startswith("parse_nano3_")
    or name.startswith("build_nano3_")
    or name.startswith("verify_nano3_")
]
