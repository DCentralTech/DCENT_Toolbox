# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure verification for Nano 3 recovery capsules and medium receipts.

The records in this module describe recovery material and signed observations
about an independently durable medium.  Verification is deliberately inert:
it performs no file, block-device, USB, or network I/O and never authorizes
device contact or mutation.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


NANO3_RECOVERY_CAPSULE_SCHEMA = "dcent.nano3.recovery-capsule.v1"
NANO3_RECOVERY_MEDIUM_RECEIPT_SCHEMA = "dcent.nano3.recovery-medium-receipt.v1"
NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS = "external-removable-fixture-latched-v1"
NANO3_RECOVERY_MEDIUM_IDENTITY_METHOD = "recovery-medium-manufacturer-model-serial-sha256-v1"
NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD = "canaan-avalon-nano3-manufacturer-evidence-sha256-v1"
NANO3_RECOVERY_CAPSULE_MAX_BYTES = 32 * 1024
NANO3_RECOVERY_MEDIUM_RECEIPT_MAX_BYTES = 16 * 1024
NANO3_RECOVERY_MEDIUM_RECEIPT_MAX_TTL_SECONDS = 300
NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES = 128 * 1024 * 1024
NANO3_RECOVERY_SIGNATURE_BYTES = 64
NANO3_RECOVERY_PUBLIC_KEY_BYTES = 32

_PLACEHOLDER_MARKERS = frozenset(
    {"placeholder", "changeme", "todo", "tbd", "unknown", "unset", "none", "null"}
)


class Nano3RecoveryMediumError(RuntimeError):
    """A recovery capsule or medium receipt failed closed."""


@dataclass(frozen=True)
class Nano3RecoveryRelease:
    manifest_sha256: str
    image_sha256: str
    qualification_record_sha256: str
    release_generation: int


@dataclass(frozen=True)
class Nano3RecoveryTarget:
    manufacturer: str
    manufacturer_identity_method: str
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_identity_evidence_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryArtifact:
    filename: str
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class Nano3RecoveryArtifacts:
    rollback: Nano3RecoveryArtifact
    loader: Nano3RecoveryArtifact
    recovery_tool: Nano3RecoveryArtifact
    instructions: Nano3RecoveryArtifact


@dataclass(frozen=True)
class Nano3RecoveryPolicy:
    independence_class: str
    minimum_verified_copies: int
    medium_image_size_bytes: int
    medium_image_sha256: str
    manual_brom_recovery_required: bool
    automatic_rollback_proven: bool


@dataclass(frozen=True)
class Nano3RecoveryCapsule:
    schema: str
    capsule_id: str
    release: Nano3RecoveryRelease
    target: Nano3RecoveryTarget
    artifacts: Nano3RecoveryArtifacts
    recovery_policy: Nano3RecoveryPolicy


@dataclass(frozen=True)
class Nano3RecoveryMediumIdentity:
    asset_id: str
    manufacturer: str
    model: str
    hardware_identity_method: str
    hardware_identity_digest: str
    independence_class: str


@dataclass(frozen=True)
class Nano3RecoveryFixtureIdentity:
    asset_id: str
    authority_key_id: str
    counter_domain: str


@dataclass(frozen=True)
class Nano3RecoverySession:
    session_id: str
    host_challenge: str


@dataclass(frozen=True)
class Nano3RecoveryValidity:
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3RecoveryMediumVerificationFacts:
    verified_at_utc: int
    fixture_counter: int
    full_write_completed: bool
    flush_completed: bool
    full_readback_completed: bool
    bytes_read_back: int
    readback_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryDurableCommits:
    independent_from_flash_host: bool
    receipt_committed_to_medium: bool
    fixture_secure_log_committed: bool
    medium_presence_latched: bool


@dataclass(frozen=True)
class Nano3RecoveryApproval:
    algorithm: str
    fixture_key_id: str
    detached: bool


@dataclass(frozen=True)
class Nano3RecoveryMediumReceipt:
    schema: str
    receipt_id: str
    capsule_sha256: str
    medium: Nano3RecoveryMediumIdentity
    fixture: Nano3RecoveryFixtureIdentity
    session: Nano3RecoverySession
    validity: Nano3RecoveryValidity
    verification: Nano3RecoveryMediumVerificationFacts
    durable_commits: Nano3RecoveryDurableCommits
    approval: Nano3RecoveryApproval


@dataclass(frozen=True)
class Nano3RecoveryCapsuleExpectedBindings:
    capsule_sha256: str
    manifest_sha256: str
    image_sha256: str
    qualification_record_sha256: str
    release_generation: int
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str
    manufacturer_identity_evidence_sha256: str
    rollback_sha256: str
    rollback_size_bytes: int
    loader_sha256: str
    loader_size_bytes: int
    recovery_tool_sha256: str
    recovery_tool_size_bytes: int
    instructions_sha256: str
    instructions_size_bytes: int
    medium_image_size_bytes: int
    medium_image_sha256: str


@dataclass(frozen=True)
class Nano3RecoveryMediumReceiptExpectedBindings:
    medium_asset_id: str
    medium_manufacturer: str
    medium_model: str
    medium_hardware_identity_digest: str
    session_id: str


@dataclass(frozen=True)
class Nano3RecoveryCapsuleVerification:
    capsule: Nano3RecoveryCapsule
    capsule_sha256: str
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    physical_target_identity_proven: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


@dataclass(frozen=True)
class Nano3RecoveryMediumReceiptVerification:
    receipt: Nano3RecoveryMediumReceipt
    receipt_sha256: str
    fixture_public_key_sha256: str
    trusted_time_proven: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    physical_medium_identity_proven: bool = field(default=False, init=False)
    physical_durability_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


@dataclass(frozen=True)
class Nano3RecoveryMediumSetVerification:
    capsule: Nano3RecoveryCapsuleVerification
    receipts: Tuple[Nano3RecoveryMediumReceiptVerification, ...]
    distinct_verified_copies: int
    minimum_verified_copies: int
    physical_media_distinctness_proven: bool = field(default=False, init=False)
    physical_durability_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)
    device_contact: str = field(default="none", init=False)


def _canonical_bytes(value: Mapping[str, object], label: str) -> bytes:
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3RecoveryMediumError(f"{label} cannot be serialized canonically: {exc}") from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_recovery_capsule_bytes(
    capsule: Mapping[str, object],
) -> bytes:
    return _canonical_bytes(capsule, "recovery capsule")


def canonical_nano3_recovery_medium_receipt_bytes(
    receipt: Mapping[str, object],
) -> bytes:
    return _canonical_bytes(receipt, "recovery medium receipt")


def _duplicate_rejector(label: str):
    def reject(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
        result: Dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise Nano3RecoveryMediumError(f"{label} repeats JSON key {key!r}")
            result[key] = value
        return result

    return reject


def _reject_non_integer(value: str) -> object:
    raise Nano3RecoveryMediumError(f"recovery record contains non-integer number {value!r}")


def _load_record(record_bytes: bytes, *, maximum: int, label: str) -> Dict[str, object]:
    if not isinstance(record_bytes, bytes):
        raise Nano3RecoveryMediumError(f"{label} must be supplied as bytes")
    if not 0 < len(record_bytes) <= maximum:
        raise Nano3RecoveryMediumError(f"{label} size is outside the admitted bound")
    try:
        decoded = record_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3RecoveryMediumError(f"{label} must be ASCII") from exc
    try:
        value = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejector(label),
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3RecoveryMediumError:
        raise
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3RecoveryMediumError(f"cannot parse {label}: {exc}") from exc
    root = _require_object(value, label)
    if _canonical_bytes(root, label) != record_bytes:
        raise Nano3RecoveryMediumError(f"{label} is not canonical deterministic ASCII JSON")
    return root


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3RecoveryMediumError(f"{context} must be an object")
    return value


def _require_exact_keys(value: Mapping[str, object], expected: Iterable[str], context: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3RecoveryMediumError(
            f"{context} keys mismatch: missing={sorted(expected_set - actual)}, "
            f"unknown={sorted(actual - expected_set)}"
        )


def _require_text(value: object, context: str, *, maximum: int = 256) -> str:
    if not isinstance(value, str):
        raise Nano3RecoveryMediumError(f"{context} must be text")
    normalized = value.lower().strip("-_ .")
    invalid_placeholder = normalized in _PLACEHOLDER_MARKERS or any(
        marker in value.lower() for marker in ("<placeholder>", "{placeholder}")
    )
    if (
        not value
        or len(value) > maximum
        or value != value.strip()
        or any(ord(character) < 0x21 or ord(character) > 0x7E for character in value)
        or invalid_placeholder
    ):
        raise Nano3RecoveryMediumError(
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
        suffix = " nonzero" if nonzero else ""
        raise Nano3RecoveryMediumError(f"{context} must be{suffix} lowercase SHA-256 hex")
    return value


def _require_integer(
    value: object, context: str, *, minimum: int = 1, maximum: int = (1 << 63) - 1
) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum or value > maximum:
        raise Nano3RecoveryMediumError(f"{context} must be an integer in {minimum}..{maximum}")
    return value


def _require_true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3RecoveryMediumError(f"{context} must be exactly true")
    return True


def _require_false(value: object, context: str) -> bool:
    if value is not False:
        raise Nano3RecoveryMediumError(f"{context} must be exactly false")
    return False


def _require_key_id(value: object, context: str) -> str:
    key_id = _require_text(value, context, maximum=80)
    prefix = "ed25519-sha256:"
    if not key_id.startswith(prefix):
        raise Nano3RecoveryMediumError(f"{context} must be an Ed25519 SHA-256 key ID")
    _require_sha256(key_id[len(prefix) :], context)
    return key_id


def _require_uuid(value: object, context: str) -> str:
    text = _require_text(value, context, maximum=36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3RecoveryMediumError(f"{context} must be a canonical UUID") from exc
    if parsed.int == 0 or str(parsed) != text:
        raise Nano3RecoveryMediumError(f"{context} must be a nonzero lowercase canonical UUID")
    return text


def _parse_artifact(value: object, context: str) -> Nano3RecoveryArtifact:
    item = _require_object(value, context)
    _require_exact_keys(item, ("filename", "sha256", "size_bytes"), context)
    filename = _require_text(item["filename"], f"{context}.filename")
    if "/" in filename or "\\" in filename or filename in {".", ".."}:
        raise Nano3RecoveryMediumError(f"{context}.filename must be a basename")
    return Nano3RecoveryArtifact(
        filename=filename,
        sha256=_require_sha256(item["sha256"], f"{context}.sha256"),
        size_bytes=_require_integer(item["size_bytes"], f"{context}.size_bytes"),
    )


def parse_nano3_recovery_capsule(record_bytes: bytes) -> Nano3RecoveryCapsule:
    root = _load_record(
        record_bytes,
        maximum=NANO3_RECOVERY_CAPSULE_MAX_BYTES,
        label="recovery capsule",
    )
    _require_exact_keys(
        root,
        ("schema", "capsule_id", "release", "target", "artifacts", "recovery_policy"),
        "recovery capsule",
    )
    if root["schema"] != NANO3_RECOVERY_CAPSULE_SCHEMA:
        raise Nano3RecoveryMediumError(f"unsupported recovery capsule schema {root['schema']!r}")

    release = _require_object(root["release"], "recovery capsule.release")
    _require_exact_keys(
        release,
        (
            "manifest_sha256",
            "image_sha256",
            "qualification_record_sha256",
            "release_generation",
        ),
        "recovery capsule.release",
    )
    target = _require_object(root["target"], "recovery capsule.target")
    _require_exact_keys(
        target,
        (
            "manufacturer",
            "manufacturer_identity_method",
            "model",
            "model_profile_revision",
            "hardware_revision",
            "unit_asset_id",
            "manufacturer_identity_evidence_sha256",
        ),
        "recovery capsule.target",
    )
    manufacturer = _require_text(target["manufacturer"], "recovery capsule.target.manufacturer")
    if manufacturer != "canaan":
        raise Nano3RecoveryMediumError("recovery capsule target.manufacturer must be 'canaan'")
    manufacturer_identity_method = _require_text(
        target["manufacturer_identity_method"],
        "recovery capsule.target.manufacturer_identity_method",
    )
    if manufacturer_identity_method != NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD:
        raise Nano3RecoveryMediumError(
            "recovery capsule target manufacturer identity method is unsupported"
        )
    model = _require_text(target["model"], "recovery capsule.target.model")
    if model != "nano3":
        raise Nano3RecoveryMediumError("recovery capsule target.model must be 'nano3'")
    artifacts = _require_object(root["artifacts"], "recovery capsule.artifacts")
    _require_exact_keys(
        artifacts,
        ("rollback", "loader", "recovery_tool", "instructions"),
        "recovery capsule.artifacts",
    )
    policy = _require_object(root["recovery_policy"], "recovery capsule.recovery_policy")
    _require_exact_keys(
        policy,
        (
            "independence_class",
            "minimum_verified_copies",
            "medium_image_size_bytes",
            "medium_image_sha256",
            "manual_brom_recovery_required",
            "automatic_rollback_proven",
        ),
        "recovery capsule.recovery_policy",
    )
    independence_class = _require_text(
        policy["independence_class"],
        "recovery capsule.recovery_policy.independence_class",
    )
    if independence_class != NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS:
        raise Nano3RecoveryMediumError("recovery capsule has an unsupported independence class")
    parsed_artifacts = Nano3RecoveryArtifacts(
        rollback=_parse_artifact(artifacts["rollback"], "recovery capsule.artifacts.rollback"),
        loader=_parse_artifact(artifacts["loader"], "recovery capsule.artifacts.loader"),
        recovery_tool=_parse_artifact(
            artifacts["recovery_tool"],
            "recovery capsule.artifacts.recovery_tool",
        ),
        instructions=_parse_artifact(
            artifacts["instructions"],
            "recovery capsule.artifacts.instructions",
        ),
    )
    artifact_names = tuple(
        artifact.filename
        for artifact in (
            parsed_artifacts.rollback,
            parsed_artifacts.loader,
            parsed_artifacts.recovery_tool,
            parsed_artifacts.instructions,
        )
    )
    if len(set(artifact_names)) != len(artifact_names):
        raise Nano3RecoveryMediumError("recovery capsule artifact basenames must be unique")
    medium_image_size_bytes = _require_integer(
        policy["medium_image_size_bytes"],
        "recovery capsule.recovery_policy.medium_image_size_bytes",
    )
    minimum_payload_size = sum(
        artifact.size_bytes
        for artifact in (
            parsed_artifacts.rollback,
            parsed_artifacts.loader,
            parsed_artifacts.recovery_tool,
            parsed_artifacts.instructions,
        )
    )
    if medium_image_size_bytes < minimum_payload_size:
        raise Nano3RecoveryMediumError(
            "recovery capsule medium image cannot be smaller than its declared artifacts"
        )
    return Nano3RecoveryCapsule(
        schema=NANO3_RECOVERY_CAPSULE_SCHEMA,
        capsule_id=_require_text(root["capsule_id"], "recovery capsule.capsule_id"),
        release=Nano3RecoveryRelease(
            manifest_sha256=_require_sha256(
                release["manifest_sha256"], "recovery capsule.release.manifest_sha256"
            ),
            image_sha256=_require_sha256(
                release["image_sha256"], "recovery capsule.release.image_sha256"
            ),
            qualification_record_sha256=_require_sha256(
                release["qualification_record_sha256"],
                "recovery capsule.release.qualification_record_sha256",
            ),
            release_generation=_require_integer(
                release["release_generation"],
                "recovery capsule.release.release_generation",
            ),
        ),
        target=Nano3RecoveryTarget(
            manufacturer=manufacturer,
            manufacturer_identity_method=manufacturer_identity_method,
            model=model,
            model_profile_revision=_require_text(
                target["model_profile_revision"],
                "recovery capsule.target.model_profile_revision",
            ),
            hardware_revision=_require_text(
                target["hardware_revision"],
                "recovery capsule.target.hardware_revision",
            ),
            unit_asset_id=_require_text(
                target["unit_asset_id"], "recovery capsule.target.unit_asset_id"
            ),
            manufacturer_identity_evidence_sha256=_require_sha256(
                target["manufacturer_identity_evidence_sha256"],
                "recovery capsule.target.manufacturer_identity_evidence_sha256",
            ),
        ),
        artifacts=parsed_artifacts,
        recovery_policy=Nano3RecoveryPolicy(
            independence_class=independence_class,
            minimum_verified_copies=_require_integer(
                policy["minimum_verified_copies"],
                "recovery capsule.recovery_policy.minimum_verified_copies",
                minimum=2,
                maximum=8,
            ),
            medium_image_size_bytes=medium_image_size_bytes,
            medium_image_sha256=_require_sha256(
                policy["medium_image_sha256"],
                "recovery capsule.recovery_policy.medium_image_sha256",
            ),
            manual_brom_recovery_required=_require_true(
                policy["manual_brom_recovery_required"],
                "recovery capsule.recovery_policy.manual_brom_recovery_required",
            ),
            automatic_rollback_proven=_require_false(
                policy["automatic_rollback_proven"],
                "recovery capsule.recovery_policy.automatic_rollback_proven",
            ),
        ),
    )


def verify_nano3_recovery_capsule(
    *,
    record_bytes: bytes,
    expected_capsule_sha256: str,
    expected_manifest_sha256: str,
    expected_image_sha256: str,
    expected_qualification_record_sha256: str,
    expected_release_generation: int,
    expected_model_profile_revision: str,
    expected_hardware_revision: str,
    expected_unit_asset_id: str,
    expected_manufacturer_identity_evidence_sha256: str,
    expected_rollback_sha256: str,
    expected_rollback_size_bytes: int,
    expected_loader_sha256: str,
    expected_loader_size_bytes: int,
    expected_recovery_tool_sha256: str,
    expected_recovery_tool_size_bytes: int,
    expected_instructions_sha256: str,
    expected_instructions_size_bytes: int,
    expected_medium_image_size_bytes: int,
    expected_medium_image_sha256: str,
) -> Nano3RecoveryCapsuleVerification:
    if not isinstance(record_bytes, bytes) or not (
        0 < len(record_bytes) <= NANO3_RECOVERY_CAPSULE_MAX_BYTES
    ):
        raise Nano3RecoveryMediumError("recovery capsule must be bounded raw bytes")
    capsule_sha256 = hashlib.sha256(record_bytes).hexdigest()
    if capsule_sha256 != _require_sha256(expected_capsule_sha256, "expected_capsule_sha256"):
        raise Nano3RecoveryMediumError("recovery capsule digest mismatch")
    capsule = parse_nano3_recovery_capsule(record_bytes)
    expected_release = Nano3RecoveryRelease(
        manifest_sha256=_require_sha256(expected_manifest_sha256, "expected_manifest_sha256"),
        image_sha256=_require_sha256(expected_image_sha256, "expected_image_sha256"),
        qualification_record_sha256=_require_sha256(
            expected_qualification_record_sha256,
            "expected_qualification_record_sha256",
        ),
        release_generation=_require_integer(
            expected_release_generation, "expected_release_generation"
        ),
    )
    if capsule.release != expected_release:
        raise Nano3RecoveryMediumError("recovery capsule release identity mismatch")
    if (
        capsule.target.model_profile_revision
        != _require_text(expected_model_profile_revision, "expected_model_profile_revision")
        or capsule.target.hardware_revision
        != _require_text(expected_hardware_revision, "expected_hardware_revision")
        or capsule.target.unit_asset_id
        != _require_text(expected_unit_asset_id, "expected_unit_asset_id")
        or capsule.target.manufacturer_identity_evidence_sha256
        != _require_sha256(
            expected_manufacturer_identity_evidence_sha256,
            "expected_manufacturer_identity_evidence_sha256",
        )
    ):
        raise Nano3RecoveryMediumError("recovery capsule exact target identity mismatch")
    expected_artifact_facts = (
        (
            capsule.artifacts.rollback,
            _require_sha256(expected_rollback_sha256, "expected_rollback_sha256"),
            _require_integer(expected_rollback_size_bytes, "expected_rollback_size_bytes"),
        ),
        (
            capsule.artifacts.loader,
            _require_sha256(expected_loader_sha256, "expected_loader_sha256"),
            _require_integer(expected_loader_size_bytes, "expected_loader_size_bytes"),
        ),
        (
            capsule.artifacts.recovery_tool,
            _require_sha256(expected_recovery_tool_sha256, "expected_recovery_tool_sha256"),
            _require_integer(
                expected_recovery_tool_size_bytes,
                "expected_recovery_tool_size_bytes",
            ),
        ),
        (
            capsule.artifacts.instructions,
            _require_sha256(expected_instructions_sha256, "expected_instructions_sha256"),
            _require_integer(
                expected_instructions_size_bytes,
                "expected_instructions_size_bytes",
            ),
        ),
    )
    if any(
        artifact.sha256 != expected_sha256 or artifact.size_bytes != expected_size_bytes
        for artifact, expected_sha256, expected_size_bytes in expected_artifact_facts
    ):
        raise Nano3RecoveryMediumError("recovery capsule exact artifact hash/size binding mismatch")
    if capsule.recovery_policy.medium_image_size_bytes != _require_integer(
        expected_medium_image_size_bytes,
        "expected_medium_image_size_bytes",
    ) or capsule.recovery_policy.medium_image_sha256 != _require_sha256(
        expected_medium_image_sha256,
        "expected_medium_image_sha256",
    ):
        raise Nano3RecoveryMediumError(
            "recovery capsule exact canonical medium image binding mismatch"
        )
    return Nano3RecoveryCapsuleVerification(
        capsule=capsule,
        capsule_sha256=capsule_sha256,
    )


def parse_nano3_recovery_medium_receipt(
    record_bytes: bytes,
) -> Nano3RecoveryMediumReceipt:
    root = _load_record(
        record_bytes,
        maximum=NANO3_RECOVERY_MEDIUM_RECEIPT_MAX_BYTES,
        label="recovery medium receipt",
    )
    _require_exact_keys(
        root,
        (
            "schema",
            "receipt_id",
            "capsule_sha256",
            "medium",
            "fixture",
            "session",
            "validity",
            "verification",
            "durable_commits",
            "approval",
        ),
        "recovery medium receipt",
    )
    if root["schema"] != NANO3_RECOVERY_MEDIUM_RECEIPT_SCHEMA:
        raise Nano3RecoveryMediumError(
            f"unsupported recovery medium receipt schema {root['schema']!r}"
        )
    medium = _require_object(root["medium"], "recovery medium receipt.medium")
    _require_exact_keys(
        medium,
        (
            "asset_id",
            "manufacturer",
            "model",
            "hardware_identity_method",
            "hardware_identity_digest",
            "independence_class",
        ),
        "recovery medium receipt.medium",
    )
    hardware_identity_method = _require_text(
        medium["hardware_identity_method"],
        "recovery medium receipt.medium.hardware_identity_method",
    )
    if hardware_identity_method != NANO3_RECOVERY_MEDIUM_IDENTITY_METHOD:
        raise Nano3RecoveryMediumError(
            "recovery medium receipt hardware identity method is unsupported"
        )
    independence_class = _require_text(
        medium["independence_class"],
        "recovery medium receipt.medium.independence_class",
    )
    if independence_class != NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS:
        raise Nano3RecoveryMediumError(
            "recovery medium receipt has an unsupported independence class"
        )
    fixture = _require_object(root["fixture"], "recovery medium receipt.fixture")
    _require_exact_keys(
        fixture,
        ("asset_id", "authority_key_id", "counter_domain"),
        "recovery medium receipt.fixture",
    )
    session = _require_object(root["session"], "recovery medium receipt.session")
    _require_exact_keys(
        session,
        ("session_id", "host_challenge"),
        "recovery medium receipt.session",
    )
    validity = _require_object(root["validity"], "recovery medium receipt.validity")
    _require_exact_keys(
        validity,
        ("issued_at_utc", "expires_at_utc"),
        "recovery medium receipt.validity",
    )
    issued_at = _require_integer(
        validity["issued_at_utc"],
        "recovery medium receipt.validity.issued_at_utc",
    )
    expires_at = _require_integer(
        validity["expires_at_utc"],
        "recovery medium receipt.validity.expires_at_utc",
    )
    ttl = expires_at - issued_at
    if ttl <= 0 or ttl > NANO3_RECOVERY_MEDIUM_RECEIPT_MAX_TTL_SECONDS:
        raise Nano3RecoveryMediumError(
            "recovery medium receipt validity TTL must be in 1..300 seconds"
        )
    verification = _require_object(root["verification"], "recovery medium receipt.verification")
    _require_exact_keys(
        verification,
        (
            "verified_at_utc",
            "fixture_counter",
            "full_write_completed",
            "flush_completed",
            "full_readback_completed",
            "bytes_read_back",
            "readback_sha256",
        ),
        "recovery medium receipt.verification",
    )
    commits = _require_object(root["durable_commits"], "recovery medium receipt.durable_commits")
    _require_exact_keys(
        commits,
        (
            "independent_from_flash_host",
            "receipt_committed_to_medium",
            "fixture_secure_log_committed",
            "medium_presence_latched",
        ),
        "recovery medium receipt.durable_commits",
    )
    approval = _require_object(root["approval"], "recovery medium receipt.approval")
    _require_exact_keys(
        approval,
        ("algorithm", "fixture_key_id", "detached"),
        "recovery medium receipt.approval",
    )
    algorithm = _require_text(approval["algorithm"], "recovery medium receipt.approval.algorithm")
    if algorithm != "ed25519":
        raise Nano3RecoveryMediumError("recovery medium receipt approval algorithm must be ed25519")
    fixture_key_id = _require_key_id(
        approval["fixture_key_id"],
        "recovery medium receipt.approval.fixture_key_id",
    )
    authority_key_id = _require_key_id(
        fixture["authority_key_id"],
        "recovery medium receipt.fixture.authority_key_id",
    )
    if fixture_key_id != authority_key_id:
        raise Nano3RecoveryMediumError("recovery medium receipt fixture key identities disagree")
    bytes_read_back = _require_integer(
        verification["bytes_read_back"],
        "recovery medium receipt.verification.bytes_read_back",
    )
    verified_at = _require_integer(
        verification["verified_at_utc"],
        "recovery medium receipt.verification.verified_at_utc",
    )
    if not issued_at <= verified_at < expires_at:
        raise Nano3RecoveryMediumError(
            "recovery medium verification time is outside receipt validity"
        )
    return Nano3RecoveryMediumReceipt(
        schema=NANO3_RECOVERY_MEDIUM_RECEIPT_SCHEMA,
        receipt_id=_require_uuid(root["receipt_id"], "recovery medium receipt.receipt_id"),
        capsule_sha256=_require_sha256(
            root["capsule_sha256"], "recovery medium receipt.capsule_sha256"
        ),
        medium=Nano3RecoveryMediumIdentity(
            asset_id=_require_text(medium["asset_id"], "recovery medium receipt.medium.asset_id"),
            manufacturer=_require_text(
                medium["manufacturer"],
                "recovery medium receipt.medium.manufacturer",
            ),
            model=_require_text(medium["model"], "recovery medium receipt.medium.model"),
            hardware_identity_method=hardware_identity_method,
            hardware_identity_digest=_require_sha256(
                medium["hardware_identity_digest"],
                "recovery medium receipt.medium.hardware_identity_digest",
            ),
            independence_class=independence_class,
        ),
        fixture=Nano3RecoveryFixtureIdentity(
            asset_id=_require_text(fixture["asset_id"], "recovery medium receipt.fixture.asset_id"),
            authority_key_id=authority_key_id,
            counter_domain=_require_text(
                fixture["counter_domain"],
                "recovery medium receipt.fixture.counter_domain",
            ),
        ),
        session=Nano3RecoverySession(
            session_id=_require_uuid(
                session["session_id"], "recovery medium receipt.session.session_id"
            ),
            host_challenge=_require_sha256(
                session["host_challenge"],
                "recovery medium receipt.session.host_challenge",
            ),
        ),
        validity=Nano3RecoveryValidity(
            issued_at_utc=issued_at,
            expires_at_utc=expires_at,
        ),
        verification=Nano3RecoveryMediumVerificationFacts(
            verified_at_utc=verified_at,
            fixture_counter=_require_integer(
                verification["fixture_counter"],
                "recovery medium receipt.verification.fixture_counter",
            ),
            full_write_completed=_require_true(
                verification["full_write_completed"],
                "recovery medium receipt.verification.full_write_completed",
            ),
            flush_completed=_require_true(
                verification["flush_completed"],
                "recovery medium receipt.verification.flush_completed",
            ),
            full_readback_completed=_require_true(
                verification["full_readback_completed"],
                "recovery medium receipt.verification.full_readback_completed",
            ),
            bytes_read_back=bytes_read_back,
            readback_sha256=_require_sha256(
                verification["readback_sha256"],
                "recovery medium receipt.verification.readback_sha256",
            ),
        ),
        durable_commits=Nano3RecoveryDurableCommits(
            independent_from_flash_host=_require_true(
                commits["independent_from_flash_host"],
                "recovery medium receipt.durable_commits.independent_from_flash_host",
            ),
            receipt_committed_to_medium=_require_true(
                commits["receipt_committed_to_medium"],
                "recovery medium receipt.durable_commits.receipt_committed_to_medium",
            ),
            fixture_secure_log_committed=_require_true(
                commits["fixture_secure_log_committed"],
                "recovery medium receipt.durable_commits.fixture_secure_log_committed",
            ),
            medium_presence_latched=_require_true(
                commits["medium_presence_latched"],
                "recovery medium receipt.durable_commits.medium_presence_latched",
            ),
        ),
        approval=Nano3RecoveryApproval(
            algorithm=algorithm,
            fixture_key_id=fixture_key_id,
            detached=_require_true(
                approval["detached"], "recovery medium receipt.approval.detached"
            ),
        ),
    )


def verify_nano3_recovery_medium_receipt(
    *,
    record_bytes: bytes,
    signature: bytes,
    fixture_public_key: bytes,
    expected_fixture_key_id: str,
    expected_capsule_sha256: str,
    expected_medium_asset_id: str,
    expected_medium_manufacturer: str,
    expected_medium_model: str,
    expected_medium_hardware_identity_digest: str,
    expected_fixture_asset_id: str,
    expected_counter_domain: str,
    expected_session_id: str,
    expected_host_challenge: str,
    trusted_previous_fixture_counter: int,
    verification_time_utc: int,
    expected_medium_image_size_bytes: int,
    expected_medium_image_sha256: str,
) -> Nano3RecoveryMediumReceiptVerification:
    if not isinstance(record_bytes, bytes) or not (
        0 < len(record_bytes) <= NANO3_RECOVERY_MEDIUM_RECEIPT_MAX_BYTES
    ):
        raise Nano3RecoveryMediumError("recovery medium receipt must be bounded raw bytes")
    if not isinstance(signature, bytes) or len(signature) != NANO3_RECOVERY_SIGNATURE_BYTES:
        raise Nano3RecoveryMediumError(
            "recovery medium receipt signature must be exactly 64 raw bytes"
        )
    if (
        not isinstance(fixture_public_key, bytes)
        or len(fixture_public_key) != NANO3_RECOVERY_PUBLIC_KEY_BYTES
    ):
        raise Nano3RecoveryMediumError(
            "recovery medium fixture public key must be exactly 32 raw bytes"
        )
    expected_key_id = _require_key_id(expected_fixture_key_id, "expected_fixture_key_id")
    derived_key_id = "ed25519-sha256:" + hashlib.sha256(fixture_public_key).hexdigest()
    if derived_key_id != expected_key_id:
        raise Nano3RecoveryMediumError(
            "recovery medium fixture public key does not match expected key ID"
        )
    try:
        Ed25519PublicKey.from_public_bytes(fixture_public_key).verify(signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3RecoveryMediumError("recovery medium receipt signature is invalid") from exc
    receipt = parse_nano3_recovery_medium_receipt(record_bytes)
    if receipt.approval.fixture_key_id != expected_key_id:
        raise Nano3RecoveryMediumError("recovery medium receipt signed key ID mismatch")
    if receipt.capsule_sha256 != _require_sha256(
        expected_capsule_sha256, "expected_capsule_sha256"
    ):
        raise Nano3RecoveryMediumError("recovery medium capsule binding mismatch")
    observed_identities = (
        receipt.medium.asset_id,
        receipt.medium.manufacturer,
        receipt.medium.model,
        receipt.medium.hardware_identity_digest,
        receipt.fixture.asset_id,
        receipt.fixture.counter_domain,
    )
    expected_identities = (
        _require_text(expected_medium_asset_id, "expected_medium_asset_id"),
        _require_text(expected_medium_manufacturer, "expected_medium_manufacturer"),
        _require_text(expected_medium_model, "expected_medium_model"),
        _require_sha256(
            expected_medium_hardware_identity_digest,
            "expected_medium_hardware_identity_digest",
        ),
        _require_text(expected_fixture_asset_id, "expected_fixture_asset_id"),
        _require_text(expected_counter_domain, "expected_counter_domain"),
    )
    if observed_identities != expected_identities:
        raise Nano3RecoveryMediumError("recovery medium exact medium/fixture identity mismatch")
    if receipt.session != Nano3RecoverySession(
        session_id=_require_uuid(expected_session_id, "expected_session_id"),
        host_challenge=_require_sha256(expected_host_challenge, "expected_host_challenge"),
    ):
        raise Nano3RecoveryMediumError("recovery medium exact session/challenge binding mismatch")
    if (
        type(trusted_previous_fixture_counter) is not int
        or trusted_previous_fixture_counter < 0
        or trusted_previous_fixture_counter >= (1 << 63) - 1
    ):
        raise Nano3RecoveryMediumError(
            "trusted_previous_fixture_counter is outside the admitted range"
        )
    if receipt.verification.fixture_counter != trusted_previous_fixture_counter + 1:
        raise Nano3RecoveryMediumError(
            "recovery medium fixture counter must advance trusted state by exactly one"
        )
    verification_time = _require_integer(verification_time_utc, "verification_time_utc")
    if not (receipt.validity.issued_at_utc <= verification_time < receipt.validity.expires_at_utc):
        raise Nano3RecoveryMediumError("recovery medium receipt is not fresh at verification time")
    if receipt.verification.verified_at_utc > verification_time:
        raise Nano3RecoveryMediumError(
            "recovery medium verification cannot occur after verification_time_utc"
        )
    expected_readback = _require_integer(
        expected_medium_image_size_bytes,
        "expected_medium_image_size_bytes",
        minimum=NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES,
    )
    if receipt.verification.bytes_read_back != expected_readback:
        raise Nano3RecoveryMediumError(
            "recovery medium full-readback canonical image size mismatch"
        )
    if receipt.verification.readback_sha256 != _require_sha256(
        expected_medium_image_sha256, "expected_medium_image_sha256"
    ):
        raise Nano3RecoveryMediumError(
            "recovery medium full-readback canonical image digest mismatch"
        )
    return Nano3RecoveryMediumReceiptVerification(
        receipt=receipt,
        receipt_sha256=hashlib.sha256(record_bytes).hexdigest(),
        fixture_public_key_sha256=hashlib.sha256(fixture_public_key).hexdigest(),
    )


def verify_nano3_recovery_medium_set(
    *,
    capsule_record_bytes: bytes,
    capsule_expected_bindings: Nano3RecoveryCapsuleExpectedBindings,
    receipt_record_bytes: Sequence[bytes],
    receipt_signatures: Sequence[bytes],
    receipt_expected_bindings: Sequence[Nano3RecoveryMediumReceiptExpectedBindings],
    fixture_public_key: bytes,
    expected_fixture_key_id: str,
    expected_fixture_asset_id: str,
    expected_counter_domain: str,
    expected_host_challenge: str,
    trusted_previous_fixture_counter: int,
    verification_time_utc: int,
) -> Nano3RecoveryMediumSetVerification:
    """Reverify raw recovery evidence and enforce one monotonic receipt chain.

    The independent expectations and trusted prior counter remain caller-owned
    trust anchors.  No verification result object is accepted as authority.
    """

    if not isinstance(capsule_expected_bindings, Nano3RecoveryCapsuleExpectedBindings):
        raise Nano3RecoveryMediumError(
            "recovery medium set requires typed independent capsule expectations"
        )
    records = tuple(receipt_record_bytes)
    signatures = tuple(receipt_signatures)
    expectations = tuple(receipt_expected_bindings)
    if not records or not (len(records) == len(signatures) == len(expectations)):
        raise Nano3RecoveryMediumError(
            "recovery medium set raw receipts, signatures, and expectations must align"
        )
    if any(not isinstance(record, bytes) for record in records):
        raise Nano3RecoveryMediumError("recovery medium set receipts must be raw bytes")
    if any(not isinstance(signature, bytes) for signature in signatures):
        raise Nano3RecoveryMediumError("recovery medium set signatures must be raw bytes")
    if any(
        not isinstance(expectation, Nano3RecoveryMediumReceiptExpectedBindings)
        for expectation in expectations
    ):
        raise Nano3RecoveryMediumError(
            "recovery medium set requires typed independent receipt expectations"
        )

    capsule_verification = verify_nano3_recovery_capsule(
        record_bytes=capsule_record_bytes,
        expected_capsule_sha256=capsule_expected_bindings.capsule_sha256,
        expected_manifest_sha256=capsule_expected_bindings.manifest_sha256,
        expected_image_sha256=capsule_expected_bindings.image_sha256,
        expected_qualification_record_sha256=(
            capsule_expected_bindings.qualification_record_sha256
        ),
        expected_release_generation=capsule_expected_bindings.release_generation,
        expected_model_profile_revision=(capsule_expected_bindings.model_profile_revision),
        expected_hardware_revision=capsule_expected_bindings.hardware_revision,
        expected_unit_asset_id=capsule_expected_bindings.unit_asset_id,
        expected_manufacturer_identity_evidence_sha256=(
            capsule_expected_bindings.manufacturer_identity_evidence_sha256
        ),
        expected_rollback_sha256=capsule_expected_bindings.rollback_sha256,
        expected_rollback_size_bytes=capsule_expected_bindings.rollback_size_bytes,
        expected_loader_sha256=capsule_expected_bindings.loader_sha256,
        expected_loader_size_bytes=capsule_expected_bindings.loader_size_bytes,
        expected_recovery_tool_sha256=(capsule_expected_bindings.recovery_tool_sha256),
        expected_recovery_tool_size_bytes=(capsule_expected_bindings.recovery_tool_size_bytes),
        expected_instructions_sha256=capsule_expected_bindings.instructions_sha256,
        expected_instructions_size_bytes=(capsule_expected_bindings.instructions_size_bytes),
        expected_medium_image_size_bytes=(capsule_expected_bindings.medium_image_size_bytes),
        expected_medium_image_sha256=capsule_expected_bindings.medium_image_sha256,
    )
    minimum = capsule_verification.capsule.recovery_policy.minimum_verified_copies
    if len(records) < minimum:
        raise Nano3RecoveryMediumError(
            "recovery medium set does not satisfy minimum_verified_copies"
        )

    previous_counter = trusted_previous_fixture_counter
    verified_receipts = []
    for record, signature, expectation in zip(records, signatures, expectations):
        verified = verify_nano3_recovery_medium_receipt(
            record_bytes=record,
            signature=signature,
            fixture_public_key=fixture_public_key,
            expected_fixture_key_id=expected_fixture_key_id,
            expected_capsule_sha256=capsule_verification.capsule_sha256,
            expected_medium_asset_id=expectation.medium_asset_id,
            expected_medium_manufacturer=expectation.medium_manufacturer,
            expected_medium_model=expectation.medium_model,
            expected_medium_hardware_identity_digest=(expectation.medium_hardware_identity_digest),
            expected_fixture_asset_id=expected_fixture_asset_id,
            expected_counter_domain=expected_counter_domain,
            expected_session_id=expectation.session_id,
            expected_host_challenge=expected_host_challenge,
            trusted_previous_fixture_counter=previous_counter,
            verification_time_utc=verification_time_utc,
            expected_medium_image_size_bytes=(
                capsule_verification.capsule.recovery_policy.medium_image_size_bytes
            ),
            expected_medium_image_sha256=(
                capsule_verification.capsule.recovery_policy.medium_image_sha256
            ),
        )
        previous_counter = verified.receipt.verification.fixture_counter
        verified_receipts.append(verified)

    receipts = tuple(verified_receipts)
    identities = {
        (
            receipt.receipt.medium.asset_id,
            receipt.receipt.medium.hardware_identity_digest,
        )
        for receipt in receipts
    }
    if len(identities) != len(receipts):
        raise Nano3RecoveryMediumError(
            "recovery medium copies do not have distinct signed identities"
        )
    receipt_ids = {receipt.receipt.receipt_id for receipt in receipts}
    receipt_hashes = {receipt.receipt_sha256 for receipt in receipts}
    session_ids = {receipt.receipt.session.session_id for receipt in receipts}
    if (
        len(receipt_ids) != len(receipts)
        or len(receipt_hashes) != len(receipts)
        or len(session_ids) != len(receipts)
    ):
        raise Nano3RecoveryMediumError(
            "recovery medium set requires unique receipt and session facts"
        )
    counter_domains = {receipt.receipt.fixture.counter_domain for receipt in receipts}
    if counter_domains != {_require_text(expected_counter_domain, "expected_counter_domain")}:
        raise Nano3RecoveryMediumError("recovery medium set must use one counter domain")
    return Nano3RecoveryMediumSetVerification(
        capsule=capsule_verification,
        receipts=receipts,
        distinct_verified_copies=len(receipts),
        minimum_verified_copies=minimum,
    )


__all__ = [
    "NANO3_RECOVERY_CAPSULE_SCHEMA",
    "NANO3_RECOVERY_MEDIUM_RECEIPT_SCHEMA",
    "NANO3_RECOVERY_MEDIUM_INDEPENDENCE_CLASS",
    "NANO3_RECOVERY_MEDIUM_IDENTITY_METHOD",
    "NANO3_TARGET_MANUFACTURER_IDENTITY_METHOD",
    "NANO3_RECOVERY_MEDIUM_RECEIPT_MAX_TTL_SECONDS",
    "NANO3_RECOVERY_MEDIUM_IMAGE_MIN_BYTES",
    "Nano3RecoveryMediumError",
    "Nano3RecoveryArtifact",
    "Nano3RecoveryArtifacts",
    "Nano3RecoveryCapsule",
    "Nano3RecoveryMediumReceipt",
    "Nano3RecoveryCapsuleExpectedBindings",
    "Nano3RecoveryMediumReceiptExpectedBindings",
    "Nano3RecoveryCapsuleVerification",
    "Nano3RecoveryMediumReceiptVerification",
    "Nano3RecoveryMediumSetVerification",
    "canonical_nano3_recovery_capsule_bytes",
    "canonical_nano3_recovery_medium_receipt_bytes",
    "parse_nano3_recovery_capsule",
    "parse_nano3_recovery_medium_receipt",
    "verify_nano3_recovery_capsule",
    "verify_nano3_recovery_medium_receipt",
    "verify_nano3_recovery_medium_set",
]
