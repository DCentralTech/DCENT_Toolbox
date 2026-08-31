# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Pure, canonical, non-authorizing Nano 3 recovery-set bindings.

The binding joins independently expected recovery-capsule policy, immutable
payload layout, fixture campaign, caller-asserted checkpoint, and ordered
receipt references.  It performs no receipt signature verification and no
file, block-device, USB, network, fixture, clock, signing, or key-management
I/O.  Even a caller-asserted-current structural result never proves trusted
time, physical media, counter persistence, durability, device identity, or
mutation authority. Raw signature and durable-state integration belongs to a
separate composite verifier.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Dict, Iterable, Mapping, Optional, Sequence, Tuple

from dcent_toolbox.core.nano3_recovery_payload import (
    NANO3_RECOVERY_PAYLOAD_ALIGNMENT,
    NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE,
    NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA,
    NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES,
    NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION,
    NANO3_RECOVERY_RECEIPT_JOURNAL_MAX_BYTES,
    NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES,
)


NANO3_RECOVERY_SET_BINDING_SCHEMA = "dcent.nano3.recovery-set-binding.v1"
NANO3_RECOVERY_SET_BINDING_DOMAIN = "dcent.nano3.recovery-set-binding.v1"
NANO3_RECOVERY_SET_BINDING_MAX_BYTES = 64 * 1024
NANO3_RECOVERY_SET_MINIMUM_COPIES = 2
NANO3_RECOVERY_SET_MAXIMUM_COPIES = 64
NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES = NANO3_RECOVERY_PAYLOAD_HEADER_REGION_SIZE
NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES = NANO3_RECOVERY_PAYLOAD_MAX_PREFIX_BYTES
NANO3_RECOVERY_SET_PAYLOAD_FORMAT = "dcent.nano3.recovery-payload.v1"
NANO3_RECOVERY_SET_PAYLOAD_PROFILE = NANO3_RECOVERY_PAYLOAD_PROFILE_REVISION
NANO3_RECOVERY_SET_PAYLOAD_INDEX_SCHEMA = NANO3_RECOVERY_PAYLOAD_INDEX_SCHEMA
NANO3_RECOVERY_SET_PAYLOAD_ALIGNMENT_BYTES = NANO3_RECOVERY_PAYLOAD_ALIGNMENT
NANO3_RECOVERY_SET_JOURNAL_MIN_BYTES = NANO3_RECOVERY_RECEIPT_JOURNAL_MIN_BYTES
NANO3_RECOVERY_SET_JOURNAL_MAX_BYTES = NANO3_RECOVERY_RECEIPT_JOURNAL_MAX_BYTES
NANO3_RECOVERY_SET_CAPSULE_POLICY_DIGEST_DOMAIN = "dcent.nano3.recovery-capsule-policy.v1"
NANO3_RECOVERY_SET_INDEPENDENCE_CLASS = "external-removable-fixture-latched-v1"
NANO3_RECOVERY_SET_MAX_RECEIPT_TTL_SECONDS = 300
NANO3_RECOVERY_SET_MAX_RECEIPT_AGE_SECONDS = 300
NANO3_RECOVERY_SET_CLOCK_SKEW_SECONDS = 5
NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL = "caller-asserted-current-structural"
NANO3_RECOVERY_SET_MODE_HISTORICAL = "historical-non-live"

_BINDING_HASH_PREFIX = (NANO3_RECOVERY_SET_BINDING_DOMAIN + "\x00").encode("ascii")
_CAPSULE_POLICY_HASH_PREFIX = (NANO3_RECOVERY_SET_CAPSULE_POLICY_DIGEST_DOMAIN + "\x00").encode(
    "ascii"
)
_MAX_INTEGER = (1 << 63) - 1
_PLACEHOLDER_MARKERS = frozenset(
    {"placeholder", "changeme", "todo", "tbd", "unknown", "unset", "none", "null"}
)


class Nano3RecoverySetBindingError(RuntimeError):
    """A recovery-set binding failed closed."""


@dataclass(frozen=True)
class Nano3RecoverySetPayloadBinding:
    format: str
    profile: str
    index_schema: str
    immutable_prefix_sha256: str
    immutable_prefix_size_bytes: int
    receipt_journal_offset: int
    receipt_journal_size_bytes: int


@dataclass(frozen=True)
class Nano3RecoverySetCapsulePolicyFields:
    independence_class: str
    minimum_verified_copies: int
    medium_image_size_bytes: int
    medium_image_sha256: str
    manual_brom_recovery_required: bool
    automatic_rollback_proven: bool


@dataclass(frozen=True)
class Nano3RecoverySetCapsulePolicyBinding:
    policy_sha256: str
    fields: Nano3RecoverySetCapsulePolicyFields


@dataclass(frozen=True)
class Nano3RecoverySetRedundancy:
    minimum_required_copies: int
    receipt_reference_count: int


@dataclass(frozen=True)
class Nano3RecoverySetCampaign:
    campaign_id: str
    fixture_asset_id: str
    fixture_key_id: str
    host_challenge: str
    counter_domain: str


@dataclass(frozen=True)
class Nano3RecoverySetCounterCheckpoint:
    checkpoint_id: str
    checkpoint_sha256: str
    campaign_id: str
    fixture_asset_id: str
    fixture_key_id: str
    host_challenge: str
    counter_domain: str
    fixture_counter: int


@dataclass(frozen=True)
class Nano3RecoverySetReceiptReference:
    receipt_id: str
    receipt_sha256: str
    capsule_sha256: str
    bytes_read_back: int
    readback_sha256: str
    campaign_id: str
    medium_asset_id: str
    medium_hardware_identity_digest: str
    session_id: str
    fixture_asset_id: str
    host_challenge: str
    counter_domain: str
    fixture_counter: int
    fixture_key_id: str
    issued_at_utc: int
    verified_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3RecoverySetBinding:
    schema: str
    domain: str
    capsule_sha256: str
    capsule_policy: Nano3RecoverySetCapsulePolicyBinding
    payload: Nano3RecoverySetPayloadBinding
    redundancy: Nano3RecoverySetRedundancy
    campaign: Nano3RecoverySetCampaign
    predecessor_checkpoint: Nano3RecoverySetCounterCheckpoint
    current_checkpoint: Nano3RecoverySetCounterCheckpoint
    receipts: Tuple[Nano3RecoverySetReceiptReference, ...]


@dataclass(frozen=True)
class Nano3RecoverySetExpectedBindings:
    capsule_sha256: str
    capsule_policy: Nano3RecoverySetCapsulePolicyBinding
    payload: Nano3RecoverySetPayloadBinding
    minimum_required_copies: int
    campaign: Nano3RecoverySetCampaign
    predecessor_checkpoint: Nano3RecoverySetCounterCheckpoint
    current_checkpoint: Nano3RecoverySetCounterCheckpoint
    receipts: Tuple[Nano3RecoverySetReceiptReference, ...]


@dataclass(frozen=True)
class Nano3RecoverySetBindingFacts:
    binding: Nano3RecoverySetBinding
    record_sha256: str
    binding_sha256: str
    verification_mode: str
    verification_time_utc: Optional[int]
    predecessor_checkpoint: Nano3RecoverySetCounterCheckpoint
    current_checkpoint: Nano3RecoverySetCounterCheckpoint
    first_fixture_counter: int
    last_fixture_counter: int
    receipt_sha256s: Tuple[str, ...]
    receipt_signatures_verified: bool = field(default=False, init=False)
    fixture_key_trusted: bool = field(default=False, init=False)
    counter_persistence_proven: bool = field(default=False, init=False)
    checkpoint_persistence_proven: bool = field(default=False, init=False)
    freshness_source_trusted: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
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
    except RecursionError as exc:
        raise Nano3RecoverySetBindingError(f"{label} exceeds the admitted nesting depth") from exc
    except (TypeError, ValueError) as exc:
        raise Nano3RecoverySetBindingError(
            f"{label} cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def canonical_nano3_recovery_set_binding_bytes(
    binding: Mapping[str, object],
) -> bytes:
    """Serialize a mapping using the format's deterministic ASCII encoding."""

    return _canonical_bytes(binding, "recovery-set binding")


def _duplicate_rejector(label: str):
    def reject(pairs: Iterable[Tuple[str, object]]) -> Dict[str, object]:
        result: Dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise Nano3RecoverySetBindingError(f"{label} repeats JSON key {key!r}")
            result[key] = value
        return result

    return reject


def _reject_non_integer(value: str) -> object:
    raise Nano3RecoverySetBindingError(
        f"recovery-set binding contains non-integer number {value!r}"
    )


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3RecoverySetBindingError(f"{context} must be an object")
    return value


def _require_array(value: object, context: str) -> Sequence[object]:
    if not isinstance(value, list):
        raise Nano3RecoverySetBindingError(f"{context} must be an array")
    return value


def _require_exact_keys(value: Mapping[str, object], expected: Iterable[str], context: str) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3RecoverySetBindingError(
            f"{context} keys mismatch: missing={sorted(expected_set - actual)}, "
            f"unknown={sorted(actual - expected_set)}"
        )


def _require_text(value: object, context: str, *, maximum: int = 256) -> str:
    if not isinstance(value, str):
        raise Nano3RecoverySetBindingError(f"{context} must be text")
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
        raise Nano3RecoverySetBindingError(
            f"{context} must be bounded printable non-placeholder ASCII without whitespace"
        )
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3RecoverySetBindingError(f"{context} must be nonzero lowercase SHA-256 hex")
    return value


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int = 1,
    maximum: int = _MAX_INTEGER,
) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum or value > maximum:
        raise Nano3RecoverySetBindingError(f"{context} must be an integer in {minimum}..{maximum}")
    return value


def _require_uuid(value: object, context: str) -> str:
    text = _require_text(value, context, maximum=36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3RecoverySetBindingError(f"{context} must be a canonical UUID") from exc
    if parsed.int == 0 or str(parsed) != text:
        raise Nano3RecoverySetBindingError(f"{context} must be a nonzero lowercase canonical UUID")
    return text


def _require_key_id(value: object, context: str) -> str:
    key_id = _require_text(value, context, maximum=80)
    prefix = "ed25519-sha256:"
    if not key_id.startswith(prefix):
        raise Nano3RecoverySetBindingError(f"{context} must be an Ed25519 SHA-256 key ID")
    _require_sha256(key_id[len(prefix) :], context)
    return key_id


def _require_true(value: object, context: str) -> bool:
    if value is not True:
        raise Nano3RecoverySetBindingError(f"{context} must be exactly true")
    return True


def _require_false(value: object, context: str) -> bool:
    if value is not False:
        raise Nano3RecoverySetBindingError(f"{context} must be exactly false")
    return False


def _capsule_policy_fields_mapping(
    fields: Nano3RecoverySetCapsulePolicyFields,
) -> Dict[str, object]:
    return {
        "independence_class": fields.independence_class,
        "minimum_verified_copies": fields.minimum_verified_copies,
        "medium_image_size_bytes": fields.medium_image_size_bytes,
        "medium_image_sha256": fields.medium_image_sha256,
        "manual_brom_recovery_required": fields.manual_brom_recovery_required,
        "automatic_rollback_proven": fields.automatic_rollback_proven,
    }


def _validate_capsule_policy_fields(
    fields: Nano3RecoverySetCapsulePolicyFields,
) -> None:
    if not isinstance(fields, Nano3RecoverySetCapsulePolicyFields):
        raise Nano3RecoverySetBindingError("capsule policy fields must be typed")
    if fields.independence_class != NANO3_RECOVERY_SET_INDEPENDENCE_CLASS:
        raise Nano3RecoverySetBindingError("capsule policy independence class mismatch")
    _require_integer(
        fields.minimum_verified_copies,
        "capsule policy.minimum_verified_copies",
        minimum=NANO3_RECOVERY_SET_MINIMUM_COPIES,
        maximum=NANO3_RECOVERY_SET_MAXIMUM_COPIES,
    )
    _require_integer(
        fields.medium_image_size_bytes,
        "capsule policy.medium_image_size_bytes",
        minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
        maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
    )
    _require_sha256(fields.medium_image_sha256, "capsule policy.medium_image_sha256")
    _require_true(
        fields.manual_brom_recovery_required,
        "capsule policy.manual_brom_recovery_required",
    )
    _require_false(
        fields.automatic_rollback_proven,
        "capsule policy.automatic_rollback_proven",
    )


def nano3_recovery_capsule_policy_sha256(
    fields: Nano3RecoverySetCapsulePolicyFields,
) -> str:
    """Return the domain-separated digest of exact capsule policy fields."""

    _validate_capsule_policy_fields(fields)
    encoded = _canonical_bytes(
        _capsule_policy_fields_mapping(fields), "recovery capsule policy fields"
    )
    return hashlib.sha256(_CAPSULE_POLICY_HASH_PREFIX + encoded).hexdigest()


def build_nano3_recovery_capsule_policy_binding(
    fields: Nano3RecoverySetCapsulePolicyFields,
) -> Nano3RecoverySetCapsulePolicyBinding:
    """Build an inert policy binding from exact raw policy fields."""

    return Nano3RecoverySetCapsulePolicyBinding(
        policy_sha256=nano3_recovery_capsule_policy_sha256(fields), fields=fields
    )


def _parse_capsule_policy(value: object) -> Nano3RecoverySetCapsulePolicyBinding:
    item = _require_object(value, "recovery-set binding.capsule_policy")
    _require_exact_keys(item, ("policy_sha256", "fields"), "recovery-set binding.capsule_policy")
    raw = _require_object(item["fields"], "recovery-set binding.capsule_policy.fields")
    _require_exact_keys(
        raw,
        (
            "independence_class",
            "minimum_verified_copies",
            "medium_image_size_bytes",
            "medium_image_sha256",
            "manual_brom_recovery_required",
            "automatic_rollback_proven",
        ),
        "recovery-set binding.capsule_policy.fields",
    )
    return Nano3RecoverySetCapsulePolicyBinding(
        policy_sha256=_require_sha256(
            item["policy_sha256"], "recovery-set binding.capsule_policy.policy_sha256"
        ),
        fields=Nano3RecoverySetCapsulePolicyFields(
            independence_class=_require_text(
                raw["independence_class"],
                "recovery-set binding.capsule_policy.fields.independence_class",
            ),
            minimum_verified_copies=_require_integer(
                raw["minimum_verified_copies"],
                "recovery-set binding.capsule_policy.fields.minimum_verified_copies",
                minimum=NANO3_RECOVERY_SET_MINIMUM_COPIES,
                maximum=NANO3_RECOVERY_SET_MAXIMUM_COPIES,
            ),
            medium_image_size_bytes=_require_integer(
                raw["medium_image_size_bytes"],
                "recovery-set binding.capsule_policy.fields.medium_image_size_bytes",
                minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
                maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
            ),
            medium_image_sha256=_require_sha256(
                raw["medium_image_sha256"],
                "recovery-set binding.capsule_policy.fields.medium_image_sha256",
            ),
            manual_brom_recovery_required=_require_true(
                raw["manual_brom_recovery_required"],
                "recovery-set binding.capsule_policy.fields.manual_brom_recovery_required",
            ),
            automatic_rollback_proven=_require_false(
                raw["automatic_rollback_proven"],
                "recovery-set binding.capsule_policy.fields.automatic_rollback_proven",
            ),
        ),
    )


def _parse_payload(value: object) -> Nano3RecoverySetPayloadBinding:
    item = _require_object(value, "recovery-set binding.payload")
    _require_exact_keys(
        item,
        (
            "format",
            "profile",
            "index_schema",
            "immutable_prefix_sha256",
            "immutable_prefix_size_bytes",
            "receipt_journal_offset",
            "receipt_journal_size_bytes",
        ),
        "recovery-set binding.payload",
    )
    return Nano3RecoverySetPayloadBinding(
        format=_require_text(item["format"], "recovery-set binding.payload.format"),
        profile=_require_text(item["profile"], "recovery-set binding.payload.profile"),
        index_schema=_require_text(
            item["index_schema"], "recovery-set binding.payload.index_schema"
        ),
        immutable_prefix_sha256=_require_sha256(
            item["immutable_prefix_sha256"],
            "recovery-set binding.payload.immutable_prefix_sha256",
        ),
        immutable_prefix_size_bytes=_require_integer(
            item["immutable_prefix_size_bytes"],
            "recovery-set binding.payload.immutable_prefix_size_bytes",
            minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
            maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
        ),
        receipt_journal_offset=_require_integer(
            item["receipt_journal_offset"],
            "recovery-set binding.payload.receipt_journal_offset",
            minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
            maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
        ),
        receipt_journal_size_bytes=_require_integer(
            item["receipt_journal_size_bytes"],
            "recovery-set binding.payload.receipt_journal_size_bytes",
            minimum=NANO3_RECOVERY_SET_JOURNAL_MIN_BYTES,
            maximum=NANO3_RECOVERY_SET_JOURNAL_MAX_BYTES,
        ),
    )


def _parse_redundancy(value: object) -> Nano3RecoverySetRedundancy:
    item = _require_object(value, "recovery-set binding.redundancy")
    _require_exact_keys(
        item,
        ("minimum_required_copies", "receipt_reference_count"),
        "recovery-set binding.redundancy",
    )
    return Nano3RecoverySetRedundancy(
        minimum_required_copies=_require_integer(
            item["minimum_required_copies"],
            "recovery-set binding.redundancy.minimum_required_copies",
            minimum=NANO3_RECOVERY_SET_MINIMUM_COPIES,
            maximum=NANO3_RECOVERY_SET_MAXIMUM_COPIES,
        ),
        receipt_reference_count=_require_integer(
            item["receipt_reference_count"],
            "recovery-set binding.redundancy.receipt_reference_count",
            minimum=NANO3_RECOVERY_SET_MINIMUM_COPIES,
            maximum=NANO3_RECOVERY_SET_MAXIMUM_COPIES,
        ),
    )


def _parse_campaign(value: object) -> Nano3RecoverySetCampaign:
    item = _require_object(value, "recovery-set binding.campaign")
    _require_exact_keys(
        item,
        (
            "campaign_id",
            "fixture_asset_id",
            "fixture_key_id",
            "host_challenge",
            "counter_domain",
        ),
        "recovery-set binding.campaign",
    )
    return Nano3RecoverySetCampaign(
        campaign_id=_require_uuid(item["campaign_id"], "recovery-set binding.campaign.campaign_id"),
        fixture_asset_id=_require_text(
            item["fixture_asset_id"], "recovery-set binding.campaign.fixture_asset_id"
        ),
        fixture_key_id=_require_key_id(
            item["fixture_key_id"], "recovery-set binding.campaign.fixture_key_id"
        ),
        host_challenge=_require_sha256(
            item["host_challenge"], "recovery-set binding.campaign.host_challenge"
        ),
        counter_domain=_require_text(
            item["counter_domain"], "recovery-set binding.campaign.counter_domain"
        ),
    )


def _parse_checkpoint(value: object, context: str) -> Nano3RecoverySetCounterCheckpoint:
    item = _require_object(value, context)
    _require_exact_keys(
        item,
        (
            "checkpoint_id",
            "checkpoint_sha256",
            "campaign_id",
            "fixture_asset_id",
            "fixture_key_id",
            "host_challenge",
            "counter_domain",
            "fixture_counter",
        ),
        context,
    )
    return Nano3RecoverySetCounterCheckpoint(
        checkpoint_id=_require_uuid(
            item["checkpoint_id"],
            f"{context}.checkpoint_id",
        ),
        checkpoint_sha256=_require_sha256(
            item["checkpoint_sha256"],
            f"{context}.checkpoint_sha256",
        ),
        campaign_id=_require_uuid(item["campaign_id"], f"{context}.campaign_id"),
        fixture_asset_id=_require_text(item["fixture_asset_id"], f"{context}.fixture_asset_id"),
        fixture_key_id=_require_key_id(item["fixture_key_id"], f"{context}.fixture_key_id"),
        host_challenge=_require_sha256(item["host_challenge"], f"{context}.host_challenge"),
        counter_domain=_require_text(
            item["counter_domain"],
            f"{context}.counter_domain",
        ),
        fixture_counter=_require_integer(
            item["fixture_counter"],
            f"{context}.fixture_counter",
            minimum=0,
            maximum=_MAX_INTEGER - 1,
        ),
    )


def _parse_receipt_reference(value: object, index: int) -> Nano3RecoverySetReceiptReference:
    context = f"recovery-set binding.receipts[{index}]"
    item = _require_object(value, context)
    keys = (
        "receipt_id",
        "receipt_sha256",
        "capsule_sha256",
        "bytes_read_back",
        "readback_sha256",
        "campaign_id",
        "medium_asset_id",
        "medium_hardware_identity_digest",
        "session_id",
        "fixture_asset_id",
        "host_challenge",
        "counter_domain",
        "fixture_counter",
        "fixture_key_id",
        "issued_at_utc",
        "verified_at_utc",
        "expires_at_utc",
    )
    _require_exact_keys(item, keys, context)
    return Nano3RecoverySetReceiptReference(
        receipt_id=_require_uuid(item["receipt_id"], f"{context}.receipt_id"),
        receipt_sha256=_require_sha256(item["receipt_sha256"], f"{context}.receipt_sha256"),
        capsule_sha256=_require_sha256(item["capsule_sha256"], f"{context}.capsule_sha256"),
        bytes_read_back=_require_integer(
            item["bytes_read_back"],
            f"{context}.bytes_read_back",
            minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
            maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
        ),
        readback_sha256=_require_sha256(item["readback_sha256"], f"{context}.readback_sha256"),
        campaign_id=_require_uuid(item["campaign_id"], f"{context}.campaign_id"),
        medium_asset_id=_require_text(item["medium_asset_id"], f"{context}.medium_asset_id"),
        medium_hardware_identity_digest=_require_sha256(
            item["medium_hardware_identity_digest"],
            f"{context}.medium_hardware_identity_digest",
        ),
        session_id=_require_uuid(item["session_id"], f"{context}.session_id"),
        fixture_asset_id=_require_text(item["fixture_asset_id"], f"{context}.fixture_asset_id"),
        host_challenge=_require_sha256(item["host_challenge"], f"{context}.host_challenge"),
        counter_domain=_require_text(item["counter_domain"], f"{context}.counter_domain"),
        fixture_counter=_require_integer(item["fixture_counter"], f"{context}.fixture_counter"),
        fixture_key_id=_require_key_id(item["fixture_key_id"], f"{context}.fixture_key_id"),
        issued_at_utc=_require_integer(item["issued_at_utc"], f"{context}.issued_at_utc"),
        verified_at_utc=_require_integer(item["verified_at_utc"], f"{context}.verified_at_utc"),
        expires_at_utc=_require_integer(item["expires_at_utc"], f"{context}.expires_at_utc"),
    )


def _validate_unique(values: Sequence[object], label: str) -> None:
    if len(values) != len(set(values)):
        raise Nano3RecoverySetBindingError(f"recovery-set binding requires unique {label}")


def _validate_payload(payload: Nano3RecoverySetPayloadBinding) -> None:
    if not isinstance(payload, Nano3RecoverySetPayloadBinding):
        raise Nano3RecoverySetBindingError("recovery-set payload binding must be typed")
    if (
        payload.format != NANO3_RECOVERY_SET_PAYLOAD_FORMAT
        or payload.profile != NANO3_RECOVERY_SET_PAYLOAD_PROFILE
        or payload.index_schema != NANO3_RECOVERY_SET_PAYLOAD_INDEX_SCHEMA
    ):
        raise Nano3RecoverySetBindingError("recovery-set payload format/profile mismatch")
    _require_sha256(
        payload.immutable_prefix_sha256,
        "recovery-set binding.payload.immutable_prefix_sha256",
    )
    prefix_size = _require_integer(
        payload.immutable_prefix_size_bytes,
        "recovery-set binding.payload.immutable_prefix_size_bytes",
        minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
        maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
    )
    journal_offset = _require_integer(
        payload.receipt_journal_offset,
        "recovery-set binding.payload.receipt_journal_offset",
        minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
        maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
    )
    journal_size = _require_integer(
        payload.receipt_journal_size_bytes,
        "recovery-set binding.payload.receipt_journal_size_bytes",
        minimum=NANO3_RECOVERY_SET_JOURNAL_MIN_BYTES,
        maximum=NANO3_RECOVERY_SET_JOURNAL_MAX_BYTES,
    )
    if journal_offset != prefix_size:
        raise Nano3RecoverySetBindingError(
            "recovery-set receipt journal must start at immutable-prefix end"
        )
    if prefix_size % NANO3_RECOVERY_SET_PAYLOAD_ALIGNMENT_BYTES:
        raise Nano3RecoverySetBindingError("recovery-set immutable prefix must be payload-aligned")
    if journal_size % NANO3_RECOVERY_SET_PAYLOAD_ALIGNMENT_BYTES:
        raise Nano3RecoverySetBindingError("recovery-set receipt journal must be payload-aligned")


def _validate_capsule_policy(
    policy: Nano3RecoverySetCapsulePolicyBinding,
    *,
    payload: Nano3RecoverySetPayloadBinding,
    minimum_required_copies: int,
) -> None:
    if not isinstance(policy, Nano3RecoverySetCapsulePolicyBinding):
        raise Nano3RecoverySetBindingError("capsule policy binding must be typed")
    _validate_capsule_policy_fields(policy.fields)
    if policy.policy_sha256 != nano3_recovery_capsule_policy_sha256(policy.fields):
        raise Nano3RecoverySetBindingError("capsule policy digest mismatch")
    if policy.fields.minimum_verified_copies != minimum_required_copies:
        raise Nano3RecoverySetBindingError(
            "capsule policy redundancy floor does not match recovery-set binding"
        )
    if (
        policy.fields.medium_image_size_bytes != payload.immutable_prefix_size_bytes
        or policy.fields.medium_image_sha256 != payload.immutable_prefix_sha256
    ):
        raise Nano3RecoverySetBindingError(
            "capsule policy canonical medium image must bind immutable payload prefix"
        )


def _validate_campaign(campaign: Nano3RecoverySetCampaign) -> None:
    if not isinstance(campaign, Nano3RecoverySetCampaign):
        raise Nano3RecoverySetBindingError("recovery-set campaign must be typed")
    _require_uuid(campaign.campaign_id, "recovery-set binding.campaign.campaign_id")
    _require_text(campaign.fixture_asset_id, "recovery-set binding.campaign.fixture_asset_id")
    _require_key_id(campaign.fixture_key_id, "recovery-set binding.campaign.fixture_key_id")
    _require_sha256(campaign.host_challenge, "recovery-set binding.campaign.host_challenge")
    _require_text(campaign.counter_domain, "recovery-set binding.campaign.counter_domain")


def _validate_checkpoint(
    checkpoint: Nano3RecoverySetCounterCheckpoint,
    *,
    campaign: Nano3RecoverySetCampaign,
) -> None:
    if not isinstance(checkpoint, Nano3RecoverySetCounterCheckpoint):
        raise Nano3RecoverySetBindingError("counter checkpoint must be typed")
    _require_uuid(checkpoint.checkpoint_id, "counter checkpoint.checkpoint_id")
    _require_sha256(checkpoint.checkpoint_sha256, "counter checkpoint.checkpoint_sha256")
    _require_uuid(checkpoint.campaign_id, "counter checkpoint.campaign_id")
    _require_text(checkpoint.fixture_asset_id, "counter checkpoint.fixture_asset_id")
    _require_key_id(checkpoint.fixture_key_id, "counter checkpoint.fixture_key_id")
    _require_sha256(checkpoint.host_challenge, "counter checkpoint.host_challenge")
    _require_text(checkpoint.counter_domain, "counter checkpoint.counter_domain")
    _require_integer(
        checkpoint.fixture_counter,
        "counter checkpoint.fixture_counter",
        minimum=0,
        maximum=_MAX_INTEGER - 1,
    )
    checkpoint_campaign = (
        checkpoint.campaign_id,
        checkpoint.fixture_asset_id,
        checkpoint.fixture_key_id,
        checkpoint.host_challenge,
        checkpoint.counter_domain,
    )
    exact_campaign = (
        campaign.campaign_id,
        campaign.fixture_asset_id,
        campaign.fixture_key_id,
        campaign.host_challenge,
        campaign.counter_domain,
    )
    if checkpoint_campaign != exact_campaign:
        raise Nano3RecoverySetBindingError(
            "counter checkpoint does not share exact fixture campaign bindings"
        )


def _validate_receipt_chronology(receipt: Nano3RecoverySetReceiptReference, context: str) -> None:
    if not (receipt.issued_at_utc <= receipt.verified_at_utc < receipt.expires_at_utc):
        raise Nano3RecoverySetBindingError(
            f"{context} chronology must be issued <= verified < expiry"
        )
    if receipt.expires_at_utc - receipt.issued_at_utc > NANO3_RECOVERY_SET_MAX_RECEIPT_TTL_SECONDS:
        raise Nano3RecoverySetBindingError(f"{context} TTL exceeds fixed maximum")


def _validate_caller_asserted_freshness(
    receipt: Nano3RecoverySetReceiptReference,
    *,
    verification_time_utc: int,
    context: str,
) -> None:
    skew = NANO3_RECOVERY_SET_CLOCK_SKEW_SECONDS
    if (
        receipt.issued_at_utc > verification_time_utc + skew
        or receipt.verified_at_utc > verification_time_utc + skew
    ):
        raise Nano3RecoverySetBindingError(
            f"{context} is too far in future for caller-asserted structural verification"
        )
    if verification_time_utc > receipt.expires_at_utc + skew:
        raise Nano3RecoverySetBindingError(
            f"{context} is expired at caller-asserted structural verification time"
        )
    if verification_time_utc - receipt.verified_at_utc > NANO3_RECOVERY_SET_MAX_RECEIPT_AGE_SECONDS:
        raise Nano3RecoverySetBindingError(f"{context} exceeds fixed caller-asserted maximum age")


def _validate_binding(binding: Nano3RecoverySetBinding) -> None:
    if binding.schema != NANO3_RECOVERY_SET_BINDING_SCHEMA:
        raise Nano3RecoverySetBindingError("recovery-set binding schema is not admitted v1 schema")
    if binding.domain != NANO3_RECOVERY_SET_BINDING_DOMAIN:
        raise Nano3RecoverySetBindingError("recovery-set binding domain separator mismatch")
    _require_sha256(binding.capsule_sha256, "recovery-set binding.capsule_sha256")
    _validate_payload(binding.payload)
    minimum = _require_integer(
        binding.redundancy.minimum_required_copies,
        "recovery-set binding.redundancy.minimum_required_copies",
        minimum=NANO3_RECOVERY_SET_MINIMUM_COPIES,
        maximum=NANO3_RECOVERY_SET_MAXIMUM_COPIES,
    )
    count = _require_integer(
        binding.redundancy.receipt_reference_count,
        "recovery-set binding.redundancy.receipt_reference_count",
        minimum=NANO3_RECOVERY_SET_MINIMUM_COPIES,
        maximum=NANO3_RECOVERY_SET_MAXIMUM_COPIES,
    )
    if count != len(binding.receipts):
        raise Nano3RecoverySetBindingError(
            "recovery-set receipt-reference count does not match references"
        )
    if count < minimum:
        raise Nano3RecoverySetBindingError("recovery-set binding misses redundancy floor")
    _validate_capsule_policy(
        binding.capsule_policy,
        payload=binding.payload,
        minimum_required_copies=minimum,
    )
    _validate_campaign(binding.campaign)
    _validate_checkpoint(binding.predecessor_checkpoint, campaign=binding.campaign)
    _validate_checkpoint(binding.current_checkpoint, campaign=binding.campaign)
    if (
        binding.current_checkpoint.checkpoint_id == binding.predecessor_checkpoint.checkpoint_id
        or binding.current_checkpoint.checkpoint_sha256
        == binding.predecessor_checkpoint.checkpoint_sha256
    ):
        raise Nano3RecoverySetBindingError(
            "current checkpoint identity must differ from predecessor checkpoint"
        )

    for index, receipt in enumerate(binding.receipts):
        context = f"recovery-set binding.receipts[{index}]"
        if not isinstance(receipt, Nano3RecoverySetReceiptReference):
            raise Nano3RecoverySetBindingError(f"{context} must be typed")
        _require_uuid(receipt.receipt_id, f"{context}.receipt_id")
        _require_sha256(receipt.receipt_sha256, f"{context}.receipt_sha256")
        _require_sha256(receipt.capsule_sha256, f"{context}.capsule_sha256")
        _require_integer(
            receipt.bytes_read_back,
            f"{context}.bytes_read_back",
            minimum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES,
            maximum=NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES,
        )
        _require_sha256(receipt.readback_sha256, f"{context}.readback_sha256")
        _require_uuid(receipt.campaign_id, f"{context}.campaign_id")
        _require_text(receipt.medium_asset_id, f"{context}.medium_asset_id")
        _require_sha256(
            receipt.medium_hardware_identity_digest,
            f"{context}.medium_hardware_identity_digest",
        )
        _require_uuid(receipt.session_id, f"{context}.session_id")
        _require_text(receipt.fixture_asset_id, f"{context}.fixture_asset_id")
        _require_sha256(receipt.host_challenge, f"{context}.host_challenge")
        _require_text(receipt.counter_domain, f"{context}.counter_domain")
        _require_integer(receipt.fixture_counter, f"{context}.fixture_counter")
        _require_key_id(receipt.fixture_key_id, f"{context}.fixture_key_id")
        _require_integer(receipt.issued_at_utc, f"{context}.issued_at_utc")
        _require_integer(receipt.verified_at_utc, f"{context}.verified_at_utc")
        _require_integer(receipt.expires_at_utc, f"{context}.expires_at_utc")
        _validate_receipt_chronology(receipt, context)
        if (
            receipt.campaign_id != binding.campaign.campaign_id
            or receipt.fixture_asset_id != binding.campaign.fixture_asset_id
            or receipt.fixture_key_id != binding.campaign.fixture_key_id
            or receipt.host_challenge != binding.campaign.host_challenge
            or receipt.counter_domain != binding.campaign.counter_domain
        ):
            raise Nano3RecoverySetBindingError(
                f"{context} does not share exact fixture campaign bindings"
            )
        if receipt.capsule_sha256 != binding.capsule_sha256:
            raise Nano3RecoverySetBindingError(
                f"{context} does not bind the exact recovery capsule"
            )
        if (
            receipt.bytes_read_back != binding.payload.immutable_prefix_size_bytes
            or receipt.readback_sha256 != binding.payload.immutable_prefix_sha256
        ):
            raise Nano3RecoverySetBindingError(
                f"{context} does not bind the exact immutable payload-prefix readback"
            )

    _validate_unique([item.receipt_id for item in binding.receipts], "receipt IDs")
    _validate_unique([item.receipt_sha256 for item in binding.receipts], "receipt hashes")
    _validate_unique([item.medium_asset_id for item in binding.receipts], "medium asset IDs")
    _validate_unique(
        [item.medium_hardware_identity_digest for item in binding.receipts],
        "medium hardware identity digests",
    )
    _validate_unique([item.session_id for item in binding.receipts], "session IDs")
    _validate_unique([item.fixture_counter for item in binding.receipts], "fixture counters")
    if binding.receipts[0].fixture_counter != (binding.predecessor_checkpoint.fixture_counter + 1):
        raise Nano3RecoverySetBindingError(
            "recovery-set first counter must advance predecessor checkpoint by exactly one"
        )
    for previous, current in zip(binding.receipts, binding.receipts[1:]):
        if current.fixture_counter != previous.fixture_counter + 1:
            raise Nano3RecoverySetBindingError(
                "recovery-set receipts must be canonical exact +1 counter order"
            )
        if (
            current.issued_at_utc < previous.issued_at_utc
            or current.verified_at_utc < previous.verified_at_utc
            or current.expires_at_utc < previous.expires_at_utc
        ):
            raise Nano3RecoverySetBindingError(
                "recovery-set receipt chronology must be monotonic in counter order"
            )
    if binding.current_checkpoint.fixture_counter != binding.receipts[-1].fixture_counter:
        raise Nano3RecoverySetBindingError(
            "current checkpoint counter must equal final receipt counter"
        )


def _binding_mapping(binding: Nano3RecoverySetBinding) -> Dict[str, object]:
    return {
        "schema": binding.schema,
        "domain": binding.domain,
        "capsule_sha256": binding.capsule_sha256,
        "capsule_policy": {
            "policy_sha256": binding.capsule_policy.policy_sha256,
            "fields": _capsule_policy_fields_mapping(binding.capsule_policy.fields),
        },
        "payload": {
            "format": binding.payload.format,
            "profile": binding.payload.profile,
            "index_schema": binding.payload.index_schema,
            "immutable_prefix_sha256": binding.payload.immutable_prefix_sha256,
            "immutable_prefix_size_bytes": binding.payload.immutable_prefix_size_bytes,
            "receipt_journal_offset": binding.payload.receipt_journal_offset,
            "receipt_journal_size_bytes": binding.payload.receipt_journal_size_bytes,
        },
        "redundancy": {
            "minimum_required_copies": binding.redundancy.minimum_required_copies,
            "receipt_reference_count": binding.redundancy.receipt_reference_count,
        },
        "campaign": {
            "campaign_id": binding.campaign.campaign_id,
            "fixture_asset_id": binding.campaign.fixture_asset_id,
            "fixture_key_id": binding.campaign.fixture_key_id,
            "host_challenge": binding.campaign.host_challenge,
            "counter_domain": binding.campaign.counter_domain,
        },
        "predecessor_checkpoint": {
            "checkpoint_id": binding.predecessor_checkpoint.checkpoint_id,
            "checkpoint_sha256": binding.predecessor_checkpoint.checkpoint_sha256,
            "campaign_id": binding.predecessor_checkpoint.campaign_id,
            "fixture_asset_id": binding.predecessor_checkpoint.fixture_asset_id,
            "fixture_key_id": binding.predecessor_checkpoint.fixture_key_id,
            "host_challenge": binding.predecessor_checkpoint.host_challenge,
            "counter_domain": binding.predecessor_checkpoint.counter_domain,
            "fixture_counter": binding.predecessor_checkpoint.fixture_counter,
        },
        "current_checkpoint": {
            "checkpoint_id": binding.current_checkpoint.checkpoint_id,
            "checkpoint_sha256": binding.current_checkpoint.checkpoint_sha256,
            "campaign_id": binding.current_checkpoint.campaign_id,
            "fixture_asset_id": binding.current_checkpoint.fixture_asset_id,
            "fixture_key_id": binding.current_checkpoint.fixture_key_id,
            "host_challenge": binding.current_checkpoint.host_challenge,
            "counter_domain": binding.current_checkpoint.counter_domain,
            "fixture_counter": binding.current_checkpoint.fixture_counter,
        },
        "receipts": [
            {
                "receipt_id": receipt.receipt_id,
                "receipt_sha256": receipt.receipt_sha256,
                "capsule_sha256": receipt.capsule_sha256,
                "bytes_read_back": receipt.bytes_read_back,
                "readback_sha256": receipt.readback_sha256,
                "campaign_id": receipt.campaign_id,
                "medium_asset_id": receipt.medium_asset_id,
                "medium_hardware_identity_digest": (receipt.medium_hardware_identity_digest),
                "session_id": receipt.session_id,
                "fixture_asset_id": receipt.fixture_asset_id,
                "host_challenge": receipt.host_challenge,
                "counter_domain": receipt.counter_domain,
                "fixture_counter": receipt.fixture_counter,
                "fixture_key_id": receipt.fixture_key_id,
                "issued_at_utc": receipt.issued_at_utc,
                "verified_at_utc": receipt.verified_at_utc,
                "expires_at_utc": receipt.expires_at_utc,
            }
            for receipt in binding.receipts
        ],
    }


def _binding_from_expected(
    expected: Nano3RecoverySetExpectedBindings,
) -> Nano3RecoverySetBinding:
    if not isinstance(expected, Nano3RecoverySetExpectedBindings):
        raise Nano3RecoverySetBindingError(
            "recovery-set verification requires typed independent expected bindings"
        )
    if not isinstance(expected.receipts, tuple) or not all(
        isinstance(item, Nano3RecoverySetReceiptReference) for item in expected.receipts
    ):
        raise Nano3RecoverySetBindingError(
            "expected recovery-set receipt references must be typed tuple"
        )
    return Nano3RecoverySetBinding(
        schema=NANO3_RECOVERY_SET_BINDING_SCHEMA,
        domain=NANO3_RECOVERY_SET_BINDING_DOMAIN,
        capsule_sha256=expected.capsule_sha256,
        capsule_policy=expected.capsule_policy,
        payload=expected.payload,
        redundancy=Nano3RecoverySetRedundancy(
            minimum_required_copies=expected.minimum_required_copies,
            receipt_reference_count=len(expected.receipts),
        ),
        campaign=expected.campaign,
        predecessor_checkpoint=expected.predecessor_checkpoint,
        current_checkpoint=expected.current_checkpoint,
        receipts=expected.receipts,
    )


def build_nano3_recovery_set_binding(
    *, expected_bindings: Nano3RecoverySetExpectedBindings
) -> bytes:
    """Build canonical bytes after validating the complete independent set."""

    binding = _binding_from_expected(expected_bindings)
    _validate_binding(binding)
    return _canonical_bytes(_binding_mapping(binding), "recovery-set binding")


def parse_nano3_recovery_set_binding(record_bytes: bytes) -> Nano3RecoverySetBinding:
    """Parse one strict closed-schema canonical recovery-set record."""

    if not isinstance(record_bytes, bytes):
        raise Nano3RecoverySetBindingError("recovery-set binding must be supplied as bytes")
    if not 0 < len(record_bytes) <= NANO3_RECOVERY_SET_BINDING_MAX_BYTES:
        raise Nano3RecoverySetBindingError("recovery-set binding size is outside admitted bound")
    try:
        decoded = record_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise Nano3RecoverySetBindingError("recovery-set binding must be ASCII") from exc
    try:
        value = json.loads(
            decoded,
            object_pairs_hook=_duplicate_rejector("recovery-set binding"),
            parse_float=_reject_non_integer,
            parse_constant=_reject_non_integer,
        )
    except Nano3RecoverySetBindingError:
        raise
    except RecursionError as exc:
        raise Nano3RecoverySetBindingError(
            "recovery-set binding exceeds admitted JSON nesting depth"
        ) from exc
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise Nano3RecoverySetBindingError(f"cannot parse recovery-set binding: {exc}") from exc
    root = _require_object(value, "recovery-set binding")
    if _canonical_bytes(root, "recovery-set binding") != record_bytes:
        raise Nano3RecoverySetBindingError(
            "recovery-set binding is not canonical deterministic ASCII JSON"
        )
    _require_exact_keys(
        root,
        (
            "schema",
            "domain",
            "capsule_sha256",
            "capsule_policy",
            "payload",
            "redundancy",
            "campaign",
            "predecessor_checkpoint",
            "current_checkpoint",
            "receipts",
        ),
        "recovery-set binding",
    )
    raw_receipts = _require_array(root["receipts"], "recovery-set binding.receipts")
    binding = Nano3RecoverySetBinding(
        schema=_require_text(root["schema"], "recovery-set binding.schema"),
        domain=_require_text(root["domain"], "recovery-set binding.domain"),
        capsule_sha256=_require_sha256(
            root["capsule_sha256"], "recovery-set binding.capsule_sha256"
        ),
        capsule_policy=_parse_capsule_policy(root["capsule_policy"]),
        payload=_parse_payload(root["payload"]),
        redundancy=_parse_redundancy(root["redundancy"]),
        campaign=_parse_campaign(root["campaign"]),
        predecessor_checkpoint=_parse_checkpoint(
            root["predecessor_checkpoint"],
            "recovery-set binding.predecessor_checkpoint",
        ),
        current_checkpoint=_parse_checkpoint(
            root["current_checkpoint"], "recovery-set binding.current_checkpoint"
        ),
        receipts=tuple(
            _parse_receipt_reference(item, index) for index, item in enumerate(raw_receipts)
        ),
    )
    _validate_binding(binding)
    return binding


def nano3_recovery_set_binding_sha256(record_bytes: bytes) -> str:
    """Return the v1 domain-separated digest of canonical binding bytes."""

    parse_nano3_recovery_set_binding(record_bytes)
    return hashlib.sha256(_BINDING_HASH_PREFIX + record_bytes).hexdigest()


def verify_nano3_recovery_set_binding(
    *,
    record_bytes: bytes,
    expected_bindings: Nano3RecoverySetExpectedBindings,
    verification_mode: str,
    verification_time_utc: Optional[int] = None,
    independent_current_checkpoint: Optional[Nano3RecoverySetCounterCheckpoint] = None,
) -> Nano3RecoverySetBindingFacts:
    """Verify exact bytes in caller-asserted-current or historical mode.

    This pure verifier does not verify raw receipt signatures or establish that
    the supplied checkpoint is fixture-durable. A later composite must reverify
    those external facts before treating this structural record as evidence.
    """

    binding = parse_nano3_recovery_set_binding(record_bytes)
    expected = _binding_from_expected(expected_bindings)
    _validate_binding(expected)
    if binding != expected:
        raise Nano3RecoverySetBindingError(
            "recovery-set binding does not match independent expected bindings"
        )
    mode = _require_text(verification_mode, "verification_mode")
    actual_time: Optional[int]
    if mode == NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL:
        actual_time = _require_integer(verification_time_utc, "verification_time_utc")
        if not isinstance(independent_current_checkpoint, Nano3RecoverySetCounterCheckpoint):
            raise Nano3RecoverySetBindingError(
                "caller-asserted structural verification requires typed current checkpoint"
            )
        _validate_checkpoint(independent_current_checkpoint, campaign=binding.campaign)
        if independent_current_checkpoint != binding.current_checkpoint:
            raise Nano3RecoverySetBindingError(
                "caller-asserted current checkpoint does not match bound structural state"
            )
        for index, receipt in enumerate(binding.receipts):
            _validate_caller_asserted_freshness(
                receipt,
                verification_time_utc=actual_time,
                context=f"recovery-set binding.receipts[{index}]",
            )
    elif mode == NANO3_RECOVERY_SET_MODE_HISTORICAL:
        if verification_time_utc is not None or independent_current_checkpoint is not None:
            raise Nano3RecoverySetBindingError(
                "historical verification accepts no current structural time/checkpoint"
            )
        actual_time = None
    else:
        raise Nano3RecoverySetBindingError("verification_mode is not admitted")
    return Nano3RecoverySetBindingFacts(
        binding=binding,
        record_sha256=hashlib.sha256(record_bytes).hexdigest(),
        binding_sha256=hashlib.sha256(_BINDING_HASH_PREFIX + record_bytes).hexdigest(),
        verification_mode=mode,
        verification_time_utc=actual_time,
        predecessor_checkpoint=binding.predecessor_checkpoint,
        current_checkpoint=binding.current_checkpoint,
        first_fixture_counter=binding.receipts[0].fixture_counter,
        last_fixture_counter=binding.receipts[-1].fixture_counter,
        receipt_sha256s=tuple(item.receipt_sha256 for item in binding.receipts),
    )


__all__ = [
    "NANO3_RECOVERY_SET_BINDING_SCHEMA",
    "NANO3_RECOVERY_SET_BINDING_DOMAIN",
    "NANO3_RECOVERY_SET_BINDING_MAX_BYTES",
    "NANO3_RECOVERY_SET_MINIMUM_COPIES",
    "NANO3_RECOVERY_SET_MAXIMUM_COPIES",
    "NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MIN_BYTES",
    "NANO3_RECOVERY_SET_MEDIUM_PAYLOAD_MAX_BYTES",
    "NANO3_RECOVERY_SET_PAYLOAD_FORMAT",
    "NANO3_RECOVERY_SET_PAYLOAD_PROFILE",
    "NANO3_RECOVERY_SET_PAYLOAD_INDEX_SCHEMA",
    "NANO3_RECOVERY_SET_PAYLOAD_ALIGNMENT_BYTES",
    "NANO3_RECOVERY_SET_JOURNAL_MIN_BYTES",
    "NANO3_RECOVERY_SET_JOURNAL_MAX_BYTES",
    "NANO3_RECOVERY_SET_CAPSULE_POLICY_DIGEST_DOMAIN",
    "NANO3_RECOVERY_SET_INDEPENDENCE_CLASS",
    "NANO3_RECOVERY_SET_MAX_RECEIPT_TTL_SECONDS",
    "NANO3_RECOVERY_SET_MAX_RECEIPT_AGE_SECONDS",
    "NANO3_RECOVERY_SET_CLOCK_SKEW_SECONDS",
    "NANO3_RECOVERY_SET_MODE_CALLER_ASSERTED_CURRENT_STRUCTURAL",
    "NANO3_RECOVERY_SET_MODE_HISTORICAL",
    "Nano3RecoverySetBindingError",
    "Nano3RecoverySetPayloadBinding",
    "Nano3RecoverySetCapsulePolicyFields",
    "Nano3RecoverySetCapsulePolicyBinding",
    "Nano3RecoverySetRedundancy",
    "Nano3RecoverySetCampaign",
    "Nano3RecoverySetCounterCheckpoint",
    "Nano3RecoverySetReceiptReference",
    "Nano3RecoverySetBinding",
    "Nano3RecoverySetExpectedBindings",
    "Nano3RecoverySetBindingFacts",
    "canonical_nano3_recovery_set_binding_bytes",
    "nano3_recovery_capsule_policy_sha256",
    "build_nano3_recovery_capsule_policy_binding",
    "build_nano3_recovery_set_binding",
    "parse_nano3_recovery_set_binding",
    "nano3_recovery_set_binding_sha256",
    "verify_nano3_recovery_set_binding",
]
