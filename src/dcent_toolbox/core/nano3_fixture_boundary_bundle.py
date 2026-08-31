# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Canonical input bundle and pinned adapter for erase-boundary v2.

The mutation request stages the boundary record, signature, observer key, and
this complete canonical bundle as separate content-addressed objects.  The
fixture parses the bundle into the exact typed raw carriers expected by the
existing full verifier and invokes that verifier immediately before persisting
the mutation latch.

The bundle never derives expected bindings from a boundary record.  It carries
an independently prepared typed projection, and the adapter additionally pins
the trust-profile digest, observer key, fixture/controller, and Nano 3 identity
in its immutable deployment profile.  Production still has to protect the
content-provisioning ceremony and controller filesystem; this module proves
only exact staged-byte consistency and verifier invocation.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass, field, fields, is_dataclass
from functools import lru_cache
from types import MappingProxyType
from typing import Callable, Dict, Mapping, Tuple, get_args, get_origin, get_type_hints

from dcent_toolbox.core.k230_release_manifest_v6 import (
    K230ReleaseManifestV6ExpectedBindings,
)
from dcent_toolbox.core.nano3_deployment_permit_v3 import (
    Nano3DeploymentPermitV3ExpectedBindings,
)
from dcent_toolbox.core.nano3_fixture_agent import (
    Nano3FixtureHeldSessionFacts,
)
from dcent_toolbox.core.nano3_fixture_contact_readiness import (
    Nano3FixtureContactReadinessExpectedBindings,
)
from dcent_toolbox.core.nano3_fixture_erase_boundary import (
    NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
    NANO3_FIXTURE_ERASE_BOUNDARY_MAX_RECORD_BYTES,
    NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
    NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS,
    NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
    Nano3EraseBoundaryCheckpointRawInput,
    Nano3EraseBoundaryContactRawInputs,
    Nano3EraseBoundaryFirstUsbRawInputs,
    Nano3EraseBoundaryFutureRawInput,
    Nano3FixtureEraseBoundaryError,
    Nano3FixtureEraseBoundaryExpectedBindings,
    Nano3FixtureEraseBoundaryVerification,
    verify_nano3_fixture_erase_boundary,
)
from dcent_toolbox.core.nano3_fixture_first_usb import (
    Nano3FixtureFirstUsbExpectedBindings,
)
from dcent_toolbox.core.nano3_fixture_fresh_safety import (
    Nano3FixtureFreshSafetyExpectedBindings,
)
from dcent_toolbox.core.nano3_fixture_live_usb_custody import (
    Nano3FixtureLiveUsbCustodyExpectedBindings,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES,
    NANO3_FIXTURE_MUTATION_ARTIFACT_MAX_BYTES,
    NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES,
    NANO3_FIXTURE_MUTATION_PRESERVED_RANGES,
    Nano3FixtureMutationArtifact,
    Nano3FixtureMutationRequest,
    Nano3FixtureMutationWriteStep,
)
from dcent_toolbox.core.nano3_fixture_run_receipt_v2 import (
    Nano3FixtureRunReceiptV2ExpectedBindings,
)
from dcent_toolbox.core.nano3_global_consumption_request_v2 import (
    Nano3GlobalConsumptionRequestV2ExpectedBindings,
)
from dcent_toolbox.core.nano3_global_consumption_v2 import (
    Nano3GlobalConsumptionV2ExpectedBindings,
)
from dcent_toolbox.core.nano3_production_qualification_v2 import (
    Nano3ProductionQualificationV2ExpectedBindings,
)
from dcent_toolbox.core.nano3_protected_coexistence_evidence_v2 import (
    Nano3ProtectedEvidenceV2ExpectedBindings,
)
from dcent_toolbox.core.nano3_protected_coexistence_proof_v3 import (
    Nano3ProtectedCoexistenceProofV3ExpectedBindings,
)


NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_SCHEMA = (
    "dcent.nano3.fixture-erase-boundary-input-bundle.v1"
)
NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_BYTES = NANO3_FIXTURE_MUTATION_ARTIFACT_MAX_BYTES[
    "fixture-erase-boundary-input-bundle"
]
NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_DEPTH = 64
NANO3_FIXTURE_ERASE_BOUNDARY_ADAPTER_PROFILE_SCHEMA = (
    "dcent.nano3.fixture-erase-boundary-adapter-profile.v1"
)

_RAW_RECORD_MAX_BYTES = max(
    NANO3_FIXTURE_ERASE_BOUNDARY_MAX_RECORD_BYTES,
    NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
)

_FUTURE_BINDING_TYPES: Mapping[str, type] = MappingProxyType(
    {
        "release-manifest": K230ReleaseManifestV6ExpectedBindings,
        "deployment-permit": Nano3DeploymentPermitV3ExpectedBindings,
        "production-qualification": Nano3ProductionQualificationV2ExpectedBindings,
        "protected-coexistence-evidence": Nano3ProtectedEvidenceV2ExpectedBindings,
        "fixture-run-receipt": Nano3FixtureRunReceiptV2ExpectedBindings,
        "protected-coexistence-proof": (Nano3ProtectedCoexistenceProofV3ExpectedBindings),
        "global-consumption-request": Nano3GlobalConsumptionRequestV2ExpectedBindings,
        "global-consumption-receipt": Nano3GlobalConsumptionV2ExpectedBindings,
        "fresh-safety-acquisition": Nano3FixtureFreshSafetyExpectedBindings,
        "live-usb-custody": Nano3FixtureLiveUsbCustodyExpectedBindings,
    }
)

_STRUCTURAL_SUCCESS_FIELDS = (
    "release_v6_verified",
    "deployment_permit_v3_verified",
    "production_qualification_v2_verified",
    "protected_evidence_v2_verified",
    "fixture_run_receipt_v2_verified",
    "protected_proof_v3_verified",
    "global_consumption_request_v2_verified",
    "global_consumption_v2_verified",
    "live_usb_custody_verified",
    "fresh_safety_signature_verified",
)


class Nano3FixtureBoundaryBundleError(RuntimeError):
    """The staged complete erase-boundary input bundle failed closed."""


@dataclass(frozen=True)
class Nano3FixtureEraseBoundaryInputBundle:
    boundary_expected_bindings: Nano3FixtureEraseBoundaryExpectedBindings
    contact_inputs: Nano3EraseBoundaryContactRawInputs
    first_usb_inputs: Nano3EraseBoundaryFirstUsbRawInputs
    predecessor_checkpoint: Nano3EraseBoundaryCheckpointRawInput
    current_checkpoint: Nano3EraseBoundaryCheckpointRawInput
    future_inputs: Tuple[Nano3EraseBoundaryFutureRawInput, ...]
    trusted_time_proven: bool = field(default=False, init=False)
    content_provisioning_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureEraseBoundaryAdapterProfile:
    schema: str
    fixture_asset_id: str
    controller_firmware_sha256: str
    boundary_trust_profile_sha256: str
    boundary_observer_public_key_sha256: str
    target_profile: str
    fingerprint_profile_revision: str
    accepted_stock_revision: str
    hardware_revision: str
    manufacturer: str
    trusted_profile_custody_proven: bool = field(default=False, init=False)
    physical_fixture_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureBoundaryClock = Callable[[], int]


def _canonical(value: Mapping[str, object]) -> bytes:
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
    except (TypeError, ValueError) as exc:
        raise Nano3FixtureBoundaryBundleError(
            f"boundary input bundle is not canonical JSON data: {exc}"
        ) from exc


def _keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureBoundaryBundleError(f"{context} has unknown or missing fields")


def _mapping(value: object, context: str) -> Mapping[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureBoundaryBundleError(f"{context} must be an object")
    return value


def _array(value: object, context: str) -> Tuple[object, ...]:
    if not isinstance(value, list):
        raise Nano3FixtureBoundaryBundleError(f"{context} must be an array")
    return tuple(value)


def _json_depth(value: object) -> int:
    maximum = 0
    pending = [(value, 1)]
    while pending:
        item, depth = pending.pop()
        maximum = max(maximum, depth)
        if type(item) is dict:
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
    return maximum


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureBoundaryBundleError(
                "boundary input bundle contains duplicate JSON keys"
            )
        result[key] = value
    return result


@lru_cache(maxsize=None)
def _init_type_hints(value_type: type) -> Mapping[str, object]:
    hints = get_type_hints(value_type)
    return MappingProxyType(
        {item.name: hints[item.name] for item in fields(value_type) if item.init}
    )


def _encode_typed(value: object, expected_type: object, context: str) -> object:
    origin = get_origin(expected_type)
    if origin is tuple:
        if type(value) is not tuple:
            raise Nano3FixtureBoundaryBundleError(f"{context} must be an exact tuple")
        arguments = get_args(expected_type)
        if len(arguments) == 2 and arguments[1] is Ellipsis:
            return [
                _encode_typed(item, arguments[0], f"{context}[{index}]")
                for index, item in enumerate(value)
            ]
        if len(value) != len(arguments):
            raise Nano3FixtureBoundaryBundleError(f"{context} has the wrong fixed tuple length")
        return [
            _encode_typed(item, item_type, f"{context}[{index}]")
            for index, (item, item_type) in enumerate(zip(value, arguments))
        ]
    if isinstance(expected_type, type) and is_dataclass(expected_type):
        if type(value) is not expected_type:
            raise Nano3FixtureBoundaryBundleError(
                f"{context} must be exact {expected_type.__name__}"
            )
        return {
            name: _encode_typed(getattr(value, name), field_type, f"{context}.{name}")
            for name, field_type in _init_type_hints(expected_type).items()
        }
    if expected_type in (str, int, bool):
        if type(value) is not expected_type:
            raise Nano3FixtureBoundaryBundleError(
                f"{context} must be exact {expected_type.__name__}"
            )
        return value
    raise Nano3FixtureBoundaryBundleError(f"{context} uses an unsupported typed-binding field")


def _decode_typed(value: object, expected_type: object, context: str) -> object:
    origin = get_origin(expected_type)
    if origin is tuple:
        raw = _array(value, context)
        arguments = get_args(expected_type)
        if len(arguments) == 2 and arguments[1] is Ellipsis:
            return tuple(
                _decode_typed(item, arguments[0], f"{context}[{index}]")
                for index, item in enumerate(raw)
            )
        if len(raw) != len(arguments):
            raise Nano3FixtureBoundaryBundleError(f"{context} has the wrong fixed tuple length")
        return tuple(
            _decode_typed(item, item_type, f"{context}[{index}]")
            for index, (item, item_type) in enumerate(zip(raw, arguments))
        )
    if isinstance(expected_type, type) and is_dataclass(expected_type):
        raw = _mapping(value, context)
        hints = _init_type_hints(expected_type)
        _keys(raw, set(hints), context)
        return expected_type(
            **{
                name: _decode_typed(raw[name], field_type, f"{context}.{name}")
                for name, field_type in hints.items()
            }
        )
    if expected_type in (str, int, bool):
        if type(value) is not expected_type:
            raise Nano3FixtureBoundaryBundleError(
                f"{context} must be exact {expected_type.__name__}"
            )
        return value
    raise Nano3FixtureBoundaryBundleError(f"{context} uses an unsupported typed-binding field")


def _encode_bytes(
    value: object,
    context: str,
    *,
    maximum_bytes: int,
    exact_bytes: int | None = None,
) -> str:
    if type(value) is not bytes:
        raise Nano3FixtureBoundaryBundleError(f"{context} must be immutable bytes")
    if exact_bytes is not None:
        admitted = len(value) == exact_bytes
    else:
        admitted = 0 < len(value) <= maximum_bytes
    if not admitted:
        raise Nano3FixtureBoundaryBundleError(f"{context} has an invalid byte length")
    return base64.b64encode(value).decode("ascii")


def _decode_bytes(
    value: object,
    context: str,
    *,
    maximum_bytes: int,
    exact_bytes: int | None = None,
) -> bytes:
    if type(value) is not str or not value:
        raise Nano3FixtureBoundaryBundleError(f"{context} must be canonical base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (TypeError, ValueError, binascii.Error) as exc:
        raise Nano3FixtureBoundaryBundleError(f"{context} must be canonical base64") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise Nano3FixtureBoundaryBundleError(f"{context} base64 is not canonical")
    if exact_bytes is not None:
        admitted = len(decoded) == exact_bytes
    else:
        admitted = 0 < len(decoded) <= maximum_bytes
    if not admitted:
        raise Nano3FixtureBoundaryBundleError(f"{context} has an invalid byte length")
    return decoded


def _encode_checkpoint(value: Nano3EraseBoundaryCheckpointRawInput) -> Dict[str, object]:
    if type(value) is not Nano3EraseBoundaryCheckpointRawInput:
        raise Nano3FixtureBoundaryBundleError("exact checkpoint carrier is required")
    return {
        "record_b64": _encode_bytes(
            value.record_bytes,
            "checkpoint record",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        "signature_b64": _encode_bytes(
            value.signature,
            "checkpoint signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        "public_key_b64": _encode_bytes(
            value.public_key,
            "checkpoint public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
    }


def _decode_checkpoint(value: object, context: str) -> Nano3EraseBoundaryCheckpointRawInput:
    raw = _mapping(value, context)
    _keys(raw, {"public_key_b64", "record_b64", "signature_b64"}, context)
    return Nano3EraseBoundaryCheckpointRawInput(
        record_bytes=_decode_bytes(
            raw["record_b64"],
            f"{context}.record_b64",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        signature=_decode_bytes(
            raw["signature_b64"],
            f"{context}.signature_b64",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        public_key=_decode_bytes(
            raw["public_key_b64"],
            f"{context}.public_key_b64",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
    )


def _encode_contact(value: Nano3EraseBoundaryContactRawInputs) -> Dict[str, object]:
    if type(value) is not Nano3EraseBoundaryContactRawInputs:
        raise Nano3FixtureBoundaryBundleError("exact contact raw carrier is required")
    if not (
        type(value.recovery_medium_evidence_bytes) is tuple
        and type(value.recovery_medium_evidence_signatures) is tuple
        and type(value.recovery_medium_evidence_public_keys) is tuple
        and len(value.recovery_medium_evidence_bytes)
        == len(value.recovery_medium_evidence_signatures)
        == len(value.recovery_medium_evidence_public_keys)
        == 2
    ):
        raise Nano3FixtureBoundaryBundleError(
            "contact recovery evidence requires exactly two aligned tuples"
        )
    return {
        "record_b64": _encode_bytes(
            value.record_bytes, "contact record", maximum_bytes=_RAW_RECORD_MAX_BYTES
        ),
        "signature_b64": _encode_bytes(
            value.signature,
            "contact signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        "public_key_b64": _encode_bytes(
            value.public_key,
            "contact public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        "expected_bindings": _encode_typed(
            value.expected_bindings,
            Nano3FixtureContactReadinessExpectedBindings,
            "contact expected bindings",
        ),
        "predecessor_checkpoint_b64": _encode_bytes(
            value.predecessor_checkpoint_bytes,
            "contact predecessor checkpoint",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        "predecessor_checkpoint_signature_b64": _encode_bytes(
            value.predecessor_checkpoint_signature,
            "contact predecessor checkpoint signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        "predecessor_checkpoint_public_key_b64": _encode_bytes(
            value.predecessor_checkpoint_public_key,
            "contact predecessor checkpoint public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        "safety_evidence_b64": _encode_bytes(
            value.safety_evidence_bytes,
            "contact safety evidence",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        "safety_evidence_signature_b64": _encode_bytes(
            value.safety_evidence_signature,
            "contact safety signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        "safety_evidence_public_key_b64": _encode_bytes(
            value.safety_evidence_public_key,
            "contact safety public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        "recovery_set_binding_b64": _encode_bytes(
            value.recovery_set_binding_bytes,
            "contact recovery-set binding",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        "recovery_media_evidence_b64": [
            _encode_bytes(
                item,
                f"contact recovery evidence {index}",
                maximum_bytes=_RAW_RECORD_MAX_BYTES,
            )
            for index, item in enumerate(value.recovery_medium_evidence_bytes)
        ],
        "recovery_media_signatures_b64": [
            _encode_bytes(
                item,
                f"contact recovery signature {index}",
                maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
                exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            )
            for index, item in enumerate(value.recovery_medium_evidence_signatures)
        ],
        "recovery_media_public_keys_b64": [
            _encode_bytes(
                item,
                f"contact recovery key {index}",
                maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
                exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            )
            for index, item in enumerate(value.recovery_medium_evidence_public_keys)
        ],
    }


_CONTACT_FIELDS = {
    "expected_bindings",
    "predecessor_checkpoint_b64",
    "predecessor_checkpoint_public_key_b64",
    "predecessor_checkpoint_signature_b64",
    "public_key_b64",
    "record_b64",
    "recovery_media_evidence_b64",
    "recovery_media_public_keys_b64",
    "recovery_media_signatures_b64",
    "recovery_set_binding_b64",
    "safety_evidence_b64",
    "safety_evidence_public_key_b64",
    "safety_evidence_signature_b64",
    "signature_b64",
}


def _decode_aligned_bytes(
    value: object,
    context: str,
    *,
    maximum_bytes: int,
    exact_bytes: int | None = None,
) -> Tuple[bytes, bytes]:
    raw = _array(value, context)
    if len(raw) != 2:
        raise Nano3FixtureBoundaryBundleError(f"{context} must contain exactly two")
    decoded = tuple(
        _decode_bytes(
            item,
            f"{context}[{index}]",
            maximum_bytes=maximum_bytes,
            exact_bytes=exact_bytes,
        )
        for index, item in enumerate(raw)
    )
    return decoded[0], decoded[1]


def _decode_contact(value: object) -> Nano3EraseBoundaryContactRawInputs:
    raw = _mapping(value, "contact_inputs")
    _keys(raw, _CONTACT_FIELDS, "contact_inputs")
    return Nano3EraseBoundaryContactRawInputs(
        record_bytes=_decode_bytes(
            raw["record_b64"], "contact record", maximum_bytes=_RAW_RECORD_MAX_BYTES
        ),
        signature=_decode_bytes(
            raw["signature_b64"],
            "contact signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        public_key=_decode_bytes(
            raw["public_key_b64"],
            "contact public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        expected_bindings=_decode_typed(
            raw["expected_bindings"],
            Nano3FixtureContactReadinessExpectedBindings,
            "contact expected bindings",
        ),
        predecessor_checkpoint_bytes=_decode_bytes(
            raw["predecessor_checkpoint_b64"],
            "contact predecessor checkpoint",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        predecessor_checkpoint_signature=_decode_bytes(
            raw["predecessor_checkpoint_signature_b64"],
            "contact predecessor signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        predecessor_checkpoint_public_key=_decode_bytes(
            raw["predecessor_checkpoint_public_key_b64"],
            "contact predecessor key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        safety_evidence_bytes=_decode_bytes(
            raw["safety_evidence_b64"],
            "contact safety evidence",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        safety_evidence_signature=_decode_bytes(
            raw["safety_evidence_signature_b64"],
            "contact safety signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        safety_evidence_public_key=_decode_bytes(
            raw["safety_evidence_public_key_b64"],
            "contact safety key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        recovery_set_binding_bytes=_decode_bytes(
            raw["recovery_set_binding_b64"],
            "contact recovery-set binding",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        recovery_medium_evidence_bytes=_decode_aligned_bytes(
            raw["recovery_media_evidence_b64"],
            "contact recovery evidence",
            maximum_bytes=_RAW_RECORD_MAX_BYTES,
        ),
        recovery_medium_evidence_signatures=_decode_aligned_bytes(
            raw["recovery_media_signatures_b64"],
            "contact recovery signatures",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        recovery_medium_evidence_public_keys=_decode_aligned_bytes(
            raw["recovery_media_public_keys_b64"],
            "contact recovery keys",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
    )


def _encode_first_usb(value: Nano3EraseBoundaryFirstUsbRawInputs) -> Dict[str, object]:
    if type(value) is not Nano3EraseBoundaryFirstUsbRawInputs:
        raise Nano3FixtureBoundaryBundleError("exact first-USB raw carrier is required")
    return {
        "record_b64": _encode_bytes(
            value.record_bytes, "first-USB record", maximum_bytes=_RAW_RECORD_MAX_BYTES
        ),
        "signature_b64": _encode_bytes(
            value.signature,
            "first-USB signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        "public_key_b64": _encode_bytes(
            value.public_key,
            "first-USB public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        "expected_bindings": _encode_typed(
            value.expected_bindings,
            Nano3FixtureFirstUsbExpectedBindings,
            "first-USB expected bindings",
        ),
    }


def _decode_first_usb(value: object) -> Nano3EraseBoundaryFirstUsbRawInputs:
    raw = _mapping(value, "first_usb_inputs")
    _keys(
        raw,
        {"expected_bindings", "public_key_b64", "record_b64", "signature_b64"},
        "first_usb_inputs",
    )
    return Nano3EraseBoundaryFirstUsbRawInputs(
        record_bytes=_decode_bytes(
            raw["record_b64"], "first-USB record", maximum_bytes=_RAW_RECORD_MAX_BYTES
        ),
        signature=_decode_bytes(
            raw["signature_b64"],
            "first-USB signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        public_key=_decode_bytes(
            raw["public_key_b64"],
            "first-USB public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        expected_bindings=_decode_typed(
            raw["expected_bindings"],
            Nano3FixtureFirstUsbExpectedBindings,
            "first-USB expected bindings",
        ),
    )


def _encode_future(value: Nano3EraseBoundaryFutureRawInput) -> Dict[str, object]:
    if type(value) is not Nano3EraseBoundaryFutureRawInput:
        raise Nano3FixtureBoundaryBundleError("exact future raw carrier is required")
    expected_type = _FUTURE_BINDING_TYPES.get(value.role)
    if expected_type is None:
        raise Nano3FixtureBoundaryBundleError("future raw role is unsupported")
    return {
        "role": value.role,
        "record_b64": _encode_bytes(
            value.record_bytes,
            f"future {value.role} record",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
        ),
        "signature_b64": _encode_bytes(
            value.signature,
            f"future {value.role} signature",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        "public_key_b64": _encode_bytes(
            value.public_key,
            f"future {value.role} public key",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        "expected_bindings": _encode_typed(
            value.expected_bindings,
            expected_type,
            f"future {value.role} expected bindings",
        ),
    }


def _decode_future(value: object, expected_role: str) -> Nano3EraseBoundaryFutureRawInput:
    context = f"future_inputs[{expected_role}]"
    raw = _mapping(value, context)
    _keys(
        raw,
        {"expected_bindings", "public_key_b64", "record_b64", "role", "signature_b64"},
        context,
    )
    if raw["role"] != expected_role:
        raise Nano3FixtureBoundaryBundleError("future input role/order mismatch")
    expected_type = _FUTURE_BINDING_TYPES[expected_role]
    return Nano3EraseBoundaryFutureRawInput(
        role=expected_role,
        record_bytes=_decode_bytes(
            raw["record_b64"],
            f"{context}.record_b64",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_MAX_OPAQUE_RECORD_BYTES,
        ),
        signature=_decode_bytes(
            raw["signature_b64"],
            f"{context}.signature_b64",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_SIGNATURE_BYTES,
        ),
        public_key=_decode_bytes(
            raw["public_key_b64"],
            f"{context}.public_key_b64",
            maximum_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
            exact_bytes=NANO3_FIXTURE_ERASE_BOUNDARY_PUBLIC_KEY_BYTES,
        ),
        expected_bindings=_decode_typed(
            raw["expected_bindings"],
            expected_type,
            f"{context}.expected_bindings",
        ),
    )


def build_nano3_fixture_erase_boundary_input_bundle(
    *,
    boundary_expected_bindings: Nano3FixtureEraseBoundaryExpectedBindings,
    contact_inputs: Nano3EraseBoundaryContactRawInputs,
    first_usb_inputs: Nano3EraseBoundaryFirstUsbRawInputs,
    predecessor_checkpoint: Nano3EraseBoundaryCheckpointRawInput,
    current_checkpoint: Nano3EraseBoundaryCheckpointRawInput,
    future_inputs: Tuple[Nano3EraseBoundaryFutureRawInput, ...],
) -> bytes:
    """Build exact canonical staged bytes from already independent inputs."""

    if type(boundary_expected_bindings) is not Nano3FixtureEraseBoundaryExpectedBindings:
        raise Nano3FixtureBoundaryBundleError("exact boundary expected bindings are required")
    if type(future_inputs) is not tuple or any(
        type(item) is not Nano3EraseBoundaryFutureRawInput for item in future_inputs
    ):
        raise Nano3FixtureBoundaryBundleError("future inputs require exact immutable raw carriers")
    if tuple(item.role for item in future_inputs) != tuple(
        role for role, _schema in NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS
    ):
        raise Nano3FixtureBoundaryBundleError("future inputs require the exact complete role order")
    mapping = {
        "schema": NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_SCHEMA,
        "boundary_expected_bindings": _encode_typed(
            boundary_expected_bindings,
            Nano3FixtureEraseBoundaryExpectedBindings,
            "boundary expected bindings",
        ),
        "contact_inputs": _encode_contact(contact_inputs),
        "first_usb_inputs": _encode_first_usb(first_usb_inputs),
        "predecessor_checkpoint": _encode_checkpoint(predecessor_checkpoint),
        "current_checkpoint": _encode_checkpoint(current_checkpoint),
        "future_inputs": [_encode_future(item) for item in future_inputs],
    }
    raw = _canonical(mapping)
    if len(raw) > NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_BYTES:
        raise Nano3FixtureBoundaryBundleError(
            "boundary input bundle exceeds the staged artifact byte bound"
        )
    return raw


def parse_nano3_fixture_erase_boundary_input_bundle(
    record_bytes: bytes,
) -> Nano3FixtureEraseBoundaryInputBundle:
    if type(record_bytes) is not bytes or not (
        0 < len(record_bytes) <= NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_BYTES
    ):
        raise Nano3FixtureBoundaryBundleError(
            "boundary input bundle must be bounded immutable bytes"
        )
    try:
        value = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_reject_duplicate_pairs,
        )
    except Nano3FixtureBoundaryBundleError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise Nano3FixtureBoundaryBundleError(
            f"boundary input bundle is invalid JSON: {exc}"
        ) from exc
    root = _mapping(value, "boundary input bundle")
    if _json_depth(root) > NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_DEPTH:
        raise Nano3FixtureBoundaryBundleError("boundary input bundle exceeds the fixed JSON depth")
    if _canonical(root) != record_bytes:
        raise Nano3FixtureBoundaryBundleError("boundary input bundle is not canonical JSON")
    _keys(
        root,
        {
            "boundary_expected_bindings",
            "contact_inputs",
            "current_checkpoint",
            "first_usb_inputs",
            "future_inputs",
            "predecessor_checkpoint",
            "schema",
        },
        "boundary input bundle",
    )
    if root["schema"] != NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_SCHEMA:
        raise Nano3FixtureBoundaryBundleError("boundary input bundle schema mismatch")
    future_raw = _array(root["future_inputs"], "future_inputs")
    expected_roles = tuple(
        role for role, _schema in NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS
    )
    if len(future_raw) != len(expected_roles):
        raise Nano3FixtureBoundaryBundleError("future inputs require the exact complete role count")
    return Nano3FixtureEraseBoundaryInputBundle(
        boundary_expected_bindings=_decode_typed(
            root["boundary_expected_bindings"],
            Nano3FixtureEraseBoundaryExpectedBindings,
            "boundary expected bindings",
        ),
        contact_inputs=_decode_contact(root["contact_inputs"]),
        first_usb_inputs=_decode_first_usb(root["first_usb_inputs"]),
        predecessor_checkpoint=_decode_checkpoint(
            root["predecessor_checkpoint"], "predecessor_checkpoint"
        ),
        current_checkpoint=_decode_checkpoint(root["current_checkpoint"], "current_checkpoint"),
        future_inputs=tuple(
            _decode_future(item, role) for item, role in zip(future_raw, expected_roles)
        ),
    )


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureBoundaryBundleError(f"{context} must be a lowercase SHA-256")
    return value


def _token(value: object, context: str) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(
            character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
            for character in value
        )
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureBoundaryBundleError(f"{context} must be bounded ASCII")
    return value


def _validate_adapter_profile(
    value: Nano3FixtureEraseBoundaryAdapterProfile,
) -> Nano3FixtureEraseBoundaryAdapterProfile:
    if type(value) is not Nano3FixtureEraseBoundaryAdapterProfile:
        raise Nano3FixtureBoundaryBundleError("exact boundary adapter profile is required")
    if value.schema != NANO3_FIXTURE_ERASE_BOUNDARY_ADAPTER_PROFILE_SCHEMA:
        raise Nano3FixtureBoundaryBundleError("boundary adapter profile schema mismatch")
    for item, context in (
        (value.fixture_asset_id, "adapter fixture asset ID"),
        (value.target_profile, "adapter target profile"),
        (value.fingerprint_profile_revision, "adapter fingerprint profile revision"),
        (value.accepted_stock_revision, "adapter accepted stock revision"),
        (value.hardware_revision, "adapter hardware revision"),
        (value.manufacturer, "adapter manufacturer"),
    ):
        _token(item, context)
    for item, context in (
        (value.controller_firmware_sha256, "adapter controller firmware"),
        (value.boundary_trust_profile_sha256, "adapter trust profile"),
        (value.boundary_observer_public_key_sha256, "adapter observer public key"),
    ):
        _sha256(item, context)
    if value.manufacturer != value.manufacturer.lower():
        raise Nano3FixtureBoundaryBundleError("adapter manufacturer must be canonical lowercase")
    return value


class Nano3FixtureEraseBoundaryAdapter:
    """Pinned immediate adapter from staged bytes to the full v2 verifier."""

    def __init__(
        self,
        *,
        profile: Nano3FixtureEraseBoundaryAdapterProfile,
        clock: Nano3FixtureBoundaryClock,
    ):
        self._profile = _validate_adapter_profile(profile)
        if not callable(clock):
            raise Nano3FixtureBoundaryBundleError("boundary adapter requires a pinned clock")
        self._clock = clock

    @property
    def profile(self) -> Nano3FixtureEraseBoundaryAdapterProfile:
        return self._profile

    def verify(
        self,
        artifacts: Mapping[str, bytes],
        request: Nano3FixtureMutationRequest,
        facts: Nano3FixtureHeldSessionFacts,
        live_fingerprint_bytes: bytes,
    ) -> Nano3FixtureEraseBoundaryVerification:
        if type(request) is not Nano3FixtureMutationRequest:
            raise Nano3FixtureBoundaryBundleError("exact mutation request is required")
        if type(facts) is not Nano3FixtureHeldSessionFacts:
            raise Nano3FixtureBoundaryBundleError("exact held-session facts are required")
        if (
            type(request.artifacts) is not tuple
            or any(type(item) is not Nano3FixtureMutationArtifact for item in request.artifacts)
            or tuple(item.role for item in request.artifacts)
            != NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
        ):
            raise Nano3FixtureBoundaryBundleError("mutation request artifact topology is not exact")
        if type(request.write_steps) is not tuple or any(
            type(item) is not Nano3FixtureMutationWriteStep for item in request.write_steps
        ):
            raise Nano3FixtureBoundaryBundleError(
                "mutation request write plan is not an exact typed tuple"
            )
        if type(live_fingerprint_bytes) is not bytes:
            raise Nano3FixtureBoundaryBundleError("live fingerprint must be immutable bytes")
        if not isinstance(artifacts, Mapping) or tuple(artifacts) != (
            NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES
        ):
            raise Nano3FixtureBoundaryBundleError(
                "boundary adapter requires the exact complete artifact mapping"
            )
        if any(type(artifacts[role]) is not bytes for role in artifacts):
            raise Nano3FixtureBoundaryBundleError(
                "boundary adapter artifacts must be immutable bytes"
            )
        request_artifacts = {item.role: item for item in request.artifacts}
        for role in NANO3_FIXTURE_MUTATION_ARTIFACT_ROLES:
            payload = artifacts[role]
            metadata = request_artifacts[role]
            if (
                metadata.media_type != NANO3_FIXTURE_MUTATION_ARTIFACT_MEDIA_TYPES[role]
                or metadata.size_bytes != len(payload)
                or metadata.sha256 != hashlib.sha256(payload).hexdigest()
            ):
                raise Nano3FixtureBoundaryBundleError(
                    "staged artifact bytes differ from the signed request"
                )
        expected = parse_nano3_fixture_erase_boundary_input_bundle(
            artifacts["fixture-erase-boundary-input-bundle"]
        )
        boundary = expected.boundary_expected_bindings
        if tuple(item.name for item in boundary.artifacts) != (
            "candidate-image",
            "rollback-image",
            "loader",
        ):
            raise Nano3FixtureBoundaryBundleError("boundary/request artifact topology is not exact")
        expected_future_roles = tuple(
            role for role, _schema in NANO3_FIXTURE_ERASE_BOUNDARY_REQUIRED_FUTURE_SCHEMAS
        )
        if tuple(item.role for item in boundary.future_requirements) != (expected_future_roles):
            raise Nano3FixtureBoundaryBundleError("boundary future-reference topology is not exact")
        trust = boundary.trust_profile
        identity = boundary.identity
        fingerprint = boundary.fingerprint.projection
        observer_sha256 = hashlib.sha256(
            artifacts["fixture-erase-boundary-observer-public-key"]
        ).hexdigest()
        if (
            request.fixture_asset_id != self._profile.fixture_asset_id
            or facts.fixture_asset_id != self._profile.fixture_asset_id
            or request.controller_firmware_sha256 != self._profile.controller_firmware_sha256
            or facts.controller_firmware_sha256 != self._profile.controller_firmware_sha256
            or trust.fixture_id != self._profile.fixture_asset_id
            or trust.controller_firmware_sha256 != self._profile.controller_firmware_sha256
            or trust.trust_profile_sha256 != self._profile.boundary_trust_profile_sha256
            or observer_sha256 != self._profile.boundary_observer_public_key_sha256
            or trust.observer.public_key_sha256 != observer_sha256
            or identity.target_profile != self._profile.target_profile
            or identity.hardware_revision != self._profile.hardware_revision
            or identity.manufacturer != self._profile.manufacturer
            or fingerprint.model != "nano3"
            or fingerprint.profile_revision != self._profile.fingerprint_profile_revision
            or not fingerprint.accepted
            or fingerprint.accepted_revision != self._profile.accepted_stock_revision
            or hashlib.sha256(live_fingerprint_bytes).hexdigest()
            != boundary.fingerprint.raw_record_sha256
            or hashlib.sha256(live_fingerprint_bytes).hexdigest() != facts.live_fingerprint_sha256
            or hashlib.sha256(expected.first_usb_inputs.record_bytes).hexdigest()
            != facts.first_usb_observation_sha256
        ):
            raise Nano3FixtureBoundaryBundleError(
                "boundary bundle differs from the pinned adapter profile"
            )
        if (
            boundary.session.session_id != request.session_id
            or boundary.session.session_id != facts.session_id
            or boundary.session.host_challenge != request.host_challenge
            or boundary.session.host_challenge != facts.host_challenge
            or boundary.session.operation_nonce != request.permit_operation_nonce
            or boundary.counter.current_counter != request.expected_fixture_counter
            or hashlib.sha256(artifacts["fixture-erase-boundary-record"]).hexdigest()
            != request.fixture_erase_boundary_sha256
        ):
            raise Nano3FixtureBoundaryBundleError(
                "boundary session/counter/record differs from the mutation request"
            )
        boundary_artifacts = {item.name: item for item in boundary.artifacts}
        for role in ("candidate-image", "rollback-image", "loader"):
            if (
                boundary_artifacts[role].sha256 != request_artifacts[role].sha256
                or boundary_artifacts[role].size_bytes != request_artifacts[role].size_bytes
            ):
                raise Nano3FixtureBoundaryBundleError(
                    "boundary artifacts differ from the mutation request"
                )
        boundary_writes = tuple(
            (
                item.name,
                item.offset,
                item.size,
                item.source_offset,
                item.payload_sha256,
            )
            for item in boundary.plan.writes
        )
        request_writes = tuple(
            (
                item.slot,
                item.offset,
                item.size_bytes,
                item.candidate_offset,
                item.payload_sha256,
            )
            for item in request.write_steps
        )
        boundary_preserves = tuple(
            (item.name, item.offset, item.size) for item in boundary.plan.preserves
        )
        if (
            boundary_writes != request_writes
            or boundary_preserves != NANO3_FIXTURE_MUTATION_PRESERVED_RANGES
        ):
            raise Nano3FixtureBoundaryBundleError(
                "boundary write/preserve plan differs from the mutation request"
            )
        global_references = tuple(
            item
            for item in boundary.future_requirements
            if item.role == "global-consumption-receipt"
        )
        if len(global_references) != 1:
            raise Nano3FixtureBoundaryBundleError(
                "boundary requires one exact global receipt reference"
            )
        global_reference = global_references[0]
        if (
            global_reference.record_sha256 != request.global_consumption_receipt_sha256
            or global_reference.record_sha256 != facts.global_consumption_receipt_sha256
        ):
            raise Nano3FixtureBoundaryBundleError(
                "boundary global receipt differs from request/session custody"
            )
        try:
            verification = verify_nano3_fixture_erase_boundary(
                record_bytes=artifacts["fixture-erase-boundary-record"],
                signature=artifacts["fixture-erase-boundary-signature"],
                observer_public_key=artifacts["fixture-erase-boundary-observer-public-key"],
                expected_bindings=boundary,
                verification_time_utc=self._clock(),
                candidate_image_bytes=artifacts["candidate-image"],
                rollback_image_bytes=artifacts["rollback-image"],
                loader_bytes=artifacts["loader"],
                contact_inputs=expected.contact_inputs,
                first_usb_inputs=expected.first_usb_inputs,
                live_fingerprint_bytes=live_fingerprint_bytes,
                predecessor_checkpoint=expected.predecessor_checkpoint,
                current_checkpoint=expected.current_checkpoint,
                future_inputs=expected.future_inputs,
            )
        except Nano3FixtureEraseBoundaryError as exc:
            raise Nano3FixtureBoundaryBundleError(
                f"complete fixture erase boundary failed closed: {exc}"
            ) from exc
        if type(verification) is not Nano3FixtureEraseBoundaryVerification:
            raise Nano3FixtureBoundaryBundleError(
                "complete boundary verifier returned the wrong result type"
            )
        if not all(getattr(verification, name) is True for name in _STRUCTURAL_SUCCESS_FIELDS):
            raise Nano3FixtureBoundaryBundleError(
                "complete boundary verifier omitted a structural success"
            )
        if (
            verification.authorizes_device_contact
            or verification.authorizes_erase
            or verification.authorizes_mutation
            or verification.device_contact != "none"
        ):
            raise Nano3FixtureBoundaryBundleError(
                "boundary verifier returned forbidden positive runtime authority"
            )
        return verification

    def __call__(
        self,
        artifacts: Mapping[str, bytes],
        request: Nano3FixtureMutationRequest,
        facts: Nano3FixtureHeldSessionFacts,
        live_fingerprint_bytes: bytes,
    ) -> None:
        self.verify(artifacts, request, facts, live_fingerprint_bytes)


__all__ = [
    "NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_SCHEMA",
    "NANO3_FIXTURE_ERASE_BOUNDARY_INPUT_BUNDLE_MAX_BYTES",
    "NANO3_FIXTURE_ERASE_BOUNDARY_ADAPTER_PROFILE_SCHEMA",
    "Nano3FixtureBoundaryBundleError",
    "Nano3FixtureEraseBoundaryInputBundle",
    "Nano3FixtureEraseBoundaryAdapterProfile",
    "Nano3FixtureBoundaryClock",
    "build_nano3_fixture_erase_boundary_input_bundle",
    "parse_nano3_fixture_erase_boundary_input_bundle",
    "Nano3FixtureEraseBoundaryAdapter",
]
