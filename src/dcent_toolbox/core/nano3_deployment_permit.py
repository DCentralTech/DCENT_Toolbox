# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Verify short-lived, exact-asset Nano 3 deployment permits.

A production-safety qualification proves that one hardware and power-chain
configuration was reviewed.  It does not prove that those exact assets are
present and checked for a particular deployment.  This module verifies the
small, detached-signed handoff record for that final attended preflight.

The verifier is deliberately offline.  It accepts no private key, performs no
key discovery, exposes no caller-controlled verification time, and never
contacts a device.  The explicitly supplied safety public key must match the
caller's expected key ID as well as the ID signed into the permit.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Dict, Iterable, Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_production_qualification import (
    NANO3_PROTECTED_COEXISTENCE_SCOPE,
)


NANO3_DEPLOYMENT_PERMIT_SCHEMA = "dcent.nano3.deployment-permit.v2"
NANO3_DEPLOYMENT_PERMIT_MAX_BYTES = 64 * 1024
NANO3_DEPLOYMENT_PERMIT_MAX_TTL_SECONDS = 900
NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES = 64
NANO3_DEPLOYMENT_PERMIT_PUBLIC_KEY_BYTES = 32
NANO3_DEPLOYMENT_OPERATION_NONCE_BYTES = 32

_PREFLIGHT_FIELDS = (
    "attended",
    "exact_assets_confirmed",
    "independent_interlock_armed",
    "normally_open_deenergized_test_passed",
    "edm_healthy",
    "e_stop_tested",
    "hashing_disabled_at_issue",
)

_PLACEHOLDER_MARKERS = (
    "awaiting",
    "candidate",
    "dummy",
    "example",
    "not approved",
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


class Nano3DeploymentPermitError(RuntimeError):
    """A deployment permit failed closed without device contact."""


@dataclass(frozen=True)
class Nano3DeploymentReleaseIdentity:
    manifest_sha256: str
    image_sha256: str
    qualification_record_sha256: str


@dataclass(frozen=True)
class Nano3DeploymentTarget:
    model: str
    model_profile_revision: str
    hardware_revision: str
    unit_asset_id: str


@dataclass(frozen=True)
class Nano3DeploymentAssets:
    fixture_asset_id: str
    charger_asset_id: str
    cable_asset_id: str


@dataclass(frozen=True)
class Nano3DeploymentValidity:
    issued_at_utc: int
    expires_at_utc: int


@dataclass(frozen=True)
class Nano3DeploymentPreflight:
    attended: bool
    exact_assets_confirmed: bool
    independent_interlock_armed: bool
    normally_open_deenergized_test_passed: bool
    edm_healthy: bool
    e_stop_tested: bool
    hashing_disabled_at_issue: bool


@dataclass(frozen=True)
class Nano3DeploymentSafetyApproval:
    algorithm: str
    safety_key_id: str
    detached: bool


@dataclass(frozen=True)
class Nano3DeploymentPermit:
    schema: str
    permit_id: str
    operation_nonce: str
    authorization_class: str
    release: Nano3DeploymentReleaseIdentity
    target: Nano3DeploymentTarget
    assets: Nano3DeploymentAssets
    validity: Nano3DeploymentValidity
    preflight: Nano3DeploymentPreflight
    safety_approval: Nano3DeploymentSafetyApproval


@dataclass(frozen=True)
class Nano3DeploymentPermitVerification:
    permit: Nano3DeploymentPermit
    permit_sha256: str
    safety_key_id: str
    safety_public_key_sha256: str
    verification_time_utc: int
    signature_verified: bool = True
    device_contact: str = "none"


@dataclass(frozen=True)
class Nano3DeploymentPermitSignatureVerification:
    """Signature/identity proof for an expired permit used as history only."""

    permit: Nano3DeploymentPermit
    permit_sha256: str
    safety_key_id: str
    safety_public_key_sha256: str
    signature_verified: bool = True
    authorizes_device_contact: bool = False
    device_contact: str = "none"


def canonical_nano3_deployment_permit_bytes(
    permit: Mapping[str, object],
) -> bytes:
    """Serialize the closed permit format deterministically."""

    try:
        encoded = json.dumps(
            permit,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise Nano3DeploymentPermitError(
            f"deployment permit cannot be serialized canonically: {exc}"
        ) from exc
    return (encoded + "\n").encode("ascii")


def _reject_duplicate_json_keys(
    pairs: Iterable[Tuple[str, object]],
) -> Dict[str, object]:
    result: Dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3DeploymentPermitError(
                f"deployment permit repeats JSON key {key!r}"
            )
        result[key] = value
    return result


def _reject_non_integer_number(value: str) -> object:
    raise Nano3DeploymentPermitError(
        f"deployment permit contains non-integer number {value!r}"
    )


def _require_object(value: object, context: str) -> Dict[str, object]:
    if not isinstance(value, dict):
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must be an object"
        )
    return value


def _require_exact_keys(
    value: Mapping[str, object], expected: Iterable[str], context: str
) -> None:
    expected_set = set(expected)
    actual = set(value)
    if actual != expected_set:
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} keys mismatch: "
            f"missing={sorted(expected_set - actual)}, "
            f"unknown={sorted(actual - expected_set)}"
        )


def _contains_placeholder(value: str) -> bool:
    normalized = value.lower()
    return any(marker in normalized for marker in _PLACEHOLDER_MARKERS)


def _require_text(
    value: object,
    context: str,
    *,
    maximum_length: int = 256,
) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum_length
        or value != value.strip()
        or any(ord(character) < 0x20 or ord(character) > 0x7E for character in value)
        or _contains_placeholder(value)
    ):
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must be bounded printable non-placeholder ASCII"
        )
    return value


def _require_sha256(value: object, context: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must be lowercase SHA-256 hex"
        )
    return value


def _require_operation_nonce(value: object, context: str) -> str:
    nonce = _require_sha256(value, context)
    if len(bytes.fromhex(nonce)) != NANO3_DEPLOYMENT_OPERATION_NONCE_BYTES:
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must encode exactly "
            f"{NANO3_DEPLOYMENT_OPERATION_NONCE_BYTES} bytes"
        )
    if nonce == "0" * (NANO3_DEPLOYMENT_OPERATION_NONCE_BYTES * 2):
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must be nonzero"
        )
    return nonce


def _require_integer(
    value: object,
    context: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < minimum
        or value > maximum
    ):
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must be an integer in {minimum}..{maximum}"
        )
    return value


def _require_safety_key_id(value: object, context: str) -> str:
    key_id = _require_text(value, context, maximum_length=80)
    prefix = "ed25519-sha256:"
    if not key_id.startswith(prefix):
        raise Nano3DeploymentPermitError(
            f"deployment permit {context} must be an Ed25519 SHA-256 key ID"
        )
    _require_sha256(key_id[len(prefix) :], context)
    return key_id


def _parse_release(value: object) -> Nano3DeploymentReleaseIdentity:
    item = _require_object(value, "release")
    _require_exact_keys(
        item,
        ("manifest_sha256", "image_sha256", "qualification_record_sha256"),
        "release",
    )
    return Nano3DeploymentReleaseIdentity(
        manifest_sha256=_require_sha256(
            item["manifest_sha256"], "release.manifest_sha256"
        ),
        image_sha256=_require_sha256(item["image_sha256"], "release.image_sha256"),
        qualification_record_sha256=_require_sha256(
            item["qualification_record_sha256"],
            "release.qualification_record_sha256",
        ),
    )


def _parse_target(value: object) -> Nano3DeploymentTarget:
    item = _require_object(value, "target")
    _require_exact_keys(
        item,
        ("model", "model_profile_revision", "hardware_revision", "unit_asset_id"),
        "target",
    )
    model = _require_text(item["model"], "target.model")
    if model != "nano3":
        raise Nano3DeploymentPermitError(
            "deployment permit target.model must be exactly 'nano3'"
        )
    return Nano3DeploymentTarget(
        model=model,
        model_profile_revision=_require_text(
            item["model_profile_revision"], "target.model_profile_revision"
        ),
        hardware_revision=_require_text(
            item["hardware_revision"], "target.hardware_revision"
        ),
        unit_asset_id=_require_text(item["unit_asset_id"], "target.unit_asset_id"),
    )


def _parse_assets(value: object) -> Nano3DeploymentAssets:
    item = _require_object(value, "assets")
    _require_exact_keys(
        item,
        ("fixture_asset_id", "charger_asset_id", "cable_asset_id"),
        "assets",
    )
    return Nano3DeploymentAssets(
        fixture_asset_id=_require_text(
            item["fixture_asset_id"], "assets.fixture_asset_id"
        ),
        charger_asset_id=_require_text(
            item["charger_asset_id"], "assets.charger_asset_id"
        ),
        cable_asset_id=_require_text(item["cable_asset_id"], "assets.cable_asset_id"),
    )


def _parse_validity(value: object) -> Nano3DeploymentValidity:
    item = _require_object(value, "validity")
    _require_exact_keys(item, ("issued_at_utc", "expires_at_utc"), "validity")
    issued = _require_integer(
        item["issued_at_utc"],
        "validity.issued_at_utc",
        minimum=1,
        maximum=0x7FFF_FFFF_FFFF_FFFF,
    )
    expires = _require_integer(
        item["expires_at_utc"],
        "validity.expires_at_utc",
        minimum=1,
        maximum=0x7FFF_FFFF_FFFF_FFFF,
    )
    ttl = expires - issued
    if ttl <= 0 or ttl > NANO3_DEPLOYMENT_PERMIT_MAX_TTL_SECONDS:
        raise Nano3DeploymentPermitError(
            "deployment permit validity TTL must be in 1..900 seconds"
        )
    return Nano3DeploymentValidity(issued_at_utc=issued, expires_at_utc=expires)


def _parse_preflight(value: object) -> Nano3DeploymentPreflight:
    item = _require_object(value, "preflight")
    _require_exact_keys(item, _PREFLIGHT_FIELDS, "preflight")
    for field in _PREFLIGHT_FIELDS:
        if item[field] is not True:
            raise Nano3DeploymentPermitError(
                f"deployment permit preflight.{field} must be exactly true"
            )
    return Nano3DeploymentPreflight(**{field: True for field in _PREFLIGHT_FIELDS})


def _parse_safety_approval(value: object) -> Nano3DeploymentSafetyApproval:
    item = _require_object(value, "safety_approval")
    _require_exact_keys(
        item, ("algorithm", "safety_key_id", "detached"), "safety_approval"
    )
    if item["algorithm"] != "ed25519":
        raise Nano3DeploymentPermitError(
            "deployment permit safety_approval.algorithm must be 'ed25519'"
        )
    if item["detached"] is not True:
        raise Nano3DeploymentPermitError(
            "deployment permit safety approval must be detached"
        )
    return Nano3DeploymentSafetyApproval(
        algorithm="ed25519",
        safety_key_id=_require_safety_key_id(
            item["safety_key_id"], "safety_approval.safety_key_id"
        ),
        detached=True,
    )


def parse_nano3_deployment_permit(record_bytes: bytes) -> Nano3DeploymentPermit:
    """Parse strict canonical permit bytes into non-authorizing typed facts."""

    if not isinstance(record_bytes, bytes):
        raise Nano3DeploymentPermitError(
            "deployment permit record must be supplied as bytes"
        )
    if not 0 < len(record_bytes) <= NANO3_DEPLOYMENT_PERMIT_MAX_BYTES:
        raise Nano3DeploymentPermitError(
            "deployment permit record size is outside the admitted bound"
        )
    try:
        root = json.loads(
            record_bytes.decode("ascii"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=_reject_non_integer_number,
            parse_constant=_reject_non_integer_number,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Nano3DeploymentPermitError(
            f"cannot parse deployment permit: {exc}"
        ) from exc
    root = _require_object(root, "root")
    if canonical_nano3_deployment_permit_bytes(root) != record_bytes:
        raise Nano3DeploymentPermitError(
            "deployment permit is not canonical deterministic ASCII JSON"
        )
    _require_exact_keys(
        root,
        (
            "schema",
            "permit_id",
            "operation_nonce",
            "authorization_class",
            "release",
            "target",
            "assets",
            "validity",
            "preflight",
            "safety_approval",
        ),
        "root",
    )
    if root["schema"] != NANO3_DEPLOYMENT_PERMIT_SCHEMA:
        raise Nano3DeploymentPermitError(
            f"unsupported deployment permit schema {root['schema']!r}"
        )
    authorization_class = _require_text(
        root["authorization_class"], "authorization_class"
    )
    if authorization_class != NANO3_PROTECTED_COEXISTENCE_SCOPE:
        raise Nano3DeploymentPermitError(
            "deployment permits authorize protected coexistence only"
        )
    return Nano3DeploymentPermit(
        schema=NANO3_DEPLOYMENT_PERMIT_SCHEMA,
        permit_id=_require_text(root["permit_id"], "permit_id", maximum_length=128),
        operation_nonce=_require_operation_nonce(
            root["operation_nonce"], "operation_nonce"
        ),
        authorization_class=authorization_class,
        release=_parse_release(root["release"]),
        target=_parse_target(root["target"]),
        assets=_parse_assets(root["assets"]),
        validity=_parse_validity(root["validity"]),
        preflight=_parse_preflight(root["preflight"]),
        safety_approval=_parse_safety_approval(root["safety_approval"]),
    )


def _derived_safety_key_id(safety_public_key: bytes) -> str:
    return "ed25519-sha256:" + hashlib.sha256(safety_public_key).hexdigest()


def verify_nano3_deployment_permit_signature(
    *,
    record_bytes: bytes,
    signature: bytes,
    safety_public_key: bytes,
    expected_safety_key_id: str,
    expected_manifest_sha256: str,
    expected_image_sha256: str,
    expected_qualification_record_sha256: str,
    expected_model: str,
    expected_model_profile_revision: str,
    expected_hardware_revision: str,
    expected_unit_asset_id: str,
    expected_fixture_asset_id: str,
    expected_charger_asset_id: str,
    expected_cable_asset_id: str,
) -> Nano3DeploymentPermitSignatureVerification:
    """Verify signature and exact identities without granting live authority.

    This entry point exists solely for production-promotion history.  It does
    not check the current wall clock and its result explicitly cannot authorize
    device contact.  The ordinary verifier below adds the current-time gate.
    """

    if not isinstance(record_bytes, bytes):
        raise Nano3DeploymentPermitError(
            "deployment permit record must be supplied as bytes"
        )
    if not 0 < len(record_bytes) <= NANO3_DEPLOYMENT_PERMIT_MAX_BYTES:
        raise Nano3DeploymentPermitError(
            "deployment permit record size is outside the admitted bound"
        )
    if not isinstance(signature, bytes) or len(signature) != NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES:
        raise Nano3DeploymentPermitError(
            "deployment permit signature must be exactly 64 raw bytes"
        )
    if (
        not isinstance(safety_public_key, bytes)
        or len(safety_public_key) != NANO3_DEPLOYMENT_PERMIT_PUBLIC_KEY_BYTES
    ):
        raise Nano3DeploymentPermitError(
            "deployment permit safety public key must be exactly 32 raw bytes"
        )
    expected_key_id = _require_safety_key_id(
        expected_safety_key_id, "expected_safety_key_id"
    )
    derived_key_id = _derived_safety_key_id(safety_public_key)
    if derived_key_id != expected_key_id:
        raise Nano3DeploymentPermitError(
            "deployment permit safety public key does not match the expected key ID"
        )

    try:
        Ed25519PublicKey.from_public_bytes(safety_public_key).verify(
            signature, record_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3DeploymentPermitError(
            "deployment permit safety signature is invalid"
        ) from exc

    permit = parse_nano3_deployment_permit(record_bytes)
    if permit.safety_approval.safety_key_id != expected_key_id:
        raise Nano3DeploymentPermitError(
            "deployment permit signed safety key ID does not match the expected key ID"
        )

    expected_release = Nano3DeploymentReleaseIdentity(
        manifest_sha256=_require_sha256(
            expected_manifest_sha256, "expected_manifest_sha256"
        ),
        image_sha256=_require_sha256(expected_image_sha256, "expected_image_sha256"),
        qualification_record_sha256=_require_sha256(
            expected_qualification_record_sha256,
            "expected_qualification_record_sha256",
        ),
    )
    if permit.release != expected_release:
        raise Nano3DeploymentPermitError(
            "deployment permit release/qualification identity mismatch"
        )

    model = _require_text(expected_model, "expected_model")
    if model != "nano3":
        raise Nano3DeploymentPermitError("expected deployment model must be 'nano3'")
    expected_target = Nano3DeploymentTarget(
        model=model,
        model_profile_revision=_require_text(
            expected_model_profile_revision, "expected_model_profile_revision"
        ),
        hardware_revision=_require_text(
            expected_hardware_revision, "expected_hardware_revision"
        ),
        unit_asset_id=_require_text(expected_unit_asset_id, "expected_unit_asset_id"),
    )
    if permit.target != expected_target:
        raise Nano3DeploymentPermitError(
            "deployment permit exact target identity mismatch"
        )

    expected_assets = Nano3DeploymentAssets(
        fixture_asset_id=_require_text(
            expected_fixture_asset_id, "expected_fixture_asset_id"
        ),
        charger_asset_id=_require_text(
            expected_charger_asset_id, "expected_charger_asset_id"
        ),
        cable_asset_id=_require_text(expected_cable_asset_id, "expected_cable_asset_id"),
    )
    if permit.assets != expected_assets:
        raise Nano3DeploymentPermitError(
            "deployment permit exact fixture/charger/cable identity mismatch"
        )

    public_key_sha256 = hashlib.sha256(safety_public_key).hexdigest()
    return Nano3DeploymentPermitSignatureVerification(
        permit=permit,
        permit_sha256=hashlib.sha256(record_bytes).hexdigest(),
        safety_key_id=derived_key_id,
        safety_public_key_sha256=public_key_sha256,
    )


def verify_nano3_deployment_permit(
    *,
    record_bytes: bytes,
    signature: bytes,
    safety_public_key: bytes,
    expected_safety_key_id: str,
    expected_manifest_sha256: str,
    expected_image_sha256: str,
    expected_qualification_record_sha256: str,
    expected_model: str,
    expected_model_profile_revision: str,
    expected_hardware_revision: str,
    expected_unit_asset_id: str,
    expected_fixture_asset_id: str,
    expected_charger_asset_id: str,
    expected_cable_asset_id: str,
) -> Nano3DeploymentPermitVerification:
    """Verify one exact, currently valid deployment permit without contact."""

    historical = verify_nano3_deployment_permit_signature(
        record_bytes=record_bytes,
        signature=signature,
        safety_public_key=safety_public_key,
        expected_safety_key_id=expected_safety_key_id,
        expected_manifest_sha256=expected_manifest_sha256,
        expected_image_sha256=expected_image_sha256,
        expected_qualification_record_sha256=(
            expected_qualification_record_sha256
        ),
        expected_model=expected_model,
        expected_model_profile_revision=expected_model_profile_revision,
        expected_hardware_revision=expected_hardware_revision,
        expected_unit_asset_id=expected_unit_asset_id,
        expected_fixture_asset_id=expected_fixture_asset_id,
        expected_charger_asset_id=expected_charger_asset_id,
        expected_cable_asset_id=expected_cable_asset_id,
    )
    verification_time = int(time.time())
    validity = historical.permit.validity
    if not validity.issued_at_utc <= verification_time < validity.expires_at_utc:
        raise Nano3DeploymentPermitError(
            "deployment permit is not valid at the current system time"
        )
    return Nano3DeploymentPermitVerification(
        permit=historical.permit,
        permit_sha256=historical.permit_sha256,
        safety_key_id=historical.safety_key_id,
        safety_public_key_sha256=historical.safety_public_key_sha256,
        verification_time_utc=verification_time,
    )


__all__ = [
    "NANO3_DEPLOYMENT_PERMIT_SCHEMA",
    "NANO3_DEPLOYMENT_PERMIT_MAX_BYTES",
    "NANO3_DEPLOYMENT_PERMIT_MAX_TTL_SECONDS",
    "NANO3_DEPLOYMENT_PERMIT_SIGNATURE_BYTES",
    "NANO3_DEPLOYMENT_PERMIT_PUBLIC_KEY_BYTES",
    "NANO3_DEPLOYMENT_OPERATION_NONCE_BYTES",
    "Nano3DeploymentPermitError",
    "Nano3DeploymentReleaseIdentity",
    "Nano3DeploymentTarget",
    "Nano3DeploymentAssets",
    "Nano3DeploymentValidity",
    "Nano3DeploymentPreflight",
    "Nano3DeploymentSafetyApproval",
    "Nano3DeploymentPermit",
    "Nano3DeploymentPermitVerification",
    "Nano3DeploymentPermitSignatureVerification",
    "canonical_nano3_deployment_permit_bytes",
    "parse_nano3_deployment_permit",
    "verify_nano3_deployment_permit_signature",
    "verify_nano3_deployment_permit",
]
