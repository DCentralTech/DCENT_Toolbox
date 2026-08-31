# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Signed immutable controller deployment profile for a Nano 3 fixture.

The profile binds the exact controller image/boot chain/service/config/storage
identities to the existing HTTPS and K230 acquisition profiles plus an
independent monotonic-checkpoint authority.  It is a deployment contract, not
proof that measured boot, read-only storage, key custody, trusted time, or a
hardware counter exists on any controller.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from dataclasses import dataclass, field, fields
from typing import Callable
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_k230_acquisition_profile import (
    Nano3FixtureK230AcquisitionProfile,
    Nano3FixtureK230AcquisitionProfileError,
    nano3_fixture_k230_acquisition_profile_sha256,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_profile_sha256,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-profile.v1"
)
NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA = (
    "dcent.nano3.fixture-k230-controller-deployment-profile.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH = "/v1/nano3/acquisition-checkpoints"
NANO3_FIXTURE_K230_MAX_DEPLOYMENT_PROFILE_BYTES = 64 * 1024


class Nano3FixtureK230DeploymentProfileError(RuntimeError):
    """The immutable fixture-controller deployment profile failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityProfile:
    schema: str
    authority_id: str
    endpoint_url: str
    authority_key_id: str
    authority_public_key: bytes
    controller_key_id: str
    controller_public_key: bytes
    tls_server_spki_sha256: str
    controller_tls_client_spki_sha256: str
    hardware_backed_counter_required: bool = field(default=True, init=False)
    rollback_protection_required: bool = field(default=True, init=False)
    durable_append_required: bool = field(default=True, init=False)
    online_current_read_required: bool = field(default=True, init=False)
    mtls_required: bool = field(default=True, init=False)
    hardware_backed_counter_proven: bool = field(default=False, init=False)
    rollback_protection_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230ControllerDeploymentProfile:
    schema: str
    deployment_id: str
    deployment_revision: int
    fixture_asset_id: str
    controller_firmware_sha256: str
    controller_image_sha256: str
    controller_boot_chain_sha256: str
    service_artifact_sha256: str
    immutable_config_sha256: str
    journal_storage_identity_sha256: str
    journal_generation_id: str
    service_account: str
    endpoint_profile_sha256: str
    acquisition_profile_sha256: str
    monotonic_authority: Nano3FixtureK230MonotonicAuthorityProfile
    deployment_authority_key_id: str
    deployment_authority_public_key: bytes
    verified_boot_required: bool = field(default=True, init=False)
    read_only_rootfs_required: bool = field(default=True, init=False)
    immutable_config_required: bool = field(default=True, init=False)
    dedicated_service_account_required: bool = field(default=True, init=False)
    durable_audit_required: bool = field(default=True, init=False)
    deployed_controller_proven: bool = field(default=False, init=False)
    verified_boot_proven: bool = field(default=False, init=False)
    immutable_config_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    exclusive_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


@dataclass(frozen=True)
class Nano3FixtureK230ControllerDeploymentEnvelope:
    record_bytes: bytes
    signature: bytes
    profile: Nano3FixtureK230ControllerDeploymentProfile
    deployed_controller_proven: bool = field(default=False, init=False)
    verified_boot_proven: bool = field(default=False, init=False)
    immutable_config_proven: bool = field(default=False, init=False)
    hardware_backed_counter_proven: bool = field(default=False, init=False)
    trusted_time_proven: bool = field(default=False, init=False)
    exclusive_usb_custody_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


Nano3FixtureK230DeploymentSigner = Callable[[bytes], bytes]


_AUTHORITY_FIELDS = frozenset(
    item.name for item in fields(Nano3FixtureK230MonotonicAuthorityProfile)
)
_AUTHORITY_SERIALIZED_FIELDS = _AUTHORITY_FIELDS - {
    "hardware_backed_counter_proven",
    "rollback_protection_proven",
    "authorizes_device_contact",
    "authorizes_mutation",
}
_PROFILE_FIELDS = frozenset(
    item.name for item in fields(Nano3FixtureK230ControllerDeploymentProfile)
)
_PROFILE_SERIALIZED_FIELDS = _PROFILE_FIELDS - {
    "deployed_controller_proven",
    "verified_boot_proven",
    "immutable_config_proven",
    "trusted_time_proven",
    "exclusive_usb_custody_proven",
    "authorizes_device_contact",
    "authorizes_mutation",
}


def _canonical(value: object) -> bytes:
    try:
        raw = (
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
        raise Nano3FixtureK230DeploymentProfileError(
            f"controller deployment canonicalization failed: {exc}"
        ) from exc
    if len(raw) > NANO3_FIXTURE_K230_MAX_DEPLOYMENT_PROFILE_BYTES:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment profile exceeds its fixed byte bound"
        )
    return raw


def _token(value: object, context: str) -> str:
    allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-"
    if (
        type(value) is not str
        or not 1 <= len(value) <= 128
        or any(character not in allowed for character in value)
        or value[0] in ".:-"
        or value[-1] in ".:-"
    ):
        raise Nano3FixtureK230DeploymentProfileError(f"{context} must be bounded ASCII")
    return value


def _sha256(value: object, context: str) -> str:
    if (
        type(value) is not str
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
        or value == "0" * 64
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return value


def _uuid(value: object, context: str) -> str:
    if type(value) is not str:
        raise Nano3FixtureK230DeploymentProfileError(f"{context} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (AttributeError, ValueError) as exc:
        raise Nano3FixtureK230DeploymentProfileError(f"{context} must be a UUID") from exc
    if parsed.int == 0 or str(parsed) != value:
        raise Nano3FixtureK230DeploymentProfileError(f"{context} must be a canonical nonzero UUID")
    return value


def _public_key(value: object, key_id: object, context: str) -> tuple[bytes, str]:
    if type(value) is not bytes or len(value) != 32:
        raise Nano3FixtureK230DeploymentProfileError(
            f"{context} public key must be exactly 32 immutable bytes"
        )
    expected = "ed25519-sha256:" + hashlib.sha256(value).hexdigest()
    if key_id != expected:
        raise Nano3FixtureK230DeploymentProfileError(
            f"{context} key ID differs from its public key"
        )
    return value, expected


def _authority_mapping(
    profile: Nano3FixtureK230MonotonicAuthorityProfile,
) -> dict[str, object]:
    return {
        "schema": profile.schema,
        "authority_id": profile.authority_id,
        "endpoint_url": profile.endpoint_url,
        "authority_key_id": profile.authority_key_id,
        "authority_public_key_sha256": hashlib.sha256(profile.authority_public_key).hexdigest(),
        "controller_key_id": profile.controller_key_id,
        "controller_public_key_sha256": hashlib.sha256(profile.controller_public_key).hexdigest(),
        "tls_server_spki_sha256": profile.tls_server_spki_sha256,
        "controller_tls_client_spki_sha256": profile.controller_tls_client_spki_sha256,
        "requirements": {
            "hardware_backed_counter": profile.hardware_backed_counter_required,
            "rollback_protection": profile.rollback_protection_required,
            "durable_append": profile.durable_append_required,
            "online_current_read": profile.online_current_read_required,
            "mtls": profile.mtls_required,
        },
    }


def _validate_authority(
    value: Nano3FixtureK230MonotonicAuthorityProfile,
) -> Nano3FixtureK230MonotonicAuthorityProfile:
    if type(value) is not Nano3FixtureK230MonotonicAuthorityProfile:
        raise Nano3FixtureK230DeploymentProfileError(
            "exact monotonic authority profile is required"
        )
    if value.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA:
        raise Nano3FixtureK230DeploymentProfileError("monotonic authority profile schema mismatch")
    _token(value.authority_id, "monotonic authority ID")
    _public_key(value.authority_public_key, value.authority_key_id, "monotonic authority")
    _public_key(value.controller_public_key, value.controller_key_id, "monotonic controller")
    _sha256(value.tls_server_spki_sha256, "monotonic authority TLS SPKI")
    _sha256(
        value.controller_tls_client_spki_sha256,
        "monotonic controller TLS client SPKI",
    )
    parsed = urlsplit(value.endpoint_url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH
        or parsed.query
        or parsed.fragment
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            "monotonic authority endpoint must be the exact credential-free HTTPS path"
        )
    try:
        port = parsed.port
    except ValueError as exc:
        raise Nano3FixtureK230DeploymentProfileError(
            "monotonic authority endpoint port is invalid"
        ) from exc
    if port is not None and not 1 <= port <= 65535:
        raise Nano3FixtureK230DeploymentProfileError("monotonic authority endpoint port is invalid")
    hostname = parsed.hostname.rstrip(".").lower()
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if (
        hostname == "localhost"
        or hostname.endswith(".localhost")
        or (address is not None and (address.is_loopback or address.is_unspecified))
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            "monotonic authority endpoint must not be local or unspecified"
        )
    if set(item.name for item in fields(value)) != _AUTHORITY_FIELDS or not all(
        getattr(value, name) is True
        for name in (
            "hardware_backed_counter_required",
            "rollback_protection_required",
            "durable_append_required",
            "online_current_read_required",
            "mtls_required",
        )
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            "monotonic authority requirements are not exact"
        )
    if any(getattr(value, name) for name in _AUTHORITY_FIELDS - _AUTHORITY_SERIALIZED_FIELDS):
        raise Nano3FixtureK230DeploymentProfileError(
            "monotonic authority profile contains runtime authority claims"
        )
    return value


def _profile_mapping(
    profile: Nano3FixtureK230ControllerDeploymentProfile,
) -> dict[str, object]:
    return {
        "schema": profile.schema,
        "deployment_id": profile.deployment_id,
        "deployment_revision": profile.deployment_revision,
        "fixture_asset_id": profile.fixture_asset_id,
        "controller": {
            "firmware_sha256": profile.controller_firmware_sha256,
            "image_sha256": profile.controller_image_sha256,
            "boot_chain_sha256": profile.controller_boot_chain_sha256,
            "service_artifact_sha256": profile.service_artifact_sha256,
            "immutable_config_sha256": profile.immutable_config_sha256,
            "journal_storage_identity_sha256": profile.journal_storage_identity_sha256,
            "journal_generation_id": profile.journal_generation_id,
            "service_account": profile.service_account,
        },
        "endpoint_profile_sha256": profile.endpoint_profile_sha256,
        "acquisition_profile_sha256": profile.acquisition_profile_sha256,
        "monotonic_authority": _authority_mapping(profile.monotonic_authority),
        "deployment_authority": {
            "algorithm": "ed25519",
            "key_id": profile.deployment_authority_key_id,
            "public_key_sha256": hashlib.sha256(
                profile.deployment_authority_public_key
            ).hexdigest(),
            "detached": True,
        },
        "requirements": {
            "verified_boot": profile.verified_boot_required,
            "read_only_rootfs": profile.read_only_rootfs_required,
            "immutable_config": profile.immutable_config_required,
            "dedicated_service_account": profile.dedicated_service_account_required,
            "durable_audit": profile.durable_audit_required,
        },
    }


def validate_nano3_fixture_k230_controller_deployment_profile(
    profile: Nano3FixtureK230ControllerDeploymentProfile,
    *,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230ControllerDeploymentProfile:
    """Validate exact immutable deployment joins without contacting services."""

    if type(profile) is not Nano3FixtureK230ControllerDeploymentProfile:
        raise Nano3FixtureK230DeploymentProfileError(
            "exact controller deployment profile is required"
        )
    if profile.schema != NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment profile schema mismatch"
        )
    if type(endpoint_profile) is not Nano3FixtureMutationEndpointProfile:
        raise Nano3FixtureK230DeploymentProfileError("exact fixture endpoint profile is required")
    if type(acquisition_profile) is not Nano3FixtureK230AcquisitionProfile:
        raise Nano3FixtureK230DeploymentProfileError("exact acquisition profile is required")
    try:
        endpoint_sha = nano3_fixture_mutation_profile_sha256(endpoint_profile)
        acquisition_sha = nano3_fixture_k230_acquisition_profile_sha256(acquisition_profile)
    except (
        Nano3FixtureMutationProtocolError,
        Nano3FixtureK230AcquisitionProfileError,
    ) as exc:
        raise Nano3FixtureK230DeploymentProfileError(
            f"controller deployment dependency failed closed: {exc}"
        ) from exc
    _uuid(profile.deployment_id, "controller deployment ID")
    if (
        type(profile.deployment_revision) is not int
        or not 1 <= profile.deployment_revision <= 0xFFFF
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment revision must be a positive bounded integer"
        )
    _token(profile.fixture_asset_id, "controller deployment fixture asset ID")
    _uuid(profile.journal_generation_id, "acquisition journal generation ID")
    _token(profile.service_account, "controller service account")
    for value, context in (
        (profile.controller_firmware_sha256, "controller firmware"),
        (profile.controller_image_sha256, "controller image"),
        (profile.controller_boot_chain_sha256, "controller boot chain"),
        (profile.service_artifact_sha256, "fixture service artifact"),
        (profile.immutable_config_sha256, "immutable fixture configuration"),
        (profile.journal_storage_identity_sha256, "journal storage identity"),
        (profile.endpoint_profile_sha256, "fixture endpoint profile"),
        (profile.acquisition_profile_sha256, "K230 acquisition profile"),
    ):
        _sha256(value, context)
    authority = _validate_authority(profile.monotonic_authority)
    _public_key(
        profile.deployment_authority_public_key,
        profile.deployment_authority_key_id,
        "deployment authority",
    )
    if (
        profile.fixture_asset_id != endpoint_profile.fixture_asset_id
        or profile.fixture_asset_id != acquisition_profile.fixture.fixture_id
        or profile.controller_firmware_sha256 != endpoint_profile.controller_firmware_sha256
        or profile.controller_firmware_sha256
        != acquisition_profile.fixture.controller_firmware_sha256
        or profile.endpoint_profile_sha256 != endpoint_sha
        or profile.acquisition_profile_sha256 != acquisition_sha
        or authority.controller_key_id != endpoint_profile.requester_key_id
        or authority.controller_public_key != endpoint_profile.requester_public_key
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment identities differ from endpoint/acquisition pins"
        )
    if set(item.name for item in fields(profile)) != _PROFILE_FIELDS or not all(
        getattr(profile, name) is True
        for name in (
            "verified_boot_required",
            "read_only_rootfs_required",
            "immutable_config_required",
            "dedicated_service_account_required",
            "durable_audit_required",
        )
    ):
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment requirements are not exact"
        )
    if any(getattr(profile, name) for name in _PROFILE_FIELDS - _PROFILE_SERIALIZED_FIELDS):
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment profile contains runtime proof or authority claims"
        )
    return profile


def canonical_nano3_fixture_k230_controller_deployment_profile_bytes(
    profile: Nano3FixtureK230ControllerDeploymentProfile,
    *,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> bytes:
    validated = validate_nano3_fixture_k230_controller_deployment_profile(
        profile,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    return _canonical(_profile_mapping(validated))


def nano3_fixture_k230_controller_deployment_profile_sha256(
    profile: Nano3FixtureK230ControllerDeploymentProfile,
    *,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> str:
    return hashlib.sha256(
        canonical_nano3_fixture_k230_controller_deployment_profile_bytes(
            profile,
            endpoint_profile=endpoint_profile,
            acquisition_profile=acquisition_profile,
        )
    ).hexdigest()


def build_nano3_fixture_k230_controller_deployment_envelope(
    *,
    profile: Nano3FixtureK230ControllerDeploymentProfile,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    signer: Nano3FixtureK230DeploymentSigner,
) -> Nano3FixtureK230ControllerDeploymentEnvelope:
    record_bytes = canonical_nano3_fixture_k230_controller_deployment_profile_bytes(
        profile,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    if not callable(signer):
        raise Nano3FixtureK230DeploymentProfileError("deployment signer is required")
    try:
        signature = signer(record_bytes)
    except Exception as exc:
        raise Nano3FixtureK230DeploymentProfileError(
            f"controller deployment signing failed: {exc}"
        ) from exc
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment signature must be exactly 64 immutable bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(profile.deployment_authority_public_key).verify(
            signature,
            record_bytes,
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment failed signature self-verification"
        ) from exc
    return Nano3FixtureK230ControllerDeploymentEnvelope(
        record_bytes=record_bytes,
        signature=signature,
        profile=profile,
    )


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230DeploymentProfileError(
                "controller deployment profile contains duplicate JSON keys"
            )
        result[key] = value
    return result


def verify_nano3_fixture_k230_controller_deployment_envelope(
    *,
    record_bytes: bytes,
    signature: bytes,
    expected_profile: Nano3FixtureK230ControllerDeploymentProfile,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230ControllerDeploymentEnvelope:
    """Verify exact signed bytes against one compiled expected profile."""

    expected_bytes = canonical_nano3_fixture_k230_controller_deployment_profile_bytes(
        expected_profile,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    if type(record_bytes) is not bytes or record_bytes != expected_bytes:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment record differs from the compiled exact profile"
        )
    try:
        parsed = json.loads(record_bytes.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230DeploymentProfileError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise Nano3FixtureK230DeploymentProfileError(
            f"controller deployment record is invalid JSON: {exc}"
        ) from exc
    if type(parsed) is not dict or _canonical(parsed) != record_bytes:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment record is not canonical JSON"
        )
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment signature must be exactly 64 immutable bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(expected_profile.deployment_authority_public_key).verify(
            signature, record_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230DeploymentProfileError(
            "controller deployment authority signature is invalid"
        ) from exc
    return Nano3FixtureK230ControllerDeploymentEnvelope(
        record_bytes=record_bytes,
        signature=signature,
        profile=expected_profile,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_ENDPOINT_PATH",
    "NANO3_FIXTURE_K230_MAX_DEPLOYMENT_PROFILE_BYTES",
    "Nano3FixtureK230DeploymentProfileError",
    "Nano3FixtureK230MonotonicAuthorityProfile",
    "Nano3FixtureK230ControllerDeploymentProfile",
    "Nano3FixtureK230ControllerDeploymentEnvelope",
    "Nano3FixtureK230DeploymentSigner",
    "validate_nano3_fixture_k230_controller_deployment_profile",
    "canonical_nano3_fixture_k230_controller_deployment_profile_bytes",
    "nano3_fixture_k230_controller_deployment_profile_sha256",
    "build_nano3_fixture_k230_controller_deployment_envelope",
    "verify_nano3_fixture_k230_controller_deployment_envelope",
]
