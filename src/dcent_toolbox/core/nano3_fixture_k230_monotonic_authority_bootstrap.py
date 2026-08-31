# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""Self-contained signed public bootstrap for the Nano 3 monotonic authority.

The bootstrap carries the public keys and exact public profiles needed to
reconstruct the controller deployment from immutable bytes. One externally
pinned deployment-authority Ed25519 public key is the trust root. The module
has no private-key, listener, journal, hardware, USB, loader, or mutation path.
"""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Mapping, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from dcent_toolbox.core.nano3_fixture_identity import (
    Nano3FirstUsbFixtureIdentity,
    Nano3FirstUsbTargetIdentity,
)
from dcent_toolbox.core.nano3_fixture_k230_acquisition_profile import (
    NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA,
    NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH,
    Nano3FixtureK230AcquisitionProfile,
    Nano3FixtureK230AcquisitionProfileError,
    canonical_nano3_fixture_k230_acquisition_profile_bytes,
)
from dcent_toolbox.core.nano3_fixture_k230_deployment_profile import (
    NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA,
    NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA,
    Nano3FixtureK230ControllerDeploymentEnvelope,
    Nano3FixtureK230ControllerDeploymentProfile,
    Nano3FixtureK230DeploymentProfileError,
    Nano3FixtureK230MonotonicAuthorityProfile,
    verify_nano3_fixture_k230_controller_deployment_envelope,
)
from dcent_toolbox.core.nano3_fixture_mutation_protocol import (
    Nano3FixtureMutationEndpointProfile,
    Nano3FixtureMutationProtocolError,
    nano3_fixture_mutation_profile_sha256,
)


NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-bootstrap.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_ENVELOPE_SCHEMA = (
    "dcent.nano3.fixture-k230-monotonic-authority-bootstrap-envelope.v1"
)
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES = 256 * 1024
NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_ENVELOPE_BYTES = 512 * 1024


class Nano3FixtureK230MonotonicAuthorityBootstrapError(RuntimeError):
    """The signed authority bootstrap failed closed."""


@dataclass(frozen=True)
class Nano3FixtureK230MonotonicAuthorityBootstrap:
    record_bytes: bytes
    signature: bytes
    package_deployment_id: str
    package_deployment_revision: int
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope
    endpoint_profile: Nano3FixtureMutationEndpointProfile
    acquisition_profile: Nano3FixtureK230AcquisitionProfile
    signature_verified: bool = field(default=True, init=False)
    profiles_reconstructed: bool = field(default=True, init=False)
    deployed_authority_proven: bool = field(default=False, init=False)
    protected_hardware_proven: bool = field(default=False, init=False)
    authorizes_device_contact: bool = field(default=False, init=False)
    authorizes_mutation: bool = field(default=False, init=False)


def _canonical(value: object, *, maximum: int, context: str) -> bytes:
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
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} canonicalization failed: {exc}"
        ) from exc
    if len(raw) > maximum:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(f"{context} exceeds its byte bound")
    return raw


def _duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
                "authority bootstrap contains duplicate JSON keys"
            )
        result[key] = value
    return result


def _load(raw: bytes, *, maximum: int, context: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} must be bounded immutable bytes"
        )
    try:
        value = json.loads(raw.decode("ascii"), object_pairs_hook=_duplicate_pairs)
    except Nano3FixtureK230MonotonicAuthorityBootstrapError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} is invalid JSON: {exc}"
        ) from exc
    if type(value) is not dict or _canonical(value, maximum=maximum, context=context) != raw:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} is not canonical ASCII JSON"
        )
    return value


def _keys(value: Mapping[str, object], expected: set[str], context: str) -> None:
    if set(value) != expected:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} has unknown or missing fields"
        )


def _mapping(value: object, context: str) -> dict[str, object]:
    if type(value) is not dict:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(f"{context} must be an exact object")
    return value


def _string(value: object, context: str, maximum: int = 512) -> str:
    if (
        type(value) is not str
        or not 1 <= len(value) <= maximum
        or not value.isascii()
        or value != value.strip()
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} must be bounded canonical ASCII"
        )
    return value


def _integer(value: object, context: str, *, minimum: int = 0, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} must be a bounded integer"
        )
    return value


def _sha256(value: object, context: str) -> str:
    text = _string(value, context, 64)
    if (
        len(text) != 64
        or text == "0" * 64
        or any(character not in "0123456789abcdef" for character in text)
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} must be a lowercase nonzero SHA-256"
        )
    return text


def _uuid(value: object, context: str) -> str:
    text = _string(value, context, 36)
    try:
        parsed = uuid.UUID(text)
    except ValueError as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(f"{context} must be a UUID") from exc
    if parsed.int == 0 or str(parsed) != text:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} must be a canonical nonzero UUID"
        )
    return text


def _base64(value: object, context: str, *, size: int | None = None) -> bytes:
    text = _string(value, context, NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES)
    try:
        raw = base64.b64decode(text, validate=True)
    except (ValueError, TypeError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} is invalid base64"
        ) from exc
    if base64.b64encode(raw).decode("ascii") != text or (size is not None and len(raw) != size):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} is not canonical expected-length base64"
        )
    return raw


def _encoded(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _endpoint_mapping(profile: Nano3FixtureMutationEndpointProfile) -> dict[str, object]:
    return {
        "endpoint_url": profile.endpoint_url,
        "fixture_asset_id": profile.fixture_asset_id,
        "fixture_key_id": profile.fixture_key_id,
        "tls_server_spki_sha256": profile.tls_server_spki_sha256,
        "controller_firmware_sha256": profile.controller_firmware_sha256,
        "requester_key_id": profile.requester_key_id,
    }


def _acquisition_mapping(profile: Nano3FixtureK230AcquisitionProfile) -> dict[str, object]:
    return {
        "schema": profile.schema,
        "usb": {
            "bus": profile.usb_bus,
            "port_numbers": list(profile.usb_port_numbers),
            "loader_sha256": profile.loader_sha256,
        },
        "fixture": {
            "fixture_id": profile.fixture.fixture_id,
            "fixture_hardware_revision": profile.fixture.fixture_hardware_revision,
            "fixture_firmware_sha256": profile.fixture.fixture_firmware_sha256,
            "station_id": profile.fixture.station_id,
            "station_firmware_sha256": profile.fixture.station_firmware_sha256,
            "controller_id": profile.fixture.controller_id,
            "controller_firmware_sha256": profile.fixture.controller_firmware_sha256,
            "fixture_key_id": profile.fixture.fixture_key_id,
        },
        "target": {
            "model": profile.target.model,
            "profile_revision": profile.target.profile_revision,
            "hardware_revision": profile.target.hardware_revision,
            "operator_asset_id": profile.target.operator_asset_id,
            "manufacturer": profile.target.manufacturer,
            "manufacturer_evidence_method": profile.target.manufacturer_evidence_method,
            "manufacturer_evidence_sha256": profile.target.manufacturer_evidence_sha256,
            "identity_origin": profile.target.identity_origin,
            "identity_assurance": profile.target.identity_assurance,
            "device_identity_method": profile.target.device_identity_method,
            "device_identity_preimage_scope": profile.target.device_identity_preimage_scope,
            "device_identity_digest": profile.target.device_identity_digest,
        },
    }


def _validate_package_identity(deployment_id: object, revision: object) -> tuple[str, int]:
    return (
        _uuid(deployment_id, "authority package deployment ID"),
        _integer(
            revision,
            "authority package deployment revision",
            minimum=1,
            maximum=0xFFFF,
        ),
    )


def _verify_controller(
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    *,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> Nano3FixtureK230ControllerDeploymentEnvelope:
    if type(controller_deployment) is not Nano3FixtureK230ControllerDeploymentEnvelope:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "exact controller deployment envelope is required"
        )
    try:
        return verify_nano3_fixture_k230_controller_deployment_envelope(
            record_bytes=controller_deployment.record_bytes,
            signature=controller_deployment.signature,
            expected_profile=controller_deployment.profile,
            endpoint_profile=endpoint_profile,
            acquisition_profile=acquisition_profile,
        )
    except Nano3FixtureK230DeploymentProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"controller deployment failed closed: {exc}"
        ) from exc


def _record_mapping(
    *,
    package_deployment_id: str,
    package_deployment_revision: int,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
) -> dict[str, object]:
    if (
        endpoint_profile.fixture_public_key != acquisition_profile.fixture_public_key
        or endpoint_profile.fixture_key_id != acquisition_profile.fixture.fixture_key_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "bootstrap fixture public identities differ"
        )
    controller = _verify_controller(
        controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    deployment_id, revision = _validate_package_identity(
        package_deployment_id, package_deployment_revision
    )
    try:
        nano3_fixture_mutation_profile_sha256(endpoint_profile)
        canonical_nano3_fixture_k230_acquisition_profile_bytes(acquisition_profile)
    except (
        Nano3FixtureMutationProtocolError,
        Nano3FixtureK230AcquisitionProfileError,
    ) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"bootstrap dependency failed closed: {exc}"
        ) from exc
    profile = controller.profile
    authority = profile.monotonic_authority
    return {
        "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_SCHEMA,
        "package": {
            "deployment_id": deployment_id,
            "deployment_revision": revision,
        },
        "trust": {
            "deployment_authority_public_key_base64": _encoded(
                profile.deployment_authority_public_key
            ),
            "monotonic_authority_public_key_base64": _encoded(authority.authority_public_key),
            "controller_public_key_base64": _encoded(authority.controller_public_key),
            "fixture_public_key_base64": _encoded(endpoint_profile.fixture_public_key),
        },
        "endpoint_profile": _endpoint_mapping(endpoint_profile),
        "acquisition_profile": _acquisition_mapping(acquisition_profile),
        "controller_deployment": {
            "record_base64": _encoded(controller.record_bytes),
            "signature_base64": _encoded(controller.signature),
        },
        "claims": {
            "deployed_authority_proven": False,
            "protected_hardware_proven": False,
            "authorizes_device_contact": False,
            "authorizes_mutation": False,
        },
    }


def build_nano3_fixture_k230_monotonic_authority_bootstrap(
    *,
    package_deployment_id: str,
    package_deployment_revision: int,
    controller_deployment: Nano3FixtureK230ControllerDeploymentEnvelope,
    endpoint_profile: Nano3FixtureMutationEndpointProfile,
    acquisition_profile: Nano3FixtureK230AcquisitionProfile,
    signer: object,
) -> Nano3FixtureK230MonotonicAuthorityBootstrap:
    mapping = _record_mapping(
        package_deployment_id=package_deployment_id,
        package_deployment_revision=package_deployment_revision,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )
    record_bytes = _canonical(
        mapping,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES,
        context="authority bootstrap",
    )
    if not callable(signer):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap signer is required"
        )
    try:
        signature = signer(record_bytes)
    except Exception as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"authority bootstrap signing failed: {exc}"
        ) from exc
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap signature must be exactly 64 immutable bytes"
        )
    public_key = controller_deployment.profile.deployment_authority_public_key
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, record_bytes)
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap failed signature self-verification"
        ) from exc
    return Nano3FixtureK230MonotonicAuthorityBootstrap(
        record_bytes=record_bytes,
        signature=signature,
        package_deployment_id=package_deployment_id,
        package_deployment_revision=package_deployment_revision,
        controller_deployment=controller_deployment,
        endpoint_profile=endpoint_profile,
        acquisition_profile=acquisition_profile,
    )


def canonical_nano3_fixture_k230_monotonic_authority_bootstrap_envelope_bytes(
    bootstrap: Nano3FixtureK230MonotonicAuthorityBootstrap,
) -> bytes:
    if type(bootstrap) is not Nano3FixtureK230MonotonicAuthorityBootstrap:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "exact authority bootstrap is required"
        )
    return _canonical(
        {
            "schema": NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_ENVELOPE_SCHEMA,
            "record_base64": _encoded(bootstrap.record_bytes),
            "signature_base64": _encoded(bootstrap.signature),
        },
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_ENVELOPE_BYTES,
        context="authority bootstrap envelope",
    )


def _parse_endpoint(
    value: object, trust: Mapping[str, bytes]
) -> Nano3FixtureMutationEndpointProfile:
    item = _mapping(value, "bootstrap endpoint profile")
    _keys(
        item,
        {
            "endpoint_url",
            "fixture_asset_id",
            "fixture_key_id",
            "tls_server_spki_sha256",
            "controller_firmware_sha256",
            "requester_key_id",
        },
        "bootstrap endpoint profile",
    )
    profile = Nano3FixtureMutationEndpointProfile(
        endpoint_url=_string(item["endpoint_url"], "bootstrap endpoint URL"),
        fixture_asset_id=_string(item["fixture_asset_id"], "bootstrap fixture asset ID", 128),
        fixture_key_id=_string(item["fixture_key_id"], "bootstrap fixture key ID", 128),
        fixture_public_key=trust["fixture"],
        tls_server_spki_sha256=_sha256(
            item["tls_server_spki_sha256"], "bootstrap fixture TLS SPKI"
        ),
        controller_firmware_sha256=_sha256(
            item["controller_firmware_sha256"], "bootstrap controller firmware"
        ),
        requester_key_id=_string(item["requester_key_id"], "bootstrap requester key ID", 128),
        requester_public_key=trust["controller"],
    )
    try:
        nano3_fixture_mutation_profile_sha256(profile)
    except Nano3FixtureMutationProtocolError as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"bootstrap endpoint profile failed closed: {exc}"
        ) from exc
    return profile


def _identity_string(value: Mapping[str, object], key: str, context: str) -> str:
    return _string(value[key], context, 512)


def _parse_acquisition(
    value: object, trust: Mapping[str, bytes]
) -> Nano3FixtureK230AcquisitionProfile:
    item = _mapping(value, "bootstrap acquisition profile")
    _keys(item, {"schema", "usb", "fixture", "target"}, "bootstrap acquisition profile")
    usb = _mapping(item["usb"], "bootstrap acquisition USB")
    fixture = _mapping(item["fixture"], "bootstrap acquisition fixture")
    target = _mapping(item["target"], "bootstrap acquisition target")
    _keys(usb, {"bus", "port_numbers", "loader_sha256"}, "bootstrap acquisition USB")
    _keys(
        fixture,
        {
            "fixture_id",
            "fixture_hardware_revision",
            "fixture_firmware_sha256",
            "station_id",
            "station_firmware_sha256",
            "controller_id",
            "controller_firmware_sha256",
            "fixture_key_id",
        },
        "bootstrap acquisition fixture",
    )
    _keys(
        target,
        {
            "model",
            "profile_revision",
            "hardware_revision",
            "operator_asset_id",
            "manufacturer",
            "manufacturer_evidence_method",
            "manufacturer_evidence_sha256",
            "identity_origin",
            "identity_assurance",
            "device_identity_method",
            "device_identity_preimage_scope",
            "device_identity_digest",
        },
        "bootstrap acquisition target",
    )
    ports_raw = usb["port_numbers"]
    if (
        type(ports_raw) is not list
        or not 1 <= len(ports_raw) <= NANO3_FIXTURE_K230_MAX_USB_PORT_DEPTH
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError("bootstrap USB port path is invalid")
    ports = tuple(
        _integer(port, "bootstrap USB port", minimum=1, maximum=255) for port in ports_raw
    )
    profile = Nano3FixtureK230AcquisitionProfile(
        schema=_string(item["schema"], "bootstrap acquisition schema", 128),
        usb_bus=_integer(usb["bus"], "bootstrap USB bus", minimum=1, maximum=255),
        usb_port_numbers=ports,
        loader_sha256=_sha256(usb["loader_sha256"], "bootstrap loader"),
        fixture=Nano3FirstUsbFixtureIdentity(
            fixture_id=_identity_string(fixture, "fixture_id", "bootstrap fixture ID"),
            fixture_hardware_revision=_identity_string(
                fixture, "fixture_hardware_revision", "bootstrap fixture hardware revision"
            ),
            fixture_firmware_sha256=_sha256(
                fixture["fixture_firmware_sha256"], "bootstrap fixture firmware"
            ),
            station_id=_identity_string(fixture, "station_id", "bootstrap station ID"),
            station_firmware_sha256=_sha256(
                fixture["station_firmware_sha256"], "bootstrap station firmware"
            ),
            controller_id=_identity_string(fixture, "controller_id", "bootstrap controller ID"),
            controller_firmware_sha256=_sha256(
                fixture["controller_firmware_sha256"], "bootstrap controller firmware"
            ),
            fixture_key_id=_identity_string(
                fixture, "fixture_key_id", "bootstrap acquisition fixture key ID"
            ),
        ),
        target=Nano3FirstUsbTargetIdentity(
            model=_identity_string(target, "model", "bootstrap target model"),
            profile_revision=_identity_string(
                target, "profile_revision", "bootstrap target profile revision"
            ),
            hardware_revision=_identity_string(
                target, "hardware_revision", "bootstrap target hardware revision"
            ),
            operator_asset_id=_identity_string(
                target, "operator_asset_id", "bootstrap target asset ID"
            ),
            manufacturer=_identity_string(target, "manufacturer", "bootstrap target manufacturer"),
            manufacturer_evidence_method=_identity_string(
                target,
                "manufacturer_evidence_method",
                "bootstrap manufacturer evidence method",
            ),
            manufacturer_evidence_sha256=_sha256(
                target["manufacturer_evidence_sha256"],
                "bootstrap manufacturer evidence",
            ),
            identity_origin=_identity_string(
                target, "identity_origin", "bootstrap identity origin"
            ),
            identity_assurance=_identity_string(
                target, "identity_assurance", "bootstrap identity assurance"
            ),
            device_identity_method=_identity_string(
                target, "device_identity_method", "bootstrap device identity method"
            ),
            device_identity_preimage_scope=_identity_string(
                target,
                "device_identity_preimage_scope",
                "bootstrap device identity preimage scope",
            ),
            device_identity_digest=_sha256(
                target["device_identity_digest"], "bootstrap device identity digest"
            ),
        ),
        fixture_public_key=trust["fixture"],
    )
    if profile.schema != NANO3_FIXTURE_K230_ACQUISITION_PROFILE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "bootstrap acquisition schema mismatch"
        )
    try:
        canonical_nano3_fixture_k230_acquisition_profile_bytes(profile)
    except Nano3FixtureK230AcquisitionProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"bootstrap acquisition profile failed closed: {exc}"
        ) from exc
    return profile


def _required_true(value: object, expected: set[str], context: str) -> None:
    item = _mapping(value, context)
    _keys(item, expected, context)
    if any(item[name] is not True for name in expected):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"{context} requirements are not exact true"
        )


def _parse_controller_profile(
    record_bytes: bytes,
    trust: Mapping[str, bytes],
) -> Nano3FixtureK230ControllerDeploymentProfile:
    item = _load(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES,
        context="controller deployment record",
    )
    _keys(
        item,
        {
            "schema",
            "deployment_id",
            "deployment_revision",
            "fixture_asset_id",
            "controller",
            "endpoint_profile_sha256",
            "acquisition_profile_sha256",
            "monotonic_authority",
            "deployment_authority",
            "requirements",
        },
        "controller deployment record",
    )
    controller = _mapping(item["controller"], "controller deployment controller")
    authority = _mapping(item["monotonic_authority"], "controller monotonic authority")
    deployment_authority = _mapping(item["deployment_authority"], "controller deployment authority")
    _keys(
        controller,
        {
            "firmware_sha256",
            "image_sha256",
            "boot_chain_sha256",
            "service_artifact_sha256",
            "immutable_config_sha256",
            "journal_storage_identity_sha256",
            "journal_generation_id",
            "service_account",
        },
        "controller deployment controller",
    )
    _keys(
        authority,
        {
            "schema",
            "authority_id",
            "endpoint_url",
            "authority_key_id",
            "authority_public_key_sha256",
            "controller_key_id",
            "controller_public_key_sha256",
            "tls_server_spki_sha256",
            "controller_tls_client_spki_sha256",
            "requirements",
        },
        "controller monotonic authority",
    )
    _keys(
        deployment_authority,
        {"algorithm", "key_id", "public_key_sha256", "detached"},
        "controller deployment authority",
    )
    _required_true(
        item["requirements"],
        {
            "verified_boot",
            "read_only_rootfs",
            "immutable_config",
            "dedicated_service_account",
            "durable_audit",
        },
        "controller deployment",
    )
    _required_true(
        authority["requirements"],
        {
            "hardware_backed_counter",
            "rollback_protection",
            "durable_append",
            "online_current_read",
            "mtls",
        },
        "controller monotonic authority",
    )
    if (
        deployment_authority["algorithm"] != "ed25519"
        or deployment_authority["detached"] is not True
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "controller deployment authority algorithm/mode differs"
        )
    for raw, expected, context in (
        (trust["deployment"], deployment_authority["public_key_sha256"], "deployment key"),
        (trust["authority"], authority["authority_public_key_sha256"], "authority key"),
        (trust["controller"], authority["controller_public_key_sha256"], "controller key"),
    ):
        if hashlib.sha256(raw).hexdigest() != _sha256(expected, context):
            raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
                f"bootstrap {context} differs from its signed digest"
            )
    monotonic = Nano3FixtureK230MonotonicAuthorityProfile(
        schema=_string(authority["schema"], "monotonic authority schema", 128),
        authority_id=_string(authority["authority_id"], "monotonic authority ID", 128),
        endpoint_url=_string(authority["endpoint_url"], "monotonic authority endpoint"),
        authority_key_id=_string(authority["authority_key_id"], "monotonic authority key ID", 128),
        authority_public_key=trust["authority"],
        controller_key_id=_string(
            authority["controller_key_id"], "monotonic controller key ID", 128
        ),
        controller_public_key=trust["controller"],
        tls_server_spki_sha256=_sha256(
            authority["tls_server_spki_sha256"], "monotonic TLS server SPKI"
        ),
        controller_tls_client_spki_sha256=_sha256(
            authority["controller_tls_client_spki_sha256"],
            "monotonic controller TLS client SPKI",
        ),
    )
    if monotonic.schema != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_PROFILE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "monotonic authority schema mismatch"
        )
    return Nano3FixtureK230ControllerDeploymentProfile(
        schema=_string(item["schema"], "controller deployment schema", 128),
        deployment_id=_uuid(item["deployment_id"], "controller deployment ID"),
        deployment_revision=_integer(
            item["deployment_revision"],
            "controller deployment revision",
            minimum=1,
            maximum=0xFFFF,
        ),
        fixture_asset_id=_string(item["fixture_asset_id"], "controller fixture asset", 128),
        controller_firmware_sha256=_sha256(controller["firmware_sha256"], "controller firmware"),
        controller_image_sha256=_sha256(controller["image_sha256"], "controller image"),
        controller_boot_chain_sha256=_sha256(
            controller["boot_chain_sha256"], "controller boot chain"
        ),
        service_artifact_sha256=_sha256(
            controller["service_artifact_sha256"], "controller service artifact"
        ),
        immutable_config_sha256=_sha256(
            controller["immutable_config_sha256"], "controller immutable config"
        ),
        journal_storage_identity_sha256=_sha256(
            controller["journal_storage_identity_sha256"],
            "controller journal storage identity",
        ),
        journal_generation_id=_uuid(
            controller["journal_generation_id"], "controller journal generation"
        ),
        service_account=_string(controller["service_account"], "controller service account", 128),
        endpoint_profile_sha256=_sha256(
            item["endpoint_profile_sha256"], "controller endpoint profile"
        ),
        acquisition_profile_sha256=_sha256(
            item["acquisition_profile_sha256"], "controller acquisition profile"
        ),
        monotonic_authority=monotonic,
        deployment_authority_key_id=_string(
            deployment_authority["key_id"], "deployment authority key ID", 128
        ),
        deployment_authority_public_key=trust["deployment"],
    )


def verify_nano3_fixture_k230_monotonic_authority_bootstrap(
    *,
    record_bytes: bytes,
    signature: bytes,
    pinned_deployment_authority_public_key: bytes,
    expected_package_deployment_id: str | None = None,
    expected_package_deployment_revision: int | None = None,
) -> Nano3FixtureK230MonotonicAuthorityBootstrap:
    if (
        type(pinned_deployment_authority_public_key) is not bytes
        or len(pinned_deployment_authority_public_key) != 32
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "pinned deployment authority key must be exactly 32 immutable bytes"
        )
    if type(signature) is not bytes or len(signature) != 64:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap signature must be exactly 64 immutable bytes"
        )
    try:
        Ed25519PublicKey.from_public_bytes(pinned_deployment_authority_public_key).verify(
            signature, record_bytes
        )
    except (InvalidSignature, ValueError) as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap deployment signature is invalid"
        ) from exc
    item = _load(
        record_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES,
        context="authority bootstrap",
    )
    _keys(
        item,
        {
            "schema",
            "package",
            "trust",
            "endpoint_profile",
            "acquisition_profile",
            "controller_deployment",
            "claims",
        },
        "authority bootstrap",
    )
    if item["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap schema mismatch"
        )
    package = _mapping(item["package"], "authority bootstrap package")
    trust_raw = _mapping(item["trust"], "authority bootstrap trust")
    controller_raw = _mapping(
        item["controller_deployment"], "authority bootstrap controller deployment"
    )
    claims = _mapping(item["claims"], "authority bootstrap claims")
    _keys(package, {"deployment_id", "deployment_revision"}, "authority bootstrap package")
    _keys(
        trust_raw,
        {
            "deployment_authority_public_key_base64",
            "monotonic_authority_public_key_base64",
            "controller_public_key_base64",
            "fixture_public_key_base64",
        },
        "authority bootstrap trust",
    )
    _keys(
        controller_raw,
        {"record_base64", "signature_base64"},
        "authority bootstrap controller deployment",
    )
    _keys(
        claims,
        {
            "deployed_authority_proven",
            "protected_hardware_proven",
            "authorizes_device_contact",
            "authorizes_mutation",
        },
        "authority bootstrap claims",
    )
    if any(value is not False for value in claims.values()):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap contains runtime claims"
        )
    deployment_id, revision = _validate_package_identity(
        package["deployment_id"], package["deployment_revision"]
    )
    if expected_package_deployment_id is not None and deployment_id != _uuid(
        expected_package_deployment_id, "expected authority package deployment ID"
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap package deployment ID differs"
        )
    if expected_package_deployment_revision is not None and revision != _integer(
        expected_package_deployment_revision,
        "expected authority package deployment revision",
        minimum=1,
        maximum=0xFFFF,
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap package revision differs"
        )
    trust = {
        "deployment": _base64(
            trust_raw["deployment_authority_public_key_base64"],
            "bootstrap deployment authority key",
            size=32,
        ),
        "authority": _base64(
            trust_raw["monotonic_authority_public_key_base64"],
            "bootstrap monotonic authority key",
            size=32,
        ),
        "controller": _base64(
            trust_raw["controller_public_key_base64"],
            "bootstrap controller key",
            size=32,
        ),
        "fixture": _base64(
            trust_raw["fixture_public_key_base64"],
            "bootstrap fixture key",
            size=32,
        ),
    }
    if trust["deployment"] != pinned_deployment_authority_public_key:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "bootstrap embedded deployment key differs from the external pin"
        )
    endpoint = _parse_endpoint(item["endpoint_profile"], trust)
    acquisition = _parse_acquisition(item["acquisition_profile"], trust)
    if (
        endpoint.fixture_key_id != acquisition.fixture.fixture_key_id
        or endpoint.fixture_asset_id != acquisition.fixture.fixture_id
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "bootstrap endpoint/acquisition fixture identities differ"
        )
    controller_record = _base64(
        controller_raw["record_base64"], "bootstrap controller deployment record"
    )
    controller_signature = _base64(
        controller_raw["signature_base64"],
        "bootstrap controller deployment signature",
        size=64,
    )
    controller_profile = _parse_controller_profile(controller_record, trust)
    if controller_profile.schema != NANO3_FIXTURE_K230_CONTROLLER_DEPLOYMENT_PROFILE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "controller deployment schema mismatch"
        )
    try:
        controller = verify_nano3_fixture_k230_controller_deployment_envelope(
            record_bytes=controller_record,
            signature=controller_signature,
            expected_profile=controller_profile,
            endpoint_profile=endpoint,
            acquisition_profile=acquisition,
        )
    except Nano3FixtureK230DeploymentProfileError as exc:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            f"reconstructed controller deployment failed closed: {exc}"
        ) from exc
    expected_mapping = _record_mapping(
        package_deployment_id=deployment_id,
        package_deployment_revision=revision,
        controller_deployment=controller,
        endpoint_profile=endpoint,
        acquisition_profile=acquisition,
    )
    if (
        _canonical(
            expected_mapping,
            maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES,
            context="authority bootstrap",
        )
        != record_bytes
    ):
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap differs after exact reconstruction"
        )
    return Nano3FixtureK230MonotonicAuthorityBootstrap(
        record_bytes=record_bytes,
        signature=signature,
        package_deployment_id=deployment_id,
        package_deployment_revision=revision,
        controller_deployment=controller,
        endpoint_profile=endpoint,
        acquisition_profile=acquisition,
    )


def parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope(
    *,
    envelope_bytes: bytes,
    pinned_deployment_authority_public_key: bytes,
    expected_package_deployment_id: str | None = None,
    expected_package_deployment_revision: int | None = None,
) -> Nano3FixtureK230MonotonicAuthorityBootstrap:
    item = _load(
        envelope_bytes,
        maximum=NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_ENVELOPE_BYTES,
        context="authority bootstrap envelope",
    )
    _keys(
        item,
        {"schema", "record_base64", "signature_base64"},
        "authority bootstrap envelope",
    )
    if item["schema"] != NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_ENVELOPE_SCHEMA:
        raise Nano3FixtureK230MonotonicAuthorityBootstrapError(
            "authority bootstrap envelope schema mismatch"
        )
    return verify_nano3_fixture_k230_monotonic_authority_bootstrap(
        record_bytes=_base64(item["record_base64"], "bootstrap envelope record"),
        signature=_base64(item["signature_base64"], "bootstrap envelope signature", size=64),
        pinned_deployment_authority_public_key=pinned_deployment_authority_public_key,
        expected_package_deployment_id=expected_package_deployment_id,
        expected_package_deployment_revision=expected_package_deployment_revision,
    )


__all__ = [
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_BOOTSTRAP_ENVELOPE_SCHEMA",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_BYTES",
    "NANO3_FIXTURE_K230_MONOTONIC_AUTHORITY_MAX_BOOTSTRAP_ENVELOPE_BYTES",
    "Nano3FixtureK230MonotonicAuthorityBootstrapError",
    "Nano3FixtureK230MonotonicAuthorityBootstrap",
    "build_nano3_fixture_k230_monotonic_authority_bootstrap",
    "canonical_nano3_fixture_k230_monotonic_authority_bootstrap_envelope_bytes",
    "verify_nano3_fixture_k230_monotonic_authority_bootstrap",
    "parse_nano3_fixture_k230_monotonic_authority_bootstrap_envelope",
]
